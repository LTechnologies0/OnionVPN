package ltechnologies.onionphone.onionvpn.core.tor.control.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class TorControlWireTest {
    @Test
    fun quotedString_escapesBackslashAndQuote() {
        assertEquals("\"plain\"", TorControlWire.quotedString("plain"))
        assertEquals("\"a\\\\b\"", TorControlWire.quotedString("a\\b"))
        assertEquals("\"say \\\"hi\\\"\"", TorControlWire.quotedString("say \"hi\""))
    }

    /** Audit #6: quotedString must reject line-breaking/control/non-ASCII. */
    @Test
    fun quotedString_rejectsCrLfControlNonAscii() {
        assertThrows(Exception::class.java) { TorControlWire.quotedString("a\r\nSIGNAL SHUTDOWN") }
        assertThrows(Exception::class.java) { TorControlWire.quotedString("a\nb") }
        assertThrows(Exception::class.java) { TorControlWire.quotedString("a\rb") }
        assertThrows(Exception::class.java) { TorControlWire.quotedString("a\u0000b") }
        assertThrows(Exception::class.java) { TorControlWire.quotedString("a\tb") }
        assertThrows(Exception::class.java) { TorControlWire.quotedString("caf\u00E9") }
        assertThrows(Exception::class.java) { TorControlWire.quotedString("a\u007Fb") }
        // Ordinary printable ASCII (incl. spaces inside quotes) still passes.
        assertEquals("\"obfs4 1.2.3.4:443 AA== cert=BB\"", TorControlWire.quotedString("obfs4 1.2.3.4:443 AA== cert=BB"))
        assertEquals("\"\"", TorControlWire.quotedString(""))
    }

    /** Audit #6: SIGNAL/GETINFO/GETCONF allowlists. */
    @Test
    fun requireSignalAndKeys_allowlists() {
        assertEquals("NEWNYM", TorControlWire.requireSignalName("NEWNYM"))
        assertEquals("CLEARDNSCACHE", TorControlWire.requireSignalName("CLEARDNSCACHE"))
        assertThrows(Exception::class.java) { TorControlWire.requireSignalName("NEWNYM\r\nSIGNAL SHUTDOWN") }
        assertThrows(Exception::class.java) { TorControlWire.requireSignalName("NEWNYM EXTRA") }
        assertThrows(Exception::class.java) { TorControlWire.requireSignalName("newnym") }
        assertThrows(Exception::class.java) { TorControlWire.requireSignalName("") }

        assertEquals("version", TorControlWire.requireGetInfoKey("version"))
        assertEquals("status/bootstrap-phase", TorControlWire.requireGetInfoKey("status/bootstrap-phase"))
        assertEquals("ip-to-country/1.2.3.4", TorControlWire.requireGetInfoKey("ip-to-country/1.2.3.4"))
        assertEquals("ip-to-country/2001:db8::1", TorControlWire.requireGetInfoKey("ip-to-country/2001:db8::1"))
        assertEquals(
            "ns/id/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            TorControlWire.requireGetInfoKey("ns/id/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        )
        assertThrows(Exception::class.java) { TorControlWire.requireGetInfoKey("x\r\nSIGNAL SHUTDOWN") }
        assertThrows(Exception::class.java) { TorControlWire.requireGetInfoKey("x y") }
        assertThrows(Exception::class.java) { TorControlWire.requireGetInfoKey("x\"y") }
        assertThrows(Exception::class.java) { TorControlWire.requireGetInfoKey("") }

        assertEquals("DisableNetwork", TorControlWire.requireGetConfKey("DisableNetwork"))
        assertThrows(Exception::class.java) { TorControlWire.requireGetConfKey("DisableNetwork=1") }
        assertThrows(Exception::class.java) { TorControlWire.requireGetConfKey("DisableNetwork\r\nSIGNAL SHUTDOWN") }
        assertThrows(Exception::class.java) { TorControlWire.requireGetConfKey("has space") }
    }

    @Test
    fun requireHostname_rejectsCrLf() {
        assertEquals("example.com", TorControlWire.requireHostname("example.com"))
        assertThrows(Exception::class.java) {
            TorControlWire.requireHostname("evil.com\r\nSIGNAL SHUTDOWN")
        }
        assertThrows(Exception::class.java) {
            TorControlWire.requireHostname("has space.com")
        }
    }

    @Test
    fun requireId_andFingerprint() {
        assertEquals("517", TorControlWire.requireCircuitOrStreamId("517"))
        assertThrows(Exception::class.java) {
            TorControlWire.requireCircuitOrStreamId("517 EXTENDED")
        }
        assertEquals(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            TorControlWire.requireFingerprintHex("\$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        )
        assertFalse(runCatching { TorControlWire.requireFingerprintHex("short") }.isSuccess)
    }
}
