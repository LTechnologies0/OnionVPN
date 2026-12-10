package ltechnologies.onionphone.onionvpn.core.tor.control.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** Control audit #6: transport.command single-line ASCII choke point. */
class TorControlTransportValidationTest {

    private val cr = 13.toChar()
    private val lf = 10.toChar()
    private val nul = 0.toChar()
    private val del = 127.toChar()
    private val nonAscii = 233.toChar()

    @Test
    fun acceptsOrdinaryCommands() {
        assertEquals("GETINFO version", TorControlTransport.requireSafeCommandLine("GETINFO version"))
        assertEquals("AUTHENTICATE AB12CD", TorControlTransport.requireSafeCommandLine("AUTHENTICATE AB12CD"))
        assertEquals(
            "SETCONF Bridge=\"obfs4 1.2.3.4:443 AA==\"",
            TorControlTransport.requireSafeCommandLine("SETCONF Bridge=\"obfs4 1.2.3.4:443 AA==\""),
        )
        assertEquals("SIGNAL NEWNYM", TorControlTransport.requireSafeCommandLine("SIGNAL NEWNYM"))
    }

    @Test
    fun rejectsInjectionAndControls() {
        // Classic CRLF second-command injection.
        assertThrows(Exception::class.java) {
            TorControlTransport.requireSafeCommandLine("GETINFO x$cr${lf}SIGNAL SHUTDOWN")
        }
        assertThrows(Exception::class.java) {
            TorControlTransport.requireSafeCommandLine("GETINFO x${lf}SIGNAL SHUTDOWN")
        }
        assertThrows(Exception::class.java) {
            TorControlTransport.requireSafeCommandLine("GETINFO x${cr}SIGNAL SHUTDOWN")
        }
        assertThrows(Exception::class.java) {
            TorControlTransport.requireSafeCommandLine("GETINFO x${nul}y")
        }
        assertThrows(Exception::class.java) {
            TorControlTransport.requireSafeCommandLine("GETINFO x${del}y")
        }
        assertThrows(Exception::class.java) {
            TorControlTransport.requireSafeCommandLine("GETINFO caf$nonAscii")
        }
        assertThrows(Exception::class.java) {
            TorControlTransport.requireSafeCommandLine("GETINFO x${'\t'}y")
        }
        assertThrows(Exception::class.java) {
            TorControlTransport.requireSafeCommandLine("")
        }
        assertThrows(Exception::class.java) {
            TorControlTransport.requireSafeCommandLine("   ")
        }
    }
}
