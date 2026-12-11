package ltechnologies.onionphone.onionvpn.core.tor.control.ops

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Control audit #9: setNodePrefs is ONE all-or-nothing SETCONF.
 * Blank groups are bare keywords (spec: reset to 0/NULL — verified
 * GETCONF-identical to RESETCONF-to-default for these options on
 * Tor 0.4.9.16); StrictNodes always explicit.
 */
class TorControlOperationsTest {

    @Test
    fun buildSetNodePrefsCommand_allBlank() {
        assertEquals(
            "SETCONF EntryNodes ExitNodes ExcludeNodes StrictNodes=0",
            TorControlOperations.buildSetNodePrefsCommand("", "", ""),
        )
        assertEquals(
            "SETCONF EntryNodes ExitNodes ExcludeNodes StrictNodes=0",
            TorControlOperations.buildSetNodePrefsCommand("  ", " ", ""),
        )
    }

    @Test
    fun buildSetNodePrefsCommand_mixed() {
        assertEquals(
            // Torrc audit #10: entry-only -> StrictNodes=0 (applies solely to ExcludeNodes).
            "SETCONF EntryNodes=\"{us}\" ExitNodes ExcludeNodes StrictNodes=0",
            TorControlOperations.buildSetNodePrefsCommand("{us}", "", ""),
        )
        assertEquals(
            "SETCONF EntryNodes ExitNodes=\"{de}\" ExcludeNodes=\"{nl},{fr}\" StrictNodes=1",
            TorControlOperations.buildSetNodePrefsCommand("", "{de}", "{nl},{fr}"),
        )
        // Values are trimmed before quoting.
        assertEquals(
            "SETCONF EntryNodes=\"{us}\" ExitNodes=\"{de}\" ExcludeNodes=\"{nl}\" StrictNodes=1",
            TorControlOperations.buildSetNodePrefsCommand("  {us}  ", "{de}", "{nl}"),
        )
    }

    @Test
    fun buildSetNodePrefsCommand_quotesAndRejects() {
        // QuotedString escaping applies inside the single command.
        assertEquals(
            "SETCONF EntryNodes=\"say \\\"hi\\\"\" ExitNodes ExcludeNodes StrictNodes=0",
            TorControlOperations.buildSetNodePrefsCommand("say \"hi\"", "", ""),
        )
        val cr = 13.toChar()
        val lf = 10.toChar()
        assertThrows(Exception::class.java) {
            TorControlOperations.buildSetNodePrefsCommand("{us}$cr${lf}SIGNAL SHUTDOWN", "", "")
        }
        assertThrows(Exception::class.java) {
            TorControlOperations.buildSetNodePrefsCommand("", "{de}${lf}{fr}", "")
        }
    }

    /** Audit #14: EXTENDCIRCUIT parse miss must fail, never success(""). */
    @Test
    fun parseExtendedCircuitId_cases() {
        assertEquals(
            "3",
            TorControlOperations.parseExtendedCircuitId(listOf("250 EXTENDED 3")),
        )
        assertEquals(
            "42",
            TorControlOperations.parseExtendedCircuitId(
                listOf("250 EXTENDED 42 BUILD_FLAGS=IS_INTERNAL"),
            ),
        )
        // No EXTENDED line at all (e.g. bare 250 OK) -> fail.
        assertThrows(Exception::class.java) {
            TorControlOperations.parseExtendedCircuitId(listOf("250 OK"))
        }
        assertThrows(Exception::class.java) {
            TorControlOperations.parseExtendedCircuitId(emptyList())
        }
        // EXTENDED with no id token -> fail.
        assertThrows(Exception::class.java) {
            TorControlOperations.parseExtendedCircuitId(listOf("250 EXTENDED"))
        }
        // Garbage id token -> fail closed via ID validation.
        assertThrows(Exception::class.java) {
            TorControlOperations.parseExtendedCircuitId(listOf("250 EXTENDED \$FP~name"))
        }
        // Body data lines must not be mistaken for the reply line.
        assertThrows(Exception::class.java) {
            TorControlOperations.parseExtendedCircuitId(listOf("517 EXTENDED 9"))
        }
    }

    /**
     * Audit circuit M6: a local failure (control down — Tor never saw the
     * command) must NOT stamp the NEWNYM limiter; only success and
     * Tor-reached 552 replies consume the window.
     */
    @Test
    fun newNymRateLimited_controlDownDoesNotStamp() {
        val transport = ltechnologies.onionphone.onionvpn.core.tor.control.transport
            .TorControlTransport(onAsyncPayload = {}, onReaderEnded = {})
        val ops = TorControlOperations(transport, refreshInfo = {})
        assertEquals(0L, ops.nextNewNymAllowedMs())
        val result = ops.newNymRateLimited()
        assertTrue(result.isFailure)
        assertEquals(0L, ops.nextNewNymAllowedMs())
    }

    /** Audit #14: already-gone classification shared by close paths. */
    @Test
    fun isUnknownCircuitMessage_cases() {
        assertTrue(TorControlOperations.isUnknownCircuitMessage("552 Unknown circuit"))
        assertTrue(TorControlOperations.isUnknownCircuitMessage("unknown CIRCUIT 7"))
        assertFalse(TorControlOperations.isUnknownCircuitMessage("timeout after 30000ms"))
        assertFalse(TorControlOperations.isUnknownCircuitMessage(""))
    }
}
