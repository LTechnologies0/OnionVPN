package ltechnologies.onionphone.onionvpn.core.tor.control.ops

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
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
            "SETCONF EntryNodes=\"{us}\" ExitNodes ExcludeNodes StrictNodes=1",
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
            "SETCONF EntryNodes=\"say \\\"hi\\\"\" ExitNodes ExcludeNodes StrictNodes=1",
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
}
