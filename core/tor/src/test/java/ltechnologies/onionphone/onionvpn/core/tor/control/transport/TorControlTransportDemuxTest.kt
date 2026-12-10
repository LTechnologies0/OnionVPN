package ltechnologies.onionphone.onionvpn.core.tor.control.transport

import java.io.IOException
import java.io.StringReader
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Control audits #1/#5: async `650` grouping in the reader — sync `250+`
 * bodies are excluded by the caller (inMultilineData check); here the
 * assembler groups one AsyncReply into one payload.
 */
class TorControlTransportDemuxTest {

    private fun feedAll(lines: List<String>): List<String> {
        val assembler = AsyncReplyAssembler()
        val out = mutableListOf<String>()
        for (line in lines) {
            assembler.accept(line)?.let { out.add(it) }
        }
        return out
    }

    @Test
    fun singleLineAsyncDispatchesImmediately() {
        val a = AsyncReplyAssembler()
        assertEquals("CIRC 7 EXTENDED", a.accept("650 CIRC 7 EXTENDED"))
        assertTrue(a.lastConsumed)
    }

    @Test
    fun dashContinuationsJoinIntoOneEvent() {
        val out = feedAll(
            listOf(
                "650-CIRC 7 EXTENDED",
                "650-BUILD_FLAGS=IS_INTERNAL",
                "650 PURPOSE=GENERAL",
            ),
        )
        assertEquals(
            listOf("CIRC 7 EXTENDED BUILD_FLAGS=IS_INTERNAL PURPOSE=GENERAL"),
            out,
        )
    }

    @Test
    fun dataBlockEmitsKeywordPlusBodyThenSwallowsOk() {
        val a = AsyncReplyAssembler()
        assertNull(a.accept("650+NOTICE"))
        assertTrue(a.lastConsumed)
        assertNull(a.accept("first log line"))
        // A `650 `-looking line inside the data block is BODY, not an end line.
        assertNull(a.accept("650 looks-like-end but is data"))
        assertNull(a.accept("..dot-stuffed"))
        val payload = a.accept(".")
        assertEquals(
            "NOTICE first log line\n650 looks-like-end but is data\n.dot-stuffed",
            payload,
        )
        // The message end line is swallowed, not dispatched as event "OK".
        assertNull(a.accept("650 OK"))
        assertTrue(a.lastConsumed)
        // And the assembler is clean for the next message.
        assertEquals("BW 1 2", a.accept("650 BW 1 2"))
    }

    @Test
    fun nonAsyncLineIsNotConsumed() {
        val a = AsyncReplyAssembler()
        assertNull(a.accept("250 OK"))
        assertFalse(a.lastConsumed)
        assertNull(a.accept("250+circuit-status="))
        assertFalse(a.lastConsumed)
    }

    @Test
    fun dataBlockAfterDashPartsJoinsAtEndLine() {
        val out = feedAll(
            listOf(
                "650-STATUS_CLIENT NOTICE",
                "650+NOTICE",
                "body text",
                ".",
                "650 OK",
            ),
        )
        // End-line text ("OK") joins as the final part; parsers kv-search, so
        // the filler token is inert.
        assertEquals(listOf("STATUS_CLIENT NOTICE NOTICE body text OK"), out)
    }

    /** Audit #19: bounded line reader mirrors readLine semantics + cap. */
    @Test
    fun readLineBounded_terminatorsAndEof() {
        val r = StringReader("one\r\ntwo\nthree-no-newline")
        assertEquals("one", TorControlTransport.readLineBounded(r, 64))
        assertEquals("two", TorControlTransport.readLineBounded(r, 64))
        // Partial line at EOF is returned (BufferedReader parity).
        assertEquals("three-no-newline", TorControlTransport.readLineBounded(r, 64))
        // Clean EOF -> null.
        assertNull(TorControlTransport.readLineBounded(r, 64))
        // Empty line is a line, not EOF.
        val r2 = StringReader("\n")
        assertEquals("", TorControlTransport.readLineBounded(r2, 64))
        assertNull(TorControlTransport.readLineBounded(r2, 64))
    }

    /** Audit #19: overlong line fails instead of accumulating. */
    @Test
    fun readLineBounded_overflowThrows() {
        val ok = StringReader("12345678\n")
        assertEquals("12345678", TorControlTransport.readLineBounded(ok, 8))
        val over = StringReader("123456789\n")
        val err = assertThrows(IOException::class.java) {
            TorControlTransport.readLineBounded(over, 8)
        }
        assertTrue(err.message.orEmpty().contains("exceeded"))
    }
}
