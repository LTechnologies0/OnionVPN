package ltechnologies.onionphone.onionvpn.core.tor.control.protocol

import ltechnologies.onionphone.onionvpn.core.tor.control.model.TorControlEvent
import ltechnologies.onionphone.onionvpn.core.tor.control.model.TorControlStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TorControlProtocolTest {
    @Test
    fun parseBootstrapEvent_progressAndSummary() {
        val raw =
            """STATUS_CLIENT NOTICE BOOTSTRAP PROGRESS=80 TAG=almost_done SUMMARY="Finishing handshake with directory server""""
        val boot = TorControlEventParser.parseBootstrapEvent(raw)
        assertNotNull(boot)
        assertEquals(80, boot!!.progress)
        assertEquals("almost_done", boot.tag)
        assertTrue(boot.summary.contains("Finishing handshake"))
    }

    @Test
    fun parseBootstrapPhase_done() {
        val raw = """NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done""""
        val boot = TorControlEventParser.parseBootstrapPhase(raw)
        assertNotNull(boot)
        assertEquals(100, boot!!.progress)
        assertEquals("done", boot.tag)
    }

    @Test
    fun multilineValue_singleLine() {
        val lines = listOf(
            "250-status/circuit-established=1",
            "250 OK",
        )
        assertEquals("1", TorControlReplyParser.multilineValue(lines, "status/circuit-established"))
    }

    @Test
    fun multilineValue_dataBlock() {
        val lines = listOf(
            "250+circuit-status=",
            "1 BUILT aaa,bbb BUILD_FLAGS=IS_INTERNAL PURPOSE=GENERAL",
            "2 BUILT ccc,ddd PURPOSE=GENERAL",
            ".",
            "250 OK",
        )
        val body = TorControlReplyParser.multilineValue(lines, "circuit-status")
        assertTrue(body.contains("1 BUILT"))
        assertTrue(body.contains("2 BUILT"))
    }

    /** Control audit #2: body ID 250 must not truncate; dot-stuffing undone. */
    @Test
    fun multilineValue_preservesId250AndUnstuffsDots() {
        val lines = listOf(
            "250+circuit-status=",
            "249 BUILT \$AAA~a",
            "250 EXTENDED \$BBB~b",
            "251 BUILT \$CCC~c",
            "..dotted-body-line",
            ".",
            "250 OK",
        )
        val body = TorControlReplyParser.multilineValue(lines, "circuit-status")
        assertTrue(body.contains("249 BUILT"))
        assertTrue(body.contains("250 EXTENDED"))
        assertTrue(body.contains("251 BUILT"))
        assertTrue(body.contains(".dotted-body-line"))
    }

    /** Control audit #2: no substring fallback across different keys. */
    @Test
    fun multilineValue_noContainsFallback() {
        val lines = listOf(
            "250-status/version/recommended=0.4.8.1",
            "250 OK",
        )
        assertEquals("", TorControlReplyParser.multilineValue(lines, "version"))
    }

    @Test
    fun terminalReply_doesNotMatchCircuitIdsIn500Range() {
        // Regression: naive "5xx " check treated GETINFO body "517 EXTENDED" as control error.
        assertTrue(TorControlReplyParser.isTerminalReplyLine("250 OK"))
        assertTrue(TorControlReplyParser.isTerminalReplyLine("251 Order processed"))
        assertTrue(TorControlReplyParser.isErrorReplyLine("511 Authentication required."))
        assertTrue(TorControlReplyParser.isErrorReplyLine("552 Unrecognized option"))
        assertTrue(TorControlReplyParser.isMultilineDataStart("250+circuit-status="))
        assertTrue(TorControlReplyParser.isMultilineDataStart("250+stream-status="))
        // These match isErrorReplyLine shape but must only appear inside 250+ bodies —
        // transport ignores terminals while inMultilineData.
        assertTrue(TorControlReplyParser.isErrorReplyLine("517 EXTENDED foo"))
        assertTrue(TorControlReplyParser.isErrorReplyLine("503 NEWRESOLVE 0 example.com:0"))
        assertTrue(!TorControlReplyParser.isMultilineDataStart("250-circuit-status="))
        assertTrue(!TorControlReplyParser.isTerminalReplyLine("250-circuit-status="))
    }

    @Test
    fun multilineValue_preservesIdsIn500Range() {
        val lines = listOf(
            "250+circuit-status=",
            "517 EXTENDED \$AAA~a,\$BBB~b BUILD_FLAGS=NEED_CAPACITY PURPOSE=GENERAL",
            "585 BUILT \$CCC~c PURPOSE=GENERAL",
            ".",
            "250 OK",
        )
        val body = TorControlReplyParser.multilineValue(lines, "circuit-status")
        assertTrue(body.contains("517 EXTENDED"))
        assertTrue(body.contains("585 BUILT"))
    }

    @Test
    fun parseAsync_addrmapQuotedExpiry() {
        val parsed = TorControlEventParser.parseAsyncPayload(
            """ADDRMAP example.com 93.184.216.34 "2026-07-30 12:00:00"""",
        )
        val ev = parsed.event as TorControlEvent.AddrMap
        assertEquals("example.com", ev.address)
        assertEquals("93.184.216.34", ev.newAddress)
    }

    @Test
    fun parseAsync_streamUpdatesStatus() {
        val parsed = TorControlEventParser.parseAsyncPayload(
            "STREAM 5 FAILED 0 example.com:443 REASON=TIMEOUT",
        )
        assertNotNull(parsed.event)
        val patched = parsed.statusPatch(
            ltechnologies.onionphone.onionvpn.core.tor.control.model.TorControlStatus(),
        )
        assertEquals(1, patched.failedStreamsRecent)
        assertTrue(patched.lastStreamEvent.contains("FAILED"))
    }

    /**
     * Audit #10: meaningful signals bump stabilitySeq (consumer edge
     * trigger); ORCONN CONNECTED retains the pending signal (no clear);
     * CLOSED/NONE preserve signal + seq.
     */
    @Test
    fun stabilitySeq_bumpsPerSignalAndSurvivesOrConnConnected() {
        var st = TorControlStatus()
        // STREAM FAILED NOROUTE -> SOFT_RECOVER (StreamEnd catalog).
        st = TorControlEventParser.parseAsyncPayload(
            "STREAM 9 FAILED 7 example.com:443 REASON=NOROUTE PURPOSE=GENERAL",
        ).statusPatch(st)
        assertEquals("SOFT_RECOVER", st.lastStabilityAction)
        assertEquals("NOROUTE", st.lastStabilityCode)
        assertEquals(1L, st.stabilitySeq)

        // ORCONN CONNECTED must NOT erase the pending signal.
        st = TorControlEventParser.parseAsyncPayload(
            "ORCONN 1.2.3.4:443 CONNECTED",
        ).statusPatch(st)
        assertEquals(1, st.orConnCount)
        assertEquals("SOFT_RECOVER", st.lastStabilityAction)
        assertEquals("NOROUTE", st.lastStabilityCode)
        assertEquals(1L, st.stabilitySeq)

        // Same code again -> seq bumps (consumer re-arms on seq change).
        st = TorControlEventParser.parseAsyncPayload(
            "STREAM 10 FAILED 7 example.com:443 REASON=NOROUTE PURPOSE=GENERAL",
        ).statusPatch(st)
        assertEquals(2L, st.stabilitySeq)

        // STREAM CLOSED carries no signal: seq + fields preserved.
        st = TorControlEventParser.parseAsyncPayload(
            "STREAM 10 CLOSED 7 example.com:443 REASON=DONE",
        ).statusPatch(st)
        assertEquals(2L, st.stabilitySeq)
        assertEquals("NOROUTE", st.lastStabilityCode)

        // CIRC FAILED CONNECTFAILED -> SOFT_RECOVER, seq bumps.
        st = TorControlEventParser.parseAsyncPayload(
            "CIRC 12 FAILED \$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA~r1 REASON=CONNECTFAILED PURPOSE=GENERAL",
        ).statusPatch(st)
        assertEquals("SOFT_RECOVER", st.lastStabilityAction)
        assertEquals("CONNECTFAILED", st.lastStabilityCode)
        assertEquals(3L, st.stabilitySeq)

        // ORCONN FAILED NOROUTE -> HARD_RECOVER, seq bumps.
        st = TorControlEventParser.parseAsyncPayload(
            "ORCONN 5.6.7.8:443 FAILED REASON=NOROUTE",
        ).statusPatch(st)
        assertEquals("HARD_RECOVER", st.lastStabilityAction)
        assertEquals("NOROUTE", st.lastStabilityCode)
        assertEquals(4L, st.stabilitySeq)
    }

    /** Audit #10: NONE-action reasons never bump seq or overwrite fields. */
    @Test
    fun stabilitySeq_noneSignalsPreserve() {
        var st = TorControlEventParser.parseAsyncPayload(
            "STREAM 9 FAILED 7 example.com:443 REASON=NOROUTE",
        ).statusPatch(TorControlStatus())
        assertEquals(1L, st.stabilitySeq)
        // TIMEOUT stream reason maps to action NONE -> preserved.
        st = TorControlEventParser.parseAsyncPayload(
            "STREAM 11 FAILED 7 example.com:443 REASON=TIMEOUT",
        ).statusPatch(st)
        assertEquals(1L, st.stabilitySeq)
        assertEquals("NOROUTE", st.lastStabilityCode)
        assertEquals("SOFT_RECOVER", st.lastStabilityAction)
    }
}
