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

    /** Audit #16: mixed-status replies must be detected whole. */
    @Test
    fun firstInconsistentReplyLine_mixedStatus() {
        // 552 mid-line under 250 OK -> deviating line reported.
        assertEquals(
            "552-foo: No such key",
            TorControlReplyParser.firstInconsistentReplyLine(
                listOf("250-version=1", "552-foo: No such key", "250 OK"),
            ),
        )
        // 251 mid under 250 terminal -> inconsistent (spec: uniform codes).
        assertEquals(
            "251-foo",
            TorControlReplyParser.firstInconsistentReplyLine(listOf("251-foo", "250 OK")),
        )
        // Uniform success -> null.
        assertEquals(
            null,
            TorControlReplyParser.firstInconsistentReplyLine(
                listOf("250-version=1", "250-foo=2", "250 OK"),
            ),
        )
        // Uniform error -> null here; transport fails on the terminal itself.
        assertEquals(
            null,
            TorControlReplyParser.firstInconsistentReplyLine(
                listOf("552-foo", "552 Unrecognized"),
            ),
        )
        // Data-block bodies are payload, never status lines (517/585 ids).
        assertEquals(
            null,
            TorControlReplyParser.firstInconsistentReplyLine(
                listOf(
                    "250+circuit-status=",
                    "517 EXTENDED foo",
                    "552 looks-like-an-error",
                    ".",
                    "250 OK",
                ),
            ),
        )
        // Single-line replies are uniform by construction.
        assertEquals(
            null,
            TorControlReplyParser.firstInconsistentReplyLine(listOf("250 OK")),
        )
        assertEquals(null, TorControlReplyParser.firstInconsistentReplyLine(emptyList()))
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

    /** Audit #12: BOOTSTRAP substring must not shadow typed dispatch. */
    @Test
    fun parseAsync_bootstrapSubstringDoesNotShadow() {
        // STREAM target containing BOOTSTRAP reaches the STREAM handler.
        val stream = TorControlEventParser.parseAsyncPayload(
            "STREAM 5 SUCCEEDED 0 BOOTSTRAP.example.com:443 PURPOSE=GENERAL",
        )
        assertTrue(stream.event is TorControlEvent.Stream)
        // NOTICE log containing BOOTSTRAP (no PROGRESS=) is a Notice.
        val notice = TorControlEventParser.parseAsyncPayload(
            "NOTICE BOOTSTRAP subsystem restarted by hand",
        )
        assertTrue(notice.event is TorControlEvent.Notice)
        // CIRC path containing the substring likewise.
        val circ = TorControlEventParser.parseAsyncPayload(
            "CIRC 7 EXTENDED \$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA~BOOTSTRAPY PURPOSE=GENERAL",
        )
        assertTrue(circ.event is TorControlEvent.Circuit)
    }

    /** Audit #12: STATUS_CLIENT readiness actions patch status + surface. */
    @Test
    fun parseAsync_statusClientReadinessPatches() {
        val base = TorControlStatus()
        val est = TorControlEventParser.parseAsyncPayload(
            "STATUS_CLIENT NOTICE CIRCUIT_ESTABLISHED",
        )
        assertTrue(est.event is TorControlEvent.Notice)
        assertEquals(true, est.statusPatch(base).circuitEstablished)

        val notEst = TorControlEventParser.parseAsyncPayload(
            "STATUS_CLIENT NOTICE CIRCUIT_NOT_ESTABLISHED REASON=DIR_ALL_UNREACHABLE",
        )
        assertEquals(false, notEst.statusPatch(base.copy(circuitEstablished = true)).circuitEstablished)

        val enough = TorControlEventParser.parseAsyncPayload(
            "STATUS_CLIENT NOTICE ENOUGH_DIR_INFO",
        )
        assertEquals(true, enough.statusPatch(base).enoughDirInfo)

        val notEnough = TorControlEventParser.parseAsyncPayload(
            "STATUS_CLIENT NOTICE NOT_ENOUGH_DIR_INFO",
        )
        assertEquals(false, notEnough.statusPatch(base.copy(enoughDirInfo = true)).enoughDirInfo)
    }

    /** Audit #12: dangerous/socks + general + unknown actions surface as Notice. */
    @Test
    fun parseAsync_statusWarningsSurfaceAsNotice() {
        val port = TorControlEventParser.parseAsyncPayload(
            "STATUS_CLIENT WARN DANGEROUS_PORT PORT=25 RESULT=\"REJECT\"",
        )
        val portEv = port.event as TorControlEvent.Notice
        assertEquals("WARN", portEv.severity)

        val socks = TorControlEventParser.parseAsyncPayload(
            "STATUS_CLIENT WARN DANGEROUS_SOCKS PROTOCOL=\"SOCKS5\" ADDRESS=1.2.3.4:443",
        )
        assertEquals("WARN", (socks.event as TorControlEvent.Notice).severity)

        val badHost = TorControlEventParser.parseAsyncPayload(
            "STATUS_CLIENT WARN SOCKS_BAD_HOSTNAME HOSTNAME=\"bad host\"",
        )
        assertEquals("WARN", (badHost.event as TorControlEvent.Notice).severity)

        val unreachable = TorControlEventParser.parseAsyncPayload(
            "STATUS_GENERAL WARN DIR_ALL_UNREACHABLE",
        )
        assertEquals("WARN", (unreachable.event as TorControlEvent.Notice).severity)

        val clock = TorControlEventParser.parseAsyncPayload(
            "STATUS_GENERAL NOTICE CLOCK_JUMPED TIME=3600",
        )
        assertEquals("NOTICE", (clock.event as TorControlEvent.Notice).severity)

        // Unknown future actions are tolerated as Notice, not dropped.
        val future = TorControlEventParser.parseAsyncPayload(
            "STATUS_CLIENT NOTICE SOME_FUTURE_ACTION FOO=bar",
        )
        assertTrue(future.event is TorControlEvent.Notice)
    }

    /** Audit #12: BOOTSTRAP warning fields survive event + patch + formatter. */
    @Test
    fun parseAsync_bootstrapWarningFieldsPreserved() {
        val payload = "STATUS_CLIENT WARN BOOTSTRAP PROGRESS=10 TAG=conn SUMMARY=\"Connecting to a directory server\" " +
            "WARNING=\"Connection refused\" REASON=CONNECTREFUSED COUNT=3 RECOMMENDATION=warn"
        val parsed = TorControlEventParser.parseAsyncPayload(payload)
        val boot = parsed.event as TorControlEvent.Bootstrap
        assertEquals(10, boot.progress)
        assertEquals("Connection refused", boot.warning)
        assertEquals("CONNECTREFUSED", boot.reason)
        assertEquals("warn", boot.recommendation)
        val patched = parsed.statusPatch(TorControlStatus())
        assertEquals(10, patched.bootstrapProgress)
        assertTrue(patched.bootstrapSummary.contains("Connecting to a directory server"))
        assertTrue(patched.bootstrapSummary.contains("Warning: Connection refused"))
        val formatted = ltechnologies.onionphone.onionvpn.core.tor.control.TorControlEventFormatter
            .format(boot)
        assertTrue(formatted.contains("warning=Connection refused"))
        assertTrue(formatted.contains("reason=CONNECTREFUSED"))
        assertTrue(formatted.contains("recommendation=warn"))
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
