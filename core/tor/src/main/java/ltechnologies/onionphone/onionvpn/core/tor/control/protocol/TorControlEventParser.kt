package ltechnologies.onionphone.onionvpn.core.tor.control.protocol

import ltechnologies.onionphone.onionvpn.core.model.stability.StabilityAction
import ltechnologies.onionphone.onionvpn.core.model.stability.StabilityClassifier
import ltechnologies.onionphone.onionvpn.core.model.stability.StabilitySignal
import ltechnologies.onionphone.onionvpn.core.tor.control.model.TorControlEvent
import ltechnologies.onionphone.onionvpn.core.tor.control.model.TorControlStatus

/**
 * Parses control-spec asynchronous event payloads (text after `650 ` / `650-`).
 *
 * Pure: returns an optional [TorControlEvent] and a status patch; no sockets.
 */
internal object TorControlEventParser {

    /**
     * Result of parsing one async payload.
     *
     * @property event typed event to emit (null if unrecognized / incomplete)
     * @property statusPatch pure function merging side-effects into [TorControlStatus]
     */
    data class Result(
        val event: TorControlEvent? = null,
        val statusPatch: (TorControlStatus) -> TorControlStatus = { it },
    )

    /** Alias for GETINFO status/bootstrap-phase bodies. */
    fun parseBootstrapPhase(raw: String): TorControlEvent.Bootstrap? = parseBootstrapEvent(raw)

    /**
     * Parses BOOTSTRAP PROGRESS/TAG/SUMMARY from STATUS_* or GETINFO bodies.
     */
    fun parseBootstrapEvent(payload: String): TorControlEvent.Bootstrap? {
        if (!payload.contains("BOOTSTRAP")) return null
        val progress = Regex("""PROGRESS=(\d+)""")
            .find(payload)?.groupValues?.get(1)?.toIntOrNull() ?: return null
        val tag = Regex("""TAG=(\S+)""").find(payload)?.groupValues?.get(1).orEmpty()
        // Audit #15: escape-aware quoted extraction — the old [^"]* regex
        // truncated SUMMARY/WARNING at the first escaped quote and never
        // CString-decoded octal/quote escapes.
        val summary = TorStatusListParser.quotedValue(payload, "SUMMARY")
            ?: Regex("""SUMMARY=(\S+)""").find(payload)?.groupValues?.get(1).orEmpty()
        val warning = TorStatusListParser.quotedValue(payload, "WARNING")
            ?: Regex("""WARNING=(\S+)""").find(payload)?.groupValues?.get(1)
        val reason = Regex("""REASON=(\S+)""").find(payload)?.groupValues?.get(1)
        // Audit #12: RECOMMENDATION= was parsed by nobody and dropped.
        val recommendation = Regex("""RECOMMENDATION=(\S+)""").find(payload)?.groupValues?.get(1)
        return TorControlEvent.Bootstrap(progress, tag, summary, warning, reason, recommendation)
    }

    /**
     * Dispatches a single 650 payload into event + status patch.
     */
    fun parseAsyncPayload(payload: String): Result = when {
        // Audit #12: dispatch on the STATUS_* prefix + action token.
        // The old contains("BOOTSTRAP") gate shadowed typed dispatch —
        // any STREAM/CIRC/NOTICE payload merely containing the substring
        // (e.g. target BOOTSTRAP.example.com:443) was dropped instead of
        // reaching its prefix handler. The bare contains() logic now
        // lives only in parseBootstrapEvent, used by the GETINFO
        // status/bootstrap-phase path where that format legitimately
        // applies.
        payload.startsWith("STATUS_CLIENT ") -> parseStatusClient(payload)
        payload.startsWith("STATUS_GENERAL ") -> parseStatus(payload)
        payload.startsWith("CIRC ") || payload.startsWith("CIRC_MINOR ") -> parseCirc(payload)
        payload.startsWith("STREAM ") -> parseStream(payload)
        payload.startsWith("ORCONN ") -> parseOrConn(payload)
        payload.startsWith("ADDRMAP ") -> {
            // Address SP NewAddress SP Expiry — Expiry may be quoted with spaces.
            val parts = TorStatusListParser.tokenize(payload.removePrefix("ADDRMAP "))
            if (parts.size >= 3) {
                Result(TorControlEvent.AddrMap(parts[0], parts[1], parts[2]))
            } else {
                Result()
            }
        }
        payload.startsWith("BW ") -> {
            val parts = payload.split(' ')
            if (parts.size >= 3) {
                val read = parts[1].toLongOrNull() ?: 0L
                val written = parts[2].toLongOrNull() ?: 0L
                Result(
                    event = TorControlEvent.Bandwidth(read, written),
                    statusPatch = { status ->
                        status.copy(
                            lastBwReadPerSec = read,
                            lastBwWritePerSec = written,
                        )
                    },
                )
            } else {
                Result()
            }
        }
        payload.startsWith("GUARD ") -> Result(TorControlEvent.Guard(payload))
        payload.startsWith("CONF_CHANGED") -> Result(TorControlEvent.ConfChanged(payload))
        payload.startsWith("SIGNAL ") ->
            Result(TorControlEvent.SignalReceived(payload.substringAfter("SIGNAL ").trim()))
        payload.startsWith("BUILDTIMEOUT_SET ") ->
            Result(TorControlEvent.BuildTimeoutSet(payload))
        payload.startsWith("TRANSPORT_LAUNCHED ") || payload.startsWith("PT_") ->
            Result(TorControlEvent.TransportLaunched(payload))
        payload.startsWith("NOTICE ") ||
            payload.startsWith("WARN ") ||
            payload.startsWith("ERR ") -> {
            val sev = payload.substringBefore(' ')
            Result(TorControlEvent.Notice(sev, payload))
        }
        else -> Result()
    }

    /**
     * STATUS_CLIENT (severity action [args], audit #12): BOOTSTRAP keeps
     * its typed event + status patch (warning folded into the summary
     * so the UI surface shows Tor's hint); the readiness actions patch
     * status and also surface as Notice; dangerous/socks warnings and
     * any future unknown action surface as Notice instead of being
     * dropped wholesale (spec: controllers MUST tolerate unrecognized
     * actions — surfacing preserves visibility).
     */
    private fun parseStatusClient(payload: String): Result {
        val action = statusAction(payload)
        return when (action) {
            "BOOTSTRAP" -> {
                val boot = parseBootstrapEvent(payload)
                if (boot == null) {
                    Result()
                } else {
                    Result(
                        event = boot,
                        statusPatch = {
                            it.copy(
                                bootstrapProgress = boot.progress,
                                bootstrapTag = boot.tag,
                                // Audit #12: do not drop WARNING= — fold
                                // Tor's human hint into the summary the
                                // UI displays during bootstrap problems.
                                bootstrapSummary = withWarning(boot),
                            )
                        },
                    )
                }
            }
            "CIRCUIT_ESTABLISHED" -> Result(
                event = TorControlEvent.Notice(statusSeverity(payload), payload),
                statusPatch = { it.copy(circuitEstablished = true) },
            )
            "CIRCUIT_NOT_ESTABLISHED" -> Result(
                event = TorControlEvent.Notice(statusSeverity(payload), payload),
                statusPatch = { it.copy(circuitEstablished = false) },
            )
            "ENOUGH_DIR_INFO" -> Result(
                event = TorControlEvent.Notice(statusSeverity(payload), payload),
                statusPatch = { it.copy(enoughDirInfo = true) },
            )
            "NOT_ENOUGH_DIR_INFO" -> Result(
                event = TorControlEvent.Notice(statusSeverity(payload), payload),
                statusPatch = { it.copy(enoughDirInfo = false) },
            )
            else -> Result(TorControlEvent.Notice(statusSeverity(payload), payload))
        }
    }

    /** STATUS_GENERAL (CLOCK_JUMPED, DIR_ALL_UNREACHABLE, …): surface as Notice (audit #12). */
    private fun parseStatus(payload: String): Result =
        Result(TorControlEvent.Notice(statusSeverity(payload), payload))

    /** Action token of a STATUS_* payload: `STATUS_CLIENT <sev> <action> …`. */
    private fun statusAction(payload: String): String =
        payload.substringAfter(' ').substringAfter(' ').substringBefore(' ')

    /** Spec severity word (NOTICE/WARN/ERR), normalized for Notice consumers. */
    private fun statusSeverity(payload: String): String =
        when (payload.substringAfter(' ').substringBefore(' ')) {
            "WARN" -> "WARN"
            "ERR" -> "ERR"
            "DEBUG" -> "DEBUG"
            "INFO" -> "INFO"
            else -> "NOTICE"
        }

    private fun withWarning(boot: TorControlEvent.Bootstrap): String {
        val warning = boot.warning?.takeIf { it.isNotBlank() } ?: return boot.summary
        return if (boot.summary.isBlank()) {
            "Warning: $warning"
        } else {
            "${boot.summary} Warning: $warning"
        }
    }

    private fun parseCirc(payload: String): Result {
        val parts = TorStatusListParser.tokenize(payload.removePrefix("CIRC_MINOR ").removePrefix("CIRC "))
        if (parts.size < 2) return Result()
        val id = parts[0]
        val st = parts[1]
        val reason = TorStatusListParser.kv(parts, "REASON")
        val path = parts.getOrNull(2)?.takeIf { !it.contains('=') }.orEmpty()
        val event = TorControlEvent.Circuit(
            id = id,
            status = st,
            path = path,
            reason = reason,
            purpose = TorStatusListParser.kv(parts, "PURPOSE"),
            socksUsername = TorStatusListParser.kvQuoted(parts, "SOCKS_USERNAME"),
            socksPassword = TorStatusListParser.kvQuoted(parts, "SOCKS_PASSWORD"),
        )
        return Result(
            event = event,
            statusPatch = { status ->
                if (st == "FAILED" || st == "CLOSED") {
                    val signal = if (st == "FAILED") {
                        StabilityClassifier.forCircReason(reason)
                    } else {
                        null
                    }
                    // Audit #10: meaningful signals bump stabilitySeq (the
                    // consumer's edge trigger); CLOSED/NONE preserve the
                    // previous signal + seq untouched.
                    status.copy(
                        failedCircuitsRecent = status.failedCircuitsRecent + 1,
                        lastCircEvent = "$st $id ${reason.orEmpty()}".trim(),
                    ).applyStabilitySignal(signal)
                } else {
                    status.copy(lastCircEvent = "$st $id")
                }
            },
        )
    }

    private fun parseStream(payload: String): Result {
        val parts = TorStatusListParser.tokenize(payload.removePrefix("STREAM "))
        if (parts.size < 4) return Result()
        val id = parts[0]
        val st = parts[1]
        val circ = parts[2]
        val target = parts[3]
        val reason = TorStatusListParser.kv(parts, "REASON")
        val event = TorControlEvent.Stream(
            id = id,
            status = st,
            circuitId = circ,
            target = target,
            reason = reason,
            socksUsername = TorStatusListParser.kvQuoted(parts, "SOCKS_USERNAME"),
            socksPassword = TorStatusListParser.kvQuoted(parts, "SOCKS_PASSWORD"),
            clientProtocol = TorStatusListParser.kv(parts, "CLIENT_PROTOCOL"),
            purpose = TorStatusListParser.kv(parts, "PURPOSE"),
            sourceAddr = TorStatusListParser.kv(parts, "SOURCE_ADDR"),
        )
        return Result(
            event = event,
            statusPatch = { status ->
                if (st == "FAILED" || st == "CLOSED") {
                    val signal = if (st == "FAILED") {
                        StabilityClassifier.forStreamReason(reason)
                    } else {
                        null
                    }
                    status.copy(
                        failedStreamsRecent = status.failedStreamsRecent + 1,
                        lastStreamEvent = "$st $target",
                    ).applyStabilitySignal(signal)
                } else {
                    status.copy(lastStreamEvent = "$st $target")
                }
            },
        )
    }

    private fun parseOrConn(payload: String): Result {
        val parts = payload.split(' ')
        if (parts.size < 3) return Result()
        val target = parts[1]
        val st = parts[2]
        val reason = parts.firstOrNull { it.startsWith("REASON=") }?.substringAfter('=')
        return Result(
            event = TorControlEvent.OrConn(target, st, reason),
            statusPatch = { status ->
                if (st == "CONNECTED") {
                    // Audit #10: do NOT clear the stability fields here.
                    // ORCONN CONNECTED commonly lands moments after a
                    // STREAM/CIRC failure signal, and the consumer is
                    // poll-based (2s tick reading a conflatable
                    // StateFlow) — clearing could erase a pending
                    // SOFT/HARD hint before it is ever observed. The
                    // fields are "last signal" state; stabilitySeq (not
                    // field clearing) is the consumer's edge trigger,
                    // so retaining them cannot re-fire a recovery.
                    status.copy(orConnCount = status.orConnCount + 1)
                } else {
                    val signal = StabilityClassifier.forOrConnReason(reason)
                    status.applyStabilitySignal(signal)
                }
            },
        )
    }

    private fun meaningfulAction(signal: StabilitySignal): String =
        if (signal.action == StabilityAction.NONE) "" else signal.action.name

    /**
     * Records a NEW stability signal (audit #10): sets action/code and
     * bumps [TorControlStatus.stabilitySeq] so poll-based consumers can
     * edge-trigger on sequence change. Null/NONE signals preserve the
     * previous signal and sequence untouched (no spurious re-trigger).
     */
    private fun TorControlStatus.applyStabilitySignal(signal: StabilitySignal?): TorControlStatus {
        if (signal == null || signal.action == StabilityAction.NONE) return this
        return copy(
            lastStabilityAction = meaningfulAction(signal),
            lastStabilityCode = signal.code,
            stabilitySeq = stabilitySeq + 1,
        )
    }
}
