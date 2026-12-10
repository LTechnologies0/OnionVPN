package ltechnologies.onionphone.onionvpn.core.tor.control

import ltechnologies.onionphone.onionvpn.core.tor.control.model.TorControlEvent

/**
 * Formats [TorControlEvent] for log buffers / UI (no I/O).
 *
 * Imported by [ltechnologies.onionphone.onionvpn.OnionVpnApplication] when collecting
 * [TorControlClient.events]. Prefer skipping [TorControlEvent.Bandwidth] at the sink.
 */
object TorControlEventFormatter {
    /** One-line CTRL … representation of [event] (fingerprints truncated for OPSEC). */
    fun format(event: TorControlEvent): String = redactTorFingerprints(
        when (event) {
            is TorControlEvent.Bootstrap ->
                // Audit #12: surface WARNING/REASON/RECOMMENDATION too —
                // they were parsed (or not) and then dropped here.
                buildString {
                    append("CTRL BOOTSTRAP ${event.progress}% ${event.tag} ${event.summary}")
                    event.warning?.let { append(" warning=").append(it) }
                    event.reason?.let { append(" reason=").append(it) }
                    event.recommendation?.let { append(" recommendation=").append(it) }
                }
            is TorControlEvent.Circuit ->
                "CTRL CIRC ${event.status} ${event.id} ${event.path} ${event.reason.orEmpty()}".trim()
            is TorControlEvent.Stream ->
                "CTRL STREAM ${event.status} ${event.target} circ=${event.circuitId}"
            is TorControlEvent.OrConn ->
                "CTRL ORCONN ${event.status} [target redacted]"
            is TorControlEvent.AddrMap ->
                "CTRL ADDRMAP [redacted]"
            is TorControlEvent.Bandwidth ->
                "CTRL BW r=${event.read} w=${event.written}"
            is TorControlEvent.Notice ->
                "CTRL ${event.severity} ${event.line}"
            is TorControlEvent.Guard ->
                "CTRL ${event.line}"
            is TorControlEvent.ConfChanged ->
                "CTRL ${event.line}"
            is TorControlEvent.SignalReceived ->
                "CTRL SIGNAL ${event.name}"
            is TorControlEvent.BuildTimeoutSet ->
                "CTRL ${event.line}"
            is TorControlEvent.TransportLaunched ->
                "CTRL ${event.line}"
        },
    )

    /** Truncate `$HEX40` / long hex blobs so log buffers do not dump full relay identities. */
    fun redactTorFingerprints(raw: String): String =
        raw.replace(Regex("""\$?[0-9A-Fa-f]{40}""")) { m ->
            val s = m.value.removePrefix("$")
            "$${s.take(8)}…"
        }
}
