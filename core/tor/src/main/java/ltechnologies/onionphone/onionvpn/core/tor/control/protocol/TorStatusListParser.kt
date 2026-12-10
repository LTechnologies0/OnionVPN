package ltechnologies.onionphone.onionvpn.core.tor.control.protocol

import ltechnologies.onionphone.onionvpn.core.tor.control.model.TorCircuitInfo
import ltechnologies.onionphone.onionvpn.core.tor.control.model.TorStreamInfo

/**
 * Parses GETINFO circuit-status / stream-status multiline bodies (control-spec).
 */
object TorStatusListParser {

    fun parseCircuitStatus(body: String): List<TorCircuitInfo> =
        body.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .mapNotNull { parseCircuitLine(it) }
            .toList()

    fun parseStreamStatus(body: String): List<TorStreamInfo> =
        body.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .mapNotNull { parseStreamLine(it) }
            .toList()

    fun parseCircuitLine(line: String): TorCircuitInfo? {
        val parts = tokenize(line)
        if (parts.size < 2) return null
        val id = parts[0]
        val status = parts[1]
        val path = parts.getOrNull(2)?.takeIf { !it.contains('=') }.orEmpty()
        return TorCircuitInfo(
            id = id,
            status = status,
            path = path,
            purpose = kv(parts, "PURPOSE").orEmpty(),
            buildFlags = kv(parts, "BUILD_FLAGS").orEmpty(),
            socksUsername = kvQuoted(parts, "SOCKS_USERNAME"),
            socksPassword = kvQuoted(parts, "SOCKS_PASSWORD"),
            timeCreated = kv(parts, "TIME_CREATED"),
            hsState = kv(parts, "HS_STATE"),
            reason = kv(parts, "REASON"),
        )
    }

    fun parseStreamLine(line: String): TorStreamInfo? {
        val parts = tokenize(line)
        if (parts.size < 4) return null
        return TorStreamInfo(
            id = parts[0],
            status = parts[1],
            circuitId = parts[2],
            target = parts[3],
            sourceAddr = kv(parts, "SOURCE_ADDR"),
            purpose = kv(parts, "PURPOSE"),
            socksUsername = kvQuoted(parts, "SOCKS_USERNAME"),
            socksPassword = kvQuoted(parts, "SOCKS_PASSWORD"),
            clientProtocol = kv(parts, "CLIENT_PROTOCOL"),
            reason = kv(parts, "REASON"),
        )
    }

    /**
     * (index just past the closing quote, closed?) for a quoted region
     * starting at [contentStart] (the char after the opening quote);
     * unterminated regions run to line end with closed=false. Backslash
     * escapes are honored (audit #15): `\"` does NOT close the string —
     * the old scan stopped at the first `"`, truncating values containing
     * escaped quotes and spilling their remainder into bogus tokens.
     */
    private fun scanQuotedEnd(line: String, contentStart: Int): Pair<Int, Boolean> {
        var i = contentStart
        while (i < line.length) {
            when (line[i]) {
                '\\' -> i += 2
                '"' -> return (i + 1) to true
                else -> i++
            }
        }
        return line.length to false
    }

    /**
     * Split on spaces but keep KEY="quoted value" as one token.
     *
     * Token contract (audit #15): KEY="…" tokens retain their raw quoted
     * form (escapes intact) — [kv] strips+decodes. Standalone "…" tokens
     * are returned DECODED (their only consumers are positional fields
     * like the ADDRMAP expiry, where the decoded text is wanted).
     */
    fun tokenize(line: String): List<String> {
        val out = ArrayList<String>()
        var i = 0
        while (i < line.length) {
            while (i < line.length && line[i].isWhitespace()) i++
            if (i >= line.length) break
            if (line[i] == '"') {
                val contentStart = i + 1
                val (end, closed) = scanQuotedEnd(line, contentStart)
                val contentEnd = if (closed) end - 1 else end
                out.add(TorControlWire.decodeQuotedContent(line.substring(contentStart, contentEnd)))
                i = end
                continue
            }
            val start = i
            while (i < line.length && !line[i].isWhitespace()) {
                if (line[i] == '=' && i + 1 < line.length && line[i + 1] == '"') {
                    // KEY="value" — token ends at the (escape-aware) closing quote.
                    i = scanQuotedEnd(line, i + 2).first
                    break
                }
                i++
            }
            out.add(line.substring(start, i))
        }
        return out
    }

    /**
     * Extracts `KEY="…"` from a raw payload (audit #15): escape-aware scan
     * to the closing quote, then CString-decodes the content. Returns null
     * when the key has no quoted form in the payload. Used where regex
     * `KEY="([^"]*)"` truncated at the first escaped quote.
     */
    fun quotedValue(payload: String, key: String): String? {
        val marker = "$key=\""
        val markerIdx = payload.indexOf(marker)
        if (markerIdx < 0) return null
        val contentStart = markerIdx + marker.length
        val (end, closed) = scanQuotedEnd(payload, contentStart)
        val contentEnd = if (closed) end - 1 else end
        return TorControlWire.decodeQuotedContent(payload.substring(contentStart, contentEnd))
    }

    fun kv(parts: List<String>, key: String): String? =
        parts.firstOrNull { it.startsWith("$key=") }
            ?.substringAfter('=')
            ?.let { TorControlWire.stripAndDecodeQuoted(it) }

    fun kvQuoted(parts: List<String>, key: String): String? = kv(parts, key)
}
