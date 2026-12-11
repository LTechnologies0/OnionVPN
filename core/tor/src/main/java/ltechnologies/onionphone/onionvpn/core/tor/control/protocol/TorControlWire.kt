package ltechnologies.onionphone.onionvpn.core.tor.control.protocol

import java.io.ByteArrayOutputStream
import java.io.IOException
import ltechnologies.onionphone.onionvpn.core.model.TorNetPolicy

/**
 * Control-spec wire helpers: QuotedString escaping and argument validation
 * so callers cannot inject CRLF / extra keywords into the command channel.
 *
 * @see <a href="https://spec.torproject.org/control-spec/message-format.html">message-format</a>
 */
internal object TorControlWire {
    private val ID_RE = Regex("^[A-Za-z0-9]{1,16}$")
    private val FINGERPRINT_RE = Regex("^[A-Fa-f0-9]{40}$")

    // Control audit #6: allowlists for caller-supplied tokens joined into
    // the wire. Each pattern excludes whitespace, quotes, controls, and
    // non-ASCII, so a value can never terminate its command line or inject
    // a second keyword/command. Length caps keep keys/signals sane.
    private val SIGNAL_RE = Regex("^[A-Z][A-Z0-9_]{0,31}$")
    private val GETINFO_KEY_RE = Regex("^[A-Za-z0-9][A-Za-z0-9/_:.\\-$~%]{0,254}$")
    private val GETCONF_KEY_RE = Regex("^[A-Za-z_][A-Za-z0-9_]{0,127}$")

    /**
     * Escapes a value for SETCONF `key="…"` (QuotedString: backslash and quote).
     *
     * Control audit #6: CR/LF, other C0/DEL controls, and non-ASCII are
     * REJECTED rather than emitted. Tor parses line-first, so a raw newline
     * inside quotes would still terminate the command and inject the next
     * line as a second command; the US-ASCII wire would silently mangle
     * bytes >127. Fail closed instead.
     */
    fun quotedString(value: String): String {
        val escaped = buildString(value.length + 8) {
            for (ch in value) {
                when (ch) {
                    '\\' -> append("\\\\")
                    '"' -> append("\\\"")
                    else -> {
                        if (ch.code < 0x20 || ch.code > 0x7E) {
                            throw IOException("invalid SETCONF value (control/non-ASCII character)")
                        }
                        append(ch)
                    }
                }
            }
        }
        return "\"$escaped\""
    }

    /**
     * Decodes QuotedString CONTENT (audit #15) — the raw characters between
     * the surrounding quotes, with backslash escapes intact.
     *
     * Per control-spec §2.2, Tor escapes `"` and `\` with a backslash and
     * emits other non-printable/non-ASCII bytes as octal `\ooo`. Decoding is
     * byte-wise (octal yields raw bytes; the result is then UTF-8 decoded
     * with replacement, so a multi-byte UTF-8 sequence carried as octals
     * reassembles correctly). `\n`/`\t`/`\r` are tolerated conventionally;
     * an unknown escape `\x` decodes to `x` itself (Tor never emits these —
     * tolerance here only affects visibility of garbage, never framing,
     * because tokenizers scan escapes BEFORE decoding).
     */
    fun decodeQuotedContent(content: String): String {
        if (!content.contains('\\')) return content
        val bytes = ByteArrayOutputStream(content.length)
        var i = 0
        fun writeChar(ch: Char) {
            if (ch.code < 0x80) {
                bytes.write(ch.code)
            } else {
                bytes.write(ch.toString().toByteArray(Charsets.UTF_8))
            }
        }
        while (i < content.length) {
            val ch = content[i]
            if (ch != '\\' || i + 1 >= content.length) {
                writeChar(ch)
                i++
                continue
            }
            when (val esc = content[i + 1]) {
                '"', '\\' -> {
                    bytes.write(esc.code)
                    i += 2
                }
                'n' -> {
                    bytes.write('\n'.code)
                    i += 2
                }
                't' -> {
                    bytes.write('\t'.code)
                    i += 2
                }
                'r' -> {
                    bytes.write('\r'.code)
                    i += 2
                }
                in '0'..'7' -> {
                    var value = 0
                    var j = i + 1
                    var digits = 0
                    while (j < content.length && digits < 3 && content[j] in '0'..'7') {
                        value = value * 8 + (content[j] - '0')
                        j++
                        digits++
                    }
                    bytes.write(value)
                    i = j
                }
                else -> {
                    writeChar(esc)
                    i += 2
                }
            }
        }
        return bytes.toString("UTF-8")
    }

    /**
     * Strips one pair of surrounding quotes (when present) and decodes the
     * QuotedString content; unquoted values pass through unchanged (audit #15).
     * Replaces the old `trim('"')` which neither honored escapes nor
     * required balanced quotes.
     */
    fun stripAndDecodeQuoted(value: String): String {
        val v = value.trim()
        return if (v.length >= 2 && v.first() == '"' && v.last() == '"') {
            decodeQuotedContent(v.substring(1, v.lastIndex))
        } else {
            v
        }
    }

    /** SIGNAL names are uppercase keywords (control-spec §3.7, catalog wires). */
    fun requireSignalName(name: String): String {
        val v = name.trim()
        if (!SIGNAL_RE.matches(v)) {
            throw IOException("invalid SIGNAL name")
        }
        return v
    }

    /**
     * GETINFO keys: `version`, `status/bootstrap-phase`,
     * `ip-to-country/<ip>`, `ns/id/<fingerprint>`, … — slash-separated
     * ASCII tokens with no whitespace/quotes (audit #6).
     */
    fun requireGetInfoKey(key: String): String {
        val v = key.trim()
        if (!GETINFO_KEY_RE.matches(v)) {
            throw IOException("invalid GETINFO key")
        }
        return v
    }

    /** GETCONF keys are torrc option names: identifier-shaped ASCII (audit #6). */
    fun requireGetConfKey(key: String): String {
        val v = key.trim()
        if (!GETCONF_KEY_RE.matches(v)) {
            throw IOException("invalid GETCONF key")
        }
        return v
    }

    /**
     * True for a spec 552 "unrecognized keyword/name" error reply — the
     * ONLY connect-pipeline failure that is safe to swallow for optional
     * USEFEATURE/SETEVENTS additions (audit #8). Transport failures
     * (timeout/interrupt/disconnect/cap) surface as different IOException
     * messages and must propagate. Tor leaves the SETEVENTS mask
     * unchanged on a 552, so incremental optional subscription stays
     * correct when one is skipped.
     */
    fun isUnrecognizedKeywordError(error: Throwable?): Boolean =
        error?.message?.startsWith("552") == true

    /**
     * True for a Tor-reached 552 on SIGNAL NEWNYM — Tor's own rate-limit
     * reply (audit circuit M6). Unlike local failures (limiter gate,
     * control-down, timeout), a 552 means Tor SAW the command and
     * consumed its rate window, so the attempt must stamp the limiter.
     * Transport surfaces the raw reply line as the IOException message,
     * hence the startsWith check (same shape as above).
     */
    fun isNewNymRateLimitedError(error: Throwable?): Boolean =
        error?.message?.startsWith("552") == true

    fun requireCircuitOrStreamId(id: String, label: String = "id"): String {
        val v = id.trim()
        if (!ID_RE.matches(v)) {
            throw IOException("invalid control $label: $id")
        }
        return v
    }

    fun requireFingerprintHex(fingerprint: String): String {
        val fp = fingerprint.removePrefix("$").uppercase()
        if (!FINGERPRINT_RE.matches(fp)) {
            throw IOException("invalid relay fingerprint")
        }
        return fp
    }

    /**
     * Hostnames for RESOLVE — torrified destination shape only (no CRLF injection).
     */
    fun requireHostname(hostname: String): String {
        val h = hostname.trim()
        if (!TorNetPolicy.isValidSocksDestination(h)) {
            throw IOException("invalid hostname for RESOLVE")
        }
        return h
    }
}
