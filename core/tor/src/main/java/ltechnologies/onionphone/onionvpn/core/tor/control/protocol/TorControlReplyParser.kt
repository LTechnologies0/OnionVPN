package ltechnologies.onionphone.onionvpn.core.tor.control.protocol

/**
 * Package `control.protocol` — pure parsers for control replies and 650 events (zero I/O).
 *
 * Imported by: TorControlTransport consumers, TorControlOperations, TorControlClient, unit tests.
 */

/**
 * Extracts GETINFO / GETCONF values from a completed control reply line list.
 *
 * Handles single-line `250-key=value` and multi-line `250+key=` … `.` blocks.
 */
internal object TorControlReplyParser {
    /**
     * @param replyLines full reply including terminal `250 OK` / error
     * @param key GETINFO key (e.g. `circuit-status`)
     */
    fun multilineValue(replyLines: List<String>, key: String): String {
        val prefix = "250-$key="
        val midPrefix = "250+$key="
        replyLines.firstOrNull { it.startsWith(prefix) }?.let {
            return it.removePrefix(prefix)
        }
        val start = replyLines.indexOfFirst { it.startsWith(midPrefix) }
        if (start < 0) {
            // Exact-prefix only (control audit #2): the old contains("$key=")
            // fallback could return a value from a different key's line.
            return ""
        }
        val out = StringBuilder()
        for (i in start + 1 until replyLines.size) {
            val line = replyLines[i]
            // ONLY "." terminates the block (control audit #2): body lines
            // are raw data — a circuit/stream entry "250 EXTENDED …" must
            // not truncate the body (the old `startsWith("250 ")` break
            // discarded ID 250 and everything after it).
            if (line == ".") break
            // CmdData dot-stuffing: a wire line "..foo" is the value ".foo".
            out.appendLine(if (line.startsWith(".")) line.substring(1) else line)
        }
        return out.toString().trimEnd()
    }

    /**
     * True for a control-spec terminal reply line (`250 ` / `251 ` / `4xx ` / `5xx `).
     *
     * Must not match GETINFO data-body lines such as `517 EXTENDED …` (circuit id 517) —
     * those are only safe when the transport ignores terminals inside a `250+` … `.` block.
     */
    fun isTerminalReplyLine(line: String): Boolean {
        if (line.startsWith("250 ") || line.startsWith("251 ")) return true
        return isErrorReplyLine(line)
    }

    /** True for a 3-digit `4xx`/`5xx` status line (space after the code). */
    fun isErrorReplyLine(line: String): Boolean {
        if (line.length < 4 || line[3] != ' ') return false
        val c0 = line[0]
        if (c0 != '4' && c0 != '5') return false
        return line[1].isDigit() && line[2].isDigit()
    }

    /** Start of a `250+key=` multi-line value block. */
    fun isMultilineDataStart(line: String): Boolean =
        line.length >= 4 &&
            line[0] == '2' &&
            line[1] == '5' &&
            line[2] == '0' &&
            line[3] == '+'

    /**
     * The 3-digit status code of a reply line (`552-…`, `250+…`, `250 …`),
     * or null when the line has no `NNN[ -+]` shape (audit #16).
     */
    fun statusCodeOf(line: String): String? {
        if (line.length < 4) return null
        if (!line[0].isDigit() || !line[1].isDigit() || !line[2].isDigit()) return null
        return when (line[3]) {
            ' ', '-', '+' -> line.substring(0, 3)
            else -> null
        }
    }

    /**
     * First line whose status code differs from the terminal line's
     * (audit #16), or null when the reply is status-uniform.
     *
     * Spec §2.1.2: "multiple lines in a single reply … are guaranteed to
     * share the same status code." A mixed reply (e.g. a `552-` mid-line
     * for one GETINFO key followed by `250 OK`) MUST fail as a whole —
     * the old terminal-only check silently dropped the error mid-line
     * and reported success with partial data. Data-block body lines
     * (`250+…` … `.`) are skipped: they are payload, not status lines.
     *
     * [lines] must be the complete reply INCLUDING the terminal line
     * (expected code = terminal line's code).
     */
    fun firstInconsistentReplyLine(lines: List<String>): String? {
        val terminal = lines.lastOrNull() ?: return null
        val expected = statusCodeOf(terminal) ?: return null
        var inData = false
        for (line in lines) {
            if (inData) {
                if (line == ".") inData = false
                continue
            }
            val code = statusCodeOf(line) ?: continue
            if (code != expected) return line
            if (line[3] == '+') inData = true
        }
        return null
    }
}
