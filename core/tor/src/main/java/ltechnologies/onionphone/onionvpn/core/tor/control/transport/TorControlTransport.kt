package ltechnologies.onionphone.onionvpn.core.tor.control.transport

import android.net.LocalSocket
import android.net.LocalSocketAddress
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.File
import java.io.IOException
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import ltechnologies.onionphone.onionvpn.core.tor.control.protocol.TorControlReplyParser
import timber.log.Timber

/**
 * Package `control.transport` — LocalSocket byte pipe for Tor ControlSocket.
 *
 * Imported only by [ltechnologies.onionphone.onionvpn.core.tor.control.TorControlClient].
 * Demultiplexes sync replies vs async `650` lines; no protocol parsing.
 */

/**
 * Low-level control channel: open filesystem Unix socket, send CRLF commands, await replies.
 *
 * @param onAsyncPayload invoked on the reader thread with text after `650 `/`650-`
 * @param onReaderEnded invoked when the reader stops (marks channel dead)
 */
internal class TorControlTransport(
    private val onAsyncPayload: (String) -> Unit,
    private val onReaderEnded: () -> Unit,
) {
    private val commandLock = Any()
    @Volatile private var socket: LocalSocket? = null
    @Volatile private var reader: BufferedReader? = null
    @Volatile private var writer: BufferedWriter? = null
    @Volatile private var readerThread: Thread? = null
    private val running = AtomicBoolean(false)

    /**
     * Session generation (control audit #4): bumped on every teardown. A
     * reader thread may only mutate shared transport state (running flag,
     * pending-reply failure, ended callback) while its captured generation
     * is still current — a stale reader waking after reopen must not kill
     * the new connection's in-flight command.
     */
    private val generation = java.util.concurrent.atomic.AtomicLong(0L)

    private val replyLock = Any()
    private var replyBuffer: MutableList<String>? = null
    private var replyLatch: CountDownLatch? = null
    private var replyError: IOException? = null
    /** Inside a `250+…` / `.` data block — body lines must not be treated as `5xx` terminals. */
    private var inMultilineData: Boolean = false

    /** True while the reader loop is expected to run. */
    val isOpen: Boolean get() = running.get()

    /**
     * Connects to [controlSocketPath] (FILESYSTEM namespace) and starts the reader thread.
     * Does **not** authenticate — that is the client's sequential step.
     */
    fun open(controlSocketPath: File) {
        closeQuietly()
        if (!controlSocketPath.exists()) {
            throw IOException("Control socket missing: ${controlSocketPath.absolutePath}")
        }
        val sock = LocalSocket()
        try {
            sock.connect(
                LocalSocketAddress(
                    controlSocketPath.absolutePath,
                    LocalSocketAddress.Namespace.FILESYSTEM,
                ),
            )
            socket = sock
            // Audit #6: strict US-ASCII both ways (CodingErrorAction.REPORT).
            // The default REPLACE action silently turned bytes >127 into
            // '?'/U+FFFD, mangling commands/replies instead of failing.
            val decoder = StandardCharsets.US_ASCII.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            val encoder = StandardCharsets.US_ASCII.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            reader = BufferedReader(InputStreamReader(sock.inputStream, decoder))
            writer = BufferedWriter(OutputStreamWriter(sock.outputStream, encoder))
            running.set(true)
            startReader()
        } catch (e: Exception) {
            // Connect/stream setup failed before the transport owned the
            // socket — close it here; assigning fields first could also
            // leave a half-open transport that only the next open() cleans.
            runCatching { sock.close() }
            socket = null
            reader = null
            writer = null
            running.set(false)
            throw e
        }
    }

    /**
     * Sends one control command and waits for a terminal reply line (`250 `/`251 `/`5xx `).
     *
     * @throws IOException on timeout, disconnect, or `5xx` reply
     */
    fun command(cmd: String): List<String> {
        // Audit #6 choke point: every command is a single ASCII line. Any
        // CR/LF/NUL/control/non-ASCII (e.g. an unvalidated caller string
        // interpolated by an ops façade) is rejected BEFORE the reply
        // buffer is installed or anything reaches the wire — a newline
        // would otherwise inject a second command whose reply desyncs
        // the framing of the next caller.
        requireSafeCommandLine(cmd)
        synchronized(commandLock) {
            if (!running.get()) throw IOException("Tor control not connected")
            val w = writer ?: throw IOException("no writer")
            val latch = CountDownLatch(1)
            synchronized(replyLock) {
                replyBuffer = mutableListOf()
                replyError = null
                replyLatch = latch
                inMultilineData = false
            }
            try {
                w.write(cmd)
                w.write("\r\n")
                w.flush()
            } catch (e: Exception) {
                // Partial/failed write leaves framing unknown — tear down
                // instead of letting the next command reuse a desynced stream.
                closeQuietly()
                throw e
            }
            val completed = try {
                latch.await(30, TimeUnit.SECONDS)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                closeQuietly()
                // Keyword only (audit #7): the full line may carry a
                // credential (AUTHENTICATE <cookie>) that callers log.
                throw IOException("control command interrupted: ${commandKeywordForLog(cmd)}", e)
            }
            if (!completed) {
                // The late reply is still coming. Abandoning it here while
                // keeping the socket would let its lines be consumed as the
                // NEXT command's reply (framing desync). Tear the stream
                // down instead; callers reconnect via
                // ensureClassicControlConnected (isConnected=false now).
                closeQuietly()
                throw IOException("control command timeout: ${commandKeywordForLog(cmd)}")
            }
            synchronized(replyLock) {
                replyError?.let { throw it }
                val lines = replyBuffer?.toList() ?: emptyList()
                replyBuffer = null
                return lines
            }
        }
    }

    /** Tears down socket/reader; fails any in-flight command. */
    fun closeQuietly() {
        // Invalidate the current reader generation FIRST (control audit
        // #4): the old thread's finally must not touch the next session.
        generation.incrementAndGet()
        running.set(false)
        failPending(IOException("control disconnected"))
        closeStreams()
        val t = readerThread
        readerThread = null
        if (t != null && t !== Thread.currentThread()) {
            t.interrupt()
            // Bounded join (audit #4): reopen must not start a new reader
            // while the old one can still wake and compete for the new
            // socket's lines. Streams are already closed, so the join
            // returns promptly in practice.
            runCatching { t.join(READER_JOIN_TIMEOUT_MS) }
        }
    }

    /** Closes writer/reader/socket and clears fields. Caller handles pending-reply state. */
    private fun closeStreams() {
        runCatching { writer?.close() }
        runCatching { reader?.close() }
        runCatching { socket?.close() }
        writer = null
        reader = null
        socket = null
    }

    private fun failPending(error: IOException) {
        synchronized(replyLock) {
            replyError = error
            replyLatch?.countDown()
            replyLatch = null
            replyBuffer = null
            inMultilineData = false
        }
    }

    private fun startReader() {
        // Capture this session's reader + generation (control audit #4):
        // the loop must never re-read the `reader` FIELD (a stale thread
        // would silently switch to the new socket and compete with the
        // new reader for its lines).
        val localReader = reader ?: return
        val gen = generation.get()
        readerThread = Thread({
            // AsyncReply grouping state (control audit #5) — reader-owned.
            val assembler = AsyncReplyAssembler()
            try {
                while (running.get() && generation.get() == gen) {
                    // Audit #19: bounded line read — BufferedReader.readLine()
                    // accumulated without limit, so one unterminated line
                    // from a wedged/buggy peer could OOM the app (the
                    // 8192-line reply cap never engaged: it counts lines,
                    // not bytes). Overflow throws -> reader teardown below
                    // (framing is unknowable past an overlong line).
                    val line = readLineBounded(localReader, MAX_CONTROL_LINE_CHARS) ?: break
                    // Async demux (control audits #1/#5): a `650`-prefixed
                    // line INSIDE a sync `250+…` data block is body data
                    // (circuit/stream ID 650), never an async reply — the
                    // flag is consulted first. Outside sync data, the
                    // assembler groups 650-/650+/end lines into ONE payload
                    // (or reports the line unconsumed for sync handling).
                    val inData = synchronized(replyLock) { inMultilineData }
                    if (!inData) {
                        val payload = assembler.accept(line)
                        if (assembler.lastConsumed) {
                            if (payload != null) {
                                // Per-event guard (control audit #4): a
                                // throwing callback drops THIS event only.
                                try {
                                    onAsyncPayload(payload)
                                } catch (cbError: Exception) {
                                    Timber.w(
                                        cbError,
                                        "Tor control async callback failed (%s) — event dropped",
                                        cbError.javaClass.simpleName,
                                    )
                                }
                            }
                            continue
                        }
                    }
                    var capExceeded = false
                    synchronized(replyLock) {
                        val buf = replyBuffer ?: return@synchronized
                        if (buf.size >= MAX_REPLY_LINES) {
                            replyError = IOException("control reply exceeded $MAX_REPLY_LINES lines")
                            replyLatch?.countDown()
                            replyLatch = null
                            replyBuffer = null
                            inMultilineData = false
                            capExceeded = true
                            return@synchronized
                        }
                        if (TorControlReplyParser.isMultilineDataStart(line)) {
                            inMultilineData = true
                        }
                        buf.add(line)
                        if (inMultilineData) {
                            if (line == ".") {
                                inMultilineData = false
                            }
                            // Body lines (e.g. "517 EXTENDED …") are never command terminals.
                            return@synchronized
                        }
                        if (TorControlReplyParser.isTerminalReplyLine(line)) {
                            // Audit #16: a mixed-status reply fails whole.
                            // A deviating mid-line (e.g. 552- for one key)
                            // under a 250 OK terminal is an error carrying
                            // the deviating line; a uniform error terminal
                            // carries itself. Uniform success stays success.
                            val inconsistent =
                                TorControlReplyParser.firstInconsistentReplyLine(buf)
                            replyError = when {
                                inconsistent != null &&
                                    !TorControlReplyParser.isErrorReplyLine(line) ->
                                    IOException(inconsistent)
                                TorControlReplyParser.isErrorReplyLine(line) ->
                                    IOException(line)
                                else -> null
                            }
                            replyLatch?.countDown()
                            replyLatch = null
                        }
                    }
                    if (capExceeded) {
                        // Rest of the oversized reply is still streaming:
                        // dropping lines until the next command installs a
                        // buffer would desync framing. Tear the stream down
                        // (reconnect on next use); the waiting command was
                        // already failed with the cap error above. Done
                        // outside replyLock so closeStreams can't race it.
                        // Stale generation (audit #4): never close the NEW
                        // session's streams — just exit this loop.
                        if (generation.get() == gen) {
                            Timber.w("Tor control reply exceeded cap — tearing down stream")
                            running.set(false)
                            closeStreams()
                        }
                        break
                    }
                }
            } catch (error: Exception) {
                if (running.get() && generation.get() == gen) {
                    Timber.w(error, "Tor control reader stopped")
                    runCatching {
                        onAsyncPayload("NOTICE ERR control reader: ${error.javaClass.simpleName}: ${error.message}")
                    }
                }
            } finally {
                // Generation guard (audit #4): a stale reader must not
                // clear `running`, fire onReaderEnded, or fail the NEW
                // session's pending command after a reopen.
                if (generation.get() == gen) {
                    running.set(false)
                    onReaderEnded()
                    failPending(IOException("control reader ended"))
                }
            }
        }, "tor-control-reader").apply {
            isDaemon = true
            start()
        }
    }

    companion object {
        /** Cap multiline GETINFO bodies so a hostile/buggy Tor cannot OOM the app. */
        private const val MAX_REPLY_LINES = 8_192

        /**
         * Per-line length cap in chars (audit #19). The spec imposes no
         * line limit, but every line this client consumes is orders of
         * magnitude shorter (circuit-status lines ~1KB worst case); 256KiB
         * leaves huge headroom while bounding single-line memory. The wire
         * is strict US-ASCII (#6), so chars ≈ bytes.
         */
        internal const val MAX_CONTROL_LINE_CHARS = 256 * 1024

        /**
         * Bounded CRLF/LF line read (audit #19): mirrors
         * [java.io.BufferedReader.readLine] termination (strips a trailing
         * CR; partial line at EOF returned; null only at clean EOF) but
         * throws [IOException] when the line exceeds [maxChars] instead of
         * accumulating unboundedly.
         */
        internal fun readLineBounded(source: java.io.Reader, maxChars: Int): String? {
            val sb = StringBuilder(minOf(maxChars, 8_192))
            while (true) {
                val c = source.read()
                if (c < 0) {
                    if (sb.isEmpty()) return null
                    break
                }
                if (c == '\n'.code) break
                sb.append(c.toChar())
                if (sb.length > maxChars) {
                    throw IOException("control line exceeded $maxChars chars")
                }
            }
            if (sb.isNotEmpty() && sb[sb.lastIndex] == '\r') {
                sb.setLength(sb.lastIndex)
            }
            return sb.toString()
        }

        /** Bounded join for the old reader on teardown (audit #4). */
        private const val READER_JOIN_TIMEOUT_MS = 2_000L

        /**
         * Single-line ASCII gate for every outbound command (audit #6).
         * Returns [cmd] unchanged when safe; throws [IOException] (without
         * echoing the command, which may carry credentials) otherwise.
         * Printable ASCII plus space is the whole legitimate alphabet of
         * the commands this client sends — quoted values are pre-validated
         * by `TorControlWire.quotedString`.
         */
        /**
         * Letter-only leading keyword for exception/log messages (audit
         * #7). Safe on ANY input (including unvalidated raw commands):
         * stops at the first non-letter, so neither arguments (cookie
         * hex, passwords, bridge certs) nor CR/LF log-forging can leak.
         */
        internal fun commandKeywordForLog(cmd: String): String {
            val keyword = cmd.takeWhile { it in 'A'..'Z' || it in 'a'..'z' }.take(32)
            return keyword.ifEmpty { "?" }
        }

        internal fun requireSafeCommandLine(cmd: String): String {
            if (cmd.isBlank()) {
                throw IOException("empty control command")
            }
            for (ch in cmd) {
                if (ch.code < 0x20 || ch.code > 0x7E) {
                    throw IOException("control command contains CR/LF/control/non-ASCII character")
                }
            }
            return cmd
        }
    }
}

/**
 * Groups control-spec AsyncReply lines into ONE payload (control audit #5).
 *
 * Spec: `AsyncReply = *(MidReplyLine / DataReply) EndReplyLine` where a mid
 * line is `650-…`, a data reply is `650+KEYWORD` … `.`, and the end line is
 * `650 …`. The old per-line dispatch lost continuation kwargs and let a
 * `650+` NOTICE fall into the sync reply buffer (or vanish), corrupting
 * in-flight GETINFO parsing. Reader-thread-owned; not thread-safe.
 *
 * [accept] returns the payload to dispatch (null = none complete yet), and
 * sets [lastConsumed] false when the line is not async at all (caller then
 * treats it as sync-reply data).
 */
internal class AsyncReplyAssembler {
    private val parts = mutableListOf<String>()
    private var hasParts = false
    private var dataKeyword: String? = null
    private val dataLines = mutableListOf<String>()
    private var awaitingEndLine = false

    var lastConsumed: Boolean = false
        private set

    fun accept(line: String): String? {
        lastConsumed = true
        val keyword = dataKeyword
        if (keyword != null) {
            // Inside a 650+ data block: raw lines until "." terminator.
            if (line == ".") {
                val body = dataLines.joinToString("\n")
                val text = if (body.isEmpty()) keyword else "$keyword $body"
                dataKeyword = null
                dataLines.clear()
                return if (hasParts) {
                    parts.add(text)
                    null
                } else {
                    // Next line is the message's `650 OK` end line — consumed
                    // silently by the awaitingEndLine branch below.
                    awaitingEndLine = true
                    text
                }
            }
            if (dataLines.size < MAX_ASYNC_LINES) {
                // Dot-unstuffing (spec CmdData), same as sync data blocks.
                dataLines.add(if (line.startsWith(".")) line.substring(1) else line)
            }
            return null
        }
        if (awaitingEndLine) {
            awaitingEndLine = false
            if (line.startsWith("650 ")) return null // swallow the end line
            // Malformed (end line missing): fall through and process normally.
        }
        return when {
            line.startsWith("650+") -> {
                dataKeyword = line.substring(4).trim()
                dataLines.clear()
                null
            }
            line.startsWith("650-") -> {
                hasParts = true
                if (parts.size < MAX_ASYNC_LINES) parts.add(line.substring(4))
                null
            }
            line.startsWith("650 ") -> {
                val text = line.substring(4)
                if (hasParts) {
                    parts.add(text)
                    val joined = parts.joinToString(" ")
                    parts.clear()
                    hasParts = false
                    joined
                } else {
                    text
                }
            }
            else -> {
                lastConsumed = false
                null
            }
        }
    }

    companion object {
        private const val MAX_ASYNC_LINES = 8_192
    }
}
