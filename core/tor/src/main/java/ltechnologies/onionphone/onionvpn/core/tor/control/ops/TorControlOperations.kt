package ltechnologies.onionphone.onionvpn.core.tor.control.ops

import java.io.IOException
import ltechnologies.onionphone.onionvpn.core.model.observability.OpTrace
import ltechnologies.onionphone.onionvpn.core.tor.config.TorConfigWriter
import ltechnologies.onionphone.onionvpn.core.tor.control.catalog.TorControlCatalog
import ltechnologies.onionphone.onionvpn.core.tor.control.model.TorCircuitInfo
import ltechnologies.onionphone.onionvpn.core.tor.control.model.TorStreamInfo
import ltechnologies.onionphone.onionvpn.core.tor.control.protocol.TorControlReplyParser
import ltechnologies.onionphone.onionvpn.core.tor.control.protocol.TorControlWire
import ltechnologies.onionphone.onionvpn.core.tor.control.protocol.TorStatusListParser
import ltechnologies.onionphone.onionvpn.core.tor.control.transport.TorControlTransport
import timber.log.Timber

/**
 * Package `control.ops` — high-level control-spec operations over an open transport.
 *
 * Imported by [ltechnologies.onionphone.onionvpn.core.tor.control.TorControlClient] only.
 * Uses [TorControlCatalog] wire names; does not own connection lifecycle.
 */

/**
 * Typed Tor control operations (SIGNAL, GETINFO, SETCONF, RESOLVE, …).
 *
 * @param transport open LocalSocket channel
 * @param refreshInfo callback to re-poll GETINFO health keys into status
 */
internal class TorControlOperations(
    private val transport: TorControlTransport,
    private val refreshInfo: () -> Unit,
) {
    @Volatile
    private var lastNewNymMs: Long = 0L

    fun signal(name: String): Result<Unit> = runCatching {
        // Audit #6: validated before interpolation/logging — an unvalidated
        // name could contain CRLF + a second command.
        val valid = TorControlWire.requireSignalName(name)
        Timber.v("control SIGNAL %s", valid)
        transport.command("SIGNAL $valid")
        Unit
    }.onFailure { Timber.w(it, "SIGNAL failed") }

    fun signal(signal: TorControlCatalog.Signal): Result<Unit> = signal(signal.wire)

    /**
     * SIGNAL NEWNYM only — control-spec already clears the client DNS cache with NEWNYM;
     * a follow-up CLEARDNSCACHE is redundant.
     */
    fun newNym(): Result<Unit> {
        val result = signal(TorControlCatalog.Signal.NEWNYM)
        result
            .onSuccess { OpTrace.info("tor", "NEWNYM ok") }
            .onFailure { OpTrace.warn("tor", "NEWNYM failed: ${it.message}", it) }
        return result
    }

    /**
     * Rate-limited NEWNYM (control-spec: Tor MAY rate-limit; ~10s → 552
     * in practice — audit circuit L1: this comment previously said 551).
     * @return failure with message if called too soon
     */
    fun newNymRateLimited(minIntervalMs: Long = NEWNYM_MIN_INTERVAL_MS): Result<Unit> {
        val now = System.currentTimeMillis()
        val wait = lastNewNymMs + minIntervalMs - now
        if (wait > 0) {
            // Local limiter rejection: Tor never saw a command — do NOT stamp.
            Timber.d("NEWNYM rate-limited waitMs=%d", wait)
            return Result.failure(
                IOException("NEWNYM rate-limited — wait ${((wait + 999) / 1000)}s (Tor ~10s)"),
            )
        }
        return newNym().also { result ->
            // Audit circuit M6: stamp on success AND on a Tor-reached 552
            // (Tor consumed its window either way). Local failures
            // (control-down/timeout) must not stamp — they consumed
            // nothing and would needlessly block a legitimate retry.
            // Wall clock kept deliberately: the stamp is exposed as an
            // epoch-ms cooldown compared against System.currentTimeMillis
            // by the service/UI; converting to nanoTime would break that
            // comparability for no test-pinned benefit.
            if (result.isSuccess ||
                TorControlWire.isNewNymRateLimitedError(result.exceptionOrNull())
            ) {
                lastNewNymMs = System.currentTimeMillis()
            }
        }
    }

    /**
     * Audit circuit M6: earliest epoch-ms the NEXT rate-limited NEWNYM may
     * fire (0 = no window consumed yet). Lets the service fold the ops
     * stamp into its cooldown/gate via max(serviceStamp, opsStamp) so a
     * Tor-552 failure (which never stamps the service stamp) still shows
     * a truthful cooldown.
     */
    fun nextNewNymAllowedMs(minIntervalMs: Long = NEWNYM_MIN_INTERVAL_MS): Long {
        val stamp = lastNewNymMs
        return if (stamp > 0L) stamp + minIntervalMs else 0L
    }

    fun clearDnsCache(): Result<Unit> = signal(TorControlCatalog.Signal.CLEARDNSCACHE)

    fun setActive(): Result<Unit> = signal(TorControlCatalog.Signal.ACTIVE)

    fun setDormant(): Result<Unit> = signal(TorControlCatalog.Signal.DORMANT)

    fun reload(): Result<Unit> = signal(TorControlCatalog.Signal.RELOAD)

    fun heartbeat(): Result<Unit> = signal(TorControlCatalog.Signal.HEARTBEAT)

    fun dropGuards(): Result<Unit> = runCatching {
        transport.command("DROPGUARDS")
        Unit
    }

    fun dropTimeouts(): Result<Unit> = runCatching {
        transport.command("DROPTIMEOUTS")
        Unit
    }

    fun setDisableNetwork(disabled: Boolean): Result<Unit> = runCatching {
        Timber.i("SETCONF DisableNetwork=%s", if (disabled) 1 else 0)
        transport.command("SETCONF DisableNetwork=${if (disabled) 1 else 0}")
        if (!disabled) {
            // Audit #14: SIGNAL ACTIVE wakes Tor after DisableNetwork=0.
            // Its result was discarded — success was reported while Tor
            // could still be dormant. Propagate: callers retry the whole
            // (idempotent) SETCONF+ACTIVE sequence.
            setActive().getOrElse { e ->
                throw IOException("DisableNetwork=0 set but SIGNAL ACTIVE failed", e)
            }
        }
        Unit
    }.onFailure { Timber.w(it, "setDisableNetwork(%s) failed", disabled) }

    /** Live SETCONF for circuit timing (no Tor restart). */
    fun setCircuitTiming(
        maxCircuitDirtinessSec: Int,
        newCircuitPeriodSec: Int,
    ): Result<Unit> = runCatching {
        // Torrc audit #4: shared bounds with torrc writer + UI.
        val dirt = TorConfigWriter.coerceMaxCircuitDirtinessSec(maxCircuitDirtinessSec)
        val period = TorConfigWriter.coerceNewCircuitPeriodSec(newCircuitPeriodSec)
        Timber.i("SETCONF MaxCircuitDirtiness=%d NewCircuitPeriod=%d", dirt, period)
        transport.command("SETCONF MaxCircuitDirtiness=$dirt NewCircuitPeriod=$period")
        Unit
    }.onFailure { Timber.w(it, "setCircuitTiming failed") }

    /** Point Tor at on-disk GeoIP DBs so ip-to-country lookups work without a full restart. */
    fun setGeoIpFiles(geoIpPath: String, geoIp6Path: String): Result<Unit> = runCatching {
        transport.command(
            "SETCONF GeoIPFile=${TorControlWire.quotedString(geoIpPath)} " +
                "GeoIPv6File=${TorControlWire.quotedString(geoIp6Path)}",
        )
        Unit
    }

    /** Apply bridge lines live (replaces Bridge config group). */
    fun setBridges(bridgeLines: List<String>): Result<Unit> = runCatching {
        val cleaned = bridgeLines.map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }
        if (cleaned.isEmpty()) {
            transport.command("SETCONF UseBridges=0")
            transport.command("RESETCONF Bridge")
        } else {
            val bridges = cleaned.joinToString(" ") { line ->
                val v = if (line.startsWith("Bridge ", ignoreCase = true)) {
                    line.removePrefix("Bridge ").removePrefix("bridge ")
                } else {
                    line
                }
                "Bridge=${TorControlWire.quotedString(v)}"
            }
            transport.command("SETCONF UseBridges=1 $bridges")
        }
        Unit
    }

    /**
     * Issues RESOLVE (control-spec §3.20). Answer arrives asynchronously via ADDRMAP;
     * [awaitResolveMapping] / client event wait should observe it. This only sends the command.
     */
    fun sendResolve(hostname: String): Result<Unit> = runCatching {
        val host = TorControlWire.requireHostname(hostname)
        transport.command("RESOLVE $host")
        Unit
    }

    /**
     * Fallback poll of address-mappings/cache after RESOLVE (prefer ADDRMAP events).
     */
    fun pollResolveMapping(hostname: String): String? {
        val host = TorControlWire.requireHostname(hostname)
        val maps = runCatching { getInfo("address-mappings/cache") }.getOrDefault("")
        maps.lineSequence().forEach { line ->
            val parts = line.trim().split(' ')
            if (parts.size >= 2 && parts[0].equals(host, ignoreCase = true)) {
                val mapped = parts[1]
                if (mapped.isNotBlank() && mapped != "<error>") return mapped
            }
        }
        return null
    }

    /**
     * Tor-side DNS: RESOLVE + poll address-mappings/cache (ADDRMAP is preferred at client).
     */
    fun resolve(hostname: String, timeoutMs: Long = 120_000): Result<String> = runCatching {
        val host = TorControlWire.requireHostname(hostname)
        Timber.d("control RESOLVE host_len=%d timeoutMs=%d", host.length, timeoutMs)
        sendResolve(host).getOrThrow()
        val deadline = System.currentTimeMillis() + timeoutMs
        var sleepMs = 50L
        while (System.currentTimeMillis() < deadline) {
            pollResolveMapping(host)?.let {
                Timber.d("control RESOLVE ok")
                return@runCatching it
            }
            Thread.sleep(sleepMs)
            sleepMs = (sleepMs * 2).coerceAtMost(400L)
        }
        throw IOException("RESOLVE timeout")
    }.onFailure { Timber.w(it, "control RESOLVE failed host_len=%d", hostname.length) }

    fun extendNewCircuit(): Result<String> = runCatching {
        val lines = transport.command("EXTENDCIRCUIT 0")
        // Audit #14: a parse miss previously returned success("") — the
        // caller believed a circuit was extended when no id was acked.
        parseExtendedCircuitId(lines)
    }.onFailure { Timber.w(it, "EXTENDCIRCUIT failed") }

    fun closeCircuit(id: String, ifUnused: Boolean = true): Result<Unit> = runCatching {
        val circId = TorControlWire.requireCircuitOrStreamId(id, "CircuitID")
        val flags = if (ifUnused) " IfUnused" else ""
        Timber.v("CLOSECIRCUIT %s ifUnused=%s", circId, ifUnused)
        transport.command("CLOSECIRCUIT $circId$flags")
        Unit
    }.onFailure { err ->
        // Tor often races: circuit already closed → 552 Unknown circuit.
        // Avoid the word "failed" (TunnelLogTree escalates it to Error).
        val msg = err.message.orEmpty()
        if (isUnknownCircuitMessage(msg)) {
            Timber.d(err, "CLOSECIRCUIT %s skipped (already gone)", id)
        } else {
            Timber.w(err, "CLOSECIRCUIT %s error", id)
        }
    }

    fun closeStream(
        id: String,
        reason: String = TorControlCatalog.StreamEndReason.DONE,
    ): Result<Unit> = runCatching {
        val streamId = TorControlWire.requireCircuitOrStreamId(id, "StreamID")
        // control-spec: Reason is a decimal RELAY_END code — not a name like "DONE".
        val code = reason.trim()
        if (code.isEmpty() || !code.all { it.isDigit() }) {
            throw IOException("CLOSESTREAM reason must be decimal RELAY_END code, got: $reason")
        }
        transport.command("CLOSESTREAM $streamId $code")
        Unit
    }.onFailure { Timber.w(it, "CLOSESTREAM %s failed", id) }

    fun listCircuits(): List<TorCircuitInfo> =
        TorStatusListParser.parseCircuitStatus(getInfo("circuit-status"))

    fun listStreams(): List<TorStreamInfo> =
        TorStatusListParser.parseStreamStatus(getInfo("stream-status"))

    fun closeBuiltCircuits(): Result<Int> = runCatching {
        // Audit #14: count only acked closes. The old code swallowed each
        // failure (runCatching{} discarded) and incremented closed anyway,
        // reporting success for circuits Tor never confirmed closed.
        // A 552/Unknown-circuit reply means the circuit is already gone —
        // the goal state — and counts as closed; any other failure makes
        // the aggregate a failure (after refresh) with truthful counts.
        var closed = 0
        var failed = 0
        var firstError: Throwable? = null
        listCircuits().forEach { circ ->
            if (circ.status == "BUILT" || circ.status == "EXTENDED" || circ.status == "GUARD_WAIT") {
                val result = closeCircuit(circ.id, ifUnused = false)
                if (result.isSuccess) {
                    closed++
                } else {
                    val err = result.exceptionOrNull()
                    if (isUnknownCircuitMessage(err?.message.orEmpty())) {
                        closed++
                    } else {
                        failed++
                        if (firstError == null) firstError = err
                    }
                }
            }
        }
        refreshInfo()
        if (failed > 0) {
            throw IOException(
                "closeBuiltCircuits closed=$closed failed=$failed",
                firstError,
            )
        }
        Timber.i("closeBuiltCircuits closed=%d", closed)
        closed
    }.onFailure { Timber.w(it, "closeBuiltCircuits failed") }

    fun getConf(vararg keys: String): Map<String, String> {
        // Audit #6: validate every key before joining into the wire.
        if (keys.isEmpty()) throw IOException("GETCONF requires at least one key")
        val validKeys = keys.map { TorControlWire.requireGetConfKey(it) }
        val lines = transport.command("GETCONF ${validKeys.joinToString(" ")}")
        val out = linkedMapOf<String, String>()
        lines.forEach { line ->
            if (!line.startsWith("250")) return@forEach
            val body = line.removePrefix("250-").removePrefix("250 ")
            val eq = body.indexOf('=')
            // Audit #15: balanced-quote strip + CString decode (was trim('"')).
            if (eq > 0) {
                out[body.substring(0, eq)] =
                    TorControlWire.stripAndDecodeQuoted(body.substring(eq + 1))
            }
        }
        return out
    }

    fun getInfo(key: String): String {
        // Audit #6: validate before interpolation (rejects CRLF/space/quote
        // injection such as "x\r\nSIGNAL SHUTDOWN").
        val valid = TorControlWire.requireGetInfoKey(key)
        val lines = transport.command("GETINFO $valid")
        return TorControlReplyParser.multilineValue(lines, valid)
    }

    /** Single round-trip for multiple single-line GETINFO keys. */
    fun getInfoMany(vararg keys: String): Map<String, String> {
        if (keys.isEmpty()) return emptyMap()
        // Audit #6: validate every key; map keyed by the validated form.
        val validKeys = keys.map { TorControlWire.requireGetInfoKey(it) }
        val lines = transport.command("GETINFO ${validKeys.joinToString(" ")}")
        val out = LinkedHashMap<String, String>(validKeys.size)
        for (key in validKeys) {
            out[key] = TorControlReplyParser.multilineValue(lines, key)
        }
        return out
    }

    fun rawCommand(cmd: String): Result<List<String>> = runCatching {
        // Audit #6: transport.command() rejects any CR/LF/control/non-ASCII,
        // so a raw command can never smuggle a second wire command.
        // Audit #7: log the keyword only — arguments may be credentials
        // (an AUTHENTICATE line fits entirely in the old take(80)).
        Timber.v("control raw: %s", TorControlTransport.commandKeywordForLog(cmd))
        transport.command(cmd)
    }.onFailure { Timber.w(it, "rawCommand failed") }

    fun setNodePrefs(entry: String, exit: String, exclude: String): Result<Unit> = runCatching {
        Timber.i(
            "SETCONF nodes entryBlank=%s exitBlank=%s excludeBlank=%s",
            entry.isBlank(),
            exit.isBlank(),
            exclude.isBlank(),
        )
        // Audit #9: ONE all-or-nothing SETCONF for all four keys (spec:
        // "SETCONF is all-or-nothing"). The previous per-key
        // RESETCONF/SETCONF sequence applied earlier groups live even
        // when a later group was rejected, leaving StrictNodes stale
        // and live config a mix of old/new until restart.
        transport.command(buildSetNodePrefsCommand(entry, exit, exclude))
        Unit
    }.onFailure { Timber.w(it, "setNodePrefs failed") }

    companion object {
        /** Tor enforces ~10s between NEWNYM; pad slightly for clock skew. */
        const val NEWNYM_MIN_INTERVAL_MS = 10_500L

        /**
         * Extracts the circuit id from an EXTENDCIRCUIT reply (audit #14):
         * `250 EXTENDED <CircuitID> [k=v]*`. Throws when the EXTENDED line
         * or a valid id is absent — never an empty-string success.
         */
        internal fun parseExtendedCircuitId(lines: List<String>): String {
            val line = lines.firstOrNull {
                it.startsWith("250 EXTENDED ") || it == "250 EXTENDED" || it.startsWith("250-EXTENDED ")
            } ?: throw IOException("EXTENDCIRCUIT reply missing EXTENDED line")
            val rest = line.substringAfter("EXTENDED").trim()
            val token = rest.substringBefore(' ').trim()
            if (token.isEmpty()) {
                throw IOException("EXTENDCIRCUIT reply missing circuit id")
            }
            return TorControlWire.requireCircuitOrStreamId(token, "CircuitID")
        }

        /** True when a CLOSECIRCUIT error means "already gone" (552). */
        internal fun isUnknownCircuitMessage(message: String): Boolean =
            message.contains("Unknown circuit", ignoreCase = true) || message.contains("552")

        /**
         * Single SETCONF for Entry/Exit/ExcludeNodes + StrictNodes
         * (audit #9). Blank groups use the bare-keyword form, which the
         * spec defines as "reset to 0 or NULL" — empirically identical
         * (GETCONF) to RESETCONF-to-default for these list options on
         * Tor 0.4.9.16, whose defaults are NULL (and matches
         * TorConfigWriter, which omits blank groups from torrc).
         * StrictNodes always explicit. Match TorConfigWriter (torrc
         * audit #10): StrictNodes 1 iff ExcludeNodes is set — per the
         * manual it applies solely to ExcludeNodes (neither ExitNodes
         * nor EntryNodes); the old "any constraint" rule silently made
         * exclusions strict for entry/exit-only prefs.
         */
        internal fun buildSetNodePrefsCommand(
            entry: String,
            exit: String,
            exclude: String,
        ): String {
            fun term(key: String, value: String): String {
                val v = value.trim()
                if (v.isEmpty()) return key
                if (v.any { it == '\r' || it == '\n' }) {
                    throw IOException("invalid SETCONF $key value (CRLF)")
                }
                return "$key=${TorControlWire.quotedString(v)}"
            }
            val strict = exclude.isNotBlank()
            return "SETCONF ${term("EntryNodes", entry)} ${term("ExitNodes", exit)} " +
                "${term("ExcludeNodes", exclude)} StrictNodes=${if (strict) 1 else 0}"
        }
    }
}
