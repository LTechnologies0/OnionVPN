package ltechnologies.onionphone.onionvpn.core.tor.control

import java.io.File
import java.io.IOException
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withTimeoutOrNull
import ltechnologies.onionphone.onionvpn.core.tor.control.catalog.TorControlCatalog
import ltechnologies.onionphone.onionvpn.core.tor.control.model.TorCircuitInfo
import ltechnologies.onionphone.onionvpn.core.tor.control.model.TorControlEvent
import ltechnologies.onionphone.onionvpn.core.tor.control.model.TorControlStatus
import ltechnologies.onionphone.onionvpn.core.tor.control.model.TorStreamInfo
import ltechnologies.onionphone.onionvpn.core.tor.control.ops.TorControlOperations
import ltechnologies.onionphone.onionvpn.core.tor.control.protocol.TorControlEventParser
import ltechnologies.onionphone.onionvpn.core.tor.control.protocol.TorControlWire
import ltechnologies.onionphone.onionvpn.core.tor.control.transport.TorControlTransport
import timber.log.Timber

/**
 * Package `control` — public façade over transport + protocol + ops.
 *
 * Sequential connect pipeline (control-spec):
 * 1. Open ControlSocket (transport)
 * 2. AUTHENTICATE (cookie hex)
 * 3. (No TAKEOWNERSHIP — PID ownership via torrc `__OwningControllerProcess`; see [connect])
 * 4. USEFEATURE VERBOSE_NAMES then EXTENDED_EVENTS (always-on no-ops on modern Tor)
 * 5. SETEVENTS core → optional → PT (incremental; PT only if bridges)
 * 6. refreshBootstrap (minimal GETINFO)
 *
 * @see <a href="https://spec.torproject.org/control-spec/">control-spec</a>
 */
class TorControlClient {
    private val _status = MutableStateFlow(TorControlStatus())
    /** Live aggregated control status for UI / validation. */
    val status: StateFlow<TorControlStatus> = _status.asStateFlow()

    private val _events = MutableSharedFlow<TorControlEvent>(
        extraBufferCapacity = 64,
        onBufferOverflow = BufferOverflow.DROP_OLDEST,
    )
    /** Async 650 events (skip BW in log sinks if noisy). */
    val events: SharedFlow<TorControlEvent> = _events.asSharedFlow()

    /** Synchronous RESOLVE waiters (audit #13) — see [ResolveWaiterRegistry]. */
    private val resolveWaiters = ResolveWaiterRegistry()

    private val transport = TorControlTransport(
        onAsyncPayload = ::onAsyncPayload,
        onReaderEnded = {
            _status.update { it.copy(connected = false) }
        },
    )

    private val ops = TorControlOperations(
        transport = transport,
        refreshInfo = ::refreshInfo,
    )

    /** True while transport reader is open (post-[connect], pre-[disconnect]). */
    val isConnected: Boolean get() = transport.isOpen

    /**
     * Runs the sequential auth + subscription pipeline against [controlSocketPath] + cookie.
     *
     * @param bridgesConfigured when true, also try PT SETEVENTS (TRANSPORT_LAUNCHED / PT_*)
     * @throws IOException if socket/cookie missing or a required command fails
     */
    fun connect(
        controlSocketPath: File,
        cookieFile: File,
        bridgesConfigured: Boolean = false,
    ) {
        disconnect(sendShutdown = false)
        // Audit #7: spec — cookies are EXACTLY 32 bytes and controllers
        // MUST NOT use a non-32-byte file (partially-written cookie ->
        // 515 + Tor closes). readCookieHex awaits a short read briefly.
        val cookieHex = readCookieHex(cookieFile)
        // Audit #8: the post-open pipeline is TRANSACTIONAL. Any failure
        // closes the transport before propagating, so a half-authenticated
        // socket can never linger with status.connected=false while
        // transport.isOpen=true (which made ensureClassicControlConnected
        // skip re-running this pipeline, leaving events unsubscribed for
        // the whole session).
        try {
            transport.open(controlSocketPath)

            transport.command("AUTHENTICATE $cookieHex")
            // NO TAKEOWNERSHIP (control audit #3): connection ownership would
            // make Tor exit on every socket teardown (timeout/cap/write
            // failure), contradicting reopen-on-same-process reconnect. The
            // lifetime tie is PID-based instead: torrc carries
            // __OwningControllerProcess <app pid> (TorConfigWriter), which Tor
            // polls — it survives socket closes and dies with the app.
            // One feature per call — USEFEATURE is all-or-nothing on unknown
            // names. Only a 552 unknown-name reply is swallowed (#8);
            // transport failures propagate into the transactional catch.
            useFeatureBestEffort("VERBOSE_NAMES")
            useFeatureBestEffort("EXTENDED_EVENTS")
            subscribeClientEvents(bridgesConfigured)
            refreshBootstrap()
            if (!transport.isOpen) {
                throw IOException("control transport closed during connect")
            }
            // Derive from isOpen inside the CAS update (#8): a reader-end
            // callback racing this point must not be overwritten back to
            // connected=true on a dead socket.
            _status.update {
                if (transport.isOpen) it.copy(connected = true, lastError = null)
                else it.copy(connected = false, lastError = "control transport closed during connect")
            }
            if (!transport.isOpen) {
                throw IOException("control transport closed during connect")
            }
        } catch (error: Exception) {
            transport.closeQuietly()
            _status.update { it.copy(connected = false, lastError = error.message) }
            throw error
        }
        Timber.i(
            "Tor control connected (%s) bridges=%s",
            controlSocketPath.name,
            bridgesConfigured,
        )
    }

    /** USEFEATURE with 552-only swallow (#8); see [connect]. */
    private fun useFeatureBestEffort(feature: String) {
        try {
            transport.command("USEFEATURE $feature")
        } catch (error: Exception) {
            if (!TorControlWire.isUnrecognizedKeywordError(error)) throw error
            Timber.v("USEFEATURE skip %s (%s)", feature, error.message)
        }
    }

    /**
     * Incremental SETEVENTS: each successful tier becomes the new baseline.
     * Optional / PT keywords are tried **one event at a time** — Tor 552s the
     * entire SETEVENTS if any keyword is unknown (e.g. PT_LOG on some builds),
     * which would otherwise drop TRANSPORT_LAUNCHED too.
     */
    private fun subscribeClientEvents(bridgesConfigured: Boolean) {
        val core = TorControlCatalog.CLIENT_EVENTS
        transport.command("SETEVENTS $core")
        var active = core

        fun tryAddOne(event: String) {
            if (event.isBlank() || active.split(' ').contains(event)) return
            // Audit #8: only a 552 unknown-event reply is skippable (Tor
            // leaves the mask unchanged). A transport failure (e.g. the
            // 30s timeout tearing the socket down) propagates into
            // connect()'s transactional catch instead of being swallowed
            // while the loop pointlessly retries on a dead transport and
            // connect() then reported connected=true on it.
            try {
                transport.command("SETEVENTS $active $event")
                active = "$active $event"
            } catch (err: Exception) {
                if (!TorControlWire.isUnrecognizedKeywordError(err)) throw err
                // Expected on older / stripped Tor — no stack in APP export.
                Timber.v("SETEVENTS skip %s (%s)", event, err.message)
            }
        }

        TorControlCatalog.CLIENT_EVENTS_OPTIONAL.split(' ')
            .filter { it.isNotBlank() }
            .forEach(::tryAddOne)
        if (bridgesConfigured) {
            TorControlCatalog.CLIENT_EVENTS_PT.split(' ')
                .filter { it.isNotBlank() }
                .forEach(::tryAddOne)
        }
    }

    /**
     * Closes the control channel.
     *
     * @param sendShutdown when true and connected, issues SIGNAL SHUTDOWN
     */
    fun disconnect(sendShutdown: Boolean = true) {
        if (sendShutdown && transport.isOpen) {
            runCatching { transport.command("SIGNAL SHUTDOWN") }
        }
        transport.closeQuietly()
        _status.value = TorControlStatus()
    }

    /**
     * Publish a synthetic control-plane snapshot for runtimes without a classic
     * ControlSocket (Arti). Clears any live control transport first.
     */
    fun publishSyntheticStatus(status: TorControlStatus) {
        transport.closeQuietly()
        _status.value = status
    }

    /** Clear synthetic / live status without SIGNAL SHUTDOWN (used on Arti stop). */
    fun resetStatus() {
        transport.closeQuietly()
        _status.value = TorControlStatus()
    }

    // --- ops passthrough (single surface for ProcessManager / future callers) ---

    // Audit circuit L6: client signal() passthroughs deleted — zero
    // callers in app/core/tests, and signal("NEWNYM")/signal(Signal.NEWNYM)
    // bypassed the ops rate limiter entirely. NEWNYM goes through
    // newNym() below; the ops layer keeps its internal signal() for
    // ACTIVE/DORMANT/CLEARDNSCACHE etc.
    fun newNym(): Result<Unit> = ops.newNymRateLimited()

    /** Audit circuit M6: ops-limiter stamp exposed for service cooldown/gate. */
    fun nextNewNymAllowedMs(): Long = ops.nextNewNymAllowedMs()
    fun clearDnsCache(): Result<Unit> = ops.clearDnsCache()
    fun setActive(): Result<Unit> = ops.setActive()
    fun setDormant(): Result<Unit> = ops.setDormant()
    fun reload(): Result<Unit> = ops.reload()
    fun heartbeat(): Result<Unit> = ops.heartbeat()
    fun dropGuards(): Result<Unit> = ops.dropGuards()
    fun dropTimeouts(): Result<Unit> = ops.dropTimeouts()
    fun setDisableNetwork(disabled: Boolean): Result<Unit> = ops.setDisableNetwork(disabled)
    fun setBridges(bridgeLines: List<String>): Result<Unit> = ops.setBridges(bridgeLines)
    fun setCircuitTiming(
        maxCircuitDirtinessSec: Int,
        newCircuitPeriodSec: Int,
    ): Result<Unit> = ops.setCircuitTiming(maxCircuitDirtinessSec, newCircuitPeriodSec)

    fun setGeoIpFiles(geoIpPath: String, geoIp6Path: String): Result<Unit> =
        ops.setGeoIpFiles(geoIpPath, geoIp6Path)

    suspend fun resolve(hostname: String, timeoutMs: Long = 120_000): Result<String> =
        runCatching { resolveViaAddrMap(hostname, timeoutMs) }

    /**
     * control-spec RESOLVE (audit #13): the per-host waiter is registered
     * SYNCHRONOUSLY before RESOLVE is sent and driven directly by the
     * reader thread's ADDRMAP handling — no SharedFlow subscription to
     * race (the old `events.first{}` collector could miss the event and
     * then burned the full timeout before ever polling the cache).
     * The event wait races periodic `address-mappings/cache` polls
     * ([RESOLVE_CACHE_POLL_MS]) so a missed/overflowed event still
     * surfaces the answer within one poll interval.
     *
     * Default timeout matches Tor SocksTimeout (120s) — cold Tor circuits can take
     * the full SocksTimeout to build, so RESOLVE must not abort before then.
     */
    private suspend fun resolveViaAddrMap(hostname: String, timeoutMs: Long): String {
        val host = TorControlWire.requireHostname(hostname)
        // Register BEFORE sending: happens-before guarantees the reader
        // thread's completion path sees this waiter for any ADDRMAP Tor
        // emits in response.
        val waiter = resolveWaiters.register(host)
        try {
            ops.sendResolve(host).getOrThrow()
            val deadlineNs = System.nanoTime() + timeoutMs.coerceAtLeast(0L) * 1_000_000L
            while (true) {
                ops.pollResolveMapping(host)?.let { return it }
                val remainingMs = (deadlineNs - System.nanoTime()) / 1_000_000L
                if (remainingMs <= 0L) break
                val map = withTimeoutOrNull(minOf(RESOLVE_CACHE_POLL_MS, remainingMs)) {
                    waiter.await()
                } ?: continue
                if (map.newAddress.isBlank() || map.newAddress == "<error>") {
                    // Fast-fail preserved, one cache check first in case a
                    // parallel resolution for this host already succeeded.
                    ops.pollResolveMapping(host)?.let { return it }
                    throw IOException("RESOLVE failed for $host")
                }
                return map.newAddress
            }
            ops.pollResolveMapping(host)?.let { return it }
            throw IOException("RESOLVE timeout for $host")
        } finally {
            resolveWaiters.unregister(host, waiter)
        }
    }

    fun extendNewCircuit(): Result<String> = ops.extendNewCircuit()
    fun closeCircuit(id: String, ifUnused: Boolean = true): Result<Unit> =
        ops.closeCircuit(id, ifUnused)
    fun closeStream(
        id: String,
        reason: String = TorControlCatalog.StreamEndReason.DONE,
    ): Result<Unit> =
        ops.closeStream(id, reason)
    fun listCircuits(): List<TorCircuitInfo> = ops.listCircuits()
    fun listStreams(): List<TorStreamInfo> = ops.listStreams()
    fun closeBuiltCircuits(): Result<Int> = ops.closeBuiltCircuits()
    fun getConf(vararg keys: String): Map<String, String> = ops.getConf(*keys)
    fun getInfo(key: String): String = ops.getInfo(key)
    fun getInfoMany(vararg keys: String): Map<String, String> = ops.getInfoMany(*keys)
    fun rawCommand(cmd: String): Result<List<String>> = ops.rawCommand(cmd)
    fun setNodePrefs(entry: String, exit: String, exclude: String): Result<Unit> =
        ops.setNodePrefs(entry, exit, exclude)

    /**
     * Bootstrap-only GETINFO (no dormant / network-liveness — those 552 on some builds
     * and used to abort every poll).
     */
    fun refreshBootstrap() {
        if (!transport.isOpen) return
        runCatching {
            val info = ops.getInfoMany(*TorControlCatalog.HEALTH_GETINFO_CORE.filter {
                it.startsWith("status/")
            }.toTypedArray())
            TorControlEventParser.parseBootstrapPhase(info["status/bootstrap-phase"].orEmpty())
                ?.let { b ->
                    _status.update {
                        it.copy(
                            bootstrapProgress = b.progress,
                            bootstrapTag = b.tag,
                            bootstrapSummary = b.summary,
                        )
                    }
                }
            _status.update {
                it.copy(
                    circuitEstablished = info["status/circuit-established"] == "1",
                    enoughDirInfo = info["status/enough-dir-info"] == "1",
                )
            }
        }.onFailure { err ->
            // Fall back to single-key probes so one bad key cannot stall bootstrap.
            runCatching {
                TorControlEventParser.parseBootstrapPhase(ops.getInfo("status/bootstrap-phase"))
                    ?.let { b ->
                        _status.update {
                            it.copy(
                                bootstrapProgress = b.progress,
                                bootstrapTag = b.tag,
                                bootstrapSummary = b.summary,
                            )
                        }
                    }
                _status.update {
                    it.copy(
                        circuitEstablished =
                            runCatching { ops.getInfo("status/circuit-established") }.getOrNull() == "1",
                        enoughDirInfo =
                            runCatching { ops.getInfo("status/enough-dir-info") }.getOrNull() == "1",
                    )
                }
            }.onFailure {
                Timber.w(err, "Tor bootstrap GETINFO failed")
                _status.update { it.copy(lastError = err.message) }
            }
        }
    }

    /**
     * Cheap bootstrap / health poll — one batched GETINFO, no circuit/stream dumps.
     */
    fun refreshInfo() {
        refreshHealth(includeTraffic = true, includeCircuits = false)
    }

    /**
     * Traffic counters only (`traffic/read` + `traffic/written`) — process-wide totals
     * across **all** circuits. Used by the aggregate bandwidth indicator.
     */
    fun refreshTraffic() {
        if (!transport.isOpen) return
        runCatching {
            val traffic = ops.getInfoMany(*TorControlCatalog.HEALTH_GETINFO_TRAFFIC.toTypedArray())
            val read = traffic["traffic/read"]?.toLongOrNull() ?: return
            val write = traffic["traffic/written"]?.toLongOrNull() ?: return
            _status.update {
                it.copy(readBytes = read, writeBytes = write)
            }
        }.onFailure { err ->
            Timber.d(err, "Tor traffic GETINFO failed")
        }
    }

    /**
     * Cheap health poll for network recovery / periodic keep-alive.
     */
    fun refreshHealthLite() {
        refreshHealth(includeTraffic = false, includeCircuits = false)
    }

    /**
     * Full status including circuit/stream counts (UI / rare ticks only).
     */
    fun refreshCircuits() {
        refreshHealth(includeTraffic = true, includeCircuits = true)
    }

    private fun refreshHealth(includeTraffic: Boolean, includeCircuits: Boolean) {
        if (!transport.isOpen) return
        runCatching {
            val info = ops.getInfoMany(*TorControlCatalog.HEALTH_GETINFO_CORE.toTypedArray())
            // Per-key optional — one 552 must not drop the other.
            val optional = buildMap {
                for (key in TorControlCatalog.HEALTH_GETINFO_OPTIONAL) {
                    runCatching { ops.getInfo(key) }.getOrNull()?.let { put(key, it) }
                }
            }
            val traffic = if (includeTraffic) {
                runCatching {
                    ops.getInfoMany(*TorControlCatalog.HEALTH_GETINFO_TRAFFIC.toTypedArray())
                }.getOrDefault(emptyMap())
            } else {
                emptyMap()
            }
            TorControlEventParser.parseBootstrapPhase(info["status/bootstrap-phase"].orEmpty())
                ?.let { b ->
                    _status.update {
                        it.copy(
                            bootstrapProgress = b.progress,
                            bootstrapTag = b.tag,
                            bootstrapSummary = b.summary,
                        )
                    }
                }
            val circEst = info["status/circuit-established"] == "1"
            val dirOk = info["status/enough-dir-info"] == "1"
            val dormant = (optional["dormant"]?.toIntOrNull() ?: 0) != 0
            val live = optional["network-liveness"].orEmpty().equals("up", ignoreCase = true)
            val read = if (includeTraffic) {
                traffic["traffic/read"]?.toLongOrNull() ?: _status.value.readBytes
            } else {
                _status.value.readBytes
            }
            val write = if (includeTraffic) {
                traffic["traffic/written"]?.toLongOrNull() ?: _status.value.writeBytes
            } else {
                _status.value.writeBytes
            }
            var built = _status.value.builtCircuits
            var streamCount = _status.value.streamCount
            var guards = _status.value.entryGuardsSummary
            if (includeCircuits) {
                for (key in TorControlCatalog.HEALTH_GETINFO_HEAVY) {
                    val body = runCatching { ops.getInfo(key) }.getOrDefault("")
                    when (key) {
                        "circuit-status" ->
                            built = body.lineSequence().count {
                                it.trim().split(' ').getOrNull(1) == "BUILT"
                            }
                        "stream-status" ->
                            streamCount = body.lineSequence().count { it.isNotBlank() }
                        "entry-guards" ->
                            guards = body.lineSequence()
                                .take(3)
                                .joinToString(" | ") { it.trim().take(48) }
                    }
                }
            }
            _status.update {
                it.copy(
                    torVersion = info["version"].orEmpty().take(40),
                    circuitEstablished = circEst,
                    enoughDirInfo = dirOk,
                    networkLive = live || circEst,
                    dormant = dormant,
                    readBytes = read,
                    writeBytes = write,
                    builtCircuits = built,
                    streamCount = streamCount,
                    entryGuardsSummary = guards,
                )
            }
        }.onFailure { err ->
            Timber.w(err, "Tor GETINFO refresh failed")
            _status.update { it.copy(lastError = err.message) }
        }
    }

    private fun onAsyncPayload(payload: String) {
        val parsed = TorControlEventParser.parseAsyncPayload(payload)
        _status.update(parsed.statusPatch)
        // Audit #13: complete RESOLVE waiters synchronously on the reader
        // thread — registration happened-before the RESOLVE was sent, so
        // this can never miss a response the way a late SharedFlow
        // subscription could. Independent of the (droppable) events flow.
        (parsed.event as? TorControlEvent.AddrMap)?.let { resolveWaiters.completeFor(it) }
        parsed.event?.let { _events.tryEmit(it) }
    }

    companion object {
        /** Control-spec: all authentication cookies are 32 bytes (audit #7). */
        internal const val AUTH_COOKIE_BYTES = 32

        /** Brief await for Tor to finish writing the cookie file (audit #7). */
        internal const val COOKIE_READ_AWAIT_MS = 2_000L

        private const val COOKIE_POLL_MS = 25L
        private const val HEX_DIGITS = "0123456789ABCDEF"

        /** address-mappings/cache poll cadence while racing ADDRMAP (audit #13). */
        internal const val RESOLVE_CACHE_POLL_MS = 250L

        /**
         * Hex-encodes a validated 32-byte cookie. Throws without echoing
         * any contents for any other size (audit #7). Locale-independent
         * (the old `"%02X".format` depended on the default locale).
         */
        internal fun cookieBytesToHex(bytes: ByteArray): String {
            if (bytes.size != AUTH_COOKIE_BYTES) {
                throw IOException(
                    "auth cookie must be $AUTH_COOKIE_BYTES bytes (got ${bytes.size})",
                )
            }
            val out = StringBuilder(AUTH_COOKIE_BYTES * 2)
            for (b in bytes) {
                val v = b.toInt() and 0xff
                out.append(HEX_DIGITS[v ushr 4])
                out.append(HEX_DIGITS[v and 0x0f])
            }
            return out.toString()
        }

        /**
         * Reads [cookieFile], briefly awaiting a short (<32-byte) read —
         * Tor may be mid-write when the socket/cookie readiness probe
         * first sees the file. Missing/short past the await, or any
         * oversized file, fails closed (audit #7). [sleeper] is
         * injectable for tests.
         */
        internal fun readCookieHex(
            cookieFile: File,
            awaitMs: Long = COOKIE_READ_AWAIT_MS,
            pollMs: Long = COOKIE_POLL_MS,
            sleeper: (Long) -> Unit = { Thread.sleep(it) },
        ): String {
            val deadlineNs = System.nanoTime() +
                awaitMs.coerceAtLeast(0L) * 1_000_000L
            while (true) {
                val bytes = runCatching {
                    if (cookieFile.exists()) cookieFile.readBytes() else null
                }.getOrNull()
                if (bytes != null && bytes.size == AUTH_COOKIE_BYTES) {
                    return cookieBytesToHex(bytes)
                }
                if (bytes != null && bytes.size > AUTH_COOKIE_BYTES) {
                    throw IOException(
                        "auth cookie file invalid size ${bytes.size} " +
                            "(want $AUTH_COOKIE_BYTES): ${cookieFile.absolutePath}",
                    )
                }
                if (System.nanoTime() >= deadlineNs) {
                    if (bytes == null) {
                        throw IOException("Cookie file missing: ${cookieFile.absolutePath}")
                    }
                    throw IOException(
                        "auth cookie file short read ${bytes.size} bytes " +
                            "(want $AUTH_COOKIE_BYTES): ${cookieFile.absolutePath}",
                    )
                }
                sleeper(pollMs.coerceAtLeast(1L))
            }
        }
    }
}
