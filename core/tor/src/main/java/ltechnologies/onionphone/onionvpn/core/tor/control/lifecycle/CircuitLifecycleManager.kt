package ltechnologies.onionphone.onionvpn.core.tor.control.lifecycle

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Looper
import android.os.Process
import androidx.core.content.ContextCompat
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import ltechnologies.onionphone.onionvpn.core.tor.control.TorControlClient
import ltechnologies.onionphone.onionvpn.core.tor.control.catalog.TorControlCatalog
import ltechnologies.onionphone.onionvpn.core.tor.control.geo.RelayCountryLookup
import ltechnologies.onionphone.onionvpn.core.tor.control.model.TorCircuitInfo
import ltechnologies.onionphone.onionvpn.core.tor.control.model.TorControlEvent
import ltechnologies.onionphone.onionvpn.core.tor.control.model.TorStreamInfo
import ltechnologies.onionphone.onionvpn.core.model.stability.StabilityAction
import ltechnologies.onionphone.onionvpn.core.model.stability.StabilityClassifier
import timber.log.Timber

/**
 * Tracks CIRC/STREAM events for UI and **surgical** ControlPort cleanup.
 *
 * Stability policy (path-spec KeepAliveIsolateSOCKSAuth / prop. 368 CDT rethink /
 * Privacy Guides / Tor Browser):
 * - Per-UID `u{uid}` circuits are **sticky** — Tor manages dirtiness; we do **not**
 *   CLOSECIRCUIT on every short stream end (that fought KeepAlive + pooling).
 * - Auto-close only: FAILED circuits, or idle ephemeral (no SOCKS auth) after grace.
 * - App death: CLOSESTREAM + CLOSECIRCUIT IfUnused only on PACKAGE_REMOVED /
 *   PACKAGE_RESTARTED for that UID (never ActivityManager.runningAppProcesses polls).
 * - Poll slower while Tor is dormant (battery).
 */
class CircuitLifecycleManager(
    private val context: Context,
    private val control: TorControlClient,
    /** Tor DataDirectory (cached-*-consensus for GeoIP when GETINFO ns/id is unavailable). */
    private val torDataDirectory: File = File(context.filesDir, "tor"),
) {
    data class LiveCircuit(
        val info: TorCircuitInfo,
        val streamIds: Set<String> = emptySet(),
        val socksUsername: String? = null,
        val firstSeenMs: Long = System.currentTimeMillis(),
        val lastActivityMs: Long = System.currentTimeMillis(),
        /** KeepAliveIsolateSOCKSAuth domain — never auto-torn for short streams. */
        val stickyAuth: Boolean = false,
        val longLived: Boolean = false,
        val hops: List<RelayCountryLookup.Hop> = emptyList(),
    )

    data class LiveStream(
        val info: TorStreamInfo,
        val succeededAtMs: Long? = null,
        val socksUsername: String? = null,
    )

    private var supervisor: Job = SupervisorJob()
    private var scope = CoroutineScope(supervisor + Dispatchers.IO)
    private var eventsJob: Job? = null
    private var pollJob: Job? = null
    private var packageReceiver: BroadcastReceiver? = null

    private val streams = ConcurrentHashMap<String, LiveStream>()
    private val circuits = ConcurrentHashMap<String, LiveCircuit>()
    /** Circuit ids waiting for idle grace before CLOSECIRCUIT IfUnused. */
    private val pendingIdleClose = ConcurrentHashMap<String, Long>()

    // Audit #11: keyed async IO dispatched off the event collector.
    // hopsJobs implement latest-wins conflation per circuit (hopsWanted);
    // pendingCloses coalesce duplicate CLOSECIRCUITs per circuit. Neither
    // EVER cancels a running job: cancelling mid-command would interrupt
    // the transport latch and tear the control socket down.
    private val hopsLock = Any()
    private val hopsJobs = ConcurrentHashMap<String, Job>()
    private val hopsWanted = ConcurrentHashMap<String, String>()
    private val closeLock = Any()
    private val pendingCloses = ConcurrentHashMap<String, Job>()

    // Audit circuit M4: session generation captured at keyed-job launch.
    // stop() bumps it (instead of cancelling the supervisor, which would
    // interrupt in-flight control commands — see never-cancel contract
    // above); completions/relaunches/publishes from a stale generation
    // become no-ops on the recreated session.
    private val sessionGeneration = AtomicInteger(0)

    private val countryLookup = RelayCountryLookup(control, torDataDirectory)

    private val _circuits = MutableStateFlow<List<LiveCircuit>>(emptyList())
    val liveCircuits: StateFlow<List<LiveCircuit>> = _circuits.asStateFlow()

    private val _streams = MutableStateFlow<List<LiveStream>>(emptyList())
    val liveStreams: StateFlow<List<LiveStream>> = _streams.asStateFlow()

    @Volatile private var running = false

    fun start() {
        if (running) return
        if (!supervisor.isActive) {
            supervisor = SupervisorJob()
            scope = CoroutineScope(supervisor + Dispatchers.IO)
        }
        running = true
        eventsJob = scope.launch {
            // Audit #11: this collector must ONLY update maps/publish and
            // dispatch blocking IO (GeoIP GETINFOs, CLOSECIRCUIT) to the
            // keyed async jobs below. When it blocked on control I/O
            // (up to 30s per call), BW/STREAM/CIRC bursts overflowed the
            // SharedFlow's 64-slot DROP_OLDEST buffer and events were
            // silently discarded, leaving stale live state.
            control.events.collect { event ->
                when (event) {
                    is TorControlEvent.Stream -> onStreamEvent(event)
                    is TorControlEvent.Circuit -> onCircuitEvent(event)
                    else -> Unit
                }
            }
        }
        pollJob = scope.launch {
            while (isActive && running) {
                val dormant = control.status.value.dormant
                refreshFromGetInfo()
                // Do NOT poll ActivityManager.runningAppProcesses — on modern Android it only
                // returns a tiny subset of UIDs, so we were CLOSECIRCUIT'ing live app circuits
                // every tick (traffic "allowed" by firewall but Tor streams killed).
                flushIdleCloses()
                delay(if (dormant) DORMANT_POLL_MS else APP_POLL_MS)
            }
        }
        registerPackageReceiver()
        scope.launch { refreshFromGetInfo() }
        Timber.i("CircuitLifecycleManager started (sticky KeepAlive auth; soft idle close)")
    }

    fun stop() {
        running = false
        // Audit circuit M4: invalidate in-flight keyed jobs by generation
        // instead of cancelling the supervisor. Cancelling mid-command
        // interrupts the transport latch and tears the control socket
        // down (never-cancel contract above); detached hops/close jobs
        // run to completion but their publish/relaunch is a no-op once
        // the generation is stale. The scope therefore survives across
        // stop/start cycles; events/poll loops are cancelled directly.
        sessionGeneration.incrementAndGet()
        eventsJob?.cancel()
        eventsJob = null
        pollJob?.cancel()
        pollJob = null
        unregisterPackageReceiver()
        streams.clear()
        circuits.clear()
        pendingIdleClose.clear()
        synchronized(hopsLock) {
            hopsJobs.clear()
            hopsWanted.clear()
        }
        synchronized(closeLock) { pendingCloses.clear() }
        _circuits.value = emptyList()
        _streams.value = emptyList()
    }

    /**
     * Refresh circuit/stream snapshot from GETINFO.
     *
     * Safe to call from Compose/UI: hops may parse Tor's multi‑MB consensus for GeoIP,
     * which must never run on the main thread (ANR on Circuits screen).
     */
    fun refreshFromGetInfo() {
        if (Looper.getMainLooper().isCurrentThread) {
            scope.launch { refreshFromGetInfoSync() }
            return
        }
        refreshFromGetInfoSync()
    }

    private fun refreshFromGetInfoSync() {
        // Audit circuit M4: a refresh racing stop() must not repopulate
        // the cleared maps / republish after teardown.
        if (!running || !control.isConnected) return
        val generation = sessionGeneration.get()
        // Audit circuit M5: entry snapshots taken BEFORE the GETINFO
        // round-trips, so the retain step below only drops ids that are
        // absent from the reply AND untouched by concurrent events
        // since the snapshot (pre-collector snapshot race).
        val circuitsAtStart = HashMap(circuits)
        val streamsAtStart = HashMap(streams)
        val pendingAtStart = HashMap(pendingIdleClose)
        runCatching {
            val circList = control.listCircuits()
            val streamList = control.listStreams()
            val now = System.currentTimeMillis()
            val streamByCirc = streamList.groupBy { it.circuitId }
            for (c in circList) {
                val existing = circuits[c.id]
                val sids = streamByCirc[c.id].orEmpty().map { it.id }.toSet()
                val socks = c.socksUsername
                    ?: streamByCirc[c.id]?.firstOrNull { !it.socksUsername.isNullOrBlank() }?.socksUsername
                    ?: existing?.socksUsername
                val sticky = isStickySocksAuth(socks) || existing?.stickyAuth == true
                val longLived = sticky || existing?.longLived == true ||
                    streamByCirc[c.id].orEmpty().any { streamLongLived(it.id, now) } ||
                    sids.size > 1
                if (sids.isNotEmpty()) {
                    pendingIdleClose.remove(c.id)
                } else if (!sticky && !longLived) {
                    // Audit circuit M5: arm idle-close for streamless
                    // ephemeral circuits discovered by polling (event
                    // paths arm on stream end; refresh previously only
                    // ever removed arms, so a failed close — or a
                    // circuit first seen here — was never re-armed).
                    pendingIdleClose.putIfAbsent(c.id, now + IDLE_GRACE_MS)
                } else {
                    pendingIdleClose.remove(c.id)
                }
                // Audit #11: cached hops now; async fill dispatched, never
                // blocking this refresh on GeoIP GETINFOs.
                val hops = cachedHopsOrSchedule(c.id, c.path, existing)
                circuits[c.id] = LiveCircuit(
                    info = c,
                    streamIds = sids,
                    socksUsername = socks,
                    firstSeenMs = existing?.firstSeenMs ?: now,
                    lastActivityMs = if (sids.isNotEmpty()) now else (existing?.lastActivityMs ?: now),
                    stickyAuth = sticky,
                    longLived = longLived,
                    hops = hops,
                )
            }
            val liveIds = circList.map { it.id }.toSet()
            // Audit circuit M5: snapshot-diff retain — drop a stale id
            // only when its current entry is still the pre-refresh
            // snapshot entry (untouched by concurrent CIRC/STREAM
            // events during the GETINFO round-trips). Entries created
            // or updated meanwhile survive until the next refresh.
            for (staleId in circuits.keys - liveIds) {
                if (circuits[staleId] === circuitsAtStart[staleId]) {
                    circuits.remove(staleId)
                }
            }
            for (staleId in pendingIdleClose.keys - liveIds) {
                if (pendingIdleClose[staleId] == pendingAtStart[staleId]) {
                    pendingIdleClose.remove(staleId)
                }
            }

            for (s in streamList) {
                val prev = streams[s.id]
                streams[s.id] = LiveStream(
                    info = s,
                    succeededAtMs = when {
                        s.status == "SUCCEEDED" -> prev?.succeededAtMs ?: now
                        else -> prev?.succeededAtMs
                    },
                    socksUsername = s.socksUsername ?: prev?.socksUsername,
                )
            }
            val liveStreamIds = streamList.map { it.id }.toSet()
            // Audit circuit M5: same snapshot-diff retain as circuits.
            for (staleId in streams.keys - liveStreamIds) {
                if (streams[staleId] === streamsAtStart[staleId]) {
                    streams.remove(staleId)
                }
            }
            // Audit circuit M4: stale-generation refresh (stop raced us).
            if (generation == sessionGeneration.get()) publish()
        }.onFailure { Timber.d(it, "CircuitLifecycleManager refresh failed") }
    }

    /**
     * Blocking CLOSECIRCUIT — off-main threads only (audit #17). The old
     * main-thread branch launched the command async but returned
     * success(Unit) BEFORE any ack: callers believed the circuit closed
     * while failures were only logged. Main-thread callers must use
     * [closeCircuitAsync]; this overload now fails truthfully instead.
     */
    fun closeCircuit(id: String, ifUnused: Boolean = true): Result<Unit> {
        if (!control.isConnected) {
            return Result.failure(IllegalStateException("ControlPort unavailable (Arti or disconnected)"))
        }
        if (Looper.getMainLooper().isCurrentThread) {
            return Result.failure(
                IllegalStateException(
                    "closeCircuit blocks on control I/O — use closeCircuitAsync from the main thread",
                ),
            )
        }
        return control.closeCircuit(id, ifUnused).also { result ->
            // Only an acked close cancels a pending idle-close retry.
            if (result.isSuccess) pendingIdleClose.remove(id)
            refreshFromGetInfoSync()
        }
    }

    /**
     * Async CLOSECIRCUIT for main-thread/UI callers (audit #17): runs the
     * blocking op on the manager IO scope; the returned [Job] completes
     * only after Tor's ack (or failure, which is logged — unsurfaced
     * failures are the explicit contract of a fire-and-forget Job).
     */
    fun closeCircuitAsync(id: String, ifUnused: Boolean = true): Job {
        // Audit circuit M4: the scope is no longer cancelled by stop(), so
        // refuse to launch control IO from a stopped manager explicitly.
        if (!running) return Job().also { it.cancel() }
        return scope.launch {
            closeCircuit(id, ifUnused).onFailure { Timber.w(it, "closeCircuit %s failed", id) }
        }
    }

    /**
     * Blocking EXTENDCIRCUIT — off-main threads only (audit #17). The old
     * main-thread branch returned success("") before any ack, minting a
     * fake empty circuit id. Main-thread callers must use
     * [extendNewCircuitAsync].
     */
    fun extendNewCircuit(): Result<String> {
        if (!control.isConnected) {
            return Result.failure(IllegalStateException("ControlPort unavailable (Arti or disconnected)"))
        }
        if (Looper.getMainLooper().isCurrentThread) {
            return Result.failure(
                IllegalStateException(
                    "extendNewCircuit blocks on control I/O — use extendNewCircuitAsync from the main thread",
                ),
            )
        }
        return control.extendNewCircuit().also { refreshFromGetInfoSync() }
    }

    /** Async EXTENDCIRCUIT for main-thread/UI callers (audit #17). */
    fun extendNewCircuitAsync(): Job {
        // Audit circuit M4: see closeCircuitAsync — no launches while stopped.
        if (!running) return Job().also { it.cancel() }
        return scope.launch {
            extendNewCircuit().onFailure { Timber.w(it, "extendNewCircuit failed") }
        }
    }

    private fun onStreamEvent(event: TorControlEvent.Stream) {
        val now = System.currentTimeMillis()
        when (event.status) {
            "NEW", "NEWRESOLVE", "SENTCONNECT", "SENTRESOLVE", "SUCCEEDED",
            "REMAP", "CONTROLLER_WAIT", "XOFF_SENT", "XOFF_RECV", "XON_SENT", "XON_RECV",
            -> {
                val prev = streams[event.id]
                val succeededAt = when {
                    event.status == "SUCCEEDED" -> prev?.succeededAtMs ?: now
                    else -> prev?.succeededAtMs
                }
                streams[event.id] = LiveStream(
                    info = TorStreamInfo(
                        id = event.id,
                        status = event.status,
                        circuitId = event.circuitId,
                        target = event.target,
                        sourceAddr = event.sourceAddr,
                        purpose = event.purpose,
                        socksUsername = event.socksUsername,
                        socksPassword = event.socksPassword,
                        clientProtocol = event.clientProtocol,
                        reason = event.reason,
                    ),
                    succeededAtMs = succeededAt,
                    socksUsername = event.socksUsername ?: prev?.socksUsername,
                )
                updateCircuitFromStream(event.circuitId, event, now, add = true)
            }
            "FAILED", "CLOSED", "DETACHED" -> {
                val removed = streams.remove(event.id)
                val circId = event.circuitId.takeIf { it != "0" }
                    ?: removed?.info?.circuitId
                if (circId != null && circId != "0") {
                    maybeScheduleIdleClose(circId, removed, now, streamFailed = event.status == "FAILED")
                }
                if (event.status == "FAILED") {
                    val signal = StabilityClassifier.forStreamReason(event.reason)
                    when (signal.action) {
                        StabilityAction.SOFT_RECOVER, StabilityAction.HARD_RECOVER ->
                            Timber.d(
                                "STREAM FAILED id=%s reason=%s action=%s",
                                event.id,
                                signal.code,
                                signal.action,
                            )
                        else -> Unit
                    }
                }
            }
        }
        publish()
    }

    private fun onCircuitEvent(event: TorControlEvent.Circuit) {
        val now = System.currentTimeMillis()
        when (event.status) {
            "CLOSED" -> {
                circuits.remove(event.id)
                pendingIdleClose.remove(event.id)
            }
            "FAILED" -> {
                circuits.remove(event.id)
                pendingIdleClose.remove(event.id)
                // Failed builds: ensure Tor frees resources (control-spec
                // CLOSECIRCUIT). Async (#11) — never block the collector.
                scheduleCloseCircuit(event.id, ifUnused = false, why = "circuit FAILED")
            }
            else -> {
                val prev = circuits[event.id]
                val socks = event.socksUsername ?: prev?.socksUsername
                val sticky = isStickySocksAuth(socks) || prev?.stickyAuth == true
                circuits[event.id] = LiveCircuit(
                    info = TorCircuitInfo(
                        id = event.id,
                        status = event.status,
                        path = event.path,
                        purpose = event.purpose.orEmpty(),
                        socksUsername = socks,
                        socksPassword = event.socksPassword ?: prev?.info?.socksPassword,
                        reason = event.reason,
                    ),
                    streamIds = prev?.streamIds.orEmpty(),
                    socksUsername = socks,
                    firstSeenMs = prev?.firstSeenMs ?: now,
                    lastActivityMs = now,
                    stickyAuth = sticky,
                    longLived = sticky || prev?.longLived == true,
                    hops = cachedHopsOrSchedule(event.id, event.path, prev),
                )
            }
        }
        publish()
    }

    private fun updateCircuitFromStream(
        circuitId: String,
        event: TorControlEvent.Stream,
        now: Long,
        add: Boolean,
    ) {
        if (circuitId == "0") return
        val prev = circuits[circuitId]
        val sids = (prev?.streamIds.orEmpty()).toMutableSet()
        if (add) {
            sids.add(event.id)
            pendingIdleClose.remove(circuitId)
        } else {
            sids.remove(event.id)
        }
        val socks = event.socksUsername ?: prev?.socksUsername
        val sticky = isStickySocksAuth(socks) || prev?.stickyAuth == true
        val longLived = sticky || prev?.longLived == true ||
            (event.status == "SUCCEEDED" && streamLongLived(event.id, now)) ||
            sids.size > 1
        circuits[circuitId] = LiveCircuit(
            info = prev?.info?.copy(
                status = prev.info.status,
                socksUsername = socks ?: prev.info.socksUsername,
            ) ?: TorCircuitInfo(
                id = circuitId,
                status = "BUILT",
                socksUsername = socks,
            ),
            streamIds = sids,
            socksUsername = socks,
            firstSeenMs = prev?.firstSeenMs ?: now,
            lastActivityMs = now,
            stickyAuth = sticky,
            longLived = longLived,
            hops = prev?.hops.orEmpty(),
        )
    }

    /**
     * Cached hops for [path] (audit #11): returns immediately with the
     * previous circuit's hops when the path is unchanged, otherwise
     * dispatches the blocking GeoIP lookup to [scheduleHops] and returns
     * what's valid now (empty for a new path). The async job republishes
     * when hops land.
     */
    private fun cachedHopsOrSchedule(
        circuitId: String,
        path: String,
        prev: LiveCircuit?,
    ): List<RelayCountryLookup.Hop> {
        if (path.isBlank()) return prev?.hops.orEmpty()
        if (prev != null && prev.info.path == path) {
            if (prev.hops.isNotEmpty()) return prev.hops
            scheduleHops(circuitId, path)
            return prev.hops
        }
        scheduleHops(circuitId, path)
        return emptyList()
    }

    /**
     * Latest-wins GeoIP resolution per circuit (audit #11). Records the
     * wanted path; a running job picks it up on completion (conflation
     * by re-check), so bursts of path updates queue at most one extra
     * lookup instead of one blocking lookup per event.
     */
    private fun scheduleHops(circuitId: String, path: String) {
        if (path.isBlank()) return
        hopsWanted[circuitId] = path
        synchronized(hopsLock) {
            if (hopsJobs[circuitId]?.isActive == true) return
            launchHopsLocked(circuitId)
        }
    }

    /**
     * Caller must hold [hopsLock]. NEVER cancels a running job:
     * cancelling mid-GETINFO would interrupt the transport latch and
     * tear the control socket down (sockets audit #8) — superseded
     * work is conflated via [hopsWanted] re-checks instead.
     */
    private fun launchHopsLocked(circuitId: String) {
        // Audit circuit M4: capture the session generation; a stop() (which
        // bumps it) turns this job's completion/relaunch/publish into a
        // no-op instead of cancelling the job mid-GETINFO.
        val generation = sessionGeneration.get()
        val fetchedPath = AtomicReference<String?>()
        val job = scope.launch {
            val path = hopsWanted[circuitId]
            fetchedPath.set(path)
            if (path != null) {
                val hops = runCatching { countryLookup.hopsForPath(path) }
                    .getOrDefault(emptyList())
                val live = circuits[circuitId]
                if (generation == sessionGeneration.get() &&
                    live != null && live.info.path == path && hops.isNotEmpty()
                ) {
                    circuits[circuitId] = live.copy(hops = hops)
                    publish()
                }
            }
        }
        hopsJobs[circuitId] = job
        job.invokeOnCompletion {
            synchronized(hopsLock) {
                // Identity removal (audit circuit M4): only unregister if
                // THIS job is still the registered one. A stale-generation
                // job completing after stop()/start() must not evict the
                // new session's job — and must not relaunch for its id.
                if (!hopsJobs.remove(circuitId, job)) return@synchronized
                if (generation != sessionGeneration.get()) return@synchronized
                val wanted = hopsWanted[circuitId]
                when {
                    wanted == null -> Unit
                    wanted == fetchedPath.get() -> hopsWanted.remove(circuitId, wanted)
                    else -> launchHopsLocked(circuitId)
                }
            }
        }
    }

    /**
     * Coalesced async CLOSECIRCUIT (audit #11): at most one in flight per
     * circuit; duplicates fold into it instead of stacking blocking
     * 30s commands on the collector/poll threads. Never cancels the
     * in-flight job (transport-latch teardown hazard, see above).
     */
    private fun scheduleCloseCircuit(
        circuitId: String,
        ifUnused: Boolean,
        why: String,
        // Audit circuit M5: callers keep their pending/circuit entries
        // until ack — onClosed forgets them, onCloseFailed re-arms.
        onClosed: (() -> Unit)? = null,
        onCloseFailed: (() -> Unit)? = null,
    ) {
        if (!control.isConnected) return
        synchronized(closeLock) {
            if (pendingCloses[circuitId]?.isActive == true) return
            val job = scope.launch {
                runCatching { control.closeCircuit(circuitId, ifUnused) }
                    .onSuccess {
                        Timber.d("CLOSECIRCUIT IfUnused=%s %s (%s)", ifUnused, circuitId, why)
                        onClosed?.invoke()
                    }
                    .onFailure {
                        Timber.d(it, "CLOSECIRCUIT %s skipped (%s)", circuitId, why)
                        onCloseFailed?.invoke()
                    }
            }
            pendingCloses[circuitId] = job
            job.invokeOnCompletion {
                synchronized(closeLock) {
                    // Audit circuit M4: identity removal — a stale job
                    // completing after stop() cleared the map must not
                    // evict a new session's close for the same circuit.
                    pendingCloses.remove(circuitId, job)
                }
            }
        }
    }

    /**
     * Sticky per-UID circuits: leave to Tor MaxCircuitDirtiness + KeepAliveIsolateSOCKSAuth.
     * Non-sticky idle: schedule grace then CLOSECIRCUIT IfUnused.
     */
    private fun maybeScheduleIdleClose(
        circuitId: String,
        removed: LiveStream?,
        now: Long,
        streamFailed: Boolean,
    ) {
        val circ = circuits[circuitId] ?: return
        val remaining = circ.streamIds - (removed?.info?.id ?: "")
        val socks = circ.socksUsername ?: removed?.socksUsername
        val sticky = circ.stickyAuth || isStickySocksAuth(socks)
        val longLived = sticky || circ.longLived ||
            (removed?.succeededAtMs?.let { now - it >= LONG_LIVED_MS } == true) ||
            remaining.isNotEmpty()
        circuits[circuitId] = circ.copy(
            streamIds = remaining,
            lastActivityMs = now,
            stickyAuth = sticky,
            longLived = longLived,
            socksUsername = socks ?: circ.socksUsername,
        )
        if (remaining.isNotEmpty()) {
            pendingIdleClose.remove(circuitId)
            return
        }
        if (sticky || longLived) {
            pendingIdleClose.remove(circuitId)
            return
        }
        // Only non-auth / ephemeral circuits get soft teardown.
        if (streamFailed) {
            // Async (#11): this runs inside the event collector.
            // Audit circuit M5: keep the circuit entry until Tor acks
            // the close; a failed close re-arms idle-close instead of
            // forgetting a circuit Tor still holds.
            scheduleCloseCircuit(
                circuitId,
                ifUnused = true,
                why = "stream FAILED",
                onClosed = { forgetCircuitIfStillIdle(circuitId) },
                onCloseFailed = { rearmIdleClose(circuitId) },
            )
        } else {
            pendingIdleClose.putIfAbsent(circuitId, now + IDLE_GRACE_MS)
        }
    }

    /**
     * Audit circuit M5: ack-driven forget — drop the pending arm and the
     * circuit entry ONLY when Tor acked the close AND the circuit is
     * still idle-closable (a stream may have landed while in flight).
     */
    private fun forgetCircuitIfStillIdle(circuitId: String) {
        pendingIdleClose.remove(circuitId)
        val cur = circuits[circuitId] ?: return
        if (cur.streamIds.isEmpty() && !cur.stickyAuth && !cur.longLived) {
            circuits.remove(circuitId)
            publish()
        }
    }

    /** Audit circuit M5: failed close — re-arm one idle grace instead of forgetting. */
    private fun rearmIdleClose(circuitId: String) {
        val cur = circuits[circuitId] ?: return
        if (cur.streamIds.isEmpty() && !cur.stickyAuth && !cur.longLived) {
            pendingIdleClose[circuitId] = System.currentTimeMillis() + IDLE_GRACE_MS
        }
    }

    private fun flushIdleCloses() {
        if (!control.isConnected) {
            pendingIdleClose.clear()
            return
        }
        val now = System.currentTimeMillis()
        val due = pendingIdleClose.entries.filter { it.value <= now }.map { it.key }
        for (id in due) {
            val circ = circuits[id]
            if (circ == null) {
                pendingIdleClose.remove(id)
                continue
            }
            if (circ.streamIds.isNotEmpty() || circ.stickyAuth || circ.longLived) {
                pendingIdleClose.remove(id)
                continue
            }
            // Async (#11): keyed/coalesced — a slow close no longer stalls
            // the poll loop behind the next due circuit's 30s command.
            // Audit circuit M5: entries stay until ack (the pending arm
            // remains due meanwhile; duplicate flushes coalesce into the
            // in-flight job). Failure re-arms via rearmIdleClose.
            scheduleCloseCircuit(
                id,
                ifUnused = true,
                why = "idle grace",
                onClosed = { forgetCircuitIfStillIdle(id) },
                onCloseFailed = { rearmIdleClose(id) },
            )
        }
    }

    private fun streamLongLived(streamId: String, now: Long): Boolean {
        val s = streams[streamId] ?: return false
        val at = s.succeededAtMs ?: return false
        return now - at >= LONG_LIVED_MS
    }

    /**
     * Close circuits for a UID only when we have a reliable signal the app is gone
     * (package removed / force-stop restarted) — never from runningAppProcesses polls.
     */
    private fun reapUidIfKnown(uid: Int) {
        if (uid < 0 || uid == Process.myUid()) return
        // Close every NEWNYM epoch for this UID (`u{uid}` and `u{uid}-nN`).
        val users = LinkedHashSet<String>()
        streams.values.forEach { s ->
            val name = s.socksUsername ?: s.info.socksUsername
            if (name != null && TunnelEndpoints.uidFromSocksUser(name) == uid) users.add(name)
        }
        circuits.values.forEach { c ->
            val name = c.socksUsername
            if (name != null && TunnelEndpoints.uidFromSocksUser(name) == uid) users.add(name)
        }
        if (users.isEmpty()) {
            // Still try current-epoch token (control may not have listed yet).
            users.add(TunnelEndpoints.socksUserForUid(uid))
        }
        users.forEach { closeAuthDomain(it) }
    }

    private fun closeAuthDomain(socksUser: String) {
        Timber.i("App gone — closing circuits for socks auth $socksUser")
        // Audit circuit L3: the old body bypassed the keyed machinery —
        // sequential blocking CLOSESTREAM/CLOSECIRCUIT on the reap
        // coroutine (racing any in-flight idle-close for the same
        // circuit) and dropped local entries regardless of Tor's ack.
        if (!control.isConnected) {
            // No classic control (Arti/disconnected): no ack is possible,
            // so local forget is the only cleanup available.
            streams.entries.removeIf { (_, v) ->
                v.socksUsername == socksUser || v.info.socksUsername == socksUser
            }
            circuits.entries.removeIf { (_, v) -> v.socksUsername == socksUser }
            publish()
            return
        }
        // Streams: one async pass; each entry is dropped when its close
        // attempt completes (ack or failure — refresh reconciles the rest).
        val doomedStreams = streams.values
            .filter { it.socksUsername == socksUser || it.info.socksUsername == socksUser }
            .map { it.info.id }
        if (doomedStreams.isNotEmpty()) {
            scope.launch {
                for (streamId in doomedStreams) {
                    control.closeStream(streamId, TorControlCatalog.StreamEndReason.DONE)
                        .onFailure {
                            Timber.d(it, "CLOSESTREAM %s on app-gone reap", streamId)
                        }
                    streams.remove(streamId)
                    publish()
                }
            }
        }
        // Circuits: routed through the keyed/coalesced close machinery.
        // Entries drop on ack; a failed close retains the entry and the
        // next GETINFO refresh reconciles it against Tor's live list.
        circuits.values.filter { it.socksUsername == socksUser }
            .forEach { c ->
                val circuitId = c.info.id
                scheduleCloseCircuit(
                    circuitId,
                    ifUnused = true,
                    why = "app gone ($socksUser)",
                    onClosed = {
                        pendingIdleClose.remove(circuitId)
                        circuits.remove(circuitId)
                        publish()
                    },
                )
            }
    }

    private fun registerPackageReceiver() {
        if (packageReceiver != null) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context?, intent: Intent?) {
                val uid = intent?.getIntExtra(Intent.EXTRA_UID, -1) ?: -1
                scope.launch { reapUidIfKnown(uid) }
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_RESTARTED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addAction(Intent.ACTION_PACKAGE_FULLY_REMOVED)
            addDataScheme("package")
        }
        ContextCompat.registerReceiver(
            context.applicationContext,
            receiver,
            filter,
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        packageReceiver = receiver
    }

    private fun unregisterPackageReceiver() {
        packageReceiver?.let {
            runCatching { context.applicationContext.unregisterReceiver(it) }
        }
        packageReceiver = null
    }

    // Audit circuit L4: the two StateFlows are published as a pair; the
    // lock makes the assignment atomic w.r.t. pair readers
    // (liveSnapshot). Full mutation+publish locking was assessed and
    // rejected: mutations happen at many sites (collector, poll, hops,
    // close callbacks) already under hopsLock/closeLock in places —
    // nesting a global lock across all of them risks lock-order
    // deadlock for a cosmetic-grade consistency gain. The remaining
    // readers are Compose collectors of the individual flows, where a
    // one-event skew between the two lists is invisible.
    private val publishLock = Any()

    private fun publish() {
        // Audit circuit M4: never republish after stop() cleared state.
        if (!running) return
        val circs = circuits.values.sortedBy { it.info.id }
        val strs = streams.values.sortedBy { it.info.id }
        synchronized(publishLock) {
            _circuits.value = circs
            _streams.value = strs
        }
    }

    /**
     * Audit circuit L4: atomically-read (circuits, streams) pair from the
     * same publish generation — for numeric consumers (snapshot counts)
     * that must not mix a new circuit list with a stale stream list.
     */
    fun liveSnapshot(): Pair<List<LiveCircuit>, List<LiveStream>> =
        synchronized(publishLock) { _circuits.value to _streams.value }

    companion object {
        /** Streams SUCCEEDED this long count as background / long-lived. */
        const val LONG_LIVED_MS = 60_000L
        /** Wait before CLOSECIRCUIT on non-sticky idle circuits (lets Tor reuse briefly). */
        const val IDLE_GRACE_MS = 45_000L
        private const val APP_POLL_MS = 60_000L
        private const val DORMANT_POLL_MS = 120_000L

        fun isStickySocksAuth(username: String?): Boolean {
            if (username.isNullOrBlank()) return false
            // Per-UID app tokens + dedicated DNSCrypt / hev static tokens.
            if (TunnelEndpoints.uidFromSocksUser(username) != null) return true
            if (username == TunnelEndpoints.SOCKS_DNSCRYPT_USER) return true
            if (username.startsWith("dnscrypt-n")) return true // onionmasq NEWNYM rotate
            if (username == TunnelEndpoints.SOCKS_ISOLATION_USER) return true
            if (username == TunnelEndpoints.SOCKS_PAC_USER) return true
            if (username.startsWith("pac")) return true
            return false
        }
    }
}
