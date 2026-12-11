package ltechnologies.onionphone.onionvpn.core.dnscrypt

import android.content.Context
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import ltechnologies.onionphone.onionvpn.core.dnscrypt.config.DnsCryptConfigWriter
import ltechnologies.onionphone.onionvpn.core.dnscrypt.config.DnsCryptPublicResolvers
import ltechnologies.onionphone.onionvpn.core.dnscrypt.lifecycle.DnsCryptReadiness
import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import ltechnologies.onionphone.onionvpn.core.model.TunnelFailure
import ltechnologies.onionphone.onionvpn.core.model.TunnelPreferences
import ltechnologies.onionphone.onionvpn.core.model.TunnelRuntimePorts
import ltechnologies.onionphone.onionvpn.core.model.observability.MemoryHygiene
import ltechnologies.onionphone.onionvpn.core.model.observability.OpTrace
import ltechnologies.onionphone.onionvpn.core.model.stability.ProcessLogLevel
import timber.log.Timber

/**
 * Owns the dnscrypt-proxy native process (public DI façade at module root).
 *
 * **Start pipeline (ordered):**
 * 1. [stopInternal] + kill orphans
 * 2. [writeConfig] via [DnsCryptConfigWriter]
 * 3. [spawnProcess]
 * 4. [waitForListener] ([DnsCryptReadiness] + log hints)
 * 5. [waitForLiveServer] (upstream via Tor SOCKS)
 *
 * Imported by: TunnelModule, TunnelForegroundService, OnionVpnApplication.
 */
class DnsCryptProcessManager(
    private val context: Context,
) {
    @Volatile
    private var process: Process? = null
    private var logThread: Thread? = null
    private val listenerReady = AtomicBoolean(false)
    private val serverReady = AtomicBoolean(false)
    private var listenPort: Int? = null
    private var preferences: TunnelPreferences = TunnelPreferences()
    private var lastPorts: TunnelRuntimePorts? = null
    private var lastSocksOverride: Int? = null
    private var lastSocksUser: String? = null
    private var lastServerName: String = "cloudflare"

    /** Last state that started successfully; restored after a failed start (audit DNSCrypt #4). */
    private var lastGoodState: LifecycleState? = null
    private val lifecycleMutex = Mutex()
    private val lastClearCacheMs = AtomicLong(0L)

    val configDirectory: File
        get() = File(context.filesDir, "dnscrypt").also { it.mkdirs() }

    val configFile: File
        get() = File(configDirectory, "dnscrypt-proxy.toml")

    val binaryFile: File
        get() = File(context.applicationInfo.nativeLibraryDir, "libdnscrypt-proxy.so")

    /** Optional sink for UI log buffers (set by app layer). */
    var onLogLine: ((String) -> Unit)? = null

    /**
     * @param socksPortOverride when set (onionmasq SOCKS sidecar), proxy line uses this
     *   instead of [TunnelRuntimePorts.torDnsCryptSocksPort].
     * @param socksUserOverride IsolationToken username (NEWNYM rotates `dnscrypt-nN`).
     */
    suspend fun start(
        serverName: String = "cloudflare",
        ports: TunnelRuntimePorts,
        preferences: TunnelPreferences = TunnelPreferences(),
        socksPortOverride: Int? = null,
        socksUserOverride: String? = null,
    ): Result<Unit> = withContext(Dispatchers.IO) {
        lifecycleMutex.withLock {
            startLocked(serverName, ports, preferences, socksPortOverride, socksUserOverride)
        }
    }

    /**
     * Start body; caller MUST hold [lifecycleMutex] (audit HIGH #1). All
     * last* state is (re)read and persisted here at execution time, so a
     * queued apply/clear restart can neither rewind the SOCKS token epoch
     * nor resurrect DNSCrypt after stop().
     */
    private suspend fun startLocked(
        serverName: String,
        ports: TunnelRuntimePorts,
        preferences: TunnelPreferences,
        socksPortOverride: Int?,
        socksUserOverride: String?,
    ): Result<Unit> {
        // Always persist the IsolationToken actually written (epoch-aware fallback).
        val socksUser = socksUserOverride ?: TunnelEndpoints.dnsCryptSocksUser()
        // Monotonic epoch guard: never rewind to an older NEWNYM epoch than
        // the one currently persisted (a stale captured override would
        // silently put DNSCrypt back on the pre-NEWNYM circuit).
        if (isTokenRegression(socksUser, lastSocksUser)) {
            return Result.failure(
                TunnelFailure.DnsCrypt(
                    "start",
                    "refusing stale DNSCrypt SOCKS token epoch " +
                        "${socksEpochOf(socksUser)} < ${socksEpochOf(lastSocksUser)}",
                ),
            )
        }
        val preAttempt = LifecycleState(
            preferences = this@DnsCryptProcessManager.preferences,
            serverName = lastServerName,
            ports = lastPorts,
            socksOverride = lastSocksOverride,
            socksUser = lastSocksUser,
        )
        return OpTrace.stepSuspending("dnscrypt", "start", ProcessLogLevel.INFO) {
            this@DnsCryptProcessManager.preferences = preferences
            lastPorts = ports
            lastSocksOverride = socksPortOverride
            lastSocksUser = socksUser
            lastServerName = serverName.ifBlank { preferences.dnsCryptServerName }
            OpTrace.debug("dnscrypt", "stop_prior")
            stopInternal()
            killOrphanedProcesses()
            // Re-bind after stopInternal() which clears listenPort — otherwise
            // waitForLiveServer hits `listenPort ?: return` and skips upstream gate.
            listenPort = ports.dnsCryptListenPort
            listenerReady.set(false)
            serverReady.set(false)
            try {
                OpTrace.step("dnscrypt", "ensure_binary") { ensureExecutable(binaryFile) }
                OpTrace.step("dnscrypt", "write_config") {
                    writeConfig(lastServerName, ports, socksPortOverride, socksUser)
                }
                OpTrace.step("dnscrypt", "spawn") { spawnProcess() }
                OpTrace.stepSuspending("dnscrypt", "wait_listener") {
                    waitForListener(ports.dnsCryptListenPort)
                }
                OpTrace.stepSuspending("dnscrypt", "wait_server") {
                    waitForLiveServer(ports.dnsCryptListenPort)
                }
                OpTrace.info("dnscrypt", "listening on ${ports.dnsCryptListenPort}")
                Timber.i("DNSCrypt listening on ${ports.dnsCryptListenPort}")
                lastGoodState = LifecycleState(
                    preferences = preferences,
                    serverName = lastServerName,
                    ports = ports,
                    socksOverride = socksPortOverride,
                    socksUser = socksUser,
                )
                Result.success(Unit)
            } catch (error: CancellationException) {
                stopInternal()
                throw error
            } catch (error: Exception) {
                OpTrace.error("dnscrypt", "failed to start", error)
                Timber.e(error, "DNSCrypt failed to start")
                // Audit DNSCrypt #4: a failed (soft) restart must not leave
                // the persisted state pointing at the config that just
                // failed — restore the last state that actually ran so
                // retries/escalation start from known-good ground.
                val restore = stateToRestoreAfterFailure(preAttempt, lastGoodState)
                this@DnsCryptProcessManager.preferences = restore.preferences
                lastServerName = restore.serverName
                lastPorts = restore.ports
                lastSocksOverride = restore.socksOverride
                lastSocksUser = restore.socksUser
                stopInternal()
                Result.failure(TunnelFailure.fromThrowable(error, context = "dnscrypt.start"))
            }
        }
    }

    suspend fun stop() = withContext(Dispatchers.IO) {
        lifecycleMutex.withLock {
            OpTrace.stepSuspending("dnscrypt", "stop") {
                stopInternal()
                lastPorts = null
                lastSocksOverride = null
                lastSocksUser = null
                lastGoodState = null
            }
        }
    }

    fun isRunning(): Boolean = process?.isAlive == true

    /** Soft reconfigure while Connected — rewrite toml + restart with last SOCKS override. */
    suspend fun applyPreferences(
        serverName: String,
        preferences: TunnelPreferences,
    ): Result<Unit> = withContext(Dispatchers.IO) {
        // Audit HIGH #1: capture last* inside the mutex at execution time —
        // capturing at call time let a queued restart rewind the SOCKS
        // token (pre-NEWNYM) or resurrect DNSCrypt after stop() cleared
        // lastPorts.
        lifecycleMutex.withLock {
            val ports = lastPorts ?: return@withLock Result.failure(
                TunnelFailure.DnsCrypt("reconfigure", "DNSCrypt has no runtime ports"),
            )
            // Audit DNSCrypt #4: preflight-generate the candidate toml
            // BEFORE startLocked stops the running process. Deterministic
            // writer rejections (require_* #2, fragment #3) then fail with
            // the working DNSCrypt untouched instead of killing it first.
            val candidateUser = lastSocksUser ?: TunnelEndpoints.dnsCryptSocksUser()
            try {
                DnsCryptConfigWriter.write(
                    configDirectory = configDirectory.absolutePath,
                    serverName = serverName.ifBlank { preferences.dnsCryptServerName },
                    listenPort = ports.dnsCryptListenPort,
                    torSocksPort = lastSocksOverride?.takeIf { it > 0 } ?: ports.torDnsCryptSocksPort,
                    torDnsPort = ports.torDnsPort,
                    preferences = preferences,
                    socksUser = candidateUser,
                )
            } catch (error: Exception) {
                Timber.w(error, "DNSCrypt live-apply preflight failed — running process untouched")
                return@withLock Result.failure(
                    TunnelFailure.fromThrowable(error, context = "dnscrypt.applyPreferences"),
                )
            }
            val first = startLocked(
                serverName,
                ports,
                preferences,
                socksPortOverride = lastSocksOverride,
                socksUserOverride = lastSocksUser,
            )
            if (first.isSuccess) {
                return@withLock first
            }
            // Audit DNSCrypt #4: soft restart killed the working process —
            // retry once with the last state that actually ran.
            val good = lastGoodState
            if (!shouldRetryWithLastGood(firstFailed = true, lastGood = good)) {
                return@withLock first
            }
            Timber.w(
                first.exceptionOrNull(),
                "DNSCrypt live-apply failed — retrying last-known-good config",
            )
            startLocked(
                good!!.serverName,
                ports,
                good.preferences,
                socksPortOverride = good.socksOverride,
                socksUserOverride = good.socksUser,
            )
        }
    }

    /**
     * Tor CLEARDNSCACHE / NEWNYM parity for dnscrypt-proxy.
     *
     * Upstream keeps the query cache in memory only and has no flush RPC — a soft
     * restart is the supported way to drop cached A/AAAA that could otherwise stick
     * across circuit identity changes (deanonymization via sticky DNS).
     */
    suspend fun clearQueryCache(): Result<Unit> = withContext(Dispatchers.IO) {
        // Audit HIGH #1: capture last* inside the mutex at execution time
        // (see applyPreferences) — also re-checks running state under the
        // lock so a queued clear cannot resurrect DNSCrypt after stop().
        lifecycleMutex.withLock {
            val ports = lastPorts
            if (ports == null || !isRunning()) {
                return@withLock Result.success(Unit)
            }
            // Audit DNSCrypt #12: the cooldown timestamp is recorded only
            // AFTER a successful restart (below). Previously the CAS-up-front
            // burned the cooldown on failure too, so a failed clear silently
            // suppressed the retry/upstream recovery for 5s while reporting
            // success on the next chained call. A skip=success now honestly
            // means "a restart succeeded within the cooldown window".
            if (shouldSkipClearForCooldown(
                    nowMs = System.currentTimeMillis(),
                    lastClearMs = lastClearCacheMs.get(),
                    cooldownMs = CLEAR_CACHE_COOLDOWN_MS,
                )
            ) {
                Timber.d("DNSCrypt clearQueryCache skipped — cooldown")
                return@withLock Result.success(Unit)
            }
            Timber.i("DNSCrypt clearQueryCache — soft restart (flush in-memory DNS cache)")
            val first = startLocked(
                lastServerName,
                ports,
                preferences,
                socksPortOverride = lastSocksOverride,
                socksUserOverride = lastSocksUser,
            )
            if (first.isSuccess) {
                lastClearCacheMs.set(System.currentTimeMillis())
                return@withLock first
            }
            // Audit DNSCrypt #4: retry once with the last-known-good state
            // (same config that was running) before reporting failure.
            val good = lastGoodState
            if (!shouldRetryWithLastGood(firstFailed = true, lastGood = good)) {
                return@withLock first
            }
            Timber.w(
                first.exceptionOrNull(),
                "DNSCrypt clearQueryCache restart failed — retrying last-known-good config",
            )
            val retry = startLocked(
                good!!.serverName,
                ports,
                good.preferences,
                socksPortOverride = good.socksOverride,
                socksUserOverride = good.socksUser,
            )
            if (retry.isSuccess) {
                lastClearCacheMs.set(System.currentTimeMillis())
            }
            retry
        }
    }

    private fun spawnProcess() {
        val command = listOf(
            binaryFile.absolutePath,
            "-config",
            configFile.absolutePath,
            // Pinned dnscrypt-proxy: the -netprobe-timeout flag (main.go,
            // flag.Int default 60, always non-nil) unconditionally overrides
            // toml netprobe_timeout — so the 120-try budget must be passed
            // here, not in the toml. Value is a retry count (1s apart).
            "-netprobe-timeout",
            "120",
        )
        process = ProcessBuilder(command)
            .directory(configDirectory)
            .redirectErrorStream(true)
            .start()
        startLogPump(process!!)
    }

    private fun startLogPump(proc: Process) {
        logThread = Thread {
            val reader = proc.inputStream.bufferedReader()
            try {
                while (!Thread.currentThread().isInterrupted) {
                    val line = try {
                        readLineBounded(reader, MAX_LOG_LINE_CHARS)
                    } catch (e: java.io.IOException) {
                        // Oversized line (audit DNSCrypt #5, torrc #8 shape):
                        // drain to end-of-line and keep pumping — a dead pump
                        // fills dnscrypt-proxy's stderr pipe and stalls it.
                        if (!skipLogLineRemainder(reader)) break
                        continue
                    }
                    if (line == null) break
                    // Hints FIRST (audit DNSCrypt #5): readiness must be set
                    // even if a logging sink throws. Per-sink isolation: a
                    // throwing Timber tree or onLogLine sink never kills
                    // draining or hint processing.
                    runCatching {
                        val (listener, server) = DnsCryptReadiness.hintsFromLogLine(line)
                        if (listener) listenerReady.set(true)
                        if (server) serverReady.set(true)
                    }
                    runCatching { Timber.tag(LOG_TAG).d(line) }
                    runCatching { onLogLine?.invoke(line) }
                }
            } catch (error: Exception) {
                // destroyForcibly() closes the pipe while the process may still look alive.
                // Captured `proc`, not the mutable field (audit DNSCrypt #5):
                // after a respawn the field points at the NEW process and an
                // old pump's death would be misclassified.
                val intentional =
                    error is java.io.InterruptedIOException ||
                        error.message?.contains("interrupted by close", ignoreCase = true) == true ||
                        !proc.isAlive
                if (!intentional) {
                    Timber.w(error, "DNSCrypt log reader stopped unexpectedly")
                }
            } finally {
                runCatching { reader.close() }
            }
        }.apply {
            name = "dnscrypt-log"
            isDaemon = true
            start()
        }
    }

    /**
     * Drain the remainder of an oversized line after a bounded-read
     * overflow (bounded total skip). Returns false at EOF/stream error.
     */
    private fun skipLogLineRemainder(reader: java.io.Reader): Boolean {
        var skipped = 0
        while (skipped < MAX_LOG_LINE_SKIP_CHARS) {
            val c = try {
                reader.read()
            } catch (e: java.io.IOException) {
                return false
            }
            if (c < 0) return false
            skipped++
            if (c == '\n'.code) return true
        }
        return true
    }

    private suspend fun waitForLiveServer(
        listenPort: Int,
        timeoutMs: Long = 120_000,
        pollMs: Long = 500,
    ) {
        require(listenPort > 0) { "DNSCrypt listenPort required for upstream wait" }
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (!kotlin.coroutines.coroutineContext.isActive) {
                throw CancellationException("DNSCrypt server wait cancelled")
            }
            if (process?.isAlive != true) {
                throw TunnelFailure.DnsCrypt(
                    "upstream",
                    "DNSCrypt process exited before upstream was ready",
                )
            }
            if (serverReady.get()) {
                Timber.i("DNSCrypt upstream server ready")
                return
            }
            if (DnsCryptReadiness.probeResolvesExample(listenPort)) {
                serverReady.set(true)
                Timber.i("DNSCrypt upstream ready (DNS probe)")
                return
            }
            // force_tcp=true — TCP DNS probe catches upstream when UDP is muted.
            if (DnsCryptReadiness.probeResolvesExampleTcp(listenPort)) {
                serverReady.set(true)
                Timber.i("DNSCrypt upstream ready (TCP DNS probe)")
                return
            }
            delay(pollMs)
        }
        throw TunnelFailure.DnsCrypt(
            "upstream",
            "DNSCrypt upstream timed out after ${timeoutMs}ms (SafeSocks/Tor proxy?)",
        )
    }

    private suspend fun waitForListener(
        port: Int,
        timeoutMs: Long = 60_000,
        pollMs: Long = 250,
    ) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (!kotlin.coroutines.coroutineContext.isActive) {
                throw CancellationException("DNSCrypt listener wait cancelled")
            }
            if (process?.isAlive != true) {
                throw TunnelFailure.DnsCrypt(
                    "listen",
                    "DNSCrypt process exited before listener was ready on port $port",
                )
            }
            if (listenerReady.get() ||
                DnsCryptReadiness.probeLocalTcp(port) ||
                DnsCryptReadiness.probeLocalDns(port)
            ) {
                return
            }
            delay(pollMs)
        }
        throw TunnelFailure.DnsCrypt(
            "listen",
            "DNSCrypt listener timed out on port $port after ${timeoutMs}ms",
        )
    }

    private fun ensureExecutable(file: File) {
        if (!file.exists()) {
            throw TunnelFailure.DnsCrypt("start", "Binary missing at ${file.absolutePath}")
        }
        if (!file.canExecute()) {
            if (!file.setExecutable(true, false)) {
                throw TunnelFailure.DnsCrypt(
                    "start",
                    "Cannot set executable bit on ${file.absolutePath}",
                )
            }
        }
    }

    private fun writeConfig(
        serverName: String,
        ports: TunnelRuntimePorts,
        socksPortOverride: Int? = null,
        socksUserOverride: String? = null,
    ) {
        seedPublicResolversCache()
        val socks = socksPortOverride?.takeIf { it > 0 } ?: ports.torDnsCryptSocksPort
        configFile.writeText(
            DnsCryptConfigWriter.write(
                configDirectory = configDirectory.absolutePath,
                serverName = serverName,
                listenPort = ports.dnsCryptListenPort,
                torSocksPort = socks,
                torDnsPort = ports.torDnsPort,
                preferences = preferences,
                socksUser = socksUserOverride ?: TunnelEndpoints.dnsCryptSocksUser(),
            ),
        )
        File(configDirectory, DnsCryptConfigWriter.BLOCKED_NAMES_FILE).writeText(
            DnsCryptConfigWriter.blockedNamesFileContent(),
        )
    }

    /**
     * Seed offline source caches (public-resolvers + relays, each with its
     * minisig) so sources work before any network refresh.
     *
     * Audit DNSCrypt #7: seed ONLY when absent (an existing file may be a
     * proxy-refreshed catalog — overwriting it every start clobbered the
     * refresh back to the bundled snapshot AND reset its mtime, so the
     * 72h refresh_delay clock restarted on every start and the catalog
     * never actually refreshed). Writes are atomic via temp sibling +
     * rename so a killed start cannot leave a truncated cache that the
     * proxy would then parse as authoritative. relays.md was previously
     * never seeded at all, leaving anonymized mode with no offline relay
     * list despite the [sources.'relays'] cache_file being configured.
     */
    private fun seedPublicResolversCache() {
        for (name in SOURCE_CACHE_FILES) {
            val dest = File(configDirectory, name)
            if (!shouldSeedSourceCache(dest.exists(), dest.length())) continue
            val tmp = File(configDirectory, "$name.tmp-seed")
            runCatching {
                context.assets.open(name).use { input ->
                    tmp.outputStream().use { output -> input.copyTo(output) }
                }
                if (!tmp.renameTo(dest)) {
                    tmp.delete()
                    throw java.io.IOException("rename seed failed for $name")
                }
            }.onFailure { err ->
                Timber.w(err, "Failed to seed DNSCrypt asset %s", name)
                runCatching { tmp.delete() }
            }
        }
    }

    /** Persisted lifecycle tuple (last-known-good tracking, audit DNSCrypt #4). */
    internal data class LifecycleState(
        val preferences: TunnelPreferences,
        val serverName: String,
        val ports: TunnelRuntimePorts?,
        val socksOverride: Int?,
        val socksUser: String?,
    )

    companion object {
        const val LOG_TAG = "dnscrypt"

        /** Log-pump line cap (audit DNSCrypt #5; mirrors torrc #8's 8KiB). Module-local: core:dnscrypt must not depend on core:tor's transport reader. */
        internal const val MAX_LOG_LINE_CHARS = 8_192
        internal const val MAX_LOG_LINE_SKIP_CHARS = 4 * 1024 * 1024

        /**
         * `readLine()` parity (CRLF stripped, partial final line at EOF
         * returned, null only at clean EOF) but throws [java.io.IOException]
         * past [maxChars] so a newline-free spewing process cannot grow
         * memory without bound (audit DNSCrypt #5).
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
                    throw java.io.IOException("dnscrypt log line exceeded $maxChars chars")
                }
            }
            if (sb.isNotEmpty() && sb[sb.lastIndex] == '\r') {
                sb.setLength(sb.lastIndex)
            }
            return sb.toString()
        }

        /** State to restore after a failed start: last good if any, else the pre-attempt state. */
        internal fun stateToRestoreAfterFailure(
            preAttempt: LifecycleState,
            lastGood: LifecycleState?,
        ): LifecycleState = lastGood ?: preAttempt

        /** Soft restarts retry once with last-good; plain starts never do (NEWNYM token semantics). */
        internal fun shouldRetryWithLastGood(firstFailed: Boolean, lastGood: LifecycleState?): Boolean =
            firstFailed && lastGood != null
        /** Avoid thrashing on Wi‑Fi blips that chain CLEARDNSCACHE + soft recovery. */
        internal const val CLEAR_CACHE_COOLDOWN_MS = 5_000L

        /** True while [nowMs] is within [cooldownMs] of the last successful clear (audit DNSCrypt #12). */
        internal fun shouldSkipClearForCooldown(nowMs: Long, lastClearMs: Long, cooldownMs: Long): Boolean =
            nowMs - lastClearMs < cooldownMs

        /** Bounded process-stop waits (audit DNSCrypt #6). */
        private const val PROCESS_STOP_WAIT_MS = 2_000L
        private const val LOG_PUMP_JOIN_MS = 2_000L

        /** Anonymized-DNS relay source cache (writer's [sources.'relays'] cache_file). */
        internal const val RELAYS_CACHE_FILE = "relays.md"

        /** Source cache files seeded offline (audit DNSCrypt #7). */
        internal val SOURCE_CACHE_FILES: List<String> = listOf(
            DnsCryptPublicResolvers.SOURCE_CACHE_FILE,
            "${DnsCryptPublicResolvers.SOURCE_CACHE_FILE}.minisig",
            RELAYS_CACHE_FILE,
            "$RELAYS_CACHE_FILE.minisig",
        )

        /** Seed only absent/empty caches — never clobber a refreshed catalog (audit DNSCrypt #7). */
        internal fun shouldSeedSourceCache(destExists: Boolean, destLength: Long): Boolean =
            !destExists || destLength == 0L

        /** NEWNYM epoch encoded in a DNSCrypt SOCKS username ("dnscrypt" -> 0, "dnscrypt-n12" -> 12). */
        internal fun socksEpochOf(user: String?): Int {
            if (user == null || user == TunnelEndpoints.SOCKS_DNSCRYPT_USER) return 0
            return user.removePrefix("dnscrypt-n").toIntOrNull() ?: 0
        }

        /**
         * True when [candidate] would rewind the persisted token epoch
         * (audit HIGH #1). No current token -> never a regression.
         */
        internal fun isTokenRegression(candidate: String?, current: String?): Boolean {
            if (current == null) return false
            return socksEpochOf(candidate) < socksEpochOf(current)
        }
    }

    private fun stopInternal() {
        // Audit DNSCrypt #6: capture handles first (never lose the process
        // handle to an interrupt), reset readiness, then destroy -> timed
        // wait -> destroyForcibly -> timed wait. The old code called
        // unbounded waitFor() while holding lifecycleMutex: a process that
        // ignored destroyForcibly wedged every later lifecycle call, and
        // an InterruptedException silently dropped the handle of a
        // possibly-live process.
        val proc = process
        process = null
        val pump = logThread
        logThread = null
        listenerReady.set(false)
        serverReady.set(false)
        listenPort = null
        if (proc != null) {
            runCatching { proc.destroy() }
            if (!waitForProcessExit(proc, PROCESS_STOP_WAIT_MS)) {
                runCatching { proc.destroyForcibly() }
                if (!waitForProcessExit(proc, PROCESS_STOP_WAIT_MS)) {
                    Timber.w("dnscrypt-proxy did not exit after destroyForcibly — releasing handle")
                }
            }
        }
        // Join the pump (bounded): process death closes the pipe so a
        // blocked reader sees EOF and exits; interrupt alone never
        // unblocks a pipe read, and an unjoined pump from a previous
        // spawn could race the next process's readiness flags.
        pump?.interrupt()
        if (pump != null) {
            runCatching { pump.join(LOG_PUMP_JOIN_MS) }
            if (pump.isAlive) {
                Timber.w("dnscrypt log pump still alive after join window — left as daemon")
            }
        }
        MemoryHygiene.afterHeavyWork("dnscrypt_stop")
    }

    private fun waitForProcessExit(proc: Process, timeoutMs: Long): Boolean {
        return try {
            proc.waitFor(timeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS)
        } catch (error: InterruptedException) {
            Thread.currentThread().interrupt()
            !proc.isAlive
        }
    }

    private fun killOrphanedProcesses() {
        runCatching {
            val proc = ProcessBuilder("pkill", "-f", "--", binaryFile.name)
                .redirectErrorStream(true)
                .start()
            try {
                proc.inputStream.use { it.readBytes() }
                proc.waitFor()
            } finally {
                proc.destroyForcibly()
            }
        }
    }
}
