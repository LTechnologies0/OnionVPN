package ltechnologies.onionphone.onionvpn

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import ltechnologies.onionphone.onionvpn.core.dnscrypt.DnsCryptProcessManager
import ltechnologies.onionphone.onionvpn.core.model.TorEngine
import ltechnologies.onionphone.onionvpn.core.model.TunDataPlane
import ltechnologies.onionphone.onionvpn.core.model.TunnelPhase
import ltechnologies.onionphone.onionvpn.core.model.TunnelPreferences
import ltechnologies.onionphone.onionvpn.core.model.TunnelSnapshot
import ltechnologies.onionphone.onionvpn.core.tor.TorProcessManager
import ltechnologies.onionphone.onionvpn.core.vpn.forwarder.TunDataPlaneFactory
import ltechnologies.onionphone.onionvpn.prefs.TunnelPreferencesStore
import ltechnologies.onionphone.onionvpn.tunnel.TunnelOrchestrator
import timber.log.Timber

@HiltViewModel
class MainViewModel @Inject constructor(
    @ApplicationContext private val appContext: Context,
    private val orchestrator: TunnelOrchestrator,
    private val preferencesStore: TunnelPreferencesStore,
    private val tor: TorProcessManager,
    private val dnsCrypt: DnsCryptProcessManager,
) : ViewModel() {
    val snapshot: StateFlow<TunnelSnapshot> = orchestrator.snapshot.stateIn(
        scope = viewModelScope,
        started = SharingStarted.Eagerly,
        initialValue = TunnelSnapshot(),
    )

    val preferences: StateFlow<TunnelPreferences> = preferencesStore.preferences.stateIn(
        scope = viewModelScope,
        started = SharingStarted.Eagerly,
        initialValue = TunnelPreferences(),
    )

    /** Serializes start/stop/restart/nym so toddler button-mashing cannot interleave. */
    private val actionMutex = Mutex()
    private var restartJob: Job? = null

    /** First DataStore emission (not the Compose initialValue). */
    suspend fun awaitStoredPreferences(): TunnelPreferences = preferencesStore.preferences.first()

    /**
     * DEBUG MCP path: persist engine/plane from intent extras before auto-start so we do not
     * race the broadcast receiver's async DataStore write (which previously left LITTLE_T running).
     */
    suspend fun applyDebugTunnelIntent(engineRaw: String?, planeRaw: String?): TunnelPreferences {
        val engine = TorEngine.fromPreference(engineRaw ?: TorEngine.ARTI.name)
        val requested = TunDataPlane.fromPreference(planeRaw ?: TunDataPlane.ONIONMASQ.name)
        val plane = TunDataPlaneFactory.resolve(appContext, requested, engine)
        preferencesStore.update { prefs ->
            prefs.copy(
                torEngine = engine,
                tunDataPlane = plane,
                appLockEnabled = false,
                autoStartOnAppLaunch = true,
                killSwitchEnabled = true,
                // Preserve allowAdbClearnetLeak — do not sticky-enable shell clearnet.
            )
        }
        return preferencesStore.preferences.first()
    }

    fun currentTorSocksPort(): Int? = tor.currentProbeSocksPort()

    fun prepareVpnPermission(activity: Activity): Intent? = VpnService.prepare(activity)

    fun startTunnel() {
        viewModelScope.launch {
            actionMutex.withLock {
                val snap = snapshot.value
                if (!snap.canStart) {
                    Timber.w("startTunnel ignored — phase=%s", snap.phase)
                    return@withLock
                }
                orchestrator.start(preferences.value)
            }
        }
    }

    /** Idle / Error only — do not interrupt Connected, Blocking, or in-flight start. */
    fun shouldAutoStartTunnel(prefs: TunnelPreferences, snap: TunnelSnapshot = snapshot.value): Boolean {
        if (!prefs.autoStartOnAppLaunch) return false
        return when (snap.phase) {
            TunnelPhase.Idle, TunnelPhase.Error -> true
            else -> false
        }
    }

    fun stopTunnel() {
        viewModelScope.launch {
            actionMutex.withLock {
                val snap = snapshot.value
                if (!snap.canStop) {
                    Timber.w("stopTunnel ignored — phase=%s", snap.phase)
                    return@withLock
                }
                restartJob?.cancel()
                restartJob = null
                orchestrator.stop()
            }
        }
    }

    fun newNym() {
        viewModelScope.launch {
            actionMutex.withLock {
                val snap = snapshot.value
                if (!snap.canNewNym) {
                    Timber.w(
                        "newNym ignored — phase=%s refreshing=%s",
                        snap.phase,
                        snap.identityRefreshing,
                    )
                    return@withLock
                }
                orchestrator.newNym()
            }
        }
    }

    fun savePreferences(prefs: TunnelPreferences, restartIfConnected: Boolean = true) {
        // Flip diagnostics gate before the mutex — tunnel start / live-apply can hold it.
        if (prefs.noLogsEnabled != preferences.value.noLogsEnabled) {
            ltechnologies.onionphone.onionvpn.core.model.observability.DiagnosticsGate
                .setNoLogsEnabled(prefs.noLogsEnabled)
        }
        viewModelScope.launch {
            actionMutex.withLock {
                val previous = preferences.value
                if (prefs == previous && !restartIfConnected) {
                    return@withLock
                }
                // Merge into current store so a concurrent tun_data_plane write isn't clobbered
                // by an older Settings snapshot (and vice versa for no_logs).
                preferencesStore.update { current ->
                    prefs.copy(
                        // Service may have just persisted plane; keep newer store value if
                        // Settings draft still has the pre-start plane.
                        tunDataPlane = when {
                            prefs.tunDataPlane != previous.tunDataPlane -> prefs.tunDataPlane
                            else -> current.tunDataPlane
                        },
                        // Torrc audit #5: same stale-draft guard for the torrc
                        // fragment (saved via its own editor path, not Settings
                        // draft commits) so a later settings change cannot
                        // silently clobber it with the old snapshot value.
                        torrcUserFragment = when {
                            prefs.torrcUserFragment != previous.torrcUserFragment ->
                                prefs.torrcUserFragment
                            else -> current.torrcUserFragment
                        },
                        // Same stale-draft guard for the dnscrypt.toml
                        // fragment (its own editor path, DNSCrypt audit #3).
                        dnsCryptTomlUserFragment = when {
                            prefs.dnsCryptTomlUserFragment != previous.dnsCryptTomlUserFragment ->
                                prefs.dnsCryptTomlUserFragment
                            else -> current.dnsCryptTomlUserFragment
                        },
                        killSwitchEnabled = true,
                    )
                }
                val phase = snapshot.value.phase
                when {
                    restartIfConnected &&
                        (phase == TunnelPhase.Connected || phase == TunnelPhase.Blocking) -> {
                        enqueueRestartLocked(prefs)
                    }
                    phase == TunnelPhase.Connected -> {
                        if (prefs == previous) return@withLock
                        // Live apply without full tunnel restart (Orbot-style SETCONF where possible).
                        orchestrator.applyCircuitTiming(prefs)
                        withContext(Dispatchers.IO) {
                            tor.setBridgesLive(prefs.torBridges)
                            tor.setNodePrefsLive(
                                prefs.torEntryNodes,
                                prefs.torExitNodes,
                                prefs.torExcludeNodes,
                            )
                            if (dnsCrypt.isRunning()) {
                                // Audit DNSCrypt #4: a failed soft restart (after the
                                // manager's last-known-good retry) must not leave a
                                // Connected tunnel with dead DNSCrypt that is only
                                // logged — escalate to a full restart, whose start
                                // pipeline fails closed into Blocking on bad prefs.
                                dnsCrypt.applyPreferences(prefs.dnsCryptServerName, prefs)
                                    .onFailure {
                                        Timber.e(it, "Live DNSCrypt prefs apply failed — restarting tunnel")
                                        enqueueRestartLocked(prefs)
                                    }
                            }
                        }
                    }
                }
            }
        }
    }

    /**
     * Torrc audit #5: the editor edits the persisted user FRAGMENT (merged
     * last by TorConfigWriter), not the generated torrc file — direct file
     * writes were overwritten by the next start's regeneration.
     */
    suspend fun readTorrc(): String =
        preferencesStore.preferences.first().torrcUserFragment

    /**
     * DNSCrypt audit #3: the editor edits the persisted user FRAGMENT
     * (merged into the top-level table by DnsCryptConfigWriter), not the
     * generated dnscrypt-proxy.toml — direct file writes vanished on the
     * next start's regeneration.
     */
    suspend fun readDnsCryptToml(): String =
        preferencesStore.preferences.first().dnsCryptTomlUserFragment

    /**
     * Validates + persists the torrc fragment; returns false (no persist)
     * when the fragment is invalid so the editor can keep the draft open
     * with an error (torrc audit #5). On success, a Connected/Blocking
     * tunnel restarts so the regenerated torrc picks the fragment up.
     */
    fun saveTorrc(content: String): Boolean {
        val canonical = runCatching {
            ltechnologies.onionphone.onionvpn.core.tor.config.TorConfigWriter
                .validateUserFragment(content)
        }.getOrElse { e ->
            Timber.w(e, "torrc fragment rejected")
            return false
        }
        viewModelScope.launch {
            actionMutex.withLock {
                preferencesStore.update { it.copy(torrcUserFragment = canonical) }
                if (snapshot.value.phase == TunnelPhase.Connected ||
                    snapshot.value.phase == TunnelPhase.Blocking
                ) {
                    // Fresh read: the stateIn StateFlow may lag the store
                    // edit; the restart must capture the new fragment.
                    enqueueRestartLocked(preferencesStore.preferences.first())
                }
            }
        }
        return true
    }

    /**
     * Validates + persists the dnscrypt.toml fragment; returns false (no
     * persist) when invalid so the editor keeps the draft open with an
     * error (DNSCrypt audit #3, mirroring [saveTorrc]). On success a
     * Connected/Blocking tunnel restarts so the regenerated toml picks
     * the fragment up.
     */
    fun saveDnsCryptToml(content: String): Boolean {
        val canonical = runCatching {
            ltechnologies.onionphone.onionvpn.core.dnscrypt.config.DnsCryptConfigWriter
                .validateUserFragment(content)
        }.getOrElse { e ->
            Timber.w(e, "dnscrypt.toml fragment rejected")
            return false
        }
        viewModelScope.launch {
            actionMutex.withLock {
                preferencesStore.update { it.copy(dnsCryptTomlUserFragment = canonical) }
                if (snapshot.value.phase == TunnelPhase.Connected ||
                    snapshot.value.phase == TunnelPhase.Blocking
                ) {
                    enqueueRestartLocked(preferencesStore.preferences.first())
                }
            }
        }
        return true
    }

    /**
     * Coalesce stop→start: cancel any pending restart wait, stop once, wait for Idle, then start.
     * Must be called under [actionMutex].
     */
    private fun enqueueRestartLocked(prefs: TunnelPreferences) {
        restartJob?.cancel()
        restartJob = viewModelScope.launch {
            try {
                Timber.i("Coalesced tunnel restart begin")
                orchestrator.stop()
                val idle = withTimeoutOrNull(20_000L) {
                    snapshot.first {
                        it.phase == TunnelPhase.Idle || it.phase == TunnelPhase.Error
                    }
                }
                if (idle == null) {
                    Timber.w("Restart wait timed out — starting anyway")
                }
                kotlinx.coroutines.delay(400)
                actionMutex.withLock {
                    if (snapshot.value.canStart) {
                        orchestrator.start(prefs)
                    } else {
                        Timber.w("Restart aborted — phase=%s", snapshot.value.phase)
                    }
                }
            } catch (e: Exception) {
                Timber.w(e, "Coalesced restart cancelled or failed")
            }
        }
    }

}
