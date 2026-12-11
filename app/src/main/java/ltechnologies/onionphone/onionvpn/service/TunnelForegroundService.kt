package ltechnologies.onionphone.onionvpn.service

import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import dagger.hilt.android.AndroidEntryPoint
import javax.inject.Inject
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import ltechnologies.onionphone.onionvpn.BuildConfig
import ltechnologies.onionphone.onionvpn.core.dnscrypt.DnsCryptProcessManager
import ltechnologies.onionphone.onionvpn.core.model.DnsResolverMode
import ltechnologies.onionphone.onionvpn.core.model.FirewallDefaultAction
import ltechnologies.onionphone.onionvpn.core.model.TorEngine
import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import ltechnologies.onionphone.onionvpn.core.model.TunnelFailure
import ltechnologies.onionphone.onionvpn.core.model.TunnelPhase
import ltechnologies.onionphone.onionvpn.core.model.TunnelPortAllocator
import ltechnologies.onionphone.onionvpn.core.model.TunnelPreferences
import ltechnologies.onionphone.onionvpn.core.model.TunnelRuntimePorts
import ltechnologies.onionphone.onionvpn.core.model.TunnelSnapshot
import ltechnologies.onionphone.onionvpn.core.vpn.onionmasq.TorNativeAppUids
import ltechnologies.onionphone.onionvpn.core.model.ValidationCheck
import ltechnologies.onionphone.onionvpn.core.model.ValidationStatus
import ltechnologies.onionphone.onionvpn.core.model.observability.DiagnosticsGate
import ltechnologies.onionphone.onionvpn.core.model.observability.MemoryHygiene
import ltechnologies.onionphone.onionvpn.core.model.observability.OpTrace
import ltechnologies.onionphone.onionvpn.core.model.stability.ProcessLogLevel
import ltechnologies.onionphone.onionvpn.core.tor.control.TorControlHealth
import ltechnologies.onionphone.onionvpn.OnionVpnApplication
import ltechnologies.onionphone.onionvpn.core.tor.TorProcessManager
import ltechnologies.onionphone.onionvpn.core.validation.TunnelValidator
import ltechnologies.onionphone.onionvpn.core.vpn.OnionVpnService
import ltechnologies.onionphone.onionvpn.core.vpn.dns.DnsHostnameCache
import ltechnologies.onionphone.onionvpn.core.vpn.dns.OnionAutomapAllocator
import ltechnologies.onionphone.onionvpn.core.vpn.firewall.FirewallBridge
import ltechnologies.onionphone.onionvpn.core.vpn.forwarder.TcpFlowUidIndex
import ltechnologies.onionphone.onionvpn.core.vpn.forwarder.ArtiSocksRoleMux
import ltechnologies.onionphone.onionvpn.core.vpn.forwarder.TunDataPlaneFactory
import ltechnologies.onionphone.onionvpn.core.vpn.net.TorBandwidthSampler
import ltechnologies.onionphone.onionvpn.core.vpn.pac.PacProxyServer
import ltechnologies.onionphone.onionvpn.core.model.TunDataPlane
import ltechnologies.onionphone.onionvpn.core.model.VpnAppRoutingMode
import ltechnologies.onionphone.onionvpn.core.model.VpnProfileMode
import ltechnologies.onionphone.onionvpn.core.openvpn.OpenVpnConfigWriter
import ltechnologies.onionphone.onionvpn.core.openvpn.OpenVpnOverTorManager
import ltechnologies.onionphone.onionvpn.core.openvpn.OpenVpnPhase
import ltechnologies.onionphone.onionvpn.firewall.InteractiveFirewallEngine
import ltechnologies.onionphone.onionvpn.prefs.TunnelPreferencesStore
import ltechnologies.onionphone.onionvpn.service.lifecycle.TunnelStabilityRecovery
import ltechnologies.onionphone.onionvpn.service.lifecycle.TunnelThroughputTracker
import ltechnologies.onionphone.onionvpn.threat.repo.DomainReputationRepository
import timber.log.Timber
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Foreground coordinator — InviZible control/data-plane split:
 *
 * 1. Blocking TUN first when kill-switch is on (Mullvad: never clearnet during bootstrap)
 * 2. Tor bootstrap (SOCKS + DNSPort on loopback)
 * 3. DNSCrypt (upstream via Tor SOCKS, bootstrap via Tor DNSPort)
 * 4. VPN TUN Connected (hev-socks5 / onionmasq → Tor SOCKS; DNS via TunDnsMux → DNSCrypt)
 * 5. Validation (Android APIs + runtime probes)
 */
@AndroidEntryPoint
class TunnelForegroundService : Service() {
    @Inject lateinit var tor: TorProcessManager
    @Inject lateinit var dnsCrypt: DnsCryptProcessManager
    @Inject lateinit var preferencesStore: TunnelPreferencesStore
    @Inject lateinit var firewallEngine: InteractiveFirewallEngine
    @Inject lateinit var domainReputation: DomainReputationRepository
    @Inject lateinit var circuitLifecycle: ltechnologies.onionphone.onionvpn.core.tor.control.lifecycle.CircuitLifecycleManager

    private val openVpnOverTor by lazy {
        ltechnologies.onionphone.onionvpn.core.openvpn.OpenVpnOverTorManager(applicationContext)
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val lifecycleMutex = Mutex()
    /** Idempotent teardown for STOP/REVOKED/onDestroy. */
    private val teardownOnce = AtomicBoolean(false)
    /** PARTIAL_WAKE_LOCK while tunnel up (OnionShare/onionwrapper pattern). */
    @Volatile private var tunnelWakeLock: PowerManager.WakeLock? = null
    @Volatile private var tunnelJob: Job? = null
    @Volatile private var validationJob: Job? = null
    @Volatile private var throughputJob: Job? = null
    @Volatile private var forwarderWatchJob: Job? = null
    @Volatile private var newNymJob: Job? = null
    @Volatile private var identityRefreshing: Boolean = false
    /** Soft UI/service debounce for C Tor NEWNYM (Tor defers ~10s, returns 250 OK). */
    @Volatile private var lastLittleTNewNymMs: Long = 0L
    /**
     * Audit circuit M2: a failure deferred by [handleFailureLocked] while an
     * identity refresh / Tor maintenance window is open. Resume/cache-clear
     * escalations launch into exactly that window — the deferral must not
     * drop them silently. Replayed from the throughput tick (mirrors
     * [pendingNetworkRecover]) once maintenance + identity refresh clear.
     */
    private data class PendingTunnelFailure(
        val message: String,
        val fromValidation: Boolean,
        val validations: List<ValidationCheck>,
        val stopTorProcesses: Boolean,
    )
    @Volatile private var pendingTunnelFailure: PendingTunnelFailure? = null
    /**
     * Audit circuit M7: NEWNYM requested while Tor is in maintenance.
     * Recorded instead of executing stale intent late (the launch would
     * cancel validation immediately, then queue on downtimeMutex behind
     * the recovery that owns the window). Replayed from the throughput
     * tick via a fresh ACTION_NEWNYM intent once maintenance clears, so
     * all gates (phase/cooldown/engine) re-evaluate at replay time.
     */
    @Volatile private var pendingNewNym = false
    @Volatile private var preferences = TunnelPreferences()
    @Volatile private var runtimePorts: TunnelRuntimePorts? = null
    private val bandwidthSampler by lazy { TorBandwidthSampler(applicationInfo.uid) }
    private val throughputTracker by lazy { TunnelThroughputTracker(bandwidthSampler) }
    private val stabilityRecovery by lazy { TunnelStabilityRecovery(tor, scope) }
    private val throughputText: String get() = throughputTracker.displayText
    private val notifications by lazy { TunnelNotifications(this) }
    @Volatile private var lastNotificationText: String? = null
    @Volatile private var lastNotificationUpdateMs: Long = 0L
    @Volatile private var lastNotificationPhase: TunnelPhase? = null
    private val vpnBridge by lazy { TunnelVpnBridge(this) }
    private val artiSocksRoleMux = ArtiSocksRoleMux()
    private var socksDnsBootstrapRelay:
        ltechnologies.onionphone.onionvpn.core.vpn.dns.SocksDnsBootstrapRelay? = null
    /** Serializes stop/start — NEWNYM and Tor downtime resume can overlap. */
    private val socksDnsBootstrapRelayLock = Any()
    /** Bumps SOCKS IsolationToken username after onionmasq NEWNYM (`dnscrypt-nN`). */
    @Volatile private var onionmasqDnsNymEpoch: Int = 0
    /** Match C Tor / Arti ~10.5s NEWNYM rate limit on onionmasq refreshCircuits. */
    @Volatile private var lastOnionmasqNewNymMs: Long = 0L
    private val pacServer by lazy { PacProxyServer() }
    @Volatile private var torNativePackageReceiver: BroadcastReceiver? = null
    @Volatile private var torNativePackageRebindJob: Job? = null
    /** Backoff retries when Always-On / Private Space unlock leaves us in Blocking. */
    private val alwaysOnRecoveryAttempt = AtomicInteger(0)
    @Volatile private var blockingRecoveryJob: Job? = null

    private fun isOnionmasqPlane(): Boolean =
        OnionVpnService.vpnDataPlane.value == TunDataPlane.ONIONMASQ

    private fun isOnionmasqLive(): Boolean =
        isOnionmasqPlane() &&
            org.torproject.onionmasq.OnionMasq.isInitialized() &&
            org.torproject.onionmasq.OnionMasq.isRunning() &&
            OnionVpnService.onionmasqReady.value

    private fun isDataPlaneTorLive(): Boolean =
        if (isOnionmasqPlane()) isOnionmasqLive() else tor.isRunning()

    /**
     * After Connected rebind, onionmasq tears down TorClient + SOCKS sidecar.
     * Re-await bootstrap, wire Automap upstream, remap runtime ports, restart
     * DNS bootstrap relay / DNSCrypt / PAC. Returns false → caller kill-switches.
     */
    private suspend fun rewireOnionmasqAfterConnectedRebind(ports: TunnelRuntimePorts): Boolean {
        val ready = OnionVpnService.onionmasqReady.value ||
            withTimeoutOrNull(ONIONMASQ_BOOTSTRAP_TIMEOUT_MS) {
                OnionVpnService.onionmasqReady.first { it }
            } == true
        if (!ready) {
            Timber.e("onionmasq rebind: bootstrap not ready")
            return false
        }
        val sidecar = ltechnologies.onionphone.onionvpn.core.vpn.onionmasq
            .OnionmasqSocksSidecar.awaitPort(30_000L)
        if (sidecar <= 0) {
            Timber.e("onionmasq rebind: SOCKS sidecar not listening")
            return false
        }
        OnionVpnService.setTorSocksUpstream(sidecar)
        ensureSocksDnsBootstrapRelay(
            listenPort = ports.torDnsPort,
            socksPort = sidecar,
            bindUdp = true,
            useSocksResolve = true,
        )
        val remapped = ports.copy(
            torDnsCryptSocksPort = sidecar,
            torProbeSocksPort = sidecar,
            torSocksPort = sidecar,
        )
        runtimePorts = remapped
        tor.attachExternalRuntimePorts(remapped)
        artiSocksRoleMux.start(remapped, applicationContext)
        val dns = dnsCrypt.start(
            preferences.dnsCryptServerName,
            remapped,
            preferences,
            socksPortOverride = sidecar,
            socksUserOverride = TunnelEndpoints.dnsCryptSocksUser(),
        )
        if (dns.isFailure) {
            Timber.e(dns.exceptionOrNull(), "onionmasq rebind: DNSCrypt restart failed")
            return false
        }
        pacServer.updateUpstream(sidecar, remapped.dnsCryptListenPort)
        Timber.i("onionmasq rebind rewired sidecar=%d", sidecar)
        return true
    }

    /**
     * Start/replace loopback DNS bootstrap for DNSCrypt (`force_tcp` → TCP DNS).
     *
     * Arti: prefer TorClient::resolve (Ext JNI) + SOCKS RESOLVE, DoH fallback;
     * UDP bind skipped when Arti dns-proxy already owns the port.
     * onionmasq: UDP+TCP → sidecar SOCKS RESOLVE (0xF0) + DoH fallback.
     */
    private fun ensureSocksDnsBootstrapRelay(
        listenPort: Int,
        socksPort: Int,
        socksUser: String = TunnelEndpoints.dnsCryptSocksUser(),
        socksPass: String = TunnelEndpoints.socksDnsCryptPass(),
        bindUdp: Boolean = true,
        useSocksResolve: Boolean = true,
        hostnameResolver: ((String) -> String?)? = null,
    ) {
        fun newRelay() = ltechnologies.onionphone.onionvpn.core.vpn.dns.SocksDnsBootstrapRelay(
            listenPort = listenPort,
            socksPort = socksPort,
            socksUser = socksUser,
            socksPass = socksPass,
            bindUdp = bindUdp,
            bindTcp = true,
            useSocksResolve = useSocksResolve,
            hostnameResolver = hostnameResolver,
        )
        synchronized(socksDnsBootstrapRelayLock) {
            // Port exclusive: must stop previous before bind. If the replacement
            // fails, best-effort rebind so DNSCrypt force_tcp is not left dark.
            socksDnsBootstrapRelay?.stop()
            socksDnsBootstrapRelay = null
            val relay = newRelay()
            try {
                relay.start()
                socksDnsBootstrapRelay = relay
            } catch (error: Exception) {
                runCatching { relay.stop() }
                val recovery = newRelay()
                try {
                    recovery.start()
                    socksDnsBootstrapRelay = recovery
                    Timber.e(error, "bootstrap relay replace failed — recovered with fresh bind")
                } catch (recoveryError: Exception) {
                    runCatching { recovery.stop() }
                    socksDnsBootstrapRelay = null
                    Timber.e(recoveryError, "bootstrap relay recovery bind failed")
                    throw error
                }
            }
        }
    }

    private fun stopSocksDnsBootstrapRelay() {
        synchronized(socksDnsBootstrapRelayLock) {
            socksDnsBootstrapRelay?.stop()
            socksDnsBootstrapRelay = null
        }
    }

    /** Fail-closed gate: DNSCrypt bootstrap needs TCP DNS answers. */
    private suspend fun awaitBootstrapRelayTcpReady(attempts: Int = 8, timeoutMs: Int = 2_000): Boolean {
        repeat(attempts) { attempt ->
            val relay = synchronized(socksDnsBootstrapRelayLock) { socksDnsBootstrapRelay }
            if (relay?.probeOnceTcp(timeoutMs = timeoutMs) == true) {
                return true
            }
            Timber.d("TCP DNS bootstrap probe miss attempt=%d/%d", attempt + 1, attempts)
            delay(400)
        }
        return false
    }

    /**
     * Arti HEV: TorClient::resolve often answers before the TCP bootstrap relay wins
     * its first DoH race (probeOnceTcp timeout). Either path is enough for DNSCrypt.
     */
    private suspend fun awaitArtiNativeResolveReady(attempts: Int = 8, delayMs: Long = 2_000): Boolean {
        if (!org.torproject.arti.ArtiControlNative.isAvailable()) return false
        repeat(attempts) { attempt ->
            val ip = org.torproject.arti.ArtiControlNative.resolveHostname("example.com")
            if (!ip.isNullOrBlank()) {
                Timber.i("Arti native resolve ready attempt=%d", attempt + 1)
                return true
            }
            Timber.d("Arti native resolve miss attempt=%d/%d", attempt + 1, attempts)
            delay(delayMs)
        }
        return false
    }

    @Volatile private var pendingNetworkRecover = false
    @Volatile private var pendingForwarderCheck = false
    @Volatile private var lastHardNetworkRecoverMs = 0L
    @Volatile private var softNetworkFailStreak = 0

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        notifications.createChannel()
        tor.onClientDnsCacheClear = {
            // Tor CLEARDNSCACHE / NEWNYM parity: drop app Automap + DNSCrypt sticky IPs
            // so a new circuit cannot reuse prior hostname→IP bindings.
            DnsHostnameCache.clear()
            OnionAutomapAllocator.clear()
            scope.launch(Dispatchers.IO) {
                // Soft path only (DNSCrypt still running). Hard downtime stops DNSCrypt
                // via onDnsDependentPause and restarts via onDnsDependentResume.
                if (tor.isInMaintenance) {
                    Timber.i("DNSCrypt clearQueryCache skipped — Tor maintenance (resume owns restart)")
                    return@launch
                }
                val onionmasqReady = OnionVpnService.vpnDataPlane.value == TunDataPlane.ONIONMASQ &&
                    org.torproject.onionmasq.OnionMasq.isInitialized() &&
                    org.torproject.onionmasq.OnionMasq.isRunning() &&
                    ltechnologies.onionphone.onionvpn.core.vpn.onionmasq
                        .OnionmasqSocksSidecar.socksPortOrZero() > 0
                if (!onionmasqReady && !tor.isReadyForDnsCryptUpstream()) {
                    Timber.i("DNSCrypt clearQueryCache skipped — Tor upstream not ready")
                    return@launch
                }
                dnsCrypt.clearQueryCache().onFailure {
                    // Audit DNSCrypt #4: the soft restart killed DNSCrypt and
                    // the last-known-good retry also failed — escalate to
                    // kill-switch Blocking instead of staying Connected with
                    // a dead stub listener. Launched (not called inline) so
                    // we never deadlock on lifecycleMutex held by a start.
                    Timber.e(it, "DNSCrypt query cache clear failed — escalating to Blocking")
                    scope.launch(Dispatchers.IO) {
                        handleFailure(
                            message = "DNSCrypt cache-clear restart failed",
                            fromValidation = false,
                            stopTorProcesses = false,
                        )
                    }
                }
            }
        }
        tor.onOnionmasqExitCountry = { cc ->
            runCatching {
                if (!org.torproject.onionmasq.OnionMasq.isRunning()) return@runCatching false
                if (cc.isNullOrBlank()) {
                    org.torproject.onionmasq.OnionMasq.setCountryCode(null)
                } else {
                    org.torproject.onionmasq.OnionMasq.setCountryCode(cc.uppercase())
                }
                true
            }.getOrElse {
                Timber.w(it, "onionmasq setCountryCode failed")
                false
            }
        }
        tor.onDnsDependentPause = {
            Timber.i("Tor downtime: stop DNSCrypt (upstream Tor SOCKS unavailable)")
            dnsCrypt.stop()
        }
        tor.onDnsDependentResume = resumeDns@{
            val ports = runtimePorts
            if (ports == null) {
                Timber.i("DNSCrypt resume skipped — no ports")
                return@resumeDns
            }
            val sidecar = ltechnologies.onionphone.onionvpn.core.vpn.onionmasq
                .OnionmasqSocksSidecar.socksPortOrZero()
            if (OnionVpnService.vpnDataPlane.value == TunDataPlane.ONIONMASQ) {
                if (sidecar <= 0) {
                    Timber.w("DNSCrypt resume skipped — onionmasq sidecar down")
                    return@resumeDns
                }
                val dnsUser = TunnelEndpoints.dnsCryptSocksUser(onionmasqDnsNymEpoch)
                Timber.i(
                    "Tor downtime end: DNSCrypt via sidecar :%d user=%s (+ RESOLVE/DoH relay)",
                    sidecar,
                    dnsUser,
                )
                runCatching {
                    ensureSocksDnsBootstrapRelay(
                        listenPort = ports.torDnsPort,
                        socksPort = sidecar,
                        socksUser = dnsUser,
                        bindUdp = true,
                        useSocksResolve = true,
                    )
                }.onFailure { Timber.e(it, "bootstrap relay resume failed") }
                dnsCrypt.start(
                    preferences.dnsCryptServerName,
                    ports,
                    preferences,
                    socksPortOverride = sidecar,
                    socksUserOverride = dnsUser,
                ).onFailure {
                    // Audit DNSCrypt #4: resume is a soft restart too — a
                    // failure must not leave bridges unpaused against a dead
                    // stub while the snapshot claims Connected.
                    Timber.e(it, "DNSCrypt resume after onionmasq downtime failed — escalating to Blocking")
                    scope.launch(Dispatchers.IO) {
                        handleFailure(
                            message = "DNSCrypt resume after onionmasq downtime failed",
                            fromValidation = false,
                            stopTorProcesses = false,
                        )
                    }
                }
                return@resumeDns
            }
            if (!tor.isRunning() || !tor.isReadyForDnsCryptUpstream()) {
                Timber.w("DNSCrypt resume skipped — Tor upstream not ready yet")
                return@resumeDns
            }
            if (preferences.torEngine == TorEngine.ARTI) {
                val dnsUdpReady = ltechnologies.onionphone.onionvpn.core.tor.lifecycle.TorReadiness
                    .isDnsPortReady(ports.torDnsPort, timeoutMs = 1_000)
                runCatching {
                    ensureSocksDnsBootstrapRelay(
                        listenPort = ports.torDnsPort,
                        socksPort = ports.torDnsCryptSocksPort,
                        bindUdp = !dnsUdpReady,
                        useSocksResolve = true,
                        hostnameResolver = { host ->
                            org.torproject.arti.ArtiControlNative.resolveHostname(host)
                        },
                    )
                }.onFailure { Timber.e(it, "Arti TCP DNS bootstrap resume failed") }
            }
            Timber.i("Tor downtime end: start DNSCrypt on :%d", ports.dnsCryptListenPort)
            dnsCrypt.start(
                preferences.dnsCryptServerName,
                ports,
                preferences,
                // Preserve NEWNYM IsolationToken (`dnscrypt-nN`); stop() clears lastSocksUser.
                socksUserOverride = TunnelEndpoints.dnsCryptSocksUser(),
            ).onFailure {
                Timber.e(it, "DNSCrypt resume after Tor downtime failed — escalating to Blocking")
                scope.launch(Dispatchers.IO) {
                    handleFailure(
                        message = "DNSCrypt resume after Tor downtime failed",
                        fromValidation = false,
                        stopTorProcesses = false,
                    )
                }
            }
        }
        // Tor control-spec: DisableNetwork closes outbound sockets. Pause bridges first
        // so SOCKS CONNECT never races Tor (avoids status=1 / "DisableNetwork set" spam).
        tor.onTorDowntimeChanged = { down ->
            val ports = runtimePorts
            if (down) {
                Timber.i("Tor downtime: pause SOCKS bridges")
                OnionVpnService.setTorSocksUpstream(0)
                pacServer.updateUpstream(0, ports?.dnsCryptListenPort ?: 0)
            } else {
                val socks = if (isOnionmasqPlane()) {
                    // Never fall back to remapped stale torSocksPort — Automap upstream
                    // must be the live sidecar only (or stay paused fail-closed).
                    ltechnologies.onionphone.onionvpn.core.vpn.onionmasq
                        .OnionmasqSocksSidecar.socksPortOrZero()
                        .takeIf { it > 0 }
                        ?: 0
                } else {
                    ports?.torSocksPort ?: 0
                }
                val dns = ports?.dnsCryptListenPort ?: 0
                Timber.i("Tor downtime end: restore SOCKS bridges socks=%d dnscrypt=%d", socks, dns)
                if (socks > 0) {
                    OnionVpnService.setTorSocksUpstream(socks)
                    pacServer.updateUpstream(socks, dns)
                }
            }
        }
        OnionVpnService.onUnderlyingNetworkChanged = {
            // Never block the main looper with ControlPort / Arti I/O.
            scope.launch(Dispatchers.IO) {
                recoverUnderlyingNetwork(fromPending = false)
            }
        }
        OnionVpnService.onOnionmasqEvent = { event ->
            when (event) {
                is org.torproject.onionmasq.events.NewConnectionEvent -> {
                    val hops = event.circuit?.joinToString(">") { r ->
                        r.country_code ?: "?"
                    }.orEmpty()
                    // OPSEC: uid + country hops only — never proxy/tor destinations.
                    Timber.i("onionmasq conn uid=%d hops=%s", event.appId, hops)
                    ltechnologies.onionphone.onionvpn.logging.TunnelLogBuffer.append(
                        ltechnologies.onionphone.onionvpn.logging.LogSource.TOR,
                        "onionmasq: uid=${event.appId} [$hops]",
                        isError = false,
                    )
                }
                is org.torproject.onionmasq.events.FailedConnectionEvent -> {
                    Timber.w("onionmasq fail uid=%d err=%s", event.appId, event.error)
                    ltechnologies.onionphone.onionvpn.logging.TunnelLogBuffer.append(
                        ltechnologies.onionphone.onionvpn.logging.LogSource.TOR,
                        "onionmasq fail uid=${event.appId}: ${event.error}",
                        isError = true,
                    )
                }
                is org.torproject.onionmasq.events.BootstrapEvent -> {
                    Timber.i(
                        "onionmasq bootstrap %d%% ready=%s %s",
                        event.bootstrapPercent,
                        event.isReadyForTraffic,
                        event.bootstrapStatus,
                    )
                    // Dual TorClient: arti-mobile status can sit at ~15% while onionmasq
                    // finishes microdescs — surface onionmasq progress during VPN bring-up.
                    val phase = _snapshot.value.phase
                    if (phase == TunnelPhase.StartingVpn || phase == TunnelPhase.Validating) {
                        val summary = event.bootstrapStatus?.takeIf { it.isNotBlank() }
                            ?: _snapshot.value.torBootstrapSummary
                        _snapshot.update { prev ->
                            prev.copy(
                                torBootstrapProgress = event.bootstrapPercent.coerceIn(0, 100),
                                torBootstrapSummary = summary,
                            )
                        }
                    }
                }
                is org.torproject.onionmasq.events.DNSConnectivityEvent -> {
                    // Tor sample: enforced Private DNS (hostname) → stop VPN.
                    if (event.hasEnforcedPrivateDNS) {
                        Timber.e(
                            "Private DNS enforced (hostname_len=%d) — fail-closed teardown",
                            event.privateDNSHostname?.length ?: 0,
                        )
                        scope.launch {
                            handleFailure(
                                message = "Private DNS (DoT) enabled — set Private DNS → Off",
                                fromValidation = true,
                                validations = listOf(
                                    ValidationCheck(
                                        id = "android.dns.private",
                                        label = "Android Private DNS (DoT) off",
                                        status = ValidationStatus.Fail,
                                        detail = "DNSConnectivityEvent: Private DNS enforced (hostname redacted)",
                                        tripsKillSwitch = true,
                                    ),
                                ),
                                stopTorProcesses = false,
                            )
                        }
                    }
                }
                else -> Unit
            }
        }
    }

    private suspend fun recoverUnderlyingNetwork(fromPending: Boolean) {
        val phase = _snapshot.value.phase
        if (phase == TunnelPhase.Blocking) {
            Timber.i("Underlying network change while Blocking — schedule Tor restore")
            maybeScheduleBlockingRecovery(fromAlwaysOn = OnionVpnService.vpnAlwaysOn.value)
            return
        }
        if (phase != TunnelPhase.Connected) {
            Timber.i("Underlying network change ignored — phase=%s", phase)
            return
        }
        // onionmasq TorClient: mirror ConnectivityHandler — never force true when offline.
        if (isOnionmasqPlane()) {
            pendingNetworkRecover = false
            softNetworkFailStreak = 0
            if (org.torproject.onionmasq.OnionMasq.isInitialized() &&
                org.torproject.onionmasq.OnionMasq.isRunning()
            ) {
                // Match ConnectivityHandler.onCapabilitiesChanged (VALIDATED), not INTERNET-only.
                // activeNetwork is this VPN while Connected — scan allNetworks instead.
                val online = hasValidatedNonVpnUplink()
                runCatching {
                    org.torproject.onionmasq.OnionMasqJni.setInternetConnectivity(online)
                }.onFailure { Timber.w(it, "onionmasq setInternetConnectivity after net change") }
                Timber.i(
                    "Underlying network change — onionmasq connectivity=%s (fromPending=%s)",
                    online,
                    fromPending,
                )
            }
            return
        }
        if (tor.isInMaintenance) {
            pendingNetworkRecover = true
            Timber.i("Underlying network change deferred — Tor maintenance")
            return
        }
        pendingNetworkRecover = false
        val soft = tor.onNetworkChanged()
        if (soft.isSuccess) {
            softNetworkFailStreak = 0
            return
        }
        Timber.w(soft.exceptionOrNull(), "Tor soft network recovery failed")
        softNetworkFailStreak++
        val now = System.currentTimeMillis()
        if (softNetworkFailStreak < 2 || now - lastHardNetworkRecoverMs < HARD_NETWORK_RECOVER_COOLDOWN_MS) {
            Timber.i(
                "Hard recover deferred — streak=%d cooldown=%dms fromPending=%s",
                softNetworkFailStreak,
                HARD_NETWORK_RECOVER_COOLDOWN_MS,
                fromPending,
            )
            pendingNetworkRecover = true
            return
        }
        if (tor.isInMaintenance || _snapshot.value.phase != TunnelPhase.Connected) {
            pendingNetworkRecover = true
            Timber.i("Hard recover skipped — phase/maintenance changed")
            return
        }
        lastHardNetworkRecoverMs = now
        softNetworkFailStreak = 0
        tor.recoverNetworkHard().onFailure {
            Timber.w(it, "Tor hard network recovery failed")
            pendingNetworkRecover = true
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> {
                // Promote FGS synchronously (OnionShare ShareService) — avoids
                // ForegroundServiceDidNotStartInTimeException if work is deferred.
                notifications.startForeground(TunnelPhase.StartingTor, throughputText)
                preferences = preferencesFromIntent(intent)
                scope.launch {
                    lifecycleMutex.withLock {
                        if (tunnelJob?.isActive == true) {
                            Timber.w("Ignoring duplicate START — tunnel already starting")
                            return@withLock
                        }
                        if (!_snapshot.value.canStart) {
                            Timber.w("Ignoring START — phase=%s", _snapshot.value.phase)
                            return@withLock
                        }
                        teardownOnce.set(false)
                        tunnelJob = scope.launch { runStartSequence() }
                    }
                }
                return START_STICKY
            }
            ACTION_STOP -> {
                val phase = _snapshot.value.phase
                if (phase == TunnelPhase.Idle) {
                    // Bare instance (e.g. created by a startForegroundService STOP
                    // with no tunnel running): stopSelf() or it lingers as a
                    // zombie service that never calls startForeground.
                    Timber.w("Ignoring STOP — phase=%s; stopping self", phase)
                    stopSelf()
                    return START_NOT_STICKY
                }
                if (phase == TunnelPhase.Stopping) {
                    Timber.w("Ignoring STOP — phase=%s", phase)
                    return START_NOT_STICKY
                }
                newNymJob?.cancel()
                newNymJob = null
                identityRefreshing = false
                pendingNewNym = false
                // Audit COR-2: cancel the in-flight start HERE, on the main
                // thread, before launching the stop sequence. runStartSequence
                // holds lifecycleMutex for the whole start (bootstrap waits up
                // to ~120s), so the inside-lock tunnelJob?.cancel() in
                // runStopSequence is unreachable while start is wedged and
                // STOP appeared to do nothing for minutes. Mirrors the
                // ACTION_REVOKED path; the inside-lock cancel stays as backstop.
                tunnelJob?.cancel()
                scope.launch { runStopSequence(userInitiated = true) }
                return START_NOT_STICKY
            }
            ACTION_NEWNYM -> {
                if (newNymJob?.isActive == true || identityRefreshing) {
                    Timber.w("Ignoring duplicate NEWNYM")
                    return START_STICKY
                }
                if (_snapshot.value.phase != TunnelPhase.Connected) {
                    Timber.w("NEWNYM ignored — phase=%s", _snapshot.value.phase)
                    if (_snapshot.value.phase == TunnelPhase.Idle) stopSelf()
                    return START_STICKY
                }
                // Audit circuit M7: during Tor maintenance the launch below
                // would cancel validationJob immediately, then queue on
                // downtimeMutex behind the recovery owning the window and
                // execute this (by then stale) intent late. Record it and
                // replay from the throughput tick instead — validation is
                // left untouched.
                if (tor.isInMaintenance) {
                    pendingNewNym = true
                    Timber.i("NEWNYM deferred — Tor maintenance in progress")
                    return START_STICKY
                }
                if (OnionVpnService.vpnDataPlane.value == TunDataPlane.ONIONMASQ) {
                    val wait = lastOnionmasqNewNymMs + ONIONMASQ_NEWNYM_MIN_INTERVAL_MS -
                        System.currentTimeMillis()
                    if (wait > 0) {
                        Timber.w(
                            "onionmasq NEWNYM rate-limited — wait %ds",
                            ((wait + 999) / 1000),
                        )
                        return START_STICKY
                    }
                } else if (preferences.torEngine == TorEngine.LITTLE_T) {
                    // Soft debounce — SocksPort stays up (C Tor defers NEWNYM).
                    // Audit circuit M6: also honor the ops-limiter stamp —
                    // a Tor-552 failure stamps ops (Tor consumed its
                    // window) but not the service stamp below.
                    val wait = maxOf(
                        lastLittleTNewNymMs + LITTLE_T_NEWNYM_SOFT_DEBOUNCE_MS,
                        tor.control.nextNewNymAllowedMs(),
                    ) - System.currentTimeMillis()
                    if (wait > 0) {
                        Timber.w(
                            "%s NEWNYM soft-debounced — wait %ds",
                            preferences.torEngine.name,
                            ((wait + 999) / 1000),
                        )
                        return START_STICKY
                    }
                } else if (preferences.torEngine == TorEngine.ARTI) {
                    // Audit circuit M3: cover the Arti stamp here too — TPM
                    // re-checks under its downtime mutex, but rejecting
                    // early keeps a duplicate NEWNYM from cancelling
                    // validation / flickering maintenance pointlessly.
                    val wait = tor.nextArtiNewNymAllowedMs() - System.currentTimeMillis()
                    if (wait > 0) {
                        Timber.w(
                            "ARTI NEWNYM rate-limited — wait %ds",
                            ((wait + 999) / 1000),
                        )
                        return START_STICKY
                    }
                }
                // Set before launch — avoid TOCTOU double-start.
                identityRefreshing = true
                newNymJob = scope.launch {
                    updateSnapshot(TunnelPhase.Connected)
                    validationJob?.cancel()
                    validationJob = null
                    val result = try {
                        if (OnionVpnService.vpnDataPlane.value == TunDataPlane.ONIONMASQ) {
                            // Single TorClient: refreshCircuits + SOCKS IsolationToken epoch
                            // (KeepAliveIsolateSOCKSAuth sticks until username rotates).
                            if (org.torproject.onionmasq.OnionMasq.isInitialized() &&
                                org.torproject.onionmasq.OnionMasq.isRunning()
                            ) {
                                val refreshed = runCatching {
                                    org.torproject.onionmasq.OnionMasq.refreshCircuits()
                                }
                                if (refreshed.isSuccess) {
                                    lastOnionmasqNewNymMs = System.currentTimeMillis()
                                    Timber.i("New identity via onionmasq refreshCircuits()")
                                    DnsHostnameCache.clear()
                                    OnionAutomapAllocator.clear()
                                    // Sidecar IsolationTokens are sticky per username —
                                    // rotate app + DNSCrypt tokens (KeepAliveIsolateSOCKSAuth).
                                    // Bump epoch only AFTER DNSCrypt token rotates successfully;
                                    // if DNSCrypt start fails, epoch stays so `dnscrypt-nN`
                                    // still matches the sidecar allowlist.
                                    val ports = runtimePorts
                                    val sidecar = ltechnologies.onionphone.onionvpn.core.vpn.onionmasq
                                        .OnionmasqSocksSidecar.socksPortOrZero()
                                    val nextEpoch = TunnelEndpoints.appSocksNymEpoch + 1
                                    val dnsUser = TunnelEndpoints.dnsCryptSocksUser(nextEpoch)
                                    var rotatedOk = false
                                    if (ports != null && sidecar > 0) {
                                        runCatching {
                                            ensureSocksDnsBootstrapRelay(
                                                listenPort = ports.torDnsPort,
                                                socksPort = sidecar,
                                                socksUser = dnsUser,
                                                socksPass = TunnelEndpoints.socksDnsCryptPass(),
                                                bindUdp = true,
                                                useSocksResolve = true,
                                            )
                                            dnsCrypt.start(
                                                preferences.dnsCryptServerName,
                                                ports,
                                                preferences,
                                                socksPortOverride = sidecar,
                                                socksUserOverride = dnsUser,
                                            ).getOrThrow()
                                            rotatedOk = true
                                        }.onFailure {
                                            // Audit circuit M1: never swallow cancellation.
                                            if (it is CancellationException) throw it
                                            Timber.w(it, "DNSCrypt NEWNYM token rotate failed — epoch not bumped")
                                        }
                                    } else if (!dnsCrypt.isRunning()) {
                                        // Nothing to rotate: the next DNSCrypt start
                                        // derives its token from the bumped epoch, so
                                        // bumping now cannot diverge token vs epoch.
                                        // (Audit circuit H1: a cache-clear "success"
                                        // on cooldown-skip/not-running must not count
                                        // as a rotate while DNSCrypt runs the old token.)
                                        Timber.w(
                                            "DNSCrypt NEWNYM rotate skipped — not running (ports=%s sidecar=%d)",
                                            ports != null, sidecar,
                                        )
                                        rotatedOk = true
                                    } else {
                                        Timber.w(
                                            "DNSCrypt NEWNYM rotate impossible — running on old token, " +
                                                "no sidecar/ports path (ports=%s sidecar=%d)",
                                            ports != null, sidecar,
                                        )
                                    }
                                    if (rotatedOk) {
                                        TunnelEndpoints.bumpAppSocksNymEpoch()
                                        onionmasqDnsNymEpoch = nextEpoch
                                        Result.success(Unit)
                                    } else {
                                        // Audit circuit H1: token-rotate failure must
                                        // NOT report NEWNYM success. The native stamp
                                        // above stays (refreshCircuits DID consume its
                                        // window); the failure handler below escalates
                                        // to Blocking when DNSCrypt ended up dead.
                                        Result.failure(
                                            IllegalStateException("NEWNYM accepted, DNSCrypt token rotate failed"),
                                        )
                                    }
                                } else {
                                    // Count failed attempts toward rate limit to avoid hammering.
                                    lastOnionmasqNewNymMs = System.currentTimeMillis()
                                    val err = refreshed.exceptionOrNull()
                                        ?: IllegalStateException("refreshCircuits failed")
                                    Timber.w(err, "onionmasq refreshCircuits failed")
                                    Result.failure(err)
                                }
                            } else {
                                Timber.w("onionmasq refreshCircuits skipped — not running")
                                Result.failure(IllegalStateException("onionmasq not running"))
                            }
                        } else {
                            val nym = tor.newNym()
                            // Audit circuit M1: a STOP/revoke landing during
                            // tor.newNym() must stop the rotate bookkeeping
                            // here, not only inside TPM's runCatching folds.
                            ensureActive()
                            if (nym.isSuccess) {
                                // C Tor KeepAliveIsolateSOCKSAuth sticks on u{uid} until
                                // username rotates — bump epoch only AFTER DNSCrypt token
                                // rotates successfully. If DNSCrypt start fails, the epoch
                                // must stay at its old value so DNSCrypt's `dnscrypt-nN`
                                // IsolationToken still matches the sidecar allowlist.
                                val ports = runtimePorts
                                val nextEpoch = TunnelEndpoints.appSocksNymEpoch + 1
                                val dnsUser = TunnelEndpoints.dnsCryptSocksUser(nextEpoch)
                                var rotatedOk = false
                                if (ports == null) {
                                    // Audit circuit H1: previously silent. Rotated
                                    // only if there is no live DNSCrypt on the old
                                    // token to diverge from the bumped epoch.
                                    Timber.w(
                                        "DNSCrypt NEWNYM rotate skipped — no runtime ports (running=%s)",
                                        dnsCrypt.isRunning(),
                                    )
                                    rotatedOk = !dnsCrypt.isRunning()
                                } else {
                                    runCatching {
                                        if (preferences.torEngine == TorEngine.ARTI) {
                                            val dnsUdpReady =
                                                ltechnologies.onionphone.onionvpn.core.tor.lifecycle
                                                    .TorReadiness
                                                    .isDnsPortReady(ports.torDnsPort, timeoutMs = 1_000)
                                            ensureSocksDnsBootstrapRelay(
                                                listenPort = ports.torDnsPort,
                                                socksPort = ports.torDnsCryptSocksPort,
                                                socksUser = dnsUser,
                                                socksPass = TunnelEndpoints.socksDnsCryptPass(),
                                                bindUdp = !dnsUdpReady,
                                                useSocksResolve = true,
                                                hostnameResolver = { host ->
                                                    org.torproject.arti.ArtiControlNative
                                                        .resolveHostname(host)
                                                },
                                            )
                                        }
                                        dnsCrypt.start(
                                            preferences.dnsCryptServerName,
                                            ports,
                                            preferences,
                                            socksUserOverride = dnsUser,
                                        ).getOrThrow()
                                        rotatedOk = true
                                    }.onFailure {
                                        // Audit circuit M1: never swallow cancellation.
                                        if (it is CancellationException) throw it
                                        Timber.w(it, "DNSCrypt NEWNYM token rotate failed — epoch not bumped")
                                    }
                                }
                                if (rotatedOk) {
                                    TunnelEndpoints.bumpAppSocksNymEpoch()
                                    onionmasqDnsNymEpoch = nextEpoch
                                }
                                if (preferences.torEngine == TorEngine.LITTLE_T) {
                                    // Tor consumed its rate window even if the
                                    // token rotate failed — keep the stamp (H1).
                                    lastLittleTNewNymMs = System.currentTimeMillis()
                                }
                                if (!rotatedOk) {
                                    // Audit circuit H1: NEWNYM was accepted by Tor
                                    // but app/DNSCrypt isolation tokens did not
                                    // rotate — report failure truthfully instead
                                    // of the old success("New identity") path.
                                    Result.failure(
                                        IllegalStateException("NEWNYM accepted, DNSCrypt token rotate failed"),
                                    )
                                } else {
                                    nym
                                }
                            } else {
                                nym
                            }
                        }
                    } finally {
                        identityRefreshing = false
                    }
                    result.onSuccess {
                        Timber.i(
                            "New identity via %s",
                            when {
                                OnionVpnService.vpnDataPlane.value == TunDataPlane.ONIONMASQ ->
                                    "onionmasq refreshCircuits"
                                tor.engine.capabilities.classicControlPlane -> "control NEWNYM"
                                else -> "Arti restart"
                            },
                        )
                        updateSnapshot(_snapshot.value.phase)
                    }
                    result.onFailure { err ->
                        Timber.e(err, "NEWNYM failed")
                        updateSnapshot(
                            _snapshot.value.phase,
                            lastError = TunnelFailure.userMessageOf(err, "newnym"),
                        )
                        // Audit circuit H1/M2: a failed token rotate stops the
                        // old DNSCrypt process first, so failure here usually
                        // means DNSCrypt is DEAD while the snapshot claims
                        // Connected. Escalate like the resume paths (Tor kept
                        // for recovery). Runs after the finally cleared
                        // identityRefreshing, so handleFailure won't defer-drop.
                        if (_snapshot.value.phase == TunnelPhase.Connected && !dnsCrypt.isRunning()) {
                            Timber.e("NEWNYM failed leaving DNSCrypt dead — escalating to Blocking")
                            handleFailure(
                                message = "DNSCrypt token rotate failed during NEWNYM",
                                fromValidation = false,
                                stopTorProcesses = false,
                            )
                        }
                    }
                    if (_snapshot.value.phase == TunnelPhase.Connected) {
                        startPeriodicValidation()
                    }
                }
                return START_STICKY
            }
            ACTION_APPLY_CIRCUIT_TIMING -> {
                if (_snapshot.value.phase == TunnelPhase.Idle) {
                    // Bare instance from a foreground command start — nothing to
                    // apply to; stopSelf instead of lingering as a zombie FGS.
                    Timber.i("Circuit timing ignored — phase=Idle; stopping self")
                    stopSelf()
                    return START_NOT_STICKY
                }
                val dirt = intent.getIntExtra(EXTRA_TOR_MAX_DIRTINESS, preferences.torMaxCircuitDirtinessSec)
                val period = intent.getIntExtra(EXTRA_TOR_NEW_CIRCUIT, preferences.torNewCircuitPeriodSec)
                preferences = preferences.copy(
                    torMaxCircuitDirtinessSec = dirt,
                    torNewCircuitPeriodSec = period,
                )
                scope.launch {
                    if (_snapshot.value.phase != TunnelPhase.Connected) {
                        Timber.i("Circuit timing ignored — phase=%s", _snapshot.value.phase)
                        return@launch
                    }
                    // onionmasq TorClient has no MaxCircuitDirtiness JNI (Tor VPN same gap).
                    // arti-mobile Ext is not running on this plane — do not call dead JNI.
                    if (isOnionmasqPlane()) {
                        Timber.i(
                            "Circuit timing persisted only on onionmasq " +
                                "(dirt=%d period=%d; no live dirtiness API) — use NEWNYM / exit country",
                            dirt,
                            period,
                        )
                        return@launch
                    }
                    if (!preferences.torEngine.capabilities.liveCircuitTiming &&
                        !preferences.torEngine.capabilities.liveSetConf
                    ) {
                        Timber.i("Circuit timing ignored on %s", preferences.torEngine)
                        return@launch
                    }
                    tor.applyCircuitTimingLive(dirt, period)
                        .onSuccess { Timber.i("Live circuit timing applied dirt=%d period=%d", dirt, period) }
                        .onFailure { Timber.w(it, "Live circuit timing SETCONF failed") }
                }
                return START_STICKY
            }
            ACTION_REVOKED -> {
                Timber.w("VPN revoked by system — fail-closed teardown")
                // Cancel outside the mutex — a wedged start holding the lock must not
                // block revoke forever (kotlinx Mutex is not reentrant).
                tunnelJob?.cancel()
                newNymJob?.cancel()
                identityRefreshing = false
                pendingNewNym = false
                scope.launch {
                    lifecycleMutex.withLock {
                        tunnelJob = null
                        newNymJob = null
                        validationJob?.cancel()
                        validationJob = null
                        forwarderWatchJob?.cancel()
                        forwarderWatchJob = null
                        stopThroughputUpdates()
                        teardownModules(
                            resetSnapshot = false,
                            phase = TunnelPhase.Error,
                            lastError = "VPN permission revoked — traffic unprotected until reconnect",
                        )
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                    }
                }
                return START_NOT_STICKY
            }
            ACTION_ALWAYS_ON -> {
                // Sync FGS promotion before any await (same as ACTION_START).
                notifications.startForeground(TunnelPhase.StartingTor, throughputText)
                scope.launch {
                    lifecycleMutex.withLock {
                        val vpnMode = OnionVpnService.vpnProfileMode.value
                        val forwarderDead = !OnionVpnService.tunForwarderAlive.value
                        val phase = _snapshot.value.phase
                        // Only tear down a *live* Tor path that lost the Connected TUN
                        // (sticky rebound). Cold Always-On after Private Space reopen is
                        // Idle/Error/Blocking with no Tor yet — do not "reconcile" that.
                        val needsReconcile =
                            (phase == TunnelPhase.Connected || phase == TunnelPhase.Validating) &&
                                (vpnMode == VpnProfileMode.Blocking || forwarderDead)
                        val wedgedStarting =
                            tunnelJob?.isActive == true &&
                                (vpnMode == VpnProfileMode.Blocking || forwarderDead) &&
                                (
                                    phase == TunnelPhase.StartingTor ||
                                        phase == TunnelPhase.StartingDnsCrypt ||
                                        phase == TunnelPhase.StartingOpenVpn ||
                                        phase == TunnelPhase.StartingVpn ||
                                        phase == TunnelPhase.Blocking
                                    )
                        if (tunnelJob?.isActive == true) {
                            if (!needsReconcile && !wedgedStarting) {
                                Timber.w("Ignoring ALWAYS_ON — tunnel already starting phase=%s", phase)
                                return@withLock
                            }
                            Timber.w(
                                "ALWAYS_ON — canceling active job (vpnMode=%s forwarderAlive=%s phase=%s)",
                                vpnMode,
                                !forwarderDead,
                                phase,
                            )
                            tunnelJob?.cancel()
                            tunnelJob = null
                            newNymJob?.cancel()
                            newNymJob = null
                            identityRefreshing = false
                            pendingNewNym = false
                        }
                        if (needsReconcile || wedgedStarting) {
                            Timber.w(
                                "ALWAYS_ON reconcile — phase=%s vpnMode=%s forwarderAlive=%s",
                                phase,
                                vpnMode,
                                !forwarderDead,
                            )
                            validationJob?.cancel()
                            validationJob = null
                            stopThroughputUpdates()
                            forwarderWatchJob?.cancel()
                            forwarderWatchJob = null
                            stopSocksDnsBootstrapRelay()
                            tor.clearExternalRuntimePorts()
                            runtimePorts = null
                            dnsCrypt.stop()
                            artiSocksRoleMux.stop()
                            tor.stop()
                            updateSnapshot(
                                TunnelPhase.Blocking,
                                lastError = "Always-on VPN rebound — restoring Tor path",
                            )
                        } else if (phase == TunnelPhase.Connected || phase == TunnelPhase.Validating ||
                            phase == TunnelPhase.StartingTor || phase == TunnelPhase.StartingDnsCrypt ||
                            phase == TunnelPhase.StartingOpenVpn ||
                            phase == TunnelPhase.StartingVpn
                        ) {
                            Timber.w("Ignoring ALWAYS_ON — already up phase=%s", phase)
                            return@withLock
                        }
                        alwaysOnRecoveryAttempt.set(0)
                        tunnelJob = scope.launch {
                            teardownOnce.set(false)
                            preferences = preferencesStore.preferences.first()
                            runStartSequence()
                            // Private Space unlock often has delayed uplink — retry Blocking.
                            maybeScheduleBlockingRecovery(fromAlwaysOn = true)
                        }
                    }
                }
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        // Cancel Always-On Blocking recovery before scope cancel.
        blockingRecoveryJob?.cancel()
        blockingRecoveryJob = null
        OnionVpnService.onUnderlyingNetworkChanged = null
        // Teardown before cancelling scope — otherwise TUN/Tor/DNSCrypt leak on process
        // death paths that skip STOP/REVOKED.
        if (teardownOnce.compareAndSet(false, true)) {
            runCatching {
                // onDestroy runs on the main thread: bound the teardown wait so
                // a wedged module (e.g. stuck Tor control socket) cannot block
                // it indefinitely and ANR mid-teardown, orphaning child processes.
                //
                // Audit COR-9: withTimeoutOrNull cannot interrupt non-cooperative
                // segments (relay thread joins, dnsCrypt.stop, waitUntilDown), so
                // the actual main-thread block can exceed the cap when a segment
                // ignores cancellation — the duration log below is the device
                // signal for that. The cap stays 8s: teardown completeness was
                // traced segment-by-segment (relay stop joins alone can take
                // ~4s; waitUntilDown and tor.stop legitimately take seconds) —
                // cutting to 4s would risk orphaning TUN/Tor/DNSCrypt for a
                // budget that is ANR-adjacent but not ANR-proven (threshold
                // unverified on device). Revisit with device duration data.
                val teardownStartMs = System.currentTimeMillis()
                val completed = runBlocking(Dispatchers.IO) {
                    withTimeoutOrNull(ON_DESTROY_TEARDOWN_TIMEOUT_MS) {
                        val phase = _snapshot.value.phase
                        if (phase != TunnelPhase.Idle && phase != TunnelPhase.Stopping) {
                            Timber.w("onDestroy teardown — phase was %s", phase)
                            teardownModules(
                                resetSnapshot = false,
                                phase = TunnelPhase.Idle,
                                lastError = null,
                            )
                        }
                        true
                    }
                }
                val teardownMs = System.currentTimeMillis() - teardownStartMs
                if (completed != true) {
                    Timber.w(
                        "onDestroy teardown timed out after %d ms (cap %d) — continuing shutdown",
                        teardownMs,
                        ON_DESTROY_TEARDOWN_TIMEOUT_MS,
                    )
                } else {
                    Timber.i(
                        "onDestroy teardown completed in %d ms (cap %d)",
                        teardownMs,
                        ON_DESTROY_TEARDOWN_TIMEOUT_MS,
                    )
                }
            }.onFailure { Timber.w(it, "onDestroy teardown failed") }
        }
        throughputJob?.cancel()
        scope.cancel()
        releaseTunnelWakeLock()
        super.onDestroy()
    }

    private suspend fun runStartSequence() {
        lifecycleMutex.withLock {
            try {
                startTunnel()
            } catch (error: CancellationException) {
                val phase = _snapshot.value.phase
                if (phase == TunnelPhase.StartingTor ||
                    phase == TunnelPhase.StartingDnsCrypt ||
                    phase == TunnelPhase.StartingOpenVpn ||
                    phase == TunnelPhase.StartingVpn ||
                    phase == TunnelPhase.Validating
                ) {
                    Timber.w("Tunnel start cancelled during %s", phase)
                    updateSnapshot(
                        TunnelPhase.Error,
                        lastError = "Tunnel start cancelled",
                    )
                }
                throw error
            } catch (error: Exception) {
                Timber.e(error, "Tunnel start crashed")
                val failure = TunnelFailure.fromThrowable(
                    error,
                    context = "tunnel.start",
                    bootstrapProgress = tor.controlStatus.value.bootstrapProgress,
                )
                // Holding lifecycleMutex — must not re-enter handleFailure's withLock.
                failDuringStart(
                    message = failure.userMessage,
                    fromValidation = false,
                    stopTorProcesses = failure.stopTor,
                )
            }
        }
    }

    /**
     * Start-path failure helper: [runStartSequence] already holds [lifecycleMutex]
     * (non-reentrant). Using plain [handleFailure] here deadlocks the coordinator.
     */
    private suspend fun failDuringStart(
        message: String,
        fromValidation: Boolean = false,
        validations: List<ValidationCheck> = emptyList(),
        stopTorProcesses: Boolean = true,
    ) {
        handleFailure(
            message = message,
            fromValidation = fromValidation,
            validations = validations,
            stopTorProcesses = stopTorProcesses,
            alreadyHoldingLifecycleLock = true,
        )
    }

    private suspend fun startTunnel() {
        OpTrace.info("tunnel", "startTunnel begin engine=${preferences.torEngine}")
        acquireTunnelWakeLock(BOOTSTRAP_WAKELOCK_TIMEOUT_MS)
        // DataStore is source of truth for prefs not carried on ACTION_START (OpenVPN,
        // firewall, app lock, …). Intent extras are a stale subset from TunnelOrchestrator.
        // Audit COR-1: runCatching around a suspending DataStore read folds
        // CancellationException into the stale-prefs fallback and lets a
        // cancelled start continue. Rethrow cancellation; only genuine
        // read failures fall back to the in-memory prefs.
        preferences = try {
            preferencesStore.preferences.first()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            preferences
        }
        preferences = applyDebugBridgeOverride(preferences)
        preferences = applyDebugEngineOverride(preferences)
        if (preferences.openVpnOverTorEnabled && !preferences.firewallEnabled) {
            Timber.i("Enabling interactive firewall — required for Via OVPN")
            preferences = preferences.copy(firewallEnabled = true)
            runCatching {
                preferencesStore.update { it.copy(firewallEnabled = true) }
            }.onFailure { Timber.w(it, "persist firewallEnabled=true failed") }
        }
        DiagnosticsGate.setNoLogsEnabled(preferences.noLogsEnabled)
        // Cancel Tor-bound downloads before we tear down / recycle SOCKS ports.
        domainReputation.onTorUnavailable()

        // Always own the default route BEFORE Tor bootstrap (constant kill-switch).
        if (VpnService.prepare(this) == null) {
            updateSnapshot(TunnelPhase.StartingVpn)
            OpTrace.stepSuspending("tunnel", "blocking_tun", ProcessLogLevel.INFO) {
                val blockingGen = OnionVpnService.nextGeneration()
                vpnBridge.startBlocking(preferences, blockingGen)
                if (!vpnBridge.waitForBlocking(blockingGen)) {
                    failDuringStart("Kill-switch Blocking TUN failed to establish", fromValidation = false)
                    return@stepSuspending
                }
                OpTrace.info("tunnel", "Kill-switch Blocking TUN up before Tor bootstrap")
            }
            // handleFailure → Blocking (not Error) when VPN permission present.
            val afterBlock = _snapshot.value.phase
            if (afterBlock == TunnelPhase.Error || afterBlock == TunnelPhase.Blocking) {
                return
            }
        }

        updateSnapshot(TunnelPhase.StartingTor)

        val ports = OpTrace.step("tunnel", "allocate_ports") {
            TunnelPortAllocator.allocate(preferences.torEngine)
        }
        runtimePorts = ports
        OpTrace.info(
            "tunnel",
            "ports engine=${preferences.torEngine} socks=${ports.torSocksPort} " +
                "dns=${ports.torDnsPort} dnscrypt=${ports.dnsCryptListenPort}",
        )
        Timber.i(
            "Allocated tunnel ports engine=${preferences.torEngine} socks=${ports.torSocksPort} " +
                "dnscryptSocks=${ports.torDnsCryptSocksPort} " +
                "probeSocks=${ports.torProbeSocksPort} " +
                "httpTunnel=${ports.torHttpTunnelPort} dns=${ports.torDnsPort} " +
                "dnscrypt=${ports.dnsCryptListenPort} dnsMode=${preferences.dnsResolverMode}",
        )
        OpTrace.step("tunnel", "pac_start") {
            runCatching {
                pacServer.start()
                // Defer upstream until plane-specific SOCKS is live (onionmasq: sidecar).
                pacServer.updateUpstream(0, 0)
            }.onFailure {
                OpTrace.error("tunnel", "PAC server failed to start", it)
                Timber.e(it, "PAC server failed to start")
            }
        }

        val bootstrapUiJob = scope.launch {
            while (isActive) {
                delay(500)
                updateSnapshot(TunnelPhase.StartingTor, torRunning = tor.isRunning())
            }
        }
        // Resolve onionmasq vs hev before Tor start so prefs/UI stay honest.
        val effectivePlane = TunDataPlaneFactory.resolve(
            this,
            preferences.tunDataPlane,
            preferences.torEngine,
        )
        if (effectivePlane != preferences.tunDataPlane) {
            preferences = preferences.copy(tunDataPlane = effectivePlane)
            // Persist so Settings / next start stay honest (e.g. LITTLE_T × ONIONMASQ → HEV).
            runCatching {
                preferencesStore.update { it.copy(tunDataPlane = effectivePlane) }
            }.onFailure { Timber.w(it, "Failed to persist coerced TUN data plane") }
            Timber.w(
                "TUN data plane coerced to %s (engine=%s) — prefs updated",
                effectivePlane,
                preferences.torEngine,
            )
        }

        // ONIONMASQ: single TorClient inside onionmasq — skip arti-mobile entirely.
        // HEV / C Tor: classic tor.start → DNSCrypt → Connected.
        var activePorts = ports
        if (effectivePlane != TunDataPlane.ONIONMASQ) {
            val torResult = try {
                OpTrace.stepSuspending("tunnel", "tor_start", ProcessLogLevel.INFO) {
                    tor.start(ports, preferences)
                }
            } finally {
                bootstrapUiJob.cancel()
            }
            if (torResult.isFailure) {
                val err = torResult.exceptionOrNull() ?: Exception("Tor failed")
                val failure = TunnelFailure.fromThrowable(
                    err,
                    context = "tor.start",
                    bootstrapProgress = tor.controlStatus.value.bootstrapProgress,
                )
                failDuringStart(failure.userMessage, fromValidation = false, stopTorProcesses = failure.stopTor)
                return
            }
            domainReputation.onTorReady()
            if (preferences.torEngine == TorEngine.ARTI) {
                OpTrace.step("tunnel", "arti_socks_role_mux") {
                    artiSocksRoleMux.start(ports, applicationContext)
                }
                // DNSCrypt force_tcp needs TCP DNS. Arti dns-proxy is UDP-only — always
                // bind TCP bootstrap on :torDnsPort (UDP only if Arti UDP is not answering).
                val dnsUdpReady = ltechnologies.onionphone.onionvpn.core.tor.lifecycle.TorReadiness
                    .isDnsPortReady(ports.torDnsPort, timeoutMs = 2_000)
                Timber.i(
                    "Arti DNSCrypt bootstrap: UDP dnsPort=%s — binding TCP adapter " +
                        "(nativeResolve + SOCKS RESOLVE + DoH fallback)",
                    dnsUdpReady,
                )
                OpTrace.step("tunnel", "socks_dns_bootstrap_relay_arti") {
                    ensureSocksDnsBootstrapRelay(
                        listenPort = ports.torDnsPort,
                        socksPort = ports.torDnsCryptSocksPort,
                        bindUdp = !dnsUdpReady,
                        useSocksResolve = true,
                        hostnameResolver = { host ->
                            org.torproject.arti.ArtiControlNative.resolveHostname(host)
                        },
                    )
                }
                if (!awaitBootstrapRelayTcpReady(attempts = 12, timeoutMs = 10_000) &&
                    !awaitArtiNativeResolveReady(attempts = 8, delayMs = 2_000)
                ) {
                    failDuringStart(
                        message = "Arti TCP DNS bootstrap not ready for DNSCrypt (force_tcp) — fail-closed",
                        fromValidation = false,
                        stopTorProcesses = false,
                    )
                    return
                }
            }
            updateSnapshot(TunnelPhase.StartingDnsCrypt, torRunning = true)
            val dnsResult = OpTrace.stepSuspending("tunnel", "dnscrypt_start", ProcessLogLevel.INFO) {
                dnsCrypt.start(preferences.dnsCryptServerName, ports, preferences)
            }
            if (dnsResult.isFailure) {
                val err = dnsResult.exceptionOrNull() ?: Exception("DNSCrypt failed")
                val failure = TunnelFailure.fromThrowable(err, context = "dnscrypt.start")
                failDuringStart(
                    message = failure.userMessage,
                    fromValidation = false,
                    stopTorProcesses = false,
                )
                return
            }
            pacServer.updateUpstream(ports.torSocksPort, ports.dnsCryptListenPort)
            updateSnapshot(TunnelPhase.StartingVpn, dnsCryptRunning = true)
        } else {
            bootstrapUiJob.cancel()
            updateSnapshot(TunnelPhase.StartingVpn, torRunning = false)
            Timber.i("ONIONMASQ plane — skipping arti-mobile; DNSCrypt after sidecar ready")
        }

        if (VpnService.prepare(this) != null) {
            failDuringStart(
                TunnelFailure.VpnEstablish("VPN permission not granted — approve OnionVPN in system VPN dialog").userMessage,
                fromValidation = false,
                stopTorProcesses = false,
            )
            return
        }

        // Seed firewall prefs before Connected TUN packets (ASK/DENY must not flip mid-flow).
        firewallEngine.applySessionPreferences(preferences)
        firewallEngine.start()

        val vpnGeneration = OnionVpnService.nextGeneration()
        OpTrace.stepSuspending("tunnel", "connected_tun", ProcessLogLevel.INFO) {
            vpnBridge.startConnected(preferences, activePorts, vpnGeneration)
            val vpnReady = vpnBridge.waitForConnected(vpnGeneration, activePorts)
            if (!vpnReady) {
                failDuringStart(
                    TunnelFailure.VpnEstablish(
                        "VPN interface not established (timeout or establish() null)",
                    ).userMessage,
                    fromValidation = false,
                    stopTorProcesses = false,
                )
                return@stepSuspending
            }
        }
        // Blocking is also a terminal path for start (kill-switch engaged).
        val afterTun = _snapshot.value.phase
        if (afterTun == TunnelPhase.Error || afterTun == TunnelPhase.Blocking) return

        if (effectivePlane == TunDataPlane.ONIONMASQ) {
            // UI stays StartingVpn until onionmasq ready — TUN is up but fail-closed until then.
            val ready = OnionVpnService.onionmasqReady.value ||
                withTimeoutOrNull(ONIONMASQ_BOOTSTRAP_TIMEOUT_MS) {
                    OnionVpnService.onionmasqReady.first { it }
                } == true
            if (!ready) {
                failDuringStart(
                    message = "onionmasq not ready for traffic (bootstrap timeout) — fail-closed",
                    fromValidation = false,
                    stopTorProcesses = false,
                )
                return
            }
            val sidecar = ltechnologies.onionphone.onionvpn.core.vpn.onionmasq
                .OnionmasqSocksSidecar.awaitPort(30_000L)
            Timber.i(
                "onionmasq bootstrapReady=%s socksSidecar=%d singleTorClient=true",
                ready,
                sidecar,
            )
            if (sidecar <= 0) {
                failDuringStart(
                    message = "onionmasq SOCKS sidecar not listening — fail-closed",
                    fromValidation = false,
                    stopTorProcesses = false,
                )
                return
            }
            // Automap hev→SocksUidBridge needs the live sidecar port (was 0 at TUN start).
            OnionVpnService.setTorSocksUpstream(sidecar)
            // DNSCrypt force_tcp → TCP DNS on :torDnsPort → sidecar SOCKS RESOLVE
            // (Tor socks-extensions 0xF0 via Arti TorClient::resolve) + DoH fallback.
            OpTrace.step("tunnel", "socks_dns_bootstrap_relay") {
                ensureSocksDnsBootstrapRelay(
                    listenPort = ports.torDnsPort,
                    socksPort = sidecar,
                    bindUdp = true,
                    useSocksResolve = true,
                )
            }
            // Warm a circuit before fail-closed probe (first RESOLVE builds exit path).
            delay(1_500)
            if (!awaitBootstrapRelayTcpReady(attempts = 12, timeoutMs = 3_000)) {
                failDuringStart(
                    message = "DNS bootstrap relay not ready (TCP DNS→SOCKS RESOLVE/DoH) — fail-closed",
                    fromValidation = false,
                    stopTorProcesses = false,
                )
                return
            }
            // Point DNSCrypt + probes at sidecar (same TorClient as TUN).
            // Keep torOpenVpnSocksPort distinct and relay → sidecar so OpenVPN IsolateSOCKSAuth
            // KeepAliveIsolateSOCKSAuth (uopenvpn/popenvpn) does not share the apps SOCKS listen path.
            activePorts = ports.copy(
                torDnsCryptSocksPort = sidecar,
                torProbeSocksPort = sidecar,
                torSocksPort = sidecar,
                // torOpenVpnSocksPort left as allocated dedicated port
            )
            runtimePorts = activePorts
            tor.attachExternalRuntimePorts(activePorts)
            OpTrace.step("tunnel", "onionmasq_openvpn_socks_relay") {
                artiSocksRoleMux.start(activePorts, applicationContext)
            }
            updateSnapshot(TunnelPhase.StartingDnsCrypt, torRunning = true)
            val dnsResult = OpTrace.stepSuspending("tunnel", "dnscrypt_start_sidecar", ProcessLogLevel.INFO) {
                dnsCrypt.start(
                    preferences.dnsCryptServerName,
                    activePorts,
                    preferences,
                    socksPortOverride = sidecar,
                )
            }
            if (dnsResult.isFailure) {
                val err = dnsResult.exceptionOrNull() ?: Exception("DNSCrypt failed")
                val failure = TunnelFailure.fromThrowable(err, context = "dnscrypt.start")
                failDuringStart(
                    message = failure.userMessage,
                    fromValidation = false,
                    stopTorProcesses = false,
                )
                return
            }
            pacServer.updateUpstream(sidecar, activePorts.dnsCryptListenPort)
            domainReputation.onTorReady()
            updateSnapshot(TunnelPhase.StartingVpn, dnsCryptRunning = true, torRunning = true)
        }

        val useDnsCrypt = true
        val hevSocks = OnionVpnService.hevSocksPort.value
        val hevDns = OnionVpnService.hevDnsCryptPort.value
        val dnsPortExpected = if (useDnsCrypt) activePorts.dnsCryptListenPort else hevDns
        // ONIONMASQ: after sidecar wire, socks must equal remapped torSocksPort.
        // HEV: socks+dns match allocated ports AND forwarder still alive.
        val portsOk = if (effectivePlane == TunDataPlane.ONIONMASQ) {
            OnionVpnService.tunForwarderAlive.value &&
                hevDns == activePorts.dnsCryptListenPort &&
                hevSocks > 0 &&
                hevSocks == activePorts.torSocksPort
        } else {
            OnionVpnService.tunForwarderAlive.value &&
                vpnBridge.hevPortsMatch(activePorts, useDnsCrypt)
        }
        if (!portsOk) {
            failDuringStart(
                message = "TUN forwarder port desync (plane=$effectivePlane socks=$hevSocks dns=$hevDns; " +
                    "expected socks=${activePorts.torSocksPort} dns=$dnsPortExpected)",
                fromValidation = false,
                stopTorProcesses = false,
            )
            return
        }

        updateSnapshot(TunnelPhase.Validating, vpnEstablished = true)
        // Wake Tor if dormant so DNSPort / SOCKS5A probes don't Poll/connect timeout.
        maybeSignalActive()
        val validations = runValidation(activePorts)
        val hardFails = validations.filter { TunnelValidator.isHardKillSwitchFailure(it) }
        val softFails = validations.filter {
            it.status == ValidationStatus.Fail && !TunnelValidator.isHardKillSwitchFailure(it)
        }

        softFails.forEach { check ->
            Timber.e("Soft FAIL (Tor kept) [${check.id}] ${check.label}: ${check.detail}")
        }

        if (hardFails.isNotEmpty()) {
            hardFails.forEach { check ->
                Timber.e("Hard FAIL [${check.id}] ${check.label}: ${check.detail}")
            }
            val summary = hardFails.joinToString("; ") { "${it.label}: ${it.detail}" }
            val torDead = hardFails.any {
                it.id == "tor.socks" || it.id == "onionmasq.plane.wiring"
            } || when (effectivePlane) {
                TunDataPlane.ONIONMASQ -> !OnionVpnService.onionmasqReady.value
                else -> !tor.isRunning()
            }
            failDuringStart(
                message = "Validation failed — $summary",
                fromValidation = true,
                validations = validations,
                stopTorProcesses = torDead && effectivePlane != TunDataPlane.ONIONMASQ,
            )
            return
        }

        // Hold CPU while Connected (OnionShare holds wake lock while Tor network on).
        // Open-ended: the stop/teardown paths call releaseTunnelWakeLock().
        acquireTunnelWakeLock(timeoutMs = null)

        if (preferences.openVpnOverTorEnabled && preferences.openVpnProfileConfigured) {
            // Disk is source of truth for imported .ovpn (prefs can drift after clear data).
            val hasOnDisk = openVpnOverTor.hasProfile()
            if (!hasOnDisk) {
                Timber.w("OpenVPN-over-Tor enabled but profile file missing — skip")
                val nextDefault =
                    if (preferences.firewallDefaultAction == FirewallDefaultAction.ALLOW_OVPN) {
                        FirewallDefaultAction.ASK
                    } else {
                        preferences.firewallDefaultAction
                    }
                preferencesStore.update {
                    it.copy(
                        openVpnProfileConfigured = false,
                        openVpnOverTorEnabled = false,
                        firewallDefaultAction = nextDefault,
                    )
                }
                preferences = preferences.copy(
                    openVpnProfileConfigured = false,
                    openVpnOverTorEnabled = false,
                    firewallDefaultAction = nextDefault,
                )
                firewallEngine.clearAllOvpnRules()
                openVpnOverTor.onUpChanged = null
                openVpnOverTor.stop()
            } else {
                updateSnapshot(TunnelPhase.StartingOpenVpn, vpnEstablished = true, torRunning = true)
                openVpnOverTor.protectSocket = { fd -> OnionVpnService.protectSocket(fd) }
                openVpnOverTor.onUpChanged = { _ ->
                    firewallEngine.refreshActivePromptForOvpn()
                    val p = _snapshot.value.phase
                    if (p == TunnelPhase.Connected || p == TunnelPhase.StartingOpenVpn) {
                        updateSnapshot(p, vpnEstablished = true, torRunning = true)
                    }
                }
                val ovpnResult = OpTrace.stepSuspending("tunnel", "openvpn_over_tor_start") {
                    startOpenVpnOverTorWithAuthFallback(activePorts, preferences)
                }
                if (ovpnResult.isFailure) {
                    Timber.w(
                        ovpnResult.exceptionOrNull(),
                        "OpenVPN-over-Tor failed — ALLOW_OVPN unavailable (Tor path OK)",
                    )
                } else {
                    Timber.i("OpenVPN-over-Tor ready — Via OVPN enabled")
                }
            }
        } else {
            if (preferences.openVpnOverTorEnabled && !preferences.openVpnProfileConfigured) {
                Timber.w("OpenVPN-over-Tor enabled but no profile — import .ovpn in Settings")
            }
            openVpnOverTor.onUpChanged = null
            openVpnOverTor.stop()
        }

        updateSnapshot(
            phase = TunnelPhase.Connected,
            validations = validations,
            torRunning = true,
            dnsCryptRunning = useDnsCrypt && dnsCrypt.isRunning(),
            vpnEstablished = true,
        )
        // Wake Tor if we previously SIGNAL DORMANT from kill-switch Blocking (C Tor only).
        maybeSignalActive()
        // HEV / classic / arti-mobile Ext only — onionmasq has no live dirtiness JNI.
        if (!isOnionmasqPlane() &&
            (
                preferences.torEngine.capabilities.liveCircuitTiming ||
                    preferences.torEngine.capabilities.liveSetConf
                )
        ) {
            tor.applyCircuitTimingLive(
                preferences.torMaxCircuitDirtinessSec,
                preferences.torNewCircuitPeriodSec,
            )
        }
        // Classic ControlPort circuit poll — Arti has no CIRC events (onionmasq uses event repo).
        if (preferences.torEngine.capabilities.classicControlPlane) {
            circuitLifecycle.start()
        } else {
            circuitLifecycle.stop()
        }
        startPeriodicValidation()
        startForwarderWatchdog()
        registerTorNativePackageReceiver()
        startThroughputUpdates()
        if (DiagnosticsGate.enabled()) {
            OnionVpnApplication.profiler(application)?.start()
        }
        OpTrace.info("tunnel", "Connected — diagnostics=${DiagnosticsGate.enabled()}")
        MemoryHygiene.afterHeavyWork("tunnel_connected")
    }

    private suspend fun runValidation(ports: TunnelRuntimePorts) = try {
        OpTrace.stepSuspending("tunnel", "validate", ProcessLogLevel.INFO) {
            withTimeout(VALIDATION_TIMEOUT_MS) {
                tor.refreshControlInfo()
                val base = TunnelValidator.validateAll(
                    context = applicationContext,
                    torConfigFile = tor.runtimeConfigFile,
                    dnsCryptConfigFile = dnsCrypt.configFile,
                    vpnEstablished = OnionVpnService.vpnEstablished.value,
                    killSwitchEnabled = preferences.killSwitchEnabled,
                    runtimePorts = ports,
                    dnsResolverMode = preferences.dnsResolverMode,
                    torEngine = preferences.torEngine,
                )
                // arti-mobile control health is N/A on single-TorClient onionmasq.
                if (isOnionmasqPlane()) {
                    base
                } else {
                    base + TorControlHealth.validate(
                        status = tor.controlStatus.value,
                        engine = preferences.torEngine,
                    )
                }
            }
        }
    } catch (error: TimeoutCancellationException) {
        // withTimeout throws TimeoutCancellationException (a CancellationException).
        // Must NOT rethrow — that cancels startTunnel ("Tunnel start cancelled during Validating").
        OpTrace.error("tunnel", "Validation timed out — hard-gate", error)
        Timber.e(error, "Validation timed out — running hard-gate (do not cancel start)")
        validationTimeoutHardGate(ports, error)
    } catch (error: CancellationException) {
        throw error
    } catch (error: Exception) {
        OpTrace.error("tunnel", "Validation timed out or failed", error)
        Timber.e(error, "Validation timed out or failed")
        validationTimeoutHardGate(ports, error)
    }

    private suspend fun validationTimeoutHardGate(
        ports: TunnelRuntimePorts,
        error: Exception,
    ): List<ValidationCheck> {
        // Soft timeout must not alone Block — but never promote on SOCKS TCP alone.
        // Re-run a fast hard-gate (wiring + routes + Private DNS / Always-on owner).
        val hardGate = runCatching {
            withTimeout(HARD_GATE_TIMEOUT_MS) {
                TunnelValidator.validateHardGate(
                    context = applicationContext,
                    dnsCryptConfigFile = dnsCrypt.configFile,
                    vpnEstablished = OnionVpnService.vpnEstablished.value,
                    killSwitchEnabled = preferences.killSwitchEnabled,
                    runtimePorts = ports,
                    dnsResolverMode = preferences.dnsResolverMode,
                )
            }
        }.getOrElse { gateError ->
            if (gateError is TimeoutCancellationException) {
                Timber.e(gateError, "Hard-gate timed out — fail-closed (never SOCKS-only promote)")
            } else if (gateError is CancellationException) {
                throw gateError
            } else {
                Timber.e(gateError, "Hard-gate after timeout failed — fail-closed (never SOCKS-only promote)")
            }
            listOf(
                ValidationCheck(
                    id = "validation.hard_gate",
                    label = "Hard kill-switch gate",
                    status = ValidationStatus.Fail,
                    detail = gateError.message ?: "Hard-gate failed after validation timeout",
                    tripsKillSwitch = true,
                ),
            )
        }
        return listOf(
            ValidationCheck(
                id = "validation.timeout",
                label = "Tunnel validation",
                status = ValidationStatus.Fail,
                detail = error.message ?: "Validation failed",
                tripsKillSwitch = false,
            ),
        ) + hardGate
    }

    private suspend fun handleFailure(
        message: String,
        fromValidation: Boolean,
        validations: List<ValidationCheck> = emptyList(),
        /** Only stop Tor when SOCKS/process is dead — never nuke a live Tor path for soft faults. */
        stopTorProcesses: Boolean = true,
        alreadyHoldingLifecycleLock: Boolean = false,
    ) {
        if (alreadyHoldingLifecycleLock) {
            handleFailureLocked(message, fromValidation, validations, stopTorProcesses)
        } else {
            lifecycleMutex.withLock {
                handleFailureLocked(message, fromValidation, validations, stopTorProcesses)
            }
        }
    }

    private suspend fun handleFailureLocked(
        message: String,
        fromValidation: Boolean,
        validations: List<ValidationCheck>,
        stopTorProcesses: Boolean,
    ) {
        val phase = _snapshot.value.phase
        if (phase == TunnelPhase.Stopping || phase == TunnelPhase.Idle) {
            Timber.i("handleFailure ignored — phase=%s", phase)
            return
        }
        val bootstrapping = phase == TunnelPhase.StartingTor ||
            phase == TunnelPhase.StartingDnsCrypt ||
            phase == TunnelPhase.StartingOpenVpn ||
            phase == TunnelPhase.StartingVpn ||
            phase == TunnelPhase.Validating
        // Never leave Starting* stuck: defer only once Connected (NEWNYM / soft recover).
        if (!bootstrapping && (identityRefreshing || tor.isInMaintenance)) {
            // Audit circuit M2: record instead of dropping — replayed from
            // the throughput tick once the window closes.
            pendingTunnelFailure = PendingTunnelFailure(
                message = message,
                fromValidation = fromValidation,
                validations = validations,
                stopTorProcesses = stopTorProcesses,
            )
            Timber.i("handleFailure deferred — identity/maintenance (%s)", message)
            return
        }
        // This invocation supersedes any earlier deferred failure.
        pendingTunnelFailure = null
        // Audit circuit M7: leaving Connected makes a deferred NEWNYM stale.
        pendingNewNym = false
        Timber.e("Tunnel failure: $message (stopTor=$stopTorProcesses fromValidation=$fromValidation)")
        // Keep wake lock in Blocking (Tor may still run); only release on full teardown.
        stopThroughputUpdates()

        val canBlock = VpnService.prepare(this) == null
        if (canBlock) {
            enterBlockingMode(message, validations, stopTorProcesses = stopTorProcesses)
            return
        }

        teardownModules(resetSnapshot = false, phase = TunnelPhase.Error, lastError = message, validations = validations)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    /**
     * Kill-switch: Blocking TUN blackholes **app** packets that cannot be Tor-routed.
     * Tor/DNSCrypt stay alive when [stopTorProcesses] is false so correctly-working
     * circuits / bidouilles (self-exclusion, dual SocksPorts, TunDnsMux) are not torn down.
     */
    private suspend fun enterBlockingMode(
        message: String,
        validations: List<ValidationCheck>,
        stopTorProcesses: Boolean,
    ) {
        domainReputation.onTorUnavailable()
        validationJob?.cancel()
        validationJob = null
        updateSnapshot(TunnelPhase.Blocking, lastError = message, validations = validations)
        val gen = OnionVpnService.nextGeneration()
        vpnBridge.startBlocking(preferences, gen)
        if (!vpnBridge.waitForBlocking(gen)) {
            Timber.e("Kill-switch Blocking TUN failed to establish — tearing down")
            teardownModules(
                resetSnapshot = false,
                phase = TunnelPhase.Error,
                lastError = TunnelFailure.VpnEstablish(
                    "Kill-switch could not engage Blocking TUN after: $message",
                ).userMessage,
                validations = validations,
            )
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }
        stopSocksDnsBootstrapRelay()
        // Drop stale onionmasq sidecar publish so probes don't hit ghost ports.
        tor.clearExternalRuntimePorts()
        if (stopTorProcesses) {
            dnsCrypt.stop()
            tor.stop()
            releaseTunnelWakeLock()
        } else {
            // Open-ended while Blocking with dormant Tor kept for recovery;
            // releaseTunnelWakeLock() runs on stop/recovery transitions.
            acquireTunnelWakeLock(timeoutMs = null)
            tor.signalDormant()
            Timber.i(
                "Kill-switch Blocking TUN only — engine=%s kept for recovery (dormant=%s)",
                preferences.torEngine,
                preferences.torEngine.capabilities.dormantSignals,
            )
        }
        updateSnapshot(
            phase = TunnelPhase.Blocking,
            torRunning = tor.isRunning(),
            dnsCryptRunning = dnsCrypt.isRunning(),
            vpnEstablished = OnionVpnService.vpnEstablished.value,
            lastError = message,
            validations = validations,
        )
        notifications.update(TunnelPhase.Blocking, throughputText)
        // Space unlock / flaky uplink: do not stay blackholed forever.
        maybeScheduleBlockingRecovery(fromAlwaysOn = OnionVpnService.vpnAlwaysOn.value)
    }

    /**
     * After Always-On / kill-switch Blocking, retry Connected when uplink is VALIDATED.
     * Caps attempts so we do not spin when Tor is permanently broken.
     */
    private fun maybeScheduleBlockingRecovery(fromAlwaysOn: Boolean) {
        // Always-On, prior recovery lane, or network flap while Blocking — all eligible.
        if (!fromAlwaysOn &&
            alwaysOnRecoveryAttempt.get() <= 0 &&
            !OnionVpnService.vpnAlwaysOn.value &&
            _snapshot.value.phase != TunnelPhase.Blocking
        ) {
            return
        }
        if (_snapshot.value.phase != TunnelPhase.Blocking && !fromAlwaysOn) return
        blockingRecoveryJob?.cancel()
        blockingRecoveryJob = scope.launch {
            while (isActive && alwaysOnRecoveryAttempt.get() < MAX_ALWAYS_ON_RECOVERY) {
                val attempt = alwaysOnRecoveryAttempt.get()
                delay(ALWAYS_ON_RECOVERY_BASE_MS * (1L shl attempt.coerceAtMost(3)))
                if (_snapshot.value.phase != TunnelPhase.Blocking) return@launch
                if (!hasValidatedNonVpnUplink()) {
                    Timber.d("Blocking recovery: waiting for VALIDATED uplink")
                    continue
                }
                if (tunnelJob?.isActive == true) return@launch
                val nextAttempt = alwaysOnRecoveryAttempt.incrementAndGet()
                Timber.i(
                    "Blocking recovery attempt %d/%d",
                    nextAttempt,
                    MAX_ALWAYS_ON_RECOVERY,
                )
                lifecycleMutex.withLock {
                    if (_snapshot.value.phase != TunnelPhase.Blocking) return@withLock
                    if (tunnelJob?.isActive == true) return@withLock
                    tunnelJob = scope.launch {
                        teardownOnce.set(false)
                        preferences = preferencesStore.preferences.first()
                        runStartSequence()
                    }
                }
                delay(15_000)
                if (_snapshot.value.phase == TunnelPhase.Connected) {
                    alwaysOnRecoveryAttempt.set(0)
                    return@launch
                }
            }
            if (_snapshot.value.phase == TunnelPhase.Blocking) {
                Timber.w("Blocking recovery exhausted — user must reconnect from UI")
            }
        }
    }

    /**
     * Any validated non-VPN uplink. Scans [android.net.ConnectivityManager.allNetworks]:
     * `activeNetwork` is the VPN itself while Blocking/Connected is up, so it
     * could never report the underlying carrier and recovery spun forever.
     */
    private fun hasValidatedNonVpnUplink(): Boolean {
        val cm = getSystemService(android.net.ConnectivityManager::class.java) ?: return false
        return cm.allNetworks.any { network ->
            val caps = cm.getNetworkCapabilities(network) ?: return@any false
            caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED) &&
                !caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)
        }
    }

    private suspend fun runStopSequence(userInitiated: Boolean) {
        lifecycleMutex.withLock {
            tunnelJob?.cancel()
            tunnelJob = null
            newNymJob?.cancel()
            newNymJob = null
            identityRefreshing = false
            // Audit circuit M2: a deferred failure must not outlive STOP.
            pendingTunnelFailure = null
            // Audit circuit M7: a deferred NEWNYM must not outlive STOP.
            pendingNewNym = false
            validationJob?.cancel()
            validationJob = null
            stopThroughputUpdates()
            forwarderWatchJob?.cancel()
            forwarderWatchJob = null
            blockingRecoveryJob?.cancel()
            blockingRecoveryJob = null
            alwaysOnRecoveryAttempt.set(0)
            firewallEngine.clearSessionRules()
            teardownModules(
                resetSnapshot = userInitiated,
                phase = TunnelPhase.Stopping,
                lastError = null,
            )
            if (userInitiated) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
    }

    private suspend fun teardownModules(
        resetSnapshot: Boolean,
        phase: TunnelPhase,
        lastError: String?,
        validations: List<ValidationCheck> = emptyList(),
    ) {
        teardownOnce.set(true)
        OpTrace.info("tunnel", "teardown phase=$phase error=${lastError ?: "-"}")
        OnionVpnApplication.profiler(application)?.stop()
        domainReputation.onTorUnavailable()
        updateSnapshot(
            phase,
            lastError = lastError,
            validations = validations,
            clearError = lastError == null,
        )
        validationJob?.cancel()
        validationJob = null
        unregisterTorNativePackageReceiver()
        circuitLifecycle.stop()
        firewallEngine.stop()
        openVpnOverTor.onUpChanged = null
        runCatching { openVpnOverTor.stop() }
        runCatching { pacServer.stop() }
        vpnBridge.destroy()
        vpnBridge.waitUntilDown()
        dnsCrypt.stop()
        stopSocksDnsBootstrapRelay()
        onionmasqDnsNymEpoch = 0
        TunnelEndpoints.resetAppSocksNymEpoch()
        artiSocksRoleMux.stop()
        tor.clearExternalRuntimePorts()
        tor.stop()
        releaseTunnelWakeLock()
        // Drop rebuildable maps left by TUN/DNS/firewall so Idle RSS/heap can fall.
        DnsHostnameCache.clear()
        OnionAutomapAllocator.clear()
        TcpFlowUidIndex.clear()
        MemoryHygiene.onTrim(MemoryHygiene.TrimLevel.HARD)
        MemoryHygiene.afterHeavyWork("tunnel_teardown")
        if (resetSnapshot) {
            runtimePorts = null
            throughputTracker.reset()
            _snapshot.value = TunnelSnapshot()
        }
        // Allow a later START after clean STOP / destroy.
        if (phase == TunnelPhase.Idle || phase == TunnelPhase.Stopping || resetSnapshot) {
            teardownOnce.set(false)
        }
    }

    private fun startForwarderWatchdog() {
        forwarderWatchJob?.cancel()
        forwarderWatchJob = scope.launch {
            OnionVpnService.tunForwarderAlive.collect { alive ->
                if (!alive && _snapshot.value.phase == TunnelPhase.Connected) {
                    if (tor.isInMaintenance || OnionVpnService.vpnRebinding.value) {
                        pendingForwarderCheck = true
                        Timber.i("TUN forwarder flap ignored — Tor maintenance / VPN rebind")
                        return@collect
                    }
                    pendingForwarderCheck = false
                    lifecycleMutex.withLock {
                        if (_snapshot.value.phase != TunnelPhase.Connected) return@withLock
                        if (tor.isInMaintenance || OnionVpnService.vpnRebinding.value) {
                            pendingForwarderCheck = true
                            Timber.i("TUN forwarder recovery deferred — Tor maintenance / rebind")
                            return@withLock
                        }
                        val ports = runtimePorts
                        val socksUp = ports != null && isSocksReachable(ports.torSocksPort)
                        val canRebind = ports != null && socksUp &&
                            (isOnionmasqLive() || tor.isRunning())
                        if (canRebind) {
                            Timber.w("TUN forwarder died — data plane still up; rebinding forwarder")
                            val gen = OnionVpnService.nextGeneration()
                            vpnBridge.startConnected(preferences, ports!!, gen)
                            if (vpnBridge.waitForConnected(gen, ports)) {
                                if (isOnionmasqPlane() && !rewireOnionmasqAfterConnectedRebind(ports)) {
                                    Timber.e("onionmasq rebind missing sidecar wire — kill-switch")
                                } else {
                                    Timber.i("TUN forwarder rebound after forwarder death")
                                    return@withLock
                                }
                            }
                        }
                        if (tor.isInMaintenance) {
                            pendingForwarderCheck = true
                            Timber.i("TUN forwarder kill-switch skipped — Tor maintenance")
                            return@withLock
                        }
                        Timber.e("TUN forwarder dead and Tor path unusable — kill-switch Blocking TUN")
                        handleFailure(
                            message = "TUN forwarder died",
                            fromValidation = true,
                            stopTorProcesses = !tor.isRunning(),
                            alreadyHoldingLifecycleLock = true,
                        )
                    }
                } else if (alive) {
                    pendingForwarderCheck = false
                }
            }
        }
    }

    /**
     * hev: [addDisallowedApplication] is apply-once at establish — package install/update
     * of Tor-native BYPASS apps requires Connected rebind.
     * onionmasq: [OnionmasqTunForwarder] refreshes [setExcludedUids] in its own receiver;
     * do not rebind here (would tear Automap bridge / lose sidecar upstream wiring).
     */
    private fun registerTorNativePackageReceiver() {
        unregisterTorNativePackageReceiver()
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context?, intent: Intent?) {
                val action = intent?.action ?: return
                if (action != Intent.ACTION_PACKAGE_ADDED &&
                    action != Intent.ACTION_PACKAGE_REMOVED &&
                    action != Intent.ACTION_PACKAGE_REPLACED
                ) {
                    return
                }
                val pkg = intent.data?.schemeSpecificPart
                if (!TorNativeAppUids.isBypassPackage(pkg.orEmpty()) &&
                    !TorNativeAppUids.isBypassPackageFromUri(intent.dataString)
                ) {
                    return
                }
                Timber.i("Tor-native package change action=%s pkg=%s — schedule VPN rebind", action, pkg)
                scheduleTorNativePackageRebind()
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addDataScheme("package")
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("UnspecifiedRegisterReceiverFlag")
                registerReceiver(receiver, filter)
            }
            torNativePackageReceiver = receiver
            Timber.i("Tor-native package rebind receiver registered")
        }.onFailure { Timber.w(it, "Tor-native package receiver register failed") }
    }

    private fun unregisterTorNativePackageReceiver() {
        torNativePackageRebindJob?.cancel()
        torNativePackageRebindJob = null
        val receiver = torNativePackageReceiver ?: return
        torNativePackageReceiver = null
        runCatching { unregisterReceiver(receiver) }
            .onFailure { Timber.w(it, "Tor-native package receiver unregister failed") }
    }

    private fun scheduleTorNativePackageRebind() {
        if (isOnionmasqPlane()) {
            Timber.d("Tor-native package change on onionmasq — UID refresh owns BYPASS (no rebind)")
            return
        }
        torNativePackageRebindJob?.cancel()
        torNativePackageRebindJob = scope.launch {
            delay(TOR_NATIVE_PACKAGE_REBIND_DEBOUNCE_MS)
            if (_snapshot.value.phase != TunnelPhase.Connected) return@launch
            if (tor.isInMaintenance || OnionVpnService.vpnRebinding.value) {
                Timber.i("Tor-native package rebind deferred — maintenance/rebind")
                return@launch
            }
            lifecycleMutex.withLock {
                if (_snapshot.value.phase != TunnelPhase.Connected) return@withLock
                if (isOnionmasqPlane()) return@withLock
                if (tor.isInMaintenance || OnionVpnService.vpnRebinding.value) return@withLock
                val ports = runtimePorts ?: return@withLock
                val socksUp = isSocksReachable(ports.torSocksPort)
                if (!socksUp && !tor.isRunning()) return@withLock
                Timber.i("Rebinding Connected VPN after Tor-native package change")
                val gen = OnionVpnService.nextGeneration()
                vpnBridge.startConnected(preferences, ports, gen)
                if (vpnBridge.waitForConnected(gen, ports)) {
                    Timber.i("Connected VPN rebound for Tor-native BYPASS update")
                } else {
                    Timber.w("Tor-native package rebind failed — keeping previous plane")
                }
            }
        }
    }

    private fun isSocksReachable(port: Int): Boolean = try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(TunnelEndpoints.LOOPBACK, port), 1_000)
        }
        true
    } catch (_: Exception) {
        false
    }

    private fun startPeriodicValidation() {
        validationJob?.cancel()
        validationJob = scope.launch {
            var ticks = 0
            while (isActive) {
                delay(VALIDATION_INTERVAL_MS)
                if (_snapshot.value.phase != TunnelPhase.Connected) continue
                if (tor.isInMaintenance || OnionVpnService.vpnRebinding.value) {
                    Timber.i("Periodic validation deferred — Tor maintenance / VPN rebind")
                    continue
                }
                val ports = runtimePorts ?: continue
                ticks++
                val checks = if (ticks % FULL_VALIDATION_TICKS == 0) {
                    maybeSignalActive()
                    TunnelValidator.validateAll(
                        context = applicationContext,
                        torConfigFile = tor.runtimeConfigFile,
                        dnsCryptConfigFile = dnsCrypt.configFile,
                        vpnEstablished = OnionVpnService.vpnEstablished.value,
                        killSwitchEnabled = preferences.killSwitchEnabled,
                        runtimePorts = ports,
                        dnsResolverMode = preferences.dnsResolverMode,
                        includeExitIp = true,
                        torEngine = preferences.torEngine,
                    )
                } else {
                    TunnelValidator.validateLite(
                        context = applicationContext,
                        torConfigFile = tor.runtimeConfigFile,
                        dnsCryptConfigFile = dnsCrypt.configFile,
                        vpnEstablished = OnionVpnService.vpnEstablished.value,
                        killSwitchEnabled = preferences.killSwitchEnabled,
                        runtimePorts = ports,
                        dnsResolverMode = preferences.dnsResolverMode,
                        torEngine = preferences.torEngine,
                    )
                }
                // TOCTOU: NEWNYM / hard recover / TUN rebind may have started while probes ran.
                if (tor.isInMaintenance ||
                    OnionVpnService.vpnRebinding.value ||
                    _snapshot.value.phase != TunnelPhase.Connected
                ) {
                    Timber.i(
                        "Periodic validation discarded — maintenance=%s rebind=%s phase=%s",
                        tor.isInMaintenance,
                        OnionVpnService.vpnRebinding.value,
                        _snapshot.value.phase,
                    )
                    continue
                }
                val hardFails = checks.filter {
                    TunnelValidator.isHardKillSwitchFailure(it) &&
                        !(it.id == "vpn.not.established" && OnionVpnService.vpnRebinding.value)
                }
                val softFails = checks.filter {
                    it.status == ValidationStatus.Fail && !TunnelValidator.isHardKillSwitchFailure(it)
                }
                _snapshot.update { it.copy(validations = checks) }
                softFails.forEach { check ->
                    Timber.e("Periodic soft FAIL [${check.id}] ${check.label}: ${check.detail}")
                }
                if (hardFails.isNotEmpty()) {
                    if (tor.isInMaintenance ||
                        OnionVpnService.vpnRebinding.value ||
                        _snapshot.value.phase != TunnelPhase.Connected
                    ) {
                        Timber.i("Periodic hard FAIL ignored — Tor maintenance / rebind / phase changed")
                        continue
                    }
                    hardFails.forEach { check ->
                        Timber.e("Periodic hard FAIL [${check.id}] ${check.label}: ${check.detail}")
                    }
                    val summary = hardFails.joinToString("; ") { it.label }
                    val torDead = hardFails.any {
                        it.id == "tor.socks" || it.id == "onionmasq.plane.wiring"
                    } || !isDataPlaneTorLive()
                    handleFailure(
                        message = "Leak detected — $summary",
                        fromValidation = true,
                        validations = checks,
                        // onionmasq: keep DNSCrypt/relay when TUN plane still live.
                        stopTorProcesses = torDead && !isOnionmasqPlane(),
                    )
                    break
                }
            }
        }
    }

    private fun startThroughputUpdates() {
        throughputJob?.cancel()
        throughputTracker.reset()
        var ticks = 0
        throughputJob = scope.launch {
            while (isActive) {
                delay(THROUGHPUT_INTERVAL_MS)
                val phase = _snapshot.value.phase
                if (phase != TunnelPhase.Connected && phase != TunnelPhase.StartingTor) continue
                // Aggregate bandwidth = process-wide traffic/read|written deltas (all circuits).
                // BW events are also global; CIRC_BW/STREAM_BW are never used (per-circuit).
                // Circuit dumps only every ~2 min; lite health every ~10s.
                ticks++
                if (ticks % TRAFFIC_REFRESH_TICKS == 0) {
                    if (preferences.torEngine.capabilities.classicControlPlane &&
                        tor.control.isConnected
                    ) {
                        tor.refreshControlTraffic()
                    }
                }
                if (ticks % LITE_CONTROL_REFRESH_TICKS == 0 || phase == TunnelPhase.StartingTor) {
                    if (preferences.torEngine.capabilities.classicControlPlane) {
                        // Also runs when disconnected — heals ControlPort after reader EOF.
                        tor.refreshControlHealthLite()
                    }
                }
                val st = tor.controlStatus.value
                if (phase == TunnelPhase.Connected && st.connected) {
                    stabilityRecovery.maybeApply(st)
                }
                if (phase == TunnelPhase.Blocking && pendingNetworkRecover) {
                    pendingNetworkRecover = false
                    maybeScheduleBlockingRecovery(fromAlwaysOn = OnionVpnService.vpnAlwaysOn.value)
                }
                if (phase == TunnelPhase.Connected && !tor.isInMaintenance) {
                    // Audit circuit M2: replay a failure deferred during the
                    // identity-refresh/maintenance window (mirrors
                    // pendingNetworkRecover below). Skip the rest of this
                    // tick — handleFailure may have left Connected.
                    val deferredFailure = pendingTunnelFailure
                    if (deferredFailure != null && !identityRefreshing) {
                        pendingTunnelFailure = null
                        Timber.i(
                            "Replaying deferred tunnel failure after maintenance (%s)",
                            deferredFailure.message,
                        )
                        handleFailure(
                            message = deferredFailure.message,
                            fromValidation = deferredFailure.fromValidation,
                            validations = deferredFailure.validations,
                            stopTorProcesses = deferredFailure.stopTorProcesses,
                        )
                        continue
                    }
                    // Audit circuit M7: replay a NEWNYM deferred during
                    // maintenance. Re-dispatching ACTION_NEWNYM re-checks
                    // every gate (phase, maintenance, cooldown) at replay
                    // time instead of executing the stale intent blindly.
                    if (pendingNewNym && !identityRefreshing &&
                        newNymJob?.isActive != true
                    ) {
                        pendingNewNym = false
                        Timber.i("Replaying deferred NEWNYM after maintenance")
                        startService(
                            Intent(
                                this@TunnelForegroundService,
                                TunnelForegroundService::class.java,
                            ).setAction(ACTION_NEWNYM),
                        )
                    }
                    if (pendingNetworkRecover) {
                        recoverUnderlyingNetwork(fromPending = true)
                    }
                    if (pendingForwarderCheck &&
                        !OnionVpnService.vpnRebinding.value &&
                        !OnionVpnService.tunForwarderAlive.value
                    ) {
                        pendingForwarderCheck = false
                        Timber.i("Replaying deferred TUN forwarder check after maintenance")
                        // Collector only fires on StateFlow change — nudge false→ already false.
                        // Run the same recovery path inline.
                        lifecycleMutex.withLock {
                            if (_snapshot.value.phase != TunnelPhase.Connected) return@withLock
                            val ports = runtimePorts
                            val canRebind = ports != null &&
                                isSocksReachable(ports.torSocksPort) &&
                                (isOnionmasqLive() || tor.isRunning())
                            if (canRebind) {
                                val gen = OnionVpnService.nextGeneration()
                                vpnBridge.startConnected(preferences, ports!!, gen)
                                if (vpnBridge.waitForConnected(gen, ports)) {
                                    if (isOnionmasqPlane() &&
                                        !rewireOnionmasqAfterConnectedRebind(ports)
                                    ) {
                                        Timber.e("onionmasq deferred rebind missing sidecar — kill-switch")
                                    } else {
                                        return@withLock
                                    }
                                }
                            }
                            handleFailure(
                                message = "TUN forwarder died",
                                fromValidation = true,
                                stopTorProcesses = !isDataPlaneTorLive() && !isOnionmasqPlane(),
                                alreadyHoldingLifecycleLock = true,
                            )
                        }
                    } else if (OnionVpnService.tunForwarderAlive.value) {
                        pendingForwarderCheck = false
                    }
                }
                val builtLive = circuitLifecycle.liveCircuits.value.count {
                    it.info.status.equals("BUILT", ignoreCase = true)
                }
                val useControlTraffic = preferences.torEngine.capabilities.classicControlPlane &&
                    st.connected
                if (phase == TunnelPhase.Connected && useControlTraffic) {
                    throughputTracker.formatAggregate(
                        st,
                        builtCircuits = if (st.connected) builtLive else st.builtCircuits,
                    )
                } else if (phase == TunnelPhase.Connected) {
                    // Arti / no control traffic: UID TrafficStats is the 1:1 GETINFO traffic stand-in.
                    throughputTracker.sampleUidFallback()
                }
                updateSnapshot(phase)
            }
        }
    }

    private fun stopThroughputUpdates() {
        throughputJob?.cancel()
        throughputJob = null
        throughputTracker.reset()
    }

    /**
     * @param timeoutMs bootstrap budget; null = hold until [releaseTunnelWakeLock]
     *   (Connected / Blocking with Tor — mirrors OnionShare wake lock while network on).
     */
    private fun acquireTunnelWakeLock(timeoutMs: Long?) {
        releaseTunnelWakeLock()
        val pm = getSystemService(POWER_SERVICE) as? PowerManager ?: run {
            Timber.w("PowerManager unavailable — tunnel wake lock not acquired")
            return
        }
        tunnelWakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "OnionVPN:Tunnel").apply {
            setReferenceCounted(false)
            if (timeoutMs != null) {
                acquire(timeoutMs)
            } else {
                @Suppress("DEPRECATION")
                acquire()
            }
        }
    }

    private fun releaseTunnelWakeLock() {
        tunnelWakeLock?.let { lock ->
            if (lock.isHeld) {
                try {
                    lock.release()
                } catch (_: RuntimeException) {
                    // already released
                }
            }
        }
        tunnelWakeLock = null
    }

    private fun updateSnapshot(
        phase: TunnelPhase,
        validations: List<ValidationCheck>? = null,
        torRunning: Boolean? = null,
        dnsCryptRunning: Boolean? = null,
        vpnEstablished: Boolean? = null,
        lastError: String? = _snapshot.value.lastError,
        clearError: Boolean = false,
    ) {
        val caps = preferences.torEngine.capabilities
        // Audit circuit L4: read the pair atomically (same publish generation).
        val (liveCircs, liveStreams) = circuitLifecycle.liveSnapshot()
        val controlUp = caps.classicControlPlane && tor.control.isConnected
        val builtLive = liveCircs.count { it.info.status.equals("BUILT", ignoreCase = true) }
        _snapshot.update { prev ->
            TunnelSnapshotBuilder.build(
                phase = phase,
                preferences = preferences,
                torStatus = tor.controlStatus.value,
                throughputText = throughputText,
                validations = validations ?: prev.validations,
                torRunning = torRunning ?: prev.torRunning,
                dnsCryptRunning = dnsCryptRunning ?: prev.dnsCryptRunning,
                vpnEstablished = vpnEstablished ?: prev.vpnEstablished,
                lastError = if (clearError) null else (lastError ?: prev.lastError),
                runtimePorts = runtimePorts,
                liveBuiltCircuits = if (controlUp) builtLive else -1,
                liveStreamCount = if (controlUp) liveStreams.size else -1,
                torEngine = preferences.torEngine,
                identityRefreshing = identityRefreshing,
                onionmasqReady = isOnionmasqLive(),
                newNymCooldownUntilMs = newNymCooldownUntilMs(),
                openVpnUp = FirewallBridge.openVpnOverTorUp,
                openVpnDetail = openVpnOverTor.status.value.let { st ->
                    when {
                        st.phase == OpenVpnPhase.Idle && !preferences.openVpnOverTorEnabled -> ""
                        st.detail.isNotBlank() -> "${st.phase}: ${st.detail}"
                        else -> st.phase.name
                    }
                },
            )
        }
        notifications.updateIfChanged(
            phase,
            throughputText,
            lastNotificationText,
            lastNotificationUpdateMs,
            lastNotificationPhase,
        ).also { (text, at, p) ->
            lastNotificationText = text
            lastNotificationUpdateMs = at
            lastNotificationPhase = p
        }
    }

    private fun maybeSignalActive() {
        if (!preferences.torEngine.capabilities.dormantSignals) return
        val st = tor.controlStatus.value
        val controlLive = preferences.torEngine == TorEngine.LITTLE_T &&
            tor.control.isConnected
        val artiLive = preferences.torEngine == TorEngine.ARTI &&
            (st.connected || tor.isRunning())
        if (!controlLive && !artiLive) return
        // Orbot: SIGNAL ACTIVE whenever control is up before probes — not only when dormant.
        tor.signalActive()
    }

    /** Earliest time New Identity may fire again (UI canNewNym + service debounce). */
    private fun newNymCooldownUntilMs(): Long {
        val onion = if (lastOnionmasqNewNymMs > 0) {
            lastOnionmasqNewNymMs + ONIONMASQ_NEWNYM_MIN_INTERVAL_MS
        } else {
            0L
        }
        val little = if (lastLittleTNewNymMs > 0) {
            lastLittleTNewNymMs + LITTLE_T_NEWNYM_SOFT_DEBOUNCE_MS
        } else {
            0L
        }
        // Audit circuit M3: include the Arti stamp (TPM-owned) so the UI
        // canNewNym cooldown is truthful on the Arti engine too.
        val arti = tor.nextArtiNewNymAllowedMs()
        // Audit circuit M6: include the ops-limiter stamp (Tor-552
        // failures stamp ops only — see TorControlOperations).
        val opsNym = tor.control.nextNewNymAllowedMs()
        return maxOf(onion, little, arti, opsNym)
    }

    /**
     * If AUTH_FAILED with Settings credentials, retry once with empty user/pass
     * (cert-only / management Auth). Standard OpenVPN — not provider-specific.
     */
    private suspend fun startOpenVpnOverTorWithAuthFallback(
        ports: TunnelRuntimePorts,
        prefs: TunnelPreferences,
    ): Result<Unit> {
        suspend fun attempt(user: String, pass: String): Result<Unit> {
            val started = openVpnOverTor.start(
                ports = ports,
                authUser = user,
                authPassword = pass,
            )
            if (started.isFailure) return started
            return openVpnOverTor.awaitReady(
                timeoutMs = OpenVpnOverTorManager.READY_WATCHDOG_MS,
            )
        }

        val first = attempt(prefs.openVpnAuthUser, prefs.openVpnAuthPassword)
        if (first.isSuccess) return first

        val msg = first.exceptionOrNull()?.message.orEmpty()
        val authFail = msg.contains("AUTH", ignoreCase = true) ||
            msg.contains("Auth", ignoreCase = true) ||
            msg.contains("password", ignoreCase = true) ||
            msg.contains("credentials", ignoreCase = true)
        val hadCreds = prefs.openVpnAuthUser.isNotBlank() || prefs.openVpnAuthPassword.isNotBlank()
        if (!authFail || !hadCreds) return first

        Timber.w(
            first.exceptionOrNull(),
            "OpenVPN AUTH failed with Settings credentials — retrying empty auth",
        )
        return attempt("", "")
    }

    companion object {
        /** Match C Tor MAX_SIGNEWNYM_RATE (~10s) / Arti restart gate. */
        private const val ONIONMASQ_NEWNYM_MIN_INTERVAL_MS = 10_500L
        /**
         * Soft debounce for little-t — Tor accepts NEWNYM with 250 OK and defers.
         * Audit circuit L1: aligned with the ops limiter (10_500) and the
         * onionmasq/Arti windows. The service stamp is taken AFTER
         * tor.newNym() returns (which includes TorProcessManager's settle
         * delay), so the effective gate is ~12.5s end-to-end — intentional.
         */
        private const val LITTLE_T_NEWNYM_SOFT_DEBOUNCE_MS = 10_500L

        const val ACTION_START = "ltechnologies.onionphone.onionvpn.tunnel.START"
        const val ACTION_STOP = "ltechnologies.onionphone.onionvpn.tunnel.STOP"
        const val ACTION_NEWNYM = "ltechnologies.onionphone.onionvpn.tunnel.NEWNYM"
        const val ACTION_APPLY_CIRCUIT_TIMING = "ltechnologies.onionphone.onionvpn.tunnel.APPLY_CIRCUIT_TIMING"
        const val ACTION_REVOKED = "ltechnologies.onionphone.onionvpn.tunnel.REVOKED"
        const val ACTION_ALWAYS_ON = "ltechnologies.onionphone.onionvpn.tunnel.ALWAYS_ON"
        const val EXTRA_ROUTE_ALL = "route_all"
        const val EXTRA_KILL_SWITCH = "kill_switch"
        const val EXTRA_DNSCRYPT_SERVER = "dnscrypt_server"
        const val EXTRA_DNS_MODE = "dns_mode"
        const val EXTRA_TOR_ENGINE = "tor_engine"
        const val EXTRA_TOR_BRIDGES = "tor_bridges"
        const val EXTRA_TOR_ENTRY = "tor_entry"
        const val EXTRA_TOR_EXIT = "tor_exit"
        const val EXTRA_TOR_EXCLUDE = "tor_exclude"
        const val EXTRA_TOR_NEW_CIRCUIT = "tor_new_circuit"
        const val EXTRA_TOR_MAX_DIRTINESS = "tor_max_dirtiness"
        const val EXTRA_DNS_NOLOG = "dns_nolog"
        const val EXTRA_DNS_NOFILTER = "dns_nofilter"
        const val EXTRA_DNS_FORCE_TCP = "dns_force_tcp"
        const val EXTRA_DNS_DNSSEC = "dns_dnssec"
        const val EXTRA_NO_LOGS = "no_logs"
        const val EXTRA_VPN_APP_MODE = "vpn_app_mode"
        const val EXTRA_VPN_APP_PACKAGES = "vpn_app_packages"
        const val EXTRA_ALLOW_ADB_CLEARNET_LEAK = "allow_adb_clearnet_leak"
        const val EXTRA_REQUIRE_OS_LOCKDOWN = "require_os_lockdown"
        const val EXTRA_TUN_DATA_PLANE = "tun_data_plane"
        const val EXTRA_OPENVPN_OVER_TOR = "openvpn_over_tor"
        const val EXTRA_OPENVPN_PROFILE = "openvpn_profile_configured"
        const val EXTRA_OPENVPN_AUTH_USER = "openvpn_auth_user"
        const val EXTRA_OPENVPN_AUTH_PASSWORD = "openvpn_auth_password"

        /**
         * onionmasq (separate TorClient) cold microdesc fetch often exceeds 60–90s.
         * Old gate was ~20s → fail/stuck while circuits were still building.
         */
        private const val ONIONMASQ_BOOTSTRAP_TIMEOUT_MS = 240_000L
        /** Always-On / Private Space: retry Connected after kill-switch Blocking. */
        private const val MAX_ALWAYS_ON_RECOVERY = 5
        private const val ALWAYS_ON_RECOVERY_BASE_MS = 4_000L
        /** Soft fail streak / cooldown before Arti hard restart on link flap. */
        private const val HARD_NETWORK_RECOVER_COOLDOWN_MS = 60_000L
        /** Leak checks — catch Private DNS activation sooner without thrashing Tor. */
        private const val VALIDATION_INTERVAL_MS = 45_000L
        private const val TOR_NATIVE_PACKAGE_REBIND_DEBOUNCE_MS = 1_500L
        private const val VALIDATION_TIMEOUT_MS = 120_000L
        /** Main-thread bound for the synchronous onDestroy teardown. */
        private const val ON_DESTROY_TEARDOWN_TIMEOUT_MS = 8_000L
        /**
         * Bootstrap / validation budget before Connected holds the lock open-ended.
         * Must cover onionmasq bootstrap (240s) + validation + slack.
         */
        private const val BOOTSTRAP_WAKELOCK_TIMEOUT_MS =
            ONIONMASQ_BOOTSTRAP_TIMEOUT_MS + VALIDATION_TIMEOUT_MS + 30_000L
        /** After full validateAll timeout: local wiring + OS leak checks only. */
        private const val HARD_GATE_TIMEOUT_MS = 45_000L
        /** Every N lite validations → one full (includes exit-IP). ~7.5 min at 45s. */
        private const val FULL_VALIDATION_TICKS = 10
        /** UI throughput tick; BW events fill rates without GETINFO each tick. */
        private const val THROUGHPUT_INTERVAL_MS = 2_000L
        /** Min gap between catalog-driven soft/hard Tor recoveries. */
        /** Every 5th throughput tick (~10s) refresh traffic GETINFO. */
        private const val TRAFFIC_REFRESH_TICKS = 5
        /** Every N ticks → lite GETINFO (dormant / liveness). ~10s */
        private const val LITE_CONTROL_REFRESH_TICKS = 5

        private val _snapshot = MutableStateFlow(TunnelSnapshot())
        val snapshot: StateFlow<TunnelSnapshot> = _snapshot.asStateFlow()

        fun preferencesFromIntent(intent: Intent): TunnelPreferences = TunnelPreferences(
            routeAllTrafficThroughTor = intent.getBooleanExtra(EXTRA_ROUTE_ALL, true),
            killSwitchEnabled = true, // constant — ignore intent off
            dnsCryptServerName = intent.getStringExtra(EXTRA_DNSCRYPT_SERVER) ?: "cloudflare",
            dnsResolverMode = intent.getStringExtra(EXTRA_DNS_MODE)
                ?.let { runCatching { DnsResolverMode.valueOf(it) }.getOrNull() }
                ?: DnsResolverMode.DNSCRYPT_MUX,
            torEngine = TorEngine.fromPreference(intent.getStringExtra(EXTRA_TOR_ENGINE)),
            // OPSEC: bridges / Entry/Exit/Exclude / OVPN Auth never ride Intent extras —
            // startTunnel() reloads them from DataStore (source of truth).
            torBridges = "",
            torEntryNodes = "",
            torExitNodes = "",
            torExcludeNodes = "",
            torNewCircuitPeriodSec = intent.getIntExtra(EXTRA_TOR_NEW_CIRCUIT, 30),
            torMaxCircuitDirtinessSec = intent.getIntExtra(EXTRA_TOR_MAX_DIRTINESS, 600),
            dnsCryptRequireNoLog = intent.getBooleanExtra(EXTRA_DNS_NOLOG, true),
            dnsCryptRequireNoFilter = intent.getBooleanExtra(EXTRA_DNS_NOFILTER, false),
            dnsCryptForceTcp = intent.getBooleanExtra(EXTRA_DNS_FORCE_TCP, true),
            dnsCryptRequireDnssec = intent.getBooleanExtra(EXTRA_DNS_DNSSEC, true),
            noLogsEnabled = if (intent.hasExtra(EXTRA_NO_LOGS)) {
                intent.getBooleanExtra(EXTRA_NO_LOGS, true)
            } else {
                !BuildConfig.DEBUG
            },
            vpnAppRoutingMode = intent.getStringExtra(EXTRA_VPN_APP_MODE)
                ?.let { runCatching { VpnAppRoutingMode.valueOf(it) }.getOrNull() }
                ?: VpnAppRoutingMode.ALL,
            vpnAppPackages = intent.getStringExtra(EXTRA_VPN_APP_PACKAGES)
                ?.lineSequence()
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() }
                ?.toSet()
                ?: emptySet(),
            allowAdbClearnetLeak = intent.getBooleanExtra(EXTRA_ALLOW_ADB_CLEARNET_LEAK, false),
            requireOsLockdown = intent.getBooleanExtra(EXTRA_REQUIRE_OS_LOCKDOWN, false),
            tunDataPlane = TunDataPlane.fromPreference(intent.getStringExtra(EXTRA_TUN_DATA_PLANE)),
            openVpnOverTorEnabled = intent.getBooleanExtra(EXTRA_OPENVPN_OVER_TOR, false),
            openVpnProfileConfigured = intent.getBooleanExtra(EXTRA_OPENVPN_PROFILE, false),
            openVpnAuthUser = "",
            openVpnAuthPassword = "",
        )
    }

    /**
     * Debug-only: `files/tor/bridges.override.txt` replaces [TunnelPreferences.torBridges]
     * so MCP/adb can inject bridges without unlocking the Settings UI.
     */
    private fun applyDebugBridgeOverride(prefs: TunnelPreferences): TunnelPreferences {
        if (!BuildConfig.DEBUG) return prefs
        val override = File(filesDir, "tor/bridges.override.txt")
        if (!override.isFile || override.length() <= 0L) return prefs
        val text = runCatching { override.readText() }.getOrNull()?.trim().orEmpty()
        if (text.isEmpty()) return prefs
        Timber.i("DEBUG bridges override applied (%d bytes, %d lines)", text.length, text.lines().size)
        return prefs.copy(torBridges = text)
    }

    /**
     * Debug-only: `files/tor/engine.override.txt` with `ARTI` or `LITTLE_T`
     * forces [TunnelPreferences.torEngine] for MCP/adb tests without Settings UI.
     *
     * **One-shot**: the file is deleted after apply so Settings → Apply & restart
     * is not permanently hijacked (a leftover `ARTI` file was forcing Arti forever).
     * Rewrite the file via adb before the next MCP start if you need the override again.
     */
    private fun applyDebugEngineOverride(prefs: TunnelPreferences): TunnelPreferences {
        if (!BuildConfig.DEBUG) return prefs
        val override = File(filesDir, "tor/engine.override.txt")
        if (!override.isFile || override.length() <= 0L) return prefs
        val raw = runCatching { override.readText() }.getOrNull()?.trim().orEmpty()
        if (raw.isEmpty()) {
            runCatching { override.delete() }
            return prefs
        }
        val engine = TorEngine.fromPreference(raw.lineSequence().firstOrNull()?.trim())
        // Consume before start so a UI engine switch on the next Apply wins.
        runCatching { override.delete() }
        Timber.i("DEBUG engine override applied (one-shot) → %s", engine)
        return prefs.copy(torEngine = engine)
    }
}
