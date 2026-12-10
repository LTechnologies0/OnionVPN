package ltechnologies.onionphone.onionvpn.firewall

import android.content.Context
import android.os.Handler
import android.os.Looper
import dagger.hilt.android.qualifiers.ApplicationContext
import java.util.ArrayDeque
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import ltechnologies.onionphone.onionvpn.core.model.DomainThreatCategory
import ltechnologies.onionphone.onionvpn.core.model.FirewallConnectionInfo
import ltechnologies.onionphone.onionvpn.core.model.FirewallDefaultAction
import ltechnologies.onionphone.onionvpn.core.model.FirewallJournalEntry
import ltechnologies.onionphone.onionvpn.core.model.FirewallRule
import ltechnologies.onionphone.onionvpn.core.model.FirewallRuleScope
import ltechnologies.onionphone.onionvpn.core.model.FirewallVerdict
import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import ltechnologies.onionphone.onionvpn.core.model.TunnelPreferences
import ltechnologies.onionphone.onionvpn.core.vpn.dns.DnsHostnameCache
import ltechnologies.onionphone.onionvpn.core.vpn.firewall.ApplicationLayerDetector
import ltechnologies.onionphone.onionvpn.core.vpn.firewall.ConnectionOwnerResolver
import ltechnologies.onionphone.onionvpn.core.vpn.firewall.FirewallBridge
import ltechnologies.onionphone.onionvpn.core.vpn.firewall.IpPacketInfo
import ltechnologies.onionphone.onionvpn.core.vpn.firewall.IpPacketParser
import ltechnologies.onionphone.onionvpn.core.vpn.firewall.PacketFirewall
import ltechnologies.onionphone.onionvpn.core.vpn.firewall.SocksConnectPlane
import ltechnologies.onionphone.onionvpn.prefs.TunnelPreferencesStore
import ltechnologies.onionphone.onionvpn.firewall.engine.FirewallCacheKeys
import ltechnologies.onionphone.onionvpn.firewall.engine.FirewallRuleMatcher
import ltechnologies.onionphone.onionvpn.firewall.engine.FirewallVerdictCaches
import ltechnologies.onionphone.onionvpn.threat.repo.DomainReputationRepository
import timber.log.Timber

/**
 * Interactive OpenSnitch-style firewall (app layer).
 *
 * Prompt model:
 * - FIFO queue, one visible prompt at a time
 * - No timeouts — wait until the user answers (or session clears)
 * - Packets for a queued/active key are dropped until a verdict exists
 *
 * Decision pipeline: flow cache → rules → decision cache → ASK/DENY/ALLOW.
 */
@Singleton
class InteractiveFirewallEngine @Inject constructor(
    @ApplicationContext private val context: Context,
    private val rulesStore: FirewallRulesStore,
    private val preferencesStore: TunnelPreferencesStore,
    private val domainReputation: DomainReputationRepository,
) : PacketFirewall {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val ownerResolver = ConnectionOwnerResolver(context)
    private val appUidResolver = AppUidResolver(context)
    private val mainHandler = Handler(Looper.getMainLooper())
    private val ownUid = android.os.Process.myUid()
    private val promptNotifier = FirewallPromptNotifier(context)
    /** Collectors are process-lifetime; only wire hot-path hooks per tunnel session. */
    private val collectorsStarted = AtomicBoolean(false)
    private val sessionActive = AtomicBoolean(false)

    private val preferences = AtomicReference(TunnelPreferences())
    private val rules = AtomicReference<List<FirewallRule>>(emptyList())

    private val caches = FirewallVerdictCaches()

    /** Sampled-warning counter for unknown-UID verdict paths (hot path — never log per packet). */
    private val unknownUidSample = AtomicLong(0)

    /** ruleKey → queued or active prompt (dedupe). */
    private val pendingByKey = ConcurrentHashMap<String, QueuedPrompt>()

    /** FIFO of ruleKeys waiting to be shown (active is NOT in this deque). */
    private val waitQueue = ArrayDeque<String>()
    private val queueLock = Any()

    @Volatile private var active: QueuedPrompt? = null

    private val _journal = MutableStateFlow<List<FirewallJournalEntry>>(emptyList())
    val journal: StateFlow<List<FirewallJournalEntry>> = _journal.asStateFlow()

    private val _pendingPrompt = MutableStateFlow<FirewallConnectionInfo?>(null)
    val pendingPrompt: StateFlow<FirewallConnectionInfo?> = _pendingPrompt.asStateFlow()

    private val _queueDepth = MutableStateFlow(0)
    val queueDepth: StateFlow<Int> = _queueDepth.asStateFlow()

    /** Off-hot-path journal writer — never blocks TUN; drops under flood. */
    private val journalChannel = Channel<FirewallJournalEntry>(
        capacity = JOURNAL_CHANNEL_CAP,
        onBufferOverflow = BufferOverflow.DROP_OLDEST,
    )

    fun stop() {
        if (!sessionActive.compareAndSet(true, false)) {
            appUidResolver.stop()
            return
        }
        appUidResolver.stop()
        FirewallBridge.resolveSocksClientUid = null
        FirewallBridge.onAutomapRemap = null
    }

    fun start() {
        promptNotifier.ensureChannel()
        appUidResolver.start()
        FirewallBridge.resolveSocksClientUid = { sock -> ownerResolver.resolveAcceptedClientUid(sock) }
        FirewallBridge.onAutomapRemap = { ip, oldHost, newHost ->
            // Scoped only — never wipe every ALLOWED flow (CDN remaps used to blackhole mid-TCP).
            caches.invalidateDestination(ip)
            caches.invalidateDestination(oldHost)
            caches.invalidateDestination(newHost)
            // Drop ASK prompts keyed to the old/new Automap identity (IP reuse).
            cancelAutomapPrompts(ip, oldHost, newHost)
        }
        // Drop sticky ALLOW_OVPN/Tor decisions from the previous tunnel session.
        caches.clearAll()
        synchronized(queueLock) {
            waitQueue.clear()
            pendingByKey.clear()
            active = null
            _pendingPrompt.value = null
            publishQueueDepthLocked()
        }
        sessionActive.set(true)
        // Singleton: tunnel stop/start must not stack DataStore/journal collectors.
        if (!collectorsStarted.compareAndSet(false, true)) return
        scope.launch {
            for (entry in journalChannel) {
                _journal.updateAndGet { list -> (listOf(entry) + list).take(MAX_JOURNAL) }
                runCatching { rulesStore.appendJournal(entry) }
            }
        }
        scope.launch {
            rulesStore.load()
            _journal.value = rulesStore.persistedJournal.value
            // Seed prefs before first packet so firewallEnabled isn't stuck on default false.
            runCatching { preferences.set(coerceFirewallPrefs(preferencesStore.preferences.first())) }
            var lastDefault = preferences.get().firewallDefaultAction
            preferencesStore.preferences.collect { raw ->
                val next = coerceFirewallPrefs(raw)
                val prevDefault = lastDefault
                preferences.set(next)
                // Sticky ALLOW_OVPN flow cache survives Settings default flips and keeps
                // peer RST pollution on Tor-path browsers until tunnel restart.
                if (next.firewallDefaultAction != prevDefault) {
                    lastDefault = next.firewallDefaultAction
                    caches.clearAll()
                    Timber.i(
                        "Firewall default %s → %s — cleared sticky verdict caches",
                        prevDefault,
                        next.firewallDefaultAction,
                    )
                    if (prevDefault == FirewallDefaultAction.ALLOW_OVPN &&
                        next.firewallDefaultAction != FirewallDefaultAction.ALLOW_OVPN
                    ) {
                        clearPermanentOvpnRules()
                    }
                }
            }
        }
        scope.launch {
            var previousActive = emptyList<FirewallRule>()
            rulesStore.rules.collect { list ->
                val active = list.filterNot { it.isExpired() }
                // Dropped SESSION/PERMANENT must clear sticky caches. TEMPORARY must not
                // invalidateDestination (wipes sibling ports) — scheduled forgetFlow handles it.
                for (old in previousActive) {
                    if (active.none { it.id == old.id } &&
                        old.scope != FirewallRuleScope.TEMPORARY
                    ) {
                        caches.invalidateDestination(old.destHost)
                    }
                }
                previousActive = active
                rules.set(active)
            }
        }
    }

    /**
     * Apply prefs from [TunnelForegroundService] start path (DataStore + Intent merge).
     * Ensures OpenVPN-over-Tor never runs with firewall silently off.
     */
    fun applySessionPreferences(prefs: TunnelPreferences) {
        val coerced = coerceFirewallPrefs(prefs)
        preferences.set(coerced)
        if (coerced.firewallEnabled != prefs.firewallEnabled) {
            Timber.i(
                "Firewall coerced ON for OpenVPN-over-Tor (was firewallEnabled=%s)",
                prefs.firewallEnabled,
            )
        }
    }

    private fun coerceFirewallPrefs(prefs: TunnelPreferences): TunnelPreferences =
        if (prefs.openVpnOverTorEnabled && !prefs.firewallEnabled) {
            prefs.copy(firewallEnabled = true)
        } else {
            prefs
        }

    fun clearSessionRules() {
        scope.launch {
            rulesStore.removeWhere { it.scope == FirewallRuleScope.SESSION }
        }
        caches.clearAll()
        synchronized(queueLock) {
            waitQueue.clear()
            pendingByKey.clear()
            active = null
            _pendingPrompt.value = null
            publishQueueDepthLocked()
        }
        promptNotifier.cancel()
    }

    override fun outboundRoute(packet: ByteArray, length: Int): FirewallVerdict {
        val prefs = preferences.get()
        // OpenVPN-over-Tor requires interactive routing (Via OVPN); never silent-ALLOW_TOR.
        if (!prefs.firewallEnabled && !prefs.openVpnOverTorEnabled) {
            return FirewallVerdict.ALLOW_TOR
        }
        if (!prefs.firewallEnabled && prefs.openVpnOverTorEnabled) {
            // Prefs toggle off but OVPN mode on — enforce firewall (Via OVPN otherwise unreachable).
            Timber.v("firewall coerced on (openVpnOverTorEnabled)")
        }

        // Unparseable → fail-closed (never treat garbage as ALLOW).
        val info = IpPacketParser.parse(packet, length) ?: return FirewallVerdict.DENY

        // UDP/53 → TunDnsMux → DNSCrypt/Tor DNSPort (any resolver IP pinned into TUN).
        // Honor DENY rules only — never ASK (prompts would blackhole working DNS while Tor is fine).
        if (info.protocol == IpPacketParser.PROTO_UDP && info.dstPort == 53) {
            val uid = ownerResolver.resolveUid(info)
            if (uid == ownUid) return FirewallVerdict.ALLOW_TOR
            if (ConnectionOwnerResolver.isValidUid(uid)) {
                val deny = findRule(uid, info.dstIp, info)
                if (deny?.verdict == FirewallVerdict.DENY) return FirewallVerdict.DENY
            } else {
                // Unknown owner: DENY rules cannot apply — allowed, but never silently.
                logUnknownUidSampled("udp53", info)
            }
            return FirewallVerdict.ALLOW_TOR
        }

        val tupleKey = FirewallCacheKeys.tupleFlowKey(info)
        if (info.isTcp && !info.isTcpSyn) {
            // Live plane was stamped at SYN — never re-coerce (would OVPN↔Tor flip mid-TCP).
            caches.flowCache[tupleKey]?.let { return it }
        }

        // Resolve UID before uid-scoped caches — 5-tuple-only keys poisoned UNKNOWN→real UID races.
        val uid = if (info.isTcpSyn) {
            ownerResolver.resolveUidWithRetry(info)
        } else {
            ownerResolver.resolveUid(info)
        }
        if (uid == ownUid) return FirewallVerdict.ALLOW_TOR

        // SYN without owner: Waydroid/WebView often miss getConnectionOwnerUid on first
        // packets. Fail-open to the configured Tor default (never invent OVPN when down).
        // Stamp the 5-tuple so mid-flow cannot pick a Tor sticky rule and SoftEther→Tor flip.
        // HEV CONNECT still refuses without a UID stamp (parity with PAC — no uunknown merge).
        // Via-OVPN default is the exception: OVPN routing is per-UID attribution and the
        // SoftEther path has NO downstream UID gate (no bridge stamp check), so an
        // unknown-UID SYN must never fail-open onto it — DENY (app SYN retransmit recovers
        // once the kernel registers the socket).
        if (info.isTcpSyn && !ConnectionOwnerResolver.isValidUid(uid)) {
            logUnknownUidSampled("tcpSyn", info)
            val live = when (prefs.firewallDefaultAction) {
                FirewallDefaultAction.DENY -> FirewallVerdict.DENY
                FirewallDefaultAction.ALLOW_OVPN -> FirewallVerdict.DENY
                FirewallDefaultAction.ALLOW,
                FirewallDefaultAction.ASK,
                -> FirewallVerdict.ALLOW_TOR
            }
            if (live != FirewallVerdict.DENY) {
                // Destination-indexed by dstIp (M4): the standard matchDest
                // keying — rule-drop and Automap-remap invalidation must be
                // able to evict this fail-open stamp, or it sticks for the
                // flow's life after the user adds a DENY rule for the dest.
                caches.rememberFlow(tupleKey, live, info.dstIp)
            }
            return live
        }
        // Mid-flow often loses owner UID on Android. Prefer sticky tuple cache (checked
        // above). Without it: if OpenVPN-over-Tor is enabled, DENY — inventing Tor would
        // flip a SoftEther flow onto a Tor exit after an unlikely stamp miss.
        if (!ConnectionOwnerResolver.isValidUid(uid) && info.isTcp && !info.isTcpSyn) {
            logUnknownUidSampled("tcpMidFlow", info)
            return if (prefs.openVpnOverTorEnabled) {
                FirewallVerdict.DENY
            } else {
                midFlowFallback(prefs)
            }
        }
        if (!ConnectionOwnerResolver.isValidUid(uid)) {
            return FirewallVerdict.DENY
        }

        val flowKey = FirewallCacheKeys.flowKey(uid, info)
        caches.flowCache[flowKey]?.let { return it }

        val matchDest = matchDestination(info)
        if (matchDest == null) {
            // Automap IP without hostname yet — fail-closed (SYN and mid-flow).
            // Never invent Tor via midFlowFallback; SocksUidBridge also refuses CONNECT.
            return FirewallVerdict.DENY
        }

        // Mid-flow: never open ASK prompts. Prefer sticky decision / rules when the
        // flow-cache entry was trimmed. Never Tor↔OVPN flip: OVPN sticky stays OVPN while
        // SNAT is up (conntrack survives trim); OVPN-down → DENY (not Tor exit swap).
        if (info.isTcp && !info.isTcpSyn) {
            val matching = findRule(uid, matchDest, info)
            if (matching != null) {
                val live = midFlowStickyLive(stickyIntent(matching.verdict, matchDest, info), prefs)
                rememberPacketFlow(flowKey, live, matchDest, info)
                return live
            }
            val rk = FirewallCacheKeys.decisionKey(uid, matchDest, info)
            caches.decisionCache[rk]?.let { cached ->
                val live = midFlowStickyLive(stickyIntent(cached, matchDest, info), prefs)
                rememberPacketFlow(flowKey, live, matchDest, info)
                return live
            }
            return when (prefs.firewallDefaultAction) {
                FirewallDefaultAction.ALLOW,
                FirewallDefaultAction.ASK,
                -> midFlowFallback(prefs)
                // Never invent SoftEther or swap to Tor after OVPN-default cache trim.
                FirewallDefaultAction.ALLOW_OVPN,
                FirewallDefaultAction.DENY,
                -> FirewallVerdict.DENY
            }
        }

        val matching = findRule(uid, matchDest, info)
        if (matching != null) {
            val intent = stickyIntent(matching.verdict, matchDest, info)
            val live = coerceLiveOvpn(intent, prefs)
            rememberPacketFlow(flowKey, live, matchDest, info)
            return live
        }

        val rk = FirewallCacheKeys.decisionKey(uid, matchDest, info)
        caches.decisionCache[rk]?.let { cached ->
            val intent = stickyIntent(cached, matchDest, info)
            val live = coerceLiveOvpn(intent, prefs)
            rememberPacketFlow(flowKey, live, matchDest, info)
            return live
        }

        val pendingKey = FirewallCacheKeys.ruleKey(uid, matchDest, info.dstPort, info.protocol)
        if (pendingByKey.containsKey(pendingKey)) {
            return FirewallVerdict.DENY
        }

        val app = resolveApp(uid)
        val dpi = ApplicationLayerDetector.classify(packet, length, info)
        return when (prefs.firewallDefaultAction) {
            FirewallDefaultAction.ALLOW -> {
                caches.rememberDecision(
                    rk,
                    flowKey,
                    FirewallVerdict.ALLOW_TOR,
                    matchDest,
                    FirewallCacheKeys.tupleFlowKey(info),
                )
                FirewallVerdict.ALLOW_TOR
            }
            FirewallDefaultAction.ALLOW_OVPN -> {
                // decisionCache keeps OVPN intent; flowCache stores live plane only.
                val intent = stickyIntent(FirewallVerdict.ALLOW_OVPN, matchDest, info)
                val live = coerceLiveOvpn(intent, prefs)
                val tuple = FirewallCacheKeys.tupleFlowKey(info)
                caches.rememberDecision(rk, flowKey, intent, matchDest, tuple)
                caches.rememberFlow(flowKey, live, matchDest, tuple)
                live
            }
            FirewallDefaultAction.DENY -> {
                caches.rememberDecision(
                    rk,
                    flowKey,
                    FirewallVerdict.DENY,
                    matchDest,
                    FirewallCacheKeys.tupleFlowKey(info),
                )
                appendJournal(
                    uid = uid,
                    app = app,
                    info = info,
                    verdict = FirewallVerdict.DENY,
                    scope = FirewallRuleScope.SESSION,
                    note = dpiJournalNote("default deny", dpi),
                    protocolLabel = dpi.label,
                )
                FirewallVerdict.DENY
            }
            FirewallDefaultAction.ASK ->
                enqueuePrompt(uid, app, info, flowKey, pendingKey, rk, dpi, matchDest)
        }
    }

    /**
     * PAC / hev UID-bridge SOCKS CONNECT — same rules as TUN SYN, keyed by dest host/IP.
     * [SocksConnectPlane.PAC_DNSCRYPT_BRIDGE] never saw a TUN SYN; it is the sole gate.
     * [SocksConnectPlane.HEV_UID_BRIDGE] re-checks after TunDnsMux (stamp theft / rule flip).
     */
    override fun socksConnectRoute(
        uid: Int,
        destHost: String,
        destIp: String,
        destPort: Int,
        plane: SocksConnectPlane,
    ): FirewallVerdict {
        val prefs = preferences.get()
        if (!prefs.firewallEnabled && !prefs.openVpnOverTorEnabled) {
            return FirewallVerdict.ALLOW_TOR
        }
        if (uid == ownUid) return FirewallVerdict.ALLOW_TOR
        // Unknown UID: never merge apps onto a shared IsolateSOCKSAuth token (PAC + HEV).
        // Bridges refuse CONNECT before dial; this is defense-in-depth if they call through.
        if (!ConnectionOwnerResolver.isValidUid(uid)) {
            val n = unknownUidSample.incrementAndGet()
            if (n == 1L || n % 256L == 0L) {
                Timber.w(
                    "Firewall SOCKS CONNECT unknown UID — DENY (sample #%d plane=%s dest_len=%d port=%d)",
                    n,
                    plane,
                    destHost.length,
                    destPort,
                )
            }
            return FirewallVerdict.DENY
        }

        val host = destHost.trim()
        val ip = destIp.trim()
        val matchDest = when {
            TunnelEndpoints.isOnionLikeHostname(host) -> host
            ip.isNotBlank() -> ip
            host.isNotBlank() -> host
            else -> return FirewallVerdict.DENY
        }
        val displayHost = host.ifBlank { null }
        val protocol = IpPacketParser.PROTO_TCP
        val flowKey = FirewallCacheKeys.socksFlowKey(uid, matchDest, destPort)
        caches.flowCache[flowKey]?.let { return coerceSocksVerdict(it) }

        val matching = findRule(uid, matchDest, destPort, protocol)
        if (matching != null) {
            val v = coerceSocksVerdict(matching.verdict)
            caches.rememberFlow(flowKey, v, matchDest)
            return v
        }

        val rk = FirewallCacheKeys.socksDecisionKey(uid, matchDest, destPort, protocol)
        caches.decisionCache[rk]?.let { v ->
            val coerced = coerceSocksVerdict(v)
            caches.rememberFlow(flowKey, coerced, matchDest)
            return coerced
        }

        val pendingKey = FirewallCacheKeys.ruleKey(uid, matchDest, destPort, protocol)
        if (pendingByKey.containsKey(pendingKey)) {
            return FirewallVerdict.DENY
        }

        val app = resolveApp(uid)
        val dpi = ApplicationLayerDetector.Result(
            label = when (plane) {
                SocksConnectPlane.PAC_DNSCRYPT_BRIDGE -> "SOCKS/PAC"
                SocksConnectPlane.HEV_UID_BRIDGE -> "SOCKS/hev"
            },
            detail = when (plane) {
                SocksConnectPlane.PAC_DNSCRYPT_BRIDGE -> "via PAC DNSCrypt→Tor bridge"
                SocksConnectPlane.HEV_UID_BRIDGE -> "via hev UID SOCKS bridge"
            },
        )
        return when (prefs.firewallDefaultAction) {
            FirewallDefaultAction.ALLOW -> {
                caches.rememberDecision(rk, flowKey, FirewallVerdict.ALLOW_TOR, matchDest)
                FirewallVerdict.ALLOW_TOR
            }
            FirewallDefaultAction.ALLOW_OVPN -> {
                // PAC/hev SOCKS cannot encapsulate OVPN — Tor only on this plane.
                caches.rememberDecision(rk, flowKey, FirewallVerdict.ALLOW_TOR, matchDest)
                FirewallVerdict.ALLOW_TOR
            }
            FirewallDefaultAction.DENY -> {
                caches.rememberDecision(rk, flowKey, FirewallVerdict.DENY, matchDest)
                appendJournal(
                    uid = uid,
                    app = app,
                    destIp = ip.ifBlank { matchDest },
                    destHost = displayHost,
                    threatCategory = domainReputation.classify(displayHost),
                    destPort = destPort,
                    protocolLabel = dpi.label,
                    verdict = FirewallVerdict.DENY,
                    ruleScope = FirewallRuleScope.SESSION,
                    note = dpiJournalNote("default deny", dpi),
                )
                FirewallVerdict.DENY
            }
            FirewallDefaultAction.ASK ->
                enqueueSocksPrompt(
                    uid = uid,
                    app = app,
                    matchDest = matchDest,
                    destIp = ip.ifBlank { matchDest },
                    destHost = displayHost,
                    destPort = destPort,
                    flowKey = flowKey,
                    ruleKey = pendingKey,
                    decisionKey = rk,
                    dpi = dpi,
                )
        }
    }

    private fun enqueueSocksPrompt(
        uid: Int,
        app: AppIdentity,
        matchDest: String,
        destIp: String,
        destHost: String?,
        destPort: Int,
        flowKey: Long,
        ruleKey: String,
        decisionKey: Long,
        dpi: ApplicationLayerDetector.Result,
    ): FirewallVerdict {
        val threat = domainReputation.classify(destHost)
        val request = FirewallConnectionInfo(
            requestId = UUID.randomUUID().toString(),
            uid = uid,
            packageName = app.packageName,
            appLabel = app.label,
            destIp = destIp,
            destPort = destPort,
            protocol = IpPacketParser.PROTO_TCP,
            protocolLabel = dpi.label,
            destHost = destHost,
            threatCategory = threat,
            dpiDetail = dpi.detail,
            socksPlane = true,
        )
        val queued = QueuedPrompt(request, flowKey, app, ruleKey, decisionKey, matchDest)
        synchronized(queueLock) {
            if (pendingByKey.putIfAbsent(ruleKey, queued) != null) {
                return FirewallVerdict.DENY
            }
            if (waitQueue.size >= MAX_QUEUE) {
                pendingByKey.remove(ruleKey, queued)
                Timber.w("Firewall prompt queue full (%d) — dropping PAC", MAX_QUEUE)
                appendJournal(
                    uid = uid,
                    app = app,
                    destIp = destIp,
                    destHost = destHost,
                    threatCategory = threat,
                    destPort = destPort,
                    protocolLabel = dpi.label,
                    verdict = FirewallVerdict.DENY,
                    ruleScope = FirewallRuleScope.SESSION,
                    note = dpiJournalNote("queue full — drop (no sticky rule)", dpi),
                )
                return FirewallVerdict.DENY
            }
            waitQueue.addLast(ruleKey)
            publishQueueDepthLocked()
            promoteLocked()
        }
        return FirewallVerdict.DENY
    }

    /**
     * Enqueue a prompt (FIFO). No timeout — stays until [answerPrompt] or [clearSessionRules].
     * Returns false (drop packet) always for ASK until a later SYN hits a cached ALLOW.
     */
    private fun enqueuePrompt(
        uid: Int,
        app: AppIdentity,
        info: IpPacketInfo,
        flowKey: Long,
        ruleKey: String,
        decisionKey: Long,
        dpi: ApplicationLayerDetector.Result,
        matchDest: String,
    ): FirewallVerdict {
        val destHost = DnsHostnameCache.lookup(info.dstIp)
        val threat = domainReputation.classify(destHost)
        val request = FirewallConnectionInfo(
            requestId = UUID.randomUUID().toString(),
            uid = uid,
            packageName = app.packageName,
            appLabel = app.label,
            destIp = info.dstIp,
            destPort = info.dstPort,
            protocol = info.protocol,
            protocolLabel = dpi.label,
            destHost = destHost,
            threatCategory = threat,
            dpiDetail = dpi.detail,
        )
        val queued = QueuedPrompt(
            request,
            flowKey,
            app,
            ruleKey,
            decisionKey,
            matchDest,
            tupleKey = FirewallCacheKeys.tupleFlowKey(info),
        )
        synchronized(queueLock) {
            if (pendingByKey.putIfAbsent(ruleKey, queued) != null) {
                return FirewallVerdict.DENY
            }
            if (waitQueue.size >= MAX_QUEUE) {
                pendingByKey.remove(ruleKey, queued)
                Timber.w("Firewall prompt queue full (%d) — dropping", MAX_QUEUE)
                appendJournal(
                    uid = uid,
                    app = app,
                    info = info,
                    verdict = FirewallVerdict.DENY,
                    scope = FirewallRuleScope.SESSION,
                    note = dpiJournalNote("queue full — drop (no sticky rule)", dpi),
                    protocolLabel = dpi.label,
                )
                return FirewallVerdict.DENY
            }
            waitQueue.addLast(ruleKey)
            Timber.d(
                "Firewall ASK enqueue app=%s dest_len=%d port=%d dpi=%s queue=%d",
                app.label,
                matchDest.length,
                info.dstPort,
                dpi.label,
                waitQueue.size,
            )
            publishQueueDepthLocked()
            promoteLocked()
        }
        return FirewallVerdict.DENY
    }

    /** Must hold [queueLock]. */
    private fun promoteLocked() {
        if (active != null) return
        while (waitQueue.isNotEmpty()) {
            val key = waitQueue.removeFirst()
            val next = pendingByKey[key] ?: continue
            active = next
            _pendingPrompt.value = next.request
            publishQueueDepthLocked()
            val shown = next.request
            mainHandler.post { promptNotifier.show(shown) }
            return
        }
        publishQueueDepthLocked()
    }

    fun answerPrompt(
        requestId: String,
        verdict: FirewallVerdict,
        ruleScope: FirewallRuleScope,
    ) {
        val prefs = preferences.get()
        val answered: QueuedPrompt
        synchronized(queueLock) {
            val current = active
            if (current == null || current.request.requestId != requestId) {
                Timber.w("Stale firewall prompt answer id=$requestId")
                return
            }
            answered = current
            pendingByKey.remove(answered.ruleKey, answered)
            active = null
            _pendingPrompt.value = null
            publishQueueDepthLocked()
        }
        // Persist user intent after requestId match. SoftEther down → live coerce only.
        // SOCKS/PAC and Automap/.onion never store ALLOW_OVPN.
        val effective = when {
            verdict == FirewallVerdict.ALLOW_OVPN && answered.request.socksPlane -> {
                Timber.w("ALLOW_OVPN→Tor for SOCKS-plane answer (cannot encapsulate SoftEther)")
                FirewallVerdict.ALLOW_TOR
            }
            verdict == FirewallVerdict.ALLOW_OVPN &&
                (
                    TunnelEndpoints.isOnionLikeHostname(answered.matchDest) ||
                        TunnelEndpoints.isAutomapVirtual(answered.request.destIp)
                    ) -> {
                Timber.w("ALLOW_OVPN→Tor for Automap/.onion answer (SoftEther cannot SOCKS5A)")
                FirewallVerdict.ALLOW_TOR
            }
            else -> verdict
        }
        // Cancel current notification before promoting the next head of queue.
        promptNotifier.cancel()
        synchronized(queueLock) {
            promoteLocked()
        }

        val expires = if (ruleScope == FirewallRuleScope.TEMPORARY) {
            System.currentTimeMillis() + prefs.firewallTempMinutes.coerceIn(1, 1440) * 60_000L
        } else {
            null
        }
        val rule = FirewallRule(
            id = UUID.randomUUID().toString(),
            uid = answered.request.uid,
            packageName = answered.request.packageName,
            appLabel = answered.request.appLabel,
            // Automap: match .onion hostname; clearnet: match packet IP.
            destHost = answered.matchDest,
            destPort = answered.request.destPort,
            protocol = answered.request.protocol,
            verdict = effective,
            scope = ruleScope,
            expiresAtEpochMs = expires,
            displayHost = answered.request.destHost.orEmpty(),
        )
        scope.launch { rulesStore.upsert(rule) }
        rules.updateAndGet { list ->
            list.filterNot {
                it.uid == rule.uid &&
                    it.destHost == rule.destHost &&
                    it.destPort == rule.destPort &&
                    it.protocol == rule.protocol
            } + rule
        }
        // TEMPORARY must not sticky decisionCache: rules StateFlow only emits on upsert/remove,
        // so wall-clock expiry never hits the collect invalidate — answers would outlive the rule.
        // findRule still honors the TEMPORARY until expiresAt; flowCache covers this TCP only.
        val live = coerceLiveOvpn(effective, prefs)
        if (ruleScope == FirewallRuleScope.TEMPORARY) {
            // Stamp the write (data-plane LOW): the delayed forget below may
            // only drop THIS entry. If the flow was forgotten and re-created
            // meanwhile (later session / reused ephemeral tuple), the stale
            // timer must not delete the live entry.
            val entryStamp = caches.rememberFlow(
                answered.flowKey, live, answered.matchDest, answered.tupleKey,
            )
            val flowKeyToDrop = answered.flowKey
            val tupleKeyToDrop = answered.tupleKey
            val delayMs = ((expires ?: 0L) - System.currentTimeMillis()).coerceAtLeast(0L)
            mainHandler.postDelayed({
                // Only this TCP flow (+ SYN tuple alias) — not whole dest,
                // and only if it is still the entry this answer created.
                caches.forgetFlowIfStamp(flowKeyToDrop, tupleKeyToDrop, entryStamp)
                rules.updateAndGet { list -> list.filterNot { it.isExpired() } }
                scope.launch { rulesStore.removeWhere { it.isExpired() } }
            }, delayMs)
        } else {
            caches.rememberDecision(
                answered.decisionKey,
                answered.flowKey,
                effective,
                answered.matchDest,
                answered.tupleKey,
            )
            // flowCache must hold live plane so a Tor SYN while OVPN was down does not
            // mid-TCP flip to SoftEther after SNAT recovers (decisionCache keeps intent).
            if (live != effective) {
                caches.rememberFlow(
                    answered.flowKey,
                    live,
                    answered.matchDest,
                    answered.tupleKey,
                )
            }
        }
        val note = when (ruleScope) {
            FirewallRuleScope.TEMPORARY -> "temporary ${prefs.firewallTempMinutes}m"
            FirewallRuleScope.SESSION -> "until VPN stops"
            FirewallRuleScope.PERMANENT -> "permanent"
        }
        Timber.i(
            "Firewall answer %s dest_len=%d port=%d verdict=%s scope=%s",
            answered.request.appLabel,
            answered.matchDest.length,
            answered.request.destPort,
            effective,
            note,
        )
        val dpiNote = answered.request.dpiDetail?.takeIf { it.isNotBlank() }
        appendJournal(
            uid = answered.request.uid,
            app = answered.app,
            destIp = answered.request.destIp,
            destHost = answered.request.destHost,
            threatCategory = answered.request.threatCategory,
            destPort = answered.request.destPort,
            protocolLabel = answered.request.protocolLabel,
            verdict = effective,
            ruleScope = ruleScope,
            note = if (dpiNote != null) "$note · $dpiNote" else note,
        )
    }

    fun deleteRule(id: String) {
        scope.launch { rulesStore.remove(id) }
        rules.updateAndGet { it.filterNot { r -> r.id == id } }
        // Rule identity is not keyed the same as flow hashes — clear sticky caches.
        caches.clearAll()
    }

    /**
     * Drop permanent Via OVPN rules (and sticky caches) when leaving default Allow-via-OVPN
     * or when the OpenVPN data plane is known-bad. Persistent Via OVPN destinations
     * otherwise keep forcing OPENTUN even after default → Tor.
     */
    fun clearPermanentOvpnRules() {
        clearOvpnRules(scopes = setOf(FirewallRuleScope.PERMANENT))
    }

    /** UI / Via OVPN blackhole: drop every stored Via OVPN rule and sticky caches. */
    fun clearAllOvpnRules() {
        clearOvpnRules(
            scopes = setOf(
                FirewallRuleScope.PERMANENT,
                FirewallRuleScope.SESSION,
                FirewallRuleScope.TEMPORARY,
            ),
        )
    }

    fun hasOvpnRules(): Boolean =
        rules.get().any { it.verdict == FirewallVerdict.ALLOW_OVPN }

    private fun clearOvpnRules(scopes: Set<FirewallRuleScope>) {
        scope.launch {
            rulesStore.removeWhere {
                it.verdict == FirewallVerdict.ALLOW_OVPN && it.scope in scopes
            }
        }
        rules.updateAndGet {
            it.filterNot { r ->
                r.verdict == FirewallVerdict.ALLOW_OVPN && r.scope in scopes
            }
        }
        caches.clearAll()
        Timber.i("Cleared Via OVPN rules scopes=%s + sticky caches", scopes)
    }

    fun rulesFlow(): StateFlow<List<FirewallRule>> = rulesStore.rules

    private fun rememberPacketFlow(
        flowKey: Long,
        verdict: FirewallVerdict,
        matchDest: String,
        info: IpPacketInfo,
    ) {
        caches.rememberFlow(
            flowKey,
            verdict,
            matchDest,
            FirewallCacheKeys.tupleFlowKey(info),
        )
    }

    /**
     * Sampled WARN for unknown-UID verdict paths (1st, then every 256th).
     * These paths fail open/closed by configured default without any rule
     * attribution — invisible before; now observable without per-packet spam.
     */
    private fun logUnknownUidSampled(where: String, info: IpPacketInfo) {
        val n = unknownUidSample.incrementAndGet()
        if (n == 1L || n % 256L == 0L) {
            Timber.w(
                "Firewall unknown UID at %s (sample #%d dest_len=%d port=%d proto=%d syn=%s)",
                where,
                n,
                info.dstIp.length,
                info.dstPort,
                info.protocol,
                info.isTcpSyn,
            )
        }
    }

    private fun findRule(uid: Int, matchDest: String, info: IpPacketInfo): FirewallRule? =
        FirewallRuleMatcher.find(rules.get(), uid, matchDest, info)

    private fun findRule(uid: Int, matchDest: String, destPort: Int, protocol: Int): FirewallRule? =
        FirewallRuleMatcher.find(rules.get(), uid, matchDest, destPort, protocol)

    /**
     * Clearnet → packet IP. Automap → `.onion`/`.exit` hostname (IP reuse must not reuse rules).
     * Single lookup — NEVER parks (data-plane M5): outboundRoute runs on the
     * single TunDnsMux tun→hev reader thread, and the old 40×5ms retry
     * stalled ALL apps behind one uncached Automap SYN (~5 pkt/s). Learning
     * precedes DNS-reply delivery on every path (synth / DNSPort forward /
     * FakeDNS snoop), so a miss is a residual race — the caller fail-closed
     * DENYs and the app's own SYN retransmit re-evaluates once learned.
     * @return null when Automap IP has no hostname yet (fail-closed).
     */
    private fun matchDestination(info: IpPacketInfo): String? {
        val ip = info.dstIp
        if (!TunnelEndpoints.isAutomapVirtual(ip)) return ip
        val host = DnsHostnameCache.lookup(ip) ?: return null
        return host.takeIf { TunnelEndpoints.isOnionLikeHostname(it) }
    }

    /** Drop ASK queue entries tied to an Automap IP or its old/new hostnames. */
    private fun cancelAutomapPrompts(ip: String, oldHost: String, newHost: String) {
        val targets = setOf(ip, oldHost, newHost)
            .map { it.trim().lowercase() }
            .filter { it.isNotBlank() }
            .toSet()
        if (targets.isEmpty()) return
        fun matches(dest: String?): Boolean {
            val d = dest?.trim()?.lowercase() ?: return false
            return d in targets
        }
        fun QueuedPrompt.tiedToAutomap(): Boolean =
            matches(matchDest) || matches(request.destHost) || matches(request.destIp)

        synchronized(queueLock) {
            val toDrop = pendingByKey.values.filter { it.tiedToAutomap() }.toList()
            var clearedActive = false
            active?.let { cur ->
                if (cur.tiedToAutomap()) {
                    active = null
                    _pendingPrompt.value = null
                    mainHandler.post { promptNotifier.cancel() }
                    clearedActive = true
                }
            }
            for (q in toDrop) {
                pendingByKey.remove(q.ruleKey)
                waitQueue.remove(q.ruleKey)
            }
            if (toDrop.isNotEmpty() || clearedActive) {
                Timber.i(
                    "Automap remap — cancelled %d ASK prompt(s)",
                    toDrop.size,
                )
                promoteLocked()
                publishQueueDepthLocked()
            }
        }
    }

    private fun publishQueueDepthLocked() {
        val depth = waitQueue.size + if (active != null) 1 else 0
        _queueDepth.value = depth
    }

    private fun resolveApp(uid: Int): AppIdentity {
        val id = appUidResolver.resolve(uid)
        return AppIdentity(
            packageName = id.packageName,
            label = id.label,
            confident = id.confident,
        )
    }

    private fun appendJournal(
        uid: Int,
        app: AppIdentity,
        info: IpPacketInfo,
        verdict: FirewallVerdict,
        scope: FirewallRuleScope,
        note: String,
        protocolLabel: String = IpPacketParser.protocolLabel(info.protocol),
    ) {
        val destHost = DnsHostnameCache.lookup(info.dstIp)
        appendJournal(
            uid = uid,
            app = app,
            destIp = info.dstIp,
            destHost = destHost,
            threatCategory = domainReputation.classify(destHost),
            destPort = info.dstPort,
            protocolLabel = protocolLabel,
            verdict = verdict,
            ruleScope = scope,
            note = note,
        )
    }

    private fun dpiJournalNote(base: String, dpi: ApplicationLayerDetector.Result): String {
        val detail = dpi.detail?.takeIf { it.isNotBlank() }
        return if (detail != null) "$base · ${dpi.label}: $detail" else "$base · ${dpi.label}"
    }

    private fun appendJournal(
        uid: Int,
        app: AppIdentity,
        destIp: String,
        destHost: String?,
        threatCategory: DomainThreatCategory,
        destPort: Int,
        protocolLabel: String,
        verdict: FirewallVerdict,
        ruleScope: FirewallRuleScope,
        note: String,
    ) {
        val entry = FirewallJournalEntry(
            id = UUID.randomUUID().toString(),
            timestampEpochMs = System.currentTimeMillis(),
            uid = uid,
            packageName = app.packageName,
            appLabel = app.label,
            destIp = destIp,
            destPort = destPort,
            protocolLabel = protocolLabel,
            verdict = verdict,
            scope = ruleScope,
            note = note,
            destHost = destHost,
            threatCategory = threatCategory,
        )
        journalChannel.trySend(entry)
    }

    private data class AppIdentity(
        val packageName: String,
        val label: String,
        val confident: Boolean = true,
    )

    private class QueuedPrompt(
        val request: FirewallConnectionInfo,
        val flowKey: Long,
        val app: AppIdentity,
        val ruleKey: String,
        val decisionKey: Long,
        val matchDest: String,
        /** TUN 5-tuple mid-flow sticky; null for PAC SOCKS. */
        val tupleKey: Long? = null,
    )


    /**
     * PAC / hev SOCKS cannot encapsulate OVPN-over-Tor.
     * Demote ALLOW_OVPN → Tor on this plane (never DENY): otherwise OVPN-down /
     * TunDnsMux demote / default-Allow-via-OVPN SYN→hev still hits SOCKS re-check and
     * clients see net::ERR_CONNECTION_RESET.
     */
    private fun coerceSocksVerdict(v: FirewallVerdict): FirewallVerdict =
        if (v == FirewallVerdict.ALLOW_OVPN) FirewallVerdict.ALLOW_TOR else v

    /**
     * Demote ALLOW_OVPN → Tor for Automap/.onion (SoftEther cannot SOCKS5A).
     * Clearnet OVPN intent is preserved for sticky cache/rules.
     */
    private fun stickyIntent(
        v: FirewallVerdict,
        matchDest: String,
        info: IpPacketInfo,
    ): FirewallVerdict =
        if (v == FirewallVerdict.ALLOW_OVPN &&
            (
                TunnelEndpoints.isAutomapVirtual(info.dstIp) ||
                    TunnelEndpoints.isOnionLikeHostname(matchDest)
                )
        ) {
            FirewallVerdict.ALLOW_TOR
        } else {
            v
        }

    /**
     * Sticky ALLOW_OVPN rules/cache must still honor live SNAT health — align with
     * TunDnsMux drop when Via OVPN is down (never SoftEther→Tor exit on new SYN).
     * Does not rewrite stored intent — only the returned live verdict.
     */
    private fun coerceLiveOvpn(v: FirewallVerdict, prefs: TunnelPreferences): FirewallVerdict =
        if (v == FirewallVerdict.ALLOW_OVPN && !ovpnRouteAvailable(prefs)) {
            FirewallVerdict.DENY
        } else {
            v
        }

    /**
     * Mid-flow sticky after flow-cache/tuple miss. Never invent SoftEther — a Tor TCP
     * whose trim raced a permanent Via-OVPN rule would otherwise flip exits mid-stream.
     * Live OVPN planes must already be stamped on tupleKey/flowCache (checked above).
     * OVPN sticky without stamp → DENY (same as OVPN-down SYN).
     */
    private fun midFlowStickyLive(v: FirewallVerdict, @Suppress("UNUSED_PARAMETER") prefs: TunnelPreferences): FirewallVerdict =
        when (v) {
            FirewallVerdict.ALLOW_OVPN -> FirewallVerdict.DENY
            else -> v
        }

    /**
     * Mid-flow cache miss (UID lost / trim) with no sticky rule/decision.
     * Tor-default (ALLOW/ASK) fail-open to Tor so trim does not RST clearnet-via-Tor.
     * OVPN-default / DENY → DENY (never invent SoftEther or a Tor exit swap).
     */
    private fun midFlowFallback(prefs: TunnelPreferences): FirewallVerdict =
        when (prefs.firewallDefaultAction) {
            FirewallDefaultAction.ALLOW,
            FirewallDefaultAction.ASK,
            -> FirewallVerdict.ALLOW_TOR
            FirewallDefaultAction.ALLOW_OVPN,
            FirewallDefaultAction.DENY,
            -> FirewallVerdict.DENY
        }

    /** OVPN prompt option when feature enabled, profile present, and runtime up. */
    fun ovpnRouteAvailable(prefs: TunnelPreferences = preferences.get()): Boolean =
        prefs.openVpnOverTorEnabled &&
            prefs.openVpnProfileConfigured &&
            FirewallBridge.openVpnOverTorUp

    /**
     * Rebuild the heads-up notification once OpenVPN-over-Tor becomes UP so
     * "Via OVPN" appears on an already-visible prompt (race with async CONNECTED).
     */
    fun refreshActivePromptForOvpn() {
        if (!ovpnRouteAvailable()) return
        val shown = synchronized(queueLock) { active?.request } ?: return
        if (shown.socksPlane) return
        mainHandler.post { promptNotifier.show(shown) }
        Timber.i("Firewall prompt refreshed — Via OVPN now available")
    }

    companion object {
        private const val MAX_JOURNAL = 200
        private const val JOURNAL_CHANNEL_CAP = 64
        private const val MAX_QUEUE = 64
        /** Match SocksUidBridge Automap wait (~200ms) for DNS→cache races. */
    }
}

private fun <T> AtomicReference<List<T>>.updateAndGet(transform: (List<T>) -> List<T>): List<T> {
    while (true) {
        val cur = get()
        val next = transform(cur)
        if (compareAndSet(cur, next)) return next
    }
}

private fun <T> MutableStateFlow<List<T>>.updateAndGet(transform: (List<T>) -> List<T>): List<T> {
    while (true) {
        val cur = value
        val next = transform(cur)
        if (compareAndSet(cur, next)) return next
    }
}
