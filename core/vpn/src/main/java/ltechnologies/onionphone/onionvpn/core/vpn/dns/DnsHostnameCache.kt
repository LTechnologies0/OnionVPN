package ltechnologies.onionphone.onionvpn.core.vpn.dns

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import ltechnologies.onionphone.onionvpn.core.model.TorNetPolicy
import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import ltechnologies.onionphone.onionvpn.core.vpn.firewall.FirewallBridge
import timber.log.Timber

/**
 * Bidirectional DNS attribution filled by [ltechnologies.onionphone.onionvpn.core.vpn.forwarder.TunDnsMux].
 *
 * - IP → hostname: Automap SOCKS5A (`.onion` / `.exit`)
 * - hostname → IPv4: pin clearnet SOCKS CONNECTs to DNSCrypt A-records so Tor exits
 *   never re-resolve (AAAA / PreferIPv6 stalls → Speedtest SSL timeouts)
 *
 * Automap (`10.192.0.0/10`) entries are pinned on trim — but BOUNDED:
 * [MAX_AUTOMAP_ENTRIES] mirrors the allocator cap (the non-Automap trim
 * previously exempted Automap entirely, so an Automap flood grew this
 * cache without limit). Over-cap Automap puts are refused; over-cap
 * Automap entries are evicted (fail-closed: bridge lookup then misses —
 * the next DNS answer re-learns the mapping).
 */
object DnsHostnameCache {
    /** [expiresAtMs] == 0 means never expires (explicit pins: Automap allocator). */
    private data class HostEntry(val host: String, val expiresAtMs: Long)
    private data class PinEntry(val ip: String, val expiresAtMs: Long)

    private val ipToHost = ConcurrentHashMap<String, HostEntry>(512)
    private val hostToIpv4 = ConcurrentHashMap<String, PinEntry>(512)
    private val sizeApprox = AtomicInteger(0)
    private val automapApprox = AtomicInteger(0)
    private val automapRefuseSample = AtomicLong(0)

    /** Test-adjustable cap (same-module tests); production stays [MAX_AUTOMAP_ENTRIES]. */
    internal var maxAutomapEntries: Int = MAX_AUTOMAP_ENTRIES

    /**
     * @param ttlMs lifetime for learned mappings (DNS record TTL); null = never
     * expires (explicit pins). Expired entries are evicted on read, and an
     * expired clearnet pin may be replaced by a fresher A record — previously
     * the first A ever learned pinned the hostname forever.
     */
    fun put(ip: String, hostname: String, ttlMs: Long? = null) {
        val host = TorNetPolicy.normalizeHostname(hostname)
        if (ip.isBlank() || host.isBlank() || host == "localhost") return
        if (!TorNetPolicy.isValidDnsHostname(host)) return
        if (!TorNetPolicy.isValidDnsAddressRecord(ip) && !TunnelEndpoints.isAutomapVirtual(ip)) return
        if (looksLikeIp(host)) return
        val automapIp = TunnelEndpoints.isAutomapVirtual(ip)
        if (automapIp && ipToHost[ip] == null && automapApprox.get() >= maxAutomapEntries) {
            val n = automapRefuseSample.incrementAndGet()
            if (n == 1L || n % 256L == 0L) {
                Timber.w("DnsHostnameCache Automap cap reached — refusing new mapping (sample #%d)", n)
            }
            return
        }
        val now = System.currentTimeMillis()
        val expiresAtMs = when {
            ttlMs == null -> 0L
            else -> clampedExpiresAtMs(now, ttlMs)
        }
        val previousEntry = ipToHost.put(ip, HostEntry(host, expiresAtMs))
        val previous = previousEntry?.host
        if (previous != null && previous != host && TunnelEndpoints.isAutomapVirtual(ip)) {
            FirewallBridge.onAutomapRemap?.invoke(ip, previous, host)
        }
        // Prefer first LIVE IPv4 A for clearnet pin; ignore AAAA / Automap
        // virtuals here. An expired pin may be replaced by a fresh answer.
        // M1: never pin blackholed (private/LAN/CGNAT/…) answers — a
        // split-horizon or rebinding reply must not become a torrified pin
        // (the pin is what SocksUidBridge CONNECTs to). The reverse
        // ip→host learning above is unaffected (attribution only, no dial).
        val ipInt = TunnelEndpoints.parseIpv4Literal(ip)
        if (ipInt != null && !TunnelEndpoints.isAutomapVirtual(ip) &&
            !TorNetPolicy.mustBlackholeIpv4Destination(ipInt)
        ) {
            val existing = hostToIpv4[host]
            when {
                existing == null -> hostToIpv4.putIfAbsent(host, PinEntry(ip, expiresAtMs))
                isExpired(existing.expiresAtMs, now) ->
                    hostToIpv4.replace(host, existing, PinEntry(ip, expiresAtMs))
                else -> Unit // first live pin wins (unchanged semantics)
            }
        }
        if (previous == null) {
            val n = sizeApprox.incrementAndGet()
            if (automapIp) {
                val a = automapApprox.incrementAndGet()
                if (a > maxAutomapEntries) trimAutomapOverCap()
            }
            if (n > MAX_ENTRIES) trim()
        }
    }

    fun lookup(ip: String): String? {
        val entry = ipToHost[ip] ?: return null
        if (isExpired(entry.expiresAtMs, System.currentTimeMillis())) {
            if (ipToHost.remove(ip, entry)) {
                sizeApprox.decrementAndGet()
                if (TunnelEndpoints.isAutomapVirtual(ip)) automapApprox.decrementAndGet()
            }
            return null
        }
        return entry.host
    }

    /** DNSCrypt A-record for [hostname], if learned and not expired. */
    fun ipv4ForHostname(hostname: String): String? {
        val host = TorNetPolicy.normalizeHostname(hostname)
        if (host.isBlank()) return null
        val pin = hostToIpv4[host] ?: return null
        if (isExpired(pin.expiresAtMs, System.currentTimeMillis())) {
            hostToIpv4.remove(host, pin)
            return null
        }
        // Defense-in-depth (M1): a blackholed pin must never be handed to a
        // CONNECT path, however it got in. Evict + miss (live resolve then
        // re-checks and refuses blackholed answers itself).
        val ipInt = TunnelEndpoints.parseIpv4Literal(pin.ip)
        if (ipInt != null && TorNetPolicy.mustBlackholeIpv4Destination(ipInt)) {
            hostToIpv4.remove(host, pin)
            return null
        }
        return pin.ip
    }

    private fun isExpired(expiresAtMs: Long, nowMs: Long): Boolean =
        expiresAtMs != 0L && nowMs >= expiresAtMs

    /**
     * Expiry for a learned TTL: TTL<=0 is already expired (pins nothing);
     * positive TTLs clamp to [MAX_TTL_MS] so a spoofed/misbehaving answer
     * cannot pin a hostname for years (data-plane H2 — was 10 years).
     * Explicit null-TTL pins (Automap allocator) never reach here.
     */
    internal fun clampedExpiresAtMs(nowMs: Long, ttlMs: Long): Long =
        if (ttlMs <= 0L) nowMs else nowMs + ttlMs.coerceAtMost(MAX_TTL_MS)

    fun clear() {
        ipToHost.clear()
        hostToIpv4.clear()
        sizeApprox.set(0)
        automapApprox.set(0)
    }

    fun size(): Int = ipToHost.size

    private fun trim() {
        trimNonAutomap(TRIM_BUDGET)
        if (sizeApprox.get() > MAX_ENTRIES) {
            trimNonAutomap(TRIM_BUDGET * 2)
        }
    }

    private fun trimNonAutomap(budget: Int) {
        var removed = 0
        var scanned = 0
        val it = ipToHost.keys.iterator()
        // Bound total scan work (not just removals): an all-Automap cache made
        // every over-cap put scan the whole map.
        while (it.hasNext() && removed < budget && scanned < budget * 4) {
            scanned++
            val key = it.next()
            if (TunnelEndpoints.isAutomapVirtual(key)) continue
            val entry = ipToHost[key]
            it.remove()
            sizeApprox.decrementAndGet()
            if (entry != null) {
                val pinned = hostToIpv4[entry.host]
                if (pinned?.ip == key) hostToIpv4.remove(entry.host, pinned)
            }
            removed++
        }
    }

    /** Backstop: evict Automap entries (iterator order) while over the Automap cap. */
    private fun trimAutomapOverCap() {
        val it = ipToHost.keys.iterator()
        var scanned = 0
        while (it.hasNext() && automapApprox.get() > maxAutomapEntries && scanned < MAX_AUTOMAP_SCAN) {
            scanned++
            val key = it.next()
            if (!TunnelEndpoints.isAutomapVirtual(key)) continue
            it.remove()
            automapApprox.decrementAndGet()
            sizeApprox.decrementAndGet()
        }
    }

    private fun looksLikeIp(value: String): Boolean {
        if (value.indexOf(':') >= 0) return true // IPv6
        var dots = 0
        for (ch in value) {
            when {
                ch == '.' -> dots++
                ch !in '0'..'9' -> return false
            }
        }
        return dots == 3
    }

    private const val MAX_ENTRIES = 4_096
    private const val TRIM_BUDGET = 256
    /**
     * Upper bound clamp for learned record TTLs (1 hour). Long legit TTLs
     * (>1h) simply re-learn on the next answer; the clamp bounds how long a
     * poisoned/misbehaving answer can pin a hostname (was 10 years, H2).
     */
    private const val MAX_TTL_MS = 3_600_000L
    /** Mirrors [OnionAutomapAllocator] MAX_ALLOCATIONS — Automap memory bound. */
    private const val MAX_AUTOMAP_ENTRIES = 65_536
    private const val MAX_AUTOMAP_SCAN = 4_096
}
