package ltechnologies.onionphone.onionvpn.core.vpn.dns

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import timber.log.Timber

/**
 * App-side Automap for engines without Tor `AutomapHostsOnResolve` (Arti).
 *
 * Allocates stable virtual IPv4 addresses in Tor's `10.192.0.0/10` pool so
 * [SocksUidBridge] can rewrite CONNECT literals back to `.onion` / `.exit`
 * hostnames via [DnsHostnameCache] (SOCKS5A).
 *
 * Hard-capped ([MAX_ALLOCATIONS], mirrored by the cache's Automap bound):
 * allocation beyond the cap — or past the /10 host range — is REFUSED
 * (null) instead of wrapping the counter and reassigning a LIVE virtual IP
 * to a different hostname (the old `and HOST_MASK` wrap silently aliased
 * two onion services onto one IP after 4,194,304 allocations).
 */
object OnionAutomapAllocator {
    /** Base `10.192.0.0` — same pool as C Tor VirtualAddrNetwork. */
    private const val BASE = 0x0AC00000
    /** 22 host bits in a /10. Host 0 never allocated. */
    private const val HOST_MASK = 0x003FFFFF

    private const val MAX_ALLOCATIONS = 65_536

    private val lock = Any()
    private val hostByName = ConcurrentHashMap<String, String>(256)
    /** Guarded by [lock]. Starts at 1; refusal (never wrap) past [HOST_MASK]. */
    private var nextHost = 1
    private val refuseSample = AtomicLong(0)

    /** Test-adjustable cap (same-module tests); production stays [MAX_ALLOCATIONS]. */
    internal var maxAllocations: Int = MAX_ALLOCATIONS

    /**
     * @return stable virtual IPv4 for [hostname], or null when the allocation
     * cap / host range is exhausted (caller must drop the query fail-closed).
     */
    fun ipv4ForHostname(hostname: String): String? {
        val key = hostname.trim().trimEnd('.').lowercase()
        require(TunnelEndpoints.isOnionLikeHostname(key)) { "not onion-like: $hostname" }
        hostByName[key]?.let { return it }
        synchronized(lock) {
            hostByName[key]?.let { return it }
            if (hostByName.size >= maxAllocations) {
                logRefusedSampled("cap=${hostByName.size}")
                return null
            }
            val host = nextHost
            if (host > HOST_MASK) {
                logRefusedSampled("hostRangeExhausted")
                return null
            }
            nextHost = host + 1
            val ip = formatIpv4(BASE or host)
            hostByName[key] = ip
            DnsHostnameCache.put(ip, key)
            return ip
        }
    }

    fun clear() {
        synchronized(lock) {
            hostByName.clear()
            nextHost = 1
        }
    }

    private fun logRefusedSampled(why: String) {
        val n = refuseSample.incrementAndGet()
        if (n == 1L || n % 256L == 0L) {
            Timber.w("OnionAutomapAllocator refuse allocation (%s, sample #%d) — dropping query", why, n)
        }
    }

    private fun formatIpv4(ipInt: Int): String =
        "${(ipInt ushr 24) and 0xff}." +
            "${(ipInt ushr 16) and 0xff}." +
            "${(ipInt ushr 8) and 0xff}." +
            "${ipInt and 0xff}"
}
