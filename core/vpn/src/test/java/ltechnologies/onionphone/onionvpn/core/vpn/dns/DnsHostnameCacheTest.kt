package ltechnologies.onionphone.onionvpn.core.vpn.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test

class DnsHostnameCacheTest {
    @Before
    fun clear() {
        DnsHostnameCache.clear()
    }

    @Test
    fun putIpv4_enablesReverseLookup() {
        DnsHostnameCache.put("1.2.3.4", "www.example.com")
        assertEquals("www.example.com", DnsHostnameCache.lookup("1.2.3.4"))
        assertEquals("1.2.3.4", DnsHostnameCache.ipv4ForHostname("www.example.com"))
        assertEquals("1.2.3.4", DnsHostnameCache.ipv4ForHostname("WWW.EXAMPLE.COM"))
    }

    @Test
    fun putKeepsFirstIpv4_ignoresLater() {
        DnsHostnameCache.put("1.2.3.4", "cdn.example.com")
        DnsHostnameCache.put("5.6.7.8", "cdn.example.com")
        assertEquals("1.2.3.4", DnsHostnameCache.ipv4ForHostname("cdn.example.com"))
    }

    @Test
    fun automapVirtual_notPinnedAsClearnetIpv4() {
        DnsHostnameCache.put("10.192.0.50", "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion")
        assertNull(DnsHostnameCache.ipv4ForHostname("duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"))
        assertEquals(
            "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
            DnsHostnameCache.lookup("10.192.0.50"),
        )
    }

    @Test
    fun ttlExpiredEntriesEvictedOnRead() {
        DnsHostnameCache.put("1.2.3.4", "www.example.com", ttlMs = 30L)
        assertEquals("1.2.3.4", DnsHostnameCache.ipv4ForHostname("www.example.com"))
        Thread.sleep(80L)
        assertNull(DnsHostnameCache.ipv4ForHostname("www.example.com"))
        assertNull(DnsHostnameCache.lookup("1.2.3.4"))
    }

    @Test
    fun expiredPinCanBeReplacedByFreshAnswer() {
        DnsHostnameCache.put("1.2.3.4", "cdn.example.com", ttlMs = 30L)
        Thread.sleep(80L)
        DnsHostnameCache.put("5.6.7.8", "cdn.example.com", ttlMs = 60_000L)
        assertEquals("5.6.7.8", DnsHostnameCache.ipv4ForHostname("cdn.example.com"))
    }

    /** Data-plane M1: blackholed (private/LAN/CGNAT/loopback) answers never pin. */
    @Test
    fun blackholedAnswersNeverPin() {
        DnsHostnameCache.put("192.168.1.5", "lan.example.com", ttlMs = 60_000L)
        DnsHostnameCache.put("100.64.0.9", "cgnat.example.com", ttlMs = 60_000L)
        DnsHostnameCache.put("127.0.0.1", "loop.example.com", ttlMs = 60_000L)
        DnsHostnameCache.put("169.254.1.1", "ll.example.com", ttlMs = 60_000L)
        assertNull(DnsHostnameCache.ipv4ForHostname("lan.example.com"))
        assertNull(DnsHostnameCache.ipv4ForHostname("cgnat.example.com"))
        assertNull(DnsHostnameCache.ipv4ForHostname("loop.example.com"))
        assertNull(DnsHostnameCache.ipv4ForHostname("ll.example.com"))
        // A later routable answer can still pin (refusal is per-answer, not sticky).
        DnsHostnameCache.put("93.184.216.34", "lan.example.com", ttlMs = 60_000L)
        assertEquals("93.184.216.34", DnsHostnameCache.ipv4ForHostname("lan.example.com"))
    }

    /** Data-plane H2: learned TTLs clamp to 1h (was 10 years — poison durability). */
    @Test
    fun learnedTtlClampedToOneHour() {
        assertEquals(
            1_000L + 3_600_000L,
            DnsHostnameCache.clampedExpiresAtMs(1_000L, 315_576_000_000L),
        )
        assertEquals(1_000L + 5_000L, DnsHostnameCache.clampedExpiresAtMs(1_000L, 5_000L))
        // TTL<=0 is already expired at `now` (pins nothing).
        assertEquals(1_000L, DnsHostnameCache.clampedExpiresAtMs(1_000L, 0L))
        assertEquals(1_000L, DnsHostnameCache.clampedExpiresAtMs(1_000L, -1L))
    }

    @Test
    fun livePinStillWinsOverLaterAnswer() {
        DnsHostnameCache.put("1.2.3.4", "cdn.example.com", ttlMs = 60_000L)
        DnsHostnameCache.put("5.6.7.8", "cdn.example.com", ttlMs = 60_000L)
        assertEquals("1.2.3.4", DnsHostnameCache.ipv4ForHostname("cdn.example.com"))
    }
}
