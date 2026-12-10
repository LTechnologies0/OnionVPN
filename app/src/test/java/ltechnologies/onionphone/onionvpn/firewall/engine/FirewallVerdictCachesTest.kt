package ltechnologies.onionphone.onionvpn.firewall.engine

import ltechnologies.onionphone.onionvpn.core.model.FirewallVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class FirewallVerdictCachesTest {
    private lateinit var caches: FirewallVerdictCaches

    @Before
    fun setUp() {
        caches = FirewallVerdictCaches()
    }

    /** M3: forgetting the last key of a dest drops its index shell. */
    @Test
    fun forgetFlowRemovesEmptyDestShell() {
        caches.rememberFlow(1L, FirewallVerdict.ALLOW_TOR, "dest.example.com")
        assertEquals(1, caches.destIndexEntryCounts().first)
        caches.forgetFlow(1L)
        assertNull(caches.flowCache[1L])
        assertEquals(0, caches.destIndexEntryCounts().first)
    }

    /** M3: tuple alias is dest-indexed and forgotten with the flow. */
    @Test
    fun tupleAliasIndexedAndForgotten() {
        caches.rememberFlow(10L, FirewallVerdict.ALLOW_TOR, "dest.example.com", tupleKey = 11L)
        assertEquals(FirewallVerdict.ALLOW_TOR, caches.flowCache[11L])
        caches.forgetFlow(10L, 11L)
        assertNull(caches.flowCache[10L])
        assertNull(caches.flowCache[11L])
        assertEquals(0, caches.destIndexEntryCounts().first)
    }

    /** M3: invalidation is scoped to one dest; the sibling dest survives. */
    @Test
    fun invalidateDestinationIsScoped() {
        caches.rememberFlow(1L, FirewallVerdict.ALLOW_TOR, "a.example.com")
        caches.rememberFlow(2L, FirewallVerdict.ALLOW_TOR, "b.example.com")
        caches.invalidateDestination("a.example.com")
        assertNull(caches.flowCache[1L])
        assertEquals(FirewallVerdict.ALLOW_TOR, caches.flowCache[2L])
        assertEquals(1, caches.destIndexEntryCounts().first)
    }

    /** M4: a tuple-only stamp indexed by dstIp is evictable by dest invalidation. */
    @Test
    fun tupleOnlyStampEvictableByDestination() {
        caches.rememberFlow(99L, FirewallVerdict.ALLOW_TOR, "93.184.216.34")
        caches.invalidateDestination("93.184.216.34")
        assertNull(caches.flowCache[99L])
        assertEquals(0, caches.destIndexEntryCounts().first)
    }

    /** M3: re-remembering a key under a new dest moves its index membership. */
    @Test
    fun reindexedKeySurvivesOldDestInvalidation() {
        caches.rememberFlow(7L, FirewallVerdict.ALLOW_TOR, "old.example.com")
        caches.rememberFlow(7L, FirewallVerdict.ALLOW_TOR, "new.example.com")
        caches.invalidateDestination("old.example.com")
        assertEquals(FirewallVerdict.ALLOW_TOR, caches.flowCache[7L])
        caches.invalidateDestination("new.example.com")
        assertNull(caches.flowCache[7L])
        assertEquals(0, caches.destIndexEntryCounts().first)
    }

    /**
     * M3: an all-DENY flood (sticky verdicts only) must still be bounded —
     * previously every trim pass skipped DENY/ALLOW_OVPN, so the cache grew
     * past cap forever and rescanned fully on every remember.
     */
    @Test
    fun flowCacheBoundedUnderAllDenyFlood() {
        for (key in 1L..20_000L) {
            caches.rememberFlow(key, FirewallVerdict.DENY)
        }
        assertTrue(
            "flowCache=${caches.flowCache.size} must stay <= 16000",
            caches.flowCache.size <= 16_000,
        )
    }

    /** M3: decision cache likewise bounded under an all-DENY flood. */
    @Test
    fun decisionCacheBoundedUnderAllDenyFlood() {
        for (key in 1L..12_000L) {
            caches.rememberDecision(key, key, FirewallVerdict.DENY, "dest.example.com")
        }
        assertTrue(
            "decisionCache=${caches.decisionCache.size} must stay <= 8000",
            caches.decisionCache.size <= 8_000,
        )
    }
}
