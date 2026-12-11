package ltechnologies.onionphone.onionvpn.core.dnscrypt

import java.io.IOException
import java.io.StringReader
import ltechnologies.onionphone.onionvpn.core.model.TunnelPreferences
import ltechnologies.onionphone.onionvpn.core.model.TunnelRuntimePorts
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/** Audit HIGH #1: SOCKS token epoch parsing + monotonic-regression guard. */
class DnsCryptProcessManagerTest {
    @Test
    fun socksEpochOf_parsesForms() {
        assertEquals(0, DnsCryptProcessManager.socksEpochOf(null))
        assertEquals(0, DnsCryptProcessManager.socksEpochOf("dnscrypt"))
        assertEquals(1, DnsCryptProcessManager.socksEpochOf("dnscrypt-n1"))
        assertEquals(12, DnsCryptProcessManager.socksEpochOf("dnscrypt-n12"))
        assertEquals(0, DnsCryptProcessManager.socksEpochOf("garbage"))
        assertEquals(0, DnsCryptProcessManager.socksEpochOf("dnscrypt-nX"))
    }

    @Test
    fun isTokenRegression_refusesRewindOnly() {
        // No persisted token yet — anything goes (fresh start / after stop).
        assertFalse(DnsCryptProcessManager.isTokenRegression("dnscrypt", null))
        assertFalse(DnsCryptProcessManager.isTokenRegression(null, null))
        // Advance or equal — allowed.
        assertFalse(DnsCryptProcessManager.isTokenRegression("dnscrypt-n5", "dnscrypt-n4"))
        assertFalse(DnsCryptProcessManager.isTokenRegression("dnscrypt-n5", "dnscrypt-n5"))
        assertFalse(DnsCryptProcessManager.isTokenRegression("dnscrypt-n5", "dnscrypt"))
        // Rewind — refused (stale captured override queued behind a NEWNYM rotate).
        assertTrue(DnsCryptProcessManager.isTokenRegression("dnscrypt-n4", "dnscrypt-n5"))
        assertTrue(DnsCryptProcessManager.isTokenRegression("dnscrypt", "dnscrypt-n5"))
        assertTrue(DnsCryptProcessManager.isTokenRegression(null, "dnscrypt-n5"))
    }

    // Audit DNSCrypt #4: last-known-good restore / soft-restart retry decision.

    private fun state(server: String) = DnsCryptProcessManager.LifecycleState(
        preferences = TunnelPreferences(dnsCryptServerName = server),
        serverName = server,
        ports = TunnelRuntimePorts(
            torSocksPort = 9050,
            torDnsCryptSocksPort = 9051,
            torProbeSocksPort = 9052,
            torOpenVpnSocksPort = 9054,
            torHttpTunnelPort = 9055,
            torDnsPort = 9053,
            dnsCryptListenPort = 5354,
        ),
        socksOverride = null,
        socksUser = "dnscrypt",
    )

    @Test
    fun stateToRestoreAfterFailure_prefersLastGood() {
        val preAttempt = state("cloudflare")
        val lastGood = state("cs-de")
        assertSame(
            lastGood,
            DnsCryptProcessManager.stateToRestoreAfterFailure(preAttempt, lastGood),
        )
    }

    @Test
    fun stateToRestoreAfterFailure_fallsBackToPreAttempt() {
        val preAttempt = state("cloudflare")
        assertSame(
            preAttempt,
            DnsCryptProcessManager.stateToRestoreAfterFailure(preAttempt, null),
        )
    }

    // Audit DNSCrypt #5: bounded log-line reader parity + cap.

    @Test
    fun readLineBounded_parityWithReadLine() {
        assertEquals("abc", DnsCryptProcessManager.readLineBounded(StringReader("abc\ndef"), 100))
        assertEquals("abc", DnsCryptProcessManager.readLineBounded(StringReader("abc\r\n"), 100))
        assertEquals("abc", DnsCryptProcessManager.readLineBounded(StringReader("abc"), 100))
        assertEquals("", DnsCryptProcessManager.readLineBounded(StringReader("\n"), 100))
        assertEquals(null, DnsCryptProcessManager.readLineBounded(StringReader(""), 100))
        // sequential reads advance past the terminator
        val reader = StringReader("one\ntwo\n")
        assertEquals("one", DnsCryptProcessManager.readLineBounded(reader, 100))
        assertEquals("two", DnsCryptProcessManager.readLineBounded(reader, 100))
        assertEquals(null, DnsCryptProcessManager.readLineBounded(reader, 100))
    }

    @Test
    fun readLineBounded_enforcesCap() {
        assertEquals(
            "abcd",
            DnsCryptProcessManager.readLineBounded(StringReader("abcd\n"), 4),
        )
        try {
            DnsCryptProcessManager.readLineBounded(StringReader("abcde\n"), 4)
            org.junit.Assert.fail("expected IOException past cap")
        } catch (error: IOException) {
            assertTrue(error.message.orEmpty().contains("exceeded"))
        }
    }

    // Audit DNSCrypt #7: source-cache seeding covers relays; never clobber.

    @Test
    fun sourceCacheFiles_coverPublicResolversAndRelaysPairs() {
        assertEquals(
            listOf(
                "public-resolvers.md",
                "public-resolvers.md.minisig",
                "relays.md",
                "relays.md.minisig",
            ),
            DnsCryptProcessManager.SOURCE_CACHE_FILES,
        )
    }

    @Test
    fun shouldSeedSourceCache_absentOrEmptyOnly() {
        assertTrue(DnsCryptProcessManager.shouldSeedSourceCache(destExists = false, destLength = 0L))
        assertTrue(DnsCryptProcessManager.shouldSeedSourceCache(destExists = true, destLength = 0L))
        assertFalse(DnsCryptProcessManager.shouldSeedSourceCache(destExists = true, destLength = 123L))
    }

    // Audit DNSCrypt #12: cooldown gates on last SUCCESS, not last attempt.

    @Test
    fun shouldSkipClearForCooldown_windowSemantics() {
        val cd = DnsCryptProcessManager.CLEAR_CACHE_COOLDOWN_MS
        // Never cleared (0) -> never cooling down at realistic epoch times.
        assertFalse(DnsCryptProcessManager.shouldSkipClearForCooldown(1_000_000L, 0L, cd))
        // Inside the window after a success -> skip.
        assertTrue(DnsCryptProcessManager.shouldSkipClearForCooldown(1_000L + cd - 1, 1_000L, cd))
        // At/after the boundary -> clear again.
        assertFalse(DnsCryptProcessManager.shouldSkipClearForCooldown(1_000L + cd, 1_000L, cd))
        assertFalse(DnsCryptProcessManager.shouldSkipClearForCooldown(1_000L + cd + 1, 1_000L, cd))
    }

    @Test
    fun shouldRetryWithLastGood_onlyWhenFailedAndLastGoodExists() {
        assertTrue(DnsCryptProcessManager.shouldRetryWithLastGood(true, state("cs-de")))
        assertFalse(DnsCryptProcessManager.shouldRetryWithLastGood(false, state("cs-de")))
        assertFalse(DnsCryptProcessManager.shouldRetryWithLastGood(true, null))
        assertFalse(DnsCryptProcessManager.shouldRetryWithLastGood(false, null))
    }
}
