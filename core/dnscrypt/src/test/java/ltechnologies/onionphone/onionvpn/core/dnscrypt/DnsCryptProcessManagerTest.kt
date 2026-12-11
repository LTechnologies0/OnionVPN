package ltechnologies.onionphone.onionvpn.core.dnscrypt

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

    @Test
    fun shouldRetryWithLastGood_onlyWhenFailedAndLastGoodExists() {
        assertTrue(DnsCryptProcessManager.shouldRetryWithLastGood(true, state("cs-de")))
        assertFalse(DnsCryptProcessManager.shouldRetryWithLastGood(false, state("cs-de")))
        assertFalse(DnsCryptProcessManager.shouldRetryWithLastGood(true, null))
        assertFalse(DnsCryptProcessManager.shouldRetryWithLastGood(false, null))
    }
}
