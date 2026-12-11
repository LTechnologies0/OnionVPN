package ltechnologies.onionphone.onionvpn.core.dnscrypt

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
}
