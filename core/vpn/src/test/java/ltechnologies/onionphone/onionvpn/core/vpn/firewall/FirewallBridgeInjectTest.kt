package ltechnologies.onionphone.onionvpn.core.vpn.firewall

import org.junit.After
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Before
import org.junit.Test

/**
 * Data-plane LOW: TunDnsMux.stop() must only clear its OWN inject lambda —
 * an overlapping restart's injector must survive the old session's stop.
 */
class FirewallBridgeInjectTest {

    @Before
    fun setUp() {
        FirewallBridge.injectToVpnTun = null
    }

    @After
    fun tearDown() {
        FirewallBridge.injectToVpnTun = null
    }

    @Test
    fun staleStopDoesNotClearNewerSessionsInjector() {
        val oldSession: (ByteArray, Int) -> Unit = { _, _ -> }
        val newSession: (ByteArray, Int) -> Unit = { _, _ -> }

        FirewallBridge.installInjectToVpnTun(oldSession)
        FirewallBridge.installInjectToVpnTun(newSession)

        // Old session stops late: its conditional clear must be a no-op.
        FirewallBridge.clearInjectToVpnTunIfCurrent(oldSession)
        assertSame(newSession, FirewallBridge.injectToVpnTun)

        // The owning session's own clear still works.
        FirewallBridge.clearInjectToVpnTunIfCurrent(newSession)
        assertNull(FirewallBridge.injectToVpnTun)
    }

    @Test
    fun clearWithNothingInstalledIsNoOp() {
        val callback: (ByteArray, Int) -> Unit = { _, _ -> }
        FirewallBridge.clearInjectToVpnTunIfCurrent(callback)
        assertNull(FirewallBridge.injectToVpnTun)
    }
}
