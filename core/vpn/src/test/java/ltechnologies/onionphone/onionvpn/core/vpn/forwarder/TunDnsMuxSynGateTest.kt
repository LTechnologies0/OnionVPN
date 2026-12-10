package ltechnologies.onionphone.onionvpn.core.vpn.forwarder

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Data-plane audit H1: on planes without a downstream UID gate
 * (onionmasq clearnet TCP, Via-OVPN) an unattributed SYN must drop at
 * TunDnsMux — the engine fail-open to the Tor default would bypass
 * DENY rules stickily. On hev planes the bridge gates downstream with
 * wider retry windows, so the mux must NOT drop (it would defeat the
 * bridge's late-stamp recovery). Non-SYN packets were admitted at SYN.
 */
class TunDnsMuxSynGateTest {

    @Test
    fun gatedPlaneDropsOnlyUnattributedSyns() {
        // requireValidUid = true (onionmasq / Via-OVPN)
        assertTrue(TunDnsMux.dropUnattributedSyn(true, isTcpSyn = true, uidValid = false))
        assertFalse(TunDnsMux.dropUnattributedSyn(true, isTcpSyn = true, uidValid = true))
        // Mid-flow data/ACK passes — flow was admitted (or not) at SYN.
        assertFalse(TunDnsMux.dropUnattributedSyn(true, isTcpSyn = false, uidValid = false))
        assertFalse(TunDnsMux.dropUnattributedSyn(true, isTcpSyn = false, uidValid = true))
    }

    @Test
    fun bridgeGatedPlaneNeverDropsAtMux() {
        // requireValidUid = false (hev → SocksUidBridge downstream re-check)
        assertFalse(TunDnsMux.dropUnattributedSyn(false, isTcpSyn = true, uidValid = false))
        assertFalse(TunDnsMux.dropUnattributedSyn(false, isTcpSyn = true, uidValid = true))
        assertFalse(TunDnsMux.dropUnattributedSyn(false, isTcpSyn = false, uidValid = false))
        assertFalse(TunDnsMux.dropUnattributedSyn(false, isTcpSyn = false, uidValid = true))
    }
}
