package ltechnologies.onionphone.onionvpn.firewall.engine

import ltechnologies.onionphone.onionvpn.core.vpn.firewall.IpPacketInfo
import ltechnologies.onionphone.onionvpn.core.vpn.firewall.IpPacketParser
import org.junit.Assert.assertNotEquals
import org.junit.Test

/**
 * Data-plane LOW: cache keys must not collapse distinct destinations onto
 * one another via 32-bit String.hashCode collisions.
 */
class FirewallCacheKeysTest {

    /**
     * Pair with identical Java String.hashCode (2575710937) — under the old
     * 32-bit keying these shared a uid+port verdict entry wholesale.
     */
    @Test
    fun decisionKeyDistinguishesJavaHashCollidingHosts() {
        val info = IpPacketInfo(
            protocol = IpPacketParser.PROTO_TCP,
            srcIpInt = 0x0A080002,
            dstIpInt = 0x08080808,
            srcPort = 50_000,
            dstPort = 443,
            isTcpSyn = true,
            isTcp = true,
            isUdp = false,
        )
        assertNotEquals(
            FirewallCacheKeys.decisionKey(101, "qhmwhj7xx-", info),
            FirewallCacheKeys.decisionKey(101, "xc9--ncpd0", info),
        )
        assertNotEquals(
            FirewallCacheKeys.socksDecisionKey(101, "qhmwhj7xx-", 443, IpPacketParser.PROTO_TCP),
            FirewallCacheKeys.socksDecisionKey(101, "xc9--ncpd0", 443, IpPacketParser.PROTO_TCP),
        )
        assertNotEquals(
            FirewallCacheKeys.stringHash64("Aa"),
            FirewallCacheKeys.stringHash64("BB"),
        )
    }

    /** IPv6 flow keys mix the address strings through the same 64-bit hash. */
    @Test
    fun ipv6FlowKeyDistinguishesCollidingAddressStrings() {
        fun info(dst: String) = IpPacketInfo(
            protocol = IpPacketParser.PROTO_TCP,
            srcIpInt = 0,
            dstIpInt = 0,
            srcPort = 50_000,
            dstPort = 443,
            isTcpSyn = true,
            isTcp = true,
            isUdp = false,
            ipVersion = 6,
            srcHostOverride = "2001:db8::1",
            dstHostOverride = dst,
        )
        assertNotEquals(
            FirewallCacheKeys.flowKey(101, info("Aa")),
            FirewallCacheKeys.flowKey(101, info("BB")),
        )
    }
}
