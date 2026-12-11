package ltechnologies.onionphone.onionvpn.core.vpn.firewall

import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Data-plane M6: /proc UDP fallback must not attribute by remote tuple only.
 * Expected tuples use ipv4PortHex form: little-endian IP hex + ":" + port hex.
 * src 10.0.0.2:50000 (0xC350), dst 8.8.8.8:53 (0x0035).
 */
class ConnectionOwnerResolverProcTest {
    private val expectedLocal = "0200000A:C350"
    private val expectedRemote = "08080808:0035"

    private fun matches(
        procLocal: String,
        procRemote: String,
        isUdp: Boolean,
    ): Boolean = ConnectionOwnerResolver.procTupleMatches(
        expectedLocal, expectedRemote, procLocal, procRemote, isUdp,
    )

    @Test
    fun tcpRequiresExactTuple() {
        assertTrue(matches(expectedLocal, expectedRemote, isUdp = false))
        assertFalse(matches("0200000A:C351", expectedRemote, isUdp = false))
        assertFalse(matches(expectedLocal, "08080808:0036", isUdp = false))
        assertFalse(matches("00000000:C350", "00000000:0000", isUdp = false))
    }

    @Test
    fun udpConnectedExactMatch() {
        assertTrue(matches(expectedLocal, expectedRemote, isUdp = true))
    }

    /** M6 regression: same resolver, different local port = different app/socket. */
    @Test
    fun udpSameRemoteDifferentLocalPortRejected() {
        assertFalse(matches("0200000A:D2A4", expectedRemote, isUdp = true))
        // Even with a wildcard-bound proc local IP, the port must match.
        assertFalse(matches("00000000:D2A4", expectedRemote, isUdp = true))
    }

    @Test
    fun udpWildcardBoundUnconnectedMatchesOnPort() {
        assertTrue(matches("00000000:C350", "00000000:0000", isUdp = true))
        assertTrue(matches("00000000:C350", expectedRemote, isUdp = true))
    }

    @Test
    fun udpConcreteMismatchRejected() {
        // Bound to a different concrete local IP, same port.
        assertFalse(matches("0300000A:C350", "00000000:0000", isUdp = true))
        // Same local port, different concrete remote (not wildcard).
        assertFalse(matches(expectedLocal, "01010101:0035", isUdp = true))
        // Wildcard IP but concrete wrong remote port is not "unconnected".
        assertFalse(matches("00000000:C350", "00000000:0035", isUdp = true))
    }

    /**
     * Audit ADR-2: /proc/net/tcp6 words are little-endian — ::1 port 22
     * appears as `0000...01000000:0016`, a global v6 with its first word
     * byte-swapped. Fixtures mirror real kernel lines.
     */
    @Test
    fun ipv6ProcHexMatchesRealTcp6ProcfsLayout() {
        val loopback = TunnelEndpoints.parseIpv6LiteralBytes("::1")!!
        assertEquals(
            "00000000000000000000000001000000:0016",
            ConnectionOwnerResolver.ipv6ProcHex(loopback, 22),
        )
        val global = TunnelEndpoints.parseIpv6LiteralBytes("2001:db8::1")!!
        assertEquals(
            "B80D0120000000000000000001000000:1F90",
            ConnectionOwnerResolver.ipv6ProcHex(global, 8080),
        )
    }

    @Test
    fun ipv6TupleMatchesRealProcLineAndRejectsStraightHex() {
        val expLocal = ConnectionOwnerResolver.ipv6ProcHex(
            TunnelEndpoints.parseIpv6LiteralBytes("::1")!!, 22,
        )
        val expRemote = ConnectionOwnerResolver.ipv6ProcHex(
            TunnelEndpoints.parseIpv6LiteralBytes("2001:db8::1")!!, 8080,
        )
        val procLocal = "00000000000000000000000001000000:0016"
        val procRemote = "B80D0120000000000000000001000000:1F90"
        assertTrue(
            ConnectionOwnerResolver.procTupleMatches(
                expLocal, expRemote, procLocal, procRemote, isUdp = false,
            ),
        )
        // Old buggy straight-hex form must NOT match real procfs.
        assertFalse(
            ConnectionOwnerResolver.procTupleMatches(
                expLocal,
                expRemote,
                "00000000000000000000000000000001:0016",
                procRemote,
                isUdp = false,
            ),
        )
    }

    @Test
    fun udpIpv6WildcardBoundMatches() {
        val expLocal6 = "00000000000000000000000000000000:C350"
        val expRemote6 = "20010DB8000000000000000000000001:0035"
        assertTrue(
            ConnectionOwnerResolver.procTupleMatches(
                expLocal6, expRemote6,
                "00000000000000000000000000000000:C350",
                "00000000000000000000000000000000:0000",
                isUdp = true,
            ),
        )
        assertFalse(
            ConnectionOwnerResolver.procTupleMatches(
                expLocal6, expRemote6,
                "00000000000000000000000000000000:C351",
                expRemote6,
                isUdp = true,
            ),
        )
    }
}
