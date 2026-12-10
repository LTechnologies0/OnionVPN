package ltechnologies.onionphone.onionvpn.core.openvpn

import java.nio.ByteBuffer
import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class OvpnIpNatTest {
    @Before
    fun setUp() {
        OvpnIpNat.clear()
    }

    @Test
    fun snatThenDnatRoundTripPreservesPayloadAndRestoresVpnAddresses() {
        OvpnIpNat.setFromIfconfigMsg("10.211.1.173 10.211.1.174 1280 net30")
        assertTrue(OvpnIpNat.isReady())

        val packet = buildTcpSyn(
            src = TunnelEndpoints.VPN_CLIENT_ADDRESS,
            dst = "93.184.216.34",
            srcPort = 50_000,
            dstPort = 443,
        )
        val len = packet.size
        assertTrue(OvpnIpNat.snatOutbound(packet, len))
        assertEquals("10.211.1.173", ipv4At(packet, 12))
        assertEquals("93.184.216.34", ipv4At(packet, 16))

        // Peer reply: swap addresses and ports
        val reply = packet.copyOf()
        System.arraycopy(packet, 12, reply, 16, 4)
        System.arraycopy(packet, 16, reply, 12, 4)
        // swap TCP ports
        reply[20] = packet[22]
        reply[21] = packet[23]
        reply[22] = packet[20]
        reply[23] = packet[21]
        reply[10] = 0
        reply[11] = 0
        val ihl = (reply[0].toInt() and 0xf) * 4
        val sum = onesComplement(reply, 0, ihl)
        reply[10] = (sum ushr 8).toByte()
        reply[11] = (sum and 0xff).toByte()

        assertTrue(OvpnIpNat.dnatInbound(reply, len))
        assertEquals(TunnelEndpoints.VPN_CLIENT_ADDRESS, ipv4At(reply, 16))
        assertEquals("93.184.216.34", ipv4At(reply, 12))
    }

    @Test
    fun dnatDropsUntrackedInbound() {
        OvpnIpNat.setFromIfconfigMsg("10.211.1.173 10.211.1.174 1280 net30")
        val packet = buildTcpSyn(
            src = "93.184.216.34",
            dst = "10.211.1.173",
            srcPort = 443,
            dstPort = 50_000,
        )
        assertFalse(OvpnIpNat.dnatInbound(packet, packet.size))
    }

    @Test
    fun snatFailsWhenIfconfigMissing() {
        val packet = buildTcpSyn(
            src = TunnelEndpoints.VPN_CLIENT_ADDRESS,
            dst = "1.1.1.1",
            srcPort = 12345,
            dstPort = 443,
        )
        assertFalse(OvpnIpNat.snatOutbound(packet, packet.size))
    }

    @Test
    fun dataPlaneSilentWhenSnatWithoutDnat() {
        OvpnIpNat.setFromIfconfigMsg("10.211.1.173 10.211.1.174 1280 net30")
        val packet = buildTcpSyn(
            src = TunnelEndpoints.VPN_CLIENT_ADDRESS,
            dst = "93.184.216.34",
            srcPort = 50_000,
            dstPort = 443,
        )
        assertTrue(OvpnIpNat.snatOutbound(packet, packet.size))
        assertTrue(OvpnIpNat.isDataPlaneSilent(silenceMs = 1_000L))
        assertEquals(1L, OvpnIpNat.snatRewriteCount)
        assertEquals(0L, OvpnIpNat.dnatRewriteCount)
    }

    @Test
    fun dataPlaneNotSilentAfterDnat() {
        OvpnIpNat.setFromIfconfigMsg("10.211.1.173 10.211.1.174 1280 net30")
        val packet = buildTcpSyn(
            src = TunnelEndpoints.VPN_CLIENT_ADDRESS,
            dst = "93.184.216.34",
            srcPort = 50_000,
            dstPort = 443,
        )
        val len = packet.size
        assertTrue(OvpnIpNat.snatOutbound(packet, len))
        val reply = packet.copyOf()
        System.arraycopy(packet, 12, reply, 16, 4)
        System.arraycopy(packet, 16, reply, 12, 4)
        reply[20] = packet[22]
        reply[21] = packet[23]
        reply[22] = packet[20]
        reply[23] = packet[21]
        assertTrue(OvpnIpNat.dnatInbound(reply, len))
        assertFalse(OvpnIpNat.isDataPlaneSilent(silenceMs = 20_000L))
    }

    @Test
    fun tcpAndUdpFlowsDoNotCollideAcrossDifferentRemotes() {
        // Regression: XOR proto into IP bits made 10.0.0.5/TCP collide with 10.23.0.5/UDP.
        OvpnIpNat.setFromIfconfigMsg("10.211.1.173 10.211.1.174 1280 net30")
        val tcp = buildTcpSyn(
            src = TunnelEndpoints.VPN_CLIENT_ADDRESS,
            dst = "10.0.0.5",
            srcPort = 50_000,
            dstPort = 443,
        )
        assertTrue(OvpnIpNat.snatOutbound(tcp, tcp.size))
        val udpInject = buildUdp(
            src = "10.23.0.5",
            dst = "10.211.1.173",
            srcPort = 443,
            dstPort = 50_000,
        )
        assertFalse(
            "UDP peer must not DNAT-inject on TCP-only flow key",
            OvpnIpNat.dnatInbound(udpInject, udpInject.size),
        )
    }

    /** Data-plane LOW: fresh flows alone must not grow the table unboundedly. */
    @Test
    fun flowTableHardCapBoundsFreshFlowsAndKeepsNewest() {
        OvpnIpNat.setFromIfconfigMsg("10.211.1.173 10.211.1.174 1280 net30")
        var newest: ByteArray? = null
        val total = OvpnIpNat.MAX_FLOWS_PER_PROTOCOL + 4
        repeat(total) { i ->
            val packet = buildTcpSyn(
                src = TunnelEndpoints.VPN_CLIENT_ADDRESS,
                dst = "93.184.216.34",
                srcPort = 20_000 + i,
                dstPort = 443,
            )
            assertTrue(OvpnIpNat.snatOutbound(packet, packet.size))
            newest = packet
        }
        val (tcpCount, udpCount) = OvpnIpNat.trackedFlowCounts()
        assertTrue(
            "tcp flows $tcpCount must be <= cap ${OvpnIpNat.MAX_FLOWS_PER_PROTOCOL}",
            tcpCount <= OvpnIpNat.MAX_FLOWS_PER_PROTOCOL,
        )
        assertEquals(0, udpCount)
        // The just-seen flow survives its own cap trim.
        assertTrue(OvpnIpNat.dnatInbound(replyOf(newest!!), newest!!.size))
    }

    /** Data-plane LOW: idle time alone must not clear the blackhole latch. */
    @Test
    fun silenceStaysLatchedWhileIdleUntilDnat() {
        OvpnIpNat.setFromIfconfigMsg("10.211.1.173 10.211.1.174 1280 net30")
        val packet = buildTcpSyn(
            src = TunnelEndpoints.VPN_CLIENT_ADDRESS,
            dst = "93.184.216.34",
            srcPort = 50_000,
            dstPort = 443,
        )
        assertTrue(OvpnIpNat.snatOutbound(packet, packet.size))
        // An hour of app idleness later: still silent (no DNAT evidence).
        val laterMs = OvpnIpNat.lastSnatWallMs + 3_600_000L
        assertTrue(OvpnIpNat.isDataPlaneSilent(nowMs = laterMs, silenceMs = 1_000L))
        // Only an actual DNAT reply clears the latch.
        assertTrue(OvpnIpNat.dnatInbound(replyOf(packet.copyOf()), packet.size))
        assertFalse(OvpnIpNat.isDataPlaneSilent(nowMs = laterMs, silenceMs = 1_000L))
    }

    /** Peer reply for an outbound packet: addresses and ports swapped. */
    private fun replyOf(outbound: ByteArray): ByteArray {
        val reply = outbound.copyOf()
        System.arraycopy(outbound, 12, reply, 16, 4)
        System.arraycopy(outbound, 16, reply, 12, 4)
        reply[20] = outbound[22]
        reply[21] = outbound[23]
        reply[22] = outbound[20]
        reply[23] = outbound[21]
        return reply
    }

    private fun buildUdp(src: String, dst: String, srcPort: Int, dstPort: Int): ByteArray {
        val buf = ByteArray(28) // 20 IP + 8 UDP
        buf[0] = 0x45.toByte()
        buf[2] = 0
        buf[3] = 28
        buf[8] = 64
        buf[9] = 17 // UDP
        writeIp(buf, 12, src)
        writeIp(buf, 16, dst)
        buf[20] = (srcPort ushr 8).toByte()
        buf[21] = (srcPort and 0xff).toByte()
        buf[22] = (dstPort ushr 8).toByte()
        buf[23] = (dstPort and 0xff).toByte()
        buf[24] = 0
        buf[25] = 8
        return buf
    }

    private fun buildTcpSyn(src: String, dst: String, srcPort: Int, dstPort: Int): ByteArray {
        val buf = ByteArray(40) // 20 IP + 20 TCP
        buf[0] = 0x45.toByte()
        buf[2] = 0
        buf[3] = 40
        buf[8] = 64 // TTL
        buf[9] = 6 // TCP
        writeIp(buf, 12, src)
        writeIp(buf, 16, dst)
        buf[10] = 0
        buf[11] = 0
        val ipSum = onesComplement(buf, 0, 20)
        buf[10] = (ipSum ushr 8).toByte()
        buf[11] = (ipSum and 0xff).toByte()

        buf[20] = (srcPort ushr 8).toByte()
        buf[21] = srcPort.toByte()
        buf[22] = (dstPort ushr 8).toByte()
        buf[23] = dstPort.toByte()
        buf[32] = 0x50.toByte() // data offset 5
        buf[33] = 0x02.toByte() // SYN
        // TCP checksum with pseudo-header
        val tcpSum = tcpChecksum(buf, 20, 20, src, dst)
        buf[36] = (tcpSum ushr 8).toByte()
        buf[37] = (tcpSum and 0xff).toByte()
        return buf
    }

    private fun writeIp(buf: ByteArray, off: Int, dotted: String) {
        val p = dotted.split('.').map { it.toInt() }
        buf[off] = p[0].toByte()
        buf[off + 1] = p[1].toByte()
        buf[off + 2] = p[2].toByte()
        buf[off + 3] = p[3].toByte()
    }

    private fun ipv4At(buf: ByteArray, off: Int): String =
        "${buf[off].toInt() and 0xff}.${buf[off + 1].toInt() and 0xff}." +
            "${buf[off + 2].toInt() and 0xff}.${buf[off + 3].toInt() and 0xff}"

    private fun onesComplement(buf: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += ((buf[i].toInt() and 0xff) shl 8) or (buf[i + 1].toInt() and 0xff)
            i += 2
        }
        if (i < end) sum += (buf[i].toInt() and 0xff) shl 8
        while (sum ushr 16 != 0L) sum = (sum and 0xffff) + (sum ushr 16)
        return sum.inv().toInt() and 0xffff
    }

    private fun tcpChecksum(
        packet: ByteArray,
        tcpOff: Int,
        tcpLen: Int,
        src: String,
        dst: String,
    ): Int {
        val bb = ByteBuffer.allocate(12 + tcpLen)
        writeIp(bb.array(), 0, src)
        writeIp(bb.array(), 4, dst)
        bb.put(8, 0)
        bb.put(9, 6)
        bb.putShort(10, tcpLen.toShort())
        System.arraycopy(packet, tcpOff, bb.array(), 12, tcpLen)
        // zero checksum field in copy
        bb.array()[12 + 16] = 0
        bb.array()[12 + 17] = 0
        return onesComplement(bb.array(), 0, 12 + tcpLen)
    }
}
