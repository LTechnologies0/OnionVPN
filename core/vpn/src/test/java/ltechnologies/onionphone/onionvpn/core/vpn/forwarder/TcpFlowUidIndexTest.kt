package ltechnologies.onionphone.onionvpn.core.vpn.forwarder

import ltechnologies.onionphone.onionvpn.core.vpn.firewall.IpPacketInfo
import ltechnologies.onionphone.onionvpn.core.vpn.firewall.IpPacketParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test

class TcpFlowUidIndexTest {
    @Before
    fun clear() {
        TcpFlowUidIndex.clear()
    }

    @Test
    fun takeConsumesOldestFirstFifo() {
        val synA = info(srcPort = 40000, dstIp = 0x08080808, dstPort = 443)
        val synB = info(srcPort = 40001, dstIp = 0x08080808, dstPort = 443)
        TcpFlowUidIndex.note(synA, uid = 10100)
        TcpFlowUidIndex.note(synB, uid = 10200)
        // First CONNECT (hev dials in SYN order) gets the first stamp —
        // the old newest-peek gave BOTH CONNECTs uid 10200.
        val first = TcpFlowUidIndex.take(0x08080808, 443)
        assertNotNull(first)
        assertEquals(10100, first!!.uid)
        assertEquals(40000, first.srcPort)
        val second = TcpFlowUidIndex.take(0x08080808, 443)
        assertNotNull(second)
        assertEquals(10200, second!!.uid)
        assertEquals(40001, second.srcPort)
        // Consumed stamps are not handed out twice.
        assertNull(TcpFlowUidIndex.take(0x08080808, 443))
    }

    @Test
    fun duplicateSynRetransmitDoesNotEnqueueSecondStamp() {
        val syn = info(srcPort = 40000, dstIp = 0x08080808, dstPort = 443)
        TcpFlowUidIndex.note(syn, uid = 10100)
        TcpFlowUidIndex.note(syn, uid = 10100)
        assertEquals(10100, TcpFlowUidIndex.take(0x08080808, 443)!!.uid)
        assertNull(TcpFlowUidIndex.take(0x08080808, 443))
    }

    @Test
    fun expiredStampIsNotHandedOut() {
        val syn = info(srcPort = 40000, dstIp = 0x08080808, dstPort = 443)
        TcpFlowUidIndex.note(syn, uid = 10100, atMs = System.currentTimeMillis() - 60_000)
        assertNull(TcpFlowUidIndex.take(0x08080808, 443))
        // A fresh stamp for the same destination still resolves.
        TcpFlowUidIndex.note(info(srcPort = 40002, dstIp = 0x08080808, dstPort = 443), uid = 10200)
        assertEquals(10200, TcpFlowUidIndex.take(0x08080808, 443)!!.uid)
    }

    @Test
    fun takeIpv4HostParsesDottedQuad() {
        TcpFlowUidIndex.note(info(dstIp = 0x01020304, dstPort = 80), uid = 99)
        val e = TcpFlowUidIndex.takeIpv4Host("1.2.3.4", 80)
        assertEquals(99, e!!.uid)
    }

    @Test
    fun takeHostConsumesByDottedQuad() {
        TcpFlowUidIndex.note(info(dstIp = 0x01020304, dstPort = 80), uid = 99)
        assertEquals(99, TcpFlowUidIndex.takeHost("1.2.3.4", 80)!!.uid)
        assertNull(TcpFlowUidIndex.takeHost("1.2.3.4", 80))
    }

    private fun info(
        srcPort: Int = 12345,
        dstIp: Int = 0x08080808,
        dstPort: Int = 443,
    ) = IpPacketInfo(
        protocol = IpPacketParser.PROTO_TCP,
        srcIpInt = 0x0A080002,
        dstIpInt = dstIp,
        srcPort = srcPort,
        dstPort = dstPort,
        isTcpSyn = true,
        isTcp = true,
        isUdp = false,
    )
}
