package ltechnologies.onionphone.onionvpn.core.vpn.forwarder

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TunDnsMuxTruncatedTest {

    @Test
    fun truncatedCopySetsTcZeroesCountsKeepsQuestion() {
        val response = buildResponse(qname = "example.com", anCount = 3, rcode = 0)
        val out = ByteArray(1280)
        val len = TunDnsMux.buildTruncatedResponse(response, response.size, out)
        assertNotNull(len)
        val n = len!!
        // Header: id preserved, QR+TC set, AN/NS/AR zeroed.
        assertEquals(0x12, out[0].toInt() and 0xff)
        assertEquals(0x34, out[1].toInt() and 0xff)
        assertTrue("TC bit must be set", out[2].toInt() and 0x02 != 0)
        assertTrue("QR bit must stay set", out[2].toInt() and 0x80 != 0)
        assertEquals(0x80, out[3].toInt() and 0xff) // RA + rcode preserved (rcode 0)
        assertEquals(1, out[5].toInt() and 0xff) // QDCOUNT preserved
        assertEquals(0, ((out[6].toInt() and 0xff) shl 8) or (out[7].toInt() and 0xff))
        assertEquals(0, ((out[8].toInt() and 0xff) shl 8) or (out[9].toInt() and 0xff))
        assertEquals(0, ((out[10].toInt() and 0xff) shl 8) or (out[11].toInt() and 0xff))
        // Question section (name + type/class) verbatim, nothing after it.
        val qEnd = 12 + questionLen("example.com")
        assertEquals(qEnd, n)
        assertTrue(response.copyOfRange(12, qEnd).contentEquals(out.copyOfRange(12, n)))
    }

    @Test
    fun malformedQuestionReturnsNull() {
        val response = buildResponse(qname = "example.com", anCount = 1, rcode = 0)
        // Truncate inside the QNAME.
        val cut = response.copyOf(14)
        assertNull(TunDnsMux.buildTruncatedResponse(cut, cut.size, ByteArray(1280)))
    }

    @Test
    fun tooSmallOutReturnsNull() {
        val response = buildResponse(qname = "example.com", anCount = 1, rcode = 0)
        assertNull(TunDnsMux.buildTruncatedResponse(response, response.size, ByteArray(16)))
    }

    private fun questionLen(qname: String): Int =
        qname.split('.').sumOf { it.length + 1 } + 1 + 4

    /** Build a minimal DNS response: header + question + anCount dummy A RRs. */
    private fun buildResponse(qname: String, anCount: Int, rcode: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val d = java.io.DataOutputStream(out)
        d.writeShort(0x1234)
        d.writeByte(0x81) // QR + RD
        d.writeByte(0x80 or rcode) // RA + RCODE
        d.writeShort(1)
        d.writeShort(anCount)
        d.writeShort(0)
        d.writeShort(0)
        for (label in qname.split('.')) {
            d.writeByte(label.length)
            d.write(label.toByteArray(Charsets.US_ASCII))
        }
        d.writeByte(0)
        d.writeShort(1)
        d.writeShort(1)
        repeat(anCount) {
            d.writeByte(0xC0)
            d.writeByte(0x0C)
            d.writeShort(1)
            d.writeShort(1)
            d.writeInt(60)
            d.writeShort(4)
            d.write(byteArrayOf(93, -72, -40, 34))
        }
        d.flush()
        return out.toByteArray()
    }
}
