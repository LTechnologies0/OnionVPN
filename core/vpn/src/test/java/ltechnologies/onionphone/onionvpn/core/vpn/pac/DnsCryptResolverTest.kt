package ltechnologies.onionphone.onionvpn.core.vpn.pac

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class DnsCryptResolverTest {
    @Test
    fun resolvesARecordFromStub() {
        val executor = Executors.newSingleThreadExecutor()
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { stub ->
            val port = stub.localPort
            executor.execute {
                val buf = ByteArray(512)
                val packet = DatagramPacket(buf, buf.size)
                stub.soTimeout = 5_000
                stub.receive(packet)
                // Echo a minimal A answer: copy header, set QR+RA, ANCOUNT=1, append A rr.
                val qLen = packet.length
                val resp = ByteArray(qLen + 16)
                System.arraycopy(buf, 0, resp, 0, qLen)
                resp[2] = (resp[2].toInt() or 0x80).toByte() // QR
                resp[3] = (resp[3].toInt() or 0x80).toByte() // RA
                resp[6] = 0
                resp[7] = 1 // ANCOUNT
                var p = qLen
                resp[p++] = 0xC0.toByte()
                resp[p++] = 0x0C // pointer to QNAME
                resp[p++] = 0
                resp[p++] = 1 // A
                resp[p++] = 0
                resp[p++] = 1 // IN
                resp[p++] = 0
                resp[p++] = 0
                resp[p++] = 0
                resp[p++] = 60 // TTL
                resp[p++] = 0
                resp[p++] = 4
                // Globally routable (not TEST-NET) — resolver blackholes documentation/LAN.
                resp[p++] = 93.toByte()
                resp[p++] = 184.toByte()
                resp[p++] = 216.toByte()
                resp[p++] = 34
                stub.send(DatagramPacket(resp, p, packet.address, packet.port))
            }
            val addr = DnsCryptResolver.resolveIpv4("example.com", "127.0.0.1", port)
            assertEquals("93.184.216.34", addr.hostAddress)
        }
        executor.shutdownNow()
        executor.awaitTermination(2, TimeUnit.SECONDS)
        assertTrue(true)
    }

    @Test(expected = java.net.UnknownHostException::class)
    fun rejectsPrivateLanARecord() {
        val executor = Executors.newSingleThreadExecutor()
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { stub ->
            val port = stub.localPort
            executor.execute {
                val buf = ByteArray(512)
                val packet = DatagramPacket(buf, buf.size)
                stub.soTimeout = 5_000
                stub.receive(packet)
                val qLen = packet.length
                val resp = ByteArray(qLen + 16)
                System.arraycopy(buf, 0, resp, 0, qLen)
                resp[2] = (resp[2].toInt() or 0x80).toByte()
                resp[3] = (resp[3].toInt() or 0x80).toByte()
                resp[6] = 0
                resp[7] = 1
                var p = qLen
                resp[p++] = 0xC0.toByte()
                resp[p++] = 0x0C
                resp[p++] = 0
                resp[p++] = 1
                resp[p++] = 0
                resp[p++] = 1
                resp[p++] = 0
                resp[p++] = 0
                resp[p++] = 0
                resp[p++] = 60
                resp[p++] = 0
                resp[p++] = 4
                resp[p++] = 192.toByte()
                resp[p++] = 168.toByte()
                resp[p++] = 1
                resp[p++] = 1
                stub.send(DatagramPacket(resp, p, packet.address, packet.port))
            }
            try {
                DnsCryptResolver.resolveIpv4("evil.example", "127.0.0.1", port, timeoutMs = 3_000)
            } finally {
                executor.shutdownNow()
                executor.awaitTermination(2, TimeUnit.SECONDS)
            }
        }
    }

    @Test(expected = java.net.UnknownHostException::class)
    fun rejectsLoopbackLiteral() {
        DnsCryptResolver.resolveIpv4("127.0.0.1", "127.0.0.1", 53)
    }

    @Test
    fun ignoresWrongIdAndNonResponseThenAcceptsValid() {
        val executor = Executors.newSingleThreadExecutor()
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { stub ->
            val port = stub.localPort
            executor.execute {
                val buf = ByteArray(512)
                val packet = DatagramPacket(buf, buf.size)
                stub.soTimeout = 5_000
                stub.receive(packet)
                val id = ((buf[0].toInt() and 0xff) shl 8) or (buf[1].toInt() and 0xff)
                val dest = packet.address to packet.port
                // 1) Spoofed answer with wrong TXID (routable IP) — must be ignored.
                stub.send(
                    DatagramPacket(
                        buildResp(id xor 0xFFFF, "example.com", GOOD_IP, qr = true),
                        buildResp(id xor 0xFFFF, "example.com", GOOD_IP, qr = true).size,
                        dest.first,
                        dest.second,
                    ),
                )
                // 2) Non-response (QR=0) echo — must be ignored.
                val junk = buildResp(id, "example.com", GOOD_IP, qr = false)
                stub.send(DatagramPacket(junk, junk.size, dest.first, dest.second))
                // 3) Valid answer.
                val good = buildResp(id, "example.com", GOOD_IP, qr = true)
                stub.send(DatagramPacket(good, good.size, dest.first, dest.second))
            }
            val addr = DnsCryptResolver.resolveIpv4("example.com", "127.0.0.1", port, timeoutMs = 5_000)
            assertEquals("93.184.216.34", addr.hostAddress)
        }
        executor.shutdownNow()
        executor.awaitTermination(2, TimeUnit.SECONDS)
    }

    @Test
    fun ignoresWrongQnameThenAcceptsValid() {
        val executor = Executors.newSingleThreadExecutor()
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { stub ->
            val port = stub.localPort
            executor.execute {
                val buf = ByteArray(512)
                val packet = DatagramPacket(buf, buf.size)
                stub.soTimeout = 5_000
                stub.receive(packet)
                val id = ((buf[0].toInt() and 0xff) shl 8) or (buf[1].toInt() and 0xff)
                val wrongName = buildResp(id, "other.example.org", byteArrayOf(1, 2, 3, 4), qr = true)
                stub.send(DatagramPacket(wrongName, wrongName.size, packet.address, packet.port))
                val good = buildResp(id, "example.com", GOOD_IP, qr = true)
                stub.send(DatagramPacket(good, good.size, packet.address, packet.port))
            }
            val addr = DnsCryptResolver.resolveIpv4("example.com", "127.0.0.1", port, timeoutMs = 5_000)
            assertEquals("93.184.216.34", addr.hostAddress)
        }
        executor.shutdownNow()
        executor.awaitTermination(2, TimeUnit.SECONDS)
    }

    @Test(expected = java.net.UnknownHostException::class)
    fun servfailIsDefinitive() {
        val executor = Executors.newSingleThreadExecutor()
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { stub ->
            val port = stub.localPort
            executor.execute {
                val buf = ByteArray(512)
                val packet = DatagramPacket(buf, buf.size)
                stub.soTimeout = 5_000
                stub.receive(packet)
                val id = ((buf[0].toInt() and 0xff) shl 8) or (buf[1].toInt() and 0xff)
                val resp = buildResp(id, "example.com", GOOD_IP, qr = true, rcode = 2, anCount = 0)
                stub.send(DatagramPacket(resp, resp.size, packet.address, packet.port))
            }
            try {
                DnsCryptResolver.resolveIpv4("example.com", "127.0.0.1", port, timeoutMs = 5_000)
            } finally {
                executor.shutdownNow()
                executor.awaitTermination(2, TimeUnit.SECONDS)
            }
        }
    }

    @Test(expected = java.net.SocketTimeoutException::class)
    fun timesOutWhenStubSilent() {
        val executor = Executors.newSingleThreadExecutor()
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { stub ->
            val port = stub.localPort
            executor.execute {
                val buf = ByteArray(512)
                val packet = DatagramPacket(buf, buf.size)
                stub.soTimeout = 3_000
                runCatching { stub.receive(packet) }
                // Never reply.
            }
            try {
                DnsCryptResolver.resolveIpv4("example.com", "127.0.0.1", port, timeoutMs = 600)
            } finally {
                executor.shutdownNow()
                executor.awaitTermination(2, TimeUnit.SECONDS)
            }
        }
    }

    /**
     * Data-plane H2: a reply with correct TXID+QR+QNAME but from a DIFFERENT
     * source port (local-app spoof of the loopback stub socket) must never be
     * accepted — the resolver socket is connect()ed to the stub, so the
     * kernel drops it and the lookup times out at the deadline.
     */
    @Test(expected = java.net.SocketTimeoutException::class)
    fun ignoresReplyFromWrongSourcePort() {
        val executor = Executors.newSingleThreadExecutor()
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { stub ->
            DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { spoof ->
                val port = stub.localPort
                executor.execute {
                    val buf = ByteArray(512)
                    val packet = DatagramPacket(buf, buf.size)
                    stub.soTimeout = 5_000
                    stub.receive(packet)
                    val id = ((buf[0].toInt() and 0xff) shl 8) or (buf[1].toInt() and 0xff)
                    // Perfect answer, wrong sender: different source port.
                    val evil = buildResp(id, "example.com", byteArrayOf(1, 2, 3, 4), qr = true)
                    spoof.send(DatagramPacket(evil, evil.size, packet.address, packet.port))
                }
                try {
                    DnsCryptResolver.resolveIpv4("example.com", "127.0.0.1", port, timeoutMs = 1_200)
                } finally {
                    executor.shutdownNow()
                    executor.awaitTermination(2, TimeUnit.SECONDS)
                }
            }
        }
    }

    /** Build a DNS response: header + question + one A answer (unless anCount=0). */
    private fun buildResp(
        id: Int,
        qname: String,
        ip: ByteArray,
        qr: Boolean,
        rcode: Int = 0,
        anCount: Int = 1,
    ): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val d = java.io.DataOutputStream(out)
        d.writeShort(id)
        d.writeByte(if (qr) 0x80 else 0x00)
        d.writeByte(rcode)
        d.writeShort(1) // QDCOUNT
        d.writeShort(anCount)
        d.writeShort(0)
        d.writeShort(0)
        for (label in qname.split('.')) {
            val b = label.toByteArray(Charsets.US_ASCII)
            d.writeByte(b.size)
            d.write(b)
        }
        d.writeByte(0)
        d.writeShort(1)
        d.writeShort(1)
        if (anCount > 0) {
            d.writeByte(0xC0)
            d.writeByte(0x0C)
            d.writeShort(1)
            d.writeShort(1)
            d.writeInt(60)
            d.writeShort(4)
            d.write(ip)
        }
        d.flush()
        return out.toByteArray()
    }

    private companion object {
        val GOOD_IP = byteArrayOf(93, -72, -40, 34) // 93.184.216.34
    }
}
