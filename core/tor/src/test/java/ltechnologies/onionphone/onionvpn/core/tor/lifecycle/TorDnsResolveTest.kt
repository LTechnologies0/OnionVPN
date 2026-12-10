package ltechnologies.onionphone.onionvpn.core.tor.lifecycle

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TorDnsResolveTest {
    @Test
    fun resolveA_parsesAnswerFromLocalStub() {
        val sock = DatagramSocket(0)
        val port = sock.localPort
        val executor = Executors.newSingleThreadExecutor()
        val answered = AtomicInteger(0)
        executor.execute {
            val buf = ByteArray(512)
            val req = DatagramPacket(buf, buf.size)
            sock.soTimeout = 5_000
            sock.receive(req)
            val id0 = buf[0]
            val id1 = buf[1]
            // Minimal A response: copy header id, QR=1 AA=1, 1 question 1 answer
            val nameEnd = findNameEnd(buf, 12)
            val qLen = nameEnd - 12 + 4 // name + type/class
            val resp = ByteArray(12 + qLen + 2 + 2 + 2 + 4 + 2 + 4)
            // header
            resp[0] = id0
            resp[1] = id1
            resp[2] = 0x81.toByte() // QR + RD + RA-ish
            resp[3] = 0x80.toByte()
            resp[4] = 0
            resp[5] = 1 // QD
            resp[6] = 0
            resp[7] = 1 // AN
            System.arraycopy(buf, 12, resp, 12, qLen)
            var o = 12 + qLen
            // pointer to name at offset 12
            resp[o++] = 0xC0.toByte()
            resp[o++] = 12
            resp[o++] = 0
            resp[o++] = 1 // A
            resp[o++] = 0
            resp[o++] = 1 // IN
            resp[o++] = 0
            resp[o++] = 0
            resp[o++] = 0
            resp[o++] = 60 // TTL
            resp[o++] = 0
            resp[o++] = 4
            resp[o++] = 192.toByte()
            resp[o++] = 0
            resp[o++] = 2
            resp[o++] = 1
            sock.send(
                DatagramPacket(resp, o, req.address, req.port),
            )
            answered.incrementAndGet()
            sock.close()
        }
        try {
            val ip = TorDnsResolve.resolveA(
                hostname = "example.com",
                dnsPort = port,
                timeoutMs = 3_000,
                dnsHost = "127.0.0.1",
            )
            assertEquals("192.0.2.1", ip)
            assertTrue(answered.get() >= 1)
        } finally {
            runCatching { sock.close() }
            executor.shutdownNow()
            executor.awaitTermination(2, TimeUnit.SECONDS)
        }
    }

    @Test
    fun resolveA_retriesOverTcpAfterTcTruncation() {
        val udpSock = DatagramSocket(0, java.net.InetAddress.getByName("127.0.0.1"))
        val port = udpSock.localPort
        val tcpServer = java.net.ServerSocket(port, 1, java.net.InetAddress.getByName("127.0.0.1"))
        val executor = Executors.newSingleThreadExecutor()
        val sawEdnsOpt = java.util.concurrent.atomic.AtomicBoolean(false)
        executor.execute {
            // UDP: capture query, answer TC=1 with no answers.
            val buf = ByteArray(4096)
            val req = DatagramPacket(buf, buf.size)
            udpSock.soTimeout = 5_000
            udpSock.receive(req)
            sawEdnsOpt.set((buf[11].toInt() and 0xff) == 1) // ARCOUNT=1 (EDNS OPT)
            val id0 = buf[0]
            val id1 = buf[1]
            val nameEnd = findNameEnd(buf, 12)
            val qLen = nameEnd - 12 + 4
            udpSock.send(
                DatagramPacket(
                    buildResponse(id0, id1, buf, qLen, flagsHi = 0x82.toByte(), anCount = 0),
                    12 + qLen,
                    req.address,
                    req.port,
                ),
            )
            // TCP: read length-prefixed query, answer with full A response.
            tcpServer.soTimeout = 5_000
            tcpServer.accept().use { conn ->
                val input = java.io.DataInputStream(conn.getInputStream())
                val len = input.readUnsignedShort()
                val q = ByteArray(len)
                input.readFully(q)
                val resp = buildResponse(
                    q[0],
                    q[1],
                    q,
                    qLen,
                    flagsHi = 0x81.toByte(),
                    anCount = 1,
                    withAnswer = true,
                )
                val out = java.io.DataOutputStream(conn.getOutputStream())
                out.writeShort(resp.size)
                out.write(resp)
                out.flush()
            }
        }
        try {
            val ip = TorDnsResolve.resolveA(
                hostname = "example.com",
                dnsPort = port,
                timeoutMs = 5_000,
                dnsHost = "127.0.0.1",
            )
            assertEquals("192.0.2.1", ip)
            assertTrue("query must advertise EDNS OPT (ARCOUNT=1)", sawEdnsOpt.get())
        } finally {
            runCatching { udpSock.close() }
            runCatching { tcpServer.close() }
            executor.shutdownNow()
            executor.awaitTermination(2, TimeUnit.SECONDS)
        }
    }

    @Test
    fun resolveA_tcpTrickleRespectsSharedDeadline() {
        // UDP answers TC; the TCP leg then trickles the payload one byte per
        // 100ms. The shared 1.5s deadline must cut the read off (per-read
        // SO_TIMEOUT alone would happily run to completion at ~4s+).
        val udpSock = DatagramSocket(0, java.net.InetAddress.getByName("127.0.0.1"))
        val port = udpSock.localPort
        val tcpServer = java.net.ServerSocket(port, 1, java.net.InetAddress.getByName("127.0.0.1"))
        val executor = Executors.newSingleThreadExecutor()
        executor.execute {
            val buf = ByteArray(4096)
            val req = DatagramPacket(buf, buf.size)
            udpSock.soTimeout = 5_000
            udpSock.receive(req)
            val id0 = buf[0]
            val id1 = buf[1]
            val nameEnd = findNameEnd(buf, 12)
            val qLen = nameEnd - 12 + 4
            udpSock.send(
                DatagramPacket(
                    buildResponse(id0, id1, buf, qLen, flagsHi = 0x82.toByte(), anCount = 0),
                    12 + qLen,
                    req.address,
                    req.port,
                ),
            )
            tcpServer.soTimeout = 5_000
            try {
                tcpServer.accept().use { conn ->
                    val input = java.io.DataInputStream(conn.getInputStream())
                    val len = input.readUnsignedShort()
                    val q = ByteArray(len)
                    input.readFully(q)
                    val resp = buildResponse(
                        q[0],
                        q[1],
                        q,
                        qLen,
                        flagsHi = 0x81.toByte(),
                        anCount = 1,
                        withAnswer = true,
                    )
                    val out = conn.getOutputStream()
                    out.write((resp.size shr 8) and 0xff)
                    out.flush()
                    // Trickle length-low-byte + payload, 1 byte / 100ms.
                    for (i in 1 until resp.size) {
                        out.write(if (i == 1) resp.size and 0xff else resp[i - 1].toInt())
                        out.flush()
                        Thread.sleep(100)
                    }
                }
            } catch (_: Exception) {
                // Client deadline-cuts and closes; server write fails — expected.
            }
        }
        try {
            val startNs = System.nanoTime()
            try {
                TorDnsResolve.resolveA(
                    hostname = "example.com",
                    dnsPort = port,
                    timeoutMs = 1_500,
                    dnsHost = "127.0.0.1",
                )
                org.junit.Assert.fail("trickling TCP leg must hit the shared deadline")
            } catch (e: IllegalStateException) {
                val elapsedMs = (System.nanoTime() - startNs) / 1_000_000
                assertTrue("elapsedMs=$elapsedMs", elapsedMs in 1_200..4_000)
            }
        } finally {
            runCatching { udpSock.close() }
            runCatching { tcpServer.close() }
            executor.shutdownNow()
            executor.awaitTermination(2, TimeUnit.SECONDS)
        }
    }

    /** Build header+question response; optionally one A answer 192.0.2.1. */
    private fun buildResponse(
        id0: Byte,
        id1: Byte,
        src: ByteArray,
        qLen: Int,
        flagsHi: Byte,
        anCount: Int,
        withAnswer: Boolean = false,
    ): ByteArray {
        val extra = if (withAnswer) 16 else 0
        val resp = ByteArray(12 + qLen + extra)
        resp[0] = id0
        resp[1] = id1
        resp[2] = flagsHi // QR (+TC or RD/RA bits per test)
        resp[3] = 0x80.toByte()
        resp[4] = 0
        resp[5] = 1 // QD
        resp[6] = 0
        resp[7] = anCount.toByte()
        System.arraycopy(src, 12, resp, 12, qLen)
        if (withAnswer) {
            var o = 12 + qLen
            resp[o++] = 0xC0.toByte()
            resp[o++] = 12
            resp[o++] = 0
            resp[o++] = 1
            resp[o++] = 0
            resp[o++] = 1
            resp[o++] = 0
            resp[o++] = 0
            resp[o++] = 0
            resp[o++] = 60
            resp[o++] = 0
            resp[o++] = 4
            resp[o++] = 192.toByte()
            resp[o++] = 0
            resp[o++] = 2
            resp[o++] = 1
        }
        return resp
    }

    @Test(expected = IllegalArgumentException::class)
    fun resolveA_rejectsNameOverWireLength255() {
        // 130 one-char labels: 261 chars, wire length 130*2+1 = 261 > 255.
        val host = ("a.".repeat(130)) + "a"
        TorDnsResolve.resolveA(hostname = host, dnsPort = 1, timeoutMs = 500)
    }

    private fun findNameEnd(buf: ByteArray, start: Int): Int {
        var i = start
        while (i < buf.size) {
            val len = buf[i].toInt() and 0xff
            if (len == 0) return i + 1
            i += 1 + len
        }
        return buf.size
    }
}
