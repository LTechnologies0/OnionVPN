package ltechnologies.onionphone.onionvpn.core.vpn.forwarder

import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class HandshakeDeadlineTest {

    private fun loopbackPair(): Pair<Socket, Socket> {
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val client = Socket()
        client.connect(server.localSocketAddress)
        val accepted = server.accept()
        server.close()
        return client to accepted
    }

    @Test
    fun `trickling peer hits cumulative deadline instead of per-read window`() {
        val (client, serverSide) = loopbackPair()
        val writer = Thread {
            // One byte every 80ms — inside any 300ms per-read window forever.
            repeat(50) {
                try {
                    client.getOutputStream().write(0x41)
                    client.getOutputStream().flush()
                    Thread.sleep(80)
                } catch (_: Exception) {
                    return@Thread
                }
            }
        }.apply { isDaemon = true; start() }
        try {
            val stream = HandshakeDeadline(500).stream(serverSide)
            val startNs = System.nanoTime()
            var bytes = 0
            assertThrows(SocketTimeoutException::class.java) {
                while (true) {
                    val b = stream.read()
                    if (b < 0) break
                    bytes++
                }
            }
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000
            // Got some trickled bytes, then the cumulative 500ms budget expired.
            assertTrue("bytes=$bytes", bytes in 1..20)
            assertTrue("elapsedMs=$elapsedMs", elapsedMs in 450..2_500)
        } finally {
            runCatching { client.close() }
            runCatching { serverSide.close() }
            writer.interrupt()
        }
    }

    @Test
    fun `arm shrinks soTimeout to remaining budget`() {
        val (client, serverSide) = loopbackPair()
        try {
            val deadline = HandshakeDeadline(10_000)
            deadline.arm(serverSide, deadline.phaseDeadlineNs)
            val remaining = serverSide.soTimeout
            assertTrue("soTimeout=$remaining", remaining in 9_000..10_000)
            assertEquals(0, client.soTimeout)
        } finally {
            runCatching { client.close() }
            runCatching { serverSide.close() }
        }
    }

    @Test
    fun `limitPhase caps reads below overall deadline`() {
        val (client, serverSide) = loopbackPair()
        try {
            val deadline = HandshakeDeadline(60_000)
            deadline.limitPhase(2_000)
            deadline.arm(serverSide, deadline.phaseDeadlineNs)
            val remaining = serverSide.soTimeout
            assertTrue("soTimeout=$remaining", remaining in 1_000..2_000)
            deadline.resetPhase()
            deadline.arm(serverSide, deadline.phaseDeadlineNs)
            assertTrue("soTimeout=${serverSide.soTimeout}", serverSide.soTimeout > 50_000)
        } finally {
            runCatching { client.close() }
            runCatching { serverSide.close() }
        }
    }
}
