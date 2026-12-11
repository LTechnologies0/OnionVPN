package ltechnologies.onionphone.onionvpn.core.vpn.dns

import okio.Buffer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Audit TLS-1: exact request-shape assertions for both DoH legs, replaying
 * captured-shape wire queries (plain A, AAAA, EDNS with DO). A live TLS
 * round-trip is not harnessable here (both legs verify platform certs and
 * the relay owns its SSLSocketFactory), so the builders are asserted
 * byte-for-byte and the diagnostic formatter is asserted field-for-field.
 */
class DohRequestShapeTest {
    @Test
    fun rawLegHeadersAreExactRfc8484Post() {
        val headers = SocksDnsBootstrapRelay.buildDohRawRequestHeaders(
            path = "/dns-query",
            sniHost = "dns.cloudflare.com",
            contentLength = EXAMPLE_A_QUERY.size,
        )
        val expected = "POST /dns-query HTTP/1.1\r\n" +
            "Host: dns.cloudflare.com\r\n" +
            "Content-Type: application/dns-message\r\n" +
            "Accept: application/dns-message\r\n" +
            "Content-Length: 29\r\n" +
            "Connection: close\r\n" +
            "User-Agent: OnionVPN-bootstrap\r\n" +
            "\r\n"
        assertEquals(expected, String(headers, Charsets.US_ASCII))
        // No bare-LF line endings anywhere (header smuggling/parse drift).
        assertFalse(String(headers, Charsets.US_ASCII).replace("\r\n", "").contains('\n'))
    }

    @Test
    fun okHttpLegRequestIsExactPostDnsMessage() {
        val query = ednsQuery(adCd = true)
        val request = SocksDnsBootstrapRelay.buildDohRequest(
            query,
            "https://dns.quad9.net:443/dns-query",
        )
        assertEquals("POST", request.method)
        // OkHttp elides the default :443 in toString; assert components exactly.
        assertEquals("dns.quad9.net", request.url.host)
        assertEquals(443, request.url.port)
        assertEquals("/dns-query", request.url.encodedPath)
        assertEquals("https", request.url.scheme)
        assertEquals("application/dns-message", request.header("Accept"))
        val body = request.body ?: error("missing body")
        // OkHttp sends the body media type as the wire Content-Type header.
        assertEquals("application/dns-message", body.contentType().toString())
        assertEquals(query.size.toLong(), body.contentLength())
        val buf = Buffer()
        body.writeTo(buf)
        assertTrue(buf.readByteArray().contentEquals(query))
    }

    @Test
    fun describePlainAQuery() {
        val shape = DohDiagnostics.describeQuery(EXAMPLE_A_QUERY)
        assertEquals(
            "qtype=1 wire=29 qd=1 an=0 ns=0 ar=0 rd=1 ad=0 cd=0 edns=none do=0",
            shape,
        )
    }

    @Test
    fun describeEdnsQueryWithDoAndAdCd() {
        val shape = DohDiagnostics.describeQuery(ednsQuery(adCd = true))
        assertTrue(shape, shape.contains("qtype=1"))
        assertTrue(shape, shape.contains("ar=1"))
        assertTrue(shape, shape.contains("rd=1"))
        assertTrue(shape, shape.contains("ad=1"))
        assertTrue(shape, shape.contains("cd=1"))
        assertTrue(shape, shape.contains("edns=1232"))
        assertTrue(shape, shape.contains("do=1"))
    }

    @Test
    fun describeAaaaQueryAsArrivingFromBootstrap() {
        val aaaa = EXAMPLE_A_QUERY.copyOf()
        aaaa[aaaa.size - 4] = 0
        aaaa[aaaa.size - 3] = 28
        val shape = DohDiagnostics.describeQuery(aaaa)
        assertTrue(shape, shape.startsWith("qtype=28 "))
    }

    @Test
    fun describeMalformedTruncated() {
        assertTrue(DohDiagnostics.describeQuery(byteArrayOf(1, 2, 3)).contains("wire=3"))
        // Header present but question truncated: keeps header fields, no crash.
        val truncated = EXAMPLE_A_QUERY.copyOf(14)
        assertTrue(DohDiagnostics.describeQuery(truncated).contains("qd=1"))
    }

    @Test
    fun excerptIsBoundedAndSanitized() {
        val body = ByteArray(300) { 'A'.code.toByte() }
        body[0] = '\n'.code.toByte()
        body[1] = 0
        body[2] = '\r'.code.toByte()
        val excerpt = DohDiagnostics.excerpt(body)
        assertEquals(128, excerpt.length)
        assertFalse(excerpt.contains('\n'))
        assertFalse(excerpt.contains('\r'))
        assertEquals("...", excerpt.substring(0, 3)) // \n, 0x00, \r all sanitized
        assertEquals('A', excerpt[3])
    }

    /**
     * Audit TLS-2: a peer trickling bytes (here: a silent loopback peer)
     * must not pin the handshake past the shared deadline — the watchdog
     * closes the socket and the blocked read fails promptly.
     */
    @Test
    fun handshakeWatchdogUnblocksStuckReadAtDeadline() {
        val server = java.net.ServerSocket(0)
        try {
            val client = java.net.Socket()
            client.connect(java.net.InetSocketAddress("127.0.0.1", server.localPort), 2_000)
            val error = java.util.concurrent.atomic.AtomicReference<Throwable?>()
            val elapsed = java.util.concurrent.atomic.AtomicLong(0)
            val worker = Thread {
                val started = System.nanoTime()
                try {
                    SocksDnsBootstrapRelay.withHandshakeWatchdog(
                        deadlineNs = System.nanoTime() + 600_000_000L, // 600ms
                        onTimeout = { runCatching { client.close() } },
                    ) {
                        client.getInputStream().read() // peer never sends
                    }
                } catch (t: Throwable) {
                    error.set(t)
                } finally {
                    elapsed.set((System.nanoTime() - started) / 1_000_000L)
                }
            }.apply { isDaemon = true; start() }
            server.accept() // complete the TCP handshake; then stay silent
            worker.join(5_000L)
            assertFalse("worker still blocked past watchdog deadline", worker.isAlive)
            assertTrue(
                "expected socket failure, got ${error.get()}",
                error.get() is java.io.IOException,
            )
            assertTrue("elapsed=${elapsed.get()}ms", elapsed.get() < 3_000L)
            runCatching { client.close() }
        } finally {
            runCatching { server.close() }
        }
    }

    @Test
    fun handshakeWatchdogFastPathLeavesSocketOpen() {
        val server = java.net.ServerSocket(0)
        try {
            val client = java.net.Socket()
            client.connect(java.net.InetSocketAddress("127.0.0.1", server.localPort), 2_000)
            val result = SocksDnsBootstrapRelay.withHandshakeWatchdog(
                deadlineNs = System.nanoTime() + 60_000_000_000L, // 60s
                onTimeout = { runCatching { client.close() } },
            ) {
                "handshaken"
            }
            assertEquals("handshaken", result)
            assertFalse("watchdog must cancel on fast-path return", client.isClosed)
            runCatching { client.close() }
        } finally {
            runCatching { server.close() }
        }
    }

    /** A query (RD, optionally AD/CD) + EDNS OPT(1232, DO=1). */
    private fun ednsQuery(adCd: Boolean): ByteArray {
        val flags = if (adCd) 0x0130 else 0x0100 // RD | AD | CD
        val header = byteArrayOf(
            0x12, 0x34,
            ((flags ushr 8) and 0xff).toByte(), (flags and 0xff).toByte(),
            0x00, 0x01, // QDCOUNT
            0x00, 0x00, // ANCOUNT
            0x00, 0x00, // NSCOUNT
            0x00, 0x01, // ARCOUNT (OPT)
        )
        val question = byteArrayOf(
            0x07, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(),
            'm'.code.toByte(), 'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
            0x03, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
            0x00,
            0x00, 0x01, // A
            0x00, 0x01, // IN
        )
        val opt = byteArrayOf(
            0x00, // root name
            0x00, 0x29, // TYPE 41 (OPT)
            0x04, 0xD0.toByte(), // CLASS = 1232 (advertised UDP size)
            0x00, 0x00, 0x80.toByte(), 0x00, // TTL: DO bit (0x00008000) set
            0x00, 0x00, // RDLEN
        )
        return header + question + opt
    }

    companion object {
        private val EXAMPLE_A_QUERY = byteArrayOf(
            0x00, 0x01,
            0x01, 0x00,
            0x00, 0x01,
            0x00, 0x00,
            0x00, 0x00,
            0x00, 0x00,
            0x07, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(),
            'm'.code.toByte(), 'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
            0x03, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
            0x00,
            0x00, 0x01,
            0x00, 0x01,
        )
    }
}
