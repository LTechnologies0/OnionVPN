package ltechnologies.onionphone.onionvpn.core.tor.control.protocol

import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import ltechnologies.onionphone.onionvpn.core.tor.control.model.TorControlEvent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TorStatusListParserTest {
    @Test
    fun parseCircuitLine_withSocksAuthAndPath() {
        val line =
            """42 BUILT ${'$'}AAA~Guard,${'$'}BBB~Mid,${'$'}CCC~Exit BUILD_FLAGS=READY PURPOSE=GENERAL """ +
                """TIME_CREATED=2024-01-01T00:00:00.000000 SOCKS_USERNAME="u10087" SOCKS_PASSWORD="p10087""""
        val c = TorStatusListParser.parseCircuitLine(line)
        assertNotNull(c)
        assertEquals("42", c!!.id)
        assertEquals("BUILT", c.status)
        assertTrue(c.path.contains("Guard"))
        assertEquals("GENERAL", c.purpose)
        assertEquals("u10087", c.socksUsername)
        assertEquals("p10087", c.socksPassword)
    }

    @Test
    fun parseStreamEvent_withSocksUsername() {
        val parsed = TorControlEventParser.parseAsyncPayload(
            """STREAM 15 SUCCEEDED 3 93.184.216.34:443 PURPOSE=USER CLIENT_PROTOCOL=SOCKS5 """ +
                """SOCKS_USERNAME="u10087" SOCKS_PASSWORD="p10087" SOURCE_ADDR=10.8.0.2:45678""",
        )
        val event = parsed.event as TorControlEvent.Stream
        assertEquals("15", event.id)
        assertEquals("SUCCEEDED", event.status)
        assertEquals("3", event.circuitId)
        assertEquals("u10087", event.socksUsername)
        assertEquals("p10087", event.socksPassword)
        assertEquals("SOCKS5", event.clientProtocol)
        assertEquals("10.8.0.2:45678", event.sourceAddr)
    }

    @Test
    fun socksUserForUid_roundTrip() {
        TunnelEndpoints.resetAppSocksNymEpoch()
        assertEquals("u10087", TunnelEndpoints.socksUserForUid(10087))
        assertEquals("p10087", TunnelEndpoints.socksPassForUid(10087))
        assertEquals(10087, TunnelEndpoints.uidFromSocksUser("u10087"))
        // Unknown-UID tokens must never be minted (shared-identity footgun) —
        // callers fail closed instead.
        runCatching { TunnelEndpoints.socksUserForUid(-1) }
            .exceptionOrNull()
            .also { assertTrue(it is IllegalArgumentException) }
        assertNull(TunnelEndpoints.uidFromSocksUser("dnscrypt"))
        assertEquals(10087, TunnelEndpoints.uidFromSocksUser("u10087-n3"))
        assertEquals("u10087-n2", TunnelEndpoints.socksUserForUid(10087, epoch = 2))
        assertEquals("dnscrypt-n2", TunnelEndpoints.dnsCryptSocksUser(2))
        assertEquals(TunnelEndpoints.SOCKS_DNSCRYPT_PASS, TunnelEndpoints.socksDnsCryptPass())
        assertEquals(TunnelEndpoints.SOCKS_PROBE_PASS, TunnelEndpoints.socksProbePass())
    }

    /** Audit #15: escaped quotes/spaces inside quoted kv must not truncate tokens. */
    @Test
    fun parseStreamLine_escapedQuotesAndSpaces() {
        val line = """9 SUCCEEDED 3 example.com:443 PURPOSE=GENERAL """ +
            """SOCKS_USERNAME="u10087" SOCKS_PASSWORD="p\"a\\s s" SOURCE_ADDR=10.8.0.2:1"""
        val s = TorStatusListParser.parseStreamLine(line)
        assertNotNull(s)
        assertEquals("u10087", s!!.socksUsername)
        assertEquals("p\"a\\s s", s.socksPassword)
        assertEquals("10.8.0.2:1", s.sourceAddr)
    }

    /** Audit #15: octal-escaped bytes in quoted kv decode to real chars. */
    @Test
    fun parseCircuitLine_octalInQuotedKv() {
        val line = """7 BUILT aaa PURPOSE=GENERAL SOCKS_USERNAME="u\06007" """
        val c = TorStatusListParser.parseCircuitLine(line)
        assertNotNull(c)
        assertEquals("u007", c!!.socksUsername)
    }

    /** Audit #15: standalone quoted tokens are returned decoded. */
    @Test
    fun tokenize_standaloneQuotedDecoded() {
        val q = 34.toChar() // "
        val bs = 92.toChar() // backslash
        val line = "host 1.2.3.4 ${q}2026-07-30 12:00:00${bs}${q}x${bs}${q}y$q tail"
        val parts = TorStatusListParser.tokenize(line)
        assertEquals(listOf("host", "1.2.3.4", "2026-07-30 12:00:00\"x\"y", "tail"), parts)
    }

    /** Audit #15: BOOTSTRAP SUMMARY/WARNING with escaped quotes survive. */
    @Test
    fun parseBootstrap_escapedQuotesInSummary() {
        val parsed = TorControlEventParser.parseAsyncPayload(
            """STATUS_CLIENT WARN BOOTSTRAP PROGRESS=15 TAG=handshake """ +
                """SUMMARY="Handshake \"half\" done" WARNING="conn \"refused\" now" COUNT=2""",
        )
        val boot = parsed.event as TorControlEvent.Bootstrap
        assertEquals("Handshake \"half\" done", boot.summary)
        assertEquals("conn \"refused\" now", boot.warning)
    }

    @Test
    fun parseCircuitStatus_multiline() {
        val body = """
            1 BUILT aaa,bbb PURPOSE=GENERAL
            2 BUILT ccc,ddd PURPOSE=GENERAL SOCKS_USERNAME="u1" SOCKS_PASSWORD="p1"
        """.trimIndent()
        val list = TorStatusListParser.parseCircuitStatus(body)
        assertEquals(2, list.size)
        assertEquals("u1", list[1].socksUsername)
    }
}
