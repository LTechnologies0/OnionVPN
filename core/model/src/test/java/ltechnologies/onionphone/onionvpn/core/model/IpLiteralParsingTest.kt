package ltechnologies.onionphone.onionvpn.core.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Data-plane LOW: strict IP literal parsing — no empty labels, no leading
 * zeros, no resolver fallback for colon strings on untrusted input.
 */
class IpLiteralParsingTest {

    @Test
    fun parseIpv4AcceptsCanonicalQuad() {
        assertEquals(0, TunnelEndpoints.parseIpv4Literal("0.0.0.0"))
        assertNotNull(TunnelEndpoints.parseIpv4Literal("255.255.255.255"))
        assertEquals(
            (93 shl 24) or (184 shl 16) or (216 shl 8) or 34,
            TunnelEndpoints.parseIpv4Literal("93.184.216.34"),
        )
        assertNotNull(TunnelEndpoints.parseIpv4Literal("10.192.0.42"))
    }

    @Test
    fun parseIpv4RejectsMalformedLabels() {
        for (bad in listOf(
            "1..2.3",        // empty label (previously accepted as 0)
            ".1.2.3",        // leading dot
            "1.2.3.",        // trailing dot (previously accepted as .0)
            "1.2.3.04",      // leading zero (octal ambiguity)
            "01.2.3.4",
            "0001.2.3.4",    // 4-digit label
            "256.1.1.1",     // range
            "999999999999.1.1.1", // long digit run
            "1.2.3.4.5",     // too many labels
            "1.2.3",         // too few
            "a.b.c.d",
            "1.2.3.-4",
            "1.2.3.4 ",
            "",
        )) {
            assertNull("must reject <$bad>", TunnelEndpoints.parseIpv4Literal(bad))
        }
    }

    @Test
    fun ipv6LiteralAcceptsNumericForms() {
        for (good in listOf(
            "::",
            "::1",
            "2001:db8::1",
            "fd12:4e4b:6f6e::1",
            "1:2:3:4:5:6:7:8",
            "::ffff:1.2.3.4",
            "0:0:0:0:0:0:1.2.3.4",
            "fe80::202:b3ff:fe1e:8329",
            "1:2:3:4:5:6:7::",
        )) {
            assertTrue("must accept <$good>", TorNetPolicy.isValidIpv6Literal(good))
            assertNotNull(TunnelEndpoints.parseIpv6LiteralBytes(good))
        }
    }

    @Test
    fun ipv6LiteralRejectsNonNumericWithoutResolving() {
        for (bad in listOf(
            "example.com:80",        // hostname:port — getByName would DNS-query this
            "1:2:3",                 // too few groups
            "1:2:3:4:5:6:7:8:9",     // too many
            "1::2::3",               // double compression
            ":1:2:3:4:5:6:7",        // leading single colon
            "1:2:3:4:5:6:7:",        // trailing single colon
            "gggg::1",               // non-hex
            "12345::1",              // 5-hex-digit group
            "1.2.3.4::5",            // embedded v4 not at end
            "1:2:3:4:5:6:7:8::",     // compression over full address
            "fd12:4e4b:6f6e::1%eth0", // zone id rejected (SOCKS path strips it earlier)
            "1:2:3:4:5:6:7:8 ",      // trailing space
            ":::",
            "",
            "93.184.216.34",         // no colon — v4, not v6
        )) {
            assertFalse("must reject <$bad>", TorNetPolicy.isValidIpv6Literal(bad))
        }
    }

    @Test
    fun ipv6BytesAreNetworkOrder() {
        val bytes = TunnelEndpoints.parseIpv6LiteralBytes("2001:db8::1")!!
        assertEquals(16, bytes.size)
        assertEquals(0x20, bytes[0].toInt() and 0xff)
        assertEquals(0x01, bytes[1].toInt() and 0xff)
        assertEquals(0x0d, bytes[2].toInt() and 0xff)
        assertEquals(0xb8, bytes[3].toInt() and 0xff)
        assertEquals(1, bytes[15].toInt() and 0xff)
        val mapped = TunnelEndpoints.parseIpv6LiteralBytes("::ffff:1.2.3.4")!!
        assertEquals(0xff, mapped[10].toInt() and 0xff)
        assertEquals(1, mapped[12].toInt() and 0xff)
        assertEquals(4, mapped[15].toInt() and 0xff)
    }
}
