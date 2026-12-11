package ltechnologies.onionphone.onionvpn.core.validation.path

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Audit ADR-1: classification is strict-literal + integer ranges only —
 * no InetAddress.getByName (clearnet DNS fallback on attacker strings),
 * exact 100.64.0.0/10 CGNAT (not all of 100/8), fail-closed on garbage.
 */
class ExitIpValidatorPrivateTest {
    private fun priv(ip: String) = assertTrue("$ip must be private/local", ExitIpValidator.isPrivateOrLocal(ip))
    private fun pub(ip: String) = assertFalse("$ip must be public", ExitIpValidator.isPrivateOrLocal(ip))

    @Test
    fun malformedV4FailsClosed() {
        priv("999.1.1.1") // permissive regex used to accept, getByName then threw -> fail-open false
        priv("010.0.0.1") // leading zero: strict parser rejects (octal ambiguity)
        priv("256.0.0.1")
        priv("1.2.3")
        priv("1.2.3.4.5")
        priv("example.com") // not a literal: classified without any DNS lookup
        priv("")
    }

    @Test
    fun cgnatIsExactSlash10NotAllOf100() {
        priv("100.64.0.1")
        priv("100.127.255.255")
        pub("100.128.0.1") // public! old startsWith("100.") misclassified the whole /8
        pub("100.63.0.1")
        pub("100.200.0.1")
    }

    @Test
    fun rfc1918LoopbackLinkLocal() {
        priv("10.0.0.5")
        priv("10.8.0.2")
        priv("172.16.0.1")
        priv("172.31.255.255")
        pub("172.32.0.1")
        pub("172.15.0.1")
        priv("192.168.1.1")
        priv("127.0.0.1")
        priv("127.53.0.9")
        priv("169.254.1.1")
        priv("0.0.0.0")
        pub("8.8.8.8")
        pub("1.2.3.4")
    }

    @Test
    fun ipv6RangesByBytesNotText() {
        priv("::1")
        priv("::")
        priv("fe80::1")
        priv("febf::1") // fe80::/10 upper edge
        pub("fec0::1") // outside /10; old textual fe80: check also said public
        priv("fd00::1") // ULA
        priv("fc00::1") // ULA
        priv("fd00:8:8:8::2") // VPN TUN ULA
        pub("2606:4700:4700::1111") // global
        pub("2001:4860:4860::8888")
    }

    @Test
    fun ipv4MappedClassifiedByEmbeddedV4() {
        priv("::ffff:127.0.0.1")
        priv("::ffff:10.0.0.1")
        priv("::ffff:100.64.0.1")
        pub("::ffff:8.8.8.8")
        pub("::ffff:100.128.0.1")
    }
}
