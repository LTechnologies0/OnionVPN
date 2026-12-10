package ltechnologies.onionphone.onionvpn.core.vpn.forwarder

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class SocksAuthInjectingRelayTest {
    @Test
    fun acceptNoAuthConnect_parsesIpv4Connect() {
        val greetingAndConnect = byteArrayOf(
            0x05, 0x01, 0x00,
            0x05, 0x01, 0x00, 0x01,
            203.toByte(), 0x00, 113.toByte(), 0x0A,
            0x01, 0xBB.toByte(), // 443
        )
        val input = DataInputStream(ByteArrayInputStream(greetingAndConnect))
        val replyBuf = ByteArrayOutputStream()
        val output = DataOutputStream(replyBuf)

        val dest = SocksAuthInjectingRelay.acceptNoAuthConnect(input, output)

        assertEquals("203.0.113.10", dest.host)
        assertEquals(443, dest.port)
        assertTrue(replyBuf.toByteArray().contentEquals(byteArrayOf(0x05, 0x00)))
    }

    @Test
    fun acceptNoAuthConnect_parsesDomainConnect() {
        val host = "vpn.example.com"
        val hostBytes = host.toByteArray(Charsets.UTF_8)
        val buf = ByteArrayOutputStream()
        buf.write(byteArrayOf(0x05, 0x02, 0x00, 0x02)) // offers NO AUTH + USER/PASS → prefer NO AUTH
        buf.write(byteArrayOf(0x05, 0x01, 0x00, 0x03, hostBytes.size.toByte()))
        buf.write(hostBytes)
        buf.write(byteArrayOf(0x04, 0x73)) // port 1139
        val input = DataInputStream(ByteArrayInputStream(buf.toByteArray()))
        val replyBuf = ByteArrayOutputStream()

        val dest = SocksAuthInjectingRelay.acceptNoAuthConnect(
            input,
            DataOutputStream(replyBuf),
        )

        assertEquals(host, dest.host)
        assertEquals(1139, dest.port)
        assertTrue(replyBuf.toByteArray().contentEquals(byteArrayOf(0x05, 0x00)))
    }

    @Test
    fun negotiateMethod_selectsUserPassWhenOnlyOffered() {
        val input = DataInputStream(
            ByteArrayInputStream(byteArrayOf(0x05, 0x01, 0x02)),
        )
        val replyBuf = ByteArrayOutputStream()
        val method = SocksAuthInjectingRelay.negotiateMethod(
            input,
            DataOutputStream(replyBuf),
        )
        assertEquals(SocksAuthInjectingRelay.Method.USER_PASS, method)
        assertTrue(replyBuf.toByteArray().contentEquals(byteArrayOf(0x05, 0x02)))
    }

    @Test
    fun acceptUsernamePassword_acceptsOpenVpnTokens() {
        val user = TunnelEndpoints.SOCKS_OPENVPN_USER.toByteArray()
        val pass = TunnelEndpoints.SOCKS_OPENVPN_PASS.toByteArray()
        val buf = ByteArrayOutputStream()
        buf.write(0x01)
        buf.write(user.size)
        buf.write(user)
        buf.write(pass.size)
        buf.write(pass)
        val replyBuf = ByteArrayOutputStream()
        SocksAuthInjectingRelay.acceptUsernamePassword(
            DataInputStream(ByteArrayInputStream(buf.toByteArray())),
            DataOutputStream(replyBuf),
        )
        assertTrue(replyBuf.toByteArray().contentEquals(byteArrayOf(0x01, 0x00)))
    }

    /** Data-plane LOW: private/non-routable literals are refused pre-CONNECT. */
    @Test
    fun blackholedLiteralDestination_truthTable() {
        for (host in listOf(
            "192.168.1.1", "10.0.0.5", "172.16.0.9", "127.0.0.1", "100.64.0.1",
            "169.254.1.1", "203.0.113.10", "0.0.0.0", "::ffff:192.168.0.1",
            "::", "::1", "fe80::1", "ff02::1", "fd00:8:8:8::2", "2001:db8::1",
        )) {
            assertTrue(
                "must blackhole <$host>",
                SocksAuthInjectingRelay.isBlackholedLiteralDestination(host),
            )
        }
        for (host in listOf(
            "93.184.216.34", "vpn.example.com", "10.192.0.5",
            "::ffff:93.184.216.34", "2001:4860:4860::8888", "fd12:4e4b:6f6e::1",
        )) {
            assertFalse(
                "must allow <$host>",
                SocksAuthInjectingRelay.isBlackholedLiteralDestination(host),
            )
        }
    }

    /** Data-plane LOW (OPSEC): the reject message must not echo the destination. */
    @Test
    fun invalidDestinationMessageOmitsHost() {
        val host = "bad host.example".toByteArray(Charsets.UTF_8)
        val buf = ByteArrayOutputStream()
        buf.write(byteArrayOf(0x05, 0x01, 0x00, 0x03, host.size.toByte()))
        buf.write(host)
        buf.write(byteArrayOf(0x01, 0xBB.toByte())) // port 443
        val input = DataInputStream(ByteArrayInputStream(buf.toByteArray()))
        try {
            SocksAuthInjectingRelay.readConnectRequest(input)
            fail("expected RequestRejected")
        } catch (rejected: SocksAuthInjectingRelay.RequestRejected) {
            assertEquals(0x02, rejected.rep)
            assertFalse(rejected.message.orEmpty().contains("bad host"))
        }
    }

    @Test
    fun negotiateMethod_rejectsWhenNeitherOffered() {
        val input = DataInputStream(
            ByteArrayInputStream(byteArrayOf(0x05, 0x01, 0x01)), // GSSAPI only
        )
        val replyBuf = ByteArrayOutputStream()
        try {
            SocksAuthInjectingRelay.negotiateMethod(input, DataOutputStream(replyBuf))
            fail("expected IOException")
        } catch (_: IOException) {
            assertTrue(
                replyBuf.toByteArray().contentEquals(
                    byteArrayOf(0x05, 0xFF.toByte()),
                ),
            )
        }
    }
}
