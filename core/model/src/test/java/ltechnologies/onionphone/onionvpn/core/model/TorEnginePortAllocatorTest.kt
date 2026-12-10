package ltechnologies.onionphone.onionvpn.core.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TorEnginePortAllocatorTest {
    @Test
    fun littleT_allocatesDistinctSocksPorts() {
        val ports = TunnelPortAllocator.allocate(TorEngine.LITTLE_T)
        assertNotEquals(ports.torSocksPort, ports.torDnsCryptSocksPort)
        assertNotEquals(ports.torSocksPort, ports.torProbeSocksPort)
        assertNotEquals(ports.torDnsCryptSocksPort, ports.torProbeSocksPort)
        assertNotEquals(ports.torSocksPort, ports.torOpenVpnSocksPort)
        assertNotEquals(ports.torProbeSocksPort, ports.torOpenVpnSocksPort)
        assertNotEquals(ports.torSocksPort, ports.torDnsPort)
    }

    @Test
    fun arti_allocatesDistinctRoleSocksPorts() {
        // Distinct listen ports; ArtiSocksRoleMux relays DNSCrypt/probe → Arti SOCKS.
        val ports = TunnelPortAllocator.allocate(TorEngine.ARTI)
        assertNotEquals(ports.torSocksPort, ports.torDnsCryptSocksPort)
        assertNotEquals(ports.torSocksPort, ports.torProbeSocksPort)
        assertNotEquals(ports.torDnsCryptSocksPort, ports.torProbeSocksPort)
        assertNotEquals(ports.torSocksPort, ports.torOpenVpnSocksPort)
        assertNotEquals(ports.torProbeSocksPort, ports.torOpenVpnSocksPort)
        assertNotEquals(ports.torSocksPort, ports.torDnsPort)
        assertTrue(ports.dnsCryptListenPort > 0)
    }

    @Test
    fun allocationsAreDistinctInRangeAndDnsCryptPortReusable() {
        repeat(3) {
            val ports = TunnelPortAllocator.allocate(TorEngine.LITTLE_T)
            val all = listOf(
                ports.torSocksPort,
                ports.torDnsCryptSocksPort,
                ports.torProbeSocksPort,
                ports.torOpenVpnSocksPort,
                ports.torHttpTunnelPort,
                ports.torDnsPort,
                ports.dnsCryptListenPort,
            )
            assertEquals(all.toString(), all.size, all.distinct().size)
            assertTrue(all.all { it in 10240..65535 })
            // Advisory allocation: the DNSCrypt TCP+UDP port must be bindable
            // right after allocation (probe without reuseAddress).
            java.net.ServerSocket(ports.dnsCryptListenPort, 1, java.net.InetAddress.getByName("127.0.0.1"))
                .use { socket -> assertEquals(ports.dnsCryptListenPort, socket.localPort) }
            java.net.DatagramSocket(
                ports.dnsCryptListenPort,
                java.net.InetAddress.getByName("127.0.0.1"),
            ).use { socket -> assertEquals(ports.dnsCryptListenPort, socket.localPort) }
        }
    }

    @Test
    fun fromPreference_defaultsToLittleT() {
        assertEquals(TorEngine.LITTLE_T, TorEngine.fromPreference(null))
        assertEquals(TorEngine.LITTLE_T, TorEngine.fromPreference("nope"))
        assertEquals(TorEngine.ARTI, TorEngine.fromPreference("arti"))
        assertEquals(TorEngine.LITTLE_T, TorEngine.fromPreference("LITTLE_T"))
        // Former kotlin-tor prefs migrate to C Tor.
        assertEquals(TorEngine.LITTLE_T, TorEngine.fromPreference("KOTLIN_TOR"))
        assertEquals(TorEngine.LITTLE_T, TorEngine.fromPreference("kotlin_tor"))
    }

    @Test
    fun capabilities_differByEngine() {
        val c = TorEngine.LITTLE_T.capabilities
        val a = TorEngine.ARTI.capabilities
        assertTrue(c.classicControlPlane && c.torrcConfig && c.multiSocksSessionGroups)
        assertFalse(a.classicControlPlane)
        assertFalse(a.torrcConfig)
        assertTrue(a.synthesizeOnionAutomap)
        assertTrue(a.newIdentity)
        assertTrue(a.circuitInspection)
        assertTrue(a.conjureBridges)
        assertFalse(a.nodePrefs)
        assertTrue(a.exitCountryPrefs)
        assertTrue(a.liveCircuitTiming)
        assertTrue(a.bridgesAtStart)
        assertTrue(a.socksAuthIsolation)
        assertTrue(a.multiSocksSessionGroups) // app-layer role relays
        assertTrue(a.dormantSignals) // TorClient::set_dormant via Ext JNI when patched
        assertTrue(c.nodePrefs)
        assertTrue(c.exitCountryPrefs)
        assertTrue(c.liveCircuitTiming)
        assertTrue(c.bridgesAtStart)
        assertTrue(c.socksAuthIsolation)
        assertTrue(c.dormantSignals)
    }
}
