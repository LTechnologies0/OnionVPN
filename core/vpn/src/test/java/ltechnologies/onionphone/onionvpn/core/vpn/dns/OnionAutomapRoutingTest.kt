package ltechnologies.onionphone.onionvpn.core.vpn.dns

import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OnionAutomapRoutingTest {
    private val ddgOnion = TunnelEndpoints.WELL_KNOWN_ONION_DDG

    @Test
    fun automapVirtualPool_matchesTorVirtualAddrNetworkSlash10() {
        assertTrue(TunnelEndpoints.isAutomapVirtualIpv4("10.192.0.1"))
        assertTrue(TunnelEndpoints.isAutomapVirtualIpv4("10.255.255.255"))
        assertTrue(TunnelEndpoints.isAutomapVirtualIpv4("10.200.1.2"))
        assertFalse(TunnelEndpoints.isAutomapVirtualIpv4("10.191.255.255"))
        assertFalse(TunnelEndpoints.isAutomapVirtualIpv4("10.8.0.2"))
        assertFalse(TunnelEndpoints.isAutomapVirtualIpv4("100.64.0.1"))
        assertFalse(TunnelEndpoints.isAutomapVirtualIpv4("not-an-ip"))
    }

    @Test
    fun realOnion_routesToAutomap_fakeOnionRejectedByValidator() {
        assertTrue(TunnelEndpoints.isValidOnionHostname(ddgOnion))
        assertTrue(TunnelEndpoints.isOnionLikeHostname(ddgOnion))
        assertTrue(TunnelEndpoints.isOnionLikeHostname("$ddgOnion."))
        assertFalse(TunnelEndpoints.isValidOnionHostname("example.onion"))
        assertFalse(TunnelEndpoints.isValidOnionHostname("adb.onion"))
        assertFalse(TunnelEndpoints.isOnionLikeHostname("example.com"))
        assertFalse(TunnelEndpoints.isOnionLikeHostname("onion.com"))
        assertFalse(TunnelEndpoints.isOnionLikeHostname(""))
    }

    @Test
    fun hostnameCache_mapsAutomapIpToRealOnionForSocks5a() {
        DnsHostnameCache.clear()
        DnsHostnameCache.put("10.192.0.42", ddgOnion)
        val cached = DnsHostnameCache.lookup("10.192.0.42")!!
        assertTrue(TunnelEndpoints.isValidOnionHostname(cached))
        assertTrue(TunnelEndpoints.isOnionLikeHostname(cached))
        DnsHostnameCache.clear()
    }

    @Test
    fun artiAutomapAllocator_stableVirtualIpForRealOnion() {
        OnionAutomapAllocator.clear()
        DnsHostnameCache.clear()
        val a = OnionAutomapAllocator.ipv4ForHostname(ddgOnion)
        val b = OnionAutomapAllocator.ipv4ForHostname(ddgOnion)
        assertEquals(a, b)
        assertTrue(TunnelEndpoints.isAutomapVirtualIpv4(a!!))
        assertEquals(ddgOnion, DnsHostnameCache.lookup(a))

        val qname = encodeDnsName(ddgOnion)
        val dns = byteArrayOf(
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ) + qname + byteArrayOf(0x00, 0x01, 0x00, 0x01)
        val resp = DnsOnionAutomapReply.buildAResponse(dns, 0, dns.size, a)
        assertTrue(resp != null && resp!!.size > dns.size)
        val parsed = DnsPacketParser.parse(resp!!, 0, resp.size)
        assertTrue(parsed != null && parsed!!.aRecords.contains(a))
        OnionAutomapAllocator.clear()
        DnsHostnameCache.clear()
    }

    /** Audit ADR-5: lenient spellings rejected; canonical still builds. */
    @Test
    fun automapReply_rejectsNonStrictIpv4Spellings() {
        val qname = encodeDnsName(ddgOnion)
        val dns = byteArrayOf(
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ) + qname + byteArrayOf(0x00, 0x01, 0x00, 0x01)
        // Valid canonical address still builds a response.
        assertTrue(DnsOnionAutomapReply.buildAResponse(dns, 0, dns.size, "10.192.0.7") != null)
        val rejected = listOf(
            "010.0.0.1", // leading zero (octal ambiguity)
            "1.2.3.4.5", // five labels
            "1.2.3.+4", // signed label (toIntOrNull accepted)
            "1.2.3.-4",
            "999.1.1.1",
            "1.2.3",
            "1..2.3",
            "",
        )
        for (bad in rejected) {
            assertTrue(
                "must reject '$bad'",
                DnsOnionAutomapReply.buildAResponse(dns, 0, dns.size, bad) == null,
            )
        }
    }

    @Test
    fun onionmasqAutomapDivert_requiresHostnameRewriteNotRawIp() {
        // onionmasq smoltcp cannot CONNECT to synth Automap IPs — SOCKS5A must
        // carry the real .onion (SocksUidBridge.rewriteAutomapHost path).
        OnionAutomapAllocator.clear()
        DnsHostnameCache.clear()
        val virt = OnionAutomapAllocator.ipv4ForHostname(ddgOnion)
        assertTrue(TunnelEndpoints.isAutomapVirtual(virt!!))
        assertFalse(TunnelEndpoints.isOnionLikeHostname(virt))
        assertEquals(ddgOnion, DnsHostnameCache.lookup(virt))
        assertTrue(TunnelEndpoints.isOnionLikeHostname(DnsHostnameCache.lookup(virt)!!))
        OnionAutomapAllocator.clear()
        DnsHostnameCache.clear()
    }

    @Test
    fun allocatorRefusesBeyondCapWithoutWrapping() {
        OnionAutomapAllocator.clear()
        DnsHostnameCache.clear()
        val saved = OnionAutomapAllocator.maxAllocations
        OnionAutomapAllocator.maxAllocations = 4
        try {
            val ips = (1..4).map { OnionAutomapAllocator.ipv4ForHostname("h$it.onion") }
            assertTrue(ips.all { it != null })
            assertEquals(4, ips.distinct().size)
            // Beyond cap: refused (null), never a wrapped alias of a live IP.
            assertNull(OnionAutomapAllocator.ipv4ForHostname("overflow.onion"))
            // Existing allocations stay stable.
            assertEquals(ips[0], OnionAutomapAllocator.ipv4ForHostname("h1.onion"))
            assertEquals("h1.onion", DnsHostnameCache.lookup(ips[0]!!))
        } finally {
            OnionAutomapAllocator.maxAllocations = saved
            OnionAutomapAllocator.clear()
            DnsHostnameCache.clear()
        }
    }

    @Test
    fun hostnameCacheRefusesNewAutomapBeyondCap() {
        DnsHostnameCache.clear()
        val saved = DnsHostnameCache.maxAutomapEntries
        DnsHostnameCache.maxAutomapEntries = 2
        try {
            DnsHostnameCache.put("10.192.0.1", "a.onion")
            DnsHostnameCache.put("10.192.0.2", "b.onion")
            DnsHostnameCache.put("10.192.0.3", "c.onion")
            assertNotNull(DnsHostnameCache.lookup("10.192.0.1"))
            assertNotNull(DnsHostnameCache.lookup("10.192.0.2"))
            assertNull(DnsHostnameCache.lookup("10.192.0.3"))
            // Updating an existing Automap mapping is still allowed.
            DnsHostnameCache.put("10.192.0.1", "a2.onion")
            assertEquals("a2.onion", DnsHostnameCache.lookup("10.192.0.1"))
            // Non-Automap learning is unaffected by the Automap cap.
            DnsHostnameCache.put("93.184.216.34", "example.com")
            assertEquals("example.com", DnsHostnameCache.lookup("93.184.216.34"))
        } finally {
            DnsHostnameCache.maxAutomapEntries = saved
            DnsHostnameCache.clear()
        }
    }

    private fun encodeDnsName(hostname: String): ByteArray {
        val labels = hostname.trimEnd('.').lowercase().split('.')
        val out = ArrayList<Byte>()
        for (label in labels) {
            require(label.length in 1..63)
            out.add(label.length.toByte())
            for (c in label) out.add(c.code.toByte())
        }
        out.add(0)
        return out.toByteArray()
    }
}
