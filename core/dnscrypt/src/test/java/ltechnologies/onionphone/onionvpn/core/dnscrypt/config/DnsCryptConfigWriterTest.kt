package ltechnologies.onionphone.onionvpn.core.dnscrypt.config

import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import ltechnologies.onionphone.onionvpn.core.model.TunnelPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class DnsCryptConfigWriterTest {
    @Test
    fun forcesUpstreamThroughTorAndBootstrapThroughDnsPort() {
        val config = DnsCryptConfigWriter.write(configDirectory = "/tmp")

        val proxy =
            "socks5://${TunnelEndpoints.SOCKS_DNSCRYPT_USER}:${TunnelEndpoints.socksDnsCryptPass()}" +
                "@${TunnelEndpoints.LOOPBACK}:${TunnelEndpoints.TOR_SOCKS_PORT}"
        assertTrue(config.contains("proxy = '$proxy'"))
        assertTrue(
            config.contains(
                "bootstrap_resolvers = ['${TunnelEndpoints.LOOPBACK}:${TunnelEndpoints.TOR_DNS_PORT}']",
            ),
        )
        assertTrue(config.contains("netprobe_address = '${TunnelEndpoints.LOOPBACK}:${TunnelEndpoints.TOR_DNS_PORT}'"))
        assertTrue(config.contains("ignore_system_dns = true"))
        assertTrue(config.contains("force_tcp = true"))
        assertTrue(config.contains("http3 = false"))
        assertTrue(config.contains("http3_probe = false"))
        assertTrue(config.contains("dnscrypt_servers = true"))
        assertTrue(config.contains("doh_servers = false"))
        assertTrue(config.contains("odoh_servers = false"))
        assertTrue(config.contains("timeout = 120000"))
        assertTrue(config.contains("timeout_load_reduction = 0.0"))
        assertTrue(config.contains("lb_strategy = 'p2'"))
        assertTrue(config.contains("lb_estimator = false"))
        assertTrue(config.contains("keepalive = 60"))
        assertTrue(config.contains("dnscrypt_ephemeral_keys = true"))
        assertTrue(config.contains("tls_disable_session_tickets = true"))
        assertTrue(config.contains("block_ipv6 = true"))
        assertTrue(config.contains("ipv6_servers = false"))
        assertTrue(config.contains("require_dnssec = true"))
        assertTrue(config.contains("[sources.'public-resolvers']"))
        // DoH-only defaults get classic DNSCrypt peers appended (cs-de/cs-nl; not AdGuard).
        assertTrue(config.contains("server_names = ['cloudflare', 'cs-de', 'cs-nl']"))
        assertFalse(config.contains("'adguard-dns'"))
        assertTrue(config.contains("[static.'cloudflare']"))
        assertTrue(config.contains("[static.'cs-de']"))
    }

    @Test
    fun knownServerStampsAreDistinct() {
        assertTrue(DnsCryptPublicResolvers.knownServers.size > 100)
        assertTrue(DnsCryptConfigWriter.stampFor("cloudflare") != DnsCryptConfigWriter.stampFor("adguard-dns"))
        assertTrue(
            DnsCryptConfigWriter.stampFor("quad9-dnscrypt-ip4-nofilter-pri") !=
                DnsCryptConfigWriter.stampFor("adguard-dns"),
        )
        assertTrue(DnsCryptConfigWriter.stampFor("cloudflare").startsWith("sdns://"))
        assertEquals("adguard-dns", DnsCryptPublicResolvers.resolveName("adguard"))
        assertEquals("quad9-dnscrypt-ip4-nofilter-pri", DnsCryptPublicResolvers.resolveName("quad9"))
    }

    @Test
    fun autoModeOmitsServerNamesAndStaticStamp() {
        val config = DnsCryptConfigWriter.write(
            configDirectory = "/tmp",
            serverName = DnsCryptPublicResolvers.AUTO,
        )
        assertFalse(config.contains("server_names ="))
        assertFalse(config.contains("[static]"))
        assertTrue(config.contains("[sources.'public-resolvers']"))
    }

    @Test
    fun multiServerNames_emitsStaticBlocks() {
        val config = DnsCryptConfigWriter.write(
            configDirectory = "/tmp",
            serverName = "cloudflare,adguard-dns",
        )
        assertTrue(config.contains("server_names = ['cloudflare', 'adguard-dns']"))
        assertTrue(config.contains("[static.'cloudflare']"))
        assertTrue(config.contains("[static.'adguard-dns']"))
    }

    // Audit DNSCrypt #2 (HIGH): require_* must be enforced for named mode.

    @Test
    fun stampProps_decodesInformalPropertyBits() {
        // adguard-dns: DNSSEC+NoLog, filtering (props 3).
        assertEquals(3L, DnsCryptConfigWriter.stampProps(DnsCryptConfigWriter.stampFor("adguard-dns")))
        // adguard-dns-unfiltered: DNSSEC+NoLog+NoFilter (props 7).
        assertEquals(
            7L,
            DnsCryptConfigWriter.stampProps(DnsCryptConfigWriter.stampFor("adguard-dns-unfiltered")),
        )
        // cloudflare (DoH stamp): props 7.
        assertEquals(7L, DnsCryptConfigWriter.stampProps(DnsCryptConfigWriter.stampFor("cloudflare")))
        assertNull(DnsCryptConfigWriter.stampProps("not-a-stamp"))
        assertNull(DnsCryptConfigWriter.stampProps("sdns://AQ"))
    }

    @Test
    fun namedMode_dropsResolversViolatingRequireFilters() {
        val config = DnsCryptConfigWriter.write(
            configDirectory = "/tmp",
            serverName = "adguard-dns,cloudflare",
            preferences = TunnelPreferences(dnsCryptRequireNoFilter = true),
        )
        assertFalse(config.contains("[static.'adguard-dns']"))
        assertTrue(config.contains("[static.'cloudflare']"))
        assertTrue(config.contains("server_names = ['cloudflare']"))
    }

    @Test
    fun namedMode_filteringResolverKeptWhenNoFilterNotRequired() {
        val config = DnsCryptConfigWriter.write(
            configDirectory = "/tmp",
            serverName = "adguard-dns",
            preferences = TunnelPreferences(
                dnsCryptRequireNoLog = true,
                dnsCryptRequireDnssec = true,
                dnsCryptRequireNoFilter = false,
            ),
        )
        assertTrue(config.contains("server_names = ['adguard-dns']"))
        assertTrue(config.contains("[static.'adguard-dns']"))
    }

    @Test
    fun namedMode_allViolating_failsClosed() {
        try {
            DnsCryptConfigWriter.write(
                configDirectory = "/tmp",
                serverName = "adguard-dns",
                preferences = TunnelPreferences(dnsCryptRequireNoFilter = true),
            )
            fail("expected fail-closed refusal when no named resolver satisfies require_*")
        } catch (error: IllegalArgumentException) {
            assertTrue(error.message.orEmpty().contains("refusing to start"))
            assertTrue(error.message.orEmpty().contains("adguard-dns"))
        }
    }

    @Test
    fun namedMode_hardenedPresetSelectionStillStarts() {
        // Settings "hardened profile": adguard-dns + NoLog/DNSSEC, NoFilter off.
        val config = DnsCryptConfigWriter.write(
            configDirectory = "/tmp",
            serverName = "adguard-dns",
            preferences = TunnelPreferences(
                dnsCryptRequireNoLog = true,
                dnsCryptRequireDnssec = true,
                dnsCryptRequireNoFilter = false,
                dnsCryptServerName = "adguard-dns",
            ),
        )
        assertTrue(config.contains("server_names = ['adguard-dns']"))
    }

    @Test
    fun autoMode_requireFiltersStillOmitServerNames() {
        val config = DnsCryptConfigWriter.write(
            configDirectory = "/tmp",
            serverName = DnsCryptPublicResolvers.AUTO,
            preferences = TunnelPreferences(dnsCryptRequireNoFilter = true),
        )
        assertFalse(config.contains("server_names ="))
        assertTrue(config.contains("require_nofilter = true"))
    }

    @Test
    fun onionmasqSidecarSocksPort_appearsInProxyLine() {
        val sidecar = 19050
        val config = DnsCryptConfigWriter.write(
            configDirectory = "/tmp",
            torSocksPort = sidecar,
            torDnsPort = 19053,
        )
        val proxy =
            "socks5://${TunnelEndpoints.SOCKS_DNSCRYPT_USER}:${TunnelEndpoints.socksDnsCryptPass()}" +
                "@${TunnelEndpoints.LOOPBACK}:$sidecar"
        assertTrue(config.contains("proxy = '$proxy'"))
        assertTrue(config.contains("bootstrap_resolvers = ['${TunnelEndpoints.LOOPBACK}:19053']"))
        assertTrue(config.contains("force_tcp = true"))
        assertTrue(config.contains("ignore_system_dns = true"))
    }
}
