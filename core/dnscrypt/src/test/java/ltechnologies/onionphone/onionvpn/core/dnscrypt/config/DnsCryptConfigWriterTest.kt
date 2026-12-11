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

    // Audit DNSCrypt #3: TOML fragment editor (validated, merged top-level).

    @Test
    fun fragment_mergedBeforeBlockedNamesSection() {
        val fragment = "# mine\nreject_ttl = 600\n\n[broken_implementations]\nfragments_blocked = ['cisco']\n"
        val config = DnsCryptConfigWriter.write(
            configDirectory = "/tmp",
            preferences = TunnelPreferences(dnsCryptTomlUserFragment = fragment),
        )
        assertTrue(config.contains("reject_ttl = 600"))
        assertTrue(config.contains("[broken_implementations]"))
        assertTrue(config.contains("fragments_blocked = ['cisco']"))
        // Top-level insertion: fragment precedes [blocked_names] so its
        // bare keys stay in the top-level table (not inside [static]).
        assertTrue(
            config.indexOf("reject_ttl = 600") < config.indexOf("[blocked_names]"),
        )
        assertTrue(
            config.indexOf("[broken_implementations]") < config.indexOf("[blocked_names]"),
        )
    }

    @Test
    fun fragment_blankLeavesNoMarker() {
        val config = DnsCryptConfigWriter.write(configDirectory = "/tmp")
        assertFalse(config.contains("validated user fragment"))
        assertEquals("", DnsCryptConfigWriter.validateUserFragment("  \n "))
    }

    @Test
    fun fragment_allowlistedKeysAccepted() {
        val canonical = DnsCryptConfigWriter.validateUserFragment(
            """
            cert_refresh_concurrency = 4
            cert_ignore_timestamp = true
            cache_neg_ttl = 60
            disabled_server_names = ['cisco', 'google']
            log_level = 2
            blocked_query_response = 'hinfo'
            """.trimIndent(),
        )
        assertTrue(canonical.contains("disabled_server_names = ['cisco', 'google']"))
        assertTrue(canonical.contains("log_level = 2"))
    }

    @Test
    fun fragment_deniedKeysRejected() {
        val denied = listOf(
            "proxy = 'socks5://x'",
            "listen_addresses = ['127.0.0.1:53']",
            "timeout = 5000",
            "force_tcp = false",
            "ignore_system_dns = false",
            "server_names = ['cloudflare']",
            "edns_client_subnet = ['1.2.3.0/24']",
            "fallback_resolvers = ['8.8.8.8:53']",
            "http_proxy = 'http://127.0.0.1:8080'",
            "log_file = '/tmp/x.log'",
            "netprobe_address = '9.9.9.9:53'",
            "bootstrap_resolvers = ['9.9.9.9:53']",
            "cache = false",
            "block_unqualified = false", // writer emits true (audit #10); dup would be TOML-fatal
            "block_undelegated = false",
        )
        for (line in denied) {
            try {
                DnsCryptConfigWriter.validateUserFragment(line)
                fail("expected rejection for: $line")
            } catch (error: IllegalArgumentException) {
                // expected
            }
        }
    }

    @Test
    fun fragment_deniedSectionsRejected() {
        val denied = listOf(
            "[monitoring_ui]\nenabled = true",
            "[local_doh]\npath = '/dns-query'",
            "[blocked_names]\nblocked_names_file = 'x'",
            "[anonymized_dns]\nskip_incompatible = false",
            "[sources]\n",
            "[static]\n",
            "[query_log]\nfile = 'x'",
        )
        for (fragment in denied) {
            try {
                DnsCryptConfigWriter.validateUserFragment(fragment)
                fail("expected rejection for section fragment: ${fragment.lineSequence().first()}")
            } catch (error: IllegalArgumentException) {
                // expected
            }
        }
    }

    @Test
    fun fragment_malformedDuplicatesAndBadValuesRejected() {
        val bad = listOf(
            "reject_ttl = 600\nreject_ttl = 700", // duplicate key (TOML-fatal)
            "[broken_implementations]\nfragments_blocked = ['a']\n[broken_implementations]\nfragments_blocked = ['b']",
            "log_level = 9", // out of range
            "reject_ttl = -1",
            "cert_ignore_timestamp = yes",
            "disabled_server_names = [unquoted]",
            "blocked_query_response = 'a' # trailing comment",
            "reject_ttl = { x = 1 }",
            "unknown_key = 1",
            "[broken_implementations]\nnot_a_key = ['a']",
            "this is not toml",
        )
        for (fragment in bad) {
            try {
                DnsCryptConfigWriter.validateUserFragment(fragment)
                fail("expected rejection for: ${fragment.replace("\n", " | ")}")
            } catch (error: IllegalArgumentException) {
                // expected
            }
        }
    }

    @Test
    fun fragmentInvalidAtWriteTimeFailsClosed() {
        try {
            DnsCryptConfigWriter.write(
                configDirectory = "/tmp",
                preferences = TunnelPreferences(dnsCryptTomlUserFragment = "ignore_system_dns = false"),
            )
            fail("expected write-time fragment validation to throw")
        } catch (error: IllegalArgumentException) {
            assertTrue(error.message.orEmpty().contains("ignore_system_dns"))
        }
    }

    // Audit DNSCrypt #8: stamp preference (AQ over DoH; statics bypass filter).

    @Test
    fun pickStamp_prefersDnsCryptProtocolOverDoH() {
        val doh = DnsCryptConfigWriter.stampFor("cloudflare") // DoH-only catalog entry
        val aq = DnsCryptConfigWriter.stampFor("adguard-dns") // DNSCrypt-protocol
        assertTrue(DnsCryptPublicResolvers.isDnsCryptProtocolStamp(aq))
        assertFalse(DnsCryptPublicResolvers.isDnsCryptProtocolStamp(doh))
        assertEquals(aq, DnsCryptConfigWriter.pickStamp(listOf(doh, aq), preferences = null))
        assertEquals(aq, DnsCryptConfigWriter.pickStamp(listOf(aq, doh), preferences = null))
    }

    @Test
    fun pickStamp_satisfyingBeatsNonSatisfyingDnsCrypt() {
        val filteringAq = DnsCryptConfigWriter.stampFor("adguard-dns") // props 3
        val unfilteredAq = DnsCryptConfigWriter.stampFor("adguard-dns-unfiltered") // props 7
        val prefs = TunnelPreferences(dnsCryptRequireNoFilter = true)
        assertEquals(
            unfilteredAq,
            DnsCryptConfigWriter.pickStamp(listOf(filteringAq, unfilteredAq), preferences = prefs),
        )
        // Satisfying DoH (cloudflare props 7) beats non-satisfying AQ:
        // require_* compliance outranks protocol preference.
        val satisfyingDoh = DnsCryptConfigWriter.stampFor("cloudflare")
        assertEquals(
            satisfyingDoh,
            DnsCryptConfigWriter.pickStamp(listOf(filteringAq, satisfyingDoh), preferences = prefs),
        )
    }

    @Test
    fun pickStamp_emptyReturnsNull() {
        assertEquals(null, DnsCryptConfigWriter.pickStamp(emptyList(), preferences = null))
    }

    @Test
    fun dohOnlyPick_keptWithStaticDoHStampExplicitly() {
        // Default selection: cloudflare is DoH-only in the catalog. Its
        // static stamp is used despite doh_servers=false (upstream statics
        // bypass the source filter) — behavior is explicit (Timber warning
        // at write time), and AQ peers cs-de/cs-nl hedge the TLS-over-Tor
        // flakiness via ensureTorFriendlyServers.
        val config = DnsCryptConfigWriter.write(configDirectory = "/tmp")
        assertTrue(config.contains("doh_servers = false"))
        val cloudflareStatic = config.lineSequence()
            .zipWithNext()
            .firstOrNull { (a, _) -> a.contains("[static.'cloudflare']") }
            ?.second.orEmpty()
        assertTrue(cloudflareStatic.contains("stamp = 'sdns://Ag"))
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
