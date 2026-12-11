package ltechnologies.onionphone.onionvpn.core.dnscrypt.config

import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import ltechnologies.onionphone.onionvpn.core.model.TunnelPreferences
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.Parameterized

@RunWith(Parameterized::class)
class AntiLeakDnsCryptTest(private val requiredSubstring: String) {
    @Test
    fun configContainsRequiredAntiLeakKey() {
        val config = DnsCryptConfigWriter.write(
            configDirectory = "/tmp",
            preferences = TunnelPreferences(dnsCryptForceTcp = false), // must still force true
        )
        assertTrue(
            "Missing DNSCrypt anti-leak key: $requiredSubstring\n---\n$config",
            config.contains(requiredSubstring),
        )
    }

    companion object {
        @JvmStatic
        @Parameterized.Parameters(name = "{0}")
        fun keys(): List<Array<String>> = listOf(
            "force_tcp = true",
            "ignore_system_dns = true",
            "dnscrypt_ephemeral_keys = true",
            "tls_disable_session_tickets = true",
            "block_ipv6 = true",
            "block_unqualified = true",
            "block_undelegated = true",
            "ipv6_servers = false",
            "ipv4_servers = true",
            "proxy = 'socks5://${TunnelEndpoints.SOCKS_DNSCRYPT_USER}:${TunnelEndpoints.SOCKS_DNSCRYPT_PASS}",
            "bootstrap_resolvers = ['${TunnelEndpoints.LOOPBACK}:",
            "netprobe_address = '${TunnelEndpoints.LOOPBACK}:",
            "listen_addresses = ['${TunnelEndpoints.LOOPBACK}:",
            "[blocked_names]",
            "[sources.'public-resolvers']",
            "minisign_key",
            "cache = true",
            "timeout = 120000",
            "http3 = false",
            "lb_estimator = false",
            "lb_strategy = 'p2'",
            "timeout_load_reduction = 0.0",
            "odoh_servers = false",
            "doh_servers = false",
            "dnscrypt_servers = true",
        ).map { arrayOf(it) }
    }
}

@RunWith(Parameterized::class)
class AntiLeakDnsCryptBlockedNamesTest(private val host: String) {
    @Test
    fun blockedNamesIncludesHost() {
        val body = DnsCryptConfigWriter.blockedNamesFileContent()
        assertTrue("blocked_names missing $host", body.lineSequence().any { it.trim() == host })
    }

    companion object {
        @JvmStatic
        @Parameterized.Parameters(name = "{0}")
        fun hosts(): List<Array<String>> =
            DnsCryptConfigWriter.blockedNamesFileContent()
                .lineSequence()
                .map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
                .map { arrayOf(it) }
                .toList()
    }
}

class AntiLeakDnsCryptAppHostsNotBlockedTest {
    @Test
    fun googlePlayAndFcmHostsAreNotBlocked() {
        val body = DnsCryptConfigWriter.blockedNamesFileContent()
        val mustStayResolvable = listOf(
            "android.googleapis.com",
            "play.googleapis.com",
            "mtalk.google.com",
            "chat.signal.org",
            "api.twitter.com",
            "www.gstatic.com",
            "clients3.google.com",
        )
        for (host in mustStayResolvable) {
            assertFalse(
                "Must not block app-critical host: $host",
                body.lineSequence().any { it.trim() == host },
            )
        }
    }
}

class AntiLeakDnsCryptForceTcpOverrideTest {
    @Test
    fun forceTcpAlwaysTrueEvenWhenPrefFalse() {
        val config = DnsCryptConfigWriter.write(
            configDirectory = "/tmp",
            preferences = TunnelPreferences(dnsCryptForceTcp = false),
        )
        assertTrue(config.contains("force_tcp = true"))
        assertFalse(config.contains("force_tcp = false"))
    }
}

class AntiLeakDnsCryptAnonymizedTest {
    @Test
    fun anonymizedOffOmitsRelaysAndAnonymizedDnsBlock() {
        val config = DnsCryptConfigWriter.write(
            configDirectory = "/tmp",
            preferences = TunnelPreferences(dnsCryptAnonymized = false),
        )
        assertFalse(config.contains("[anonymized_dns]"))
        assertFalse(config.contains("[sources.'relays']"))
    }

    @Test
    fun anonymizedOnEmitsRelaysSourceAndAnonymizedDnsRoutes() {
        // Audit DNSCrypt #11: anonymized mode requires relay-compatible
        // selections (dnscry.pt-* here); the default cloudflare selection
        // now fails fast (see below) instead of falling back silently.
        val config = DnsCryptConfigWriter.write(
            configDirectory = "/tmp",
            serverName = "dnscry.pt-adelaide-ipv4",
            preferences = TunnelPreferences(dnsCryptAnonymized = true),
        )
        assertTrue(config.contains("[anonymized_dns]"))
        assertTrue(config.contains("skip_incompatible = true"))
        assertTrue(config.contains("direct_cert_fallback = false"))
        assertTrue(config.contains("[sources.'relays']"))
        assertTrue(config.contains("server_name='*'"))
        assertTrue(config.contains("via=['*']"))
    }

    @Test
    fun anonymizedOnIncompatibleSelection_failsFast() {
        // adguard-dns documents "incompatible with anonymization"; the
        // default cloudflare+cs-* selection has no relay-compatible server
        // either. Both must refuse at write time, not fall back silently.
        for (selection in listOf("adguard-dns", "cloudflare")) {
            try {
                DnsCryptConfigWriter.write(
                    configDirectory = "/tmp",
                    serverName = selection,
                    preferences = TunnelPreferences(dnsCryptAnonymized = true),
                )
                org.junit.Assert.fail("expected anonymized fail-fast for $selection")
            } catch (error: IllegalArgumentException) {
                assertTrue(error.message.orEmpty().contains("relay-compatible"))
            }
        }
    }

    @Test
    fun anonymizedAuto_passesFilter() {
        val config = DnsCryptConfigWriter.write(
            configDirectory = "/tmp",
            serverName = DnsCryptPublicResolvers.AUTO,
            preferences = TunnelPreferences(dnsCryptAnonymized = true),
        )
        assertTrue(config.contains("[anonymized_dns]"))
        assertTrue(config.contains("direct_cert_fallback = false"))
    }

    @Test
    fun paddingCommentEmitted_noBlockEcsDirective() {
        // Audit DNSCrypt #9: no query_padding preference/directive exists at
        // the pin (ConfigLoad rejects unsupported keys); only the NOTE.
        val config = DnsCryptConfigWriter.write(configDirectory = "/tmp")
        assertTrue(config.contains("# NOTE (audit DNSCrypt #9)"))
        // Pinned dnscrypt-proxy has no block_ecs option and fatally rejects
        // unknown keys — the directives must never be emitted (the words may
        // appear in comments; check directive lines only).
        assertFalse(config.lineSequence().any { it.trim().startsWith("block_ecs") })
        assertFalse(config.lineSequence().any { it.trim().startsWith("query_padding") })
        assertFalse(config.lineSequence().any { it.trim().startsWith("netprobe_timeout") })
    }
}
