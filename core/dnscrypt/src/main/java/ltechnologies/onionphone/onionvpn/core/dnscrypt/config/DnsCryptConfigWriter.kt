package ltechnologies.onionphone.onionvpn.core.dnscrypt.config

import java.util.Base64
import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import ltechnologies.onionphone.onionvpn.core.model.TunnelPreferences
import ltechnologies.onionphone.onionvpn.core.model.observability.OpTrace
import timber.log.Timber

/**
 * Package `config` — dnscrypt-proxy.toml + blocked-names generation (no process I/O).
 *
 * Imported by [ltechnologies.onionphone.onionvpn.core.dnscrypt.DnsCryptProcessManager]
 * (pipeline step 2: write config) and validation tests.
 */

/**
 * Builds OnionVPN DNSCrypt-proxy config: Tor SOCKS upstream, Tor DNSPort bootstrap,
 * MITM / captive hardening, public-resolvers source list.
 *
 * @see <a href="https://dnscrypt.info/">DNSCrypt</a>
 */
object DnsCryptConfigWriter {
    /** Basename of the blocked_names list written beside the TOML. */
    const val BLOCKED_NAMES_FILE = "blocked-names.txt"

    /**
     * IPv4 public resolvers (name → first stamp). Prefer [DnsCryptPublicResolvers] for metadata.
     */
    val knownServers: Map<String, String>
        get() = DnsCryptPublicResolvers.knownServers

    /**
     * Hostnames blocked to reduce DoH/DoT/captive side-channels over tunnel DNS.
     *
     * Do **not** block Google Play / FCM API hosts (`android.googleapis.com`,
     * `play.googleapis.com`, `mtalk.google.com`, …) — Signal, Twitter/X, and most
     * Android apps need them for push and API. Captive-portal probes only.
     */
    fun blockedNamesFileContent(): String = """
        ####################
        # Public DoH / DoT #
        ####################
        dns.google
        dns.google.com
        dns.cloudflare.com
        cloudflare-dns.com
        one.one.one.one
        mozilla.cloudflare-dns.com
        security.cloudflare-dns.com
        chrome.cloudflare-dns.com
        dns.quad9.net
        dns9.quad9.net
        dns10.quad9.net
        dns11.quad9.net
        doh.opendns.com
        doh.dns.sb
        dns.adguard.com
        dns-family.adguard.com
        dns.nextdns.io
        ####################
        # Captive portals  #
        ####################
        connectivitycheck.gstatic.com
        connectivitycheck.android.com
        captive.apple.com
        www.msftconnecttest.com
        msftncsi.com
        www.msftncsi.com
        detectportal.firefox.com
        network-test.debian.org
        neverssl.com
        ####################
        # Onion / .exit    #
        # (TunDnsMux already routes these to Tor DNSPort / Automap — block if a
        #  clearnet query ever hits the DNSCrypt stub so exits never see .onion.)
        ####################
        *.onion
        *.exit
    """.trimIndent() + "\n"

    /**
     * @param serverName public-resolvers name, legacy alias, or [DnsCryptPublicResolvers.AUTO]
     * @param listenPort loopback stub listener
     * @param torSocksPort DNSCrypt-dedicated Tor SocksPort (arti-mobile SessionGroup, C Tor,
     *   or onionmasq SOCKS sidecar when that plane is active)
     * @param torDnsPort Tor DNSPort for bootstrap/netprobe only
     *
     * Relative paths in the emitted toml (blocked_names_file, source
     * cache_file) are resolved by dnscrypt-proxy against its working
     * directory, which the spawner sets to the config directory — hence
     * no configDirectory parameter here (audit DNSCrypt #13: the old one
     * was accepted and never used).
     */
    fun write(
        serverName: String = "cloudflare",
        listenPort: Int = TunnelEndpoints.DNSCRYPT_LISTEN_PORT,
        torSocksPort: Int = TunnelEndpoints.TOR_SOCKS_PORT,
        torDnsPort: Int = TunnelEndpoints.TOR_DNS_PORT,
        preferences: TunnelPreferences = TunnelPreferences(),
        /** SOCKS username → IsolationToken (onionmasq NEWNYM rotates via suffix). */
        socksUser: String = TunnelEndpoints.dnsCryptSocksUser(),
    ): String {
        val bootstrap = "${TunnelEndpoints.LOOPBACK}:$torDnsPort"
        val user = socksUser.ifBlank { TunnelEndpoints.dnsCryptSocksUser() }
        val proxy =
            "socks5://$user:${TunnelEndpoints.socksDnsCryptPass()}" +
                "@${TunnelEndpoints.LOOPBACK}:$torSocksPort"
        val resolvedList = DnsCryptPublicResolvers.resolveNames(
            serverName.ifBlank { preferences.dnsCryptServerName },
        ).let { names ->
            val torFriendly = DnsCryptPublicResolvers.ensureTorFriendlyServers(names)
            if (!preferences.dnsCryptAnonymized) {
                torFriendly
            } else {
                // Prefer servers that document Anonymized DNSCrypt / relay compatibility.
                val filtered = torFriendly.filter { name ->
                    if (name == DnsCryptPublicResolvers.AUTO) return@filter true
                    val desc = DnsCryptPublicResolvers.byName[name]?.description.orEmpty()
                    !desc.contains("incompatible with anonymization", ignoreCase = true) &&
                        (
                            desc.contains("Anonymized DNSCrypt", ignoreCase = true) ||
                                desc.contains("as Anonymized", ignoreCase = true) ||
                                desc.contains("relay", ignoreCase = true) ||
                                name.startsWith("dnscry.pt-")
                            )
                }
                // Audit DNSCrypt #11: fail fast instead of falling back to
                // relay-incompatible servers. The old ifEmpty fallback
                // silently ran "anonymized" mode over servers documented
                // incompatible with anonymization (upstream
                // skip_incompatible would then strand them, surfacing only
                // as a 120s upstream timeout). AUTO passes through above
                // (upstream filters by compatibility itself).
                filtered.ifEmpty {
                    throw IllegalArgumentException(
                        "Anonymized DNSCrypt: no selected resolvers are relay-compatible " +
                            "[${torFriendly.joinToString(",")}] — refusing to start",
                    )
                }
            }
        }
        val isAuto = resolvedList.size == 1 && resolvedList[0] == DnsCryptPublicResolvers.AUTO
        // Audit DNSCrypt #2 (HIGH): upstream only applies require_* when
        // server_names is empty (proxy.go updateRegisteredServers: named
        // selections bypass requiredProps entirely, and [static] stamps are
        // appended unconditionally). So in named mode the switches were
        // silently dead. Enforce them here instead: drop named resolvers
        // whose stamps do not advertise every required property, and fail
        // closed (throw -> start failure, tunnel stays Blocking) when no
        // selected resolver satisfies the requirements. AUTO mode is
        // unchanged: server_names stays omitted and upstream enforces
        // require_* itself.
        val effectiveList = if (isAuto) {
            resolvedList
        } else {
            val kept = resolvedList.filter { name ->
                satisfiesRequiredProps(name, preferences)
            }
            if (kept.isEmpty()) {
                throw IllegalArgumentException(
                    "No DNSCrypt resolvers satisfy require_dnssec=${preferences.dnsCryptRequireDnssec} " +
                        "require_nolog=${preferences.dnsCryptRequireNoLog} " +
                        "require_nofilter=${preferences.dnsCryptRequireNoFilter} " +
                        "for selection [${resolvedList.joinToString(",")}] — refusing to start (fail closed)",
                )
            }
            if (kept.size != resolvedList.size) {
                val dropped = resolvedList - kept.toSet()
                Timber.w(
                    "DNSCrypt: dropped resolvers not matching require_* filters: %s (kept: %s)",
                    dropped.joinToString(","),
                    kept.joinToString(","),
                )
            }
            kept
        }
        if (!isAuto) {
            // Audit DNSCrypt #8: make the DoH-static bypass explicit instead
            // of silent. Upstream loadSources pre-seeds [static] stamps
            // before the source filters run, so doh_servers=false does NOT
            // exclude a DoH-only pick's static DoH stamp.
            val dohOnly = effectiveList.filter { name ->
                val entry = DnsCryptPublicResolvers.byName[name]
                entry != null && entry.stamps.none { DnsCryptPublicResolvers.isDnsCryptProtocolStamp(it) }
            }
            if (dohOnly.isNotEmpty()) {
                Timber.w(
                    "DNSCrypt: %s have no DNSCrypt-protocol stamp — static DoH stamp used despite " +
                        "doh_servers=false (upstream statics bypass the source filter)",
                    dohOnly.joinToString(","),
                )
            }
        }
        val serverNamesBlock = if (isAuto) {
            "# server_names omitted — use every resolver matching require_* filters"
        } else {
            val quoted = effectiveList.joinToString(", ") { "'$it'" }
            "server_names = [$quoted]"
        }
        val staticBlock = if (isAuto) {
            ""
        } else {
            buildString {
                appendLine("[static]")
                for (name in effectiveList) {
                    appendLine("  [static.'$name']")
                    appendLine("    stamp = '${stampFor(name, preferences)}'")
                }
            }.trimEnd()
        }
        // Audit DNSCrypt #3: merged at the END OF THE TOP-LEVEL TABLE
        // (just before [blocked_names]), NOT appended at EOF — TOML keys
        // after the last [static.'name'] header would land inside that
        // table. Throws on denied keys/sections (also re-validated here
        // at write time, mirroring TorConfigWriter.validateUserFragment).
        val validatedFragment = validateUserFragment(preferences.dnsCryptTomlUserFragment)
        val userFragmentBlock = if (validatedFragment.isEmpty()) {
            ""
        } else {
            "\n# --- validated user fragment (OnionVPN) ---\n" +
                validatedFragment.trimEnd() + "\n"
        }
        val toml = """
            # Generated by OnionVPN — DNSCrypt upstream forced through Tor SOCKS
            # (C Tor SessionGroup / arti-mobile role mux / onionmasq sidecar).
            # Spec: socks-extensions (no UDP ASSOCIATE) + path-spec stream isolation
            # (IsolateSOCKSAuth username) + dnscrypt-proxy Tor notes (force_tcp + proxy).
            # MITM hardening: ephemeral keys, no TLS tickets, Tor-only bootstrap, blocked DoH/captive.
            listen_addresses = ['${TunnelEndpoints.LOOPBACK}:$listenPort']
            max_clients = 128
            ipv4_servers = true
            ipv6_servers = false
            # AAAA answers make apps Happy-Eyeballs onto IPv6 TUN (Signal/WhatsApp).
            # Tor exits + hev IPv6 are slower/flakier than IPv4 — force A-only.
            block_ipv6 = true
            # Synthesize NXDOMAIN locally for dotless hostnames and undelegated
            # local zones (.local/.lan/...) instead of leaking them upstream
            # through Tor (audit DNSCrypt #10; pinned defaults are false,
            # upstream example.toml recommends true for both).
            block_unqualified = true
            block_undelegated = true
            # Prefer classic DNSCrypt stamps over DoH (DoH = TLS to system CA).
            # NOTE (audit DNSCrypt #8): this filter only applies to SOURCE-
            # parsed servers. Upstream loadSources pre-seeds static stamps
            # before filtering, so a DoH-only named pick still uses its
            # static DoH stamp — the writer warns explicitly for those names
            # instead of pretending doh_servers=false excludes them.
            dnscrypt_servers = true
            doh_servers = false
            odoh_servers = false
            dnscrypt_ephemeral_keys = true
            tls_disable_session_tickets = true
            tls_cipher_suite = [52393, 49199]

            require_dnssec = ${preferences.dnsCryptRequireDnssec}
            require_nolog = ${preferences.dnsCryptRequireNoLog}
            require_nofilter = ${preferences.dnsCryptRequireNoFilter}

            # Always TCP through Tor SOCKS — UDP ASSOCIATE unsupported (socks-extensions).
            force_tcp = true
            # HTTP/3 = QUIC/UDP — impossible / leaky on Tor SOCKS; keep off explicitly.
            http3 = false
            http3_probe = false
            # Query wait. PINNED UNIT IS MILLISECONDS (verified dnscrypt-proxy
            # config_loader.go @434f38d: proxy.timeout = Timeout * time.Millisecond,
            # default 5000; example toml "timeout below 5000 not recommended").
            # 120000ms = 120s: must stay ≥ Tor SocksTimeout (120s) so DNSCrypt
            # does not abort upstream queries while Tor is still building cold
            # circuits, and ≤ TunDnsMux DNS_TIMEOUT so the mux times out first
            # and can retry. (The previous "timeout = 120" was 120ms — a 1000x
            # unit error that aborted nearly every upstream query.)
            timeout = 120000
            # Do not shrink timeout under load — Tor latency already dominates.
            timeout_load_reduction = 0.0
            # Reuse DoH TCP on the KeepAliveIsolateSOCKSAuth circuit (path-spec / prop 368).
            keepalive = 60
            # Limit resolver fan-out: DNSCrypt SocksPort uses IsolateDest*; wp2+estimator
            # probes many peers → circuit storm. p2 + no estimator = Tor-stable.
            lb_strategy = 'p2'
            lb_estimator = false
            cert_refresh_delay = 240
            # NOTE (audit DNSCrypt #9): there is deliberately NO query_padding
            # directive and no preference for it. The pinned dnscrypt-proxy
            # Config has no such field (padding is internal to the DNSCrypt/
            # DoH transports; broken-padding servers are handled per-server
            # via [broken_implementations] broken_query_padding) and
            # ConfigLoad fatally rejects unsupported keys. The old
            # dnsCryptQueryPadding switch therefore only flipped comments
            # while forcing a tunnel restart — removed.
            # NOTE: there is deliberately NO block_ecs directive. Pinned
            # dnscrypt-proxy (@434f38d) has no such option (Config struct has
            # no ECS field; the shipped .so contains no "block_ecs" string)
            # and ConfigLoad fatally rejects ANY unsupported key
            # ("Unsupported key in configuration file"). Emitting it made
            # dnscrypt-proxy exit at startup. ECS is not a concern here:
            # dnscrypt-proxy never adds ECS itself and our stubs never do.

            # Upstream DNSCrypt server connections go through Tor SOCKS (isolated port).
            # Username/password → IsolateSOCKSAuth token (socks-extensions stream isolation).
            proxy = '$proxy'

            # Bootstrap / netprobe hit loopback only (never system DNS):
            # - C Tor: Tor DNSPort (UDP+TCP) on this port
            # - Arti: TCP DNS adapter on this port (force_tcp) → TorClient::resolve /
            #   SOCKS RESOLVE / DoH :443; Arti stock dns-proxy may own UDP
            # - onionmasq: dual-stack SocksDnsBootstrapRelay → sidecar SOCKS RESOLVE + DoH
            bootstrap_resolvers = ['$bootstrap']
            ignore_system_dns = true
            netprobe_address = '$bootstrap'
            # netprobe_timeout is NOT emitted: at the pinned commit the
            # -netprobe-timeout CLI flag is always set (main.go flag.Int
            # default 60, pointer never nil) and unconditionally overrides
            # the toml value in determineNetprobeAddress. The value is a
            # retry COUNT (1s apart, clamped ≤3600), not seconds. Spawn
            # passes -netprobe-timeout 120 instead (DnsCryptProcessManager).

            # Local cache cuts repeat lookups over Tor (double-hop DNSCrypt path).
            # Flushed on Tor CLEARDNSCACHE/NEWNYM via DnsCryptProcessManager.clearQueryCache()
            # (soft restart — dnscrypt-proxy has no in-process cache flush API).
            cache = true
            cache_size = 512
            cache_min_ttl = 120
            cache_max_ttl = 1800
            cache_neg_min_ttl = 10
            cache_neg_max_ttl = 60

            $serverNamesBlock
            $userFragmentBlock
            [blocked_names]
              blocked_names_file = '$BLOCKED_NAMES_FILE'

            [sources]
              [sources.'public-resolvers']
                urls = [
                  'https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/public-resolvers.md',
                  'https://download.dnscrypt.info/resolvers-list/v3/public-resolvers.md',
                  'https://cdn.jsdelivr.net/gh/DNSCrypt/dnscrypt-resolvers@master/v3/public-resolvers.md',
                ]
                minisign_key = '${DnsCryptPublicResolvers.MINISIGN_KEY}'
                cache_file = '${DnsCryptPublicResolvers.SOURCE_CACHE_FILE}'
                refresh_delay = 72
                prefix = ''
${if (preferences.dnsCryptAnonymized) {
                """
              [sources.'relays']
                urls = [
                  'https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/relays.md',
                  'https://download.dnscrypt.info/resolvers-list/v3/relays.md',
                  'https://cdn.jsdelivr.net/gh/DNSCrypt/dnscrypt-resolvers@master/v3/relays.md',
                ]
                minisign_key = '${DnsCryptPublicResolvers.MINISIGN_KEY}'
                cache_file = 'relays.md'
                refresh_delay = 72
                prefix = ''

            [anonymized_dns]
              skip_incompatible = true
              # Audit DNSCrypt #11: pinned default is true — on relay cert
              # failure it retries the cert fetch over a DIRECT connection
              # (relay=nil), defeating the relay unlinkability for that
              # step. Fail closed instead; Tor SOCKS still carries queries.
              direct_cert_fallback = false
              # Prefer any compatible relay; catalog filter prefers Anonymized-capable servers.
              routes = [
                { server_name='*', via=['*'] }
              ]
""".trimEnd()
            } else {
                ""
            }}

            $staticBlock
        """.trimIndent().replace(Regex("\n{3,}"), "\n\n") + "\n"
        Timber.i(
            "DNSCrypt config written listen=:%d socks=:%d servers=%s anonymized=%s bytes=%d",
            listenPort,
            torSocksPort,
            if (isAuto) "AUTO" else effectiveList.joinToString(","),
            preferences.dnsCryptAnonymized,
            toml.length,
        )
        OpTrace.info(
            "dnscrypt",
            "config written listen=:$listenPort servers=${if (isAuto) "AUTO" else effectiveList.size}",
        )
        return toml
    }

    fun stampFor(serverName: String): String {
        val resolved = DnsCryptPublicResolvers.resolveName(serverName)
        if (resolved == DnsCryptPublicResolvers.AUTO) {
            return pickStamp(
                DnsCryptPublicResolvers.byName.getValue("cloudflare").stamps,
                preferences = null,
            ) ?: DnsCryptPublicResolvers.byName.getValue("cloudflare").stamps.first()
        }
        return pickStamp(
            DnsCryptPublicResolvers.byName[resolved]?.stamps.orEmpty(),
            preferences = null,
        ) ?: DnsCryptPublicResolvers.byName.getValue("cloudflare").stamps.first()
    }

    /**
     * Stamp choice priority (audit DNSCrypt #8): satisfying+DNSCrypt-protocol
     * > satisfying > DNSCrypt-protocol > first. Classic DNSCrypt stamps
     * (`sdns://AQ…`) are preferred over DoH (`sdns://Ag…`) because the
     * generated config sets `doh_servers = false` — although note upstream
     * [static] stamps bypass that source filter (loadSources pre-seeds
     * them), so a DoH-only catalog entry still resolves via its static DoH
     * stamp; the writer warns explicitly for those names.
     */
    internal fun pickStamp(stamps: List<String>, preferences: TunnelPreferences?): String? {
        if (stamps.isEmpty()) return null
        val satisfying = if (preferences == null) {
            stamps
        } else {
            stamps.filter { stamp -> satisfiesRequiredProps(stampProps(stamp), preferences) }
        }
        return satisfying.firstOrNull { DnsCryptPublicResolvers.isDnsCryptProtocolStamp(it) }
            ?: satisfying.firstOrNull()
            ?: stamps.firstOrNull { DnsCryptPublicResolvers.isDnsCryptProtocolStamp(it) }
            ?: stamps.firstOrNull()
    }

    /**
     * Stamp for [serverName] preferring one that satisfies the require_*
     * preferences (audit DNSCrypt #2). Falls back to [stampFor] when no
     * stamp qualifies (the caller filters such names out beforehand).
     */
    internal fun stampFor(serverName: String, preferences: TunnelPreferences): String {
        val resolved = DnsCryptPublicResolvers.resolveName(serverName)
        val entry = DnsCryptPublicResolvers.byName[resolved] ?: return stampFor(serverName)
        return pickStamp(entry.stamps, preferences) ?: stampFor(serverName)
    }

    // Stamp informal-properties bits (DNSCrypt stamp spec; byte 1..8 of the
    // decoded stamp are the LE64 props field, byte 0 is the protocol type).
    internal const val PROP_DNSSEC: Long = 1L
    internal const val PROP_NO_LOG: Long = 2L
    internal const val PROP_NO_FILTER: Long = 4L

    /**
     * Decode the informal-properties bitfield from a resolver stamp
     * (`sdns://` base64url: proto byte || LE64 props || ...). Returns null
     * for undecodable stamps and for protocol types without a props field
     * (relays). Only DNSCrypt (0x01) and DoH (0x02) catalog stamps qualify.
     */
    internal fun stampProps(stamp: String): Long? {
        val body = stamp.trim().removePrefix("sdns://")
        if (body.isEmpty()) return null
        val padded = body + "=".repeat((4 - body.length % 4) % 4)
        val bytes = try {
            Base64.getUrlDecoder().decode(padded)
        } catch (error: IllegalArgumentException) {
            return null
        }
        if (bytes.size < 9) return null
        val proto = bytes[0].toInt() and 0xFF
        if (proto != 0x01 && proto != 0x02) return null
        var props = 0L
        for (i in 0..7) {
            props = props or ((bytes[1 + i].toLong() and 0xFFL) shl (8 * i))
        }
        return props
    }

    internal fun satisfiesRequiredProps(props: Long?, preferences: TunnelPreferences): Boolean {
        if (!preferences.dnsCryptRequireDnssec &&
            !preferences.dnsCryptRequireNoLog &&
            !preferences.dnsCryptRequireNoFilter
        ) {
            return true
        }
        if (props == null) return false
        if (preferences.dnsCryptRequireDnssec && props and PROP_DNSSEC == 0L) return false
        if (preferences.dnsCryptRequireNoLog && props and PROP_NO_LOG == 0L) return false
        if (preferences.dnsCryptRequireNoFilter && props and PROP_NO_FILTER == 0L) return false
        return true
    }

    /** True when any catalog stamp for [serverName] satisfies the require_* prefs. */
    internal fun satisfiesRequiredProps(serverName: String, preferences: TunnelPreferences): Boolean {
        if (!preferences.dnsCryptRequireDnssec &&
            !preferences.dnsCryptRequireNoLog &&
            !preferences.dnsCryptRequireNoFilter
        ) {
            return true
        }
        val entry = DnsCryptPublicResolvers.byName[serverName] ?: return false
        return entry.stamps.any { stamp -> satisfiesRequiredProps(stampProps(stamp), preferences) }
    }

    // --- User TOML fragment (audit DNSCrypt #3) ---------------------------

    private const val MAX_FRAGMENT_CHARS = 8192
    private const val MAX_FRAGMENT_LINES = 64
    private const val MAX_FRAGMENT_LINE_CHARS = 512

    private enum class FragmentValueKind { NON_NEG_INT, LOG_LEVEL, BOOL, SINGLE_QUOTED, STRING_ARRAY }

    /** Additive top-level keys the writer does NOT emit (TOML has no last-wins). */
    private val FRAGMENT_ROOT_KEYS: Map<String, FragmentValueKind> = mapOf(
        "cert_refresh_concurrency" to FragmentValueKind.NON_NEG_INT,
        "cert_ignore_timestamp" to FragmentValueKind.BOOL,
        "cache_neg_ttl" to FragmentValueKind.NON_NEG_INT,
        "reject_ttl" to FragmentValueKind.NON_NEG_INT,
        "refused_code_in_responses" to FragmentValueKind.BOOL,
        "blocked_query_response" to FragmentValueKind.SINGLE_QUOTED,
        "disabled_server_names" to FragmentValueKind.STRING_ARRAY,
        "log_level" to FragmentValueKind.LOG_LEVEL,
        "log_files_max_size" to FragmentValueKind.NON_NEG_INT,
        "log_files_max_age" to FragmentValueKind.NON_NEG_INT,
        "log_files_max_backups" to FragmentValueKind.NON_NEG_INT,
    )

    /** Sections the fragment may add, with their allowlisted keys. */
    private val FRAGMENT_SECTION_KEYS: Map<String, Map<String, FragmentValueKind>> = mapOf(
        "broken_implementations" to mapOf(
            "fragments_blocked" to FragmentValueKind.STRING_ARRAY,
            "broken_query_padding" to FragmentValueKind.STRING_ARRAY,
        ),
    )

    private val FRAGMENT_SECTION_RE = Regex("""^\[\s*([A-Za-z0-9_-]+)\s*\]$""")
    private val FRAGMENT_ASSIGN_RE = Regex("""^([A-Za-z0-9_-]+)\s*=\s*(.+)$""")

    /**
     * Validates + canonicalizes the user dnscrypt-proxy.toml fragment
     * (audit DNSCrypt #3). Returns "" for blank input; throws
     * [IllegalArgumentException] on denied keys/sections, malformed or
     * duplicate lines, inline tables, escapes, control chars, or size
     * overflow. Runs at editor-save time (MainViewModel) and at write()
     * time. Only additive allowlisted keys are permitted: everything the
     * writer emits (proxy, listen_addresses, timeout, force_tcp,
     * ignore_system_dns, server_names, cache_*, ...) is app-managed, as
     * are leak-prone options (edns_client_subnet, fallback_resolvers,
     * http_proxy, log_file/query_log, local_doh/monitoring_ui listeners,
     * sources/static/blocked_names/anonymized_dns sections).
     */
    // Public (not internal): the app-module editor validates at save time.
    fun validateUserFragment(raw: String): String {
        if (raw.isBlank()) return ""
        if (raw.length > MAX_FRAGMENT_CHARS) {
            throw IllegalArgumentException("dnscrypt fragment too large (${raw.length} chars)")
        }
        if (raw.any { (it.code < 0x20 && it != '\n' && it != '\r' && it != '\t') || it.code == 0x7F }) {
            throw IllegalArgumentException("dnscrypt fragment contains control characters")
        }
        val lines = raw.lineSequence().map { it.trimEnd() }.toList()
        if (lines.size > MAX_FRAGMENT_LINES) {
            throw IllegalArgumentException("dnscrypt fragment has too many lines (${lines.size})")
        }
        val out = StringBuilder()
        var section: String? = null
        val seenSections = mutableSetOf<String>()
        val seenKeys = mutableSetOf<String>()
        for (line in lines) {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                if (trimmed.isNotEmpty()) out.appendLine(trimmed)
                continue
            }
            if (trimmed.length > MAX_FRAGMENT_LINE_CHARS) {
                throw IllegalArgumentException("dnscrypt fragment line too long (${trimmed.length} chars)")
            }
            if (trimmed.startsWith("[")) {
                val match = FRAGMENT_SECTION_RE.matchEntire(trimmed)
                    ?: throw IllegalArgumentException("malformed dnscrypt fragment section: '${trimmed.take(48)}'")
                val name = match.groupValues[1]
                if (name !in FRAGMENT_SECTION_KEYS) {
                    throw IllegalArgumentException("dnscrypt fragment may not add section [$name] (app-managed)")
                }
                if (!seenSections.add(name)) {
                    throw IllegalArgumentException("dnscrypt fragment repeats section [$name]")
                }
                section = name
                out.appendLine(trimmed)
                continue
            }
            val match = FRAGMENT_ASSIGN_RE.matchEntire(trimmed)
                ?: throw IllegalArgumentException("malformed dnscrypt fragment line: '${trimmed.take(48)}'")
            val key = match.groupValues[1]
            val value = match.groupValues[2].trim()
            if (value.contains('{') || value.contains('}') || value.contains('\\') ||
                value.contains("\"\"\"") || value.contains("#")
            ) {
                // Inline tables, basic-string escapes, multi-line strings and
                // trailing comments are all rejected: single-line literal
                // values only, so nothing can be smuggled past this parser.
                throw IllegalArgumentException("dnscrypt fragment value for '$key' uses unsupported TOML syntax")
            }
            val allowed: Map<String, FragmentValueKind> = section?.let { FRAGMENT_SECTION_KEYS.getValue(it) }
                ?: FRAGMENT_ROOT_KEYS
            val kind = allowed[key]
                ?: throw IllegalArgumentException("dnscrypt fragment may not set '$key' (app-managed or unsupported)")
            if (!seenKeys.add("${section.orEmpty()}.$key")) {
                throw IllegalArgumentException("dnscrypt fragment sets '$key' more than once")
            }
            if (!isValidFragmentValue(kind, value)) {
                throw IllegalArgumentException("dnscrypt fragment value for '$key' is invalid: '${value.take(48)}'")
            }
            out.appendLine(trimmed)
        }
        return out.toString()
    }

    private fun isValidFragmentValue(kind: FragmentValueKind, value: String): Boolean = when (kind) {
        FragmentValueKind.NON_NEG_INT -> value.matches(Regex("""\d+"""))
        FragmentValueKind.LOG_LEVEL -> value.matches(Regex("""\d+""")) &&
            (value.toIntOrNull()?.let { it in 0..6 } == true)
        FragmentValueKind.BOOL -> value == "true" || value == "false"
        FragmentValueKind.SINGLE_QUOTED -> isSingleQuotedLiteral(value)
        FragmentValueKind.STRING_ARRAY -> isStringArrayLiteral(value)
    }

    private fun isSingleQuotedLiteral(value: String): Boolean {
        if (value.length < 2 || !value.startsWith("'") || !value.endsWith("'")) return false
        val inner = value.substring(1, value.length - 1)
        return !inner.contains("'")
    }

    private fun isStringArrayLiteral(value: String): Boolean {
        if (!value.startsWith("[") || !value.endsWith("]")) return false
        val inner = value.substring(1, value.length - 1).trim()
        if (inner.isEmpty()) return true
        // Split on commas outside single-quoted literals.
        var inQuote = false
        var start = 0
        val parts = mutableListOf<String>()
        for (i in inner.indices) {
            val ch = inner[i]
            if (ch == '\'') {
                inQuote = !inQuote
            } else if (ch == ',' && !inQuote) {
                parts.add(inner.substring(start, i).trim())
                start = i + 1
            }
        }
        if (inQuote) return false
        parts.add(inner.substring(start).trim())
        return parts.all { isSingleQuotedLiteral(it) }
    }
}
