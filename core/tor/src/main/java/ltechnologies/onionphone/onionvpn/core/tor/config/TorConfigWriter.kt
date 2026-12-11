package ltechnologies.onionphone.onionvpn.core.tor.config

import java.io.File
import java.io.IOException
import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import ltechnologies.onionphone.onionvpn.core.model.TunnelPreferences
import ltechnologies.onionphone.onionvpn.core.model.observability.OpTrace
import timber.log.Timber

/**
 * Package `config` — torrc generation only (no process I/O).
 *
 * Imported by: [ltechnologies.onionphone.onionvpn.core.tor.TorProcessManager]
 * (pipeline step 2: write torrc) and unit tests / validation of runtime torrc text.
 */

/**
 * Builds OnionVPN client `torrc` text: multi-SocksPort isolation, ControlSocket cookie auth,
 * and MITM hardening.
 *
 * Isolation model (path-spec + Privacy Guides / Tor Browser / Whonix lessons):
 * 1. Apps — SessionGroup + IsolateSOCKSAuth + KeepAliveIsolateSOCKSAuth (per-UID tokens).
 *    No IsolateDestPort on apps: DestAddr+DestPort explode circuit count on mobile
 *    (Whonix ticket #3455; TBB uses SOCKS-auth isolation instead).
 * 2. DNSCrypt — own SessionGroup + KeepAliveIsolateSOCKSAuth
 * 3. Probes — dedicated SocksPort (never share circuits with user traffic)
 * 4. DNSPort — Automap / bootstrap SessionGroup
 *
 * @see <a href="https://spec.torproject.org/path-spec/stream-isolation.html">path-spec stream isolation</a>
 * @see <a href="https://spec.torproject.org/proposals/368-cdt-rethink.html">prop 368 CDT / KeepAliveIsolateSOCKSAuth</a>
 */
object TorConfigWriter {
    /**
     * Unix domain socket basename under [DataDirectory] for the control plane.
     * Paired with [COOKIE_FILE_NAME]; TCP ControlPort is disabled (`ControlPort 0`).
     */
    const val CONTROL_SOCKET_NAME = "control.sock"

    /**
     * CookieAuthentication file basename under [DataDirectory].
     * Hex contents authenticate [ltechnologies.onionphone.onionvpn.core.tor.control.TorControlClient].
     */
    const val COOKIE_FILE_NAME = "control_auth_cookie"
    const val GEOIP_FILE_NAME = "geoip"
    const val GEOIP6_FILE_NAME = "geoip6"

    /**
     * Minimum plausible sizes for genuine GeoIP databases (torrc audit #2).
     * The writer only emits GeoIPFile for files at/above these sizes so a
     * partial/truncated seed can never be handed to Tor as a database.
     */
    const val GEOIP_MIN_BYTES = 100_000L
    const val GEOIP6_MIN_BYTES = 50_000L

    /**
     * Shared C-Tor circuit-timing bounds (torrc audit #4). ONE range used
     * by the torrc writer, live SETCONF, Arti dirtiness clamps, and the
     * settings UI. Previously: UI allowed 10/60–86400, live SETCONF
     * clamped to 3600/7200, torrc emitted raw prefs — the same stored
     * value behaved three ways depending on which path applied it.
     * (Verified on host Tor 0.4.9.16: Tor accepts wide ranges and
     * self-raises tiny dirtiness, so these bounds are app policy, not
     * Tor requirements.) Arti prediction_lifetime keeps its own mapping.
     */
    const val NEW_CIRCUIT_PERIOD_MIN_SEC = 10
    const val NEW_CIRCUIT_PERIOD_MAX_SEC = 3_600
    const val MAX_CIRCUIT_DIRTINESS_MIN_SEC = 60
    const val MAX_CIRCUIT_DIRTINESS_MAX_SEC = 7_200

    fun coerceNewCircuitPeriodSec(sec: Int): Int =
        sec.coerceIn(NEW_CIRCUIT_PERIOD_MIN_SEC, NEW_CIRCUIT_PERIOD_MAX_SEC)

    fun coerceMaxCircuitDirtinessSec(sec: Int): Int =
        sec.coerceIn(MAX_CIRCUIT_DIRTINESS_MIN_SEC, MAX_CIRCUIT_DIRTINESS_MAX_SEC)

    /**
     * Full SOCKS isolation (DestAddr+DestPort) — probes / DNSCrypt only.
     * Apps use [SOCKS_ISOLATION_APPS] to avoid circuit storms.
     */
    const val SOCKS_ISOLATION_MAX =
        "IsolateClientAddr IsolateClientProtocol IsolateDestAddr IsolateDestPort IsolateSOCKSAuth"

    /**
     * Apps SocksPort: UID tokens ([KeepAliveIsolateSOCKSAuth]) are the primary
     * isolation axis (Tor Browser model). Do **not** add IsolateDestAddr here —
     * same-UID multi-host pages (CDNs, Obtainium→api.github.com, …) would open
     * one circuit per destination and feel bandwidth-capped on mobile.
     *
     * IsolateClientAddr is omitted: every VPN stream arrives from 127.0.0.1
     * (SocksUidBridge / PAC bridge) so ClientAddr is a dead path-spec axis.
     */
    const val SOCKS_ISOLATION_APPS =
        "IsolateClientProtocol IsolateSOCKSAuth"

    /**
     * @param dataDirectory absolute Tor DataDirectory path
     * @param socksPort apps/hev SocksPort
     * @param dnsCryptSocksPort DNSCrypt upstream SocksPort
     * @param probeSocksPort validation/leak-probe SocksPort
     * @param openVpnSocksPort OpenVPN-over-Tor control channel SocksPort
     * @param httpTunnelPort unused (HTTPTunnelPort forced 0 — PAC bridge only)
     * @param dnsPort Tor DNSPort (Automap)
     * @param preferences bridges, nodes, circuit dirtiness
     * @param nativeLibraryDir absolute path to extracted jniLibs (PT binaries); null skips auto-CTP
     * @param owningControllerPid app PID for `__OwningControllerProcess` (control audit #3);
     *        Tor exits when this process dies. 0 omits the line.
     */
    @Suppress("UNUSED_PARAMETER")
    fun write(
        dataDirectory: String,
        socksPort: Int = TunnelEndpoints.TOR_SOCKS_PORT,
        dnsCryptSocksPort: Int = TunnelEndpoints.TOR_SOCKS_PORT + 1,
        probeSocksPort: Int = TunnelEndpoints.TOR_SOCKS_PORT + 2,
        openVpnSocksPort: Int = TunnelEndpoints.TOR_SOCKS_PORT + 4,
        httpTunnelPort: Int = TunnelEndpoints.TOR_SOCKS_PORT + 3,
        dnsPort: Int = TunnelEndpoints.TOR_DNS_PORT,
        preferences: TunnelPreferences = TunnelPreferences(),
        nativeLibraryDir: String? = null,
        owningControllerPid: Int = 0,
    ): String {
        // Torrc audit #1: paths are interpolated into torrc lines; a CR/LF,
        // '#', or '"' in one would corrupt/inject directives. Production
        // paths come from filesDir/nativeLibraryDir (never contain these) —
        // fail closed rather than emit a broken torrc.
        requireNoTorrcHazards(dataDirectory, "DataDirectory")
        nativeLibraryDir?.let { requireNoTorrcHazards(it, "nativeLibraryDir") }
        // Torrc audit #4: ports are interpolated into listener lines; the
        // allocator guarantees range+distinctness today — assert at the
        // sink so a future caller bug fails the start instead of emitting
        // an unbindable/aliased torrc. (httpTunnelPort is unused.)
        val listenerPorts = listOf(socksPort, dnsCryptSocksPort, probeSocksPort, openVpnSocksPort, dnsPort)
        require(listenerPorts.all { it in 1..65535 }) { "torrc listener port out of range: $listenerPorts" }
        require(listenerPorts.distinct().size == listenerPorts.size) {
            "torrc listener ports must be distinct: $listenerPorts"
        }
        val torrc = buildString {
        appendLine("DataDirectory $dataDirectory")
        appendLine("ClientOnly 1")
        // Torrc audit #6: explicit spawn-hardening invariants. Spawn passes
        // --defaults-torrc <empty app-owned file> so no system torrc can
        // seed options; these pins additionally survive any defaults file
        // content and cannot be undone by the user fragment (denylisted).
        // DisableNetwork 0 matches the pipeline: Tor bootstraps at spawn,
        // SIGNAL ACTIVE after GeoIP application is then a harmless no-op.
        appendLine("RunAsDaemon 0")
        appendLine("ORPort 0")
        appendLine("DirPort 0")
        appendLine("TestingTorNetwork 0")
        appendLine("DisableNetwork 0")
        appendLine("DataDirectoryGroupReadable 0")
        appendLine("CookieAuthFileGroupReadable 0")
        appendLine("ControlSocketsGroupWritable 0")
        appendLine("AvoidDiskWrites 1")
        // Torrc audit #9: 0 (Tor default; the manual cautions packagers
        // against 1 when Tor can start at boot with no controller present —
        // this app auto-starts at BOOT_COMPLETED). Activation is explicitly
        // controller-owned: SIGNAL ACTIVE immediately after control connect
        // (TorProcessManager), never implicit at spawn. Verified on host
        // Tor 0.4.9.16: =0 still bootstraps once activated, and the early
        // SIGNAL ACTIVE makes the waitForBootstrap ordering robust either way.
        appendLine("DormantCanceledByStartup 0")
        // Idle timeout before Tor goes dormant on its own (battery). Controller can SIGNAL ACTIVE.
        appendLine("DormantClientTimeout 30 minutes")
        appendLine("SafeLogging 1")
        appendLine("Log notice stderr")

        appendLine("SocksPolicy accept 127.0.0.1")
        appendLine("SocksPolicy reject *")

        appendLine(
            "SOCKSPort ${TunnelEndpoints.LOOPBACK}:$socksPort " +
                // IPv6Traffic: allow onion/IPv6 streams. Do NOT PreferIPv6 — DNSCrypt is A-only
                // locally, but SOCKS5A hostname CONNECT is re-resolved at the exit; PreferIPv6
                // then picks broken AAAA paths and apps (Speedtest OkHttp) hit SSL read timeouts.
                "SessionGroup=${TunnelEndpoints.SESSION_GROUP_APPS} $SOCKS_ISOLATION_APPS " +
                "IPv6Traffic KeepAliveIsolateSOCKSAuth",
        )
        appendLine(
            "SOCKSPort ${TunnelEndpoints.LOOPBACK}:$dnsCryptSocksPort " +
                // path-spec: IsolateDest* optional; kept for DNSCrypt so resolver peers
                // don't share circuits with each other (lb_estimator disabled in toml).
                "SessionGroup=${TunnelEndpoints.SESSION_GROUP_DNSCRYPT} $SOCKS_ISOLATION_MAX " +
                "IPv6Traffic KeepAliveIsolateSOCKSAuth",
        )
        appendLine(
            "SOCKSPort ${TunnelEndpoints.LOOPBACK}:$probeSocksPort " +
                "SessionGroup=${TunnelEndpoints.SESSION_GROUP_PROBE} $SOCKS_ISOLATION_MAX " +
                "IPv6Traffic",
        )
        // Torrc audit #11: OVPN listener only when OpenVPN-over-Tor is
        // enabled (default off; toggling requires restart, so the torrc
        // is regenerated with the pref). An always-open extra loopback
        // SOCKS listener served no consumer when disabled. Readiness
        // checks thread the same pref (TorReadiness.includeOpenVpnSocks).
        if (preferences.openVpnOverTorEnabled) {
            appendLine(
                "SOCKSPort ${TunnelEndpoints.LOOPBACK}:$openVpnSocksPort " +
                    // socks-extensions: one long TCP CONNECT; IsolateSOCKSAuth + KeepAlive
                    // (prop 368) so soft-restarts reuse the OPENVPN circuit.
                    "SessionGroup=${TunnelEndpoints.SESSION_GROUP_OPENVPN} $SOCKS_ISOLATION_MAX " +
                    "IPv6Traffic KeepAliveIsolateSOCKSAuth",
            )
        }
        appendLine(
            "DNSPort ${TunnelEndpoints.LOOPBACK}:$dnsPort " +
                "SessionGroup=${TunnelEndpoints.SESSION_GROUP_DNS} IsolateDestAddr",
        )
        appendLine("AutomapHostsOnResolve 1")
        appendLine("AutomapHostsSuffixes .onion,.exit")

        // hev CONNECTs by IPv4/IPv6 literal (DNSCrypt A/AAAA) or hostname (.onion).
        appendLine("SafeSocks 0")
        appendLine("TestSocks 0")
        appendLine("VirtualAddrNetwork 10.192.0.0/10")
        // Automap .onion AAAA into a /48 that does not overlap TUN ULA fd00:8:8:8::/64.
        appendLine("VirtualAddrNetworkIPv6 [${TunnelEndpoints.VIRTUAL_ADDR_NETWORK_V6}]/${TunnelEndpoints.VIRTUAL_ADDR_PREFIX_LEN_V6}")
        appendLine("TransPort 0")
        // HTTPTunnelPort uses Tor name resolution (exit DNS) — conflicts with DNSCrypt policy.
        // Apps that need HTTP CONNECT must use the PAC DNSCrypt→Tor bridge instead.
        appendLine("HTTPTunnelPort 0")
        appendLine("ControlPort 0")
        appendLine("CookieAuthentication 1")
        appendLine("CookieAuthFile ${File(dataDirectory, COOKIE_FILE_NAME).absolutePath}")
        appendLine("ControlSocket ${File(dataDirectory, CONTROL_SOCKET_NAME).absolutePath}")
        // PID-based ownership (control audit #3): Tor exits when the app
        // process dies, but SURVIVES control-socket closes — the reconnect
        // pipeline (ensureClassicControlConnected) reopens the socket on
        // the still-running process. TAKEOWNERSHIP would instead kill Tor
        // on every socket teardown (timeout/cap), contradicting that design.
        // Never RESETCONF this away: PID polling is the lifetime tie.
        if (owningControllerPid > 0) {
            appendLine("__OwningControllerProcess $owningControllerPid")
        }

        val geoIp = File(dataDirectory, GEOIP_FILE_NAME)
        val geoIp6 = File(dataDirectory, GEOIP6_FILE_NAME)
        // Torrc audit #2: size-gate (was length>0) so a partial seed copy
        // is never emitted as a GeoIP database. Country node prefs are
        // inert without GeoIP ("No country code works if no GeoIPFile can
        // be loaded") — the asset seed makes this the rare path.
        if (geoIp.isFile && geoIp.length() >= GEOIP_MIN_BYTES) {
            appendLine("GeoIPFile ${geoIp.absolutePath}")
        }
        if (geoIp6.isFile && geoIp6.length() >= GEOIP6_MIN_BYTES) {
            appendLine("GeoIPv6File ${geoIp6.absolutePath}")
        }

        appendLine("ClientRejectInternalAddresses 1")
        appendLine("AllowNonRFC953Hostnames 0")
        appendLine("RefuseUnknownExits 1")
        appendLine("FetchUselessDescriptors 0")
        appendLine("DownloadExtraInfo 0")
        // Prefer IPv4 for OR (guards), but allow IPv6 OR when needed; exit dest may be IPv6.
        // With bridges, Tor's "auto" prefers the configured Bridge address (important for
        // WebTunnel placeholders) instead of Preferring learned IPv4 ORPorts.
        appendLine("ClientUseIPv4 1")
        appendLine("ClientUseIPv6 1")
        if (TorBridgeConfig.isConfigured(preferences.torBridges)) {
            appendLine("ClientPreferIPv6ORPort auto")
        } else {
            appendLine("ClientPreferIPv6ORPort 0")
        }

        appendLine("HardwareAccel 1")
        appendLine("VanguardsLiteEnabled 1")
        appendLine("ConfluxEnabled auto")
        appendLine("UseMicrodescriptors 1")

        appendLine("UseEntryGuards 1")
        // Tor defaults ~2 primary guards — single guard hurts Wi‑Fi↔cell handoffs (Privacy Guides:
        // guards stay for months; having two improves mobile resilience without DROPGUARDS).
        appendLine("NumEntryGuards 2")
        appendLine("NumPrimaryGuards 2")
        appendLine("NumDirectoryGuards 3")
        appendLine("EnforceDistinctSubnets 1")
        // StrictNodes emitted ONCE after the node groups below (torrc
        // audit #10) — it applies solely to ExcludeNodes per the manual.

        // Cap pending builds. Default Tor is 32; forum.torproject.org users raise to 128 under
        // "already have N circuits pending". Apps SocksPort no longer uses IsolateDestAddr, so
        // 96 is safe for full-device VPN fan-out without the old circuit-storm pathology.
        appendLine("MaxClientCircuitsPending 96")
        // Tor man defaults: CircuitBuildTimeout 60 (initial while learning), SocksTimeout 120.
        // Keep LearnCircuitBuildTimeout on — forum advice: don't disable learning on mobile.
        appendLine("CircuitBuildTimeout 60")
        appendLine("LearnCircuitBuildTimeout 1")
        appendLine("SocksTimeout 120")
        appendLine("CircuitStreamTimeout 0")

        // Carrier/NAT middleboxes drop idle OR connections; man default is 5 minutes.
        // Slightly shorter helps Wi‑Fi↔cell handoffs (Orbot #1471 class of "stuck after net flip").
        appendLine("KeepalivePeriod 150")

        appendLine("ConnectionPadding auto")
        appendLine("ReducedConnectionPadding 0")
        appendLine("CircuitPadding 1")
        appendLine("ReducedCircuitPadding 0")

        appendLine("WarnPlaintextPorts 23,109,110,143")
        appendLine("RejectPlaintextPorts 23,109")

        // Torrc audit #4: coerce at the sink (was raw prefs — a corrupted
        // DataStore int reached Tor unclamped and disagreed with live apply).
        appendLine("NewCircuitPeriod ${coerceNewCircuitPeriodSec(preferences.torNewCircuitPeriodSec)}")
        appendLine("MaxCircuitDirtiness ${coerceMaxCircuitDirtinessSec(preferences.torMaxCircuitDirtinessSec)}")

        val bridgeBlock = TorBridgeConfig.torrcFragment(
            bridgeText = preferences.torBridges,
            nativeLibraryDir = nativeLibraryDir?.let { java.io.File(it) },
        )
        if (bridgeBlock.isNotEmpty()) {
            append(bridgeBlock)
        }

        // Torrc audit #1: node values are interpolated into a LINE-BASED
        // file where an embedded newline becomes new directives (and
        // scalar options are last-wins, so an injected late line overrides
        // hardening emitted earlier). Validate tokens at this sink —
        // the live SETCONF path already rejects CRLF (#6/#9), the torrc
        // writer must too, regardless of how prefs were populated.
        val entryNodes = validateNodeList(preferences.torEntryNodes, "EntryNodes")
        val exitNodes = validateNodeList(preferences.torExitNodes, "ExitNodes")
        val excludeNodes = validateNodeList(preferences.torExcludeNodes, "ExcludeNodes")
        if (entryNodes.isNotEmpty()) appendLine("EntryNodes $entryNodes")
        if (exitNodes.isNotEmpty()) appendLine("ExitNodes $exitNodes")
        if (excludeNodes.isNotEmpty()) appendLine("ExcludeNodes $excludeNodes")
        // Torrc audit #10: StrictNodes emitted exactly once. Per the Tor
        // manual it "applies to neither ExcludeExitNodes nor to ExitNodes,
        // nor to MiddleNodes" — it governs ONLY ExcludeNodes. The old
        // emission (0 up front + 1 per non-blank group, last-wins) made
        // ExcludeNodes strict whenever Entry/Exit were set, and implied
        // Entry/Exit strictness that does not exist. Now: 1 iff
        // ExcludeNodes is set. Mirrored in live SETCONF
        // (TorControlOperations.buildSetNodePrefsCommand).
        appendLine("StrictNodes ${if (excludeNodes.isNotEmpty()) 1 else 0}")

        // Torrc audit #5: user fragment LAST (scalar last-wins lets the
        // user adjust non-invariant options), validated against the
        // invariant denylist — listener/control/ownership/logging/PT and
        // bridge keys stay app-managed no matter what prefs contain.
        val fragment = validateUserFragment(preferences.torrcUserFragment)
        if (fragment.isNotEmpty()) {
            appendLine("# --- user torrc fragment (validated) ---")
            append(fragment)
        }
    }
        Timber.i(
            "torrc written socks=:%d dns=:%d bridges=%s dirt=%d bytes=%d",
            socksPort,
            dnsPort,
            preferences.torBridges.isNotBlank(),
            preferences.torMaxCircuitDirtinessSec,
            torrc.length,
        )
        OpTrace.info("tor", "torrc written socks=:$socksPort dns=:$dnsPort bytes=${torrc.length}")
        return torrc
    }

    // --- Torrc audit #1: node-list / path sink validation -------------------

    private val COUNTRY_NODE_RE = Regex("""^\{[A-Za-z]{2}\}$|^\{\?\?\}$""")
    private val FINGERPRINT_NODE_RE =
        Regex("""^\$?[0-9A-Fa-f]{40}([~][A-Za-z0-9]{1,19}|=[A-Za-z0-9]{1,19})?$""")
    private val NICKNAME_NODE_RE = Regex("""^[A-Za-z0-9]{1,19}$""")

    private const val MAX_NODE_LIST_CHARS = 8_192
    private const val MAX_NODE_TOKENS = 1_024

    private fun requireNoTorrcHazards(value: String, label: String) {
        if (value.any { it.code < 0x20 || it.code == 0x7F || it == '#' || it == '"' }) {
            throw IOException("invalid torrc $label (control/#\" character)")
        }
    }

    /**
     * Canonicalizes + validates an Entry/Exit/ExcludeNodes value for torrc
     * emission (torrc audit #1). Returns "" for blank input. Throws
     * [IOException] on any hazard token — callers fail the Tor start
     * closed rather than writing an injectable torrc.
     *
     * Accepted per-token forms (optional leading `!` negation):
     * `{cc}` / `{??}` country, `$FP40` / `FP40` / `$FP~Nick` / `$FP=Nick`
     * fingerprint, nickname, IPv4 literal, IPv4 CIDR, IPv4/IPv6 ranges
     * (`a-b`), IPv6 literal (optionally bracketed) with optional `/prefix`.
     */
    internal fun validateNodeList(raw: String, label: String): String {
        val v = raw.trim()
        if (v.isEmpty()) return ""
        if (v.length > MAX_NODE_LIST_CHARS) {
            throw IOException("invalid torrc $label: exceeds $MAX_NODE_LIST_CHARS chars")
        }
        // Whole-value hazards first: CR/LF/control would inject torrc
        // directives; '#' starts a torrc comment; '"' breaks quoting;
        // trailing/interior '\' is a torrc line continuation.
        if (v.any { it.code < 0x20 || it.code == 0x7F || it == '#' || it == '"' || it == '\\' }) {
            throw IOException("invalid torrc $label (control/#\"\\ character)")
        }
        val tokens = v.split(',').map { it.trim() }.filter { it.isNotEmpty() }
        if (tokens.size > MAX_NODE_TOKENS) {
            throw IOException("invalid torrc $label: exceeds $MAX_NODE_TOKENS entries")
        }
        tokens.forEach { validateNodeToken(it, label) }
        return tokens.joinToString(",")
    }

    private fun validateNodeToken(token0: String, label: String) {
        val token = token0.removePrefix("!")
        if (token.isEmpty()) invalidNode(token0, label)
        when {
            COUNTRY_NODE_RE.matches(token) -> Unit
            FINGERPRINT_NODE_RE.matches(token) -> Unit
            token.contains('-') && !token.contains(':') -> {
                // IPv4 range a.b.c.d-e.f.g.h (nicknames/countries/fingerprints
                // contain no '-' per the node-spec grammar).
                val parts = token.split('-')
                val start = parts.getOrNull(0)?.let { TunnelEndpoints.parseIpv4Literal(it) }
                val end = parts.getOrNull(1)?.let { TunnelEndpoints.parseIpv4Literal(it) }
                if (parts.size != 2 || start == null || end == null) {
                    invalidNode(token0, label)
                }
                // Audit ADR-4: reversed ranges are invalid node specs (Tor's
                // behaviour on them is unverified — fail closed at write time,
                // consistent with torrc #1). Unsigned compare: >=128.0.0.0 is
                // negative as a signed Int.
                if (Integer.compareUnsigned(start, end) > 0) {
                    invalidNode(token0, label)
                }
            }
            token.contains(':') -> validateIpv6Node(token, label)
            token.contains('/') -> {
                val parts = token.split('/')
                val prefix = parts.getOrNull(1)?.toIntOrNull()
                if (parts.size != 2 ||
                    TunnelEndpoints.parseIpv4Literal(parts[0]) == null ||
                    prefix == null || prefix !in 0..32
                ) {
                    invalidNode(token0, label)
                }
            }
            TunnelEndpoints.parseIpv4Literal(token) != null -> Unit
            NICKNAME_NODE_RE.matches(token) -> Unit
            else -> invalidNode(token0, label)
        }
    }

    private fun validateIpv6Node(token: String, label: String) {
        val addrPart = token.substringBefore('/')
        val prefixPart = token.substringAfter('/', "").takeIf { token.contains('/') }
        val rangeParts = addrPart.split('-')
        if (rangeParts.size > 2) invalidNode(token, label)
        val parsed = rangeParts.map { part ->
            val bare = part.removeSurrounding("[", "]")
            TunnelEndpoints.parseIpv6LiteralBytes(bare) ?: invalidNode(token, label)
        }
        if (prefixPart != null) {
            val prefix = prefixPart.toIntOrNull()
            if (rangeParts.size != 1 || prefix == null || prefix !in 0..128) {
                invalidNode(token, label)
            }
        }
        // Audit ADR-4: IPv6 range endpoints compare lexicographically as
        // unsigned byte strings; reversed ranges fail closed (see IPv4).
        if (parsed.size == 2 && compareIpv6Bytes(parsed[0], parsed[1]) > 0) {
            invalidNode(token, label)
        }
    }

    private fun compareIpv6Bytes(a: ByteArray, b: ByteArray): Int {
        for (i in 0 until 16) {
            val diff = (a[i].toInt() and 0xff) - (b[i].toInt() and 0xff)
            if (diff != 0) return diff
        }
        return 0
    }

    private fun invalidNode(token: String, label: String): Nothing {
        // Echo at most a truncated preview — prefs are local, but keep the
        // exception (and any log of it) bounded.
        throw IOException("invalid torrc $label node token '${token.take(32)}'")
    }

    // --- Torrc audit #5: user fragment -------------------------------------

    /**
     * Keys a user fragment may never set (lowercase): app invariants —
     * listeners, control plane, ownership tie, logging destination,
     * data/cookie/GeoIP paths, PT exec registration, bridges (managed via
     * prefs + validation), daemon/user sandbox knobs inapplicable on
     * Android. Everything else is deliberate user customization.
     */
    private val USER_FRAGMENT_DENYLIST = setOf(
        "datadirectory", "socksport", "dnsport", "transport", "httptunnelport",
        "controlport", "controlsocket", "controlsocketsgroupwritable",
        "cookieauthentication", "cookieauthfile", "cookieauthfilegroupreadable",
        "__owningcontrollerprocess", "owningcontrollerprocess",
        "clienttransportplugin", "servertransportplugin",
        "bridge", "usebridges", "log",
        "orport", "dirport", "extorport", "pidfile", "runasdaemon",
        "geoipfile", "geoipv6file", "sandbox", "user", "group",
        "disablenetwork", "clientonly", "safelogging",
        "datadirectorygroupreadable", "testingtornetwork", "hashedcontrolpassword",
    )

    // Tor option names are case-insensitive; compare underscore-stripped so
    // spelling variants (Socks_Port, _DataDirectory) cannot slip past.
    private val USER_FRAGMENT_DENYLIST_NORMALIZED: Set<String> =
        USER_FRAGMENT_DENYLIST.map { it.replace("_", "") }.toSet()

    private val FRAGMENT_KEY_RE = Regex("""^([A-Za-z_][A-Za-z0-9_]*)(\s+.*)?$""")

    private const val MAX_FRAGMENT_CHARS = 16_384
    private const val MAX_FRAGMENT_LINES = 128
    private const val MAX_FRAGMENT_LINE_CHARS = 512

    /**
     * Validates + canonicalizes the user torrc fragment (torrc audit #5).
     * Returns "" for blank input; throws [IOException] on denied keys,
     * `%include`/continuation hazards, control chars, or size overflow.
     * Runs both at editor-save time (MainViewModel) and at write() time
     * (defense against corrupted persisted prefs).
     */
    // Public (not internal): the app-module editor validates at save time.
    fun validateUserFragment(raw: String): String {
        if (raw.isBlank()) return ""
        if (raw.length > MAX_FRAGMENT_CHARS) {
            throw IOException("torrc fragment too large (${raw.length} chars)")
        }
        if (raw.any { (it.code < 0x20 && it != '\n' && it != '\r' && it != '\t') || it.code == 0x7F }) {
            throw IOException("torrc fragment contains control characters")
        }
        val lines = raw.lineSequence().map { it.trimEnd() }.toList()
        if (lines.size > MAX_FRAGMENT_LINES) {
            throw IOException("torrc fragment has too many lines (${lines.size})")
        }
        val out = StringBuilder()
        for (line in lines) {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                if (trimmed.isNotEmpty()) out.appendLine(trimmed)
                continue
            }
            if (trimmed.length > MAX_FRAGMENT_LINE_CHARS) {
                throw IOException("torrc fragment line too long (${trimmed.length} chars)")
            }
            if (trimmed.startsWith("%") || trimmed.startsWith("+")) {
                throw IOException("torrc fragment may not use %include/CmdData lines")
            }
            if (trimmed.endsWith("\\")) {
                throw IOException("torrc fragment line ends with continuation backslash")
            }
            val match = FRAGMENT_KEY_RE.matchEntire(trimmed)
                ?: throw IOException("malformed torrc fragment line: '${trimmed.take(32)}'")
            val key = match.groupValues[1]
            if (key.lowercase().replace("_", "") in USER_FRAGMENT_DENYLIST_NORMALIZED) {
                throw IOException("torrc fragment may not set '$key' (app-managed)")
            }
            out.appendLine(trimmed)
        }
        return out.toString()
    }
}
