package ltechnologies.onionphone.onionvpn.core.validation.path

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import ltechnologies.onionphone.onionvpn.core.model.ValidationCheck
import ltechnologies.onionphone.onionvpn.core.model.ValidationStatus
import ltechnologies.onionphone.onionvpn.core.vpn.forwarder.Socks5Client
import timber.log.Timber

object TorPathValidator {
    private val txidRandom = SecureRandom()

    suspend fun validate(
        socksHost: String = TunnelEndpoints.LOOPBACK,
        socksPort: Int = TunnelEndpoints.TOR_SOCKS_PORT,
        dnsPort: Int = TunnelEndpoints.TOR_DNS_PORT,
        dnsPortIsBootstrapRelay: Boolean = false,
    ): List<ValidationCheck> = withContext(Dispatchers.IO) {
        val dnsCheck = if (dnsPortIsBootstrapRelay) {
            checkDnsBootstrap(socksHost, dnsPort)
        } else {
            checkDnsPort("tor.dnsport", "Tor DNSPort reachable (UDP)", socksHost, dnsPort)
        }
        listOf(
            checkTcp("tor.socks", "Tor SOCKS reachable", socksHost, socksPort),
            dnsCheck,
            checkRemoteDns(socksHost, socksPort),
        ).also { checks ->
            checks.filter { it.status == ValidationStatus.Fail }.forEach { check ->
                Timber.e("Request FAIL [%s] %s: %s", check.id, check.label, check.detail)
            }
        }
    }

    /** Local SOCKS TCP only — used by hard-gate after full validation timeout. */
    fun validateSocksOnly(
        socksHost: String = TunnelEndpoints.LOOPBACK,
        socksPort: Int = TunnelEndpoints.TOR_SOCKS_PORT,
    ): ValidationCheck = checkTcp("tor.socks", "Tor SOCKS reachable", socksHost, socksPort)

    /** SOCKS5A CONNECT proof (hostname via Tor) — Soft Fail must not Block working Tor. */
    fun validateSocks5a(
        socksHost: String = TunnelEndpoints.LOOPBACK,
        socksPort: Int = TunnelEndpoints.TOR_SOCKS_PORT,
    ): ValidationCheck = checkRemoteDns(socksHost, socksPort)

    /**
     * SOCKS5A CONNECT to a well-known v3 onion — Soft Fail only (HS rendezvous can be slow
     * or briefly unavailable; must not trip kill-switch).
     */
    fun validateOnionService(
        socksHost: String = TunnelEndpoints.LOOPBACK,
        socksPort: Int = TunnelEndpoints.TOR_SOCKS_PORT,
    ): ValidationCheck = checkOnionService(socksHost, socksPort)

    /**
     * Validates Arti runtime status file written by
     * [ltechnologies.onionphone.onionvpn.core.tor.arti.ArtiRuntime].
     */
    fun validateArtiStatusContent(
        config: String,
        source: String,
        socksPort: Int? = null,
        dnsPort: Int? = null,
    ): ValidationCheck {
        val engineOk = config.contains("engine=arti")
        val readyOk = config.contains("ready=1")
        val socksOk = if (socksPort != null) {
            hasStatusIntField(config, "socks", socksPort)
        } else {
            Regex("""socks=\d+""").containsMatchIn(config)
        }
        val dnsOk = if (dnsPort != null) {
            hasStatusIntField(config, "dns", dnsPort)
        } else {
            Regex("""dns=\d+""").containsMatchIn(config)
        }
        val sharedOk = config.contains("shared_socks=1")
        val automapOk = config.contains("synthesize_onion_automap=1")
        val onionAddrsOk = config.contains("allow_onion_addrs=1") ||
            !config.contains("allow_onion_addrs=") // older status files pre-onion fix
        val authIsoOk = config.contains("socks_auth_isolation=1") ||
            !config.contains("socks_auth_isolation=") // older status files
        val ok = engineOk && readyOk && socksOk && dnsOk && sharedOk && automapOk &&
            onionAddrsOk && authIsoOk
        return ValidationCheck(
            id = "tor.arti.status",
            label = "Arti runtime status",
            status = if (ok) ValidationStatus.Pass else ValidationStatus.Fail,
            detail = "$source: engine=$engineOk ready=$readyOk socks=$socksOk dns=$dnsOk " +
                "shared=$sharedOk synthAutomap=$automapOk allowOnion=$onionAddrsOk " +
                "authIso=$authIsoOk" +
                (if (socksPort != null) " ports=$socksPort/$dnsPort" else ""),
            tripsKillSwitch = !readyOk,
        )
    }

    fun validateTorrcContent(
        config: String,
        source: String,
        socksPort: Int? = null,
        dnsPort: Int? = null,
    ): ValidationCheck {
        val loopback = TunnelEndpoints.LOOPBACK
        val hasSocks = if (socksPort != null) {
            hasTorPortLine(config, "SOCKSPort", loopback, socksPort)
        } else {
            config.contains("SOCKSPort $loopback:")
        }
        val hasDns = if (dnsPort != null) {
            hasTorPortLine(config, "DNSPort", loopback, dnsPort)
        } else {
            config.contains("DNSPort $loopback:")
        }
        val safeSocksOff = config.contains("SafeSocks 0")
        val clientOnly = config.contains("ClientOnly 1")
        val entryGuards = config.contains("UseEntryGuards 1")
        val rejectInternal = config.contains("ClientRejectInternalAddresses 1")
        val safeLogging = config.contains("SafeLogging 1")
        val refuseUnknownExits = config.contains("RefuseUnknownExits 1")
        val controlSocket = config.contains("ControlSocket ") && config.contains("CookieAuthentication 1")
        // SocksTimeout must match Tor SocksTimeout anchor (120s) so SOCKS clients don't
        // outlive circuit-build capability. Tor config uses space separation (no =).
        val socksTimeoutVal = Regex("""SocksTimeout\s+([1-9][0-9]*)""").find(config)?.groupValues
            ?.getOrNull(1)?.toIntOrNull() ?: 0
        val socksTimeoutOk = socksTimeoutVal >= 120
        val socksIsolation = config.contains("IsolateDestAddr") &&
            config.contains("IsolateSOCKSAuth") &&
            config.contains("IsolateClientAddr") &&
            config.contains("IsolateClientProtocol")
        val appsNoDestPortStorm = config.lineSequence()
            .filter { it.startsWith("SOCKSPort ") && it.contains("SessionGroup=${TunnelEndpoints.SESSION_GROUP_APPS}") }
            .any {
                it.contains("KeepAliveIsolateSOCKSAuth") &&
                    !it.contains("IsolateDestPort") &&
                    !it.contains("IsolateClientAddr")
            }
        val socksPolicy = config.contains("SocksPolicy accept 127.0.0.1") &&
            config.contains("SocksPolicy reject *")
        // Apps + DNSCrypt + probe SocksPorts (path-spec proxy-address isolation).
        val multiSocks = config.lineSequence().count { it.startsWith("SOCKSPort ") } >= 3
        val hasProbeGroup = config.contains("SessionGroup=${TunnelEndpoints.SESSION_GROUP_PROBE}")
        val keepAliveOnApps = config.lineSequence()
            .filter { it.startsWith("SOCKSPort ") && it.contains("SessionGroup=${TunnelEndpoints.SESSION_GROUP_APPS}") }
            .any { it.contains("KeepAliveIsolateSOCKSAuth") }
        val guardsOk = config.contains("NumEntryGuards 2") && config.contains("NumPrimaryGuards 2")
        // TorConfigWriter uses 96; keep 48/32 for older runtime torrc still in the field.
        val pendingOk = config.contains("MaxClientCircuitsPending 96") ||
            config.contains("MaxClientCircuitsPending 48") ||
            config.contains("MaxClientCircuitsPending 32")
        val ok = hasSocks && hasDns && safeSocksOff && clientOnly &&
            entryGuards && socksIsolation && socksPolicy && multiSocks &&
            hasProbeGroup && keepAliveOnApps && appsNoDestPortStorm &&
            guardsOk && pendingOk &&
            rejectInternal && safeLogging &&
            refuseUnknownExits && controlSocket && socksTimeoutOk
        return ValidationCheck(
            id = "tor.config.content",
            label = "Tor torrc (runtime)",
            status = if (ok) ValidationStatus.Pass else ValidationStatus.Fail,
            detail = "$source: socks=$hasSocks dns=$hasDns multiSocks=$multiSocks " +
                "probeGroup=$hasProbeGroup keepAliveApps=$keepAliveOnApps " +
                "appsNoDestPort=$appsNoDestPortStorm guards2=$guardsOk pendingOk=$pendingOk " +
                "SafeSocks0=$safeSocksOff ControlSocket=$controlSocket RejectInternal=$rejectInternal " +
                "SafeLogging=$safeLogging RefuseUnknownExits=$refuseUnknownExits " +
                "SocksPolicy=$socksPolicy EntryGuards=$entryGuards Isolation=$socksIsolation " +
                "socksTimeoutOk=$socksTimeoutOk ($socksTimeoutVal s)" +
                (if (socksPort != null) " ports=$socksPort/$dnsPort" else ""),
        )
    }

    private fun checkDnsPort(id: String, label: String, host: String, port: Int): ValidationCheck {
        return try {
            DatagramSocket(0, InetAddress.getByName(TunnelEndpoints.LOOPBACK)).use { socket ->
                // Exit resolve via DNSPort can exceed 5s on cold circuits ("Poll timed out").
                socket.soTimeout = DNS_PORT_TIMEOUT_MS
                val target = InetAddress.getByName(host)
                socket.connect(target, port)
                val query = minimalDnsQuery()
                socket.send(DatagramPacket(query, query.size, target, port))
                val response = DatagramPacket(ByteArray(512), 512)
                socket.receive(response)
                val data = response.data
                if (response.length < 12 ||
                    data[0] != query[0] || data[1] != query[1] ||
                    (data[2].toInt() and 0x80) == 0
                ) {
                    error("DNSPort UDP TXID/QR mismatch")
                }
            }
            ValidationCheck(id, label, ValidationStatus.Pass, "$host:$port (UDP)")
        } catch (error: Exception) {
            ValidationCheck(
                id,
                label,
                ValidationStatus.Fail,
                error.message ?: "unreachable",
                tripsKillSwitch = false,
            )
        }
    }

    /**
     * DNSCrypt `force_tcp` bootstrap: prefer TCP DNS answer, fall back to UDP
     * (Arti dns-proxy UDP + app TCP adapter, or onionmasq dual-stack relay).
     */
    private fun checkDnsBootstrap(host: String, port: Int): ValidationCheck {
        val tcp = runCatching {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(host, port), 3_000)
                socket.soTimeout = DNS_PORT_TIMEOUT_MS
                val query = minimalDnsQuery()
                val out = java.io.DataOutputStream(socket.getOutputStream())
                out.writeShort(query.size)
                out.write(query)
                out.flush()
                val inp = java.io.DataInputStream(socket.getInputStream())
                val len = inp.readUnsignedShort()
                if (len < 12 || len > 4_096) error("bad TCP DNS len=$len")
                val resp = ByteArray(len)
                inp.readFully(resp)
                if (resp[0] != query[0] || resp[1] != query[1] ||
                    (resp[2].toInt() and 0x80) == 0
                ) {
                    error("TXID/QR mismatch")
                }
            }
            ValidationCheck(
                id = "tor.dns.bootstrap_relay",
                label = "DNSCrypt bootstrap (TCP DNS via Tor resolve/DoH)",
                status = ValidationStatus.Pass,
                detail = "$host:$port (TCP)",
            )
        }.getOrElse { err ->
            ValidationCheck(
                id = "tor.dns.bootstrap_relay",
                label = "DNSCrypt bootstrap (TCP DNS via Tor resolve/DoH)",
                status = ValidationStatus.Fail,
                detail = err.message ?: "TCP unreachable",
                tripsKillSwitch = false,
            )
        }
        if (tcp.status == ValidationStatus.Pass) return tcp
        val udp = checkDnsPort(
            "tor.dns.bootstrap_relay",
            "DNSCrypt bootstrap (UDP DNS via Tor resolve/DoH)",
            host,
            port,
        )
        return if (udp.status == ValidationStatus.Pass) {
            udp
        } else {
            tcp.copy(detail = "TCP: ${tcp.detail}; UDP: ${udp.detail}")
        }
    }

    private fun checkTcp(id: String, label: String, host: String, port: Int): ValidationCheck {
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(host, port), 3_000)
            }
            ValidationCheck(id, label, ValidationStatus.Pass, "$host:$port")
        } catch (error: Exception) {
            ValidationCheck(
                id,
                label,
                ValidationStatus.Fail,
                error.message ?: "unreachable",
                tripsKillSwitch = id == "tor.socks",
            )
        }
    }

    /**
     * SOCKS5A via [Socks5Client] with probe IsolateSOCKSAuth tokens.
     * Java [java.net.Proxy] SOCKS often stalls / mis-auths against our SocksPorts.
     */
    private fun checkRemoteDns(host: String, port: Int): ValidationCheck {
        return try {
            Socks5Client(
                proxyHost = host,
                proxyPort = port,
                username = TunnelEndpoints.SOCKS_PROBE_USER,
                password = TunnelEndpoints.socksProbePass(),
                connectTimeoutMs = REMOTE_DNS_TIMEOUT_MS,
                // Parallelized in TunnelValidator.validateAll — full Tor
                // SocksTimeout budget (see REMOTE_DNS_TIMEOUT_MS).
                handshakeTimeoutMs = REMOTE_DNS_TIMEOUT_MS,
            ).connect("example.com", 80).use { /* handshake + CONNECT OK */ }
            ValidationCheck(
                id = "tor.remote.dns",
                label = "SOCKS5A remote DNS via Tor",
                status = ValidationStatus.Pass,
                detail = "Resolved example.com through SOCKS5A (probe auth)",
            )
        } catch (error: Exception) {
            ValidationCheck(
                id = "tor.remote.dns",
                label = "SOCKS5A remote DNS via Tor",
                status = ValidationStatus.Fail,
                detail = error.message ?: "remote DNS failed",
                tripsKillSwitch = false,
            )
        }
    }

    private fun checkOnionService(host: String, port: Int): ValidationCheck {
        val onion = TunnelEndpoints.WELL_KNOWN_ONION_DDG
        return try {
            Socks5Client(
                proxyHost = host,
                proxyPort = port,
                username = TunnelEndpoints.SOCKS_PROBE_USER,
                password = TunnelEndpoints.socksProbePass(),
                connectTimeoutMs = ONION_CONNECT_TIMEOUT_MS,
                handshakeTimeoutMs = ONION_CONNECT_TIMEOUT_MS,
            ).connect(onion, 80).use { /* HS CONNECT OK */ }
            ValidationCheck(
                id = "tor.onion.socks5a",
                label = "SOCKS5A .onion (native HS client)",
                status = ValidationStatus.Pass,
                detail = "Connected .onion:80 via SOCKS5A (probe auth)",
            )
        } catch (error: Exception) {
            ValidationCheck(
                id = "tor.onion.socks5a",
                label = "SOCKS5A .onion (native HS client)",
                status = ValidationStatus.Fail,
                detail = "onion CONNECT failed",
                tripsKillSwitch = false,
            )
        }
    }

    private fun minimalDnsQuery(): ByteArray {
        val id = txidRandom.nextInt(0x10000)
        return byteArrayOf(
        (id shr 8).toByte(), id.toByte(),
        0x01, 0x00,
        0x00, 0x01,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        0x07, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(),
        'm'.code.toByte(), 'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
        0x03, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
        0x00, 0x01,
        0x00, 0x01,
        )
    }

    /** Exact `Directive 127.0.0.1:port` — avoids `:1` matching `:19050`. */
    private fun hasTorPortLine(config: String, directive: String, host: String, port: Int): Boolean {
        val prefix = "$directive $host:$port"
        return config.lineSequence().any { line ->
            val trimmed = line.trim()
            trimmed == prefix || trimmed.startsWith("$prefix ")
        }
    }

    private fun hasStatusIntField(config: String, key: String, value: Int): Boolean {
        val expected = "$key=$value"
        return config.lineSequence().any { line ->
            val trimmed = line.trim()
            trimmed == expected || trimmed.startsWith("$expected ")
        }
    }

    private const val DNS_PORT_TIMEOUT_MS = 15_000
    /**
     * Tor SocksTimeout anchor (120s). These checks run concurrently in
     * [ltechnologies.onionphone.onionvpn.core.validation.TunnelValidator.validateAll],
     * so wall time is max(checks) — each gets the full cold-circuit budget.
     * (Previously 25s/45s sequential workarounds that false-Failed on cold
     * circuits; the outer VALIDATION_TIMEOUT hard-gate catches overruns.)
     */
    private const val REMOTE_DNS_TIMEOUT_MS = 120_000
    /** Hidden-service rendezvous often exceeds clearnet SOCKS CONNECT time. */
    private const val ONION_CONNECT_TIMEOUT_MS = 120_000
}
