package ltechnologies.onionphone.onionvpn.core.validation.path

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import androidx.core.content.getSystemService
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import ltechnologies.onionphone.onionvpn.core.model.SocksJavaProxyAuth
import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import ltechnologies.onionphone.onionvpn.core.model.ValidationCheck
import ltechnologies.onionphone.onionvpn.core.model.ValidationStatus
import ltechnologies.onionphone.onionvpn.core.model.net.SecureTorHttp.applyTorClientHardening
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.ResponseBody
import org.json.JSONObject
import timber.log.Timber

/**
 * Proves egress is a Tor exit — not the device ISP/LAN IP (Whonix Reliable IP Hiding +
 * Tor Project check.torproject.org).
 *
 * Fetches [https://check.torproject.org/api/ip] over the **probe** Tor SocksPort
 * (SessionGroup PROBE / onionmasq sidecar IsolationToken `probe`)
 * and compares the reported IP to every non-VPN interface address Android still exposes
 * (Tor VPN Threat Model §5.1.1 — apps can see those; egress must not equal them).
 *
 * Java [Proxy.Type.SOCKS] needs [Authenticator] for USERNAME/PASSWORD — the onionmasq
 * sidecar rejects empty credentials (0.3.52+). TorPathValidator already uses Socks5Client.
 */
object ExitIpValidator {
    private const val TOR_CHECK_URL = "https://check.torproject.org/api/ip"
    /** Exit-ip JSON is ~200 bytes; cap guards against unbounded .string() allocation. */
    private const val MAX_RESPONSE_BYTES = 64 * 1024
    private val IPV4_REGEX = Regex("""^(\d{1,3}\.){3}\d{1,3}$""")
    /** Single-entry client cache keyed by (host, port); displaced clients evicted. */
    private val cachedClient = AtomicReference<Pair<Pair<String, Int>, OkHttpClient>?>(null)

    suspend fun validate(
        context: Context,
        socksHost: String = TunnelEndpoints.LOOPBACK,
        socksPort: Int = TunnelEndpoints.TOR_SOCKS_PORT,
        socksUser: String = TunnelEndpoints.SOCKS_PROBE_USER,
        socksPass: String = TunnelEndpoints.socksProbePass(),
    ): List<ValidationCheck> = withContext(Dispatchers.IO) {
        val underlying = collectUnderlyingAddresses(context)
        // Soft-fail on unconfigured port: fetchTorCheck's credential
        // dispatch requires port > 0 and would throw out of validate(),
        // failing the whole TunnelValidator await instead of one check.
        val egress = if (socksPort > 0) {
            fetchTorCheck(socksHost, socksPort, socksUser, socksPass)
        } else {
            TorCheckResult(null, null, "Tor probe SOCKS not configured")
        }
        buildList {
            add(checkEgressNotLocal(egress, underlying))
            add(checkReportedAsTor(egress))
            add(checkVpnOnlyAddresses(context))
        }.also { checks ->
            checks.filter { it.status == ValidationStatus.Fail }.forEach { check ->
                Timber.e("Request FAIL [%s] %s: %s", check.id, check.label, check.detail)
            }
        }
    }

    private data class TorCheckResult(
        val ip: String?,
        val isTor: Boolean?,
        val error: String? = null,
    )

    private fun fetchTorCheck(
        socksHost: String,
        socksPort: Int,
        socksUser: String,
        socksPass: String,
    ): TorCheckResult {
        val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress(socksHost, socksPort))
        val key = socksHost to socksPort
        val client = cachedClient.get()?.takeIf { it.first == key }?.second
            ?: OkHttpClient.Builder()
                .proxy(proxy)
                .dns(TorSocksDns)
                // Tor SocksTimeout anchor (120s): SOCKS CONNECT may build a
                // cold circuit for the full budget. callTimeout caps the
                // total (connect + TLS + HTTP) — 60s false-Failed cold
                // circuits before. Runs concurrently with other validation
                // checks (TunnelValidator.validateAll), so 120s fits the
                // outer VALIDATION_TIMEOUT envelope as max(), not sum.
                .connectTimeout(120, TimeUnit.SECONDS)
                .readTimeout(120, TimeUnit.SECONDS)
                .writeTimeout(45, TimeUnit.SECONDS)
                .callTimeout(120, TimeUnit.SECONDS)
                .retryOnConnectionFailure(true)
                .applyTorClientHardening()
                .build()
                .also { built ->
                    val prev = cachedClient.getAndSet(key to built)
                    if (prev != null && prev.first != key) {
                        evictQuietly(prev.second)
                    }
                }
        return SocksJavaProxyAuth.withCredentials(socksUser, socksPass, socksPort) {
            try {
                val body = client.newCall(
                    Request.Builder().url(TOR_CHECK_URL).header("User-Agent", "OnionVPN").build(),
                ).execute().use { response ->
                    if (!response.isSuccessful) {
                        return@use null to "HTTP ${response.code}"
                    }
                    val text = response.body.readCappedText(MAX_RESPONSE_BYTES)
                        ?: return@use null to "oversized exit-ip response"
                    text to null
                }
                val err = body.second
                if (err != null) {
                    return@withCredentials TorCheckResult(null, null, err)
                }
                val json = JSONObject(body.first.orEmpty())
                TorCheckResult(
                    ip = json.optString("IP").takeIf { it.isNotBlank() },
                    isTor = if (json.has("IsTor")) json.getBoolean("IsTor") else null,
                )
            } catch (error: Exception) {
                Timber.w(error, "Tor exit IP check soft-miss")
                TorCheckResult(null, null, error.message ?: "check.torproject.org unreachable")
            }
        }
    }

    /** Release a displaced cached client's pooled connections + dispatcher threads. */
    private fun evictQuietly(client: OkHttpClient) {
        runCatching { client.connectionPool.evictAll() }
        runCatching { client.dispatcher.executorService.shutdown() }
    }

    /** Read at most [maxBytes] of body as UTF-8; null when absent/oversize. */
    private fun ResponseBody?.readCappedText(maxBytes: Int): String? {
        val body = this ?: return null
        if (body.contentLength() > maxBytes) return null
        val source = body.source()
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        while (true) {
            val n = source.read(buf)
            if (n == -1) break
            total += n
            if (total > maxBytes) return null
            out.write(buf, 0, n)
        }
        return String(out.toByteArray(), Charsets.UTF_8)
    }

    private fun checkEgressNotLocal(
        egress: TorCheckResult,
        underlying: Set<String>,
    ): ValidationCheck {
        val ip = egress.ip
                if (ip == null) {
            return ValidationCheck(
                id = "tor.exit.ip",
                label = "Egress IP is Tor exit (not ISP/LAN)",
                status = ValidationStatus.Fail,
                // Soft flake (SOCKS RST / check.torproject timeout) — not a leak signal.
                detail = egress.error ?: "No IP from check.torproject.org via SOCKS",
                tripsKillSwitch = false,
            )
        }
        if (isPrivateOrLocal(ip)) {
            return ValidationCheck(
                id = "tor.exit.ip",
                label = "Egress IP is Tor exit (not ISP/LAN)",
                status = ValidationStatus.Fail,
                // OPSEC: never embed raw egress/ISP IPs in UI detail / logs.
                detail = "Egress is private/local — clearnet leak or misroute",
                tripsKillSwitch = true,
            )
        }
        if (ip in underlying) {
            return ValidationCheck(
                id = "tor.exit.ip",
                label = "Egress IP is Tor exit (not ISP/LAN)",
                status = ValidationStatus.Fail,
                detail = "Egress equals device non-VPN address — ISP IP leak",
                tripsKillSwitch = true,
            )
        }
        val underlyingPublic = underlying.filter { !isPrivateOrLocal(it) }
        return ValidationCheck(
            id = "tor.exit.ip",
            label = "Egress IP is Tor exit (not ISP/LAN)",
            status = ValidationStatus.Pass,
            detail = if (underlyingPublic.isEmpty()) {
                "exit≠ISP (no public non-VPN address seen)"
            } else {
                "exit≠ISP (${underlyingPublic.size} public non-VPN address(es))"
            },
            tripsKillSwitch = true,
        )
    }

    private fun checkReportedAsTor(egress: TorCheckResult): ValidationCheck {
        return when (egress.isTor) {
            true -> ValidationCheck(
                id = "tor.exit.istor",
                label = "check.torproject.org IsTor=true",
                status = ValidationStatus.Pass,
                detail = "API confirms Tor exit",
                tripsKillSwitch = true,
            )
            false -> ValidationCheck(
                id = "tor.exit.istor",
                label = "check.torproject.org IsTor=true",
                status = ValidationStatus.Fail,
                detail = "IsTor=false — Soft warn (API/unlisted exit); " +
                    "Hard only if egress equals ISP (tor.exit.ip)",
                tripsKillSwitch = false,
            )
            null -> ValidationCheck(
                id = "tor.exit.istor",
                label = "check.torproject.org IsTor=true",
                status = ValidationStatus.Skipped,
                detail = egress.error ?: "IsTor field missing",
                tripsKillSwitch = false,
            )
        }
    }

    private fun checkVpnOnlyAddresses(context: Context): ValidationCheck {
        val cm = context.getSystemService<ConnectivityManager>()
            ?: return ValidationCheck(
                id = "vpn.address.not.public",
                label = "VPN addresses are virtual (not ISP)",
                status = ValidationStatus.Skipped,
                detail = "ConnectivityManager unavailable",
                tripsKillSwitch = false,
            )

        val vpnAddrs = cm.allNetworks.flatMap { network ->
            val caps = cm.getNetworkCapabilities(network) ?: return@flatMap emptyList()
            if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@flatMap emptyList()
            cm.getLinkProperties(network)?.linkAddresses.orEmpty().mapNotNull { la ->
                la.address.hostAddress?.substringBefore('%')
            }
        }.toSet()

        if (vpnAddrs.isEmpty()) {
            return ValidationCheck(
                id = "vpn.address.not.public",
                label = "VPN addresses are virtual (not ISP)",
                status = ValidationStatus.Fail,
                detail = "No VPN link addresses found (CM race while TUN up) — Soft",
                tripsKillSwitch = false,
            )
        }

        val expected = setOf(
            TunnelEndpoints.VPN_CLIENT_ADDRESS,
            TunnelEndpoints.VPN_CLIENT_ADDRESS_V6,
        )
        // Hard only when a public/ISP address appears on a VPN iface (clearnet misbind).
        // Extra private/link-local/ULA (e.g. 169.254.x, fc00::) from OS/CM is Soft noise —
        // GrapheneOS / Always-on often expose such addrs alongside 10.8.0.2.
        val publicOnVpn = vpnAddrs.filter { !isPrivateOrLocal(it) }
        val unexpectedPrivate = vpnAddrs.filter { addr ->
            addr !in expected && !isOnionVpnVirtual(addr) && isPrivateOrLocal(addr)
        }

        return if (publicOnVpn.isEmpty()) {
            ValidationCheck(
                id = "vpn.address.not.public",
                label = "VPN addresses are virtual (not ISP)",
                status = ValidationStatus.Pass,
                // OPSEC: never embed raw VPN / link addresses in Status UI detail.
                detail = buildString {
                    append("vpnAddrs=${vpnAddrs.size} (all private/virtual)")
                    if (unexpectedPrivate.isNotEmpty()) {
                        append("; unexpectedPrivate=${unexpectedPrivate.size}")
                    }
                },
                tripsKillSwitch = true,
            )
        } else {
            ValidationCheck(
                id = "vpn.address.not.public",
                label = "VPN addresses are virtual (not ISP)",
                status = ValidationStatus.Fail,
                detail = "publicOnVpn=${publicOnVpn.size} of vpnAddrs=${vpnAddrs.size} — ISP/public on VPN iface",
                tripsKillSwitch = true,
            )
        }
    }

    private fun collectUnderlyingAddresses(context: Context): Set<String> {
        val cm = context.getSystemService<ConnectivityManager>() ?: return emptySet()
        return cm.allNetworks.flatMap { network ->
            val caps = cm.getNetworkCapabilities(network) ?: return@flatMap emptyList()
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                return@flatMap emptyList()
            }
            cm.getLinkProperties(network)?.linkAddresses.orEmpty().mapNotNull { la ->
                la.address.hostAddress?.substringBefore('%')
            }
        }.toSet()
    }

    private fun isOnionVpnVirtual(host: String): Boolean {
        if (host == TunnelEndpoints.VPN_CLIENT_ADDRESS) return true
        if (host == TunnelEndpoints.VPN_CLIENT_ADDRESS_V6) return true
        if (host.startsWith("10.8.0.")) return true
        if (host.startsWith("fd00:8:8:8:", ignoreCase = true)) return true
        // IPv4 link-local / IPv6 ULA often appear on VPN LinkProperties (not ISP egress).
        if (host.startsWith("169.254.")) return true
        if (host.startsWith("fc", ignoreCase = true) || host.startsWith("fd", ignoreCase = true)) {
            return true
        }
        if (host.startsWith("100.")) {
            val parts = host.split('.')
            if (parts.size == 4) {
                val second = parts[1].toIntOrNull() ?: return false
                return second in 64..127
            }
        }
        return false
    }

    fun isPrivateOrLocal(host: String): Boolean {
        if (host == "::1" || host == "127.0.0.1" || host.startsWith("127.")) return true
        if (host.startsWith("fe80:", ignoreCase = true)) return true
        if (host.startsWith("fc", ignoreCase = true) || host.startsWith("fd", ignoreCase = true)) {
            return true
        }
        if (!IPV4_REGEX.matches(host)) {
            return false
        }
        return try {
            val addr = InetAddress.getByName(host)
            addr.isAnyLocalAddress || addr.isLoopbackAddress ||
                addr.isLinkLocalAddress || addr.isSiteLocalAddress ||
                isOnionVpnVirtual(host) ||
                host.startsWith("100.")
        } catch (_: Exception) {
            false
        }
    }
}
