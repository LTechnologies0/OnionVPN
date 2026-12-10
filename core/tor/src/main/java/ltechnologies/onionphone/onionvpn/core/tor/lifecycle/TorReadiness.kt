package ltechnologies.onionphone.onionvpn.core.tor.lifecycle

import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import ltechnologies.onionphone.onionvpn.core.model.TunnelRuntimePorts
import ltechnologies.onionphone.onionvpn.core.model.observability.OpTrace
import timber.log.Timber

/**
 * Package `lifecycle` — SOCKS/DNSPort readiness probes for the Tor start pipeline.
 *
 * Separated from control so listener checks stay testable without ControlSocket.
 * Used by [ltechnologies.onionphone.onionvpn.core.tor.TorProcessManager] step 6.
 */

/**
 * Local listener probes used after control bootstrap (pipeline step 6).
 *
 * SOCKS TCP accepts early; DNSPort may listen but not answer queries until bootstrap
 * finishes — never require a successful DNS reply before bootstrap is done.
 *
 * DNSCrypt uses `force_tcp = true`, so [isDnsPortTcpReady] matters for Arti bootstrap
 * (Arti stock dns-proxy is UDP-only; OnionVPN binds a TCP DNS adapter on the same port).
 */
object TorReadiness {
    private val txidRandom = SecureRandom()

    /** TCP connect to loopback SOCKS. Throws on failure. */
    fun assertSocksReady(port: Int, timeoutMs: Int = 800) {
        Timber.v("SOCKS readiness probe :%d timeoutMs=%d", port, timeoutMs)
        try {
            Socket().use { socket ->
                socket.connect(
                    InetSocketAddress(TunnelEndpoints.LOOPBACK, port),
                    timeoutMs,
                )
            }
        } catch (e: Exception) {
            Timber.d(e, "SOCKS not ready :%d", port)
            throw e
        }
    }

    /** True when a SOCKS TCP connect succeeds. */
    fun isSocksReady(port: Int, timeoutMs: Int = 800): Boolean =
        runCatching { assertSocksReady(port, timeoutMs) }.isSuccess

    /**
     * Minimal DNS query to Tor DNSPort (UDP).
     * @throws Exception on send/receive failure or timeout
     */
    fun assertDnsPortReady(port: Int, timeoutMs: Int = 8_000) {
        Timber.v("DNSPort UDP readiness probe :%d timeoutMs=%d", port, timeoutMs)
        try {
            DatagramSocket(0, InetAddress.getByName(TunnelEndpoints.LOOPBACK)).use { socket ->
                socket.soTimeout = timeoutMs
                val target = InetAddress.getByName(TunnelEndpoints.LOOPBACK)
                // Connected UDP: kernel filters to the DNSPort peer (and surfaces
                // ICMP errors), so a local app cannot answer on the probe port.
                socket.connect(target, port)
                val query = minimalQueryWithRandomId()
                socket.send(DatagramPacket(query, query.size, target, port))
                val response = DatagramPacket(ByteArray(512), 512)
                socket.receive(response)
                val data = response.data
                if (response.length < 12 ||
                    data[0] != query[0] || data[1] != query[1] ||
                    (data[2].toInt() and 0x80) == 0
                ) {
                    throw IllegalStateException("DNSPort UDP answer TXID/QR mismatch")
                }
            }
        } catch (e: Exception) {
            Timber.d(e, "DNSPort UDP not ready :%d", port)
            throw e
        }
    }

    fun isDnsPortReady(port: Int, timeoutMs: Int = 1_500): Boolean =
        runCatching { assertDnsPortReady(port, timeoutMs) }.isSuccess

    /**
     * DNS-over-TCP (RFC 1035 length-prefixed) — what DNSCrypt hits with `force_tcp`.
     * @throws Exception on connect / framing / timeout
     */
    fun assertDnsPortTcpReady(port: Int, timeoutMs: Int = 8_000) {
        Timber.v("DNSPort TCP readiness probe :%d timeoutMs=%d", port, timeoutMs)
        try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(TunnelEndpoints.LOOPBACK, port), timeoutMs.coerceAtLeast(500))
                socket.soTimeout = timeoutMs
                val query = minimalQueryWithRandomId()
                val out = DataOutputStream(socket.getOutputStream())
                out.writeShort(query.size)
                out.write(query)
                out.flush()
                val inp = DataInputStream(socket.getInputStream())
                val len = inp.readUnsignedShort()
                if (len < 12 || len > 4_096) {
                    throw IllegalStateException("DNS TCP answer length=$len")
                }
                val resp = ByteArray(len)
                inp.readFully(resp)
                if (resp[0] != query[0] || resp[1] != query[1] ||
                    (resp[2].toInt() and 0x80) == 0
                ) {
                    throw IllegalStateException("DNS TCP answer TXID/QR mismatch")
                }
            }
        } catch (e: Exception) {
            Timber.d(e, "DNSPort TCP not ready :%d", port)
            throw e
        }
    }

    fun isDnsPortTcpReady(port: Int, timeoutMs: Int = 1_500): Boolean =
        runCatching { assertDnsPortTcpReady(port, timeoutMs) }.isSuccess

    /** UDP or TCP DNS answer — true when either path works. */
    fun isDnsPortAnyReady(port: Int, timeoutMs: Int = 1_500): Boolean =
        isDnsPortTcpReady(port, timeoutMs) || isDnsPortReady(port, timeoutMs)

    /**
     * Apps + DNSCrypt + probe + OpenVPN SocksPorts accept TCP.
     *
     * **C Tor only** — torrc opens these SocksPorts before bootstrap completes.
     * Do **not** use for Arti start: DNSCrypt/probe/OVPN ports are opened later by
     * [ltechnologies.onionphone.onionvpn.core.vpn.forwarder.ArtiSocksRoleMux] (chicken-egg
     * deadlock / 180s timeout). Use [isPrimarySocksReady] for Arti.
     */
    fun assertSocksPortsReady(ports: TunnelRuntimePorts, includeOpenVpnSocks: Boolean = true) {
        OpTrace.debug(
            "tor",
            "assertSocksPortsReady socks=${ports.torSocksPort} " +
                "dnscrypt=${ports.torDnsCryptSocksPort} probe=${ports.torProbeSocksPort} " +
                "ovpn=${if (includeOpenVpnSocks) ports.torOpenVpnSocksPort.toString() else "off"}",
        )
        assertSocksReady(ports.torSocksPort)
        assertSocksReady(ports.torDnsCryptSocksPort)
        assertSocksReady(ports.torProbeSocksPort)
        // Torrc audit #11: torrc only opens the OVPN listener when
        // OpenVPN-over-Tor is enabled — probing it otherwise would
        // never succeed and stall the bootstrap wait.
        if (includeOpenVpnSocks) {
            assertSocksReady(ports.torOpenVpnSocksPort)
        }
    }

    /** @see assertSocksPortsReady */
    fun areSocksPortsReady(ports: TunnelRuntimePorts, includeOpenVpnSocks: Boolean = true): Boolean =
        isSocksReady(ports.torSocksPort) &&
            isSocksReady(ports.torDnsCryptSocksPort) &&
            isSocksReady(ports.torProbeSocksPort) &&
            (!includeOpenVpnSocks || isSocksReady(ports.torOpenVpnSocksPort))

    /**
     * Native Tor/Arti SOCKS only (not DNSCrypt/probe role-mux listen ports).
     * Use for Arti start/readiness/network soft recovery — [ArtiSocksRoleMux] opens the
     * other ports after [ltechnologies.onionphone.onionvpn.core.tor.arti.ArtiRuntime] returns.
     */
    fun isPrimarySocksReady(ports: TunnelRuntimePorts): Boolean =
        isSocksReady(ports.torSocksPort)

    /**
     * True when apps + DNSCrypt + probe SocksPorts and DNSPort all respond.
     *
     * @throws Exception from the first failing probe
     */
    fun assertAllListenersReady(ports: TunnelRuntimePorts, includeOpenVpnSocks: Boolean = true) {
        OpTrace.info("tor", "assertAllListenersReady dns=${ports.torDnsPort}")
        assertSocksPortsReady(ports, includeOpenVpnSocks)
        assertDnsPortReady(ports.torDnsPort)
        OpTrace.info("tor", "all Tor listeners ready")
    }

    private fun minimalQueryWithRandomId(): ByteArray {
        val id = txidRandom.nextInt(0x10000)
        return MINIMAL_DNS_QUERY.copyOf().also {
            it[0] = (id shr 8).toByte()
            it[1] = id.toByte()
        }
    }

    private val MINIMAL_DNS_QUERY = byteArrayOf(
        0x00, 0x01,
        0x01, 0x00,
        0x00, 0x01,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        0x07, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(),
        'm'.code.toByte(), 'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
        0x03, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
        0x00,
        0x00, 0x01,
        0x00, 0x01,
    )
}
