package ltechnologies.onionphone.onionvpn.core.dnscrypt.lifecycle

import java.net.ConnectException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.PortUnreachableException
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.SecureRandom
import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import timber.log.Timber

/**
 * Package `lifecycle` — local DNSCrypt listener / upstream readiness probes (no process spawn).
 *
 * Used by [ltechnologies.onionphone.onionvpn.core.dnscrypt.DnsCryptProcessManager] steps 4–5.
 *
 * Probe failures are classified in logs (timeout vs refused vs unreachable) so start
 * timeouts can explain *why* the stub was not ready.
 */
internal object DnsCryptReadiness {
    private val txidRandom = SecureRandom()

    private fun randomTxid(): Int = txidRandom.nextInt(0x10000)

    /** TCP connect to loopback stub. */
    fun probeLocalTcp(port: Int): Boolean = try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(TunnelEndpoints.LOOPBACK, port), 1_000)
        }
        true
    } catch (error: Exception) {
        logProbe("tcp", port, error)
        false
    }

    /** Any UDP DNS response from the stub (listener up). */
    fun probeLocalDns(port: Int): Boolean = try {
        DatagramSocket(0, InetAddress.getByName(TunnelEndpoints.LOOPBACK)).use { socket ->
            socket.soTimeout = 1_000
            val target = InetAddress.getByName(TunnelEndpoints.LOOPBACK)
            socket.connect(target, port)
            val txid = randomTxid()
            val query = wwwExampleQuery(id = txid)
            socket.send(DatagramPacket(query, query.size, target, port))
            val response = DatagramPacket(ByteArray(512), 512)
            socket.receive(response)
            val data = response.data
            response.length >= 12 &&
                (data[0].toInt() and 0xff) == (txid shr 8) &&
                (data[1].toInt() and 0xff) == (txid and 0xff) &&
                (data[2].toInt() and 0x80) != 0
        }
    } catch (error: Exception) {
        logProbe("udp-listen", port, error)
        false
    }

    /**
     * Successful A query (RCODE 0 + answers) — proves upstream via Tor SOCKS is usable.
     */
    fun probeResolvesExample(port: Int): Boolean = try {
        DatagramSocket(0, InetAddress.getByName(TunnelEndpoints.LOOPBACK)).use { socket ->
            socket.soTimeout = 3_000
            val target = InetAddress.getByName(TunnelEndpoints.LOOPBACK)
            socket.connect(target, port)
            val txid = randomTxid()
            val query = exampleComQuery(id = txid)
            socket.send(DatagramPacket(query, query.size, target, port))
            val response = DatagramPacket(ByteArray(512), 512)
            socket.receive(response)
            isSuccessfulAResponse(response.data, response.length, txid)
        }
    } catch (error: Exception) {
        logProbe("udp-upstream", port, error)
        false
    }

    /**
     * Same as [probeResolvesExample] over TCP DNS (RFC 1035 length prefix).
     * Required when dnscrypt-proxy `force_tcp = true` (OnionVPN Tor path).
     */
    fun probeResolvesExampleTcp(port: Int): Boolean = try {
        Socket().use { socket ->
            socket.soTimeout = 8_000
            socket.connect(InetSocketAddress(TunnelEndpoints.LOOPBACK, port), 3_000)
            val out = java.io.DataOutputStream(socket.getOutputStream())
            val inp = java.io.DataInputStream(socket.getInputStream())
            val txid = randomTxid()
            val query = exampleComQuery(id = txid)
            out.writeShort(query.size)
            out.write(query)
            out.flush()
            val len = inp.readUnsignedShort()
            if (len < 12 || len > 4_096) return false
            val buf = ByteArray(len)
            inp.readFully(buf)
            isSuccessfulAResponse(buf, buf.size, txid)
        }
    } catch (error: Exception) {
        logProbe("tcp-upstream", port, error)
        false
    }

    private fun isSuccessfulAResponse(data: ByteArray, length: Int, expectedTxid: Int): Boolean =
        length > 12 &&
            (data[0].toInt() and 0xff) == (expectedTxid shr 8) &&
            (data[1].toInt() and 0xff) == (expectedTxid and 0xff) &&
            (data[2].toInt() and 0x80) != 0 &&
            (data[3].toInt() and 0x0f) == 0 &&
            (((data[6].toInt() and 0xff) shl 8) or (data[7].toInt() and 0xff)) > 0

    /**
     * Parses dnscrypt-proxy log lines into readiness flags (upstream proxy.go / serversInfo.go).
     *
     * Listener = `Now listening to` only (not `live servers:`).
     * Server = `live servers: N` with N≥1, or `] OK (DoH)` / `] OK (DNSCrypt)`.
     *
     * @return Pair(listenerHint, serverHint)
     */
    fun hintsFromLogLine(line: String): Pair<Boolean, Boolean> {
        if (line.contains("waiting for at least one server")) {
            return false to false
        }
        val listener = line.contains("Now listening to")
        val liveServers = LIVE_SERVERS_RE.containsMatchIn(line)
        val serverOk = liveServers ||
            line.contains("] OK (DoH)") ||
            line.contains("] OK (DNSCrypt)")
        return listener to serverOk
    }

    private val LIVE_SERVERS_RE = Regex("""live servers:\s*[1-9]""")

    private fun logProbe(kind: String, port: Int, error: Exception) {
        val label = when (error) {
            is SocketTimeoutException -> "timeout"
            is ConnectException -> "refused"
            is PortUnreachableException -> "port-unreachable"
            else -> error.javaClass.simpleName
        }
        // Timeouts are expected while the stub is still binding — keep out of APP export.
        if (error is SocketTimeoutException) {
            Timber.v("DNSCrypt probe %s:%d → %s", kind, port, label)
        } else {
            Timber.d("DNSCrypt probe %s:%d → %s", kind, port, label)
        }
    }

    private fun exampleComQuery(id: Int): ByteArray = byteArrayOf(
        (id shr 8).toByte(), (id and 0xff).toByte(),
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

    private fun wwwExampleQuery(id: Int): ByteArray = byteArrayOf(
        (id shr 8).toByte(), (id and 0xff).toByte(),
        0x01, 0x00,
        0x00, 0x01,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        0x03, 'w'.code.toByte(), 'w'.code.toByte(), 'w'.code.toByte(),
        0x07, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(),
        'm'.code.toByte(), 'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
        0x03, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
        0x00,
        0x00, 0x01,
        0x00, 0x01,
    )
}
