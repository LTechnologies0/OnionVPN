package ltechnologies.onionphone.onionvpn.core.vpn.pac

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.security.SecureRandom
import ltechnologies.onionphone.onionvpn.core.model.TorNetPolicy
import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import ltechnologies.onionphone.onionvpn.core.vpn.dns.DnsPacketParser
import timber.log.Timber

/**
 * Minimal DNS A lookup against the local DNSCrypt stub (UDP/53 on loopback).
 * Used by the PAC SOCKS bridge so name resolution never hits Tor DNSPort/exit DNS.
 *
 * Rejects private/loopback/CGNAT A answers (DNS rebinding / LAN SSRF via PAC).
 */
object DnsCryptResolver {
    private val random = SecureRandom()

    /**
     * Bridge CONNECT-path budget for loopback stub lookups. The 120s default
     * exists for cold-circuit PAC resolutions, but on the bridge hot path a
     * stalled stub would pin a worker for the full DNSCrypt upstream timeout
     * (120s) per CONNECT — exhausting the bridge pool. A warm local stub
     * answers in ms (tunnel-start validation already warms DNSCrypt), so
     * 10s is generous; exceeding it means the stub is stuck, and failing
     * this CONNECT fast (hev/browser retries) beats pinning the worker.
     */
    const val BRIDGE_STUB_TIMEOUT_MS = 10_000

    fun resolveIpv4(
        hostname: String,
        dnsCryptHost: String,
        dnsCryptPort: Int,
        timeoutMs: Int = 120_000,
    ): InetAddress {
        val host = TorNetPolicy.normalizeHostname(hostname)
        if (host.isEmpty()) throw IllegalArgumentException("empty hostname")
        // Literal IPv4 — never CONNECT to blackholed destinations via PAC.
        TunnelEndpoints.parseIpv4Literal(host)?.let { ipInt ->
            if (TorNetPolicy.mustBlackholeIpv4Destination(ipInt)) {
                throw UnknownHostException("DNSCrypt: blackholed literal $host")
            }
            return InetAddress.getByName(host)
        }
        if (!TorNetPolicy.isValidClearnetHostname(host)) {
            throw IllegalArgumentException("invalid clearnet hostname: $host")
        }
        // Random TXID (was sequential from 1): the stub socket is loopback UDP
        // with an ephemeral port visible in /proc/net/udp to any local app —
        // a predictable ID made stub-answer spoofing (rebinding) trivial.
        val qid = random.nextInt(0x10000)
        val query = buildQuery(qid, host)
        val stub = InetAddress.getByName(dnsCryptHost)
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { socket ->
            // Connected stub (data-plane H2): kernel drops replies from any
            // other loopback port — TXID+QNAME checks below are then
            // defense-in-depth, not the only line against local spoofing.
            socket.connect(stub, dnsCryptPort)
            socket.send(DatagramPacket(query, query.size, stub, dnsCryptPort))
            // Deadline loop (was single-shot receive): stray/mismatched packets
            // are ignored and we keep waiting until the budget expires, so one
            // spoofed or late packet cannot fail an otherwise healthy lookup.
            val deadlineNs = System.nanoTime() + timeoutMs * 1_000_000L
            val buf = ByteArray(4096)
            while (true) {
                val remainingMs = (deadlineNs - System.nanoTime()) / 1_000_000L
                if (remainingMs <= 0L) {
                    throw SocketTimeoutException("DNSCrypt stub timeout (${timeoutMs}ms) for $host")
                }
                socket.soTimeout = remainingMs.toInt().coerceAtLeast(1)
                val resp = DatagramPacket(buf, buf.size)
                try {
                    socket.receive(resp) // SocketTimeoutException propagates at deadline
                } catch (_: java.net.PortUnreachableException) {
                    continue // ICMP consumed; stub may still come up within budget
                }
                if (resp.address != stub || resp.port != dnsCryptPort) {
                    Timber.d("DNSCrypt reply from unexpected sender — ignore")
                    continue
                }
                val len = resp.length
                if (len < 12) continue
                val respId = ((buf[0].toInt() and 0xff) shl 8) or (buf[1].toInt() and 0xff)
                if (respId != qid) {
                    Timber.d("DNSCrypt reply id mismatch — ignore")
                    continue
                }
                val flagsHi = buf[2].toInt() and 0xff
                if (flagsHi and 0x80 == 0) {
                    Timber.d("DNSCrypt non-response packet — ignore")
                    continue
                }
                if (flagsHi and 0x02 != 0) {
                    throw UnknownHostException("DNSCrypt: truncated response (TC) for $host")
                }
                val rcode = buf[3].toInt() and 0x0f
                if (rcode != 0) {
                    throw UnknownHostException("DNSCrypt: rcode=$rcode for $host")
                }
                val parsed = DnsPacketParser.parse(buf, 0, len)
                    ?: throw UnknownHostException("DNSCrypt: malformed response for $host")
                val echoName = parsed.qname?.let { TorNetPolicy.normalizeHostname(it) }
                if (echoName != host || parsed.qtype != QTYPE_A) {
                    Timber.d("DNSCrypt reply question mismatch — ignore")
                    continue
                }
                // First routable A wins; blackholed answers (rebinding/LAN) are
                // skipped, and an all-blackholed/NODATA reply is definitive.
                for (addrStr in parsed.aRecords) {
                    val ipInt = TunnelEndpoints.parseIpv4Literal(addrStr) ?: continue
                    if (TorNetPolicy.mustBlackholeIpv4Destination(ipInt)) {
                        Timber.d("DNSCrypt A blackholed — skip (rebinding/LAN)")
                        continue
                    }
                    return InetAddress.getByName(addrStr)
                }
                throw UnknownHostException("DNSCrypt: no routable A for $host")
            }
        }
    }

    private fun buildQuery(id: Int, hostname: String): ByteArray {
        val out = ByteArrayOutputStream()
        val d = DataOutputStream(out)
        d.writeShort(id)
        d.writeShort(0x0100) // RD
        d.writeShort(1) // QDCOUNT
        d.writeShort(0)
        d.writeShort(0)
        d.writeShort(0)
        // RFC 1035: wire-format name ≤ 255 octets (Σ(label+1)+root). Hostname
        // ≤253 chars can still exceed it with many 1-char labels.
        val wireLen = hostname.split('.').sumOf { it.toByteArray(Charsets.US_ASCII).size + 1 } + 1
        require(wireLen <= 255) { "DNS name wire length > 255" }
        for (label in hostname.split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            require(bytes.size in 1..63) { "bad DNS label" }
            d.writeByte(bytes.size)
            d.write(bytes)
        }
        d.writeByte(0)
        d.writeShort(1) // A
        d.writeShort(1) // IN
        d.flush()
        return out.toByteArray()
    }

    private const val QTYPE_A = 1
}
