package ltechnologies.onionphone.onionvpn.core.tor.lifecycle

import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.util.concurrent.ThreadLocalRandom
import ltechnologies.onionphone.onionvpn.core.model.observability.OpTrace
import ltechnologies.onionphone.onionvpn.core.vpn.dns.DnsPacketParser
import timber.log.Timber

/**
 * Minimal DNS A resolver aimed at Arti's DNSPort — app-layer equivalent of
 * control-spec `RESOLVE` when no ControlSocket exists.
 *
 * Builds a standard UDP query and parses the first A answer. Used only as a
 * Tor-side resolve path (never clearnet DNS).
 */
object TorDnsResolve {
    private const val UDP_RESPONSE_CAP = 4096
    private const val TCP_RESPONSE_CAP = 65_535

    fun resolveA(
        hostname: String,
        dnsPort: Int,
        timeoutMs: Int = 120_000,
        dnsHost: String = "127.0.0.1",
    ): String {
        val host = hostname.trim().trimEnd('.').lowercase()
        require(host.isNotEmpty()) { "empty hostname" }
        require(!host.contains(' ')) { "invalid hostname" }
        Timber.v("DNSPort RESOLVE A host_len=%d", host.length)
        val id = ThreadLocalRandom.current().nextInt(0, 0xFFFF)
        val query = buildQuery(host, id)
        DatagramSocket(null).use { sock ->
            sock.soTimeout = timeoutMs.coerceIn(500, 120_000)
            // Bind loopback so we never accept spoofed answers from other interfaces.
            sock.bind(InetSocketAddress(InetAddress.getByName(dnsHost), 0))
            sock.send(
                DatagramPacket(
                    query,
                    query.size,
                    InetAddress.getByName(dnsHost),
                    dnsPort,
                ),
            )
            val buf = ByteArray(UDP_RESPONSE_CAP)
            val resp = DatagramPacket(buf, buf.size)
            val deadlineNs = System.nanoTime() + sock.soTimeout * 1_000_000L
            while (System.nanoTime() < deadlineNs) {
                val remaining = ((deadlineNs - System.nanoTime()) / 1_000_000L).coerceAtLeast(1L)
                sock.soTimeout = remaining.toInt()
                // receive() shrinks resp.length — restore capacity so a
                // wrong-TXID packet cannot truncate the valid response.
                resp.setLength(buf.size)
                try {
                    sock.receive(resp)
                } catch (_: java.net.SocketTimeoutException) {
                    break
                }
                if (resp.length < 12) continue
                val respId = ((buf[0].toInt() and 0xff) shl 8) or (buf[1].toInt() and 0xff)
                if (respId != id) continue
                val flags = ((buf[2].toInt() and 0xff) shl 8) or (buf[3].toInt() and 0xff)
                if (flags and 0x8000 == 0) continue // QR must be response
                if (flags and 0x000f != 0) {
                    val err = "DNSPort RCODE=${flags and 0x000f}"
                    Timber.w(err)
                    OpTrace.warn("tor", err)
                    throw IllegalStateException(err)
                }
                if (flags and 0x0200 != 0) {
                    // TC: response truncated at the advertised UDP size —
                    // retry the same query over TCP (RFC 1035 §4.2.2).
                    return resolveViaTcp(query, id, host, dnsHost, dnsPort, deadlineNs)
                }
                val parsed = DnsPacketParser.parse(buf, 0, resp.length)
                if (parsed == null) {
                    val err = "DNSPort returned no A"
                    Timber.w(err)
                    OpTrace.warn("tor", err)
                    throw IllegalStateException(err)
                }
                if (!parsed.qname.equals(host, ignoreCase = true)) {
                    // Question echo mismatch — not our answer; keep waiting.
                    continue
                }
                val ip = parsed.aRecords.firstOrNull { it.indexOf(':') < 0 }
                if (ip == null) {
                    val err = "DNSPort returned no A"
                    Timber.w(err)
                    OpTrace.warn("tor", err)
                    throw IllegalStateException(err)
                }
                Timber.d("DNSPort RESOLVE ok")
                return ip
            }
            val err = "DNSPort timeout/no matching TXID"
            Timber.w(err)
            OpTrace.warn("tor", err)
            throw IllegalStateException(err)
        }
    }

    /** TCP retry after a TC-truncated UDP response — same query, length-prefixed. */
    private fun resolveViaTcp(
        query: ByteArray,
        id: Int,
        hostnameForTcp: String,
        dnsHost: String,
        dnsPort: Int,
        deadlineNs: Long,
    ): String {
        // Recompute the remaining shared budget before every phase: the UDP
        // leg may have consumed most of it, and a snapshot taken here would
        // let connect+reads overrun the caller's deadline (and a per-read
        // SO_TIMEOUT would let a trickling TCP peer extend it indefinitely).
        fun remainingMs(): Long = (deadlineNs - System.nanoTime()) / 1_000_000L
        try {
            val remAtEntry = remainingMs()
            if (remAtEntry <= 0L) throw IllegalStateException("DNSPort TCP retry deadline exceeded")
            Socket().use { sock ->
                sock.connect(
                    InetSocketAddress(InetAddress.getByName(dnsHost), dnsPort),
                    remAtEntry.toInt().coerceAtMost(30_000).coerceAtLeast(1),
                )
                val out = DataOutputStream(sock.getOutputStream())
                out.writeShort(query.size)
                out.write(query)
                out.flush()
                val input = DataInputStream(sock.getInputStream())
                // readFully that re-arms SO_TIMEOUT from the shared deadline
                // before every chunk, so trickled bytes shrink the window
                // instead of resetting it.
                fun readFullyDeadline(buf: ByteArray) {
                    var off = 0
                    while (off < buf.size) {
                        val rem = remainingMs()
                        if (rem <= 0L) {
                            throw IllegalStateException("DNSPort TCP retry deadline exceeded")
                        }
                        sock.soTimeout = rem.toInt().coerceAtMost(120_000).coerceAtLeast(1)
                        val n = input.read(buf, off, buf.size - off)
                        if (n < 0) throw java.io.EOFException("DNSPort TCP EOF at $off/${buf.size}")
                        off += n
                    }
                }
                val lenBuf = ByteArray(2)
                readFullyDeadline(lenBuf)
                val len = ((lenBuf[0].toInt() and 0xff) shl 8) or (lenBuf[1].toInt() and 0xff)
                require(len in 12..TCP_RESPONSE_CAP) { "bad TCP DNS length $len" }
                val buf = ByteArray(len)
                readFullyDeadline(buf)
                val respId = ((buf[0].toInt() and 0xff) shl 8) or (buf[1].toInt() and 0xff)
                if (respId != id) throw IllegalStateException("DNSPort TCP TXID mismatch")
                val flags = ((buf[2].toInt() and 0xff) shl 8) or (buf[3].toInt() and 0xff)
                if (flags and 0x8000 == 0) throw IllegalStateException("DNSPort TCP non-response")
                if (flags and 0x000f != 0) {
                    throw IllegalStateException("DNSPort TCP RCODE=${flags and 0x000f}")
                }
                val parsed = DnsPacketParser.parse(buf, 0, buf.size)
                    ?: throw IllegalStateException("DNSPort TCP returned no A")
                if (!parsed.qname.equals(hostnameForTcp, ignoreCase = true)) {
                    throw IllegalStateException("DNSPort TCP question mismatch")
                }
                val ip = parsed.aRecords.firstOrNull { it.indexOf(':') < 0 }
                    ?: throw IllegalStateException("DNSPort TCP returned no A")
                Timber.d("DNSPort RESOLVE ok (TCP retry after TC)")
                return ip
            }
        } catch (e: IllegalStateException) {
            Timber.w(e, "DNSPort TCP retry failed")
            OpTrace.warn("tor", "DNSPort TCP retry failed")
            throw e
        } catch (e: Exception) {
            val err = "DNSPort TCP retry failed: ${e.javaClass.simpleName}"
            Timber.w(e, err)
            OpTrace.warn("tor", err)
            throw IllegalStateException(err, e)
        }
    }

    private fun buildQuery(hostname: String, id: Int): ByteArray {
        val labels = hostname.split('.').filter { it.isNotEmpty() }
        val nameLen = labels.sumOf { 1 + it.length } + 1
        // RFC 1035 wire-format name limit (253-char hostnames of 1-char labels
        // can still exceed it) — refuse rather than emit a malformed query.
        require(nameLen <= 255) { "DNS name wire length > 255" }
        // +11: EDNS0 OPT additional (root name, type, class=4096, ttl, rdlen).
        val packet = ByteArray(12 + nameLen + 4 + 11)
        val bb = ByteBuffer.wrap(packet)
        bb.putShort(id.toShort())
        bb.putShort(0x0100) // RD
        bb.putShort(1) // QDCOUNT
        bb.putShort(0) // ANCOUNT
        bb.putShort(0) // NSCOUNT
        bb.putShort(1) // ARCOUNT (EDNS OPT)
        for (label in labels) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            require(bytes.size in 1..63) { "bad DNS label: $label" }
            bb.put(bytes.size.toByte())
            bb.put(bytes)
        }
        bb.put(0)
        bb.putShort(1) // TYPE A
        bb.putShort(1) // CLASS IN
        // EDNS0 OPT: advertise 4096-byte UDP responses so Arti/DNSPort does
        // not truncate multi-record A answers at the classic 512 bytes.
        bb.put(0) // root owner name
        bb.putShort(41) // TYPE OPT
        bb.putShort(UDP_RESPONSE_CAP.toShort()) // CLASS = sender UDP payload size
        bb.putInt(0) // TTL (EDNS options none)
        bb.putShort(0) // RDLEN
        return packet
    }
}
