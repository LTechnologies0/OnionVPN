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
import kotlin.math.min
import ltechnologies.onionphone.onionvpn.core.model.observability.OpTrace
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
                    return resolveViaTcp(query, id, dnsHost, dnsPort, deadlineNs)
                }
                val ip = parseFirstA(buf, resp.length)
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
        dnsHost: String,
        dnsPort: Int,
        deadlineNs: Long,
    ): String {
        val remainingMs = ((deadlineNs - System.nanoTime()) / 1_000_000L).coerceAtLeast(1L)
        try {
            Socket().use { sock ->
                sock.connect(
                    InetSocketAddress(InetAddress.getByName(dnsHost), dnsPort),
                    remainingMs.toInt().coerceAtMost(30_000),
                )
                sock.soTimeout = remainingMs.toInt().coerceAtMost(120_000)
                val out = DataOutputStream(sock.getOutputStream())
                out.writeShort(query.size)
                out.write(query)
                out.flush()
                val input = DataInputStream(sock.getInputStream())
                val len = input.readUnsignedShort()
                require(len in 12..TCP_RESPONSE_CAP) { "bad TCP DNS length $len" }
                val buf = ByteArray(len)
                input.readFully(buf)
                val respId = ((buf[0].toInt() and 0xff) shl 8) or (buf[1].toInt() and 0xff)
                if (respId != id) throw IllegalStateException("DNSPort TCP TXID mismatch")
                val flags = ((buf[2].toInt() and 0xff) shl 8) or (buf[3].toInt() and 0xff)
                if (flags and 0x8000 == 0) throw IllegalStateException("DNSPort TCP non-response")
                if (flags and 0x000f != 0) {
                    throw IllegalStateException("DNSPort TCP RCODE=${flags and 0x000f}")
                }
                val ip = parseFirstA(buf, buf.size)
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

    private fun parseFirstA(data: ByteArray, length: Int): String? {
        if (length < 12) return null
        val bb = ByteBuffer.wrap(data, 0, length)
        bb.position(4)
        val qd = bb.short.toInt() and 0xffff
        val an = bb.short.toInt() and 0xffff
        bb.short // NS
        bb.short // AR
        // Skip questions
        repeat(qd) {
            skipName(bb)
            if (bb.remaining() < 4) return null
            bb.short
            bb.short
        }
        repeat(an) {
            skipName(bb)
            if (bb.remaining() < 10) return null
            val type = bb.short.toInt() and 0xffff
            bb.short // class
            bb.int // ttl
            val rdLen = bb.short.toInt() and 0xffff
            if (bb.remaining() < rdLen) return null
            if (type == 1 && rdLen == 4) {
                val a = bb.get().toInt() and 0xff
                val b = bb.get().toInt() and 0xff
                val c = bb.get().toInt() and 0xff
                val d = bb.get().toInt() and 0xff
                return "$a.$b.$c.$d"
            }
            bb.position(min(bb.limit(), bb.position() + rdLen))
        }
        return null
    }

    private fun skipName(bb: ByteBuffer) {
        while (bb.hasRemaining()) {
            val len = bb.get().toInt() and 0xff
            when {
                len == 0 -> return
                len and 0xC0 == 0xC0 -> {
                    // pointer — consume second byte and done
                    if (!bb.hasRemaining()) return
                    bb.get()
                    return
                }
                else -> {
                    if (bb.remaining() < len) {
                        bb.position(bb.limit())
                        return
                    }
                    bb.position(bb.position() + len)
                }
            }
        }
    }
}
