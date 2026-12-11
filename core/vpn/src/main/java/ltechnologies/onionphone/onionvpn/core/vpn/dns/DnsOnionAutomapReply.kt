package ltechnologies.onionphone.onionvpn.core.vpn.dns

import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints

/**
 * Builds a minimal DNS response with a single A record for app-side Automap (Arti).
 *
 * Copies the question section from the query and appends one A RR pointing at [ipv4].
 * Also builds NOERROR/NODATA replies for AAAA (and other non-A) so stubs fail fast
 * instead of hanging on silent TUN drops.
 */
object DnsOnionAutomapReply {
    const val TYPE_A = 1
    const val TYPE_AAAA = 28

    /**
     * @param queryDns DNS payload (not including IP/UDP headers)
     * @param ipv4 dotted-quad in Tor Automap pool
     * @return full DNS response bytes, or null if the query is unusable
     */
    fun buildAResponse(queryDns: ByteArray, queryOffset: Int, queryLen: Int, ipv4: String): ByteArray? {
        if (queryLen < 12 || queryOffset < 0 || queryOffset + queryLen > queryDns.size) return null
        // Audit ADR-5: strict dotted-quad only. The old split/toIntOrNull
        // accepted leading zeros ("010.0.0.1") and signed labels
        // ("1.2.3.+4") — octal/odd spellings other parsers may read as
        // different addresses than the bytes we emit.
        val ipInt = TunnelEndpoints.parseIpv4Literal(ipv4) ?: return null
        val octets = intArrayOf(
            (ipInt ushr 24) and 0xff,
            (ipInt ushr 16) and 0xff,
            (ipInt ushr 8) and 0xff,
            ipInt and 0xff,
        )

        val questionEnd = questionSectionEnd(queryDns, queryOffset, queryLen) ?: return null
        val questionLen = questionEnd - queryOffset

        // Header (12) + question + answer (name ptr 2 + type/class/ttl/rdlen 10 + rdata 4)
        val out = ByteArray(questionLen + 16)
        System.arraycopy(queryDns, queryOffset, out, 0, questionLen)
        writeResponseHeader(out, queryDns, queryOffset, anCount = 1)

        var w = questionLen
        // NAME = pointer to offset 12 (start of QNAME in this message)
        out[w++] = 0xc0.toByte()
        out[w++] = 0x0c
        out[w++] = 0
        out[w++] = 1 // TYPE A
        out[w++] = 0
        out[w++] = 1 // CLASS IN
        out[w++] = 0
        out[w++] = 0
        out[w++] = 0
        out[w++] = 60 // TTL 60s
        out[w++] = 0
        out[w++] = 4 // RDLENGTH
        out[w++] = octets[0].toByte()
        out[w++] = octets[1].toByte()
        out[w++] = octets[2].toByte()
        out[w++] = octets[3].toByte()
        return out
    }

    /**
     * NOERROR with empty answer (NODATA) — name is synthesizable as A, but this QTYPE
     * has no Automap record (AAAA / other). Prevents Happy-Eyeballs / stub hangs.
     */
    fun buildNoDataResponse(queryDns: ByteArray, queryOffset: Int, queryLen: Int): ByteArray? {
        if (queryLen < 12 || queryOffset < 0 || queryOffset + queryLen > queryDns.size) return null
        val questionEnd = questionSectionEnd(queryDns, queryOffset, queryLen) ?: return null
        val questionLen = questionEnd - queryOffset
        val out = ByteArray(questionLen)
        System.arraycopy(queryDns, queryOffset, out, 0, questionLen)
        writeResponseHeader(out, queryDns, queryOffset, anCount = 0)
        return out
    }

    private fun writeResponseHeader(
        out: ByteArray,
        queryDns: ByteArray,
        queryOffset: Int,
        anCount: Int,
    ) {
        val queryFlags = ((queryDns[queryOffset + 2].toInt() and 0xff) shl 8) or
            (queryDns[queryOffset + 3].toInt() and 0xff)
        val rd = queryFlags and 0x0100
        val flags = 0x8400 or rd // QR + AA
        out[2] = ((flags ushr 8) and 0xff).toByte()
        out[3] = (flags and 0xff).toByte()
        out[4] = 0
        out[5] = 1 // QDCOUNT
        out[6] = 0
        out[7] = (anCount and 0xff).toByte()
        out[8] = 0
        out[9] = 0
        out[10] = 0
        out[11] = 0
    }

    /** End offset (exclusive) of first question section within the DNS message. */
    private fun questionSectionEnd(queryDns: ByteArray, queryOffset: Int, queryLen: Int): Int? =
        DnsPacketParser.questionSectionEnd(
            dns = queryDns,
            msgOffset = queryOffset,
            start = queryOffset + 12,
            end = queryOffset + queryLen,
            qdCount = 1,
        )
}
