package ltechnologies.onionphone.onionvpn.core.vpn.dns

import ltechnologies.onionphone.onionvpn.core.model.TorNetPolicy

/**
 * Minimal DNS message parser for firewall hostname attribution and torrified DNS mux.
 *
 * Lives in core:model (package kept as core.vpn.dns) so core:tor's DNSPort
 * resolver shares the one canonical parser instead of a private copy.
 * Extracts the first question QNAME and A/AAAA answer RDATA addresses.
 * Rejects oversize QDCOUNT and invalid QNAME/address records (fail-closed).
 */
object DnsPacketParser {
    data class ParsedDns(
        val queryId: Int,
        val isResponse: Boolean,
        val qname: String?,
        /** First question QTYPE (1=A, 28=AAAA, …); 0 if no question. */
        val qtype: Int = 0,
        val aRecords: List<String>,
        /** TTL seconds per [aRecords] entry (parallel list; empty if none captured). */
        val aRecordTtls: List<Long> = emptyList(),
    )

    fun parse(dns: ByteArray, offset: Int, length: Int): ParsedDns? {
        if (length < 12 || offset < 0 || offset + length > dns.size) return null
        val id = ((dns[offset].toInt() and 0xff) shl 8) or (dns[offset + 1].toInt() and 0xff)
        val flags = ((dns[offset + 2].toInt() and 0xff) shl 8) or (dns[offset + 3].toInt() and 0xff)
        val isResponse = (flags and 0x8000) != 0
        val qdCount = ((dns[offset + 4].toInt() and 0xff) shl 8) or (dns[offset + 5].toInt() and 0xff)
        val anCount = ((dns[offset + 6].toInt() and 0xff) shl 8) or (dns[offset + 7].toInt() and 0xff)
        if (qdCount > TorNetPolicy.MAX_DNS_QDCOUNT) return null
        var pos = offset + 12
        val end = offset + length

        var qname: String? = null
        var qtype = 0
        if (qdCount > 0) {
            // Fail-closed: malformed first QNAME → reject entire message (no soft null qname).
            val name = readName(dns, offset, pos, end) ?: return null
            qname = when {
                name.first.isEmpty() -> ""
                TorNetPolicy.isValidDnsHostname(name.first) -> name.first
                else -> return null
            }
            pos = name.second
            // QTYPE + QCLASS
            if (pos + 4 > end) return null
            qtype = ((dns[pos].toInt() and 0xff) shl 8) or (dns[pos + 1].toInt() and 0xff)
            pos += 4
            // Skip remaining questions
            for (i in 1 until qdCount) {
                val skip = readName(dns, offset, pos, end) ?: return null
                if (skip.second + 4 > end) return null
                pos = skip.second + 4
            }
        }

        // Always harvest A/AAAA from answers when present — QNAME may be absent/compressed
        // oddly in some resolver replies; callers attribute via pending QNAME or query context.
        // Fail-closed: ANY malformed answer record rejects the whole message (null) —
        // returning the harvested prefix let a truncated/forged tail smuggle
        // partial answers into cache learning and resolver results.
        val answers = ArrayList<String>(minOf(anCount, TorNetPolicy.MAX_DNS_ANSWERS))
        val answerTtls = ArrayList<Long>(minOf(anCount, TorNetPolicy.MAX_DNS_ANSWERS))
        if (isResponse && anCount > 0) {
            val limit = minOf(anCount, TorNetPolicy.MAX_DNS_ANSWERS)
            for (i in 0 until limit) {
                if (pos >= end) return null
                val nameSkip = readName(dns, offset, pos, end) ?: return null
                pos = nameSkip.second
                if (pos + 10 > end) return null
                val type = ((dns[pos].toInt() and 0xff) shl 8) or (dns[pos + 1].toInt() and 0xff)
                // CLASS at pos+2..3, TTL (unsigned 32-bit seconds) at pos+4..7.
                val ttl = ((dns[pos + 4].toLong() and 0xff) shl 24) or
                    ((dns[pos + 5].toLong() and 0xff) shl 16) or
                    ((dns[pos + 6].toLong() and 0xff) shl 8) or
                    (dns[pos + 7].toLong() and 0xff)
                val rdLength = ((dns[pos + 8].toInt() and 0xff) shl 8) or (dns[pos + 9].toInt() and 0xff)
                pos += 10
                if (pos + rdLength > end) return null
                if (type == TYPE_A && rdLength == 4) {
                    val ip =
                        "${dns[pos].toInt() and 0xff}." +
                            "${dns[pos + 1].toInt() and 0xff}." +
                            "${dns[pos + 2].toInt() and 0xff}." +
                            "${dns[pos + 3].toInt() and 0xff}"
                    if (TorNetPolicy.isValidDnsAddressRecord(ip)) {
                        answers.add(ip)
                        answerTtls.add(ttl)
                    }
                } else if (type == TYPE_AAAA && rdLength == 16) {
                    runCatching {
                        java.net.InetAddress.getByAddress(
                            dns.copyOfRange(pos, pos + 16),
                        ).hostAddress?.substringBefore('%')
                    }.getOrNull()?.let { addr ->
                        if (TorNetPolicy.isValidDnsAddressRecord(addr)) {
                            answers.add(addr)
                            answerTtls.add(ttl)
                        }
                    }
                }
                pos += rdLength
            }
        }
        return ParsedDns(id, isResponse, qname, qtype, answers, answerTtls)
    }

    /**
     * End offset (exclusive) of the DNS name at [start], following compression
     * pointers for the returned offset semantics of [readName]. This is the
     * single canonical name walker — callers (automap synth, bootstrap relay,
     * TC synthesis, Tor DNSPort resolve) must use it instead of hand-rolled
     * label skippers that drifted on pointer/label validation.
     */
    fun nameEnd(dns: ByteArray, msgOffset: Int, start: Int, end: Int): Int? =
        readName(dns, msgOffset, start, end)?.second

    /**
     * End offset (exclusive) of the question section starting at [start]
     * ([qdCount] questions, each QNAME + QTYPE + QCLASS), or null if malformed
     * or [qdCount] exceeds [TorNetPolicy.MAX_DNS_QDCOUNT].
     */
    fun questionSectionEnd(
        dns: ByteArray,
        msgOffset: Int,
        start: Int,
        end: Int,
        qdCount: Int,
    ): Int? {
        if (qdCount < 0 || qdCount > TorNetPolicy.MAX_DNS_QDCOUNT) return null
        var pos = start
        repeat(qdCount) {
            pos = nameEnd(dns, msgOffset, pos, end) ?: return null
            pos += 4
            if (pos > end) return null
        }
        return pos
    }

    /**
     * @return Pair(name, nextOffset) or null on truncation / bad compression
     */
    private fun readName(
        dns: ByteArray,
        msgOffset: Int,
        start: Int,
        end: Int,
    ): Pair<String, Int>? {
        val labels = ArrayList<String>(6)
        var pos = start
        var jumped = false
        var next = start
        var jumps = 0
        var totalLabelBytes = 0
        while (pos < end) {
            val len = dns[pos].toInt() and 0xff
            when {
                len == 0 -> {
                    if (!jumped) next = pos + 1
                    break
                }
                (len and 0xc0) == 0xc0 -> {
                    if (pos + 1 >= end) return null
                    val ptr = ((len and 0x3f) shl 8) or (dns[pos + 1].toInt() and 0xff)
                    if (!jumped) next = pos + 2
                    pos = msgOffset + ptr
                    jumped = true
                    if (++jumps > 16) return null
                    if (pos < msgOffset || pos >= end) return null
                    continue
                }
                (len and 0xc0) != 0 -> return null
                else -> {
                    if (len > TorNetPolicy.MAX_LABEL_LEN) return null
                    if (pos + 1 + len > end) return null
                    totalLabelBytes += len + 1
                    if (totalLabelBytes > TorNetPolicy.MAX_HOSTNAME_LEN + 1) return null
                    for (i in 1..len) {
                        val ch = dns[pos + i].toInt() and 0xff
                        if (ch == 0 || ch > 0x7f) return null
                    }
                    labels.add(String(dns, pos + 1, len, Charsets.US_ASCII))
                    pos += 1 + len
                    if (!jumped) next = pos
                }
            }
        }
        if (labels.isEmpty()) return "" to next
        return labels.joinToString(".") to next
    }

    private const val TYPE_A = 1
    private const val TYPE_AAAA = 28
}
