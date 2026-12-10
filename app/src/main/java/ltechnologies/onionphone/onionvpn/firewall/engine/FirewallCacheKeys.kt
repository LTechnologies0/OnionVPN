package ltechnologies.onionphone.onionvpn.firewall.engine

import ltechnologies.onionphone.onionvpn.core.vpn.firewall.IpPacketInfo
import ltechnologies.onionphone.onionvpn.core.vpn.firewall.IpPacketParser

/**
 * Nested key graph for firewall caches (hot path — no String alloc on TUN flow keys).
 */
internal object FirewallCacheKeys {
    /** Golden-ratio mix (signed Long form of 0x9E3779B97F4A7C15). */
    private const val MIX = -7046029254386353131L
    private const val PACL = 0x5041434CL // "PACL"

    // FNV-1a 64 offset/prime (signed Long forms) + Murmur3 finalizer multipliers.
    private const val FNV_OFFSET = -3750763034362895579L
    private const val FNV_PRIME = 1099511628211L
    private const val FINALIZER_A = -49064778989728563L
    private const val FINALIZER_B = -4265267296055464877L

    /**
     * 64-bit string hash (data-plane LOW): FNV-1a over UTF-16 code units with
     * a Murmur3 avalanche finalizer. Replaces String.hashCode (32-bit):
     * crafted colliding hostnames (e.g. same-hash digit/hyphen labels) used
     * to share a uid+port verdict entry wholesale. Still a hash, but now a
     * 64-bit one — accidental or crafted collisions are out of reach.
     */
    internal fun stringHash64(value: String): Long {
        var h = FNV_OFFSET
        for (ch in value) {
            h = h xor ch.code.toLong()
            h *= FNV_PRIME
        }
        h = h xor (h ushr 33)
        h *= FINALIZER_A
        h = h xor (h ushr 33)
        h *= FINALIZER_B
        h = h xor (h ushr 33)
        return h
    }

    fun tupleFlowKey(info: IpPacketInfo): Long {
        var h = 0L
        h = mixAddrs(h, info)
        h = h * MIX + info.srcPort
        h = h * MIX + info.dstPort
        h = h * MIX + info.protocol
        return h
    }

    fun flowKey(uid: Int, info: IpPacketInfo): Long {
        var h = uid.toLong()
        h = mixAddrs(h, info)
        h = h * MIX + info.srcPort
        h = h * MIX + info.dstPort
        h = h * MIX + info.protocol
        return h
    }

    /** IPv4 ints on hot path; IPv6 must mix host strings (srcIpInt/dstIpInt stay 0). */
    private fun mixAddrs(h0: Long, info: IpPacketInfo): Long {
        var h = h0
        if (info.isIpv6) {
            h = h * MIX + stringHash64(info.srcIp)
            h = h * MIX + stringHash64(info.dstIp)
            h = h * MIX + 6L
        } else {
            h = h * MIX + (info.srcIpInt.toLong() and 0xffffffffL)
            h = h * MIX + (info.dstIpInt.toLong() and 0xffffffffL)
        }
        return h
    }

    fun decisionKey(uid: Int, matchDest: String, info: IpPacketInfo): Long {
        var h = uid.toLong()
        h = h * MIX + stringHash64(matchDest.lowercase())
        h = h * MIX + info.dstPort
        h = h * MIX + info.protocol
        return h
    }

    fun socksFlowKey(uid: Int, matchDest: String, destPort: Int): Long {
        var h = uid.toLong()
        h = h * MIX + stringHash64(matchDest.lowercase())
        h = h * MIX + destPort
        h = h * MIX + IpPacketParser.PROTO_TCP
        h = h * MIX + PACL // distinguish PAC from TUN flow keys
        return h
    }

    /** Namespaced separately from TUN [decisionKey] — SOCKS ALLOW_TOR must not poison Via OVPN. */
    fun socksDecisionKey(uid: Int, matchDest: String, destPort: Int, protocol: Int): Long {
        var h = uid.toLong()
        h = h * MIX + stringHash64(matchDest.lowercase())
        h = h * MIX + destPort
        h = h * MIX + protocol
        h = h * MIX + PACL
        return h
    }

    fun ruleKey(uid: Int, matchDest: String, destPort: Int, protocol: Int): String =
        "$uid|$matchDest|$destPort|$protocol"
}
