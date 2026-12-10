package ltechnologies.onionphone.onionvpn.firewall.engine

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import ltechnologies.onionphone.onionvpn.core.model.FirewallVerdict

/**
 * Nested verdict caches with reverse dest indexes (Automap remaps invalidate scoped entries only).
 *
 * Index hygiene (data-plane M3): forward key→dest maps make trim/forget
 * cleanup O(1) per key (was: scan every dest set per removed key) and empty
 * dest shells are dropped immediately (was: one shell per destination ever
 * seen, unbounded). Trim scans are work-bounded and the final pass is
 * verdict-agnostic — a cache full of sticky DENY/ALLOW_OVPN can no longer
 * sit over cap rescanning fully on every remember*; mid-flow re-derives
 * from rules/decision cache (still fail-closed where required).
 */
internal class FirewallVerdictCaches {
    val flowCache = ConcurrentHashMap<Long, FirewallVerdict>()
    val decisionCache = ConcurrentHashMap<Long, FirewallVerdict>()
    private val destDecisionKeys = ConcurrentHashMap<String, MutableSet<Long>>()
    private val destFlowKeys = ConcurrentHashMap<String, MutableSet<Long>>()
    /** key → lowercase dest: O(1) reverse-index cleanup + empty-shell removal. */
    private val flowKeyDest = ConcurrentHashMap<Long, String>()
    private val decisionKeyDest = ConcurrentHashMap<Long, String>()

    /**
     * key → remember-stamp (data-plane LOW): each [rememberFlow] call mints a
     * fresh monotonically increasing stamp for the keys it writes. Delayed
     * expiry (TEMPORARY rules) captures its stamp and may only forget entries
     * still carrying it — a timer firing after the entry was forgotten and
     * re-created (new session, reused ephemeral tuple) must not delete the
     * live entry. Guarded by [flowStampLock] vs. [rememberFlow].
     */
    private val flowStamps = ConcurrentHashMap<Long, Long>()
    private val flowStampSeq = AtomicLong(0L)
    private val flowStampLock = Any()

    fun clearAll() {
        flowCache.clear()
        decisionCache.clear()
        destDecisionKeys.clear()
        destFlowKeys.clear()
        flowKeyDest.clear()
        decisionKeyDest.clear()
        flowStamps.clear()
    }

    fun invalidateDestination(dest: String) {
        if (dest.isBlank()) return
        val needle = dest.lowercase()
        destDecisionKeys.remove(needle)?.forEach { key ->
            decisionCache.remove(key)
            decisionKeyDest.remove(key)
        }
        destFlowKeys.remove(needle)?.forEach { key ->
            flowCache.remove(key)
            flowStamps.remove(key)
            flowKeyDest.remove(key)
        }
    }

    /** Drop one flow sticky (and optional SYN tuple alias) without wiping sibling ports. */
    fun forgetFlow(flowKey: Long, tupleKey: Long? = null) {
        forgetFlowKey(flowKey)
        if (tupleKey != null && tupleKey != flowKey) forgetFlowKey(tupleKey)
    }

    /**
     * Stamp-guarded forget for delayed expiry (TEMPORARY rules): removes the
     * flow/tuple entries ONLY if they still carry [stamp] from the
     * [rememberFlow] that scheduled the expiry. A re-created entry (new
     * stamp) survives a stale timer firing into a later session.
     */
    fun forgetFlowIfStamp(flowKey: Long, tupleKey: Long?, stamp: Long) {
        synchronized(flowStampLock) {
            if (flowStamps[flowKey] == stamp) forgetFlowKey(flowKey)
            if (tupleKey != null && tupleKey != flowKey && flowStamps[tupleKey] == stamp) {
                forgetFlowKey(tupleKey)
            }
        }
    }

    private fun forgetFlowKey(key: Long) {
        synchronized(flowStampLock) {
            flowCache.remove(key)
            flowStamps.remove(key)
            removeFlowKey(key)
        }
    }

    fun rememberDecision(
        decisionKey: Long,
        flowKey: Long,
        verdict: FirewallVerdict,
        matchDest: String,
        tupleKey: Long? = null,
    ) {
        decisionCache[decisionKey] = verdict
        indexDecisionKey(decisionKey, matchDest.lowercase())
        rememberFlow(flowKey, verdict, matchDest, tupleKey)
        trimDecisionCache()
    }

    /**
     * @return the stamp minted for this write — delayed-expiry callers pass
     * it to [forgetFlowIfStamp] so they can only forget THIS entry.
     */
    fun rememberFlow(
        flowKey: Long,
        verdict: FirewallVerdict,
        matchDest: String? = null,
        tupleKey: Long? = null,
    ): Long {
        val stamp = synchronized(flowStampLock) {
            val minted = flowStampSeq.incrementAndGet()
            flowCache[flowKey] = verdict
            flowStamps[flowKey] = minted
            if (tupleKey != null && tupleKey != flowKey) {
                flowCache[tupleKey] = verdict
                flowStamps[tupleKey] = minted
            }
            minted
        }
        if (matchDest != null) {
            val dest = matchDest.lowercase()
            indexFlowKey(flowKey, dest)
            if (tupleKey != null && tupleKey != flowKey) {
                indexFlowKey(tupleKey, dest)
            }
        }
        if (flowCache.size > MAX_FLOW_CACHE) {
            trimFlowCache()
        }
        return stamp
    }

    /** Test/diagnostics: live dest-index shell counts (must not accumulate empties). */
    internal fun destIndexEntryCounts(): Pair<Int, Int> =
        destFlowKeys.size to destDecisionKeys.size

    private fun indexFlowKey(key: Long, destLower: String) {
        val prev = flowKeyDest.put(key, destLower)
        if (prev != null && prev != destLower) {
            removeFromDestSet(destFlowKeys, prev, key)
        }
        destFlowKeys.getOrPut(destLower) { ConcurrentHashMap.newKeySet() }.add(key)
    }

    private fun indexDecisionKey(key: Long, destLower: String) {
        val prev = decisionKeyDest.put(key, destLower)
        if (prev != null && prev != destLower) {
            removeFromDestSet(destDecisionKeys, prev, key)
        }
        destDecisionKeys.getOrPut(destLower) { ConcurrentHashMap.newKeySet() }.add(key)
    }

    private fun removeFromDestSet(
        index: ConcurrentHashMap<String, MutableSet<Long>>,
        dest: String,
        key: Long,
    ) {
        val set = index[dest] ?: return
        set.remove(key)
        if (set.isEmpty()) index.remove(dest, set)
    }

    private fun trimFlowCache() {
        // Prefer trimming Tor ALLOW; DENY/ALLOW_OVPN stay sticky while any
        // Tor entry can go. Final pass is verdict-agnostic (M3): a cache of
        // only sticky verdicts must still make progress — mid-flow without
        // the stamp re-derives from rules/decisionCache, and inventing a
        // plane flip remains forbidden by the engine paths.
        drainFlow(FLOW_TRIM_BUDGET) { it == FirewallVerdict.ALLOW_TOR }
        if (flowCache.size > MAX_FLOW_CACHE) {
            drainFlow(FLOW_TRIM_BUDGET) { true }
        }
    }

    private fun drainFlow(maxRemove: Int, matches: (FirewallVerdict) -> Boolean) {
        var removed = 0
        var scanned = 0
        val it = flowCache.entries.iterator()
        while (it.hasNext() && removed < maxRemove && scanned < TRIM_SCAN_BUDGET) {
            scanned++
            val e = it.next()
            if (matches(e.value)) {
                removeFlowKey(e.key)
                flowStamps.remove(e.key)
                it.remove()
                removed++
            }
        }
    }

    private fun removeFlowKey(key: Long) {
        val dest = flowKeyDest.remove(key) ?: return
        removeFromDestSet(destFlowKeys, dest, key)
    }

    private fun removeDecisionKey(key: Long) {
        val dest = decisionKeyDest.remove(key) ?: return
        removeFromDestSet(destDecisionKeys, dest, key)
    }

    private fun trimDecisionCache() {
        if (decisionCache.size <= MAX_DECISION_CACHE) return
        drainDecision(DECISION_TRIM_BUDGET) { it == FirewallVerdict.ALLOW_TOR }
        if (decisionCache.size > MAX_DECISION_CACHE) {
            drainDecision(DECISION_TRIM_BUDGET) { true }
        }
    }

    private fun drainDecision(maxRemove: Int, matches: (FirewallVerdict) -> Boolean) {
        var removed = 0
        var scanned = 0
        val it = decisionCache.entries.iterator()
        while (it.hasNext() && removed < maxRemove && scanned < TRIM_SCAN_BUDGET) {
            scanned++
            val e = it.next()
            if (matches(e.value)) {
                removeDecisionKey(e.key)
                it.remove()
                removed++
            }
        }
    }

    companion object {
        private const val MAX_FLOW_CACHE = 16_000
        private const val MAX_DECISION_CACHE = 8_000
        private const val FLOW_TRIM_BUDGET = 128
        private const val DECISION_TRIM_BUDGET = 64
        /** Hard scan-work bound per trim pass — TUN thread must never rescan whole caches. */
        private const val TRIM_SCAN_BUDGET = 1_024
    }
}
