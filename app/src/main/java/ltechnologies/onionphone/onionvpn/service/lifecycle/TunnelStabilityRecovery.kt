package ltechnologies.onionphone.onionvpn.service.lifecycle

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import ltechnologies.onionphone.onionvpn.core.model.TorEngine
import ltechnologies.onionphone.onionvpn.core.model.observability.OpTrace
import ltechnologies.onionphone.onionvpn.core.model.stability.StabilityAction
import ltechnologies.onionphone.onionvpn.core.tor.TorProcessManager
import ltechnologies.onionphone.onionvpn.core.tor.control.model.TorControlStatus
import timber.log.Timber

/**
 * Nested stability recovery graph: IGNORE/WARN → no-op; SOFT/HARD_RECOVER → Tor bounce (cooldown).
 * Arti has no CIRC/STREAM reason catalogs — soft/hard still work when invoked from network path.
 */
internal class TunnelStabilityRecovery(
    private val tor: TorProcessManager,
    private val scope: CoroutineScope,
    private val cooldownMs: Long = STABILITY_RECOVER_COOLDOWN_MS,
) {
    /**
     * Last stabilitySeq this consumer acted on (audit #10). Edge-trigger
     * is SEQUENCE change, not code equality: the old code-equality gate
     * (with reset() never called) meant a repeat NOROUTE hours after a
     * successful recovery could never re-trigger, while a signal
     * cleared by ORCONN CONNECTED before the 2s poll tick was lost.
     * -1 = nothing handled yet in this status session.
     */
    // Audit circuit L5: @Volatile — maybeApply runs on the throughput-tick
    // thread while recovery launches write these from IO/Default threads
    // and reset() may land from lifecycle paths; plain vars could stay
    // stale/cached across threads. (Seq logic itself unchanged.)
    @Volatile private var lastHandledStabilitySeq: Long = -1L
    @Volatile private var lastStabilityRecoverMs: Long = 0L

    fun maybeApply(st: TorControlStatus) {
        // Classic control-plane events only exist on C Tor.
        if (tor.engine == TorEngine.ARTI) return
        // DisableNetwork bounce / overlapping recover must not stack with NEWNYM.
        if (tor.isInMaintenance) return
        // Status-session reset (disconnect writes a fresh TorControlStatus
        // with seq=0): a decreased seq re-arms instead of aliasing an old
        // handled value from the previous session.
        if (st.stabilitySeq < lastHandledStabilitySeq) lastHandledStabilitySeq = -1L
        // Already handled this exact signal — sticky fields must not
        // re-fire every cooldown; a NEW signal (seq bump, even with the
        // same code) falls through and re-triggers.
        if (st.stabilitySeq == lastHandledStabilitySeq) return
        val actionName = st.lastStabilityAction
        if (actionName.isBlank()) {
            // Blank/cleared transition: consume the seq so bookkeeping
            // stays aligned; nothing to act on.
            lastHandledStabilitySeq = st.stabilitySeq
            return
        }
        val action = runCatching { StabilityAction.valueOf(actionName) }.getOrNull()
        if (action == null ||
            (action != StabilityAction.SOFT_RECOVER && action != StabilityAction.HARD_RECOVER)
        ) {
            lastHandledStabilitySeq = st.stabilitySeq
            return
        }
        val code = st.lastStabilityCode
        if (code.isBlank()) {
            lastHandledStabilitySeq = st.stabilitySeq
            return
        }
        val now = System.currentTimeMillis()
        // Cooldown refusal does NOT consume the seq: the next poll after
        // the cooldown retries this same signal (previous behavior).
        if (now - lastStabilityRecoverMs < cooldownMs) return
        lastHandledStabilitySeq = st.stabilitySeq
        val handledSeq = st.stabilitySeq
        when (action) {
            StabilityAction.HARD_RECOVER -> {
                OpTrace.warn("stability", "HARD_RECOVER code=$code")
                Timber.w("Stability HARD_RECOVER code=%s", code)
                scope.launch {
                    if (tor.isInMaintenance) {
                        Timber.i("Stability HARD_RECOVER deferred — Tor maintenance")
                        // Allow re-arm after maintenance: forget the handled
                        // seq so the next poll re-triggers on the snapshot —
                        // unless a newer signal was handled meanwhile.
                        if (lastHandledStabilitySeq == handledSeq) {
                            lastHandledStabilitySeq = -1L
                        }
                        return@launch
                    }
                    lastStabilityRecoverMs = System.currentTimeMillis()
                    tor.recoverNetworkHard().onFailure {
                        OpTrace.warn("stability", "HARD_RECOVER failed — soft fallback", it)
                        Timber.w(it, "Stability HARD_RECOVER failed — falling back to soft")
                        tor.onNetworkChanged()
                    }
                }
            }
            StabilityAction.SOFT_RECOVER -> {
                OpTrace.info("stability", "SOFT_RECOVER code=$code")
                Timber.i("Stability SOFT_RECOVER code=%s", code)
                lastStabilityRecoverMs = now
                scope.launch(kotlinx.coroutines.Dispatchers.IO) {
                    tor.onNetworkChanged()
                }
            }
            else -> Unit
        }
    }

    fun reset() {
        lastHandledStabilitySeq = -1L
        lastStabilityRecoverMs = 0L
    }

    companion object {
        const val STABILITY_RECOVER_COOLDOWN_MS = 120_000L
    }
}
