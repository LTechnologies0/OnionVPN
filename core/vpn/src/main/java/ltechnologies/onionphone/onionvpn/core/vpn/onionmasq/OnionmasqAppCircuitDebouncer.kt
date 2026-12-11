package ltechnologies.onionphone.onionvpn.core.vpn.onionmasq

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import timber.log.Timber

/**
 * Shared per-UID debounce + IO dispatch for `refreshCircuitsForApp`
 * (audit circuit L2).
 *
 * The native call bumps the app's circuit epoch and aborts its TCP
 * sockets on EVERY invocation, so it must never run ungated on the main
 * thread (Compose click handler / BroadcastReceiver) and never more
 * often than the ~10.5s NEWNYM window. Callers hand the native call to
 * [tryDispatch]; it runs on the shared IO scope only when the per-UID
 * window has elapsed, and the Boolean result tells callers whether the
 * call was actually dispatched (e.g. so the panel only clears cached
 * country codes when a refresh really fired).
 */
object OnionmasqAppCircuitDebouncer {
    /** Matches the onionmasq / NEWNYM ~10.5s rate window. */
    const val MIN_INTERVAL_MS = 10_500L

    private val lastDispatchMs = ConcurrentHashMap<Int, AtomicLong>()
    private val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /**
     * Atomically claim the per-UID window at [nowMs]. True when the caller
     * won the slot (and must dispatch); false when debounced.
     */
    fun tryAcquire(uid: Int, nowMs: Long = System.currentTimeMillis()): Boolean {
        val stamp = lastDispatchMs.computeIfAbsent(uid) { AtomicLong(0L) }
        while (true) {
            val prev = stamp.get()
            if (prev != 0L && nowMs - prev < MIN_INTERVAL_MS) return false
            if (stamp.compareAndSet(prev, nowMs)) return true
        }
    }

    /**
     * Dispatch [onInvoked] on IO when the per-UID window allows.
     * @return true when dispatched (callback scheduled), false when debounced.
     */
    fun tryDispatch(uid: Int, onInvoked: () -> Unit): Boolean {
        if (!tryAcquire(uid)) return false
        ioScope.launch {
            runCatching { onInvoked() }
                .onFailure { Timber.w(it, "refreshCircuitsForApp uid=%d", uid) }
        }
        return true
    }

    fun clear() {
        lastDispatchMs.clear()
    }
}
