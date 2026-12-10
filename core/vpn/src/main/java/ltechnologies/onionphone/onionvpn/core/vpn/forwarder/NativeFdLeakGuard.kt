package ltechnologies.onionphone.onionvpn.core.vpn.forwarder

import android.os.ParcelFileDescriptor
import java.util.Collections
import kotlinx.coroutines.Job
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import timber.log.Timber

/**
 * Bounded-join + leak-on-timeout for native worker fds (data-plane M7).
 *
 * hev/onionmasq start paths run blocking native calls (TProxyStartService,
 * OnionMasq.start) that coroutine cancel() cannot unwind. stop() joined
 * them for 2s and then closed the fd UNCONDITIONALLY: a wedged native
 * worker could still be doing I/O on that integer when it was closed —
 * and the integer reused by an unrelated fd, so native TUN writes could
 * land in a stranger's socket/file.
 *
 * Policy: join with the same bounded budget (stop-path latency is capped
 * by service teardown budgets), but close the fd ONLY on confirmed exit.
 * On timeout the fd is deliberately leaked — retained in [leakedFds]
 * forever, which also defeats the ParcelFileDescriptor finalizer. One
 * leaked integer per wedged worker (rare) is the safe failure mode.
 */
internal object NativeFdLeakGuard {
    /** Deliberately leaked fds — strong refs retained for process lifetime. */
    private val leakedFds: MutableSet<ParcelFileDescriptor> =
        Collections.synchronizedSet(mutableSetOf())

    /** Diagnostic/test visibility: how many fds have been leaked on timeout. */
    internal fun leakedCount(): Int = leakedFds.size

    /**
     * Join [worker] up to [timeoutMs], then close [fd] iff the worker exited;
     * on timeout retain [fd] in the leak set instead of closing it.
     * A null [fd] (native-owned via detachFd) only joins + logs.
     *
     * @return true if the worker is confirmed exited.
     */
    fun joinWorkerOrLeakFd(
        worker: Job?,
        fd: ParcelFileDescriptor?,
        label: String,
        timeoutMs: Long = JOIN_TIMEOUT_MS,
    ): Boolean {
        val exited = if (worker == null) {
            true
        } else {
            runBlocking { withTimeoutOrNull(timeoutMs) { worker.join() } != null }
        }
        if (fd == null) {
            if (!exited) {
                Timber.w(
                    "%s native worker still running past %dms join budget (fd native-owned; nothing to close)",
                    label, timeoutMs,
                )
            }
            return exited
        }
        if (exited) {
            runCatching { fd.close() }
                .onFailure { Timber.w(it, "%s fd close failed after worker exit", label) }
        } else {
            leakedFds.add(fd)
            val fdInt = runCatching { fd.fd }.getOrNull() ?: -1
            Timber.e(
                "%s native worker did not exit within %dms — deliberately leaking fd=%d " +
                    "(retained, total leaked=%d) instead of closing under live native I/O",
                label, timeoutMs, fdInt, leakedFds.size,
            )
        }
        return exited
    }

    private const val JOIN_TIMEOUT_MS = 2_000L
}
