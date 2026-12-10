package ltechnologies.onionphone.onionvpn.core.tor.control

import kotlinx.coroutines.CompletableDeferred
import ltechnologies.onionphone.onionvpn.core.tor.control.model.TorControlEvent

/**
 * Package `control` — synchronous RESOLVE waiter registry (audit #13).
 *
 * The previous design waited on `events.first { AddrMap }` via an
 * `async` collector launched just before sending RESOLVE. Nothing
 * guaranteed that subscription was active before Tor's ADDRMAP
 * arrived (SharedFlow replay=0 + DROP_OLDEST under burst at the
 * time), so a missed event cost the caller the ENTIRE timeout
 * (120s default) before the cache fallback was even consulted.
 *
 * Here registration is a plain map insertion performed BEFORE
 * the RESOLVE command is sent (same-thread happens-before), and
 * completion is driven synchronously from the reader thread's
 * async-payload path — there is no subscription to race. Keyed by
 * lowercased host (ADDRMAP carries no request correlation ID in
 * the protocol; a mapping for the requested host from any Tor
 * resolution path is a valid answer for that host).
 */
internal class ResolveWaiterRegistry {
    private val lock = Any()
    private val waiters = mutableMapOf<String, MutableSet<CompletableDeferred<TorControlEvent.AddrMap>>>()

    /** Registers and returns a deferred for [host] (case-insensitive). */
    fun register(host: String): CompletableDeferred<TorControlEvent.AddrMap> {
        val deferred = CompletableDeferred<TorControlEvent.AddrMap>()
        synchronized(lock) {
            waiters.getOrPut(host.lowercase()) { mutableSetOf() }.add(deferred)
        }
        return deferred
    }

    /** Removes [deferred] for [host]; no-op if absent/already completed away. */
    fun unregister(host: String, deferred: CompletableDeferred<TorControlEvent.AddrMap>) {
        val key = host.lowercase()
        synchronized(lock) {
            val set = waiters[key] ?: return
            set.remove(deferred)
            if (set.isEmpty()) waiters.remove(key)
        }
    }

    /**
     * Completes every waiter registered for [map]'s address.
     * @return number of waiters completed.
     */
    fun completeFor(map: TorControlEvent.AddrMap): Int {
        val pending = synchronized(lock) { waiters.remove(map.address.lowercase()) }
            ?: return 0
        pending.forEach { it.complete(map) }
        return pending.size
    }

    /** Pending waiter count for [host] (tests/diagnostics). */
    fun pendingCount(host: String): Int =
        synchronized(lock) { waiters[host.lowercase()]?.size ?: 0 }
}
