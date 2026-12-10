package ltechnologies.onionphone.onionvpn.core.vpn.forwarder

import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import timber.log.Timber

/**
 * Transparent TCP relay: accept on [listenPort], pipe bytes to [upstreamHost]:[upstreamPort].
 *
 * Used for Arti SessionGroup parity — DNSCrypt/probe get distinct loopback ports that
 * forward to the single Arti SOCKS listener; SOCKS auth (IsolationToken) passes through.
 */
class SocksTcpRelay(
    val listenPort: Int,
    private val upstreamHost: String,
    upstreamPort: Int,
    private val label: String,
    /** When set, reject clients that fail the predicate (e.g. foreign UID on loopback). */
    private val acceptPeer: ((Socket) -> Boolean)? = null,
) {
    private val upstreamPort = java.util.concurrent.atomic.AtomicInteger(upstreamPort)
    private val running = AtomicBoolean(false)
    private var server: ServerSocket? = null
    private var acceptExecutor: ThreadPoolExecutor? = null
    /** Coordinates CONNECT + join; must not share the pipe pool (nested get() deadlock). */
    private var sessionExecutor: ThreadPoolExecutor? = null
    private var pipeExecutor: ThreadPoolExecutor? = null
    /** Live session sockets — closed by [stop] so blocked reads unblock (interrupt alone cannot). */
    private val liveSockets = java.util.Collections.newSetFromMap(
        java.util.concurrent.ConcurrentHashMap<Socket, Boolean>(),
    )

    fun updateUpstream(port: Int) {
        upstreamPort.set(port.coerceAtLeast(0))
    }

    fun start() {
        if (!running.compareAndSet(false, true)) return
        val ss = ServerSocket()
        ss.reuseAddress = true
        // Bind IPv4 loopback explicitly — getLoopbackAddress() may be ::1 while
        // DNSCrypt/validators dial TunnelEndpoints.LOOPBACK (127.0.0.1) → ECONNREFUSED.
        try {
            ss.bind(
                InetSocketAddress(
                    InetAddress.getByName(TunnelEndpoints.LOOPBACK),
                    listenPort,
                ),
            )
        } catch (e: Exception) {
            // Reset running + close the unbound socket so a later start() retry
            // is not a permanent no-op (previously leaked both).
            runCatching { ss.close() }
            running.set(false)
            throw e
        }
        server = ss
        val accept = newAcceptExecutor()
        val sessions = newSessionExecutor()
        val pipe = newPipeExecutor()
        acceptExecutor = accept
        sessionExecutor = sessions
        pipeExecutor = pipe
        accept.execute {
            Timber.i(
                "SocksTcpRelay[$label] listen=$listenPort → $upstreamHost:${upstreamPort.get()}",
            )
            while (running.get()) {
                val client = try {
                    ss.accept()
                } catch (e: IOException) {
                    // Closed-by-stop() is terminal; transient errors (EMFILE,
                    // ECONNABORTED) must not silently kill the listener.
                    if (!running.get() || ss.isClosed) break
                    Timber.w(e, "SocksTcpRelay[$label] accept failed — backing off")
                    runCatching { Thread.sleep(ACCEPT_ERROR_BACKOFF_MS) }
                    continue
                }
                if (acceptPeer?.invoke(client) == false) {
                    Timber.d("SocksTcpRelay[$label] reject untrusted peer")
                    runCatching { client.close() }
                    continue
                }
                try {
                    sessions.execute { handle(client, pipe) }
                } catch (_: Exception) {
                    runCatching { client.close() }
                }
            }
        }
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        runCatching { server?.close() }
        server = null
        // Close live session sockets first: shutdownNow() interrupts do not
        // unblock socket reads, so pipe threads would otherwise linger.
        liveSockets.forEach { runCatching { it.close() } }
        liveSockets.clear()
        acceptExecutor?.shutdownNow()
        sessionExecutor?.shutdownNow()
        pipeExecutor?.shutdownNow()
        acceptExecutor = null
        sessionExecutor = null
        pipeExecutor = null
        Timber.i("SocksTcpRelay[$label] stopped")
    }

    private fun handle(client: Socket, pipe: ThreadPoolExecutor) {
        liveSockets.add(client)
        var upstream: Socket? = null
        try {
            client.tcpNoDelay = true
            upstream = Socket()
            upstream.tcpNoDelay = true
            liveSockets.add(upstream)
            upstream.connect(
                InetSocketAddress(upstreamHost, upstreamPort.get()),
                CONNECT_TIMEOUT_MS,
            )
            val up = upstream
            val c2u = pipe.submit { copy(client, up) }
            val u2c = pipe.submit { copy(up, client) }
            c2u.get()
            u2c.get()
        } catch (error: Exception) {
            Timber.d(error, "SocksTcpRelay[$label] session end")
        } finally {
            upstream?.let { liveSockets.remove(it) }
            liveSockets.remove(client)
            runCatching { client.close() }
            runCatching { upstream?.close() }
        }
    }

    private fun copy(from: Socket, to: Socket) {
        val buf = ByteArray(16 * 1024)
        try {
            val input = from.getInputStream()
            val output = to.getOutputStream()
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                output.write(buf, 0, n)
                output.flush()
            }
        } catch (_: Exception) {
            // Read/write failure — treat like EOF for half-close purposes.
        } finally {
            runCatching { to.shutdownOutput() }
            // The peer may ignore FIN and keep the reverse direction open
            // forever, pinning its pipe thread + this session. Bound the
            // remaining direction with an idle drain timeout: in-flight
            // data resets the timer per read; only a stuck peer times out.
            runCatching { to.soTimeout = HALF_CLOSE_DRAIN_MS }
        }
    }

    private fun newAcceptExecutor(): ThreadPoolExecutor =
        ThreadPoolExecutor(
            1,
            1,
            0L,
            TimeUnit.MILLISECONDS,
            ArrayBlockingQueue(1),
            { r -> Thread(r, "onionvpn-socks-relay-$label").apply { isDaemon = true } },
            ThreadPoolExecutor.AbortPolicy(),
        )

    private fun newSessionExecutor(): ThreadPoolExecutor =
        ThreadPoolExecutor(
            2,
            MAX_SESSION_THREADS,
            60L,
            TimeUnit.SECONDS,
            ArrayBlockingQueue(64),
            { r -> Thread(r, "onionvpn-socks-session-$label").apply { isDaemon = true } },
            ThreadPoolExecutor.AbortPolicy(),
        ).apply { allowCoreThreadTimeOut(true) }

    /**
     * Bounded pipe pool — role-mux traffic is DNSCrypt + probes only (not full TUN).
     * Avoids [java.util.concurrent.Executors.newCachedThreadPool] unbounded growth.
     */
    private fun newPipeExecutor(): ThreadPoolExecutor =
        ThreadPoolExecutor(
            2,
            MAX_PIPE_THREADS,
            60L,
            TimeUnit.SECONDS,
            ArrayBlockingQueue(32),
            { r -> Thread(r, "onionvpn-socks-pipe-$label").apply { isDaemon = true } },
            ThreadPoolExecutor.AbortPolicy(),
        ).apply { allowCoreThreadTimeOut(true) }

    companion object {
        private const val CONNECT_TIMEOUT_MS = 15_000
        private const val ACCEPT_ERROR_BACKOFF_MS = 200L
        private const val HALF_CLOSE_DRAIN_MS = 30_000
        private const val MAX_SESSION_THREADS = 16
        private const val MAX_PIPE_THREADS = 32
    }
}
