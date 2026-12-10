package ltechnologies.onionphone.onionvpn.core.vpn.forwarder

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException
import java.net.ConnectException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NoRouteToHostException
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.nio.charset.StandardCharsets
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import ltechnologies.onionphone.onionvpn.core.model.TorNetPolicy
import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import timber.log.Timber

/**
 * SOCKS5 terminating relay for OpenVPN → Arti:
 *
 * - Downstream OpenVPN: **NO AUTH (0x00)** — ics-openvpn 2.7 cannot speak RFC1929
 *   USERNAME/PASSWORD correctly (expects VER=5).
 * - Downstream Java [Socks5Client.probeAuth]: **USERNAME/PASSWORD (0x02)** with
 *   IsolateSOCKSAuth tokens (auth-only, no CONNECT).
 * - Upstream (Arti): always CONNECT with [TunnelEndpoints.SOCKS_OPENVPN_*].
 * - Then bidirectional pipe of the OpenVPN TLS/control stream.
 *
 * DNSCrypt / probe role ports stay on [SocksTcpRelay] (clients already authenticate).
 */
class SocksAuthInjectingRelay(
    val listenPort: Int,
    private val upstreamHost: String,
    upstreamPort: Int,
    private val label: String = "openvpn-auth",
    private val username: String = TunnelEndpoints.SOCKS_OPENVPN_USER,
    private val password: String = TunnelEndpoints.SOCKS_OPENVPN_PASS,
    private val acceptPeer: ((Socket) -> Boolean)? = null,
    private val connectTimeoutMs: Int = CONNECT_TIMEOUT_MS,
    private val handshakeTimeoutMs: Int = HANDSHAKE_TIMEOUT_MS,
) {
    enum class Method { NO_AUTH, USER_PASS }

    /**
     * Downstream request carrying a wire REP code (RFC 1928): bad VER → 0x01,
     * policy refusal → 0x02, unsupported CMD (BIND/UDP) → 0x07, bad ATYP → 0x08.
     * Thrown only after DST is drained, so the REP reply goes out framed.
     */
    class RequestRejected(val rep: Int, message: String) : IOException(message)

    private val upstreamPort = java.util.concurrent.atomic.AtomicInteger(upstreamPort)
    private val running = AtomicBoolean(false)
    private var server: ServerSocket? = null
    private var acceptExecutor: ThreadPoolExecutor? = null
    private var sessionExecutor: ThreadPoolExecutor? = null
    private var pipeExecutor: ThreadPoolExecutor? = null
    /** Live session sockets — closed by [stop] so blocked reads unblock (interrupt alone cannot). */
    private val liveSockets = java.util.Collections.newSetFromMap(
        java.util.concurrent.ConcurrentHashMap<Socket, Boolean>(),
    )
    /**
     * Pipe-half slots reserved BEFORE upstream CONNECT + success reply
     * (mirrors SocksUidBridge): if the pipe pool is saturated the client
     * gets a truthful REP_GENERAL_FAILURE instead of 0x00-then-RST, and
     * no upstream circuit is burned for a session that cannot be piped.
     */
    private val pipeSlots = Semaphore(MAX_PIPE_HALF_SLOTS)

    fun updateUpstream(port: Int) {
        upstreamPort.set(port.coerceAtLeast(0))
    }

    fun start() {
        if (!running.compareAndSet(false, true)) return
        val ss = ServerSocket()
        ss.reuseAddress = true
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
                "SocksAuthInjectingRelay[$label] listen=$listenPort → " +
                    "$upstreamHost:${upstreamPort.get()} (NO-AUTH|USERPASS→user=$username)",
            )
            while (running.get()) {
                val client = try {
                    ss.accept()
                } catch (e: IOException) {
                    // Closed-by-stop() is terminal; transient errors (EMFILE,
                    // ECONNABORTED) must not silently kill the listener.
                    if (!running.get() || ss.isClosed) break
                    Timber.w(e, "SocksAuthInjectingRelay[$label] accept failed — backing off")
                    runCatching { Thread.sleep(ACCEPT_ERROR_BACKOFF_MS) }
                    continue
                }
                if (acceptPeer?.invoke(client) == false) {
                    Timber.d("SocksAuthInjectingRelay[$label] reject untrusted peer")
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
        Timber.i("SocksAuthInjectingRelay[$label] stopped")
    }

    private fun handle(client: Socket, pipe: ThreadPoolExecutor) {
        liveSockets.add(client)
        try {
            client.tcpNoDelay = true
            // One cumulative deadline for greeting+auth+CONNECT reads
            // (per-read SO_TIMEOUT alone let a trickling peer pin a session
            // worker with a fresh window per byte); the post-auth CONNECT
            // wait re-caps the phase at 500ms via limitPhase.
            val handshakeDeadline = HandshakeDeadline(handshakeTimeoutMs.toLong())
            val clientIn = DataInputStream(handshakeDeadline.stream(client))
            val clientOut = DataOutputStream(client.getOutputStream())

            try {
                when (negotiateMethod(clientIn, clientOut)) {
                    Method.USER_PASS -> {
                        acceptUsernamePassword(clientIn, clientOut, username, password)
                        // Auth probe closes after USER/PASS (EOF) or idles
                        // (timeout) — only those two classify as a probe.
                        // Protocol errors (RequestRejected) propagate to the
                        // REP reply below instead of being logged "probe ok".
                        handshakeDeadline.limitPhase(POST_AUTH_CONNECT_WAIT_MS.toLong())
                        val destOrNull = try {
                            readConnectRequest(clientIn)
                        } catch (_: SocketTimeoutException) {
                            null
                        } catch (_: EOFException) {
                            null
                        }
                        if (destOrNull == null) {
                            Timber.d("SocksAuthInjectingRelay[$label] auth probe ok (no CONNECT)")
                            return
                        }
                        handshakeDeadline.resetPhase()
                        serveRequest(client, clientOut, destOrNull, pipe)
                    }
                    Method.NO_AUTH -> {
                        val dest = readConnectRequest(clientIn)
                        serveRequest(client, clientOut, dest, pipe)
                    }
                }
            } catch (rejected: RequestRejected) {
                Timber.d(
                    "SocksAuthInjectingRelay[%s] request rejected rep=0x%02x: %s",
                    label,
                    rejected.rep,
                    rejected.message,
                )
                runCatching {
                    clientOut.write(
                        byteArrayOf(
                            0x05,
                            rejected.rep.toByte(),
                            0x00,
                            0x01,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                        ),
                    )
                    clientOut.flush()
                }
            }
        } catch (error: Exception) {
            Timber.d("SocksAuthInjectingRelay[%s] session end: %s", label, error.javaClass.simpleName)
        } finally {
            liveSockets.remove(client)
            runCatching { client.close() }
        }
    }

    /**
     * CONNECT → pipe upstream; Tor RESOLVE (0xF0) → resolve upstream and reply
     * with the IP in BND.ADDR. Without the RESOLVE branch, OpenVPN-over-Tor
     * remote pinning (`Socks5Client.resolve` on the Arti role port) always
     * EOF'd at this relay and OpenVPN-over-Tor with hostname remotes was dead
     * on the Arti plane.
     */
    private fun serveRequest(
        client: Socket,
        clientOut: DataOutputStream,
        dest: Dest,
        pipe: ThreadPoolExecutor,
    ) {
        if (dest.cmd == Socks5Client.CMD_RESOLVE) {
            serveResolve(clientOut, dest.host)
        } else {
            pipeViaUpstream(client, clientOut, dest, pipe)
        }
    }

    private fun serveResolve(clientOut: DataOutputStream, hostname: String) {
        val addr = try {
            Socks5Client(
                proxyHost = upstreamHost,
                proxyPort = upstreamPort.get(),
                username = username,
                password = password,
                connectTimeoutMs = connectTimeoutMs,
                handshakeTimeoutMs = handshakeTimeoutMs,
            ).resolve(hostname)
        } catch (e: Exception) {
            // OPSEC (data-plane LOW): never log the queried hostname or the
            // exception message (echoes it) — length + REP + class only.
            Timber.d(
                "SocksAuthInjectingRelay[%s] RESOLVE failed len=%d rep=0x%02x err=%s",
                label, hostname.length, upstreamRep(e), e.javaClass.simpleName,
            )
            runCatching {
                clientOut.write(
                    byteArrayOf(
                        0x05,
                        upstreamRep(e).toByte(),
                        0x00,
                        0x01,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                    ),
                )
                clientOut.flush()
            }
            return
        }
        val raw = addr.address
        clientOut.writeByte(0x05)
        clientOut.writeByte(0x00)
        clientOut.writeByte(0x00)
        clientOut.writeByte(if (raw.size == 4) 0x01 else 0x04)
        clientOut.write(raw)
        clientOut.writeShort(0)
        clientOut.flush()
    }

    private fun pipeViaUpstream(
        client: Socket,
        clientOut: DataOutputStream,
        dest: Dest,
        pipe: ThreadPoolExecutor,
    ) {
        // Literal-private defense in depth (data-plane LOW; parity with the
        // PAC/SocksUid bridges): never burn an upstream circuit on a
        // LAN/loopback/CGNAT/documentation literal. Mitigated today by the
        // own-UID acceptPeer gate, but the check belongs at the CONNECT
        // too — a future wiring change must not reopen the hole silently.
        if (isBlackholedLiteralDestination(dest.host)) {
            Timber.d(
                "SocksAuthInjectingRelay[%s] reject blackholed literal CONNECT len=%d port=%d",
                label, dest.host.length, dest.port,
            )
            runCatching {
                clientOut.write(byteArrayOf(0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                clientOut.flush()
            }
            return
        }
        var upstream: Socket? = null
        var pipeSlotsHeld = false
        try {
            if (!pipeSlots.tryAcquire(2)) {
                Timber.d("SocksAuthInjectingRelay[%s] pipe pool full — rejecting CONNECT", label)
                runCatching {
                    clientOut.write(byteArrayOf(0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                    clientOut.flush()
                }
                return
            }
            pipeSlotsHeld = true
            val up = try {
                Socks5Client(
                    proxyHost = upstreamHost,
                    proxyPort = upstreamPort.get(),
                    username = username,
                    password = password,
                    connectTimeoutMs = connectTimeoutMs,
                    handshakeTimeoutMs = handshakeTimeoutMs,
                ).connect(dest.host, dest.port)
            } catch (upstreamError: Exception) {
                // Map failure kind → REP instead of blanket 0x05: OpenVPN's
                // reconnect logic keys off socks-error semantics.
                val rep = upstreamRep(upstreamError)
                runCatching {
                    clientOut.write(byteArrayOf(0x05, rep.toByte(), 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                    clientOut.flush()
                }
                throw upstreamError
            }
            upstream = up
            liveSockets.add(up)

            client.soTimeout = 0
            up.soTimeout = 0

            clientOut.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            clientOut.flush()

            // Slots reserved above: submit can only reject on executor
            // shutdown (teardown), where the outer handler closes both
            // sockets — the saturation case was already answered 0x01.
            val c2u = pipe.submit { copy(client, up) }
            val u2c = pipe.submit { copy(up, client) }
            c2u.get()
            u2c.get()
        } finally {
            if (pipeSlotsHeld) pipeSlots.release(2)
            upstream?.let { liveSockets.remove(it) }
            runCatching { upstream?.close() }
        }
    }

    /**
     * Map an upstream failure to an RFC 1928 REP code by walking the cause
     * chain (Socks5Client wraps timeouts as IOException(cause=SocketTimeout)):
     * timeout → 0x06, refused → 0x05, no-route → 0x03, unknown host → 0x04,
     * anything else (incl. upstream auth rejection) → 0x01 general failure.
     */
    private fun upstreamRep(error: Throwable): Int {
        var cur: Throwable? = error
        while (cur != null) {
            when (cur) {
                is SocketTimeoutException -> return 0x06
                is ConnectException -> return 0x05
                is NoRouteToHostException -> return 0x03
                is UnknownHostException -> return 0x04
                else -> Unit
            }
            cur = cur.cause
        }
        return 0x01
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
            { r -> Thread(r, "onionvpn-socks-auth-$label").apply { isDaemon = true } },
            ThreadPoolExecutor.AbortPolicy(),
        )

    private fun newSessionExecutor(): ThreadPoolExecutor =
        ThreadPoolExecutor(
            2,
            MAX_SESSION_THREADS,
            60L,
            TimeUnit.SECONDS,
            ArrayBlockingQueue(64),
            { r -> Thread(r, "onionvpn-socks-auth-session-$label").apply { isDaemon = true } },
            ThreadPoolExecutor.AbortPolicy(),
        ).apply { allowCoreThreadTimeOut(true) }

    private fun newPipeExecutor(): ThreadPoolExecutor =
        ThreadPoolExecutor(
            2,
            MAX_PIPE_THREADS,
            60L,
            TimeUnit.SECONDS,
            ArrayBlockingQueue(32),
            { r -> Thread(r, "onionvpn-socks-auth-pipe-$label").apply { isDaemon = true } },
            ThreadPoolExecutor.AbortPolicy(),
        ).apply { allowCoreThreadTimeOut(true) }

    companion object {
        private const val CONNECT_TIMEOUT_MS = 15_000
        private const val ACCEPT_ERROR_BACKOFF_MS = 200L
        private const val HALF_CLOSE_DRAIN_MS = 30_000
        private const val HANDSHAKE_TIMEOUT_MS = 120_000
        private const val MAX_SESSION_THREADS = 16
        private const val MAX_PIPE_THREADS = 32
        /** Slots == pipe threads (one thread per direction half). */
        private const val MAX_PIPE_HALF_SLOTS = MAX_PIPE_THREADS
        private const val POST_AUTH_CONNECT_WAIT_MS = 500

        data class Dest(val host: String, val port: Int, val cmd: Int = 0x01)

        /**
         * True for IP-literal destinations that must never be CONNECTed
         * upstream (data-plane LOW): IPv4 LAN/loopback/CGNAT/documentation
         * ranges via [TorNetPolicy.mustBlackholeIpv4Destination], IPv4-mapped
         * IPv6 equivalents, and non-routable IPv6 (unspecified, loopback,
         * link-local, multicast, ULA, documentation). Hostnames return
         * false (resolution happens upstream; rebinding is the upstream
         * bridges' resolved-IP check). Tor Automap IPv6 (`fd12:…`) is
         * excluded from the ULA rule — forwarding behavior there is
         * unchanged.
         */
        internal fun isBlackholedLiteralDestination(host: String): Boolean {
            TunnelEndpoints.parseIpv4Literal(host)?.let { ipInt ->
                return TorNetPolicy.mustBlackholeIpv4Destination(ipInt)
            }
            val v6 = TunnelEndpoints.parseIpv6LiteralBytes(host) ?: return false
            fun b(i: Int): Int = v6[i].toInt() and 0xff
            // IPv4-mapped ::ffff:a.b.c.d — apply the IPv4 policy to the tail.
            val mappedPrefix = (0 until 10).all { b(it) == 0 } && b(10) == 0xff && b(11) == 0xff
            if (mappedPrefix) {
                val ipInt = (b(12) shl 24) or (b(13) shl 16) or (b(14) shl 8) or b(15)
                return TorNetPolicy.mustBlackholeIpv4Destination(ipInt)
            }
            if (v6.all { it == 0.toByte() }) return true // :: unspecified
            if ((0 until 15).all { b(it) == 0 } && b(15) == 1) return true // ::1 loopback
            if (b(0) == 0xff) return true // ff00::/8 multicast
            if (b(0) == 0xfe && (b(1) and 0xc0) == 0x80) return true // fe80::/10 link-local
            if ((b(0) and 0xfe) == 0xfc && !TunnelEndpoints.isAutomapVirtualIpv6(host)) {
                return true // fc00::/7 ULA (non-Automap)
            }
            if (b(0) == 0x20 && b(1) == 0x01 && b(2) == 0x0d && b(3) == 0xb8) {
                return true // 2001:db8::/32 documentation
            }
            return false
        }

        /**
         * Prefer NO AUTH (OpenVPN); else USER/PASS (Java auth probe).
         * Exposed for unit tests.
         */
        fun negotiateMethod(input: DataInputStream, output: DataOutputStream): Method {
            val ver = input.readUnsignedByte()
            if (ver != 0x05) throw IOException("SOCKS greeting ver=$ver")
            val nMethods = input.readUnsignedByte()
            if (nMethods < 1) {
                // Zero offered methods: RFC 1928 requires 0xFF (no acceptable
                // methods), not a silent close. (>255 impossible: readUnsignedByte.)
                output.write(byteArrayOf(0x05, 0xFF.toByte()))
                output.flush()
                throw IOException("SOCKS bad nmethods=0")
            }
            var offersNoAuth = false
            var offersUserPass = false
            repeat(nMethods) {
                when (input.readUnsignedByte()) {
                    0x00 -> offersNoAuth = true
                    0x02 -> offersUserPass = true
                }
            }
            return when {
                offersNoAuth -> {
                    output.write(byteArrayOf(0x05, 0x00))
                    output.flush()
                    Method.NO_AUTH
                }
                offersUserPass -> {
                    output.write(byteArrayOf(0x05, 0x02))
                    output.flush()
                    Method.USER_PASS
                }
                else -> {
                    output.write(byteArrayOf(0x05, 0xFF.toByte()))
                    output.flush()
                    throw IOException("SOCKS client offered neither NO AUTH nor USER/PASS")
                }
            }
        }

        fun acceptUsernamePassword(
            input: DataInputStream,
            output: DataOutputStream,
            expectedUser: String = TunnelEndpoints.SOCKS_OPENVPN_USER,
            expectedPass: String = TunnelEndpoints.SOCKS_OPENVPN_PASS,
        ) {
            val authVer = input.readUnsignedByte()
            if (authVer != 0x01) throw IOException("SOCKS auth ver=$authVer")
            val uLen = input.readUnsignedByte()
            val user = ByteArray(uLen).also { input.readFully(it) }
                .toString(StandardCharsets.UTF_8)
            val pLen = input.readUnsignedByte()
            val pass = ByteArray(pLen).also { input.readFully(it) }
                .toString(StandardCharsets.UTF_8)
            val ok = user == expectedUser && pass == expectedPass
            output.write(byteArrayOf(0x01, if (ok) 0x00 else 0x01))
            output.flush()
            if (!ok) throw IOException("SOCKS username/password rejected")
        }

        fun readConnectRequest(input: DataInputStream): Dest {
            val reqVer = input.readUnsignedByte()
            val cmd = input.readUnsignedByte()
            input.readUnsignedByte() // RSV
            val atyp = input.readUnsignedByte()
            // Drain DST.ADDR + DST.PORT per ATYP BEFORE validating VER/CMD:
            // the stream stays well-framed for a REP reply, and Tor RESOLVE
            // (CMD=0xF0, port 0) parses instead of dying at the cmd check.
            // Unknown ATYP cannot be drained (no length) — reject 0x08.
            val host = when (atyp) {
                0x01 -> {
                    val raw = ByteArray(4)
                    input.readFully(raw)
                    InetAddress.getByAddress(raw).hostAddress
                        ?: throw RequestRejected(0x08, "SOCKS IPv4 parse failed")
                }
                0x03 -> {
                    val n = input.readUnsignedByte()
                    val raw = ByteArray(n)
                    input.readFully(raw)
                    String(raw, StandardCharsets.UTF_8)
                }
                0x04 -> {
                    val raw = ByteArray(16)
                    input.readFully(raw)
                    InetAddress.getByAddress(raw).hostAddress
                        ?: throw RequestRejected(0x08, "SOCKS IPv6 parse failed")
                }
                else -> throw RequestRejected(0x08, "SOCKS bad atyp=$atyp")
            }
            val port = input.readUnsignedShort()
            if (reqVer != 0x05) {
                throw RequestRejected(0x01, "SOCKS unsupported request ver=$reqVer cmd=$cmd")
            }
            return when (cmd) {
                0x01 -> {
                    if (!TorNetPolicy.isValidSocksDestination(host) ||
                        !TorNetPolicy.isValidPort(port)
                    ) {
                        // OPSEC (data-plane LOW): destination host must not
                        // reach logs via this message (it is logged verbatim
                        // at the reject site) — length + port only.
                        throw RequestRejected(
                            0x02,
                            "SOCKS invalid destination len=${host.length} port=$port",
                        )
                    }
                    Dest(host, port, cmd)
                }
                Socks5Client.CMD_RESOLVE -> {
                    // Tor extension: hostname → IP. Port is 0 on the wire;
                    // only meaningful for ATYP_DOMAINNAME destinations.
                    if (atyp != 0x03 || !TorNetPolicy.isValidSocksDestination(host)) {
                        throw RequestRejected(0x02, "SOCKS RESOLVE requires hostname destination")
                    }
                    Dest(host, 0, cmd)
                }
                else -> throw RequestRejected(
                    0x07,
                    "SOCKS unsupported request ver=$reqVer cmd=$cmd",
                )
            }
        }

        /** Full NO-AUTH + CONNECT for unit tests. */
        fun acceptNoAuthConnect(
            input: DataInputStream,
            output: DataOutputStream,
        ): Dest {
            val method = negotiateMethod(input, output)
            if (method != Method.NO_AUTH) {
                throw IOException("expected NO AUTH, got $method")
            }
            return readConnectRequest(input)
        }
    }
}
