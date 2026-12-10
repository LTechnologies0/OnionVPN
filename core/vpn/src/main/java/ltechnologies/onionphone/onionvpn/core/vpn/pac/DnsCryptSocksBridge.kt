package ltechnologies.onionphone.onionvpn.core.vpn.pac

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.nio.charset.StandardCharsets
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Future
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import ltechnologies.onionphone.onionvpn.core.model.TorNetPolicy
import ltechnologies.onionphone.onionvpn.core.vpn.firewall.ConnectionOwnerResolver
import ltechnologies.onionphone.onionvpn.core.vpn.firewall.FirewallBridge
import ltechnologies.onionphone.onionvpn.core.vpn.firewall.SocksConnectPlane
import ltechnologies.onionphone.onionvpn.core.vpn.forwarder.HandshakeDeadline
import ltechnologies.onionphone.onionvpn.core.vpn.forwarder.Socks5Client
import timber.log.Timber

/**
 * Loopback SOCKS5 bridge for PAC clients:
 * 1. Accept CONNECT (hostname or IPv4)
 * 2. Resolve hostnames via **DNSCrypt** (not Tor DNSPort / exit DNS)
 * 3. CONNECT by IP through Tor apps SocksPort
 *
 * Chrome/Edge always do SOCKS remote DNS against whatever SOCKS they dial —
 * pointing PAC at raw Tor SOCKS would use Tor DNS. This bridge fixes that.
 *
 * `.onion` hostnames skip DNSCrypt and are passed to Tor as SOCKS5 hostname.
 */
class DnsCryptSocksBridge(
    private val listenPort: Int = TunnelEndpoints.PAC_BRIDGE_SOCKS_PORT,
) {
    private val running = AtomicBoolean(false)
    private val torSocksPort = AtomicInteger(0)
    private val dnsCryptPort = AtomicInteger(0)
    private val serverRef = AtomicReference<ServerSocket?>(null)
    private var acceptThread: Thread? = null
    private var clientExecutor = newClientExecutor()
    /** Bounded pipe pool — copy tasks must not spawn raw threads or block the client pool unboundedly. */
    private var pipeExecutor = newPipeExecutor()
    /**
     * Pipe-half slots reserved BEFORE upstream CONNECT + success reply
     * (mirrors SocksUidBridge): capacity is proven before 0x00 goes on
     * the wire, and the reply can then be written before any pipe
     * thread touches the client stream.
     */
    private val pipeSlots = Semaphore(MAX_PIPE_HALF_SLOTS)
    private val uidMissSample = AtomicLong(0)
    /**
     * Live client+upstream sockets — closed by [stop] so blocked pipe reads
     * (soTimeout=0) unblock (interrupt alone cannot). Without this, stop()
     * leaked the reverse pipe thread + 2 pipe slots per stopped session and
     * old sessions kept relaying on the captured upstream (data-plane M2).
     */
    private val liveSockets = java.util.Collections.newSetFromMap(
        java.util.concurrent.ConcurrentHashMap<Socket, Boolean>(),
    )

    fun updateUpstream(torSocks: Int, dnsCrypt: Int) {
        torSocksPort.set(torSocks.coerceAtLeast(0))
        dnsCryptPort.set(dnsCrypt.coerceAtLeast(0))
        Timber.i(
            "PAC DNSCrypt→Tor bridge upstream torSocks=%d dnsCrypt=%d listen=%d",
            torSocksPort.get(),
            dnsCryptPort.get(),
            listenPort,
        )
    }

    fun start() {
        if (!running.compareAndSet(false, true)) return
        if (clientExecutor.isShutdown || clientExecutor.isTerminated) {
            clientExecutor = newClientExecutor()
        }
        if (pipeExecutor.isShutdown || pipeExecutor.isTerminated) {
            pipeExecutor = newPipeExecutor()
        }
        val server = try {
            ServerSocket(listenPort, 32, InetAddress.getByName(TunnelEndpoints.LOOPBACK))
        } catch (e: Exception) {
            running.set(false)
            Timber.e(e, "PAC SOCKS bridge bind failed :$listenPort")
            throw e
        }
        serverRef.set(server)
        val acceptServer = server
        acceptThread = Thread({
            Timber.i(
                "PAC SOCKS bridge listening socks5://%s:%d (DNS via DNSCrypt)",
                TunnelEndpoints.LOOPBACK,
                listenPort,
            )
            while (!acceptServer.isClosed) {
                try {
                    val client = acceptServer.accept()
                    liveSockets.add(client)
                    // Snapshot peer UID at accept time: after pool dequeue (or a
                    // peer disconnect while queued) the /proc entry may be gone
                    // and resolution would miss spuriously. Identity is bound
                    // to this accepted socket's 5-tuple from here on.
                    val clientUid = runCatching { resolveClientUid(client) }
                        .getOrDefault(INVALID_UID_FALLBACK)
                    try {
                        clientExecutor.execute { handleClient(client, clientUid) }
                    } catch (_: java.util.concurrent.RejectedExecutionException) {
                        liveSockets.remove(client)
                        runCatching { client.close() }
                    }
                } catch (_: SocketException) {
                    // Closed socket is terminal; transient accept errors
                    // (EMFILE etc.) must not silently kill the listener.
                    if (acceptServer.isClosed) break
                    Timber.d("PAC SOCKS accept error — backing off")
                    runCatching { Thread.sleep(200L) }
                } catch (e: Exception) {
                    if (!acceptServer.isClosed) {
                        Timber.d(e, "PAC SOCKS accept error")
                        // Back off: persistent errors would otherwise spin-hot.
                        runCatching { Thread.sleep(200L) }
                    }
                }
            }
        }, "onionvpn-pac-socks-accept").apply {
            isDaemon = true
            start()
        }
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        updateUpstream(0, 0)
        runCatching { serverRef.getAndSet(null)?.close() }
        acceptThread?.let { t ->
            t.interrupt()
            runCatching { t.join(2_000L) }
        }
        acceptThread = null
        // Close live session sockets first: shutdownNow() interrupts do not
        // unblock socket reads (pipes run with soTimeout=0), so idle pipe
        // threads would otherwise linger past teardown holding slots/fds
        // and relaying on the captured upstream.
        liveSockets.forEach { runCatching { it.close() } }
        liveSockets.clear()
        clientExecutor.shutdownNow()
        pipeExecutor.shutdownNow()
        runCatching { clientExecutor.awaitTermination(2, TimeUnit.SECONDS) }
        runCatching { pipeExecutor.awaitTermination(2, TimeUnit.SECONDS) }
        // Catch any socket registered concurrently with the first sweep.
        liveSockets.forEach { runCatching { it.close() } }
        liveSockets.clear()
        Timber.i("PAC SOCKS bridge stopped")
    }

    private fun newClientExecutor(): ThreadPoolExecutor =
        ThreadPoolExecutor(
            2,
            32,
            60L,
            TimeUnit.SECONDS,
            ArrayBlockingQueue(32),
            { r -> Thread(r, "onionvpn-pac-socks").apply { isDaemon = true } },
            ThreadPoolExecutor.AbortPolicy(),
        ).apply { allowCoreThreadTimeOut(true) }

    private fun newPipeExecutor(): ThreadPoolExecutor =
        ThreadPoolExecutor(
            2,
            MAX_PIPE_THREADS,
            60L,
            TimeUnit.SECONDS,
            ArrayBlockingQueue(64),
            { r -> Thread(r, "onionvpn-pac-pipe").apply { isDaemon = true } },
            ThreadPoolExecutor.AbortPolicy(),
        ).apply { allowCoreThreadTimeOut(true) }

    private fun handleClient(client: Socket, clientUid: Int) {
        client.use { c ->
            c.tcpNoDelay = true
            // Cumulative 30s for greeting+request reads (per-read SO_TIMEOUT
            // alone let a trickling local peer pin a PAC worker indefinitely).
            val handshakeDeadline = HandshakeDeadline(CLIENT_HANDSHAKE_MS)
            val input = DataInputStream(handshakeDeadline.stream(c))
            val output = DataOutputStream(c.getOutputStream())
            var successReplied = false
            var pipeSlotsHeld = false
            var upstreamSocket: Socket? = null
            try {
                // Greeting
                val ver = input.readUnsignedByte()
                if (ver != 0x05) throw IOException("not SOCKS5")
                val nMethods = input.readUnsignedByte()
                // Parse the offered set (exact reads — skipBytes may partial-skip).
                // Reply NO AUTH only if actually offered (RFC 1928 §3); else 0xFF.
                var offersNoAuth = false
                repeat(nMethods) {
                    if (input.readUnsignedByte() == 0x00) offersNoAuth = true
                }
                if (!offersNoAuth) {
                    output.writeByte(0x05)
                    output.writeByte(0xFF)
                    output.flush()
                    return
                }
                // No auth — PAC clients rarely send IsolateSOCKSAuth credentials.
                output.writeByte(0x05)
                output.writeByte(0x00)
                output.flush()

                val reqVer = input.readUnsignedByte()
                val cmd = input.readUnsignedByte()
                input.readUnsignedByte() // rsv
                val atyp = input.readUnsignedByte()
                // Drain DST.ADDR+PORT before any reply — Chrome UDP ASSOCIATE probes
                // leave those bytes queued; answering early desyncs and resets the socket.
                val dest = try {
                    readAddress(input, atyp)
                } catch (_: Exception) {
                    safeReply(output, REP_ATYP_NOT_SUPPORTED)
                    return
                }
                if (reqVer != 0x05 || cmd != CMD_CONNECT) {
                    // BIND / UDP ASSOCIATE unsupported (TCP-only Tor path).
                    Timber.v("PAC SOCKS reject cmd=0x%02x (CONNECT only)", cmd)
                    safeReply(output, REP_COMMAND_NOT_SUPPORTED)
                    return
                }
                val (host, port) = dest
                if (!TorNetPolicy.isValidSocksDestination(host) || !TorNetPolicy.isValidPort(port)) {
                    Timber.v("PAC SOCKS reject invalid dest port=%d", port)
                    safeReply(output, REP_GENERAL_FAILURE)
                    return
                }
                // Literal private/LAN/CGNAT — never burn Tor circuits (parity with SocksUidBridge).
                TunnelEndpoints.parseIpv4Literal(host)?.let { ipInt ->
                    if (TorNetPolicy.mustBlackholeIpv4Destination(ipInt)) {
                        Timber.v("PAC SOCKS reject blackholed literal")
                        safeReply(output, REP_NOT_ALLOWED)
                        return
                    }
                }
                val torPort = torSocksPort.get()
                val dnsPort = dnsCryptPort.get()
                if (torPort <= 0 || dnsPort <= 0) {
                    safeReply(output, REP_GENERAL_FAILURE)
                    return
                }

                // clientUid snapshot at accept() (see accept loop) — resolving
                // here (after pool dequeue + greeting/CONNECT parse) missed
                // whenever the peer socket vanished from /proc while queued.
                if (!ConnectionOwnerResolver.isValidUid(clientUid)) {
                    // Fail-closed: shared IsolateSOCKSAuth "pac" would merge distinct apps.
                    // Sampled WARN (was VERBOSE — invisible in release log exports).
                    val miss = uidMissSample.incrementAndGet()
                    if (miss == 1L || miss % 256L == 0L) {
                        Timber.w("PAC SOCKS UID miss — refuse CONNECT (sample #%d)", miss)
                    }
                    safeReply(output, REP_NOT_ALLOWED)
                    return
                }
                val (socksUser, socksPass) = pacSocksAuth(clientUid)
                // Reserve pipe capacity BEFORE the upstream CONNECT and the
                // success reply: replying 0x00 first and failing submit
                // afterwards (old order) reset a session the client already
                // believed established. Released in finally — covers the
                // early returns below and exceptions during CONNECT.
                if (!pipeSlots.tryAcquire(2)) {
                    Timber.d("PAC SOCKS pipe pool full — rejecting CONNECT")
                    safeReply(output, REP_GENERAL_FAILURE)
                    return
                }
                pipeSlotsHeld = true
                val resolvedIp: String
                val remote: Socket = if (TunnelEndpoints.isOnionLikeHostname(host)) {
                    resolvedIp = ""
                    if (!FirewallBridge.engine.allowSocksConnect(
                            uid = clientUid,
                            destHost = host,
                            destIp = "",
                            destPort = port,
                            plane = SocksConnectPlane.PAC_DNSCRYPT_BRIDGE,
                        )
                    ) {
                        safeReply(output, REP_NOT_ALLOWED)
                        return
                    }
                    Socks5Client(
                        proxyHost = TunnelEndpoints.LOOPBACK,
                        proxyPort = torPort,
                        username = socksUser,
                        password = socksPass,
                    ).connect(host, port)
                } else {
                    // DNSCrypt path is A-only (like SocksUidBridge pin). IPv6 literals would
                    // SOCKS-CONNECT clearnet IPv6 and bypass that fail-closed policy.
                    if (atyp == ATYP_IPV6) {
                        Timber.v("PAC SOCKS refuse IPv6 literal CONNECT")
                        safeReply(output, REP_NOT_ALLOWED)
                        return
                    }
                    val connectHost = when (atyp) {
                        ATYP_IPV4 -> host
                        else -> {
                            val ip = DnsCryptResolver.resolveIpv4(
                                hostname = host,
                                dnsCryptHost = TunnelEndpoints.LOOPBACK,
                                dnsCryptPort = dnsPort,
                                timeoutMs = DnsCryptResolver.BRIDGE_STUB_TIMEOUT_MS,
                            )
                            ip.hostAddress ?: ip.hostName
                        }
                    }
                    resolvedIp = connectHost
                    // Rebinding: DNSCrypt A may still be private after resolve.
                    TunnelEndpoints.parseIpv4Literal(resolvedIp)?.let { ipInt ->
                        if (TorNetPolicy.mustBlackholeIpv4Destination(ipInt)) {
                            Timber.v("PAC SOCKS reject blackholed resolved")
                            safeReply(output, REP_NOT_ALLOWED)
                            return
                        }
                    }
                    if (!FirewallBridge.engine.allowSocksConnect(
                            uid = clientUid,
                            destHost = host,
                            destIp = resolvedIp,
                            destPort = port,
                            plane = SocksConnectPlane.PAC_DNSCRYPT_BRIDGE,
                        )
                    ) {
                        safeReply(output, REP_NOT_ALLOWED)
                        return
                    }
                    Socks5Client(
                        proxyHost = TunnelEndpoints.LOOPBACK,
                        proxyPort = torPort,
                        username = socksUser,
                        password = socksPass,
                    ).connect(resolvedIp, port)
                }

                // Track before any further fallible step so stop() can force
                // the session down even between CONNECT and pipe start.
                upstreamSocket = remote
                liveSockets.add(remote)
                c.soTimeout = 0
                remote.soTimeout = 0
                // Success reply MUST be fully written before any pipe thread
                // touches c.getOutputStream(): submitting first (old order)
                // let a server-first banner (SSH/SMTP) race ahead of — or
                // interleave with — the SOCKS reply bytes on the same wire.
                // Capacity was reserved above, so submit can now only fail
                // on executor shutdown (session being torn down anyway).
                safeReply(output, REP_SUCCEEDED)
                successReplied = true
                val pipes = startPipe(c, remote)
                if (pipes == null) {
                    Timber.d("PAC SOCKS pipe submit failed after success reply — closing session")
                    return
                }
                joinPipes(pipes, c, remote)
            } catch (e: Exception) {
                if (isBenignSessionEnd(e)) {
                    Timber.v("PAC SOCKS session end: %s", e.javaClass.simpleName)
                } else {
                    // Avoid "failed" wording — log export classifies that as ERROR.
                    Timber.d("PAC SOCKS bridge session abort: %s", e.javaClass.simpleName)
                }
                // Never append a second CONNECT reply once 0x00 is on the wire.
                if (!successReplied) safeReply(output, REP_GENERAL_FAILURE)
            } finally {
                if (pipeSlotsHeld) pipeSlots.release(2)
                liveSockets.remove(c)
                upstreamSocket?.let { up ->
                    liveSockets.remove(up)
                    runCatching { up.close() }
                }
            }
        }
    }

    private fun readAddress(input: DataInputStream, atyp: Int): Pair<String, Int> {
        return when (atyp) {
            ATYP_IPV4 -> {
                val addr = ByteArray(4)
                input.readFully(addr)
                val port = input.readUnsignedShort()
                InetAddress.getByAddress(addr).hostAddress!! to port
            }
            ATYP_DOMAIN -> {
                val n = input.readUnsignedByte()
                val name = ByteArray(n)
                input.readFully(name)
                val port = input.readUnsignedShort()
                String(name, StandardCharsets.US_ASCII) to port
            }
            ATYP_IPV6 -> {
                val addr = ByteArray(16)
                input.readFully(addr)
                val port = input.readUnsignedShort()
                InetAddress.getByAddress(addr).hostAddress!!.substringBefore('%') to port
            }
            else -> throw IOException("bad atyp=$atyp")
        }
    }

    /** Best-effort SOCKS reply; ignores peer closes (Broken pipe / Connection reset). */
    private fun safeReply(output: DataOutputStream, status: Int) {
        try {
            reply(output, status, InetAddress.getByName("0.0.0.0"), 0)
        } catch (_: IOException) {
            // Client already gone — normal after UDP ASSOCIATE / abort probes.
        }
    }

    private fun reply(output: DataOutputStream, status: Int, bind: InetAddress, port: Int) {
        output.writeByte(0x05)
        output.writeByte(status)
        output.writeByte(0x00)
        val raw = bind.address
        if (raw.size == 4) {
            output.writeByte(ATYP_IPV4)
            output.write(raw)
        } else {
            output.writeByte(ATYP_IPV4)
            output.write(byteArrayOf(0, 0, 0, 0))
        }
        output.writeShort(port)
        output.flush()
    }

    /**
     * Probes / browsers often open SOCKS then hang up, or race DNSCrypt before
     * the stub is listening — not actionable failures.
     */
    private fun isBenignSessionEnd(e: Throwable): Boolean {
        when (e) {
            is java.io.EOFException -> return true
            is InterruptedException -> return true
            is SocketException -> return true
            is java.net.SocketTimeoutException -> return true
            is java.net.UnknownHostException -> return true
        }
        val msg = e.message?.lowercase() ?: return false
        // HTTP/TLS probes hitting the PAC SOCKS port → "not SOCKS5"; teardown → interrupt.
        return "broken pipe" in msg ||
            "connection reset" in msg ||
            "connection abort" in msg ||
            "connection refused" in msg ||
            "status=1" in msg ||
            "not socks5" in msg ||
            "poll timed out" in msg ||
            "interrupted" in msg
    }

    /**
     * Submit both copy directions to the bounded pipe pool. Returns null
     * (after closing both sockets) only if the executor rejects despite
     * the caller's reserved [pipeSlots] (shutdown race) — the success
     * reply is already on the wire by then, so the caller just closes.
     */
    private fun startPipe(a: Socket, b: Socket): Pair<Future<*>, Future<*>>? {
        val f1 = try {
            pipeExecutor.submit { copyHalf(a, b) }
        } catch (_: RejectedExecutionException) {
            runCatching { a.close() }
            runCatching { b.close() }
            return null
        }
        val f2 = try {
            pipeExecutor.submit { copyHalf(b, a) }
        } catch (_: RejectedExecutionException) {
            // First direction is running alone: force-close so it unblocks
            // via exception, wait briefly for it to finish, then fail.
            runCatching { a.close() }
            runCatching { b.close() }
            runCatching { f1.get(2, TimeUnit.SECONDS) }
            return null
        }
        return f1 to f2
    }

    private fun joinPipes(pipes: Pair<Future<*>, Future<*>>, a: Socket, b: Socket) {
        try {
            pipes.first.get()
            pipes.second.get()
        } catch (_: Exception) {
            // Direction failure already half-closed in copyHalf; outer
            // handleClient catch classifies/logging. Close below is final.
        } finally {
            runCatching { a.close() }
            runCatching { b.close() }
        }
    }

    /**
     * One-directional copy with half-close semantics: on EOF/error, FIN the
     * peer and bound the reverse direction with an idle drain timeout.
     * Closing both sockets on first EOF (the old behavior) discarded
     * in-flight response data after a client half-close.
     */
    private fun copyHalf(from: Socket, to: Socket) {
        try {
            from.getInputStream().copyTo(to.getOutputStream())
        } catch (_: Exception) {
            // Read/write failure — treat like EOF for half-close purposes.
        } finally {
            runCatching { to.shutdownOutput() }
            runCatching { to.soTimeout = HALF_CLOSE_DRAIN_MS }
        }
    }

    private fun resolveClientUid(client: Socket): Int =
        FirewallBridge.resolveSocksClientUid?.invoke(client) ?: INVALID_UID_FALLBACK

    /**
     * Per-client IsolateSOCKSAuth so PAC helpers do not share one circuit pool
     * (Tor path-spec / X-Tor-Stream-Isolation analogue via SOCKS username).
     * Caller must fail-closed on invalid UID — never fall back to shared [SOCKS_PAC_USER].
     */
    private fun pacSocksAuth(uid: Int): Pair<String, String> {
        val epoch = TunnelEndpoints.appSocksNymEpoch
        val user = if (epoch > 0) "pac$uid-n$epoch" else "pac$uid"
        // Password mirrors app IsolateSOCKSAuth (`p{uid}` / `p{uid}-nN`) — sidecar allowlist.
        return user to TunnelEndpoints.socksPassForUid(uid, epoch)
    }

    companion object {
        private const val INVALID_UID_FALLBACK = -1
        private const val CMD_CONNECT = 0x01
        /** Cumulative budget for client greeting+request reads. */
        private const val CLIENT_HANDSHAKE_MS = 30_000L
        private const val HALF_CLOSE_DRAIN_MS = 30_000
        private const val ATYP_IPV4 = 0x01
        private const val ATYP_DOMAIN = 0x03
        private const val ATYP_IPV6 = 0x04
        private const val REP_SUCCEEDED = 0x00
        private const val REP_GENERAL_FAILURE = 0x01
        private const val REP_NOT_ALLOWED = 0x02
        private const val REP_COMMAND_NOT_SUPPORTED = 0x07
        private const val REP_ATYP_NOT_SUPPORTED = 0x08
        /** Pipe pool max threads (see newPipeExecutor); slots == threads (one thread per half). */
        private const val MAX_PIPE_THREADS = 64
        private const val MAX_PIPE_HALF_SLOTS = MAX_PIPE_THREADS
    }
}
