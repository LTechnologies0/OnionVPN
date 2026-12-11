package ltechnologies.onionphone.onionvpn.core.vpn.dns

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.FilterInputStream
import java.io.InputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import ltechnologies.onionphone.onionvpn.core.model.SocksJavaProxyAuth
import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import ltechnologies.onionphone.onionvpn.core.vpn.forwarder.HandshakeDeadline
import ltechnologies.onionphone.onionvpn.core.vpn.forwarder.Socks5Client
import ltechnologies.onionphone.onionvpn.core.model.net.SecureTorHttp.applyTorClientHardening
import okhttp3.ConnectionPool
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import timber.log.Timber

/**
 * Loopback DNS bootstrap for DNSCrypt `bootstrap_resolvers` / `netprobe_address`.
 *
 * DNSCrypt uses `force_tcp = true` for Tor, so bootstrap prefers **TCP DNS**
 * (RFC 1035 length-prefixed). Arti’s stock `dns-proxy` is UDP-only — without a
 * TCP listener on the same port, DNSCrypt cannot bootstrap on Arti.
 *
 * Resolve order for A queries:
 * 1. Optional [hostnameResolver] (Arti Ext JNI → `TorClient::resolve`)
 * 2. Optional SOCKS Tor `RESOLVE` (0xF0) via [socksPort] (Arti SOCKS / role mux)
 * 3. DoH POST `/dns-query` over SOCKS CONNECT to :443 (exit-policy safe)
 *
 * UDP bind is optional: set [bindUdp]=false when Arti already owns UDP :dnsPort.
 * TCP and UDP may share the same port number (different protocols).
 */
class SocksDnsBootstrapRelay(
    private val listenPort: Int,
    private val socksHost: String = TunnelEndpoints.LOOPBACK,
    private val socksPort: Int,
    private val socksUser: String = TunnelEndpoints.dnsCryptSocksUser(),
    private val socksPass: String = TunnelEndpoints.socksDnsCryptPass(),

    private val dohConnectHost: String = DEFAULT_DOH_CONNECT_HOST,
    private val dohSniHost: String = DEFAULT_DOH_SNI_HOST,
    private val dohPort: Int = DEFAULT_DOH_PORT,
    private val dohPath: String = DEFAULT_DOH_PATH,
    /** Bind UDP DNS (skip when Arti dns-proxy already listens on [listenPort]). */
    private val bindUdp: Boolean = true,
    /** Bind TCP DNS — required for DNSCrypt `force_tcp` bootstrap/netprobe. */
    private val bindTcp: Boolean = true,
    /**
     * When true, try Tor SOCKS RESOLVE before DoH.
     * onionmasq sidecar supports RESOLVE via Arti TorClient::resolve.
     */
    private val useSocksResolve: Boolean = true,
    /** Optional Arti Ext / app resolver: hostname → dotted IPv4 (or null). */
    private val hostnameResolver: ((String) -> String?)? = null,
) {
    private val running = AtomicBoolean(false)
    /** Audit TLS-2: enabledProtocols failure is logged once per relay instance. */
    private val protocolsFailureLogged = AtomicBoolean(false)
    private var udpSocket: DatagramSocket? = null
    private var tcpServer: ServerSocket? = null
    private var udpThread: Thread? = null
    private var tcpThread: Thread? = null
    private var pool = newPool()
    /** Live TCP/upstream sockets — closed by [stop] so blocked reads unblock (interrupt alone cannot). */
    private val liveSockets = java.util.Collections.newSetFromMap(
        java.util.concurrent.ConcurrentHashMap<Socket, Boolean>(),
    )
    /**
     * Shared across per-query OkHttp clients (each needs its own
     * deadline-derived callTimeout, so clients cannot be cached whole):
     * warm TLS connections survive between queries instead of a fresh
     * pool + handshake per DoH endpoint attempt. Evicted in [stop].
     */
    private val dohConnectionPool = ConnectionPool(
        maxIdleConnections = 5,
        keepAliveDuration = 5,
        TimeUnit.MINUTES,
    )

    fun start() {
        stop()
        require(bindUdp || bindTcp) { "SocksDnsBootstrapRelay needs bindUdp and/or bindTcp" }
        pool = newPool()
        running.set(true)

        var udpOk = false
        var tcpOk = false
        if (bindTcp) {
            val server = ServerSocket()
            try {
                server.reuseAddress = true
                server.bind(
                    java.net.InetSocketAddress(TunnelEndpoints.LOOPBACK, listenPort),
                    32,
                )
            } catch (error: Exception) {
                runCatching { server.close() }
                running.set(false)
                throw error
            }
            tcpServer = server
            tcpOk = true
            tcpThread = Thread({ tcpAcceptLoop(server) }, "socks-dns-bootstrap-tcp").apply {
                isDaemon = true
                start()
            }
        }
        if (bindUdp) {
            try {
                val sock = DatagramSocket(listenPort, InetAddress.getByName(TunnelEndpoints.LOOPBACK))
                sock.soTimeout = 0
                udpSocket = sock
                udpOk = true
                udpThread = Thread({ udpReceiveLoop(sock) }, "socks-dns-bootstrap-udp").apply {
                    isDaemon = true
                    start()
                }
            } catch (error: Exception) {
                Timber.w(
                    error,
                    "SocksDnsBootstrapRelay UDP :%d bind failed — TCP-only (Arti dns-proxy may own UDP)",
                    listenPort,
                )
                if (!tcpOk) {
                    running.set(false)
                    throw error
                }
            }
        }
        Timber.i(
            "SocksDnsBootstrapRelay listen=:%d tcp=%s udp=%s socks=:%d " +
                "socksResolve=%s nativeResolve=%s dohPort=%d path_len=%d",
            listenPort,
            tcpOk,
            udpOk,
            socksPort,
            useSocksResolve,
            hostnameResolver != null,
            dohPort,
            dohPath.length,
        )
    }

    fun stop() {
        running.set(false)
        runCatching { udpSocket?.close() }
        runCatching { tcpServer?.close() }
        udpSocket = null
        tcpServer = null
        // Join accept/receive threads BEFORE any restart can flip `running`
        // back to true: both loops key off the shared AtomicBoolean, so an
        // un-joined old thread would wake on running=true and spin forever
        // on its closed socket after a same-instance restart (LOW). Socket
        // closes above unblock receive()/accept(), so joins return promptly.
        udpThread?.let { t ->
            t.interrupt()
            runCatching { t.join(2_000L) }
        }
        tcpThread?.let { t ->
            t.interrupt()
            runCatching { t.join(2_000L) }
        }
        udpThread = null
        tcpThread = null
        // Close live session sockets first: shutdownNow() interrupts do not
        // unblock socket reads, so accepted TCP clients (and raw-SSL
        // upstreams) would otherwise linger past teardown.
        liveSockets.forEach { runCatching { it.close() } }
        liveSockets.clear()
        pool.shutdownNow()
        runCatching { pool.awaitTermination(2, TimeUnit.SECONDS) }
        liveSockets.forEach { runCatching { it.close() } }
        liveSockets.clear()
        // Close idle pooled DoH connections (in-flight execute() calls are
        // bounded by their per-attempt callTimeout and finish on their own).
        runCatching { dohConnectionPool.evictAll() }
    }

    /**
     * Probe for DNSCrypt `force_tcp` path first (TCP), then UDP.
     */
    fun probeOnce(timeoutMs: Int = 3_000): Boolean {
        if (!running.get()) return false
        if (probeOnceTcp(timeoutMs)) return true
        return probeOnceUdp(timeoutMs)
    }

    fun probeOnceTcp(timeoutMs: Int = 3_000): Boolean {
        if (!running.get() || tcpServer == null) return false
        return try {
            Socket().use { sock ->
                sock.connect(
                    java.net.InetSocketAddress(TunnelEndpoints.LOOPBACK, listenPort),
                    timeoutMs.coerceAtLeast(500),
                )
                sock.soTimeout = timeoutMs
                val query = MINIMAL_DNS_QUERY
                // Do not close stream wrappers — that closes the Socket.
                val out = DataOutputStream(sock.getOutputStream())
                out.writeShort(query.size)
                out.write(query)
                out.flush()
                val inp = DataInputStream(sock.getInputStream())
                val len = inp.readUnsignedShort()
                if (len < 12 || len > 4_096) return false
                val resp = ByteArray(len)
                inp.readFully(resp)
                resp.size >= 12 &&
                    resp[0] == query[0] &&
                    resp[1] == query[1]
            }
        } catch (_: Exception) {
            false
        }
    }

    fun probeOnceUdp(timeoutMs: Int = 3_000): Boolean {
        if (!running.get() || udpSocket == null) return false
        return try {
            DatagramSocket(0, InetAddress.getByName(TunnelEndpoints.LOOPBACK)).use { probe ->
                probe.soTimeout = timeoutMs
                val target = InetAddress.getByName(TunnelEndpoints.LOOPBACK)
                probe.connect(target, listenPort)
                val query = minimalQueryWithRandomId()
                probe.send(DatagramPacket(query, query.size, target, listenPort))
                val response = DatagramPacket(ByteArray(512), 512)
                probe.receive(response)
                val data = response.data
                response.length >= 12 &&
                    data[0] == query[0] && data[1] == query[1] &&
                    (data[2].toInt() and 0x80) != 0
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun udpReceiveLoop(sock: DatagramSocket) {
        // 4096 (EDNS max) to match the TCP path cap — 2048 silently
        // truncated oversize UDP queries into unparseable drops.
        val buf = ByteArray(4096)
        while (running.get()) {
            try {
                val packet = DatagramPacket(buf, buf.size)
                sock.receive(packet)
                val query = buf.copyOf(packet.length)
                val client = packet.address
                val clientPort = packet.port
                try {
                    pool.execute {
                        if (!running.get()) return@execute
                        val answer = resolveQuery(query) ?: return@execute
                        if (!running.get()) return@execute
                        runCatching {
                            sock.send(DatagramPacket(answer, answer.size, client, clientPort))
                        }.onFailure {
                            if (running.get()) Timber.d(it, "SocksDnsBootstrapRelay UDP send failed")
                        }
                    }
                } catch (_: RejectedExecutionException) {
                    // Pool saturated — drop the query (UDP clients retry);
                    // must not spin the receive loop logging an error per packet.
                    if (running.get()) Timber.d("SocksDnsBootstrapRelay UDP overload — query dropped")
                }
            } catch (error: Exception) {
                if (running.get()) {
                    Timber.d(error, "SocksDnsBootstrapRelay UDP packet error")
                }
            }
        }
    }

    private fun tcpAcceptLoop(server: ServerSocket) {
        while (running.get()) {
            try {
                val client = server.accept()
                liveSockets.add(client)
                try {
                    pool.execute {
                        try {
                            handleTcpClient(client)
                        } finally {
                            runCatching { client.close() }
                            liveSockets.remove(client)
                        }
                    }
                } catch (_: java.util.concurrent.RejectedExecutionException) {
                    liveSockets.remove(client)
                    runCatching { client.close() }
                }
            } catch (error: Exception) {
                if (running.get()) {
                    Timber.d(error, "SocksDnsBootstrapRelay TCP accept error")
                    // Back off: persistent errors would otherwise spin-hot.
                    runCatching { Thread.sleep(200L) }
                }
            }
        }
    }

    private fun handleTcpClient(client: Socket) {
        if (!running.get()) return
        val out = DataOutputStream(client.getOutputStream())
        // DNSCrypt may pipeline one query per connection; serve until EOF / error.
        // Per-query cumulative read deadline: a fresh HandshakeDeadline per
        // query bounds length-prefix + payload trickle to 20s total (per-read
        // SO_TIMEOUT alone re-armed on every byte and pinned the worker).
        while (running.get()) {
            val inp = DataInputStream(HandshakeDeadline(TCP_QUERY_READ_MS).stream(client))
            val len = try {
                inp.readUnsignedShort()
            } catch (_: Exception) {
                break
            }
            if (len < 12 || len > 4_096) break
            val query = ByteArray(len)
            try {
                inp.readFully(query)
            } catch (_: Exception) {
                break
            }
            val answer = resolveQuery(query) ?: break
            try {
                out.writeShort(answer.size)
                out.write(answer)
                out.flush()
            } catch (_: Exception) {
                break
            }
        }
    }

    /**
     * Prefer Tor-native resolve for A queries; fall back to DoH over SOCKS.
     * One overall budget ([RESOLVE_BUDGET_MS], the Tor SocksTimeout /
     * DNSCrypt netprobe_timeout anchor) caps the whole chain — previously
     * RESOLVE(120s) → 4 endpoints × (OkHttp 45s + raw SSL 120s×2) could pin
     * a worker for 10+ minutes per query.
     */
    private fun resolveQuery(udpQuery: ByteArray): ByteArray? {
        if (!running.get()) return null
        val deadlineNs = System.nanoTime() + RESOLVE_BUDGET_MS * 1_000_000L
        resolveViaTorA(udpQuery, deadlineNs)?.let { return it }
        return resolveViaDoh(udpQuery, deadlineNs)
    }

    private fun remainingMs(deadlineNs: Long): Long =
        ((deadlineNs - System.nanoTime()) / 1_000_000L).coerceAtLeast(0L)

    /**
     * Stream over [socket]'s input that re-arms `soTimeout` to
     * min(25s per-read cap, remaining chain budget) before every underlying
     * read and fails once the shared deadline passes. Keeps many-small-reads
     * HTTP parsing inside the one 120s resolve budget.
     */
    private fun deadlineArmedStream(socket: Socket, deadlineNs: Long): InputStream =
        object : FilterInputStream(socket.getInputStream()) {
            private fun arm() {
                val rem = remainingMs(deadlineNs)
                if (rem <= 0L) {
                    throw java.net.SocketTimeoutException("DoH resolve deadline exceeded")
                }
                socket.soTimeout = minOf(RAW_SSL_READ_CAP_MS, rem).toInt().coerceAtLeast(1)
            }

            override fun read(): Int {
                arm()
                return super.read()
            }

            override fun read(b: ByteArray, off: Int, len: Int): Int {
                arm()
                return super.read(b, off, len)
            }
        }

    private fun resolveViaTorA(udpQuery: ByteArray, deadlineNs: Long): ByteArray? {
        if (!isInetAQuery(udpQuery)) return null
        val parsed = DnsPacketParser.parse(udpQuery, 0, udpQuery.size) ?: return null
        val qname = parsed.qname?.takeIf { it.isNotBlank() } ?: return null

        hostnameResolver?.invoke(qname)?.let { ip ->
            DnsOnionAutomapReply.buildAResponse(udpQuery, 0, udpQuery.size, ip)?.let { return it }
        }

        if (useSocksResolve) {
            val remaining = remainingMs(deadlineNs)
            if (remaining <= 0L) return null
            runCatching {
                Socks5Client(
                    proxyHost = socksHost,
                    proxyPort = socksPort,
                    username = socksUser,
                    password = socksPass,
                    connectTimeoutMs = 15_000,
                    handshakeTimeoutMs = minOf(120_000L, remaining).toInt().coerceAtLeast(1),
                ).resolve(qname)
            }.onSuccess { addr ->
                val host = addr.hostAddress?.substringBefore('%') ?: return@onSuccess
                // Prefer IPv4 for DNSCrypt bootstrap (block_ipv6=true).
                if (addr.address.size == 4) {
                    DnsOnionAutomapReply.buildAResponse(udpQuery, 0, udpQuery.size, host)
                        ?.let { return it }
                }
            }.onFailure {
                if (running.get()) {
                    Timber.d(it, "SocksDnsBootstrapRelay SOCKS RESOLVE failed")
                }
            }
        }
        return null
    }

    private fun resolveViaDoh(udpQuery: ByteArray, deadlineNs: Long): ByteArray? {
        if (!running.get()) return null
        // Audit TLS-1 (device-verified 400/505 on every endpoint, root cause
        // TBD): log the ARRIVING wire shape once per query so the next
        // device log can correlate server rejections with qtype/flags/EDNS
        // of the DNSCrypt bootstrap query we forward verbatim. QNAME is
        // deliberately NOT logged (query-name leak; dest_len convention).
        if (running.get()) {
            Timber.d(
                "SocksDnsBootstrapRelay DoH query shape=%s",
                DohDiagnostics.describeQuery(udpQuery),
            )
        }
        val endpoints = buildList {
            add(DohEndpoint(dohConnectHost, dohSniHost, dohPort, dohPath))
            DOH_ENDPOINTS.forEach { ep ->
                if (ep.sniHost != dohSniHost) add(ep)
            }
        }
        for ((index, endpoint) in endpoints.withIndex()) {
            if (!running.get()) return null
            var remaining = remainingMs(deadlineNs)
            if (remaining <= 0L) return null
            // Prefer OkHttp (battle-tested TLS+ALPN over Java SOCKS) — raw SSLSocket
            // over Socks5Client often got EOF mid-handshake on onionmasq sidecar.
            resolveViaDohOkHttp(udpQuery, endpoint, index, remaining)?.let { return it }
            if (!running.get()) return null
            // Pass the shared deadline itself (not a remainingMs snapshot):
            // the raw-SSL leg recomputes what's left before each target and
            // each phase so its legs cannot overrun the 120s chain budget.
            resolveViaDohRawSsl(udpQuery, endpoint, index, deadlineNs)?.let { return it }
        }
        return null
    }

    /**
     * DoH via OkHttp → Java SOCKS5h (hostname CONNECT) → Tor/onionmasq sidecar.
     * Same pattern as ExitIpValidator — Conscrypt + ALPN handled by OkHttp.
     */
    private fun resolveViaDohOkHttp(
        udpQuery: ByteArray,
        endpoint: DohEndpoint,
        endpointIndex: Int,
        remainingMs: Long,
    ): ByteArray? {
        if (!running.get() || remainingMs <= 0L) return null
        return try {
            val client = OkHttpClient.Builder()
                .proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress(socksHost, socksPort)))
                .dns(BootstrapTorSocksDns)
                .connectionPool(dohConnectionPool)
                .connectTimeout(20, TimeUnit.SECONDS)
                .readTimeout(25, TimeUnit.SECONDS)
                .writeTimeout(20, TimeUnit.SECONDS)
                // Cap the per-endpoint attempt by the overall resolve budget.
                .callTimeout(minOf(45_000L, remainingMs).coerceAtLeast(1L), TimeUnit.MILLISECONDS)
                .retryOnConnectionFailure(true)
                .applyTorClientHardening()
                .build()
            val url = "https://${endpoint.sniHost}:${endpoint.port}${endpoint.path}"
            SocksJavaProxyAuth.withCredentials(socksUser, socksPass, socksPort) {
                client.newCall(buildDohRequest(udpQuery, url)).execute().use { response ->
                    if (!response.isSuccessful) {
                        // Audit TLS-1: status + bounded body excerpt + endpoint
                        // index (no hostname — dest_len convention) so the next
                        // device log shows WHY the server rejected the request.
                        val excerpt = DohDiagnostics.excerpt(readErrorBodyExcerpt(response.body))
                        Timber.d(
                            "SocksDnsBootstrapRelay DoH HTTP %s ep=%d port=%d connect_len=%d body=%s",
                            response.code,
                            endpointIndex,
                            endpoint.port,
                            endpoint.connectHost.length,
                            excerpt,
                        )
                        return@withCredentials null
                    }
                    val body = response.body ?: return@withCredentials null
                    // Bounded read (parity with the raw path's 4096 cap):
                    // body.bytes() was unbounded — a misbehaving DoH endpoint
                    // could force arbitrary allocation.
                    val raw = readCappedBody(body) ?: return@withCredentials null
                    bindDohResponse(udpQuery, raw)
                }
            }
        } catch (error: Exception) {
            if (running.get()) {
                Timber.d(error, "SocksDnsBootstrapRelay DoH OkHttp failed ep=%d", endpointIndex)
            }
            null
        }
    }

    /**
     * Audit TLS-1: pin ALPN to http/1.1 (we write a plaintext HTTP/1.1
     * request). SSLSocket.setApplicationProtocols exists on device API 29+
     * but is hidden from the compile-time Android stub, hence reflection
     * via the public SSLSocket class. Callers gate on API 29+.
     */
    private fun setHttp11Alpn(ssl: SSLSocket) {
        try {
            SSLSocket::class.java
                .getMethod("setApplicationProtocols", Array<String>::class.java)
                .invoke(ssl, arrayOf("http/1.1"))
        } catch (e: Exception) {
            if (running.get()) {
                Timber.d(e, "SocksDnsBootstrapRelay DoH rawSSL ALPN pin failed")
            }
        }
    }

    /** Negotiated ALPN protocol, or null when unavailable (pre-API-29 / none). */
    private fun negotiatedAlpn(ssl: SSLSocket): String? {
        if (android.os.Build.VERSION.SDK_INT < android.os.Build.VERSION_CODES.Q) return null
        return try {
            SSLSocket::class.java.getMethod("getApplicationProtocol").invoke(ssl) as? String
        } catch (e: Exception) {
            null
        }
    }

    /** Read at most 128 bytes of an error body for the TLS-1 diagnostic log. */
    private fun readErrorBodyExcerpt(body: okhttp3.ResponseBody?): ByteArray {
        if (body == null) return ByteArray(0)
        return try {
            val buf = ByteArray(DohDiagnostics.MAX_EXCERPT_BYTES)
            val n = body.source().read(buf)
            if (n <= 0) ByteArray(0) else buf.copyOf(n)
        } catch (_: Exception) {
            ByteArray(0)
        }
    }

    /**
     * Read at most [MAX_DOH_BODY] bytes; null if the declared length or the
     * streamed total exceeds it (parity with the raw-SSL path's 4096 cap).
     */
    private fun readCappedBody(body: okhttp3.ResponseBody): ByteArray? {
        if (body.contentLength() > MAX_DOH_BODY) return null
        val source = body.source()
        val out = java.io.ByteArrayOutputStream()
        val chunk = ByteArray(1024)
        var total = 0
        while (true) {
            val n = source.read(chunk)
            if (n == -1) break
            total += n
            if (total > MAX_DOH_BODY) return null
            out.write(chunk, 0, n)
        }
        return out.toByteArray()
    }

    /** Fallback: Socks5Client CONNECT (IP then hostname) + SSLSocket with SNI. */
    private fun resolveViaDohRawSsl(
        udpQuery: ByteArray,
        endpoint: DohEndpoint,
        endpointIndex: Int,
        deadlineNs: Long,
    ): ByteArray? {
        // IP CONNECT + SNI avoids a second remote resolve; hostname CONNECT is SOCKS5h.
        val targets = listOf(endpoint.connectHost, endpoint.sniHost).distinct()
        for (connectHost in targets) {
            if (!running.get()) return null
            // Recompute per target: a slow first CONNECT must not hand the
            // second target a stale budget that overruns the chain deadline.
            val remainingAtTarget = remainingMs(deadlineNs)
            if (remainingAtTarget <= 0L) return null
            var rawSocket: Socket? = null
            try {
                val tcpSocket = Socks5Client(
                    proxyHost = socksHost,
                    proxyPort = socksPort,
                    username = socksUser,
                    password = socksPass,
                    connectTimeoutMs = minOf(15_000L, remainingAtTarget).toInt().coerceAtLeast(1),
                    handshakeTimeoutMs = minOf(120_000L, remainingAtTarget).toInt().coerceAtLeast(1),
                ).connect(connectHost, endpoint.port)
                rawSocket = tcpSocket
                liveSockets.add(tcpSocket)
                tcpSocket.use { tcp ->
                    if (!running.get()) return null
                    val remTcp = remainingMs(deadlineNs)
                    if (remTcp <= 0L) return null
                    tcp.soTimeout = minOf(RAW_SSL_READ_CAP_MS, remTcp).toInt().coerceAtLeast(1)
                    val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
                    val ssl = sslFactory.createSocket(
                        tcp,
                        endpoint.sniHost,
                        endpoint.port,
                        true,
                    ) as javax.net.ssl.SSLSocket
                    ssl.useClientMode = true
                    // Audit TLS-2: previously a silent runCatching — a platform
                    // rejecting the protocol list fell back to defaults (incl.
                    // possibly old TLS) with no trace. Log once per instance.
                    runCatching {
                        ssl.enabledProtocols = arrayOf("TLSv1.3", "TLSv1.2")
                    }.onFailure { error ->
                        if (protocolsFailureLogged.compareAndSet(false, true)) {
                            Timber.w(
                                error,
                                "SocksDnsBootstrapRelay DoH rawSSL enabledProtocols " +
                                    "rejected — platform TLS defaults in effect",
                            )
                        }
                    }
                    // Audit TLS-1: we speak plaintext HTTP/1.1 below, so ALPN
                    // must never negotiate h2 — an h2-selected server would
                    // read our request line as a corrupt HTTP/2 client
                    // preface and answer instant 400/505 (device symptom on
                    // Quad9 raw leg). Platform-default ALPN on Android
                    // SSLSockets is not guaranteed http/1.1-only; pin it,
                    // and log what was actually negotiated for device verify.
                    if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
                        setHttp11Alpn(ssl)
                    }
                    val remSsl = remainingMs(deadlineNs)
                    if (remSsl <= 0L) return null
                    ssl.soTimeout = minOf(RAW_SSL_READ_CAP_MS, remSsl).toInt().coerceAtLeast(1)
                    // Audit TLS-2: SO_TIMEOUT is per-read, so a handshake peer
                    // trickling bytes just inside every window could pin this
                    // worker past the shared 120s chain budget. The watchdog
                    // closes the underlying socket at deadlineNs, unblocking
                    // startHandshake. Cleaned up in the helper's finally.
                    withHandshakeWatchdog(
                        deadlineNs = deadlineNs,
                        onTimeout = { runCatching { tcp.close() } },
                    ) {
                        ssl.startHandshake()
                    }
                    val hv = HttpsURLConnection.getDefaultHostnameVerifier()
                    if (!hv.verify(endpoint.sniHost, ssl.session)) {
                        throw SSLPeerUnverifiedException("DoH hostname mismatch")
                    }
                    // Audit TLS-1: record the negotiated ALPN/TLS so the next
                    // device log proves or refutes the h2-preface hypothesis
                    // for the raw-leg 400/505s.
                    if (running.get()) {
                        Timber.d(
                            "SocksDnsBootstrapRelay DoH rawSSL ep=%d alpn=%s tls=%s",
                            endpointIndex,
                            negotiatedAlpn(ssl) ?: "none",
                            ssl.session.protocol,
                        )
                    }
                    if (remainingMs(deadlineNs) <= 0L) return null
                    val out = BufferedOutputStream(ssl.getOutputStream())
                    // Re-arm SO_TIMEOUT from the shared deadline before every
                    // underlying read: HTTP header/body parsing is many small
                    // reads, and per-read timeouts alone let a trickling DoH
                    // endpoint pin this worker past the chain budget.
                    val inp = BufferedInputStream(deadlineArmedStream(ssl, deadlineNs))
                    out.write(
                        buildDohRawRequestHeaders(endpoint.path, endpoint.sniHost, udpQuery.size),
                    )
                    out.write(udpQuery)
                    out.flush()
                    val http = parseHttpDnsMessage(inp)
                    if (http == null || http.status != 200) {
                        if (running.get()) {
                            Timber.d(
                                "SocksDnsBootstrapRelay DoH rawSSL HTTP %s ep=%d " +
                                    "connect_len=%d body=%s",
                                http?.status ?: -1,
                                endpointIndex,
                                connectHost.length,
                                DohDiagnostics.excerpt(http?.body ?: ByteArray(0)),
                            )
                        }
                    } else {
                        http.body?.let { body ->
                            bindDohResponse(udpQuery, body)?.let { return it }
                        }
                    }
                }
            } catch (error: Exception) {
                if (running.get()) {
                    Timber.d(
                        error,
                        "SocksDnsBootstrapRelay DoH raw SSL failed ep=%d",
                        endpointIndex,
                    )
                }
            } finally {
                rawSocket?.let { liveSockets.remove(it) }
            }
        }
        return null
    }

    /**
     * Audit TLS-1: returns the status code and (when bounded-framable) the
     * body for ALL statuses — previously non-200 bodies were discarded
     * unread, so device logs could not show the server's rejection reason.
     * Body reads stay capped (Content-Length ≤ 4096 or chunked ≤ 4096).
     */
    private fun parseHttpDnsMessage(inp: BufferedInputStream): DohHttpResponse? {
        val header = StringBuilder()
        while (true) {
            val line = readAsciiLine(inp) ?: return null
            if (line.isEmpty()) break
            header.append(line).append('\n')
            if (header.length > 8_192) return null
        }
        val statusLine = header.lineSequence().firstOrNull().orEmpty()
        val status = statusLine.split(' ').getOrNull(1)?.toIntOrNull() ?: -1
        val chunked = header.contains("transfer-encoding: chunked", ignoreCase = true)
        val length = Regex("""content-length:\s*(\d+)""", RegexOption.IGNORE_CASE)
            .find(header.toString())
            ?.groupValues?.get(1)
            ?.toIntOrNull()
        val body = when {
            length != null && length > 0 && length <= 4096 -> {
                val buf = ByteArray(length)
                DataInputStream(inp).readFully(buf)
                buf
            }
            chunked -> readChunkedBody(inp)
            else -> null
        }
        return DohHttpResponse(status, body)
    }

    /**
     * DoH cache/poison defense: accept only responses that echo our query ID and QNAME.
     */
    private fun bindDohResponse(query: ByteArray, response: ByteArray): ByteArray? {
        if (response.size < 12) return null
        val q = DnsPacketParser.parse(query, 0, query.size) ?: return null
        val r = DnsPacketParser.parse(response, 0, response.size) ?: return null
        if (!r.isResponse) return null
        if (r.queryId != q.queryId) {
            Timber.d(
                "SocksDnsBootstrapRelay DoH ID mismatch q=%04x r=%04x",
                q.queryId,
                r.queryId,
            )
            return null
        }
        val qn = q.qname?.lowercase()?.trimEnd('.')
        val rn = r.qname?.lowercase()?.trimEnd('.')
        if (!qn.isNullOrEmpty()) {
            if (rn.isNullOrEmpty() || rn != qn) {
                Timber.d("SocksDnsBootstrapRelay DoH QNAME mismatch")
                return null
            }
        }
        return response
    }

    private fun readChunkedBody(inp: BufferedInputStream): ByteArray? {
        val out = ArrayList<Byte>()
        while (true) {
            val sizeLine = readAsciiLine(inp) ?: return null
            val size = sizeLine.substringBefore(';').trim().toIntOrNull(16) ?: return null
            if (size == 0) {
                readAsciiLine(inp)
                break
            }
            if (size < 0 || out.size + size > 4096) return null
            val chunk = ByteArray(size)
            DataInputStream(inp).readFully(chunk)
            chunk.forEach { out.add(it) }
            readAsciiLine(inp)
        }
        return out.toByteArray()
    }

    private fun readAsciiLine(inp: BufferedInputStream): String? {
        val sb = StringBuilder()
        while (true) {
            val b = inp.read()
            if (b < 0) return if (sb.isEmpty()) null else sb.toString()
            if (b == '\n'.code) break
            if (b != '\r'.code) sb.append(b.toChar())
            if (sb.length > 2_048) return null
        }
        return sb.toString()
    }

    companion object {
        /** Cloudflare DoH anycast IP — legacy CONNECT target (raw SSL fallback). */
        const val DEFAULT_DOH_CONNECT_HOST = "1.1.1.1"
        /** TLS SNI + HTTP Host — must match Cloudflare cert (not the IP literal). */
        const val DEFAULT_DOH_SNI_HOST = "dns.cloudflare.com"
        /** @deprecated Use [DEFAULT_DOH_CONNECT_HOST]. */
        const val DEFAULT_DOH_HOST = DEFAULT_DOH_CONNECT_HOST
        const val DEFAULT_DOH_PORT = 443
        const val DEFAULT_DOH_PATH = "/dns-query"
        private const val WORKERS = 4
        private const val WORK_QUEUE_CAPACITY = 32
        /** Overall per-query resolve budget — Tor SocksTimeout / DNSCrypt netprobe_timeout anchor. */
        private const val RESOLVE_BUDGET_MS = 120_000L
        /** Cumulative per-query budget for TCP DNS length+payload reads. */
        private const val TCP_QUERY_READ_MS = 20_000L
        /** Per-read cap inside the raw-SSL leg (overall bound is the shared deadline). */
        private const val RAW_SSL_READ_CAP_MS = 25_000L
        /** DoH response cap — parity between OkHttp and raw-SSL paths. */
        private const val MAX_DOH_BODY = 4096
        private val DNS_MESSAGE_MEDIA = "application/dns-message".toMediaType()

        private data class DohEndpoint(
            val connectHost: String,
            val sniHost: String,
            val port: Int = DEFAULT_DOH_PORT,
            val path: String = DEFAULT_DOH_PATH,
        )

        /**
         * Audit TLS-2: run [block] (a blocking TLS handshake) with a watchdog
         * that invokes [onTimeout] at [deadlineNs] — closing the socket is
         * what actually unblocks the handshake read. The single daemon
         * scheduled thread is shut down in `finally`, including when [block]
         * returns immediately (fast-path: future cancelled, socket untouched).
         */
        internal fun <T> withHandshakeWatchdog(
            deadlineNs: Long,
            onTimeout: () -> Unit,
            block: () -> T,
        ): T {
            val remainingMs = ((deadlineNs - System.nanoTime()) / 1_000_000L).coerceAtLeast(0L)
            val watchdog = Executors.newSingleThreadScheduledExecutor { r ->
                Thread(r, "doh-handshake-watchdog").apply { isDaemon = true }
            }
            return try {
                val future = watchdog.schedule(
                    { runCatching { onTimeout() } },
                    remainingMs,
                    TimeUnit.MILLISECONDS,
                )
                try {
                    block()
                } finally {
                    future.cancel(false)
                }
            } finally {
                watchdog.shutdownNow()
            }
        }

        /** Status + bounded body of a raw-leg HTTP response (TLS-1 diagnostics). */
        internal data class DohHttpResponse(
            val status: Int,
            val body: ByteArray?,
        )

        /**
         * Audit TLS-1: OkHttp-leg request construction, extracted so unit
         * tests can assert the exact wire shape (POST, URL, Content-Type,
         * Accept, body == the arriving DNS wire message byte-for-byte).
         */
        internal fun buildDohRequest(udpQuery: ByteArray, url: String): Request =
            Request.Builder()
                .url(url)
                .header("Accept", "application/dns-message")
                .header("User-Agent", "OnionVPN-bootstrap")
                .post(udpQuery.toRequestBody(DNS_MESSAGE_MEDIA))
                .build()

        /**
         * Audit TLS-1: raw-leg request headers, extracted for exact-byte
         * unit tests. RFC 8484 POST /dns-query, HTTP/1.1, CRLF framing,
         * Content-Length == exactly one DNS wire message.
         */
        internal fun buildDohRawRequestHeaders(
            path: String,
            sniHost: String,
            contentLength: Int,
        ): ByteArray = buildString {
            append("POST $path HTTP/1.1\r\n")
            append("Host: $sniHost\r\n")
            append("Content-Type: application/dns-message\r\n")
            append("Accept: application/dns-message\r\n")
            append("Content-Length: $contentLength\r\n")
            append("Connection: close\r\n")
            append("User-Agent: OnionVPN-bootstrap\r\n")
            append("\r\n")
        }.toByteArray(Charsets.US_ASCII)

        /** Ordered DoH providers — OkHttp uses [DohEndpoint.sniHost] via SOCKS5h. */
        private val DOH_ENDPOINTS = listOf(
            DohEndpoint(DEFAULT_DOH_CONNECT_HOST, DEFAULT_DOH_SNI_HOST),
            DohEndpoint("1.0.0.1", "cloudflare-dns.com"),
            DohEndpoint("9.9.9.9", "dns.quad9.net"),
            DohEndpoint("8.8.8.8", "dns.google"),
        )

        /**
         * Never resolve on clearnet (VPN-excluded UID). Placeholder keeps hostname
         * for Java SOCKS5 unresolved CONNECT (SOCKS5h → Tor exit resolve).
         */
        private object BootstrapTorSocksDns : Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                val placeholder = InetAddress.getByAddress(hostname, byteArrayOf(0, 0, 0, 0))
                return listOf(placeholder)
            }
        }

        private val txidRandom = SecureRandom()

        private fun minimalQueryWithRandomId(): ByteArray {
            val id = txidRandom.nextInt(0x10000)
            return MINIMAL_DNS_QUERY.copyOf().also {
                it[0] = (id shr 8).toByte()
                it[1] = id.toByte()
            }
        }

        /** A? example.com — used by [probeOnce]. */
        private val MINIMAL_DNS_QUERY = byteArrayOf(
            0x00, 0x01,
            0x01, 0x00,
            0x00, 0x01,
            0x00, 0x00,
            0x00, 0x00,
            0x00, 0x00,
            0x07, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(),
            'm'.code.toByte(), 'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
            0x03, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
            0x00,
            0x00, 0x01,
            0x00, 0x01,
        )

        /** True when the first question is IN/A (TYPE=1). */
        internal fun isInetAQuery(query: ByteArray): Boolean {
            if (query.size < 16) return false
            val pos = DnsPacketParser.nameEnd(query, 0, 12, query.size) ?: return false
            if (pos + 4 > query.size) return false
            val qtype = ((query[pos].toInt() and 0xff) shl 8) or (query[pos + 1].toInt() and 0xff)
            val qclass = ((query[pos + 2].toInt() and 0xff) shl 8) or (query[pos + 3].toInt() and 0xff)
            return qtype == 1 && qclass == 1
        }

        private fun newPool(): ThreadPoolExecutor {
            // Bounded queue + AbortPolicy (parity with TunDnsMux/SocksTcpRelay):
            // Executors.newFixedThreadPool's unbounded queue let every UDP
            // packet/TCP conn enqueue minutes-long Tor/DoH resolves — 4 slow
            // queries permanently DoS'd DNSCrypt bootstrap. Overload now
            // drops (UDP: client retries; TCP: caller closes the client).
            return ThreadPoolExecutor(
                WORKERS,
                WORKERS,
                0L,
                TimeUnit.MILLISECONDS,
                ArrayBlockingQueue(WORK_QUEUE_CAPACITY),
                object : ThreadFactory {
                    private val n = AtomicInteger()
                    override fun newThread(r: Runnable): Thread =
                        Thread(r, "socks-dns-worker-${n.incrementAndGet()}").apply { isDaemon = true }
                },
                ThreadPoolExecutor.AbortPolicy(),
            )
        }
    }
}

/**
 * Audit TLS-1 D-level diagnostics for DoH attempts. Privacy convention
 * (LOW7): lengths/counts/flags/status only — never the QNAME or any
 * hostname. Response excerpts are capped at [MAX_EXCERPT_BYTES] and
 * sanitized to printable ASCII ('.' otherwise) so a hostile endpoint
 * body cannot forge log lines.
 */
internal object DohDiagnostics {
    const val MAX_EXCERPT_BYTES = 128

    /** Bounded printable-ASCII excerpt of an error/response body. */
    fun excerpt(body: ByteArray): String {
        if (body.isEmpty()) return ""
        val n = minOf(body.size, MAX_EXCERPT_BYTES)
        val sb = StringBuilder(n)
        for (i in 0 until n) {
            val b = body[i].toInt() and 0xff
            sb.append(if (b in 32..126) b.toChar() else '.')
        }
        return sb.toString()
    }

    /**
     * Wire shape of an arriving DNS query: qtype, wire length, section
     * counts, RD/AD/CD bits, EDNS presence + advertised UDP size, DO bit.
     * All walks are bounds-checked via [DnsPacketParser.nameEnd]; a
     * malformed tail stops the walk but keeps already-read header fields.
     */
    fun describeQuery(query: ByteArray): String {
        if (query.size < 12) return "qtype=0 wire=${query.size} malformed=true"
        fun u16(off: Int): Int =
            ((query[off].toInt() and 0xff) shl 8) or (query[off + 1].toInt() and 0xff)

        fun u32(off: Int): Long =
            ((query[off].toLong() and 0xff) shl 24) or
                ((query[off + 1].toLong() and 0xff) shl 16) or
                ((query[off + 2].toLong() and 0xff) shl 8) or
                (query[off + 3].toLong() and 0xff)

        val flags = u16(2)
        val qd = u16(4)
        val an = u16(6)
        val ns = u16(8)
        val ar = u16(10)
        var qtype = 0
        var ednsSize = -1
        var doBit = false

        var pos = 12
        var qi = 0
        while (qi < qd) {
            val end = DnsPacketParser.nameEnd(query, 0, pos, query.size) ?: break
            if (end + 4 > query.size) break
            if (qi == 0) qtype = u16(end)
            pos = end + 4
            qi++
        }
        // Skip answer + authority RRs, then scan additional for OPT (41).
        fun skipRr(at: Int): Int? {
            val end = DnsPacketParser.nameEnd(query, 0, at, query.size) ?: return null
            if (end + 10 > query.size) return null
            val rdLen = u16(end + 8)
            val next = end + 10 + rdLen
            return if (next <= query.size) next else null
        }
        var i = 0
        while (i < an + ns) {
            pos = skipRr(pos) ?: break
            i++
        }
        i = 0
        while (i < ar) {
            val end = DnsPacketParser.nameEnd(query, 0, pos, query.size) ?: break
            if (end + 10 > query.size) break
            val type = u16(end)
            if (type == 41 && ednsSize < 0) {
                ednsSize = u16(end + 2)
                doBit = (u32(end + 4) and 0x8000L) != 0L
            }
            pos = skipRr(pos) ?: break
            i++
        }
        fun bit(mask: Int): Int = if (flags and mask != 0) 1 else 0
        return "qtype=$qtype wire=${query.size} qd=$qd an=$an ns=$ns ar=$ar " +
            "rd=${bit(0x0100)} ad=${bit(0x0020)} cd=${bit(0x0010)} " +
            "edns=${if (ednsSize >= 0) ednsSize.toString() else "none"} " +
            "do=${if (doBit) 1 else 0}"
    }
}
