package ltechnologies.onionphone.onionvpn.core.vpn.forwarder

import android.content.Context
import android.os.Build
import android.os.Process
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.LockSupport
import ltechnologies.onionphone.onionvpn.core.model.TorNetPolicy
import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import ltechnologies.onionphone.onionvpn.core.model.observability.MemoryHygiene
import ltechnologies.onionphone.onionvpn.core.vpn.dns.DnsHostnameCache
import ltechnologies.onionphone.onionvpn.core.vpn.firewall.ConnectionOwnerResolver
import ltechnologies.onionphone.onionvpn.core.vpn.firewall.FirewallBridge
import ltechnologies.onionphone.onionvpn.core.vpn.firewall.SocksConnectPlane
import ltechnologies.onionphone.onionvpn.core.vpn.pac.DnsCryptResolver
import timber.log.Timber

/**
 * Loopback SOCKS5 in front of Tor apps SocksPort:
 * hev (session USER/PASS) → this bridge → Tor with IsolateSOCKSAuth `u{uid}`/`p{uid}`.
 *
 * UID comes from [TcpFlowUidIndex] (TunDnsMux SYN stamp). Automap virtual IPs are
 * remapped to `.onion`/`.exit` hostnames via [DnsHostnameCache] for SOCKS5A.
 * Clearnet CONNECT is pinned to a DNSCrypt A-record (never Tor exit DNS / SOCKS5A hostname).
 * Loopback peer UID miss (Waydroid) is tolerated only after hev session auth succeeds —
 * foreign apps without the session password cannot steal dest-only SYN stamps.
 *
 * Handshake workers return immediately after CONNECT succeeds; bidirectional pipes run
 * on a separate cached pool so Signal reconnect storms cannot pin all handshake threads
 * for the lifetime of each TCP flow (that left ESTAB sockets with Recv-Q=3 unread).
 */
class SocksUidBridge(
    context: Context,
    /** Session secret shared with hev yaml — required USER/PASS before CONNECT. */
    private val hevBridgePassword: String,
    private val listenPort: Int = TunnelEndpoints.SOCKS_UID_BRIDGE_PORT,
    private val protectSocket: ((Socket) -> Boolean)? = null,
    private val onFatal: ((Throwable) -> Unit)? = null,
) {
    private val ownerResolver = ConnectionOwnerResolver(context)
    private val running = AtomicBoolean(false)
    private val torSocksPort = AtomicInteger(0)
    private val dnsCryptPort = AtomicInteger(0)
    private val serverRef = AtomicReference<ServerSocket?>(null)
    private var acceptThread: Thread? = null
    private var clientExecutor = newClientExecutor()
    private var pipeExecutor = newPipeExecutor()
    /** Cap in-flight Tor CONNECT handshakes so cold exits don't pile forever. */
    private val torConnectSlots = Semaphore(MAX_INFLIGHT_CONNECT)
    private val denyLogSample = AtomicLong(0)
    private val peerFallbackSample = AtomicLong(0)
    private val pipeSlots = Semaphore(MAX_PIPE_HALF_SLOTS)
    /** Live session sockets — closed by [stop] so blocked reads unblock (interrupt alone cannot). */
    private val liveSockets = java.util.Collections.newSetFromMap(
        java.util.concurrent.ConcurrentHashMap<Socket, Boolean>(),
    )

    val isRunning: Boolean get() = running.get()
    val boundPort: Int get() = listenPort

    fun updateTorSocks(port: Int) {
        torSocksPort.set(port.coerceAtLeast(0))
        Timber.i(
            "SocksUidBridge upstream Tor SOCKS :%d dnsCrypt=:%d listen=:%d",
            torSocksPort.get(),
            dnsCryptPort.get(),
            listenPort,
        )
    }

    fun updateDnsCrypt(port: Int) {
        dnsCryptPort.set(port.coerceAtLeast(0))
    }

    fun start(torSocks: Int, dnsCrypt: Int = 0) {
        updateDnsCrypt(dnsCrypt)
        updateTorSocks(torSocks)
        if (!running.compareAndSet(false, true)) return
        if (clientExecutor.isShutdown || clientExecutor.isTerminated) {
            clientExecutor = newClientExecutor()
        }
        if (pipeExecutor.isShutdown || pipeExecutor.isTerminated) {
            pipeExecutor = newPipeExecutor()
        }
        TcpFlowUidIndex.clear()
        val server = try {
            // Larger backlog: Signal reconnect storms open many SYN before workers drain.
            ServerSocket(listenPort, 256, InetAddress.getByName(TunnelEndpoints.LOOPBACK))
        } catch (e: Exception) {
            running.set(false)
            Timber.e(e, "SocksUidBridge bind failed :$listenPort")
            onFatal?.invoke(e)
            throw e
        }
        serverRef.set(server)
        val acceptServer = server
        acceptThread = Thread({
            Timber.i(
                "SocksUidBridge listening socks5://%s:%d → Tor :%d",
                TunnelEndpoints.LOOPBACK,
                listenPort,
                torSocksPort.get(),
            )
            // Lifetime pinned to this ServerSocket — never spin after stop()/restart.
            while (!acceptServer.isClosed) {
                try {
                    val client = acceptServer.accept()
                    liveSockets.add(client)
                    // Snapshot peer UID at accept time — after pool dequeue the
                    // peer may have disconnected and /proc resolution would miss.
                    val peerUid = runCatching {
                        ownerResolver.resolveAcceptedClientUid(client)
                    }.getOrDefault(Process.INVALID_UID)
                    try {
                        clientExecutor.execute { handleClient(client, peerUid) }
                    } catch (_: java.util.concurrent.RejectedExecutionException) {
                        liveSockets.remove(client)
                        runCatching { client.close() }
                    }
                } catch (_: SocketException) {
                    // Closed socket is terminal; transient accept errors
                    // (EMFILE etc.) must not silently kill the listener.
                    if (acceptServer.isClosed) break
                    VpnForwarderDebug.socksLog { "SocksUidBridge accept error — backing off" }
                    runCatching { Thread.sleep(200L) }
                } catch (e: Exception) {
                    if (!acceptServer.isClosed) {
                        VpnForwarderDebug.socksLog(e) { "SocksUidBridge accept error" }
                        // Back off: persistent errors would otherwise spin-hot.
                        runCatching { Thread.sleep(200L) }
                    }
                }
            }
        }, "onionvpn-uid-socks-accept").apply {
            isDaemon = true
            start()
        }
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        updateTorSocks(0)
        runCatching { serverRef.getAndSet(null)?.close() }
        acceptThread?.let { t ->
            t.interrupt()
            runCatching { t.join(2_000L) }
        }
        acceptThread = null
        // Close live session sockets first: shutdownNow() interrupts do not
        // unblock socket reads, so idle pipe threads would otherwise linger
        // past teardown holding slots/fds and relaying on the old upstream.
        liveSockets.forEach { runCatching { it.close() } }
        liveSockets.clear()
        clientExecutor.shutdownNow()
        pipeExecutor.shutdownNow()
        runCatching { clientExecutor.awaitTermination(2, TimeUnit.SECONDS) }
        runCatching { pipeExecutor.awaitTermination(2, TimeUnit.SECONDS) }
        // Catch any socket registered concurrently with the first sweep.
        liveSockets.forEach { runCatching { it.close() } }
        liveSockets.clear()
        TcpFlowUidIndex.clear()
        Timber.i("SocksUidBridge stopped")
        MemoryHygiene.afterHeavyWork("socks_uid_bridge_stop")
    }

    private fun handleClient(client: Socket, peerUid: Int) {
        var handedOff = false
        var upstreamSocket: Socket? = null
        try {
            if (!isTrustedBridgePeer(client, peerUid)) {
                VpnForwarderDebug.socksLog { "SocksUidBridge reject non-local peer" }
                runCatching { client.close() }
                return
            }
            client.tcpNoDelay = true
            // Cumulative 15s for greeting+auth+CONNECT reads: SO_TIMEOUT alone
            // is per-read, so a trickling peer could pin this worker forever.
            val handshakeDeadline = HandshakeDeadline(CLIENT_HANDSHAKE_MS)
            val input = DataInputStream(handshakeDeadline.stream(client))
            val output = DataOutputStream(client.getOutputStream())
            var successReplied = false
            try {
                // Auth failures are terminal AT the auth layer: negotiateHevAuth
                // has already written its reply ([05 FF] / [01 status]) before
                // throwing. Handle them here — the outer catch must not append
                // a CONNECT-format reply onto the greeting/auth stream.
                try {
                    negotiateHevAuth(input, output)
                } catch (e: Exception) {
                    if (!isBenignClientAbort(e)) {
                        VpnForwarderDebug.socksLog(e) { "SocksUidBridge hev auth abort" }
                    }
                    return
                }
                val (host, port) = readConnect(input, output) ?: return
                val uid = resolveUidForConnect(host, port)
                if (!ConnectionOwnerResolver.isValidUid(uid)) {
                    // Fail-closed: shared uunknown would merge distinct apps (parity with PAC).
                    Timber.w("SocksUidBridge UID miss — refuse CONNECT")
                    reply(output, 0x02)
                    return
                }
                val torPort = torSocksPort.get()
                if (torPort <= 0) {
                    // Tor downtime (DisableNetwork / Arti restart) — refuse locally.
                    reply(output, 0x01)
                    return
                }
                val socksHost = rewriteAutomapHost(host) ?: run {
                    VpnForwarderDebug.socksLog { "SocksUidBridge drop Automap IP without hostname" }
                    reply(output, 0x04)
                    return
                }
                // Defense-in-depth: TunDnsMux already gated the SYN, but CONNECT must
                // re-check (stamp theft / pre-Q peer fail-open / rule flip before hev dial).
                if (!allowFirewallSocks(uid, connectHost = host, socksHost = socksHost, port = port)) {
                    reply(output, 0x02)
                    return
                }
                // Snapshot the epoch ONCE: a NEWNYM bump between the two calls
                // would join u{uid}-n1 with p{uid}-n2 and the sidecar would
                // reject the mismatched pair.
                val epoch = TunnelEndpoints.appSocksNymEpoch
                val user = TunnelEndpoints.socksUserForUid(uid, epoch)
                val pass = TunnelEndpoints.socksPassForUid(uid, epoch)
                if (!torConnectSlots.tryAcquire()) {
                    VpnForwarderDebug.socksLog {
                        "SocksUidBridge CONNECT backlog full — reject"
                    }
                    reply(output, 0x01)
                    return
                }
                // Reserve pipe threads BEFORE Tor CONNECT + SOCKS success — otherwise we
                // reply 0x00 to hev, then fail startPipe and RST mid-TLS (Speedtest SSL timeout).
                if (!pipeSlots.tryAcquire(2)) {
                    torConnectSlots.release()
                    VpnForwarderDebug.socksLog { "SocksUidBridge pipe pool full — reject" }
                    reply(output, 0x01)
                    return
                }
                val upstream = try {
                    try {
                        Socks5Client(
                            proxyHost = TunnelEndpoints.LOOPBACK,
                            proxyPort = torPort,
                            username = user,
                            password = pass,
                            // Signal aborts TLS long before Tor's 120s SocksTimeout; free workers.
                            handshakeTimeoutMs = BRIDGE_HANDSHAKE_MS,
                            protect = protectSocket,
                        ).connect(socksHost, port)
                    } finally {
                        torConnectSlots.release()
                    }
                } catch (e: Exception) {
                    pipeSlots.release(2)
                    throw e
                }
                upstreamSocket = upstream
                liveSockets.add(upstream)
                // Clear read deadline for the bidirectional pipe (Tor cells can idle >60s).
                client.soTimeout = 0
                upstream.soTimeout = 0
                // SOCKS success MUST be fully written before any pipe thread touches
                // client.getOutputStream() — otherwise Tor→client bytes race the reply
                // and hev treats TLS as a broken SOCKS header (Speedtest read/SSL timeouts).
                reply(output, 0x00)
                successReplied = true
                // OPSEC: uid only — IsolateSOCKSAuth user + dest fingerprint circuits/activity.
                Timber.i("SocksUidBridge uid=%d ok", uid)
                if (!startPipe(client, upstream, slotsAcquired = true)) {
                    runCatching { upstream.close() }
                    return
                }
                handedOff = true
            } catch (e: Exception) {
                // hev/Happy Eyeballs cancels racing sockets mid-greeting — not a bridge failure.
                // Never append a CONNECT reply once the 0x00 success reply is
                // on the wire (two replies = hev SOCKS desync).
                if (!successReplied) {
                    if (isBenignClientAbort(e)) {
                        runCatching { reply(output, 0x01) }
                    } else {
                        // Avoid "failed"/"Exception" wording — TunnelLogTree keyword-escalates those.
                        VpnForwarderDebug.socksLog(e) { "SocksUidBridge client abort" }
                        runCatching { reply(output, 0x01) }
                    }
                }
            }
        } finally {
            if (!handedOff) {
                runCatching { client.close() }
                liveSockets.remove(client)
                upstreamSocket?.let { up ->
                    runCatching { up.close() }
                    liveSockets.remove(up)
                }
            }
        }
    }

    /** Client closed before SOCKS CONNECT completed (race cancel, app kill, RST). */
    private fun isBenignClientAbort(e: Throwable): Boolean {
        var cur: Throwable? = e
        while (cur != null) {
            when (cur) {
                is java.io.EOFException -> return true
                is SocketException -> {
                    val m = cur.message?.lowercase().orEmpty()
                    if (m.contains("reset") || m.contains("broken pipe") ||
                        m.contains("closed") || m.contains("connection abort") ||
                        m.contains("connection refused")
                    ) {
                        return true
                    }
                }
                is java.net.SocketTimeoutException -> return true
                is IOException -> {
                    val m = cur.message?.lowercase().orEmpty()
                    // SOCKS status=1 = general failure — typical during DisableNetwork race.
                    if (m.contains("status=1") || m.contains("connection refused")) {
                        return true
                    }
                }
            }
            cur = cur.cause
        }
        return false
    }

    /**
     * hev runs in-process — prefer peer UID == ours. Loopback + UID miss (Waydroid) is
     * OK only because [negotiateHevAuth] requires the session secret before CONNECT;
     * dest-only [TcpFlowUidIndex] stamps are otherwise stealable by any local dialer.
     */
    private fun isTrustedBridgePeer(client: Socket, peerUid: Int): Boolean {
        if (ConnectionOwnerResolver.isValidUid(peerUid)) {
            return peerUid == Process.myUid()
        }
        // UID-miss fallback (Waydroid): loopback listen + hev session secret
        // below are the remaining gates. Never silent — sampled WARN.
        val c = peerFallbackSample.incrementAndGet()
        if (c == 1L || c % 256L == 0L) {
            Timber.w(
                "SocksUidBridge peer UID miss — loopback fallback (sample #%d sdk=%d loopback=%s)",
                c,
                Build.VERSION.SDK_INT,
                client.inetAddress?.isLoopbackAddress == true,
            )
        }
        return client.inetAddress?.isLoopbackAddress == true ||
            Build.VERSION.SDK_INT < Build.VERSION_CODES.Q
    }

    /** RFC1929 USER/PASS — hev yaml username/password for this tunnel session. */
    private fun negotiateHevAuth(input: DataInputStream, output: DataOutputStream) {
        val ver = input.readUnsignedByte()
        if (ver != 0x05) throw IOException("not SOCKS5")
        val nMethods = input.readUnsignedByte()
        var offersUserPass = false
        repeat(nMethods) {
            if (input.readUnsignedByte() == 0x02) offersUserPass = true
        }
        if (!offersUserPass) {
            output.writeByte(0x05)
            output.writeByte(0xFF)
            output.flush()
            throw IOException("SOCKS client offered no USER/PASS")
        }
        output.writeByte(0x05)
        output.writeByte(0x02)
        output.flush()
        val authVer = input.readUnsignedByte()
        if (authVer != 0x01) throw IOException("SOCKS auth ver=$authVer")
        val uLen = input.readUnsignedByte()
        val user = ByteArray(uLen).also { input.readFully(it) }
        val pLen = input.readUnsignedByte()
        val pass = ByteArray(pLen).also { input.readFully(it) }
        val userOk = user.toString(StandardCharsets.UTF_8) == TunnelEndpoints.SOCKS_HEV_BRIDGE_USER
        val passOk = MessageDigest.isEqual(pass, hevBridgePassword.toByteArray(StandardCharsets.UTF_8))
        output.writeByte(0x01)
        output.writeByte(if (userOk && passOk) 0x00 else 0x01)
        output.flush()
        if (!userOk || !passOk) throw IOException("SOCKS hev bridge auth rejected")
    }

    /**
     * Same policy surface as PAC [PacketFirewall.allowSocksConnect].
     * [socksHost] is post-Automap rewrite (onion hostname or clearnet IP/host).
     */
    private fun allowFirewallSocks(
        uid: Int,
        connectHost: String,
        socksHost: String,
        port: Int,
    ): Boolean {
        val onion = TunnelEndpoints.isOnionLikeHostname(socksHost) ||
            TunnelEndpoints.isOnionLikeHostname(connectHost)
        val destHost = when {
            TunnelEndpoints.isOnionLikeHostname(socksHost) -> socksHost
            TunnelEndpoints.isOnionLikeHostname(connectHost) -> connectHost
            TunnelEndpoints.parseIpv4Literal(connectHost) == null &&
                connectHost.indexOf(':') < 0 -> connectHost
            else -> ""
        }
        val destIp = when {
            onion -> ""
            TunnelEndpoints.parseIpv4Literal(socksHost) != null -> socksHost
            TunnelEndpoints.parseIpv4Literal(connectHost) != null -> connectHost
            else -> ""
        }
        val allowed = FirewallBridge.engine.allowSocksConnect(
            uid = uid,
            destHost = destHost,
            destIp = destIp,
            destPort = port,
            plane = SocksConnectPlane.HEV_UID_BRIDGE,
        )
        if (!allowed) {
            VpnForwarderDebug.socksLog {
                "SocksUidBridge firewall DENY uid=$uid"
            }
        }
        return allowed
    }

    private fun resolveUidForConnect(host: String, port: Int): Int {
        // Consume FIFO: each TUN SYN stamp is handed to exactly one CONNECT,
        // oldest first (hev dials in SYN order). The old non-consuming
        // newest-peek attributed parallel CONNECTs to the same (latest) app.
        TcpFlowUidIndex.takeHost(host, port)?.uid?.let { uid ->
            if (ConnectionOwnerResolver.isValidUid(uid)) return uid
        }
        // Retry: SYN stamp may race hev's SOCKS open (async owner-uid resolve).
        repeat(UID_RETRY) {
            LockSupport.parkNanos(UID_PARK_NS)
            TcpFlowUidIndex.takeHost(host, port)?.uid?.let { uid ->
                if (ConnectionOwnerResolver.isValidUid(uid)) return uid
            }
        }
        return Process.INVALID_UID
    }

    /**
     * Automap virtual IP → `.onion`/`.exit` SOCKS5A hostname.
     *
     * Clearnet: pin to DNSCrypt **IPv4** only — never SOCKS5A-rewrite hostname to Tor
     * (exit-side re-resolve bypasses DNSCrypt-over-Tor and can pick AAAA / stall TLS).
     * Cache miss → live [DnsCryptResolver] against the local stub; fail-closed if unavailable.
     */
    private fun rewriteAutomapHost(host: String): String? {
        if (TunnelEndpoints.isAutomapVirtual(host)) {
            DnsHostnameCache.lookup(host)?.let { name ->
                if (TunnelEndpoints.isOnionLikeHostname(name)) return name
            }
            repeat(AUTOMAP_RETRY) {
                LockSupport.parkNanos(AUTOMAP_PARK_NS)
                DnsHostnameCache.lookup(host)?.let { name ->
                    if (TunnelEndpoints.isOnionLikeHostname(name)) return name
                }
            }
            return null
        }
        // Already an IPv4 literal from hev — keep it (DNSCrypt A-only path).
        if (TunnelEndpoints.parseIpv4Literal(host) != null) return host
        // Clearnet IPv6 literal: prefer cached/live DNSCrypt IPv4 (Happy Eyeballs → IPv4).
        if (host.indexOf(':') >= 0) {
            DnsHostnameCache.lookup(host)?.let { name ->
                cachedPinRoutable(name)?.let { return it }
                pinClearnetViaDnsCrypt(name)?.let { return it }
            }
            VpnForwarderDebug.socksLog { "SocksUidBridge drop clearnet IPv6 without DNSCrypt A" }
            return null
        }
        if (TunnelEndpoints.isOnionLikeHostname(host)) return host
        // Hostname CONNECT — pin to torrified A-record (cache or DNSCrypt stub).
        cachedPinRoutable(host)?.let { return it }
        repeat(DNS_REWRITE_RETRY) {
            LockSupport.parkNanos(DNS_REWRITE_PARK_NS)
            cachedPinRoutable(host)?.let { return it }
        }
        return pinClearnetViaDnsCrypt(host)
    }

    /**
     * Cached clearnet pin, refused when blackholed (M1) — parity with the
     * live [pinClearnetViaDnsCrypt] check below and the PAC bridge. The
     * cache also refuses to store such pins; this guards the CONNECT path
     * regardless of how a pin arrived.
     */
    private fun cachedPinRoutable(hostname: String): String? {
        val ip = DnsHostnameCache.ipv4ForHostname(hostname) ?: return null
        val ipInt = TunnelEndpoints.parseIpv4Literal(ip)
        if (ipInt != null && TorNetPolicy.mustBlackholeIpv4Destination(ipInt)) {
            VpnForwarderDebug.socksLog { "SocksUidBridge cached pin blackholed — ignore" }
            return null
        }
        return ip
    }

    /** Live DNSCrypt A lookup — never Tor DNSPort / exit DNS for clearnet. */
    private fun pinClearnetViaDnsCrypt(hostname: String): String? {
        val dnsPort = dnsCryptPort.get()
        if (dnsPort <= 0) {
            VpnForwarderDebug.socksLog {
                "SocksUidBridge DNSCrypt port unset — refuse clearnet hostname"
            }
            return null
        }
        return try {
            val ip = DnsCryptResolver.resolveIpv4(
                hostname = hostname,
                dnsCryptHost = TunnelEndpoints.LOOPBACK,
                dnsCryptPort = dnsPort,
                timeoutMs = DnsCryptResolver.BRIDGE_STUB_TIMEOUT_MS,
            )
            val v4 = ip.hostAddress ?: return null
            if (TunnelEndpoints.parseIpv4Literal(v4) == null) return null
            TunnelEndpoints.parseIpv4Literal(v4)?.let { ipInt ->
                if (TorNetPolicy.mustBlackholeIpv4Destination(ipInt)) {
                    VpnForwarderDebug.socksLog {
                        "SocksUidBridge DNSCrypt A blackholed (rebinding/LAN)"
                    }
                    return null
                }
            }
            // Bounded pin: the stub resolver doesn't surface record TTLs here,
            // so expire learned pins in 5 min instead of pinning a stale A forever.
            DnsHostnameCache.put(v4, hostname, ttlMs = 300_000L)
            v4
        } catch (e: Exception) {
            VpnForwarderDebug.socksLog(e) {
                "SocksUidBridge DNSCrypt resolve failed"
            }
            null
        }
    }

    private fun readConnect(
        input: DataInputStream,
        output: DataOutputStream,
    ): Pair<String, Int>? {
        val reqVer = input.readUnsignedByte()
        val cmd = input.readUnsignedByte()
        input.readUnsignedByte()
        val atyp = input.readUnsignedByte()
        // Always drain DST.ADDR+PORT before reject replies (SOCKS5 framing).
        val host = when (atyp) {
            0x01 -> {
                val b = ipv4Scratch.get()
                input.readFully(b)
                InetAddress.getByAddress(b).hostAddress ?: "0.0.0.0"
            }
            0x03 -> {
                val n = input.readUnsignedByte()
                val b = ByteArray(n)
                input.readFully(b)
                String(b, StandardCharsets.US_ASCII)
            }
            0x04 -> {
                val b = ByteArray(16)
                input.readFully(b)
                InetAddress.getByAddress(b).hostAddress?.substringBefore('%')
                    ?: throw IOException("bad IPv6")
            }
            else -> {
                reply(output, 0x08)
                return null
            }
        }
        val port = input.readUnsignedShort()
        if (reqVer != 0x05) {
            // Bad version is a general server failure (0x01), not command-not-supported.
            runCatching { reply(output, 0x01) }
            return null
        }
        if (cmd != 0x01) {
            runCatching { reply(output, 0x07) }
            return null
        }
        if (!TorNetPolicy.isValidSocksDestination(host) || !TorNetPolicy.isValidPort(port)) {
            runCatching { reply(output, 0x01) }
            return null
        }
        // Never SOCKS-CONNECT Automap/literal into clearnet — rewrite or refuse.
        val ipv4 = TunnelEndpoints.parseIpv4Literal(host)
        if (ipv4 != null && TorNetPolicy.mustBlackholeIpv4Destination(ipv4)) {
            runCatching { reply(output, 0x02) }
            return null
        }
        return host to port
    }

    private fun reply(output: DataOutputStream, status: Int) {
        output.writeByte(0x05)
        output.writeByte(status)
        output.writeByte(0x00)
        output.writeByte(0x01)
        output.write(replyAddrScratch.get())
        output.writeShort(0)
        output.flush()
    }

    /**
     * @param slotsAcquired when true, caller already holds 2 [pipeSlots] (must release on failure).
     * @return false if pipe pool saturated / reject (caller closes sockets).
     */
    private fun startPipe(
        client: Socket,
        upstream: Socket,
        slotsAcquired: Boolean = false,
    ): Boolean {
        upstream.tcpNoDelay = true
        client.tcpNoDelay = true
        if (!slotsAcquired && !pipeSlots.tryAcquire(2)) {
            VpnForwarderDebug.socksLog { "SocksUidBridge pipe pool full — drop CONNECT" }
            return false
        }
        val closed = AtomicBoolean(false)
        fun closeBoth() {
            if (!closed.compareAndSet(false, true)) return
            runCatching { client.shutdownOutput() }
            runCatching { upstream.shutdownOutput() }
            runCatching { client.close() }
            runCatching { upstream.close() }
            liveSockets.remove(client)
            liveSockets.remove(upstream)
        }
        // Half-close semantics: EOF/error in one direction only FINs the peer
        // and bounds the reverse direction with an idle drain timeout. Both
        // sockets are closed after BOTH directions finish — closing on first
        // EOF discarded in-flight response bytes after a client half-close.
        val directionsRemaining = AtomicInteger(2)
        fun finishDirection(peer: Socket) {
            runCatching { peer.shutdownOutput() }
            runCatching { peer.soTimeout = HALF_CLOSE_DRAIN_MS }
            if (directionsRemaining.decrementAndGet() == 0) {
                closeBoth()
            }
        }
        val pipeStartedAt = System.nanoTime()
        var submitted = 0
        try {
            // Two directions on the pipe pool — handshake worker returns immediately.
            pipeExecutor.execute {
                try {
                    copyStream(
                        client.getInputStream(),
                        upstream.getOutputStream(),
                        label = "c→t",
                        startedAtNs = pipeStartedAt,
                    )
                } catch (_: Exception) {
                } finally {
                    finishDirection(upstream)
                    pipeSlots.release()
                }
            }
            submitted = 1
            pipeExecutor.execute {
                try {
                    copyStream(
                        upstream.getInputStream(),
                        client.getOutputStream(),
                        label = "t→c",
                        startedAtNs = pipeStartedAt,
                    )
                } catch (_: Exception) {
                } finally {
                    finishDirection(client)
                    pipeSlots.release()
                }
            }
            submitted = 2
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            // Only release slots not already owned by a submitted pipe task
            // (that task's finally will release its own permit).
            val orphaned = 2 - submitted
            if (orphaned > 0) pipeSlots.release(orphaned)
            closeBoth()
            return false
        }
        return true
    }

    /** Larger than InputStream.copyTo's 8 KiB default — less syscall churn under Tor cell rates. */
    private fun copyStream(
        input: java.io.InputStream,
        output: java.io.OutputStream,
        label: String = "",
        startedAtNs: Long = 0L,
    ) {
        val buf = ByteArray(PIPE_BUF)
        var first = true
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            if (n == 0) continue
            output.write(buf, 0, n)
            // Flush every chunk — TLS ClientHello/ServerHello must not sit in DOS/Nagle.
            output.flush()
            if (first) {
                first = false
                if (label.isNotEmpty() && startedAtNs > 0L) {
                    val ms = (System.nanoTime() - startedAtNs) / 1_000_000L
                    Timber.i("SocksUidBridge pipe first-byte %s %dB +%dms", label, n, ms)
                }
            }
        }
        output.flush()
    }

    /** Handshake-only pool: must not stay busy for the lifetime of TCP pipes. */
    private fun newClientExecutor(): ThreadPoolExecutor =
        ThreadPoolExecutor(
            4,
            64,
            60L,
            TimeUnit.SECONDS,
            ArrayBlockingQueue(64),
            { r -> Thread(r, "onionvpn-uid-socks").apply { isDaemon = true } },
            // Never run handleClient on accept thread (would stall accept under load).
            ThreadPoolExecutor.AbortPolicy(),
        ).apply { allowCoreThreadTimeOut(true) }

    /**
     * Pipe pool — must scale on burst (Speedtest download opens many :8080 streams).
     * A small bounded queue left copy tasks queued for seconds while ClientHello sat in
     * the socket → Ookla "Hello handshake failed" / Download stage ERROR.
     * SynchronousQueue + high max creates threads immediately up to [MAX_PIPE_THREADS].
     */
    private fun newPipeExecutor(): ThreadPoolExecutor =
        ThreadPoolExecutor(
            16,
            MAX_PIPE_THREADS,
            60L,
            TimeUnit.SECONDS,
            java.util.concurrent.SynchronousQueue(),
            { r -> Thread(r, "onionvpn-uid-pipe").apply { isDaemon = true } },
            ThreadPoolExecutor.AbortPolicy(),
        ).apply { allowCoreThreadTimeOut(true) }

    companion object {
        private const val UID_RETRY = 24
        private const val UID_PARK_NS = 5_000_000L // 5ms × 24 ≈ 120ms then refuse
        private const val AUTOMAP_RETRY = 40
        private const val AUTOMAP_PARK_NS = 5_000_000L // 5ms × 40 ≈ 200ms DNS→cache race
        /** Clearnet IP→hostname: DNSCrypt reply often races hev SOCKS open (~50–100ms). */
        private const val DNS_REWRITE_RETRY = 24
        private const val DNS_REWRITE_PARK_NS = 5_000_000L // 5ms × 24 ≈ 120ms
        private const val PIPE_BUF = 64 * 1024
        /** Idle bound for the reverse direction after the peer half-closes. */
        private const val HALF_CLOSE_DRAIN_MS = 30_000
        private const val MAX_INFLIGHT_CONNECT = 96
        /** One thread per pipe half; Speedtest download alone can want 8–16×2 streams. */
        private const val MAX_PIPE_THREADS = 256
        /**
         * Two slots per CONNECT (each direction). MUST equal [MAX_PIPE_THREADS]:
         * the SynchronousQueue pool has one thread per half, so admitting more
         * half-slots than threads let flow #129 pass the slot check, receive a
         * 0x00 success reply, then die on executor rejection (RST) — the exact
         * race the pre-acquired slots exist to eliminate.
         */
        private const val MAX_PIPE_HALF_SLOTS = MAX_PIPE_THREADS
        /** Match C Tor SocksTimeout (120s) — Arti cold circuits regularly exceed 25s. */
        private const val BRIDGE_HANDSHAKE_MS = 120_000
        /** Cumulative budget for the client greeting/auth/CONNECT reads. */
        private const val CLIENT_HANDSHAKE_MS = 15_000L
        private val ipv4Scratch = ThreadLocal.withInitial { ByteArray(4) }
        private val replyAddrScratch = ThreadLocal.withInitial { ByteArray(4) }
    }
}
