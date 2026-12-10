package ltechnologies.onionphone.onionvpn.core.vpn.forwarder

import android.content.Context
import android.os.ParcelFileDescriptor
import java.io.FileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.LockSupport
import ltechnologies.onionphone.onionvpn.core.model.FirewallVerdict
import ltechnologies.onionphone.onionvpn.core.model.TorNetPolicy
import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import ltechnologies.onionphone.onionvpn.core.model.observability.MemoryHygiene
import ltechnologies.onionphone.onionvpn.core.vpn.dns.DnsHostnameCache
import ltechnologies.onionphone.onionvpn.core.vpn.dns.DnsOnionAutomapReply
import ltechnologies.onionphone.onionvpn.core.vpn.dns.DnsPacketParser
import ltechnologies.onionphone.onionvpn.core.vpn.dns.OnionAutomapAllocator
import ltechnologies.onionphone.onionvpn.core.vpn.firewall.ConnectionOwnerResolver
import ltechnologies.onionphone.onionvpn.core.vpn.firewall.FirewallBridge
import ltechnologies.onionphone.onionvpn.core.vpn.firewall.IpPacketParser
import timber.log.Timber

/**
 * Splits VPN TUN traffic:
 * - When [divertDnsToDnsCrypt]: UDP/53 clearnet (IPv4+IPv6 ULA) → DNSCrypt;
 *   `.onion`/`.exit` → Tor DNSPort
 *   (AutomapHostsOnResolve → virtual IPs in [TunnelEndpoints.VIRTUAL_ADDR_NETWORK]/10),
 *   or app-side Automap when [synthesizeOnionAutomap] (Arti has no native Automap).
 * - Non-DNS UDP / ICMP / multicast → blackhole (force apps onto TCP; Tor has no UDP)
 * - IPv4+IPv6 TCP → hev → Tor SOCKS (clearnet IPv6 TCP blackholed except Automap ULA)
 * - IPv4 TCP → firewall check → hev engine (UID stamped into [TcpFlowUidIndex] for SocksUidBridge)
 * - Optional [automapHevFd]: Automap TCP only → secondary hev→[SocksUidBridge]→SOCKS5A
 *   (onionmasq plane: smoltcp never sees the synth IP — needs hostname rewrite)
 *
 * DoS / ARM notes:
 * - DNS work uses a **bounded** pool + queue (never unbounded LinkedBlockingQueue).
 * - Saturated pool: AbortPolicy + recycle (never block TUN; never silently drop
 *   queued DNS without recycling — DiscardOldest leaked buffers and starved apps).
 * - Per-worker reused DatagramSocket + reply buffers (ThreadLocal) — no open/close per query.
 * - Packet handoff uses a small free-list of MTU buffers.
 * - No per-packet [FileOutputStream.flush].
 */
class TunDnsMux(
    context: Context,
    private val tunFd: ParcelFileDescriptor,
    private val hevFd: ParcelFileDescriptor,
    private val dnsCryptHost: String,
    private val dnsCryptPort: Int,
    private val vpnDnsAddress: String,
    private val divertDnsToDnsCrypt: Boolean = true,
    /** Tor DNSPort for Automap; `<= 0` drops onion queries (fail-closed) unless synthesizing. */
    private val torDnsHost: String = TunnelEndpoints.LOOPBACK,
    private val torDnsPort: Int = 0,
    /**
     * When true (Arti), answer `.onion`/`.exit` locally with VirtualAddrNetwork IPs
     * instead of querying Tor DNSPort (Arti DNS proxy has no AutomapHostsOnResolve).
     */
    private val synthesizeOnionAutomap: Boolean = false,
    /**
     * When set (onionmasq + Automap synth), TCP to VirtualAddrNetwork goes here instead of
     * [hevFd], so [SocksUidBridge] can SOCKS5A-rewrite to the real `.onion` hostname.
     */
    private val automapHevFd: ParcelFileDescriptor? = null,
    /**
     * True on planes where clearnet TCP enters Tor WITHOUT a downstream
     * [SocksUidBridge] UID+rules re-check (onionmasq smoltcp). There an
     * unattributed SYN must be dropped here: the engine's fail-open to the
     * Tor default would otherwise bypass DENY/Via-OVPN rules and stick for
     * the flow's life. Parity with the hev bridge, which refuses CONNECTs
     * without a resolved UID; app SYN retransmits recover once the kernel
     * registers the socket. False on hev (bridge gates downstream).
     */
    private val requireValidUidForTorSyn: Boolean = false,
    private val onFatal: ((Throwable) -> Unit)? = null,
) {
    private val ownerResolver = ConnectionOwnerResolver(context)
    private val running = AtomicBoolean(false)
    private val generation = AtomicLong(0)
    private var tunToHev: Thread? = null
    private var hevToTun: Thread? = null
    private var automapHevToTun: Thread? = null
    private val tunWriteLock = Any()
    private val hevWriteLock = Any()
    private val automapWriteLock = Any()

    /**
     * The exact inject lambda this session installed in [FirewallBridge]
     * (data-plane LOW), so [stop] can clear it identity-conditionally
     * instead of nulling whatever a newer session has since installed.
     */
    @Volatile
    private var installedInject: ((ByteArray, Int) -> Unit)? = null

    private var tunIn: FileInputStream? = null
    private var tunOut: FileOutputStream? = null
    private var hevIn: FileInputStream? = null
    private var hevOut: FileOutputStream? = null
    private var automapHevIn: FileInputStream? = null
    private var automapHevOut: FileOutputStream? = null
    /**
     * Os.dup / PFD.dup owners of the stream fd integers. On Android a
     * FileInputStream/FileOutputStream built from a FileDescriptor DOES close
     * the underlying fd (IoBridge.closeAndSignalBlockedThreads) — so the
     * streams are the sole closers of their dup integers, and these PFD
     * wrappers are only sealed via detachFd() at stop. Calling close() on
     * them too would double-close an integer that may already be reused.
     */
    private val ownedDups = java.util.concurrent.CopyOnWriteArrayList<ParcelFileDescriptor>()

    private fun dupOwned(src: ParcelFileDescriptor): FileDescriptor {
        val copy = src.dup()
        ownedDups.add(copy)
        return copy.fileDescriptor
    }

    private val dnsCryptAddress: InetAddress = InetAddress.getByName(dnsCryptHost)
    private val torDnsAddress: InetAddress = InetAddress.getByName(torDnsHost)
    private val packetPool = ArrayBlockingQueue<ByteArray>(DNS_QUEUE_CAP)
    private val dnsRejectSample = AtomicLong(0)
    private val synUnknownUidSample = AtomicLong(0)

    private val dnsExecutor = ThreadPoolExecutor(
        DNS_CORE_THREADS,
        DNS_MAX_THREADS,
        30L,
        TimeUnit.SECONDS,
        ArrayBlockingQueue(DNS_QUEUE_CAP),
        { r -> Thread(r, "onionvpn-dns").apply { isDaemon = true } },
        ThreadPoolExecutor.AbortPolicy(),
    ).apply {
        allowCoreThreadTimeOut(true)
    }
    private var tunEmptyReadStreak = 0
    private var hevEmptyReadStreak = 0

    fun start() {
        if (!running.compareAndSet(false, true)) return
        val gen = generation.incrementAndGet()
        LeakPacketFilter.resetStats()
        val vpnDns = InetAddress.getByName(vpnDnsAddress).address
        // Dup FDs so each stream owns a distinct OS fd — FIS+FOS on the same
        // FileDescriptor close the same underlying fd twice (UAF / wrong-fd reuse).
        val localTunOut = FileOutputStream(dupOwned(tunFd))
        val localHevOut = FileOutputStream(dupOwned(hevFd))
        val localAutomapOut = automapHevFd?.let { FileOutputStream(dupOwned(it)) }
        tunOut = localTunOut
        hevOut = localHevOut
        automapHevOut = localAutomapOut
        val inject: (ByteArray, Int) -> Unit = { packet, length ->
            synchronized(tunWriteLock) {
                if (running.get() && generation.get() == gen) {
                    runCatching { localTunOut.write(packet, 0, length) }
                }
            }
        }
        installedInject = inject
        FirewallBridge.installInjectToVpnTun(inject)

        tunToHev = Thread({
            val localTunIn = FileInputStream(dupOwned(tunFd))
            tunIn = localTunIn
            val buf = ByteArray(MTU)
            try {
                while (running.get() && generation.get() == gen) {
                    val n = localTunIn.read(buf)
                    when {
                        n < 0 -> break
                        n == 0 -> {
                            tunEmptyReadStreak = (tunEmptyReadStreak + 1).coerceAtMost(8)
                            LockSupport.parkNanos(EMPTY_READ_BASE_NS shl tunEmptyReadStreak)
                            continue
                        }
                        divertDnsToDnsCrypt && LeakPacketFilter.isDnsUdpPort53(buf, n) -> {
                            tunEmptyReadStreak = 0
                            // Clearnet UDP/53 → DNSCrypt; .onion/.exit → Tor DNSPort (in handleDnsQuery).
                            // Same OpenSnitch gate as TCP — drop if interactive firewall DENYs.
                            if (!FirewallBridge.engine.allowOutbound(buf, n)) {
                                // Drop
                            } else {
                                snoopDnsOutbound(buf, n)
                                val packet = borrowPacket(buf, n)
                                try {
                                    dnsExecutor.execute {
                                        try {
                                            if (generation.get() == gen) {
                                                handleDnsQuery(packet, n, localTunOut)
                                            }
                                        } finally {
                                            recyclePacket(packet)
                                        }
                                    }
                                } catch (_: RejectedExecutionException) {
                                    recyclePacket(packet)
                                    if ((dnsRejectSample.incrementAndGet() and 0x3F) == 0L) {
                                        Timber.w("TunDnsMux DNS pool saturated — dropping query")
                                    }
                                }
                            }
                        }
                        !divertDnsToDnsCrypt && isDnsQueryToVpnDns(buf, n, vpnDns) -> {
                            tunEmptyReadStreak = 0
                            // Legacy FakeDNS path — still learn QNAME before engine.
                            snoopDnsOutbound(buf, n)
                            writeHev(localHevOut, buf, n)
                        }
                        else -> {
                            tunEmptyReadStreak = 0
                            val blackhole = LeakPacketFilter.blackholeBeforeTorTcp(buf, n)
                            if (blackhole != null) {
                                LeakPacketFilter.noteBlackhole(blackhole)
                                // UDP→ICMP port-unreachable (QUIC→TCP). Clearnet IPv6 TCP: silent
                                // drop (not RST) so Chromium Happy Eyeballs can finish on IPv4 —
                                // RST was aborting HTTPS navigations while HTTP still worked.
                                val reject = when (blackhole) {
                                    LeakPacketFilter.BlackholeReason.Ipv6 -> null
                                    else -> IcmpUnreachable.buildForBlackholedUdp(buf, n)
                                        ?: TcpRstUnreachable.buildForBlackholedTcp(buf, n)
                                }
                                reject?.let { pkt ->
                                    synchronized(tunWriteLock) {
                                        if (running.get() && generation.get() == gen) {
                                            localTunOut.write(pkt, 0, pkt.size)
                                        }
                                    }
                                }
                            } else {
                                when (val route = FirewallBridge.engine.outboundRoute(buf, n)) {
                                    FirewallVerdict.DENY -> {
                                        // Drop
                                    }
                                    FirewallVerdict.ALLOW_OVPN -> {
                                        // SoftEther cannot SOCKS5A Automap/.onion — always Tor path.
                                        if (isAutomapDestination(buf, n)) {
                                            Timber.w("ALLOW_OVPN→Tor — Automap dest cannot use SoftEther")
                                            stampTcpUid(buf, n)
                                            writeTorTcp(localHevOut, localAutomapOut, buf, n)
                                        } else {
                                            // Via-OVPN is per-UID routing with no downstream
                                            // bridge gate — SYNs require a valid owner UID
                                            // (defense-in-depth vs engine fail-open paths).
                                            // Mid-flow/UDP were gated at SYN/engine.
                                            if (!synAttributionValid(buf, n, true, "ovpn")) {
                                                // drop — unattributed OVPN entry refused
                                            } else {
                                                val sink = FirewallBridge.ovpnPacketSink
                                                if (sink != null && FirewallBridge.openVpnOverTorUp &&
                                                    sink.offer(buf, n)
                                                ) {
                                                    // OK
                                                } else {
                                                    // Do not mid-flow flip to Tor — same 5-tuple would
                                                    // SYN→Tor then later OVPN after NAT recovers.
                                                    Timber.w(
                                                        "ALLOW_OVPN drop — OVPN data plane unavailable",
                                                    )
                                                }
                                            }
                                        }
                                    }
                                    FirewallVerdict.ALLOW_TOR -> {
                                        // Planes without a downstream bridge gate
                                        // (onionmasq) must not admit unattributed SYNs:
                                        // the engine fail-open would bypass DENY rules
                                        // stickily for the flow. hev planes skip this —
                                        // SocksUidBridge refuses UID-less CONNECTs and
                                        // re-checks rules with the resolved UID.
                                        if (!synAttributionValid(buf, n, requireValidUidForTorSyn, "tor")) {
                                            // drop — unattributed Tor SYN, no downstream gate
                                        } else {
                                            stampTcpUid(buf, n)
                                            writeTorTcp(localHevOut, localAutomapOut, buf, n)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } catch (error: Exception) {
                if (running.get() && generation.get() == gen) {
                    Timber.w(error, "TunDnsMux tun→hev stopped")
                    onFatal?.invoke(error)
                }
            }
        }, "onionvpn-tun-hev").apply {
            isDaemon = true
            priority = Thread.NORM_PRIORITY
            start()
        }

        hevToTun = Thread({
            val localHevIn = FileInputStream(dupOwned(hevFd))
            hevIn = localHevIn
            val buf = ByteArray(MTU)
            try {
                while (running.get() && generation.get() == gen) {
                    val n = localHevIn.read(buf)
                    when {
                        n < 0 -> break
                        n == 0 -> {
                            hevEmptyReadStreak = (hevEmptyReadStreak + 1).coerceAtMost(8)
                            LockSupport.parkNanos(EMPTY_READ_BASE_NS shl hevEmptyReadStreak)
                            continue
                        }
                        else -> {
                            hevEmptyReadStreak = 0
                            // FakeDNS / hev replies: attribute Fake-IP → hostname.
                            snoopDnsInbound(buf, n)
                            synchronized(tunWriteLock) {
                                if (!running.get() || generation.get() != gen) return@synchronized
                                localTunOut.write(buf, 0, n)
                            }
                        }
                    }
                }
            } catch (error: Exception) {
                if (running.get() && generation.get() == gen) {
                    Timber.w(error, "TunDnsMux hev→tun stopped")
                    onFatal?.invoke(error)
                }
            }
        }, "onionvpn-hev-tun").apply {
            isDaemon = true
            priority = Thread.NORM_PRIORITY
            start()
        }

        if (automapHevFd != null) {
            automapHevToTun = Thread({
                val localAutomapIn = FileInputStream(dupOwned(automapHevFd))
                automapHevIn = localAutomapIn
                val buf = ByteArray(MTU)
                var emptyStreak = 0
                try {
                    while (running.get() && generation.get() == gen) {
                        val n = localAutomapIn.read(buf)
                        when {
                            n < 0 -> break
                            n == 0 -> {
                                emptyStreak = (emptyStreak + 1).coerceAtMost(8)
                                LockSupport.parkNanos(EMPTY_READ_BASE_NS shl emptyStreak)
                                continue
                            }
                            else -> {
                                emptyStreak = 0
                                synchronized(tunWriteLock) {
                                    if (!running.get() || generation.get() != gen) return@synchronized
                                    localTunOut.write(buf, 0, n)
                                }
                            }
                        }
                    }
                } catch (error: Exception) {
                    if (running.get() && generation.get() == gen) {
                        Timber.w(error, "TunDnsMux automap-hev→tun stopped")
                        onFatal?.invoke(error)
                    }
                }
            }, "onionvpn-automap-hev-tun").apply {
                isDaemon = true
                priority = Thread.NORM_PRIORITY
                start()
            }
        }

        Timber.i(
            "TunDnsMux started dns=$vpnDnsAddress divertDns=$divertDnsToDnsCrypt " +
                "clearnet→$dnsCryptHost:$dnsCryptPort " +
                "onion→${if (synthesizeOnionAutomap) "synth-automap" else "$torDnsHost:$torDnsPort"} " +
                "automapDivert=${automapHevFd != null} " +
                "pool=$DNS_CORE_THREADS..$DNS_MAX_THREADS q=$DNS_QUEUE_CAP gen=$gen",
        )
    }

    fun stop() {
        val wasRunning = running.compareAndSet(true, false)
        // Identity-conditional clear (data-plane LOW): only null the bridge
        // injector if it is still THIS session's lambda — an overlapping
        // restart may already have installed the new session's injector,
        // and a blind null would sever its OVPN inbound path.
        val mine = installedInject
        installedInject = null
        if (mine != null) {
            FirewallBridge.clearInjectToVpnTunIfCurrent(mine)
        }
        // Always bump generation and close owned PFDs — even if start() never ran.
        generation.incrementAndGet()
        if (wasRunning) {
            dnsExecutor.shutdownNow()
        }
        runCatching { tunIn?.close() }
        runCatching { hevIn?.close() }
        runCatching { automapHevIn?.close() }
        runCatching { tunOut?.close() }
        runCatching { hevOut?.close() }
        runCatching { automapHevOut?.close() }
        tunIn = null
        hevIn = null
        automapHevIn = null
        tunOut = null
        hevOut = null
        automapHevOut = null
        // Streams above already closed their dup integers (and woke blocked
        // readers); seal the PFD wrappers with detachFd() so their finalizers
        // cannot double-close a possibly-reused integer.
        for (pfd in ownedDups) {
            runCatching { pfd.detachFd() }
        }
        ownedDups.clear()
        runCatching { tunFd.close() }
        runCatching { hevFd.close() }
        runCatching { automapHevFd?.close() }
        tunToHev?.let { t ->
            t.interrupt()
            runCatching { t.join(2_000L) }
        }
        hevToTun?.let { t ->
            t.interrupt()
            runCatching { t.join(2_000L) }
        }
        automapHevToTun?.let { t ->
            t.interrupt()
            runCatching { t.join(2_000L) }
        }
        tunToHev = null
        hevToTun = null
        automapHevToTun = null
        packetPool.clear()
        // FakeDNS IPs are reused across sessions — drop stale IP→host bindings.
        pendingQnames.clear()
        DnsHostnameCache.clear()
        TcpFlowUidIndex.clear()
        if (wasRunning) {
            runCatching {
                if (!dnsExecutor.awaitTermination(2, TimeUnit.SECONDS)) {
                    Timber.w("DNS executor did not terminate cleanly")
                }
            }
        } else {
            // start() never ran — still shut down the idle pool so FDs/threads release.
            runCatching { dnsExecutor.shutdownNow() }
        }
        MemoryHygiene.afterHeavyWork("tundnsmux_stop")
    }

    private fun borrowPacket(src: ByteArray, n: Int): ByteArray {
        val packet = packetPool.poll() ?: ByteArray(MTU)
        System.arraycopy(src, 0, packet, 0, n)
        return packet
    }

    private fun recyclePacket(packet: ByteArray) {
        if (packet.size == MTU) {
            packetPool.offer(packet)
        }
    }

    private fun writeHev(hevOut: FileOutputStream, buf: ByteArray, n: Int) {
        synchronized(hevWriteLock) {
            if (!running.get()) return
            hevOut.write(buf, 0, n)
        }
    }

    /**
     * Clearnet TCP → primary plane ([hevFd] = hev or onionmasq).
     * Automap virtual destinations → [automapHevFd] when present (SOCKS5A rewrite path).
     */
    private fun writeTorTcp(
        hevOut: FileOutputStream,
        automapOut: FileOutputStream?,
        buf: ByteArray,
        n: Int,
    ) {
        if (automapOut != null && isAutomapDestination(buf, n)) {
            synchronized(automapWriteLock) {
                if (!running.get()) return
                automapOut.write(buf, 0, n)
            }
            return
        }
        writeHev(hevOut, buf, n)
    }

    private fun isAutomapDestination(buf: ByteArray, n: Int): Boolean {
        val info = IpPacketParser.parse(buf, n) ?: return false
        return TunnelEndpoints.isAutomapVirtual(info.dstIp)
    }

    /**
     * SYN attribution admission for planes with no downstream UID gate
     * (Via-OVPN always; Tor on onionmasq via [requireValidUidForTorSyn]):
     * owner UID must resolve valid. Non-SYN packets pass (flow admitted at
     * SYN; UDP gated by engine). Single resolve attempt — never parks the
     * reader thread; the app's SYN retransmit re-evaluates once the kernel
     * registers the socket. Deliberately does NOT stamp [TcpFlowUidIndex] —
     * a dropped SYN has no CONNECT to consume the stamp, and a queued stamp
     * would be FIFO-stolen by a later CONNECT to the same destination.
     */
    private fun synAttributionValid(
        buf: ByteArray,
        n: Int,
        requireValidUid: Boolean,
        label: String,
    ): Boolean {
        if (!requireValidUid) return true
        val info = IpPacketParser.parse(buf, n) ?: return false
        if (!info.isTcpSyn) return true
        val uid = ownerResolver.resolveUid(info)
        val valid = ConnectionOwnerResolver.isValidUid(uid)
        val drop = dropUnattributedSyn(requireValidUid, info.isTcpSyn, valid)
        if (drop) {
            val c = synUnknownUidSample.incrementAndGet()
            if (c == 1L || (c and 0x3F) == 0L) {
                Timber.w(
                    "%s SYN unknown UID — drop (sample #%d dest_len=%d port=%d)",
                    label,
                    c,
                    info.dstIp.length,
                    info.dstPort,
                )
            }
        }
        return !drop
    }

    /**
     * Stamp SYN → UID so SocksUidBridge can IsolateSOCKSAuth after hev CONNECT.
     * SYN-only: stamps are consumed 1:1 by CONNECTs (FIFO), so stamping data
     * packets of established flows would leave phantom stamps a later
     * stranger's CONNECT could inherit. hev only CONNECTs on SYN anyway.
     */
    private fun stampTcpUid(buf: ByteArray, n: Int) {
        val info = IpPacketParser.parse(buf, n) ?: return
        if (!info.isTcp || !info.isTcpSyn) return
        val uid = ownerResolver.resolveUid(info)
        if (ConnectionOwnerResolver.isValidUid(uid)) {
            TcpFlowUidIndex.note(info, uid)
            return
        }
        // Kernel often lacks the socket on the first TUN SYN — retry off the reader thread.
        if (!running.get()) return
        try {
            dnsExecutor.execute {
                if (!running.get()) return@execute
                val retried = ownerResolver.resolveUidWithRetry(info)
                if (ConnectionOwnerResolver.isValidUid(retried)) {
                    TcpFlowUidIndex.note(info, retried)
                }
            }
        } catch (_: RejectedExecutionException) {
            // Pool saturated — the bridge's ~120ms retry window still waits
            // for a late stamp; otherwise the CONNECT is refused fail-closed.
        }
    }

    private fun isDnsQueryToVpnDns(packet: ByteArray, length: Int, vpnDns: ByteArray): Boolean {
        if (length < 28) return false
        val version = (packet[0].toInt() ushr 4) and 0x0f
        if (version != 4) return false
        val ihl = (packet[0].toInt() and 0x0f) * 4
        if (length < ihl + 8) return false
        if (packet[9].toInt() and 0xff != PROTO_UDP) return false
        for (i in 0 until 4) {
            if (packet[16 + i] != vpnDns[i]) return false
        }
        val destPort = ((packet[ihl + 2].toInt() and 0xff) shl 8) or (packet[ihl + 3].toInt() and 0xff)
        return destPort == 53
    }

    /** Learn QNAME from outbound DNS queries (DNSCrypt divert or FakeDNS). */
    private fun snoopDnsOutbound(packet: ByteArray, length: Int) {
        val payload = udpDnsPayload(packet, length, expectDestPort53 = true) ?: return
        val parsed = DnsPacketParser.parse(packet, payload.first, payload.second) ?: return
        val qname = parsed.qname ?: return
        // Pending map by (srcPort, queryId) — 16-bit DNS IDs alone collide under load.
        if (!parsed.isResponse && parsed.queryId >= 0) {
            val version = (packet[0].toInt() ushr 4) and 0x0f
            val udpOff = when (version) {
                4 -> (packet[0].toInt() and 0x0f) * 4
                6 -> 40
                else -> return
            }
            if (length < udpOff + 2) return
            val srcPort = ((packet[udpOff].toInt() and 0xff) shl 8) or
                (packet[udpOff + 1].toInt() and 0xff)
            val key = pendingQnameKey(srcPort, parsed.queryId)
            pendingQnames[key] = qname
            if (pendingQnames.size > PENDING_QNAME_CAP) {
                val it = pendingQnames.keys.iterator()
                var n = 0
                while (it.hasNext() && n < 64) {
                    it.next()
                    it.remove()
                    n++
                }
            }
        }
    }

    /** Learn IP→host from inbound DNS replies (hev FakeDNS → TUN). */
    private fun snoopDnsInbound(packet: ByteArray, length: Int) {
        val payload = udpDnsPayload(packet, length, expectDestPort53 = false) ?: return
        val version = (packet[0].toInt() ushr 4) and 0x0f
        val udpOff = when (version) {
            4 -> (packet[0].toInt() and 0x0f) * 4
            6 -> 40
            else -> return
        }
        if (length < udpOff + 4) return
        val srcPort = ((packet[udpOff].toInt() and 0xff) shl 8) or
            (packet[udpOff + 1].toInt() and 0xff)
        if (srcPort != 53) return
        val dstPort = ((packet[udpOff + 2].toInt() and 0xff) shl 8) or
            (packet[udpOff + 3].toInt() and 0xff)
        learnFromDnsPayload(packet, payload.first, payload.second, clientSport = dstPort)
    }

    private fun learnFromDnsPayload(buf: ByteArray, offset: Int, length: Int, clientSport: Int = -1) {
        val parsed = DnsPacketParser.parse(buf, offset, length) ?: return
        if (!parsed.isResponse) return
        val pendingKey = if (clientSport >= 0 && parsed.queryId >= 0) {
            pendingQnameKey(clientSport, parsed.queryId)
        } else {
            -1L
        }
        val host = parsed.qname
            ?: pendingQnames.remove(pendingKey)
            ?: return
        if (pendingKey >= 0) pendingQnames.remove(pendingKey)
        parsed.aRecords.forEachIndexed { idx, ip ->
            DnsHostnameCache.put(ip, host, ttlMs = parsed.aRecordTtls.getOrNull(idx)?.times(1000L))
        }
    }

    /**
     * @return Pair(dnsOffset, dnsLength) for UDP/53 payloads (IPv4 or IPv6), or null.
     * @param expectDestPort53 true for client→resolver, false to skip dest-port check.
     */
    private fun udpDnsPayload(
        packet: ByteArray,
        length: Int,
        expectDestPort53: Boolean,
    ): Pair<Int, Int>? {
        if (length < 28) return null
        val version = (packet[0].toInt() ushr 4) and 0x0f
        return when (version) {
            4 -> {
                val ihl = (packet[0].toInt() and 0x0f) * 4
                if (length < ihl + 8) return null
                if (packet[9].toInt() and 0xff != PROTO_UDP) return null
                if (expectDestPort53) {
                    val destPort = ((packet[ihl + 2].toInt() and 0xff) shl 8) or
                        (packet[ihl + 3].toInt() and 0xff)
                    if (destPort != 53) return null
                }
                val dnsOffset = ihl + 8
                val dnsLen = length - dnsOffset
                if (dnsLen < 12) return null
                dnsOffset to dnsLen
            }
            6 -> {
                if (length < 40 + 8) return null
                if (packet[6].toInt() and 0xff != PROTO_UDP) return null
                if (expectDestPort53) {
                    val destPort = ((packet[40 + 2].toInt() and 0xff) shl 8) or
                        (packet[40 + 3].toInt() and 0xff)
                    if (destPort != 53) return null
                }
                val dnsOffset = 40 + 8
                val dnsLen = length - dnsOffset
                if (dnsLen < 12) return null
                dnsOffset to dnsLen
            }
            else -> null
        }
    }

    /**
     * Point a pooled stub socket at exactly one upstream. disconnect() first:
     * the socket alternates between the DNSCrypt stub and the Tor DNSPort.
     * Throws on failure — callers fail the query closed (outer catch drops).
     */
    private fun DatagramSocket.connectStub(host: InetAddress, port: Int) {
        disconnect()
        connect(host, port)
    }

    private fun handleDnsQuery(packet: ByteArray, length: Int, tunOut: FileOutputStream) {
        if (!running.get()) return
        try {
            val version = (packet[0].toInt() ushr 4) and 0x0f
            val dnsOffset = when (version) {
                4 -> {
                    val ihl = (packet[0].toInt() and 0x0f) * 4
                    ihl + 8
                }
                6 -> 48
                else -> return
            }
            if (length <= dnsOffset) return

            val queryLen = length - dnsOffset
            val parsedQuery = DnsPacketParser.parse(packet, dnsOffset, queryLen) ?: return
            // Outbound TUN DNS must be a QUERY — a QR=1 packet here is a spoofed
            // or misrouted response; forwarding it upstream would stall a worker
            // on a 120s match-wait for a reply to a "query" nobody answers.
            if (parsedQuery.isResponse) {
                Timber.d("DNS packet with QR=1 on query path — dropped")
                return
            }
            val qname = parsedQuery.qname
            val expectId = parsedQuery.queryId
            val route = TorNetPolicy.classifyDnsQuery(qname)
            if (route == TorNetPolicy.DnsRoute.Drop) {
                Timber.d("DNS query dropped — invalid QNAME")
                return
            }
            val useTorAutomap = route == TorNetPolicy.DnsRoute.TorAutomap
            val scratch = checkNotNull(dnsScratch.get())

            if (useTorAutomap && synthesizeOnionAutomap) {
                val host = qname ?: return
                // A-only Automap (DNSCrypt/Tor exits are IPv4-biased). Answer A on any
                // IP version transport; NODATA for AAAA/other so stubs do not hang.
                val dnsPayload = when (parsedQuery.qtype) {
                    DnsOnionAutomapReply.TYPE_A -> {
                        // Null = allocator cap / host-range exhausted — drop the
                        // query fail-closed (never reuse a live virtual IP).
                        val virtIp = OnionAutomapAllocator.ipv4ForHostname(host) ?: return
                        DnsOnionAutomapReply.buildAResponse(
                            packet,
                            dnsOffset,
                            queryLen,
                            virtIp,
                        )
                    }
                    else -> DnsOnionAutomapReply.buildNoDataResponse(
                        packet,
                        dnsOffset,
                        queryLen,
                    )
                } ?: return
                if (parsedQuery.qtype == DnsOnionAutomapReply.TYPE_A) {
                    learnFromDnsPayload(dnsPayload, 0, dnsPayload.size)
                }
                val replyLen = buildDnsReplyInto(
                    request = packet,
                    requestLen = length,
                    dnsPayload = dnsPayload,
                    dnsLen = dnsPayload.size,
                    out = scratch.replyBuf,
                ) ?: return
                synchronized(tunWriteLock) {
                    if (!running.get()) return
                    tunOut.write(scratch.replyBuf, 0, replyLen)
                }
                return
            }

            if (useTorAutomap && torDnsPort <= 0) {
                Timber.d("Onion DNS dropped — Tor DNSPort not configured")
                return
            }
            val upstreamHost = if (useTorAutomap) torDnsAddress else dnsCryptAddress
            val upstreamPort = if (useTorAutomap) torDnsPort else dnsCryptPort

            val socket = scratch.socket()
            socket.soTimeout = DNS_TIMEOUT_MS
            // Connected stub (data-plane H2): the kernel then drops replies
            // not from this exact upstream address:port — a local app flooding
            // the ephemeral loopback port can no longer match on TXID alone.
            socket.connectStub(upstreamHost, upstreamPort)
            socket.send(
                DatagramPacket(
                    packet,
                    dnsOffset,
                    queryLen,
                    upstreamHost,
                    upstreamPort,
                ),
            )
            // Shared ThreadLocal socket can still hold a late reply from a prior timeout —
            // only accept responses whose DNS ID matches this query (prevents Automap/cache poison).
            // DatagramPacket.receive() shrinks packet.length to bytes received;
            // restore full capacity before every receive so a short stale
            // packet cannot truncate the matching response.
            val response = DatagramPacket(scratch.responseBuf, scratch.responseBuf.size)
            val deadlineNs = System.nanoTime() + DNS_TIMEOUT_MS * 1_000_000L
            var matched = false
            while (System.nanoTime() < deadlineNs) {
                val remainingMs = ((deadlineNs - System.nanoTime()) / 1_000_000L).coerceAtLeast(1L)
                socket.soTimeout = remainingMs.toInt().coerceAtMost(DNS_TIMEOUT_MS)
                response.setLength(scratch.responseBuf.size)
                try {
                    socket.receive(response)
                } catch (_: java.net.SocketTimeoutException) {
                    break
                } catch (_: java.net.PortUnreachableException) {
                    continue // ICMP consumed; keep waiting for a real reply until deadline
                }
                // Belt-and-braces sender check (kernel already filters on the
                // connected socket): only the exact upstream may answer.
                if (response.address != upstreamHost || response.port != upstreamPort) continue
                if (expectId < 0 || response.length < 2) continue
                val respId =
                    ((scratch.responseBuf[0].toInt() and 0xff) shl 8) or
                        (scratch.responseBuf[1].toInt() and 0xff)
                if (respId == expectId) {
                    val flags =
                        ((scratch.responseBuf[2].toInt() and 0xff) shl 8) or
                            (scratch.responseBuf[3].toInt() and 0xff)
                    if (flags and 0x8000 == 0) continue // QR
                    matched = true
                    break
                }
                Timber.d("TunDnsMux DNS id mismatch expect=$expectId got=$respId — skip stale")
            }
            if (!matched) {
                // One shorter retry on a fresh socket — total budget ≈ DNSCrypt timeout + slack.
                Timber.d("DNS forward timeout/mismatch — retry once")
                scratch.resetSocket()
                val retrySock = scratch.socket()
                retrySock.soTimeout = DNS_RETRY_TIMEOUT_MS
                retrySock.connectStub(upstreamHost, upstreamPort)
                retrySock.send(
                    DatagramPacket(
                        packet,
                        dnsOffset,
                        queryLen,
                        upstreamHost,
                        upstreamPort,
                    ),
                )
                val retryDeadline = System.nanoTime() + DNS_RETRY_TIMEOUT_MS * 1_000_000L
                while (System.nanoTime() < retryDeadline) {
                    val remainingMs =
                        ((retryDeadline - System.nanoTime()) / 1_000_000L).coerceAtLeast(1L)
                    retrySock.soTimeout = remainingMs.toInt().coerceAtMost(DNS_RETRY_TIMEOUT_MS)
                    response.setLength(scratch.responseBuf.size)
                    try {
                        retrySock.receive(response)
                    } catch (_: java.net.SocketTimeoutException) {
                        break
                    } catch (_: java.net.PortUnreachableException) {
                        continue
                    }
                    if (response.address != upstreamHost || response.port != upstreamPort) continue
                    if (expectId < 0 || response.length < 2) continue
                    val respId =
                        ((scratch.responseBuf[0].toInt() and 0xff) shl 8) or
                            (scratch.responseBuf[1].toInt() and 0xff)
                    if (respId == expectId) {
                        val flags =
                            ((scratch.responseBuf[2].toInt() and 0xff) shl 8) or
                                (scratch.responseBuf[3].toInt() and 0xff)
                        if (flags and 0x8000 == 0) continue
                        matched = true
                        break
                    }
                }
            }
            if (!matched) {
                Timber.d("DNS forward timeout/mismatch — query dropped")
                return
            }

            // Attribute resolved A records → QNAME from the *query* (most reliable), then
            // fall back to message/pending parse. DNSCrypt replies can omit/compress QNAME
            // in ways that previously skipped A harvest when gated on response qname.
            val parsedReply = DnsPacketParser.parse(scratch.responseBuf, 0, response.length)
            val queryName = qname?.takeIf { it.isNotEmpty() }
            val replyName = parsedReply?.qname?.takeIf { it.isNotEmpty() }
            // Bind learned mappings to the response's own QNAME: attribute
            // A-records ONLY when the response echoes the query name exactly
            // (case-insensitive) — in all cases, no exceptions for QNAME-less
            // replies (data-plane H2: TXID-only binding let a spoofed reply
            // pin a victim hostname to an attacker IP until TTL expiry).
            // SocksUidBridge pins CONNECTs to cached IPs, so learning is the
            // security-critical step. (Same policy as
            // SocksDnsBootstrapRelay.bindDohResponse.) Unbound replies are
            // still forwarded verbatim to the app below; we just don't learn.
            val nameBound = queryName != null && replyName != null &&
                queryName.equals(replyName, ignoreCase = true)
            val hostForCache = if (nameBound) queryName ?: replyName else null
            if (hostForCache != null && parsedReply != null && parsedReply.aRecords.isNotEmpty()) {
                parsedReply.aRecords.forEachIndexed { idx, ip ->
                    DnsHostnameCache.put(
                        ip,
                        hostForCache,
                        ttlMs = parsedReply.aRecordTtls.getOrNull(idx)?.times(1000L),
                    )
                }
            } else if (nameBound) {
                val clientSport = when (version) {
                    4 -> {
                        val ihlOut = (packet[0].toInt() and 0x0f) * 4
                        ((packet[ihlOut].toInt() and 0xff) shl 8) or
                            (packet[ihlOut + 1].toInt() and 0xff)
                    }
                    6 -> ((packet[40].toInt() and 0xff) shl 8) or (packet[41].toInt() and 0xff)
                    else -> -1
                }
                learnFromDnsPayload(
                    scratch.responseBuf,
                    0,
                    response.length,
                    clientSport = clientSport,
                )
            }

            // Oversize reply (>MTU): synthesize a TC=1 truncated response
            // (header + echoed question, zero answer counts) so the stub
            // resolver retries over TCP instead of hanging on a silent drop.
            val replyLen = buildDnsReplyInto(
                request = packet,
                requestLen = length,
                dnsPayload = scratch.responseBuf,
                dnsLen = response.length,
                out = scratch.replyBuf,
            ) ?: run {
                val tcLen = buildTruncatedResponse(
                    scratch.responseBuf,
                    response.length,
                    scratch.tcBuf,
                ) ?: return
                buildDnsReplyInto(
                    request = packet,
                    requestLen = length,
                    dnsPayload = scratch.tcBuf,
                    dnsLen = tcLen,
                    out = scratch.replyBuf,
                ) ?: return
            }
            synchronized(tunWriteLock) {
                if (!running.get()) return
                tunOut.write(scratch.replyBuf, 0, replyLen)
            }
        } catch (error: Exception) {
            if (running.get()) {
                when (error) {
                    is java.net.SocketTimeoutException ->
                        Timber.d("DNS forward timeout — query dropped")
                    is java.net.ConnectException ->
                        Timber.d(error, "DNS stub refused — query dropped")
                    is java.net.PortUnreachableException ->
                        Timber.d(error, "DNS port unreachable — query dropped")
                    else ->
                        Timber.d(error, "DNS forward failed — query dropped")
                }
            }
        } finally {
            // Close ThreadLocal sockets before worker threads time out (StrictMode leak).
            runCatching { dnsScratch.get()?.resetSocket() }
        }
    }

    /** @return reply length, or null if too large */
    private fun buildDnsReplyInto(
        request: ByteArray,
        requestLen: Int,
        dnsPayload: ByteArray,
        dnsLen: Int,
        out: ByteArray,
    ): Int? {
        val version = (request[0].toInt() ushr 4) and 0x0f
        return when (version) {
            4 -> buildDnsReplyIpv4(request, requestLen, dnsPayload, dnsLen, out)
            6 -> buildDnsReplyIpv6(request, requestLen, dnsPayload, dnsLen, out)
            else -> null
        }
    }

    private fun buildDnsReplyIpv4(
        request: ByteArray,
        requestLen: Int,
        dnsPayload: ByteArray,
        dnsLen: Int,
        out: ByteArray,
    ): Int? {
        val ihl = (request[0].toInt() and 0x0f) * 4
        val totalLen = ihl + 8 + dnsLen
        if (totalLen > MTU || dnsLen < 0 || totalLen > out.size || requestLen < ihl + 8) return null

        System.arraycopy(request, 0, out, 0, ihl)
        for (i in 0 until 4) {
            out[12 + i] = request[16 + i]
            out[16 + i] = request[12 + i]
        }
        out[10] = 0
        out[11] = 0
        out[2] = (totalLen ushr 8).toByte()
        out[3] = (totalLen and 0xff).toByte()
        val ipSum = checksum(out, 0, ihl)
        out[10] = (ipSum ushr 8).toByte()
        out[11] = (ipSum and 0xff).toByte()

        out[ihl] = request[ihl + 2]
        out[ihl + 1] = request[ihl + 3]
        out[ihl + 2] = request[ihl]
        out[ihl + 3] = request[ihl + 1]
        val udpLen = 8 + dnsLen
        out[ihl + 4] = (udpLen ushr 8).toByte()
        out[ihl + 5] = (udpLen and 0xff).toByte()
        out[ihl + 6] = 0
        out[ihl + 7] = 0

        System.arraycopy(dnsPayload, 0, out, ihl + 8, dnsLen)
        return totalLen
    }

    private fun buildDnsReplyIpv6(
        request: ByteArray,
        requestLen: Int,
        dnsPayload: ByteArray,
        dnsLen: Int,
        out: ByteArray,
    ): Int? {
        val udpLen = 8 + dnsLen
        val totalLen = 40 + udpLen
        if (totalLen > MTU || dnsLen < 0 || totalLen > out.size || requestLen < 48) return null

        System.arraycopy(request, 0, out, 0, 40)
        // Swap src ↔ dst (offsets 8..23 and 24..39).
        for (i in 0 until 16) {
            out[8 + i] = request[24 + i]
            out[24 + i] = request[8 + i]
        }
        out[4] = (udpLen ushr 8).toByte()
        out[5] = (udpLen and 0xff).toByte()
        out[6] = PROTO_UDP.toByte()

        out[40] = request[42]
        out[41] = request[43]
        out[42] = request[40]
        out[43] = request[41]
        out[44] = (udpLen ushr 8).toByte()
        out[45] = (udpLen and 0xff).toByte()
        out[46] = 0
        out[47] = 0
        System.arraycopy(dnsPayload, 0, out, 48, dnsLen)

        // IPv6 UDP checksum is mandatory (RFC 8200).
        val sum = udpChecksumIpv6(out, udpLen)
        out[46] = (sum ushr 8).toByte()
        out[47] = (sum and 0xff).toByte()
        return totalLen
    }

    /** UDP checksum over IPv6 pseudo-header + UDP header + payload. */
    private fun udpChecksumIpv6(packet: ByteArray, udpLen: Int): Int {
        var sum = 0
        var p = 8
        while (p < 40) {
            sum += ((packet[p].toInt() and 0xff) shl 8) or (packet[p + 1].toInt() and 0xff)
            p += 2
        }
        sum += (udpLen ushr 16) and 0xffff
        sum += udpLen and 0xffff
        sum += PROTO_UDP
        var i = 40
        val end = 40 + udpLen
        while (i + 1 < end) {
            sum += ((packet[i].toInt() and 0xff) shl 8) or (packet[i + 1].toInt() and 0xff)
            i += 2
        }
        if (i < end) sum += (packet[i].toInt() and 0xff) shl 8
        while (sum ushr 16 != 0) sum = (sum and 0xffff) + (sum ushr 16)
        val result = sum.inv() and 0xffff
        return if (result == 0) 0xffff else result
    }

    private fun checksum(buf: ByteArray, offset: Int, length: Int): Int {
        var sum = 0
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += ((buf[i].toInt() and 0xff) shl 8) or (buf[i + 1].toInt() and 0xff)
            i += 2
        }
        if (i < end) sum += (buf[i].toInt() and 0xff) shl 8
        while (sum ushr 16 != 0) sum = (sum and 0xffff) + (sum ushr 16)
        return sum.inv() and 0xffff
    }

    private class DnsScratch {
        val responseBuf = ByteArray(DNS_RESPONSE_CAP)
        val replyBuf = ByteArray(MTU)
        /** TC-synthesis payload (header+question) — distinct from response/reply bufs. */
        val tcBuf = ByteArray(MTU)
        private var socket: DatagramSocket? = null

        fun socket(): DatagramSocket {
            val existing = socket
            if (existing != null && !existing.isClosed) return existing
            runCatching { existing?.close() }
            socket = null
            // Bind loopback — never let the stub pick a clearnet interface.
            return DatagramSocket(0, InetAddress.getByName(TunnelEndpoints.LOOPBACK)).also {
                it.soTimeout = DNS_TIMEOUT_MS
                socket = it
            }
        }

        fun resetSocket() {
            runCatching { socket?.close() }
            socket = null
        }
    }

    companion object {
        private const val MTU = 1280
        private const val PROTO_UDP = 17
        /**
         * Total DNS forward budget must be ≥ DNSCrypt timeout (120s) ≥ Tor SocksTimeout
         * (120s) so the mux never gives up before Tor finishes building cold circuits.
         * Primary + retry ≈ 145s (≥ DNSCrypt 120s ≥ Tor SocksTimeout 120s).
         * Arti stream resolve_timeout default was 10s (too tight).
         */
        private const val DNS_TIMEOUT_MS = 120_000
        private const val DNS_RETRY_TIMEOUT_MS = 25_000
        // 4096 (EDNS max) — 2048 silently truncated larger replies in the
        // receive buffer (unparseable forward + TC-from-truncated-buffer),
        // parity with SocksDnsBootstrapRelay / TorDnsResolve UDP caps.
        private const val DNS_RESPONSE_CAP = 4096
        private const val EMPTY_READ_BASE_NS = 200_000L // 0.2ms base, exponential cap ~51ms
        private val DNS_CORE_THREADS =
            Runtime.getRuntime().availableProcessors().coerceIn(2, 4)
        private val DNS_MAX_THREADS = (DNS_CORE_THREADS + 4).coerceAtMost(8)
        private const val DNS_QUEUE_CAP = 256
        private const val PENDING_QNAME_CAP = 512

        private val dnsScratch = ThreadLocal.withInitial { DnsScratch() }

        /** (srcPort << 16 | queryId) → QNAME for FakeDNS responses that rely on query correlation. */
        private val pendingQnames =
            java.util.concurrent.ConcurrentHashMap<Long, String>(64)

        private fun pendingQnameKey(srcPort: Int, queryId: Int): Long =
            (srcPort.toLong() and 0xffffL shl 16) or (queryId.toLong() and 0xffffL)

        /**
         * SYN attribution gate truth table (data-plane audit H1): drop only
         * when the plane requires attribution AND the packet is a SYN AND
         * the owner UID did not resolve. Non-SYN passes (admitted at SYN);
         * planes with a downstream bridge gate pass everything here and let
         * the bridge refuse/re-check (its retry windows are wider).
         */
        internal fun dropUnattributedSyn(
            requireValidUid: Boolean,
            isTcpSyn: Boolean,
            uidValid: Boolean,
        ): Boolean = requireValidUid && isTcpSyn && !uidValid

        /**
         * Build a TC=1 truncated copy of [response] into [out]: same header
         * (TC set, AN/NS/AR counts zeroed, RCODE/RA preserved) + echoed
         * question section. @return payload length, or null if the question
         * section is malformed or does not fit [out].
         */
        internal fun buildTruncatedResponse(response: ByteArray, length: Int, out: ByteArray): Int? {
            if (length < 12 || out.size < 12) return null
            val qdCount = ((response[4].toInt() and 0xff) shl 8) or (response[5].toInt() and 0xff)
            val pos = DnsPacketParser.questionSectionEnd(
                dns = response,
                msgOffset = 0,
                start = 12,
                end = length,
                qdCount = qdCount,
            ) ?: return null
            if (pos > out.size) return null
            System.arraycopy(response, 0, out, 0, 12)
            out[2] = (out[2].toInt() or 0x02).toByte() // TC
            out[6] = 0; out[7] = 0 // ANCOUNT
            out[8] = 0; out[9] = 0 // NSCOUNT
            out[10] = 0; out[11] = 0 // ARCOUNT
            if (pos > 12) System.arraycopy(response, 12, out, 12, pos - 12)
            return pos
        }
    }
}
