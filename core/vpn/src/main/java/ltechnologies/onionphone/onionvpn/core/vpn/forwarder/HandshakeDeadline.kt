package ltechnologies.onionphone.onionvpn.core.vpn.forwarder

import java.io.FilterInputStream
import java.io.InputStream
import java.net.Socket
import java.net.SocketTimeoutException

/**
 * One cumulative deadline for a client handshake, mirroring [Socks5Client]:
 * `SO_TIMEOUT` alone is per-read, so a peer trickling one byte just inside
 * every window could pin a handshake worker indefinitely (slow-loris).
 * [stream] wraps the socket's input and re-arms `soTimeout` to the remaining
 * budget before every underlying read; once the deadline passes the next
 * read fails with [SocketTimeoutException] instead of re-arming.
 */
internal class HandshakeDeadline(budgetMs: Long) {
    private val deadlineNs: Long =
        System.nanoTime() + budgetMs.coerceAtLeast(1L) * 1_000_000L

    /** Current phase cap (<= [deadlineNs]); see [limitPhase]. */
    @Volatile
    var phaseDeadlineNs: Long = deadlineNs
        private set

    fun stream(socket: Socket): InputStream =
        DeadlineArmingInputStream(socket.getInputStream(), socket, this)

    /** Cap reads until consumed or [resetPhase] at min(overall, now + capMs). */
    fun limitPhase(capMs: Long) {
        phaseDeadlineNs = minOf(
            deadlineNs,
            System.nanoTime() + capMs.coerceAtLeast(1L) * 1_000_000L,
        )
    }

    fun resetPhase() {
        phaseDeadlineNs = deadlineNs
    }

    internal fun arm(socket: Socket, untilNs: Long) {
        val remainingMs = (untilNs - System.nanoTime()) / 1_000_000L
        if (remainingMs <= 0L) {
            throw SocketTimeoutException("handshake deadline exceeded")
        }
        socket.soTimeout = remainingMs.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
    }
}

/** Re-arms the owning socket's timeout from the handshake deadline per read. */
internal class DeadlineArmingInputStream(
    input: InputStream,
    private val socket: Socket,
    private val deadline: HandshakeDeadline,
) : FilterInputStream(input) {
    override fun read(): Int {
        deadline.arm(socket, deadline.phaseDeadlineNs)
        return super.read()
    }

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        deadline.arm(socket, deadline.phaseDeadlineNs)
        return super.read(b, off, len)
    }
}
