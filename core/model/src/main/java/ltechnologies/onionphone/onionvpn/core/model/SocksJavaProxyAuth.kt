package ltechnologies.onionphone.onionvpn.core.model

import java.net.Authenticator
import java.net.PasswordAuthentication

/**
 * Scoped SOCKS5 USERNAME/PASSWORD for Java [java.net.Proxy.Type.SOCKS] (OkHttp).
 *
 * Android/OkHttp do not take SOCKS credentials on [java.net.Proxy] — they call
 * [Authenticator]. Onionmasq sidecar and Arti IsolateSOCKSAuth reject empty tokens
 * (see ExitIpValidator 0.3.53, TorPathValidator Socks5Client).
 *
 * [Authenticator] is process-global, so a single dispatching instance is
 * installed while any registration is live. The previous design held a lock
 * for the WHOLE caller block, serializing every SOCKS-auth transfer in the
 * process (a multi-minute DomainReputation/GeoIP download blocked exit-IP
 * validation, Moat fetches, bootstrap DoH, …). Registrations are now
 * refcounted and the lock only guards the registry map.
 *
 * Dispatch order:
 * 1. Thread-scoped registration — every caller uses synchronous
 *    `execute()`, so the SOCKS handshake runs on the registering thread
 *    and sees exactly its own credentials. This keeps roles separated on
 *    the onionmasq plane, where all role ports collapse onto the single
 *    sidecar port (port-keyed dispatch alone is ambiguous there) and
 *    whenever one port transiently carries two roles.
 * 2. Port registry ([Authenticator.getRequestingPort]) LIFO stack.
 * 3. Single-live-registration fallback (some stacks report an odd
 *    requesting port; with one registration it is unambiguous anyway).
 */
object SocksJavaProxyAuth {
    private val lock = Any()

    private class Registration(
        val user: String,
        val pass: String,
        var refs: Int,
    )

    /** SOCKS proxy port → registration stack (last = most recently registered). */
    private val byPort = mutableMapOf<Int, MutableList<Registration>>()

    /** Per-thread registration stack (sync execute() authenticates on this thread). */
    private val threadLocalStack = ThreadLocal<MutableList<Registration>>()

    private val dispatcher = object : Authenticator() {
        override fun getPasswordAuthentication(): PasswordAuthentication? =
            credentialsFor(requestingPort, requestingProtocol)
    }

    /** Visible for testing: the dispatcher's resolution order without an Authenticator instance. */
    internal fun credentialsFor(requestingPort: Int, protocol: String?): PasswordAuthentication? {
        if (protocol == null || !protocol.startsWith("SOCKS", ignoreCase = true)) return null
        // 1. Thread-scoped (correct even when role ports collapse onto one).
        threadLocalStack.get()?.lastOrNull()?.let { reg ->
            return PasswordAuthentication(reg.user, reg.pass.toCharArray())
        }
        // 2. Port registry; 3. single-live-registration fallback.
        val reg = synchronized(lock) {
            byPort[requestingPort]?.lastOrNull()
                ?: if (byPort.size == 1) byPort.values.single().lastOrNull() else null
        } ?: return null
        return PasswordAuthentication(reg.user, reg.pass.toCharArray())
    }

    fun <T> withCredentials(user: String, pass: String, socksPort: Int, block: () -> T): T {
        require(user.isNotBlank() && pass.isNotBlank()) {
            "SOCKS5 username/password required for IsolateSOCKSAuth"
        }
        require(socksPort > 0) { "SOCKS5 proxy port required for credential dispatch" }
        val registration = synchronized(lock) {
            // Android stubs omit Authenticator.getDefault() on some API levels.
            Authenticator.setDefault(dispatcher)
            val stack = byPort.getOrPut(socksPort) { mutableListOf() }
            stack.lastOrNull { it.user == user && it.pass == pass }
                ?.also { it.refs++ }
                ?: Registration(user, pass, refs = 1).also { stack.add(it) }
        }
        // Thread-scoped registration for sync execute() on this thread.
        val localStack = threadLocalStack.get() ?: mutableListOf<Registration>().also {
            threadLocalStack.set(it)
        }
        localStack.add(registration)
        try {
            return block()
        } finally {
            localStack.remove(registration)
            if (localStack.isEmpty()) threadLocalStack.remove()
            synchronized(lock) {
                registration.refs--
                if (registration.refs <= 0) {
                    val stack = byPort[socksPort]
                    stack?.remove(registration)
                    if (stack.isNullOrEmpty()) {
                        byPort.remove(socksPort)
                    }
                }
                if (byPort.isEmpty()) {
                    Authenticator.setDefault(null)
                }
            }
        }
    }

    /** SessionGroup / IsolationToken probe role ([TunnelEndpoints.SOCKS_PROBE_*]). */
    fun <T> withProbe(socksPort: Int, block: () -> T): T =
        withCredentials(
            TunnelEndpoints.SOCKS_PROBE_USER,
            TunnelEndpoints.socksProbePass(),
            socksPort,
            block,
        )
}
