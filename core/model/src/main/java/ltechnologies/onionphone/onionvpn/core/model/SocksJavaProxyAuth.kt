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
 * installed while any registration is live, keyed by the SOCKS proxy port
 * ([Authenticator.getRequestingPort]). The previous design held a lock for
 * the WHOLE caller block, serializing every SOCKS-auth transfer in the
 * process (a multi-minute DomainReputation/GeoIP download blocked exit-IP
 * validation, Moat fetches, bootstrap DoH, …). Registrations are now
 * refcounted and the lock only guards the registry map.
 *
 * Credentials are role-deterministic per port (probe port → probe tokens,
 * bootstrap port → DNSCrypt tokens), so per-port dispatch is unambiguous;
 * same-port registrations stack LIFO for nesting safety.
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

    private val dispatcher = object : Authenticator() {
        override fun getPasswordAuthentication(): PasswordAuthentication? {
            val proto = requestingProtocol ?: return null
            if (!proto.startsWith("SOCKS", ignoreCase = true)) return null
            val reg = synchronized(lock) {
                byPort[requestingPort]?.lastOrNull()
                    // Fallback: some stacks report a requesting port that is
                    // not the proxy port; with a single live registration it
                    // is unambiguous anyway (same exposure as the old design).
                    ?: if (byPort.size == 1) byPort.values.single().lastOrNull() else null
            } ?: return null
            return PasswordAuthentication(reg.user, reg.pass.toCharArray())
        }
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
        try {
            return block()
        } finally {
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
