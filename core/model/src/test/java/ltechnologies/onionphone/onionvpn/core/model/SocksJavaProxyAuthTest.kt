package ltechnologies.onionphone.onionvpn.core.model

import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SocksJavaProxyAuthTest {

    @Test
    fun secondRegistrationDoesNotBlockBehindFirst() {
        // Old design held a JVM-wide lock for the whole caller block: a
        // second withCredentials (different port) could not even enter
        // until the first transfer finished. Dispatcher registration must
        // be concurrent — transfers serialize only on their own I/O.
        val executor = Executors.newFixedThreadPool(2)
        try {
            val firstInside = CountDownLatch(1)
            val releaseFirst = CountDownLatch(1)
            val first = executor.submit<Unit> {
                SocksJavaProxyAuth.withCredentials("u1", "p1", 9101) {
                    firstInside.countDown()
                    releaseFirst.await(10, TimeUnit.SECONDS)
                }
            }
            assertTrue(firstInside.await(5, TimeUnit.SECONDS))
            val second = executor.submit<String> {
                SocksJavaProxyAuth.withCredentials("u2", "p2", 9102) { "ok" }
            }
            assertEquals("ok", second.get(5, TimeUnit.SECONDS))
            releaseFirst.countDown()
            first.get(5, TimeUnit.SECONDS)
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun nestedRegistrationsCompleteAndReturnValues() {
        val outer = SocksJavaProxyAuth.withCredentials("u", "p", 9103) {
            val inner = SocksJavaProxyAuth.withCredentials("u", "p", 9103) { "inner" }
            assertEquals("inner", inner)
            "outer"
        }
        assertEquals("outer", outer)
    }

    @Test
    fun threadScopedDispatchWinsWhenRolePortsCollapse() {
        // Onionmasq plane: probe + dnscrypt roles share ONE sidecar port.
        // Main thread registers first (probe), another thread registers
        // second (dnscrypt) on the same port and blocks inside. Port-LIFO
        // would hand main the dnscrypt creds; thread-scope must hand main
        // its own.
        val executor = Executors.newSingleThreadExecutor()
        try {
            SocksJavaProxyAuth.withCredentials("probeUser", "probePass", 9201) {
                val otherInside = CountDownLatch(1)
                val releaseOther = CountDownLatch(1)
                val other = executor.submit<Unit> {
                    SocksJavaProxyAuth.withCredentials("dnsUser", "dnsPass", 9201) {
                        otherInside.countDown()
                        releaseOther.await(10, TimeUnit.SECONDS)
                    }
                }
                assertTrue(otherInside.await(5, TimeUnit.SECONDS))
                val seen = SocksJavaProxyAuth.credentialsFor(9201, "SOCKS5")
                assertEquals("probeUser", seen?.userName)
                releaseOther.countDown()
                other.get(5, TimeUnit.SECONDS)
            }
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun credentialsForRejectsNonSocksAndUnknown() {
        SocksJavaProxyAuth.withCredentials("u", "p", 9202) {
            assertEquals("u", SocksJavaProxyAuth.credentialsFor(9202, "SOCKS5")?.userName)
            assertNull(SocksJavaProxyAuth.credentialsFor(9202, "HTTP"))
            assertNull(SocksJavaProxyAuth.credentialsFor(9202, null))
        }
        assertNull(SocksJavaProxyAuth.credentialsFor(9202, "SOCKS5"))
    }

    @Test
    fun blankCredentialsRejected() {
        try {
            SocksJavaProxyAuth.withCredentials("", "p", 9104) { Unit }
            org.junit.Assert.fail("blank user must be rejected")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }
}
