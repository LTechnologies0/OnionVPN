package ltechnologies.onionphone.onionvpn.core.tor.control

import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import ltechnologies.onionphone.onionvpn.core.tor.control.model.TorControlEvent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Audit #13: synchronous per-host RESOLVE waiter registration/completion. */
class ResolveWaiterRegistryTest {

    private fun addrMap(address: String, newAddress: String = "93.184.216.34") =
        TorControlEvent.AddrMap(address, newAddress, "NEVER")

    @Test
    fun completeFor_matchingHostCaseInsensitive() = runBlocking {
        val registry = ResolveWaiterRegistry()
        val waiter = registry.register("Example.COM")
        assertEquals(1, registry.pendingCount("example.com"))

        assertEquals(1, registry.completeFor(addrMap("EXAMPLE.com")))
        assertTrue(waiter.isCompleted)
        assertEquals("93.184.216.34", withTimeout(1_000) { waiter.await() }.newAddress)
        assertEquals(0, registry.pendingCount("example.com"))
    }

    @Test
    fun completeFor_otherHostDoesNotComplete() {
        val registry = ResolveWaiterRegistry()
        val waiter = registry.register("example.com")

        assertEquals(0, registry.completeFor(addrMap("other.example.org")))
        assertFalse(waiter.isCompleted)
        assertEquals(1, registry.pendingCount("example.com"))
    }

    @Test
    fun unregister_preventsCompletion() {
        val registry = ResolveWaiterRegistry()
        val waiter = registry.register("example.com")
        registry.unregister("EXAMPLE.com", waiter)

        assertEquals(0, registry.completeFor(addrMap("example.com")))
        assertFalse(waiter.isCompleted)
        // Double-unregister is a safe no-op.
        registry.unregister("example.com", waiter)
        assertEquals(0, registry.pendingCount("example.com"))
    }

    @Test
    fun completeFor_allWaitersSameHost() = runBlocking {
        val registry = ResolveWaiterRegistry()
        val a = registry.register("example.com")
        val b = registry.register("example.com")
        val other = registry.register("other.org")

        assertEquals(2, registry.completeFor(addrMap("example.com", "1.2.3.4")))
        assertEquals("1.2.3.4", withTimeout(1_000) { a.await() }.newAddress)
        assertEquals("1.2.3.4", withTimeout(1_000) { b.await() }.newAddress)
        assertFalse(other.isCompleted)
        assertEquals(1, registry.pendingCount("other.org"))
    }

    @Test
    fun completeFor_errorMappingStillCompletes() = runBlocking {
        // Registry does not judge values — the client decides <error>
        // handling (cache re-check, then fail). Completion must happen.
        val registry = ResolveWaiterRegistry()
        val waiter = registry.register("bad.example")
        assertEquals(1, registry.completeFor(addrMap("bad.example", "<error>")))
        assertEquals("<error>", withTimeout(1_000) { waiter.await() }.newAddress)
    }
}
