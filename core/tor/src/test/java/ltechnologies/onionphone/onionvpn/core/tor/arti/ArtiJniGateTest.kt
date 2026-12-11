package ltechnologies.onionphone.onionvpn.core.tor.arti

import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Audit COR-3: the Arti JNI lifecycle gate must never admit two entries at
 * once (fake-JNI concurrency probe), and must be reentrant on one thread
 * (TPM downtime paths already hold a coroutine Mutex while calling start).
 */
class ArtiJniGateTest {
    @Test
    fun gateSerializesConcurrentEntries() {
        val gate = ArtiJniGate()
        val inside = AtomicInteger(0)
        val maxInside = AtomicInteger(0)
        val workers = 8
        val pool = Executors.newFixedThreadPool(workers)
        val startLatch = CountDownLatch(1)
        try {
            val futures = (1..workers).map {
                pool.submit {
                    startLatch.await()
                    repeat(10) {
                        gate.withGate {
                            val now = inside.incrementAndGet()
                            maxInside.updateAndGet { prev -> maxOf(prev, now) }
                            Thread.sleep(5L)
                            inside.decrementAndGet()
                        }
                    }
                }
            }
            startLatch.countDown()
            futures.forEach { it.get(30, TimeUnit.SECONDS) }
        } finally {
            pool.shutdownNow()
        }
        assertEquals("concurrent JNI entries observed", 1, maxInside.get())
        assertEquals("gate high-water mark", 1, gate.maxConcurrentEntry.get())
    }

    @Test
    fun gateIsReentrantOnSameThread() {
        val gate = ArtiJniGate()
        val result = gate.withGate { gate.withGate { 42 } }
        assertEquals(42, result)
        assertTrue(gate.maxConcurrentEntry.get() >= 1)
    }
}
