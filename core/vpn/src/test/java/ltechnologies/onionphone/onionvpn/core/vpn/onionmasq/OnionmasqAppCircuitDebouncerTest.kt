package ltechnologies.onionphone.onionvpn.core.vpn.onionmasq

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** Audit circuit L2: per-UID debounce window for refreshCircuitsForApp. */
class OnionmasqAppCircuitDebouncerTest {

    @Before
    fun reset() {
        OnionmasqAppCircuitDebouncer.clear()
    }

    @Test
    fun tryAcquire_firstCallWins_secondWithinWindowDebounced() {
        assertTrue(OnionmasqAppCircuitDebouncer.tryAcquire(10123, nowMs = 1_000_000L))
        assertFalse(OnionmasqAppCircuitDebouncer.tryAcquire(10123, nowMs = 1_000_000L))
        assertFalse(
            OnionmasqAppCircuitDebouncer.tryAcquire(
                10123,
                nowMs = 1_000_000L + OnionmasqAppCircuitDebouncer.MIN_INTERVAL_MS - 1,
            ),
        )
    }

    @Test
    fun tryAcquire_afterWindowWinsAgain() {
        assertTrue(OnionmasqAppCircuitDebouncer.tryAcquire(10123, nowMs = 1_000_000L))
        assertTrue(
            OnionmasqAppCircuitDebouncer.tryAcquire(
                10123,
                nowMs = 1_000_000L + OnionmasqAppCircuitDebouncer.MIN_INTERVAL_MS,
            ),
        )
    }

    @Test
    fun tryAcquire_perUidIndependent() {
        assertTrue(OnionmasqAppCircuitDebouncer.tryAcquire(10123, nowMs = 2_000_000L))
        assertTrue(OnionmasqAppCircuitDebouncer.tryAcquire(10456, nowMs = 2_000_000L))
        assertFalse(OnionmasqAppCircuitDebouncer.tryAcquire(10123, nowMs = 2_000_001L))
        assertFalse(OnionmasqAppCircuitDebouncer.tryAcquire(10456, nowMs = 2_000_001L))
    }
}
