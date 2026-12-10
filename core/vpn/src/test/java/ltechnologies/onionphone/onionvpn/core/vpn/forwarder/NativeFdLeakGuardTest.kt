package ltechnologies.onionphone.onionvpn.core.vpn.forwarder

import kotlinx.coroutines.Job
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Data-plane M7: the guard reports confirmed exit truthfully — fds are
 * closed only on `true` (the fd-close/leak branch itself needs a real
 * ParcelFileDescriptor, unavailable in the android-stub unit env).
 */
class NativeFdLeakGuardTest {

    @Test
    fun nullWorkerIsConfirmedExited() {
        assertTrue(NativeFdLeakGuard.joinWorkerOrLeakFd(null, null, "test", timeoutMs = 50L))
    }

    @Test
    fun completedWorkerIsConfirmedExited() {
        val done = Job().apply { complete() }
        assertTrue(NativeFdLeakGuard.joinWorkerOrLeakFd(done, null, "test", timeoutMs = 1_000L))
    }

    @Test
    fun wedgedWorkerReportsNotExitedWithinBudget() {
        val wedged = Job() // never completed — stands in for a stuck native call
        assertFalse(NativeFdLeakGuard.joinWorkerOrLeakFd(wedged, null, "test", timeoutMs = 50L))
        wedged.complete()
    }

    @Test
    fun workerCompletingInsideBudgetIsConfirmed() {
        val job = Job()
        val completer = Thread {
            Thread.sleep(30L)
            job.complete()
        }
        completer.start()
        assertTrue(NativeFdLeakGuard.joinWorkerOrLeakFd(job, null, "test", timeoutMs = 2_000L))
        completer.join(2_000L)
    }
}
