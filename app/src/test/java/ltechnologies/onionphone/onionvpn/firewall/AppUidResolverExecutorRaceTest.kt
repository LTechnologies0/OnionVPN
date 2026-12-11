package ltechnologies.onionphone.onionvpn.firewall

import android.content.BroadcastReceiver
import java.util.concurrent.ExecutorService
import org.junit.Assert.assertNotNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * Audit COR-7: stop() swaps indexExecutor (shutdownNow + reassign) while
 * the package receiver / start() may submit. A shut-down executor must
 * drop the refresh, never throw RejectedExecutionException into
 * onReceive (main-thread framework callback) or start().
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class AppUidResolverExecutorRaceTest {
    private fun shutdownCurrentExecutor(resolver: AppUidResolver): ExecutorService {
        val field = AppUidResolver::class.java.getDeclaredField("indexExecutor")
        field.isAccessible = true
        val executor = field.get(resolver) as ExecutorService
        executor.shutdownNow()
        return executor
    }

    @Test
    fun receiverOnReceiveWithShutDownExecutorDoesNotThrow() {
        val resolver = AppUidResolver(RuntimeEnvironment.getApplication())
        shutdownCurrentExecutor(resolver)
        val receiverField = AppUidResolver::class.java.getDeclaredField("packageReceiver")
        receiverField.isAccessible = true
        val receiver = receiverField.get(resolver) as BroadcastReceiver
        // Must not throw RejectedExecutionException (would crash on main).
        receiver.onReceive(RuntimeEnvironment.getApplication(), null)
    }

    @Test
    fun startWithShutDownExecutorDoesNotThrow() {
        val resolver = AppUidResolver(RuntimeEnvironment.getApplication())
        shutdownCurrentExecutor(resolver)
        // receiverRegistered is still false: start() must survive the
        // rejected initial refresh and complete registration.
        resolver.start()
        assertNotNull(resolver)
        resolver.stop()
    }
}
