package ltechnologies.onionphone.onionvpn.ui

import android.content.Intent
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.SwapHoriz
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import ltechnologies.onionphone.onionvpn.core.vpn.OnionVpnService
import ltechnologies.onionphone.onionvpn.core.vpn.onionmasq.OnionmasqAppCircuitDebouncer
import ltechnologies.onionphone.onionvpn.core.vpn.onionmasq.OnionmasqNativeGate
import ltechnologies.onionphone.onionvpn.firewall.AppUidResolver
import ltechnologies.onionphone.onionvpn.service.TunnelForegroundService
import ltechnologies.onionphone.onionvpn.ui.components.AppCircuitCard
import ltechnologies.onionphone.onionvpn.ui.components.CircuitActionButton
import ltechnologies.onionphone.onionvpn.ui.components.CircuitsScreenScaffold
import ltechnologies.onionphone.onionvpn.ui.components.MetricChip
import ltechnologies.onionphone.onionvpn.ui.components.formatByteCount
import ltechnologies.onionphone.onionvpn.ui.components.formatCountryHopPath
import org.torproject.onionmasq.OnionMasq
import timber.log.Timber

/**
 * Onionmasq CircuitStore UI — same chrome / cards as [CircuitsScreen] (C Tor).
 * Shows country-code hops only (never relay IPs / identities).
 */
@Composable
fun OnionmasqCircuitsScreen(
    appUidResolver: AppUidResolver,
    onBack: () -> Unit,
) {
    var rows by remember { mutableStateOf<List<AppCircuitRow>>(emptyList()) }
    var refreshTick by remember { mutableStateOf(0) }

    LaunchedEffect(refreshTick) {
        rows = withContext(Dispatchers.Default) {
            collectOnionmasqRows(appUidResolver)
        }
        while (true) {
            delay(1_000)
            rows = withContext(Dispatchers.Default) {
                collectOnionmasqRows(appUidResolver)
            }
        }
    }

    val context = LocalContext.current
    val openTotal = rows.sumOf { it.openConnections }
    CircuitsScreenScaffold(
        title = "Tor circuits",
        subtitle = "Per-app hops (onionmasq) — New circuit refreshes isolation for that UID.",
        onBack = onBack,
        metrics = {
            MetricChip(label = "Apps", value = rows.size.toString())
            MetricChip(label = "Open", value = openTotal.toString())
        },
        actions = {
            CircuitActionButton(
                label = "New identity (all)",
                onClick = {
                    if (!OnionmasqNativeGate.mayCommandRunningProxy(
                            javaInitialized = OnionMasq.isInitialized(),
                            nativeRunning = OnionMasq.isRunning(),
                        )
                    ) {
                        Timber.w("NEWNYM skipped — onionmasq not running")
                        return@CircuitActionButton
                    }
                    // Must go through TunnelForegroundService so SOCKS IsolationTokens
                    // (`dnscrypt-nN` / `u{uid}-nN`) rotate with refreshCircuits().
                    // startForegroundService (not startService): legal from any
                    // app state on API 26+; failures are logged, not crashed.
                    runCatching {
                        context.startForegroundService(
                            Intent(context, TunnelForegroundService::class.java)
                                .setAction(TunnelForegroundService.ACTION_NEWNYM),
                        )
                    }.onFailure { error ->
                        Timber.w(error, "NEWNYM command start failed")
                    }
                    refreshTick++
                },
                icon = Icons.Filled.SwapHoriz,
            )
            CircuitActionButton(
                label = "Refresh",
                onClick = { refreshTick++ },
                icon = Icons.Filled.Refresh,
                tonal = false,
            )
        },
        empty = rows.isEmpty(),
        emptyHint = "No live circuits yet. Start the VPN (Arti + onionmasq) and open an app.",
    ) {
        items(rows, key = { it.uid }) { row ->
            val appIcon = remember(row.uid) {
                row.uid.takeIf { it >= 0 }?.let { appUidResolver.iconDrawable(it) }
            }
            AppCircuitCard(
                title = row.label,
                subtitle = "uid=${row.uid}",
                pathText = formatCountryHopPath(row.hops).ifBlank { "(no hops yet)" },
                metaText = "open=${row.openConnections} · " +
                    "↓${formatByteCount(row.bytesIn)} ↑${formatByteCount(row.bytesOut)}",
                appIcon = appIcon,
                appContentDescription = row.label,
                primaryLabel = "New circuit for app",
                onPrimary = {
                    if (!OnionmasqNativeGate.mayCommandRunningProxy(
                            javaInitialized = OnionMasq.isInitialized(),
                            nativeRunning = OnionMasq.isRunning(),
                        )
                    ) {
                        Timber.w("refreshCircuitsForApp skipped — not running")
                        return@AppCircuitCard
                    }
                    // Audit circuit L2: native call runs on IO, per-UID
                    // debounced (~10.5s). Country codes are cleared only
                    // when the debounced dispatch actually invoked the
                    // native refresh (inside the callback, after it
                    // returns) — a debounced click is a silent no-op and
                    // must not blank the displayed hops.
                    val dispatched = OnionmasqAppCircuitDebouncer.tryDispatch(row.uid) {
                        OnionMasq.refreshCircuitsForApp(row.uid.toLong())
                        OnionVpnService.circuitRepository.removeCountryCodes(row.uid)
                    }
                    if (!dispatched) {
                        Timber.w("refreshCircuitsForApp debounced — uid=%d", row.uid)
                    }
                },
            )
        }
    }
}

/** Prefer [OnionmasqCircuitsScreen] — thin alias for older call sites. */
@Composable
fun OnionmasqCircuitsPanel(
    appUidResolver: AppUidResolver,
    onBack: () -> Unit = {},
) {
    OnionmasqCircuitsScreen(
        appUidResolver = appUidResolver,
        onBack = onBack,
    )
}

private data class AppCircuitRow(
    val uid: Int,
    val label: String,
    val hops: List<String>,
    val bytesIn: Long,
    val bytesOut: Long,
    val openConnections: Int,
)

private fun collectOnionmasqRows(appUidResolver: AppUidResolver): List<AppCircuitRow> {
    val repo = OnionVpnService.circuitRepository
    val proxyReady = OnionmasqNativeGate.mayCommandRunningProxy(
        javaInitialized = OnionMasq.isInitialized(),
        nativeRunning = OnionMasq.isRunning(),
    )
    return repo.knownAppUids().sorted().map { uid ->
        val hops = repo.countryCodesForAppUid(uid)
        val identity = appUidResolver.resolve(uid)
        val open = repo.openConnectionsForAppUid(uid).size
        val rx = if (proxyReady) {
            runCatching { OnionMasq.getBytesReceivedForApp(uid.toLong()) }.getOrDefault(0L)
        } else {
            0L
        }
        val tx = if (proxyReady) {
            runCatching { OnionMasq.getBytesSentForApp(uid.toLong()) }.getOrDefault(0L)
        } else {
            0L
        }
        AppCircuitRow(
            uid = uid,
            label = identity.label,
            hops = hops,
            bytesIn = rx,
            bytesOut = tx,
            openConnections = open,
        )
    }
}
