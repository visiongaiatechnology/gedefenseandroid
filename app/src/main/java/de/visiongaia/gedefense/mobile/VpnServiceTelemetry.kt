package de.visiongaia.gedefense.mobile

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.PowerManager
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/** Physical-network/power observation, underlay handover and behaviour checkpoints. */

/**
 * Cadence of the periodic local Witness checkpoint.
 *
 * The behavior lane already runs every [GeDefenseVpnService.BEHAVIOR_CHECKPOINT_INTERVAL_MS]
 * (5 minutes). Verifying the authenticated Evidence tail is deliberately not a 5-minute operation,
 * so the Witness refresh is due only on every [BEHAVIOR_CHECKPOINTS_PER_REFRESH]-th behavior cycle
 * (30 minutes). The counter is process-local and is not reset when the tunnel restarts, so a
 * reconnect cannot force an immediate second tail verification.
 */
internal object WitnessRefreshCadence {
    const val BEHAVIOR_CHECKPOINTS_PER_REFRESH = 6L

    /** True only for the 6th, 12th, 18th, ... behavior checkpoint of this process. */
    fun isRefreshDue(cycle: Long): Boolean =
        cycle > 0L && cycle % BEHAVIOR_CHECKPOINTS_PER_REFRESH == 0L
}

private val behaviorWitnessCycle = AtomicLong(0L)
private val behaviorWitnessRefreshInFlight = AtomicBoolean(false)

internal fun GeDefenseVpnService.registerPowerStateObserverImpl() {
    val filter = IntentFilter().apply {
        addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
        addAction(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED)
        addAction(Intent.ACTION_SCREEN_ON)
        addAction(Intent.ACTION_SCREEN_OFF)
    }
    try {
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(powerStateReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        else @Suppress("DEPRECATION") registerReceiver(powerStateReceiver, filter)
    } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
}

internal fun GeDefenseVpnService.isTransportPowerConstrainedImpl(): Boolean =
    powerManager.isDeviceIdleMode || powerManager.isPowerSaveMode || !powerManager.isInteractive

internal fun GeDefenseVpnService.updateTransportPowerStateImpl(force: Boolean = false) {
    val constrained = isTransportPowerConstrained()
    if (!constrained) runtime.maybeAutoSyncThreatFeeds()
    if (!force && lastPowerConstrained == constrained) return
    lastPowerConstrained = constrained
    runtime.state.setTransportPowerConstrained(constrained)
    NativeGaiaNet.setPowerConstrained(constrained)
}

internal fun GeDefenseVpnService.registerPhysicalNetworkObserverImpl() {
    val request = NetworkRequest.Builder()
        .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        .build()
    try { connectivity.registerNetworkCallback(request, physicalNetworkCallback) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
}

internal fun GeDefenseVpnService.updatePhysicalNetworkImpl(network: Network, provided: NetworkCapabilities? = null) {
    val caps = provided ?: connectivity.getNetworkCapabilities(network) ?: return
    if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return
    synchronized(networkLock) {
        if (physicalNetworks.size >= GeDefenseVpnService.MAX_PHYSICAL_NETWORKS && network !in physicalNetworks) {
            physicalNetworks.entries.firstOrNull()?.let { physicalNetworks.remove(it.key) }
        }
        physicalNetworks[network] = caps
    }
    applyPhysicalNetworks()
}

internal fun GeDefenseVpnService.applyPhysicalNetworksImpl() {
    val snapshot = synchronized(networkLock) { physicalNetworks.toMap() }
    val internet = snapshot.entries.asSequence()
        .filter { (_, caps) -> caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) }
        .sortedByDescending { (_, caps) -> physicalNetworkScore(caps) }
        .map { it.key }.take(GeDefenseVpnService.MAX_PHYSICAL_NETWORKS).toList()
    val previousUnderlying = underlyingNetworks.getAndSet(internet)
    val preferredUnderlay = internet.firstOrNull()
    if (previousUnderlying != internet) {
        // Both calls may cross Binder or rebind many sockets. NetworkCallback delivery is not a
        // transport-mutation lane, so coalesce unchanged capability callbacks and serialize the
        // actual platform/network work with every other VPN control mutation.
        submitControl {
            if (underlyingNetworks.get() != internet) return@submitControl
            try { applyUnderlyingNetworks(internet.takeIf { it.isNotEmpty() }?.toTypedArray()) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
            portSentinel.rebind(preferredUnderlay)
        }
    }

    // Direct GaiaNet sockets follow Android's default route and need no helper rebuild here.
    // WireGuard sockets are bound to one exact physical Network, so a preferred-underlay change
    // requires a controlled replacement. Crucially, loss of all underlays does NOT tear down the
    // current TUN anchor: traffic remains captured/fail-closed until a usable underlay returns.
    val fingerprint = preferredUnderlay?.toString().orEmpty()
    if (fingerprint != underlyingFingerprint) {
        underlyingFingerprint = fingerprint
        val generation = handoverGeneration.incrementAndGet()
        if (running.get() && runtime.state.protectionMode() == ProtectionMode.FULL_FLOW_BETA &&
            runtime.state.wireGuardEgressMode() != WireGuardEgressMode.DIRECT) {
            if (preferredUnderlay == null) {
                submitControl {
                    if (generation != handoverGeneration.get() || !running.get() ||
                        runtime.state.protectionMode() != ProtectionMode.FULL_FLOW_BETA ||
                        runtime.state.wireGuardEgressMode() == WireGuardEgressMode.DIRECT) return@submitControl
                    invalidateRecovery(resetAttempts = false)
                    completeSelfTest(false)
                    runtime.state.setVpnStatus("RECOVERING", "wireguard_underlay_unavailable")
                    runtime.notifyStateChanged()
                    updateNotification()
                    appendEvidence("vpn.handover", "warning", "local", "wireguard underlay unavailable; preserving fail-closed tunnel anchor")
                }
            } else {
                scheduleControl(GeDefenseVpnService.HANDOVER_DEBOUNCE_MS) {
                    if (generation != handoverGeneration.get() || !running.get() ||
                        runtime.state.protectionMode() != ProtectionMode.FULL_FLOW_BETA ||
                        runtime.state.wireGuardEgressMode() == WireGuardEgressMode.DIRECT) return@scheduleControl
                    // A recovery may already have rebuilt WireGuard on exactly this underlay
                    // after the callback scheduled us. Skip that redundant second rebuild, but
                    // only if the successful transport captured this callback generation (or a
                    // newer one). A later network event therefore can never be hidden by an
                    // older recovery finishing concurrently.
                    if (nativeSession?.isProcessAlive() == true &&
                        activeWireGuardUnderlay.get() == preferredUnderlay &&
                        activeWireGuardUnderlayGeneration.get() >= generation) return@scheduleControl
                    appendEvidence("vpn.handover", "info", "local", "wireguard underlay changed; replacing full-flow transport")
                    refreshTunnel()
                }
            }
        }
    }
}

internal fun GeDefenseVpnService.physicalNetworkScoreImpl(caps: NetworkCapabilities): Int =
    (if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) 100 else 0) +
        (if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) 30 else 0) +
        (if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) 20 else 0) +
        (if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) 10 else 0)

internal fun GeDefenseVpnService.preferredPhysicalNetworkImpl(): Network? {
    underlyingNetworks.get().firstOrNull()?.let { return it }
    val active = try { connectivity.activeNetwork } catch (_: RuntimeException) { null } ?: return null
    val caps = try { connectivity.getNetworkCapabilities(active) } catch (_: RuntimeException) { null } ?: return null
    return active.takeIf {
        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
    }
}

internal fun GeDefenseVpnService.commitBehaviorSessionImpl() {
    if (runtime.state.protectionMode() != ProtectionMode.FULL_FLOW_BETA) return
    try { runtime.behavior.commitSession(runtime.fullFlowAnalytics.snapshot()) } catch (error: Throwable) { runtime.recordXdrFailure("behavior_commit", error) }
}

internal fun GeDefenseVpnService.invalidateBehaviorCheckpointImpl() {
    behaviorCheckpointGeneration.incrementAndGet()
    behaviorCheckpointScheduled.set(false)
}

internal fun GeDefenseVpnService.armBehaviorCheckpointImpl() {
    if (!runtimeReady.get() || !running.get() ||
        runtime.state.protectionMode() != ProtectionMode.FULL_FLOW_BETA) return
    if (!behaviorCheckpointScheduled.compareAndSet(false, true)) return
    val generation = behaviorCheckpointGeneration.get()
    val scheduled = scheduleControl(GeDefenseVpnService.BEHAVIOR_CHECKPOINT_INTERVAL_MS) {
        runBehaviorCheckpoint(generation)
    }
    if (!scheduled) behaviorCheckpointScheduled.set(false)
}

internal fun GeDefenseVpnService.runBehaviorCheckpointImpl(generation: Long) {
    if (generation != behaviorCheckpointGeneration.get()) return
    behaviorCheckpointScheduled.set(false)
    if (!running.get() || runtime.state.protectionMode() != ProtectionMode.FULL_FLOW_BETA) return
    try {
        val snapshot = runtime.fullFlowAnalytics.snapshot()
        runtime.behavior.commitPeriodicCheckpoint(snapshot)
        val displayOff = !powerManager.isInteractive
        styxBeaconDetector.observe(snapshot, displayOff, snapshot.updatedAtMillis)
            .forEach {
                runtime.xdr.recordStyxFinding(it)
                runtime.sbcFusion.ingest(
                    de.visiongaia.gedefense.mobile.core.SbcSignal(
                        family = de.visiongaia.gedefense.mobile.core.SbcFamily.C2,
                        entity = it.packageName,
                        confidence = it.confidence,
                        atMillis = it.observedAtMillis,
                        detail = it.ruleId,
                    ),
                )
            }
    } catch (error: Throwable) {
        runtime.recordXdrFailure("behavior_periodic_checkpoint", error)
    }
    maybeRefreshWitnessPeriodic()
    armBehaviorCheckpoint()
}

/**
 * Advances the process-local behavior cycle and, every sixth cycle, schedules one bounded Witness
 * refresh. Never throws and never blocks the control lane: the refresh runs on the AppRuntime worker
 * pool because it decrypts the active Evidence segment and commits a SharedPreferences status
 * synchronously.
 */
internal fun GeDefenseVpnService.maybeRefreshWitnessPeriodic() {
    val cycle = behaviorWitnessCycle.incrementAndGet()
    if (!WitnessRefreshCadence.isRefreshDue(cycle)) return
    if (!behaviorWitnessRefreshInFlight.compareAndSet(false, true)) return
    dispatchWitnessRefresh()
}

/**
 * Submits exactly one Witness refresh to the bounded AppRuntime worker pool.
 *
 * The refresh result is observed through [TitanWitnessRuntimeStatus]; failures stay fail-soft because
 * [AppRuntime.refreshWitness] already routes Evidence-append failures through the Evidence failure
 * path and logs everything else through [RuntimeFailureLog]. A rejected worker submission is
 * logged and not retried inline; the next cadence tick (30 minutes) is the only retry.
 */
private fun GeDefenseVpnService.dispatchWitnessRefresh() {
    val accepted = try {
        runtime.submitWorker("witness-periodic") {
            try {
                val refresh = try {
                    runtime.refreshWitness()
                } catch (error: Throwable) {
                    RuntimeFailureLog.nonCritical("witness-periodic", error)
                    TitanWitnessRuntimeStatus.recordFailure(
                        TitanWitnessCoordinator.FAILURE_CHECKPOINT,
                        System.currentTimeMillis(),
                    )
                    return@submitWorker
                }
                TitanWitnessRuntimeStatus.record(refresh, System.currentTimeMillis())
            } finally {
                behaviorWitnessRefreshInFlight.set(false)
            }
        }
    } catch (error: Throwable) {
        RuntimeFailureLog.nonCritical("witness-periodic", error)
        false
    }
    if (!accepted) {
        behaviorWitnessRefreshInFlight.set(false)
        RuntimeFailureLog.nonCritical(
            "witness-periodic",
            IllegalStateException("witness_refresh_worker_rejected"),
        )
    }
}
