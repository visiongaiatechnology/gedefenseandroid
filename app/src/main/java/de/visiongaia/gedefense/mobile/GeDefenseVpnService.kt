package de.visiongaia.gedefense.mobile

import android.app.Notification
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import de.visiongaia.gedefense.mobile.core.FlowTable
import de.visiongaia.gedefense.mobile.core.ThreatIndex
import java.io.IOException
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class GeDefenseVpnService : VpnService() {
    internal val running = AtomicBoolean(false)
    internal val startupPending = AtomicBoolean(false)
    internal val startupGeneration = AtomicLong(0L)
    internal val recoveryAttempts = AtomicInteger(0)
    internal val recoveryGeneration = AtomicLong(0L)
    internal val recoveryPending = AtomicBoolean(false)
    internal val fullFlowSessionGeneration = AtomicLong(0L)
    internal val selfTestPending = AtomicBoolean(false)
    internal val selfTestStartedElapsed = AtomicLong(0L)
    internal val tunnel = AtomicReference<ParcelFileDescriptor?>(null)
    internal val serviceDestroyed = AtomicBoolean(false)
    internal val runtimeReady = AtomicBoolean(false)
    internal val handoverGeneration = AtomicLong(0L)
    internal val strictInvariantGeneration = AtomicLong(0L)
    internal val strictWatchdogScheduled = AtomicBoolean(false)
    internal val behaviorCheckpointScheduled = AtomicBoolean(false)
    internal val behaviorCheckpointGeneration = AtomicLong(0L)
    internal val styxBeaconDetector = StyxBeaconDetector()
    internal val control = BoundedSerialScheduler("gedefense-control", CONTROL_QUEUE_CAPACITY)
    internal val reader = BoundedExecutors.direct("gedefense-tun")
    internal val flows = FlowTable(8192, 5 * 60_000L)
    internal val dedupe = EventDedupe()
    internal lateinit var owners: ConnectionOwnerResolver
    internal lateinit var runtime: AppRuntime
    @Volatile internal var nativeSession: NativeGaiaNet.Session? = null
    @Volatile internal var fullFlowReader: FullFlowTelemetryReader? = null
    @Volatile internal var fullFlowStartFailure = "full_flow_start_failed"
    @Volatile internal var selectiveStartFailure = "selective_start_failed"
    internal val lastEvidenceWriteFailure = AtomicReference("evidence_write_failure")
    internal lateinit var connectivity: ConnectivityManager
    internal lateinit var powerManager: PowerManager
    internal lateinit var portSentinel: PortSentinel
    internal val networkLock = Any()
    internal val physicalNetworks = linkedMapOf<Network, NetworkCapabilities>()
    internal val underlyingNetworks = AtomicReference<List<Network>>(emptyList())
    internal val activeWireGuardUnderlay = AtomicReference<Network?>(null)
    internal val activeWireGuardUnderlayGeneration = AtomicLong(-1L)
    internal var underlyingFingerprint = ""
    @Volatile internal var lastPowerConstrained: Boolean? = null
    internal val notificationPulsePolicy = NotificationPulsePolicy(NOTIFICATION_PULSE_INTERVAL_MS)
    internal val notificationPulseInFlight = AtomicBoolean(false)
    @Volatile internal var lastAlertProbeElapsed = 0L
    @Volatile internal var lastAlertProbeValue = false
    internal val physicalNetworkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            // getNetworkCapabilities() is a Binder call. The richer capabilities callback normally
            // follows immediately, but if we need the onAvailable fallback, resolve it on the VPN
            // control lane rather than blocking ConnectivityManager's callback thread.
            submitControl { updatePhysicalNetwork(network) }
        }
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) { updatePhysicalNetwork(network, caps) }
        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            submitControl {
                if (runtimeReady.get()) {
                    val preferred = preferredPhysicalNetwork()
                    if (preferred == network) portSentinel.rebind(network)
                }
            }
        }
        override fun onLost(network: Network) {
            synchronized(networkLock) { physicalNetworks.remove(network) }
            applyPhysicalNetworks()
        }
    }
    internal val powerStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            updateTransportPowerState()
        }
    }

    override fun onCreate() {
        super.onCreate()
        connectivity = getSystemService(ConnectivityManager::class.java)
        powerManager = getSystemService(PowerManager::class.java)
        createChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        if (action == null || action == ACTION_START) {
            startForeground(NOTIFICATION_ID, notification(getString(R.string.vpn_starting)))
        }
        if (!submitControl {
            if (!ensureRuntimeReady()) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf(startId)
                return@submitControl
            }
            handleReadyCommand(action, startId)
        }) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf(startId)
            return START_NOT_STICKY
        }
        return when (action) {
            null, ACTION_START, ACTION_RESILIENCE_PROBE -> START_STICKY
            else -> START_NOT_STICKY
        }
    }

    internal fun ensureRuntimeReady(): Boolean = ensureRuntimeReadyImpl()

    internal fun handleReadyCommand(action: String?, startId: Int): Int = handleReadyCommandImpl(action, startId)

    internal fun submitControl(block: () -> Unit): Boolean = submitControlImpl(block)

    internal fun scheduleControl(delayMillis: Long, block: () -> Unit): Boolean = scheduleControlImpl(delayMillis, block)

    internal fun submitReader(block: () -> Unit): Boolean = submitReaderImpl(block)

    internal fun beginProtectionStart() = beginProtectionStartImpl()

    internal fun cancelPendingStart() = cancelPendingStartImpl()

    internal fun startProtection() = startProtectionImpl()

    internal fun platformLockdownEnabled(): Boolean =
        try { isLockdownEnabled } catch (_: RuntimeException) { false }

    internal fun recordPlatformVpnPolicy() {
        val alwaysOn = try { isAlwaysOn } catch (_: RuntimeException) { false }
        val lockdown = platformLockdownEnabled()
        runtime.state.recordPlatformVpnPolicy(alwaysOn, lockdown)
        if (alwaysOn) runtime.state.setResilienceDesired(true)
    }

    internal fun readinessFailure(index: ThreatIndex, mode: ProtectionMode): Pair<String, String>? = readinessFailureImpl(index, mode)

    internal fun refuseStart(status: String, reason: String) = refuseStartImpl(status, reason)

    internal fun integrityFailureReason(): String = integrityFailureReasonImpl()

    internal fun failClosedFromStartup(reason: String) = failClosedFromStartupImpl(reason)

    internal fun baseBuilder(
        mtu: Int,
        wireGuardAddresses: List<WireGuardInterfaceAddress>? = null,
        preferredUnderlay: Network? = null,
    ): Builder {
        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(mtu)
            .setBlocking(true)
            .setMetered(false)
            .setConfigureIntent(PendingIntent.getActivity(
                this, 0, Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            ))
        if (wireGuardAddresses == null) {
            builder.addAddress("10.253.0.2", 32)
            builder.addAddress("fd7a:4744::2", 128)
        } else {
            require(wireGuardAddresses.isNotEmpty())
            wireGuardAddresses.forEach { builder.addAddress(it.address, it.prefixLength) }
        }
        val physical = underlyingNetworks.get().ifEmpty { listOfNotNull(preferredUnderlay) }
        if (physical.isNotEmpty()) try { builder.setUnderlyingNetworks(physical.toTypedArray()) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
        return builder
    }

    internal fun registerPowerStateObserver() = registerPowerStateObserverImpl()

    internal fun isTransportPowerConstrained(): Boolean = isTransportPowerConstrainedImpl()

    internal fun updateTransportPowerState(force: Boolean = false) = updateTransportPowerStateImpl(force)

    internal fun registerPhysicalNetworkObserver() = registerPhysicalNetworkObserverImpl()

    internal fun updatePhysicalNetwork(network: Network, provided: NetworkCapabilities? = null) = updatePhysicalNetworkImpl(network, provided)

    internal fun applyPhysicalNetworks() = applyPhysicalNetworksImpl()

    internal fun physicalNetworkScore(caps: NetworkCapabilities): Int = physicalNetworkScoreImpl(caps)

    internal fun preferredPhysicalNetwork(): Network? = preferredPhysicalNetworkImpl()

    internal fun protectWireGuardSocket(descriptor: java.io.FileDescriptor, underlay: Network): Boolean = try {
        BoundedAndroidCall.call(WIREGUARD_SOCKET_PROTECT_TIMEOUT_MS) {
            ParcelFileDescriptor.dup(descriptor).use { duplicate ->
                // Pin first, then mark the same kernel socket as VPN-exempt. If either platform
                // operation blocks or fails, GaiaNet rejects startup before the bind is released.
                underlay.bindSocket(duplicate.fileDescriptor)
                protect(duplicate.fd)
            }
        }
    } catch (_: IOException) {
        false
    } catch (_: SecurityException) {
        false
    } catch (_: PlatformCallUnavailableException) {
        false
    } catch (_: RuntimeException) {
        false
    }

    internal fun configureSelfBypass(builder: Builder): Boolean = configureSelfBypassImpl(builder)


    internal fun configureLockdownBypass(builder: Builder): Boolean = configureLockdownBypassImpl(builder)

    internal fun installLockdown(): Boolean = installLockdownImpl()

    internal fun installSelective(index: ThreatIndex): Boolean = installSelectiveImpl(index)

    internal fun installFullFlow(index: ThreatIndex): Boolean = installFullFlowImpl(index)

    internal fun ensureWireGuardFailClosedAnchor(reason: String): Boolean = ensureWireGuardFailClosedAnchorImpl(reason)

    internal fun hasFullFlowContinuity(): Boolean = hasFullFlowContinuityImpl()


    internal fun runRecoverySelfTest() = runRecoverySelfTestImpl()

    internal fun handleFullFlowFailure(reason: String) = handleFullFlowFailureImpl(reason)

    internal fun completeSelfTest(success: Boolean) = completeSelfTestImpl(success)

    internal fun invalidateRecovery(resetAttempts: Boolean) = invalidateRecoveryImpl(resetAttempts)

    internal fun armStrictInvariantWatchdog() = armStrictInvariantWatchdogImpl()

    internal fun scheduleStrictInvariantCheck(generation: Long) = scheduleStrictInvariantCheckImpl(generation)

    internal fun retainStrictFailClosedOnLockdownLoss(reason: String): Boolean = retainStrictFailClosedOnLockdownLossImpl(reason)

    internal fun readLockdownLoop(descriptor: ParcelFileDescriptor) = readLockdownLoopImpl(descriptor)

    internal fun readSelectiveLoop(descriptor: ParcelFileDescriptor, policyIndex: ThreatIndex) = readSelectiveLoopImpl(descriptor, policyIndex)

    internal fun refreshTunnel() = refreshTunnelImpl()

    internal fun reevaluateEvidenceAsync(startId: Int) = reevaluateEvidenceAsyncImpl(startId)

    internal fun commitBehaviorSession() = commitBehaviorSessionImpl()

    internal fun invalidateBehaviorCheckpoint() = invalidateBehaviorCheckpointImpl()

    internal fun armBehaviorCheckpoint() = armBehaviorCheckpointImpl()

    internal fun runBehaviorCheckpoint(generation: Long) = runBehaviorCheckpointImpl(generation)

    internal fun requestEvidenceDegrade(reason: String) = requestEvidenceDegradeImpl(reason)

    internal fun handleTunFailure(status: String, reason: String) = handleTunFailureImpl(status, reason)

    internal fun degradeEvidenceAndStop(reason: String) = degradeEvidenceAndStopImpl(reason)

    internal fun stopProtection(finalStatus: String, reason: String) = stopProtectionImpl(finalStatus, reason)

    internal fun closeTransports() = closeTransportsImpl()

    internal fun tearDownFullFlow() = tearDownFullFlowImpl()

    internal fun appendEvidence(type: String, severity: String, subject: String, detail: String): Boolean = appendEvidenceImpl(type, severity, subject, detail)

    override fun onRevoke() {
        if (runtimeReady.get()) {
            runtime.state.recordPlatformVpnPolicy(alwaysOn = false, lockdown = false)
            cancelPendingStart()
            submitControl { stopProtection("OFF", "system_revoke") }
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        serviceDestroyed.set(true)
        invalidateBehaviorCheckpoint()
        strictInvariantGeneration.incrementAndGet()
        strictWatchdogScheduled.set(false)
        val hadRuntime = runtimeReady.get()
        val behaviorWasRunning = hadRuntime && running.get()
        if (hadRuntime) {
            cancelPendingStart()
            invalidateRecovery(resetAttempts = true)
            handoverGeneration.incrementAndGet()
            running.set(false)
        }

        // Close only the local TUN descriptor synchronously so blocked readers wake immediately.
        // Process waits, Binder cleanup and authenticated persistence are never executed on Android's
        // main Service lifecycle thread.
        val descriptor = tunnel.getAndSet(null)
        try { descriptor?.close() } catch (error: IOException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
        control.shutdownNow()
        reader.shutdownNow()

        if (hadRuntime) {
            try {
                DESTROY_CLEANUP_EXECUTOR.execute { destroyCleanup(behaviorWasRunning) }
            } catch (_: RejectedExecutionException) {
                // The TUN descriptor is already closed and Android owns the remaining process
                // resources. Never fall back to blocking cleanup on the lifecycle thread.
            }
        }
        super.onDestroy()
    }

    internal fun destroyCleanup(commitBehavior: Boolean) = destroyCleanupImpl(commitBehavior)
    override fun onBind(intent: Intent?): IBinder? = super.onBind(intent)

    internal fun createChannel() = createChannelImpl()

    internal fun notification(text: String): Notification = notificationImpl(text)

    internal fun isNotificationAlertActive(): Boolean = isNotificationAlertActiveImpl()

    internal fun updateNotification() = updateNotificationImpl()

    internal fun currentActiveFlows(): Int = currentActiveFlowsImpl()

    internal fun currentAlertState(now: Long): Boolean = currentAlertStateImpl(now)

    internal fun maybePulseNotification(activeFlows: Int = currentActiveFlows()) = maybePulseNotificationImpl(activeFlows)

    internal fun applyUnderlyingNetworks(networks: Array<Network>?) {
        setUnderlyingNetworks(networks)
    }

    companion object {
        const val ACTION_START = "de.visiongaia.gedefense.mobile.START"
        const val ACTION_STOP = "de.visiongaia.gedefense.mobile.STOP"
        const val ACTION_REFRESH = "de.visiongaia.gedefense.mobile.REFRESH"
        const val ACTION_REEVALUATE = "de.visiongaia.gedefense.mobile.REEVALUATE"
        const val ACTION_INTEGRITY_FAILURE = "de.visiongaia.gedefense.mobile.INTEGRITY_FAILURE"
        const val ACTION_RESILIENCE_PROBE = "de.visiongaia.gedefense.mobile.RESILIENCE_PROBE"
        const val ACTION_RECOVERY_SELF_TEST = "de.visiongaia.gedefense.mobile.RECOVERY_SELF_TEST"
        internal const val CHANNEL_ID = "gedefense_protection"
        internal const val NOTIFICATION_ID = 4701
        private const val NOTIFICATION_PULSE_INTERVAL_MS = 8_000L
        internal const val ALERT_PROBE_INTERVAL_MS = 1_000L
        internal const val RUNTIME_INITIALIZATION_TIMEOUT_MS = 15_000L
        internal const val VPN_DISCLOSURE_BOOTSTRAP_TIMEOUT_MS = 10_000L
        internal const val MODE_STORE_BOOTSTRAP_TIMEOUT_MS = 10_000L
        internal const val PROTECTION_CONFIGURATION_FREEZE_TIMEOUT_MS = 2_000L
        private const val CONTROL_QUEUE_CAPACITY = 32
        internal const val SELECTIVE_MTU = 1500
        internal const val SELECTIVE_PLATFORM_ROUTE_BUDGET = 1_024
        internal const val FULL_FLOW_MTU = 1280
        private const val WIREGUARD_SOCKET_PROTECT_TIMEOUT_MS = 2_000L
        internal const val MAX_PACKET_BYTES = 65_535
        internal const val MAX_PHYSICAL_NETWORKS = 4
        internal const val HANDOVER_DEBOUNCE_MS = 2_000L
        internal const val BEHAVIOR_CHECKPOINT_INTERVAL_MS = 5L * 60L * 1000L
        internal const val STRICT_KILL_SWITCH_WATCHDOG_MS = 5_000L
        internal const val SECURITY_BOOTSTRAP_TIMEOUT_MS = 30_000L
        internal const val EVIDENCE_DEGRADE_DURABILITY_TIMEOUT_MS = 3_000L
        internal const val MAX_FULL_FLOW_RECOVERY_ATTEMPTS = 3
        internal val FULL_FLOW_RECOVERY_DELAYS_MS = longArrayOf(500L, 1_500L, 4_000L)
        private val DESTROY_CLEANUP_EXECUTOR = BoundedExecutors.fixed(
            name = "gedefense-destroy-cleanup",
            threads = 1,
            queueCapacity = 2,
        )
    }
}
