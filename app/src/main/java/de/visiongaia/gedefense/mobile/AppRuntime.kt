package de.visiongaia.gedefense.mobile

import android.app.Application
import android.content.Context
import android.util.Log
import de.visiongaia.gedefense.mobile.core.EvidenceLedger
import de.visiongaia.gedefense.mobile.core.EvidenceStore
import de.visiongaia.gedefense.mobile.core.LedgerHealth
import de.visiongaia.gedefense.mobile.core.ThreatIndex
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class AppRuntime private constructor(internal val application: Application) {
    val state = RuntimeState(application)
    internal val workerPool = ThreadPoolExecutor(
        WORKER_THREADS,
        WORKER_THREADS,
        0L,
        TimeUnit.MILLISECONDS,
        ArrayBlockingQueue(WORKER_QUEUE_CAPACITY),
        { runnable -> Thread(runnable, "gedefense-worker").apply { isDaemon = true } },
        ThreadPoolExecutor.AbortPolicy(),
    )
    internal val criticalBootstrapPool = ThreadPoolExecutor(
        CRITICAL_BOOTSTRAP_STAGES,
        CRITICAL_BOOTSTRAP_STAGES,
        0L,
        TimeUnit.MILLISECONDS,
        ArrayBlockingQueue(CRITICAL_BOOTSTRAP_STAGES),
        { runnable -> Thread(runnable, "gedefense-critical-bootstrap").apply { isDaemon = true } },
        ThreadPoolExecutor.AbortPolicy(),
    )
    internal val criticalBootstrapWatchers = ThreadPoolExecutor(
        CRITICAL_BOOTSTRAP_STAGES,
        CRITICAL_BOOTSTRAP_STAGES,
        0L,
        TimeUnit.MILLISECONDS,
        ArrayBlockingQueue(CRITICAL_BOOTSTRAP_STAGES),
        { runnable -> Thread(runnable, "gedefense-critical-watchdog").apply { isDaemon = true } },
        ThreadPoolExecutor.AbortPolicy(),
    )
    val threatIndex = AtomicReference(ThreatIndex.empty())
    val feedHealth = AtomicReference<List<FeedHealthStatus>>(emptyList())
    // Optional app-internal IOC index (empty until a license-clear asset is shipped) and its
    // diagnostic status; swapped into StorageMalwareScanner by the bootstrap enrichment.
    internal val threatIocIndex = AtomicReference(ThreatIocIndex.empty())
    internal val threatIocIndexStatus = AtomicReference(ThreatIocIndexStatus.absent())
    // S09 feed-policy acceptance baseline: last published generation + last guard audit. Guarded
    // publication lives in AppRuntimeSecurityPosture.auditFeedPolicyPublication().
    internal val feedPolicyLock = Any()
    internal val lastAcceptedFeedPolicy = AtomicReference<FeedPolicyState?>(null)
    internal val lastFeedPolicyAudit = AtomicReference<FeedPolicyAudit?>(null)
    internal val initialSetupFeedSync = AtomicReference(InitialSetupFeedSyncState())
    internal val initialSetupFeedSyncRunning = AtomicBoolean(false)
    val metrics = ProtectionMetrics()
    internal val evidenceRuntime = RuntimeEvidenceStore()
    val evidence: EvidenceStore = evidenceRuntime
    // The runtime publishes only EvidenceStore; the concrete ledger is captured once in the existing
    // evidence bootstrap callback so the witness coordinator can read an authenticated tail.
    @Volatile internal var witnessLedger: EvidenceLedger? = null
    val witness by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        TitanWitnessCoordinator.create(
            context = application,
            evidence = evidence,
            tailSource = { limit -> witnessLedger?.tailEvents(limit).orEmpty() },
        )
    }
    val feeds = ThreatIntelRepository(
        application,
        threatIndex,
    ) { StableSecurityKeys.hmacOrNull("threat-intel") }
    val integrityGuardian = IntegrityGuardian(
        application,
    ) { StableSecurityKeys.hmacOrNull("integrity-baseline") }
    val geoCountry by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        GeoCountryRepository(application) { StableSecurityKeys.hmacOrNull("geo-country") }
    }
    val asnEvidence by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        AsnEvidenceRepository(application) { StableSecurityKeys.hmacOrNull("asn-evidence") }
    }
    val fullFlowAnalytics by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { FullFlowAnalytics() }
    val dnsTunnelDetector by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { DnsTunnelDetector() }
    val sbcFusion by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { de.visiongaia.gedefense.mobile.core.SbcFusionEngine() }
    val originLocator by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { LocalOriginLocator(application) }
    val setup by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { DeviceSetupManager(application) }
    val vpnDisclosure by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { VpnDisclosureStore(application) }
    val firewallPolicy by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { FirewallPolicyStore(application) }
    val networkDiscoveryStore by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { NetworkDiscoveryStore(application) }
    val portSentinelStore by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { PortSentinelStore(application) }
    val wireGuard by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { WireGuardProfileStore(application, state) }
    val portSentinelRuntime = AtomicReference(PortSentinelRuntimeState.standby())
    val titan by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { TitanPolicyManager(application) }
    val appApprovals by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { AppApprovalStore(application) }
    val xdr by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        XdrEngine(application, evidence, firewallPolicy, networkDiscoveryStore, portSentinelStore, titan, appApprovals, state)
    }
    val networkDiscoveryScanner by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { NetworkDiscoveryScanner(application, networkDiscoveryStore) }
    val behavior by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { BehaviorEngine(application, xdr) }
    val hardeningScanner by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { DeviceHardeningScanner(application) }
    val malwareAnalysisStore by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { MalwareAnalysisStore(application) }
    val appRiskScanner by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { AppRiskScanner(application, appApprovals) }
    val privacyIntelligence by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { PrivacyIntelligenceRepository(application) }
    val permits by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        de.visiongaia.gedefense.mobile.core.PermitBroker()
    }
    val installGuard by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        InstallGuard(application, appRiskScanner, xdr, permits, sbcFusion)
    }
    val resilienceSupervisor by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { ResilienceSupervisor(this) }
    val storageMalwareScanner by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { StorageMalwareScanner(application) }
    val deviceSecurityScanner by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { DeviceSecurityScanner(integrityGuardian, appRiskScanner, storageMalwareScanner) }
    val trafficUsage by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { TrafficUsageRepository(application) }
    val integritySnapshot = AtomicReference(IntegritySnapshot.pending())
    val appScanSnapshot = AtomicReference(AppScanSnapshot.idle())
    val deviceScanSnapshot = AtomicReference(DeviceScanSnapshot.idle())
    val trafficSnapshot = AtomicReference(TrafficUsageSnapshot.idle())
    val hardeningSnapshot = AtomicReference(HardeningSnapshot.pending())
    val networkDiscoverySnapshot = AtomicReference(NetworkDiscoverySnapshot.idle())
    val threatEnforcementSelfTest = AtomicReference(ThreatEnforcementSelfTestSnapshot.idle())

    internal val listeners = CopyOnWriteArraySet<() -> Unit>()
    internal val bootstrapComplete = CountDownLatch(CRITICAL_BOOTSTRAP_STAGES)
    internal val xdrTrustBootstrap = CountDownLatch(XDR_TRUST_BOOTSTRAP_STAGES)
    internal val nativeGaiaNetBootstrap = CountDownLatch(1)
    internal val vpnDisclosureBootstrap = CountDownLatch(1)
    internal val firewallPolicyBootstrap = CountDownLatch(1)
    internal val portSentinelBootstrap = CountDownLatch(1)
    internal val wireGuardBootstrap = CountDownLatch(1)
    internal val behaviorBootstrap = CountDownLatch(1)
    internal val malwareAnalysisBootstrap = CountDownLatch(1)
    internal val evidenceVerifyRunning = AtomicBoolean(false)
    internal val integrityRunning = AtomicBoolean(false)
    internal val appScanRunning = AtomicBoolean(false)
    internal val analysisRestoreRunning = AtomicBoolean(false)
    internal val analysisRestoreCancel = AtomicBoolean(false)
    internal val deviceScanRunning = AtomicBoolean(false)
    internal val deviceScanCancel = AtomicBoolean(false)
    internal val trafficQueryRunning = AtomicBoolean(false)
    internal val networkDiscoveryRunning = AtomicBoolean(false)
    internal val networkDiscoveryCancel = AtomicBoolean(false)
    internal val threatSelfTestSequence = AtomicInteger(0)

    fun executeBackground(name: String, action: () -> Unit): Boolean = executeBackgroundImpl(name, action)

    fun runThreatEnforcementSelfTest(): Boolean = runThreatEnforcementSelfTestImpl()

    internal fun executeThreatPolicySelfTest(sequence: Int) = executeThreatPolicySelfTestImpl(sequence)

    internal fun completeThreatSelfTest(sequence: Int, target: String?, feeds: List<String>, reason: String) = completeThreatSelfTestImpl(sequence, target, feeds, reason)

    internal fun recordThreatSelfTestImmediateFailure(reason: String) = recordThreatSelfTestImmediateFailureImpl(reason)

    internal fun recordXdrFailure(operation: String, error: Throwable) = recordXdrFailureImpl(operation, error)

    internal fun recordEvidenceFailure(operation: String, error: Throwable) = recordEvidenceFailureImpl(operation, error)

    internal fun requestIntegrityFailClosed(reason: String) = requestIntegrityFailClosedImpl(reason)

    internal fun sanitizeFailureCode(value: String): String = sanitizeFailureCodeImpl(value)

    fun refreshNativeGaiaNetAvailability(): Boolean = refreshNativeGaiaNetAvailabilityImpl()

    @Volatile
    var evidenceHealth: LedgerHealth = LedgerHealth(
        ok = false,
        records = 0L,
        reason = RuntimeEvidenceStore.INITIAL_REASON,
    )
        internal set

    init {
        bootstrapInitImpl()
    }

    internal fun <T> scheduleCriticalBootstrap(
        name: String,
        action: () -> T,
        onSuccess: (T) -> Unit,
        onFailure: (Throwable) -> Unit,
    ) = scheduleCriticalBootstrapImpl(name, action, onSuccess, onFailure)

    internal fun completeCriticalBootstrapStage() = completeCriticalBootstrapStageImpl()

    internal fun launchTrustStoreBootstrap(name: String, completion: CountDownLatch? = null, action: () -> Unit) = launchTrustStoreBootstrapImpl(name, completion, action)

    internal fun launchEnrichment(name: String, completion: CountDownLatch? = null, action: () -> Unit): Boolean = launchEnrichmentImpl(name, completion, action)

    internal fun submitWorker(name: String, action: () -> Unit): Boolean = submitWorkerImpl(name, action)

    internal inline fun bootstrapStep(name: String, action: () -> Unit): Throwable? {
        return try {
            action()
            null
        } catch (error: Throwable) {
            Log.w(RUNTIME_LOG_TAG, "bootstrap_step_failed:" + name.take(48) + ":" + error.javaClass.simpleName.take(48))
            error
        }
    }

    internal fun recordVaultRecoveryJournal() = recordVaultRecoveryJournalImpl()

    fun activatePostSetupInventoryAsync() = activatePostSetupInventoryAsyncImpl()

    internal val evidenceHealthLock = Any()

    fun refreshEvidenceHealth(): LedgerHealth = refreshEvidenceHealthImpl()

    fun noteEvidenceWriteSuccess() = noteEvidenceWriteSuccessImpl()

    fun refreshWitness(): TitanWitnessRefresh = refreshWitnessImpl()

    fun reconcileStaleEvidenceDegrade(): Boolean = reconcileStaleEvidenceDegradeImpl()

    internal fun scheduleEvidenceDegradeReconciliation() = scheduleEvidenceDegradeReconciliationImpl()

    fun verifyEvidenceAsync(after: ((LedgerHealth) -> Unit)? = null) = verifyEvidenceAsyncImpl(after)

    fun verifyIntegrityAsync(after: ((IntegritySnapshot) -> Unit)? = null) = verifyIntegrityAsyncImpl(after)

    internal fun restoreAppAnalysisAsync() = restoreAppAnalysisAsyncImpl()

    internal fun cancelAppAnalysisRestore() = cancelAppAnalysisRestoreImpl()

    fun scanAppsAsync(after: ((AppScanSnapshot) -> Unit)? = null) = scanAppsAsyncImpl(after)


    fun startDeviceScanAsync(after: ((DeviceScanSnapshot) -> Unit)? = null) = startDeviceScanAsyncImpl(after)

    fun approveApp(packageName: String): Boolean = approveAppImpl(packageName)

    fun revokeAppApproval(packageName: String): Boolean = revokeAppApprovalImpl(packageName)

    fun currentAppRiskResult(packageName: String): AppRiskResult? = currentAppRiskResultImpl(packageName)

    fun refreshTitanSnapshotAsync(after: ((TitanSnapshot) -> Unit)? = null) = refreshTitanSnapshotAsyncImpl(after)

    fun setAppApprovalAsync(packageName: String, approved: Boolean, after: (Boolean) -> Unit) = setAppApprovalAsyncImpl(packageName, approved, after)

    internal fun refreshApprovalStates() = refreshApprovalStatesImpl()

    fun cancelDeviceScan() = cancelDeviceScanImpl()

    fun isDeviceScanRunning(): Boolean = isDeviceScanRunningImpl()

    fun refreshTrafficAsync(after: ((TrafficUsageSnapshot) -> Unit)? = null) = refreshTrafficAsyncImpl(after)


    fun startNetworkDiscoveryAsync(after: ((NetworkDiscoverySnapshot) -> Unit)? = null) = startNetworkDiscoveryAsyncImpl(after)

    fun cancelNetworkDiscovery() = cancelNetworkDiscoveryImpl()

    fun isNetworkDiscoveryRunning(): Boolean = isNetworkDiscoveryRunningImpl()

    fun resetNetworkDiscoveryBaselineAsync(after: (Boolean) -> Unit) = resetNetworkDiscoveryBaselineAsyncImpl(after)


    fun portSentinelSnapshot(): PortSentinelSnapshot = portSentinelSnapshotImpl()

    fun onPortSentinelState(state: PortSentinelRuntimeState) = onPortSentinelStateImpl(state)

    fun onPortSentinelHit(hit: PortSentinelHit) = onPortSentinelHitImpl(hit)

    fun setSentinelSourceBlockedAsync(address: String, blocked: Boolean, after: (Boolean) -> Unit) = setSentinelSourceBlockedAsyncImpl(address, blocked, after)

    fun resetSentinelHistoryAsync(after: (Boolean) -> Unit) = resetSentinelHistoryAsyncImpl(after)

    fun resetSentinelStoreAsync(after: (Boolean) -> Unit) = resetSentinelStoreAsyncImpl(after)

    fun scanHardeningAsync(after: ((HardeningSnapshot) -> Unit)? = null) = scanHardeningAsyncImpl(after)

    fun refreshOriginLocationAsync(after: ((OriginLocationSnapshot) -> Unit)? = null) = refreshOriginLocationAsyncImpl(after)

    fun refreshFeedHealth(): FeedPolicyAudit = refreshFeedHealthImpl()

    fun initialSetupFeedSyncState(): InitialSetupFeedSyncState = initialSetupFeedSyncStateImpl()

    fun startInitialSetupFeedSync(): Boolean = startInitialSetupFeedSyncImpl()

    internal val autoFeedSyncRunning = AtomicBoolean(false)
    internal val lastAutoFeedSyncAttemptMillis = java.util.concurrent.atomic.AtomicLong(0L)
    internal val geoRecoveryRunning = AtomicBoolean(false)
    internal val lastGeoRecoveryAttemptMillis = java.util.concurrent.atomic.AtomicLong(0L)

    fun ensureGeoCountryReadyAsync(nowMillis: Long = System.currentTimeMillis()) = ensureGeoCountryReadyAsyncImpl(nowMillis)

    fun maybeAutoSyncThreatFeeds(nowMillis: Long = System.currentTimeMillis()) = maybeAutoSyncThreatFeedsImpl(nowMillis)

    fun addStateListener(listener: () -> Unit) = addStateListenerImpl(listener)

    fun removeStateListener(listener: () -> Unit) = removeStateListenerImpl(listener)

    fun hasStateListeners(): Boolean = hasStateListenersImpl()
    fun securityBootstrapComplete(): Boolean = securityBootstrapCompleteImpl()

    fun awaitSecurityBootstrap(timeoutMillis: Long): Boolean = awaitSecurityBootstrapImpl(timeoutMillis)

    fun awaitVpnDisclosureBootstrap(timeoutMillis: Long): Boolean = awaitVpnDisclosureBootstrapImpl(timeoutMillis)

    fun awaitProtectionStoreBootstrap(mode: ProtectionMode, timeoutMillis: Long): Boolean = awaitProtectionStoreBootstrapImpl(mode, timeoutMillis)

    fun awaitWireGuardBootstrap(timeoutMillis: Long): Boolean = awaitWireGuardBootstrapImpl(timeoutMillis)

    fun awaitXdrTrustBootstrap(timeoutMillis: Long): Boolean = awaitXdrTrustBootstrapImpl(timeoutMillis)

    fun awaitBehaviorBootstrap(timeoutMillis: Long): Boolean = awaitBehaviorBootstrapImpl(timeoutMillis)

    fun awaitMalwareAnalysisBootstrap(timeoutMillis: Long): Boolean = awaitMalwareAnalysisBootstrapImpl(timeoutMillis)

    internal fun awaitLatch(latch: CountDownLatch, timeoutMillis: Long): Boolean = awaitLatchImpl(latch, timeoutMillis)

    fun notifyStateChanged() = notifyStateChangedImpl()

    internal fun safeEvidenceOperation(operation: String, action: () -> LedgerHealth): LedgerHealth = safeEvidenceOperationImpl(operation, action)

    companion object {
        private const val WORKER_THREADS = 4
        private const val WORKER_QUEUE_CAPACITY = 96
        internal const val MAX_SETUP_FEED_ID_LENGTH = 64
        private const val CRITICAL_BOOTSTRAP_STAGES = 3
        internal const val CRITICAL_BOOTSTRAP_STAGE_TIMEOUT_MS = 6_000L
        internal const val XDR_TRUST_BOOTSTRAP_STAGES = 6
        internal const val SECONDARY_TRUST_BOOTSTRAP_TIMEOUT_MS = 30_000L
        internal const val ANALYSIS_RESTORE_TIMEOUT_MS = 8_000L
        internal const val THREAT_SELF_TEST_MAX_FEEDS = 9
        internal const val RUNTIME_BOOTSTRAP_DEADLINE_MS = 12_000L
        internal const val READINESS_QUEUE_CAPACITY = 16
        internal const val DIRECT_GET_TIMEOUT_MS = 15_000L
        internal const val AUTO_FEED_SYNC_INTERVAL_MS = 24L * 60L * 60L * 1000L
        internal const val AUTO_FEED_STALE_RETRY_MS = 6L * 60L * 60L * 1000L
        internal const val AUTO_FEED_ATTEMPT_COOLDOWN_MS = 30L * 60L * 1000L
        internal const val GEO_RETRY_COOLDOWN_MS = 60_000L
        internal const val RUNTIME_LOG_TAG = "GeDefenseRuntime"

        internal fun create(application: Application): AppRuntime = AppRuntime(application)

        fun initializeAsync(context: Context) = AppRuntimeInitialization.initializeAsync(context)

        fun awaitInitialized(context: Context, timeoutMillis: Long): AppRuntime? =
            AppRuntimeInitialization.awaitInitialized(context, timeoutMillis)

        fun initializationFailure(): String? = AppRuntimeInitialization.initializationFailure()

        fun peek(): AppRuntime? = AppRuntimeInitialization.peek()

        fun executeWhenReady(
            context: Context,
            timeoutMillis: Long = DIRECT_GET_TIMEOUT_MS,
            action: (AppRuntime?) -> Unit,
        ) = AppRuntimeInitialization.executeWhenReady(context, timeoutMillis, action)

        fun initialize(context: Context): AppRuntime = AppRuntimeInitialization.initialize(context)

        fun get(context: Context): AppRuntime = AppRuntimeInitialization.get(context)
    }
}
