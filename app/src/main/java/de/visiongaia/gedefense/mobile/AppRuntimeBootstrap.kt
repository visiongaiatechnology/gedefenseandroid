package de.visiongaia.gedefense.mobile

import android.util.Log
import de.visiongaia.gedefense.mobile.core.EvidenceEvent
import de.visiongaia.gedefense.mobile.core.EvidenceLedger
import de.visiongaia.gedefense.mobile.core.LedgerHealth
import de.visiongaia.gedefense.mobile.core.ThreatIndex
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/** Runtime construction stages, bounded worker/trust-store orchestration and the vault recovery journal. */

internal fun AppRuntime.executeBackgroundImpl(name: String, action: () -> Unit): Boolean = submitWorker(name, action)

internal fun AppRuntime.refreshNativeGaiaNetAvailabilityImpl(): Boolean = try {
    NativeGaiaNet.initialize(application)
    NativeGaiaNet.available
} catch (error: RuntimeException) {
    RuntimeFailureLog.nonCritical("gaianet-availability", error)
    false
}

internal fun <T> AppRuntime.scheduleCriticalBootstrapImpl(
    name: String,
    action: () -> T,
    onSuccess: (T) -> Unit,
    onFailure: (Throwable) -> Unit,
) {
    val future = try {
        criticalBootstrapPool.submit<T> { action() }
    } catch (error: RejectedExecutionException) {
        try { onFailure(error) } catch (error: Throwable) { RuntimeFailureLog.nonCritical("app-runtime", error) }
        completeCriticalBootstrapStage()
        return
    }
    try {
        criticalBootstrapWatchers.execute {
            try {
                val result = future.get(AppRuntime.CRITICAL_BOOTSTRAP_STAGE_TIMEOUT_MS, TimeUnit.MILLISECONDS)
                try { onSuccess(result) } catch (callbackError: Throwable) {
                    try { onFailure(callbackError) } catch (error: Throwable) { RuntimeFailureLog.nonCritical("app-runtime", error) }
                }
            } catch (error: TimeoutException) {
                future.cancel(true)
                try { onFailure(error) } catch (error: Throwable) { RuntimeFailureLog.nonCritical("app-runtime", error) }
                Log.w(AppRuntime.RUNTIME_LOG_TAG, "critical_bootstrap_timeout:" + name.take(48))
            } catch (error: InterruptedException) {
                future.cancel(true)
                Thread.currentThread().interrupt()
                try { onFailure(error) } catch (error: Throwable) { RuntimeFailureLog.nonCritical("app-runtime", error) }
            } catch (error: ExecutionException) {
                val cause = error.cause ?: error
                try { onFailure(cause) } catch (error: Throwable) { RuntimeFailureLog.nonCritical("app-runtime", error) }
            } catch (error: Throwable) {
                try { onFailure(error) } catch (error: Throwable) { RuntimeFailureLog.nonCritical("app-runtime", error) }
            } finally {
                completeCriticalBootstrapStage()
            }
        }
    } catch (error: RejectedExecutionException) {
        future.cancel(true)
        try { onFailure(error) } catch (error: Throwable) { RuntimeFailureLog.nonCritical("app-runtime", error) }
        completeCriticalBootstrapStage()
    }
}

internal fun AppRuntime.completeCriticalBootstrapStageImpl() {
    bootstrapComplete.countDown()
    if (bootstrapComplete.count == 0L) {
        criticalBootstrapPool.shutdownNow()
        criticalBootstrapWatchers.shutdown()
    }
    notifyStateChanged()
}

internal fun AppRuntime.launchTrustStoreBootstrapImpl(name: String, completion: CountDownLatch? = null, action: () -> Unit) {
    val accepted = launchEnrichment(name, completion) {
        try {
            action()
        } finally {
            xdrTrustBootstrap.countDown()
        }
    }
    // A saturated runtime worker queue must never strand the XDR trust latch for 30 seconds.
    // Rejection is an explicit fail-closed bootstrap failure, so account for the stage here.
    if (!accepted) xdrTrustBootstrap.countDown()
}

internal fun AppRuntime.launchEnrichmentImpl(name: String, completion: CountDownLatch? = null, action: () -> Unit): Boolean {
    val accepted = submitWorker("enrichment-$name") {
        try {
            bootstrapStep(name, action)
        } finally {
            completion?.countDown()
            notifyStateChanged()
        }
    }
    if (!accepted) completion?.countDown()
    return accepted
}

internal fun AppRuntime.submitWorkerImpl(name: String, action: () -> Unit): Boolean {
    return try {
        workerPool.execute {
            try {
                action()
            } catch (error: Throwable) {
                Log.w(AppRuntime.RUNTIME_LOG_TAG, "worker_task_failed:" + name.take(48) + ":" + error.javaClass.simpleName.take(48))
            }
        }
        true
    } catch (_: RejectedExecutionException) {
        Log.w(AppRuntime.RUNTIME_LOG_TAG, "worker_queue_rejected:" + name.take(48))
        false
    }
}

internal fun AppRuntime.recordVaultRecoveryJournalImpl() {
    if (!evidenceHealth.ok) return
    val recoveryBatch = VaultRecoveryJournal.drain()
    if (recoveryBatch.records.isEmpty() && recoveryBatch.droppedRecords == 0L) return
    val detail = buildList {
        if (recoveryBatch.droppedRecords > 0L) add("journal_overflow_dropped=${recoveryBatch.droppedRecords}")
        recoveryBatch.records.forEach { record ->
            add("domain=${record.domain},failure=${record.failureKind.name},archive_sha256=${record.archiveSha256}")
        }
    }.joinToString(";").take(3_200)
    try {
        evidence.append(EvidenceEvent(
            type = "VAULT_RECOVERY",
            severity = "WARNING",
            subject = "secure-telemetry-vault",
            detail = detail,
        ))
        noteEvidenceWriteSuccess()
        refreshEvidenceHealth()
    } catch (error: Throwable) {
        // Recovery archives remain durable even if the independent Evidence ledger is unavailable.
        recordEvidenceFailure("vault_recovery_journal", error)
    }
}

internal fun AppRuntime.bootstrapInitImpl() {
    // Native helper validation touches the APK/native-lib filesystem. It is deliberately not
    // part of AppRuntime construction; Full Flow waits on its own bounded readiness latch.
    launchEnrichment("gaianet-helper", nativeGaiaNetBootstrap) {
        NativeGaiaNet.initialize(application)
    }
    state.setEvidenceHealth(evidenceHealth)
    scheduleCriticalBootstrap(
        name = "evidence",
        action = { AndroidEvidence.bootstrap(application) },
        onSuccess = { result ->
            evidenceRuntime.install(result.store)
            witnessLedger = result.store as? EvidenceLedger
            evidenceHealth = result.failureCode?.let { LedgerHealth(ok = false, records = 0L, reason = it) }
                ?: result.health
                ?: safeEvidenceOperation("open") { evidence.open() }
            state.setEvidenceHealth(evidenceHealth)
            scheduleEvidenceDegradeReconciliation()
        },
        onFailure = { error ->
            evidenceHealth = LedgerHealth(
                ok = false,
                records = 0L,
                reason = if (error is TimeoutException) "evidence_bootstrap_timeout" else "evidence_bootstrap_failure",
            )
            state.setEvidenceHealth(evidenceHealth)
            Log.w(AppRuntime.RUNTIME_LOG_TAG, "critical_bootstrap_failed:evidence:${error.javaClass.simpleName.take(48)}")
        },
    )
    scheduleCriticalBootstrap(
        name = "integrity",
        action = { integrityGuardian.scan() },
        onSuccess = integritySnapshot::set,
        onFailure = { error ->
            integritySnapshot.set(
                IntegritySnapshot(
                    state = "COMPROMISED",
                    checkedAtMillis = System.currentTimeMillis(),
                    installSha256 = "",
                    signerSha256 = "",
                    filesChecked = 0,
                    issues = listOf(
                        IntegrityIssue(
                            if (error is TimeoutException) "integrity_bootstrap_timeout" else "integrity_bootstrap_failure",
                            IntegritySeverity.CRITICAL,
                            error.javaClass.simpleName.take(80),
                        ),
                    ),
                ),
            )
        },
    )
    scheduleCriticalBootstrap(
        name = "threat-cache",
        action = { feeds.loadCachedSnapshot() to feeds.healthSnapshot() },
        onSuccess = { (index, health) ->
            threatIndex.set(index)
            feedHealth.set(health)
            // The bootstrap cache load establishes the S09 feed-policy baseline. There is no
            // previous in-process generation to guard against yet; later syncs are audited.
            adoptFeedPolicyBaseline()
        },
        onFailure = { error ->
            threatIndex.set(ThreatIndex.empty())
            feedHealth.set(emptyList())
            adoptFeedPolicyBaseline()
            Log.w(AppRuntime.RUNTIME_LOG_TAG, "critical_bootstrap_failed:threat-cache:${error.javaClass.simpleName.take(48)}")
        },
    )

    // Stage 2 never participates in Runtime publication or the protection bootstrap latch.
    // Each authenticated domain initializes independently so one provider/store failure cannot
    // suppress unrelated security state. All stores remain fail-closed until their own init ends.
    submitWorker("stage2-coordinator") {
        try {
            bootstrapComplete.await()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            return@submitWorker
        }
        notifyStateChanged()

        launchEnrichment("setup-state") { setup.refreshSnapshot() }
        launchEnrichment("vpn-disclosure", vpnDisclosureBootstrap) { vpnDisclosure.initialize() }
        launchTrustStoreBootstrap("firewall-policy", firewallPolicyBootstrap) { firewallPolicy.initialize() }
        launchTrustStoreBootstrap("network-discovery-store") { networkDiscoveryStore.initialize() }
        launchTrustStoreBootstrap("port-sentinel-store", portSentinelBootstrap) { portSentinelStore.initialize() }
        launchEnrichment("wireguard-profile", wireGuardBootstrap) { wireGuard.initialize() }
        launchTrustStoreBootstrap("titan-policy") { titan.initialize() }
        launchTrustStoreBootstrap("app-approvals") { appApprovals.initialize() }
        launchTrustStoreBootstrap("xdr-persistence") { xdr.initializePersistentState() }
        launchEnrichment("behavior-state", behaviorBootstrap) { behavior.initialize() }

        launchEnrichment("xdr-post-init") {
            val complete = try {
                xdrTrustBootstrap.await(AppRuntime.SECONDARY_TRUST_BOOTSTRAP_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                false
            }
            if (!complete) {
                Log.w(AppRuntime.RUNTIME_LOG_TAG, "xdr_trust_bootstrap_timeout")
            } else {
                if (setup.isWizardCompleted()) xdr.reconcilePackages()
                if (!networkDiscoveryStore.integrityOk()) {
                    xdr.recordNetworkDiscoveryIntegrityFailure(networkDiscoveryStore.integrityFailureReason())
                }
                if (!portSentinelStore.integrityOk()) {
                    xdr.recordPortSentinelIntegrityFailure(portSentinelStore.integrityFailureReason())
                }
                titan.refreshSuspendedPackages(firewallPolicy.quarantinedPackages())
            }
        }
        launchEnrichment("vault-journal") { recordVaultRecoveryJournal() }
        launchEnrichment("geo-cache") {
            if (geoCountry.loadCached().ready) {
                fullFlowAnalytics.reclassifyUnknownCountries(geoCountry::lookup)
                notifyStateChanged()
            }
        }
        launchEnrichment("asn-evidence-cache") { asnEvidence.loadCached() }
        // Optional app-internal IOC asset (bounded, local-only). Empty stays empty; a real load
        // failure is recorded by the loader and surfaced in the diagnostic snapshot.
        launchEnrichment("threat-ioc-index") { loadThreatIocIndex() }
        launchEnrichment("origin") { originLocator.refresh() }
        launchEnrichment("malware-snapshot", malwareAnalysisBootstrap) {
            malwareAnalysisStore.load()?.let(appScanSnapshot::set)
            if (appScanSnapshot.get().state == "IDLE" && appRiskScanner.hasReusableCache()) {
                appScanSnapshot.set(AppScanSnapshot.idle().copy(state = "RESTORING"))
                restoreAppAnalysisAsync()
            }
        }
        launchEnrichment("hardening") {
            val hardening = hardeningScanner.scan()
            hardeningSnapshot.set(hardening)
            xdr.ingestHardening(hardening)
        }
    }
}
