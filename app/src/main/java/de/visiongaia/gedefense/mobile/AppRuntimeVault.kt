package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.LedgerHealth

/** Authenticated vault/evidence health, witness refresh and failure classification. */

internal fun AppRuntime.recordXdrFailureImpl(operation: String, error: Throwable) {
    val safeOperation = sanitizeFailureCode(operation)
    try {
        state.recordXdrPersistenceFailure("xdr_${safeOperation}_failed")
    } catch (stateError: RuntimeException) {
        RuntimeFailureLog.nonCritical("xdr-failure-state", stateError)
    }
    RuntimeFailureLog.nonCritical("xdr-$safeOperation", error)
}

internal fun AppRuntime.recordEvidenceFailureImpl(operation: String, error: Throwable) {
    val safeOperation = sanitizeFailureCode(operation)
    val code = EvidenceWriteFailureClassifier.code(error)
    try {
        state.setEvidenceWriteHealthy(false)
        state.recordEvidencePersistenceFailure(code)
    } catch (stateError: RuntimeException) {
        RuntimeFailureLog.nonCritical("evidence-failure-state", stateError)
    }
    RuntimeFailureLog.nonCritical("evidence-$safeOperation", error)
}

internal fun AppRuntime.requestIntegrityFailClosedImpl(reason: String) {
    if (!state.isVpnActive()) return
    val safeReason = sanitizeFailureCode(reason)
    try {
        application.startService(
            android.content.Intent(application, GeDefenseVpnService::class.java)
                .setAction(GeDefenseVpnService.ACTION_INTEGRITY_FAILURE),
        )
    } catch (dispatchError: RuntimeException) {
        state.setVpnStatus("DEGRADED_INTEGRITY", "integrity_dispatch_$safeReason")
        RuntimeFailureLog.nonCritical("integrity-fail-closed-dispatch", dispatchError)
        try {
            if (!application.stopService(android.content.Intent(application, GeDefenseVpnService::class.java))) {
                RuntimeFailureLog.nonCritical(
                    "integrity-fail-closed-stop",
                    IllegalStateException("service_not_stopped"),
                )
            }
        } catch (stopError: RuntimeException) {
            RuntimeFailureLog.nonCritical("integrity-fail-closed-stop", stopError)
        }
    }
}

internal fun AppRuntime.sanitizeFailureCodeImpl(value: String): String = value.asSequence()
    .map { character -> if (character.isLetterOrDigit() || character == '_' || character == '-') character.lowercaseChar() else '_' }
    .joinToString("")
    .take(48)
    .ifBlank { "operation" }

internal fun AppRuntime.refreshEvidenceHealthImpl(): LedgerHealth = synchronized(evidenceHealthLock) {
    val health = safeEvidenceOperation("verify") { evidence.verify() }
    evidenceHealth = health
    state.setEvidenceHealth(health)
    health
}

internal fun AppRuntime.noteEvidenceWriteSuccessImpl() {
    state.setEvidenceWriteHealthy(true)
}

/**
 * Runs one bounded local witness refresh.
 *
 * Call from a background worker: tail verification decrypts the active Evidence segment and the
 * witness status store commits synchronously. This method never performs network or pairing I/O.
 */
internal fun AppRuntime.refreshWitnessImpl(): TitanWitnessRefresh {
    val refresh = try {
        witness.refresh()
    } catch (error: Exception) {
        RuntimeFailureLog.nonCritical("witness-refresh", error)
        val status = try {
            witness.status()
        } catch (_: Exception) {
            TitanWitnessStatus.INITIAL
        }
        return TitanWitnessRefresh(
            status = status,
            failureCode = TitanWitnessCoordinator.FAILURE_CHECKPOINT,
            failure = error,
        )
    }
    if (refresh.evidenceEventAppended) noteEvidenceWriteSuccess()
    refresh.failure?.let { error ->
        if (refresh.failureCode == TitanWitnessCoordinator.FAILURE_EVIDENCE_APPEND) {
            recordEvidenceFailure("witness", error)
        } else {
            RuntimeFailureLog.nonCritical(refresh.failureCode ?: "witness-refresh", error)
        }
    }
    return refresh
}

/**
 * Clears only a stale proof-health stop. A degraded ledger remains fail-closed until a fresh
 * verification and the durable write-health latch both succeed; this method never overrides
 * an unhealthy, corrupt or write-failing Evidence state.
 */
internal fun AppRuntime.reconcileStaleEvidenceDegradeImpl(): Boolean {
    if (!evidenceHealth.ok || !state.evidenceWriteHealthy()) return false
    if (state.isVpnActive()) return false
    if (!state.clearEvidenceDegradeIfIdle()) return false
    notifyStateChanged()
    return true
}

internal fun AppRuntime.scheduleEvidenceDegradeReconciliationImpl() {
    val accepted = submitWorker("evidence-degrade-reconcile") {
        if (state.awaitPersistenceReady(3_000L)) reconcileStaleEvidenceDegrade()
    }
    if (!accepted) reconcileStaleEvidenceDegrade()
}

internal fun AppRuntime.verifyEvidenceAsyncImpl(after: ((LedgerHealth) -> Unit)? = null) {
    if (!evidenceVerifyRunning.compareAndSet(false, true)) {
        after?.let { callback -> try { callback(evidenceHealth) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
        return
    }
    if (!submitWorker("verify-evidence") {
        val health = try { refreshEvidenceHealth() } finally { evidenceVerifyRunning.set(false) }
        after?.let { callback -> try { callback(health) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
        notifyStateChanged()
    }) {
        evidenceVerifyRunning.set(false)
        after?.let { callback -> try { callback(evidenceHealth) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
    }
}

internal fun AppRuntime.safeEvidenceOperationImpl(operation: String, action: () -> LedgerHealth): LedgerHealth = try {
    action()
} catch (error: Throwable) {
    RuntimeFailureLog.nonCritical("evidence-$operation", error)
    LedgerHealth(ok = false, records = 0L, reason = "evidence_${operation}_unavailable")
}
