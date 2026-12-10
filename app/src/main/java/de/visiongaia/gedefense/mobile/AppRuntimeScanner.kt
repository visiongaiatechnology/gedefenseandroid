package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.EvidenceEvent

/** App/device scan, integrity verification, approvals, hardening and threat-policy self-test. */

internal fun AppRuntime.runThreatEnforcementSelfTestImpl(): Boolean {
    if (!state.isVpnActive() || state.protectionMode() != ProtectionMode.FULL_FLOW_BETA || state.lastVpnStatus() != "FULL_GUARDED") {
        recordThreatSelfTestImmediateFailure("full_flow_not_guarded")
        return false
    }
    while (true) {
        val current = threatEnforcementSelfTest.get()
        if (current.state == "RUNNING") return false
        val sequence = threatSelfTestSequence.updateAndGet { previous -> if (previous >= 255) 1 else previous + 1 }
        val started = ThreatEnforcementSelfTestSnapshot(
            state = "RUNNING",
            sequence = sequence,
            startedAtMillis = System.currentTimeMillis(),
            completedAtMillis = 0L,
            target = null,
            feeds = emptyList(),
            reason = null,
        )
        if (!threatEnforcementSelfTest.compareAndSet(current, started)) continue
        notifyStateChanged()
        if (!submitWorker("threat-policy-self-test") { executeThreatPolicySelfTest(sequence) }) {
            completeThreatSelfTest(sequence, null, emptyList(), "worker_queue_busy")
            return false
        }
        return true
    }
}

internal fun AppRuntime.executeThreatPolicySelfTestImpl(sequence: Int) {
    val index = threatIndex.get()
    var target: String? = null
    var feedIds: List<String> = emptyList()
    val reason = when {
        index.count <= 0 -> "policy_empty"
        index.routeOverflow -> "route_policy_overflow"
        index.routePrefixes.isEmpty() -> "no_block_routes"
        else -> {
            val route = index.routePrefixes.first()
            val address = route.toInetAddress().hostAddress ?: return completeThreatSelfTest(sequence, null, emptyList(), "route_address_unavailable")
            target = address
            val match = index.match(address)
            feedIds = match?.blockingFeeds?.map { it.id }?.take(AppRuntime.THREAT_SELF_TEST_MAX_FEEDS).orEmpty()
            when {
                match == null -> "route_match_missing"
                !match.hasBlockingSignal -> "block_authority_missing"
                !index.routePrefixes.any { it.contains(match.address) } -> "route_coverage_missing"
                !NativeGaiaNet.validateThreatPolicySnapshot(index, application.cacheDir) -> "policy_serialization_failed"
                else -> "policy_index_route_serialization_ok"
            }
        }
    }
    completeThreatSelfTest(sequence, target, feedIds, reason)
}

internal fun AppRuntime.completeThreatSelfTestImpl(sequence: Int, target: String?, feeds: List<String>, reason: String) {
    while (true) {
        val current = threatEnforcementSelfTest.get()
        if (current.state != "RUNNING" || current.sequence != sequence) return
        val completed = current.copy(
            state = if (reason == "policy_index_route_serialization_ok") "PASS" else "FAIL",
            completedAtMillis = System.currentTimeMillis(),
            target = target?.take(80),
            feeds = feeds.take(AppRuntime.THREAT_SELF_TEST_MAX_FEEDS),
            reason = reason.take(64),
        )
        if (threatEnforcementSelfTest.compareAndSet(current, completed)) {
            notifyStateChanged()
            return
        }
    }
}

internal fun AppRuntime.recordThreatSelfTestImmediateFailureImpl(reason: String) {
    threatEnforcementSelfTest.set(
        ThreatEnforcementSelfTestSnapshot.idle().copy(
            state = "FAIL",
            completedAtMillis = System.currentTimeMillis(),
            reason = reason.take(64),
        ),
    )
    notifyStateChanged()
}

internal fun AppRuntime.verifyIntegrityAsyncImpl(after: ((IntegritySnapshot) -> Unit)? = null) {
    if (!integrityRunning.compareAndSet(false, true)) {
        after?.let { callback -> try { callback(integritySnapshot.get()) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
        return
    }
    if (!submitWorker("verify-integrity") {
        val snapshot = try {
            integrityGuardian.scan()
        } catch (t: Throwable) {
            IntegritySnapshot(
                state = "COMPROMISED",
                checkedAtMillis = System.currentTimeMillis(),
                installSha256 = "",
                signerSha256 = "",
                filesChecked = 0,
                issues = listOf(IntegrityIssue("integrity_scan_failure", IntegritySeverity.CRITICAL, t.javaClass.simpleName.take(80))),
            )
        }
        integritySnapshot.set(snapshot)
        try { xdr.ingestIntegrity(snapshot) } catch (error: Throwable) { recordXdrFailure("integrity_ingest", error) }
        integrityRunning.set(false)
        after?.let { callback -> try { callback(snapshot) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
        notifyStateChanged()
    }) {
        integrityRunning.set(false)
        after?.let { callback -> try { callback(integritySnapshot.get()) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
    }
}

internal fun AppRuntime.restoreAppAnalysisAsyncImpl() {
    if (!analysisRestoreRunning.compareAndSet(false, true)) return
    analysisRestoreCancel.set(false)
    if (!submitWorker("restore-app-analysis") {
        val restored = try {
            appRiskScanner.restoreFromAuthenticatedCache(
                index = threatIndex.get(),
                cancelled = { analysisRestoreCancel.get() },
                timeoutMillis = AppRuntime.ANALYSIS_RESTORE_TIMEOUT_MS,
            )
        } catch (error: Throwable) {
            RuntimeFailureLog.nonCritical("app-analysis-restore", error)
            null
        }
        val cancelled = analysisRestoreCancel.get()
        if (!cancelled && restored?.state == "COMPLETE") {
            appScanSnapshot.set(restored)
            malwareAnalysisStore.save(restored)
            try { xdr.ingestAppScan(restored) } catch (error: Throwable) { recordXdrFailure("app_restore_ingest", error) }
        } else if (!cancelled && appScanSnapshot.get().state == "RESTORING") {
            // Restoration is acceleration only. Failure/timeout falls back to an explicit scan,
            // never to an indefinitely spinning pseudo-state.
            appScanSnapshot.set(AppScanSnapshot.idle())
        }
        analysisRestoreRunning.set(false)
        notifyStateChanged()
    }) {
        analysisRestoreRunning.set(false)
        analysisRestoreCancel.set(false)
        if (appScanSnapshot.get().state == "RESTORING") appScanSnapshot.set(AppScanSnapshot.idle())
        notifyStateChanged()
    }
}

internal fun AppRuntime.cancelAppAnalysisRestoreImpl() {
    analysisRestoreCancel.set(true)
    if (appScanSnapshot.get().state == "RESTORING") appScanSnapshot.set(AppScanSnapshot.idle())
}

internal fun AppRuntime.scanAppsAsyncImpl(after: ((AppScanSnapshot) -> Unit)? = null) {
    cancelAppAnalysisRestore()
    if (!appScanRunning.compareAndSet(false, true)) {
        after?.let { callback -> try { callback(appScanSnapshot.get()) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
        return
    }
    if (!submitWorker("scan-apps") {
        val snapshot = try {
            appRiskScanner.scan(threatIndex.get())
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            AppScanSnapshot.idle()
        } catch (error: Throwable) {
            RuntimeFailureLog.nonCritical("app-scan", error)
            AppScanSnapshot("FAILED", System.currentTimeMillis(), 0, 0, 0, 0, 0, false, emptyList())
        }
        appScanSnapshot.set(snapshot)
        if (snapshot.state == "COMPLETE") malwareAnalysisStore.save(snapshot)
        try { xdr.ingestAppScan(snapshot) } catch (error: Throwable) { recordXdrFailure("app_scan_ingest", error) }
        appScanRunning.set(false)
        after?.let { callback -> try { callback(snapshot) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
        notifyStateChanged()
    }) {
        appScanRunning.set(false)
        val failed = AppScanSnapshot("FAILED", System.currentTimeMillis(), 0, 0, 0, 0, 0, false, emptyList())
        appScanSnapshot.set(failed)
        after?.let { callback -> try { callback(failed) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
        notifyStateChanged()
    }
}

internal fun AppRuntime.startDeviceScanAsyncImpl(after: ((DeviceScanSnapshot) -> Unit)? = null) {
    cancelAppAnalysisRestore()
    if (!deviceScanRunning.compareAndSet(false, true)) {
        after?.let { callback -> try { callback(deviceScanSnapshot.get()) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
        return
    }
    deviceScanCancel.set(false)
    val started = DeviceScanSnapshot.idle().copy(
        state = "RUNNING",
        startedAtMillis = System.currentTimeMillis(),
        progress = DeviceScanProgress(DeviceScanPhase.INTEGRITY, 0f, 0, 0, "", 0),
    )
    deviceScanSnapshot.set(started)
    notifyStateChanged()
    if (!submitWorker("device-scan") {
        val result = deviceSecurityScanner.scan(
            index = threatIndex.get(),
            cancelled = { deviceScanCancel.get() },
            onProgress = { progress ->
                val current = deviceScanSnapshot.get()
                deviceScanSnapshot.set(current.copy(state = "RUNNING", progress = progress))
                notifyStateChanged()
            },
        )
        deviceScanSnapshot.set(result)
        if (result.state == "COMPLETE") {
            integritySnapshot.set(result.integrity)
            appScanSnapshot.set(result.apps)
            malwareAnalysisStore.save(result.apps)
            try { xdr.ingestDeviceScan(result) } catch (error: Throwable) { recordXdrFailure("device_scan_ingest", error) }
            try {
                evidence.append(EvidenceEvent(
                    type = "DEVICE_SCAN_COMPLETE",
                    severity = if (result.integrity.ok && result.apps.highRiskPackages == 0 && result.storage.highRiskFiles == 0) "INFO" else "WARNING",
                    subject = "local-device-scan",
                    detail = "apps=${result.apps.userPackages};high_apps=${result.apps.highRiskPackages};files=${result.storage.enumeratedFiles};high_files=${result.storage.highRiskFiles};ti_files=${result.storage.threatMatchedFiles};storage_access=${result.storage.accessGranted}",
                ))
                refreshEvidenceHealth()
            } catch (error: Throwable) { recordEvidenceFailure("device_scan", error) }
            if (!result.integrity.ok) requestIntegrityFailClosed("device_scan")
        }
        deviceScanRunning.set(false)
        deviceScanCancel.set(false)
        after?.let { callback -> try { callback(result) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
        notifyStateChanged()
    }) {
        deviceScanRunning.set(false)
        deviceScanCancel.set(false)
        val failed = deviceScanSnapshot.get().copy(state = "FAILED")
        deviceScanSnapshot.set(failed)
        after?.let { callback -> try { callback(failed) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
        notifyStateChanged()
    }
}

internal fun AppRuntime.approveAppImpl(packageName: String): Boolean {
    val result = currentAppRiskResult(packageName) ?: return false
    val approved = appApprovals.approve(result)
    if (approved) {
        try { xdr.recordAppApproval(result.packageName, true, result.signerSha256) } catch (error: Throwable) { recordXdrFailure("app_approval", error) }
        refreshApprovalStates()
        notifyStateChanged()
    }
    return approved
}

internal fun AppRuntime.revokeAppApprovalImpl(packageName: String): Boolean {
    val revoked = appApprovals.revoke(packageName)
    if (revoked) {
        try { xdr.recordAppApproval(packageName, false, null) } catch (error: Throwable) { recordXdrFailure("app_approval_revoke", error) }
        refreshApprovalStates()
        notifyStateChanged()
    }
    return revoked
}

internal fun AppRuntime.currentAppRiskResultImpl(packageName: String): AppRiskResult? {
    val direct = appScanSnapshot.get().results.firstOrNull { it.packageName == packageName }
    if (direct != null) return direct
    return deviceScanSnapshot.get().apps.results.firstOrNull { it.packageName == packageName }
}

internal fun AppRuntime.setAppApprovalAsyncImpl(packageName: String, approved: Boolean, after: (Boolean) -> Unit) {
    val accepted = submitWorker("app-approval") {
        val ok = if (approved) approveApp(packageName) else revokeAppApproval(packageName)
        try { after(ok) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) }
    }
    if (!accepted) {
        try { after(false) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) }
    }
}

internal fun AppRuntime.refreshApprovalStatesImpl() {
    fun refreshed(snapshot: AppScanSnapshot): AppScanSnapshot {
        if (snapshot.state != "COMPLETE") return snapshot
        val results = snapshot.results.map { result ->
            val status = appApprovals.status(result.packageName, result.signerSha256, result.findings.mapTo(linkedSetOf()) { it.code })
            val score = if (status == AppApprovalState.APPROVED && result.threatMatches.isEmpty()) minOf(result.riskScore, 12) else result.riskScore
            result.copy(
                approvalState = status,
                riskScore = score,
                riskLevel = if (status == AppApprovalState.APPROVED && result.threatMatches.isEmpty()) AppRiskLevel.LOW else result.riskLevel,
                confidence = if (status == AppApprovalState.APPROVED && result.threatMatches.isEmpty()) AppRiskConfidence.LOW else result.confidence,
            )
        }
        return snapshot.copy(results = results, highRiskPackages = results.count { it.riskLevel == AppRiskLevel.HIGH || it.riskLevel == AppRiskLevel.SEVERE })
    }
    val app = refreshed(appScanSnapshot.get())
    appScanSnapshot.set(app)
    if (app.state == "COMPLETE") malwareAnalysisStore.save(app)
    val device = deviceScanSnapshot.get()
    if (device.state == "COMPLETE") deviceScanSnapshot.set(device.copy(apps = refreshed(device.apps)))
}

internal fun AppRuntime.cancelDeviceScanImpl() {
    if (deviceScanRunning.get()) deviceScanCancel.set(true)
}

internal fun AppRuntime.isDeviceScanRunningImpl(): Boolean = deviceScanRunning.get()

internal fun AppRuntime.scanHardeningAsyncImpl(after: ((HardeningSnapshot) -> Unit)? = null) {
    if (!submitWorker("hardening-scan") {
        val snapshot = try { hardeningScanner.scan() } catch (error: Throwable) {
            RuntimeFailureLog.nonCritical("hardening-scan", error)
            HardeningSnapshot.pending()
        }
        if (snapshot.checkedAtMillis > 0L) {
            hardeningSnapshot.set(snapshot)
            try { xdr.ingestHardening(snapshot) } catch (error: Throwable) { recordXdrFailure("hardening_ingest", error) }
        }
        after?.let { callback -> try { callback(hardeningSnapshot.get()) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
        notifyStateChanged()
    }) {
        after?.let { callback -> try { callback(hardeningSnapshot.get()) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
    }
}
