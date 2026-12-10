package de.visiongaia.gedefense.mobile

import android.content.Context
import de.visiongaia.gedefense.mobile.core.EvidenceEvent
import de.visiongaia.gedefense.mobile.core.EvidenceStore

class XdrEngine(
    context: Context,
    private val evidence: EvidenceStore,
    private val firewallPolicy: FirewallPolicyStore,
    internal val networkDiscoveryStore: NetworkDiscoveryStore,
    private val portSentinelStore: PortSentinelStore,
    private val titan: TitanPolicyManager,
    private val approvals: AppApprovalStore,
    private val runtimeState: RuntimeState,
) {
    private val appContext = context.applicationContext
    internal val store = XdrEventStore(appContext)
    internal val baselines = PackageBaselineStore(appContext)

    fun initializePersistentState() {
        store.initialize()
        baselines.initialize()
        if (!store.integrityOk()) reportXdrPersistenceFailure(
            "store_integrity_degraded",
            IllegalStateException(store.integrityFailureReason() ?: "xdr_store_integrity_degraded"),
        )
    }

    fun snapshot(): XdrSnapshot {
        val raw = store.snapshot()
        val visible = raw.incidents.filter { incidentVisible(it, raw.events) }
        return raw.copy(
            incidents = visible,
            quarantinedPackages = firewallPolicy.quarantinedPackages(),
            packageBaselineIntegrityOk = baselines.integrityOk() && baselines.initialized(),
            firewallPolicyIntegrityOk = firewallPolicy.integrityOk(),
            networkDiscoveryIntegrityOk = networkDiscoveryStore.integrityOk(),
            portSentinelIntegrityOk = portSentinelStore.integrityOk(),
            titanPolicyIntegrityOk = titan.policyStore.integrityOk() && approvals.integrityOk(),
        )
    }

    fun reconcilePackages() {
        if (!store.integrityOk()) return
        if (!baselines.integrityOk()) {
            recordTrustStoreFailure("package-baseline", baselines.integrityFailureReason())
            return
        }
        baselines.reconcileAll().forEach { ingestPackageChange(it) }
        if (!baselines.integrityOk()) recordTrustStoreFailure("package-baseline", baselines.integrityFailureReason())
        if (!firewallPolicy.integrityOk()) recordTrustStoreFailure("firewall-policy", firewallPolicy.integrityFailureReason())
        pruneTrustedSignerEvents()
        pruneQuarantine()
    }

    fun handlePackageEvent(packageName: String, action: String, replacing: Boolean) {
        if (action.endsWith("PACKAGE_REMOVED") && replacing) return
        if (!store.integrityOk() || !baselines.integrityOk()) {
            if (!baselines.integrityOk()) recordTrustStoreFailure("package-baseline", baselines.integrityFailureReason())
            return
        }
        val removed = action.endsWith("PACKAGE_REMOVED")
        baselines.reconcilePackage(packageName, removed)?.let { ingestPackageChange(it) }
        if (!baselines.integrityOk()) recordTrustStoreFailure("package-baseline", baselines.integrityFailureReason())
        pruneQuarantine()
    }

    fun ingestInstallGuard(
        packageName: String,
        verdict: String,
        riskScore: Int,
        reasonCodes: List<String>,
        suspended: Boolean,
        networkQuarantined: Boolean,
        elapsedMs: Long,
    ) = ingestInstallGuardImpl(packageName, verdict, riskScore, reasonCodes, suspended, networkQuarantined, elapsedMs)

    fun ingestPrivacyDecision(
        owner: String,
        domain: String,
        action: String,
        category: String,
        confidence: String,
        ruleId: String,
    ): Boolean = ingestPrivacyDecisionImpl(owner, domain, action, category, confidence, ruleId)

    fun ingestPrivacyRetryStorm(
        owner: String,
        domain: String,
        category: String,
        hitCount: Int,
        windowSeconds: Int,
    ) = ingestPrivacyRetryStormImpl(owner, domain, category, hitCount, windowSeconds)

    fun ingestIntegrity(snapshot: IntegritySnapshot) = ingestIntegrityImpl(snapshot)

    fun ingestAppScan(snapshot: AppScanSnapshot) = ingestAppScanImpl(snapshot)

    fun ingestHardening(snapshot: HardeningSnapshot) = ingestHardeningImpl(snapshot)

    fun ingestDeviceScan(snapshot: DeviceScanSnapshot) = ingestDeviceScanImpl(snapshot)

    fun recordBehaviorAnomaly(anomaly: BehaviorAnomaly): Boolean = recordBehaviorAnomalyImpl(anomaly)

    fun recordClientHelloEch(owner: String, transport: String, alpn: String?, ja4: String, ja3: String) = recordClientHelloEchImpl(owner, transport, alpn, ja4, ja3)

    fun recordDnsTunnel(finding: DnsTunnelFinding): Boolean = recordDnsTunnelImpl(finding)

    fun recordStyxFinding(finding: StyxFinding): Boolean = recordStyxFindingImpl(finding)

    fun recordThreatBlock(owner: String, destination: String, protocol: Int, port: Int) = recordThreatBlockImpl(owner, destination, protocol, port)

    fun ingestNetworkDiscovery(snapshot: NetworkDiscoverySnapshot) = ingestNetworkDiscoveryImpl(snapshot)

    fun recordPortSentinel(hit: PortSentinelHit) = recordPortSentinelImpl(hit)

    fun recordPortSentinelIntegrityFailure(reason: String?) = recordPortSentinelIntegrityFailureImpl(reason)

    fun recordSentinelBlocklistChange(address: String, blocked: Boolean) = recordSentinelBlocklistChangeImpl(address, blocked)

    fun recordPortSentinelStoreReset() = recordPortSentinelStoreResetImpl()

    fun recordNetworkDiscoveryIntegrityFailure(reason: String?) = recordNetworkDiscoveryIntegrityFailureImpl(reason)

    fun recordNetworkDiscoveryBaselineReset() = recordNetworkDiscoveryBaselineResetImpl()

    fun setQuarantined(packageName: String, quarantined: Boolean): Boolean {
        if (packageName.isBlank() || packageName == appContext.packageName || !firewallPolicy.integrityOk()) return false
        if (!firewallPolicy.setQuarantined(packageName, quarantined)) return false
        val nativeGateSynced = NativeGaiaNet.syncPackageEgressQuarantine(firewallPolicy.quarantinedPackages())
        val titanResult = titan.enforceQuarantine(packageName, quarantined)
        val titanDetail = when {
            titanResult.code == "DEVICE_OWNER_INACTIVE" -> "titan=inactive"
            titanResult.ok -> "titan=${titanResult.code.lowercase()}"
            else -> "titan_failed=${titanResult.code.lowercase()}"
        }
        val networkDetail = when {
            !quarantined -> "native_gate_sync=$nativeGateSynced"
            NativeGaiaNet.packageEgressGateActive() -> "full_flow_package_gate=active"
            nativeGateSynced -> "full_flow_package_gate=staged"
            else -> "full_flow_package_gate=recovery_required"
        }
        emit(
            category = XdrCategory.RESPONSE,
            severity = if (quarantined) XdrSeverity.HIGH else XdrSeverity.INFO,
            source = "response-engine",
            subject = packageName,
            title = if (quarantined && titanResult.code == "PACKAGE_SUSPENDED") "TITAN quarantine enforced" else if (quarantined) "Quarantine policy staged" else "Quarantine removed",
            detail = if (quarantined && titanResult.code == "PACKAGE_SUSPENDED") {
                "Package suspension is enforced by Android Device Owner; $networkDetail; $titanDetail."
            } else if (quarantined) {
                "Authenticated quarantine is persisted; active Full Flow enforces new-flow package egress through Android UID attribution; $networkDetail; $titanDetail."
            } else {
                "Quarantine policy was removed; $networkDetail; $titanDetail."
            },
            riskPoints = if (quarantined) 18 else 0,
            incidentKey = "app:$packageName",
            packageName = packageName,
            dedupeKey = "quarantine:$packageName:$quarantined:${titanResult.code}:$nativeGateSynced",
            dedupeMs = 5_000L,
        )
        return true
    }

    fun isQuarantined(packageName: String): Boolean = packageName in firewallPolicy.quarantinedPackages()

    fun recordResilienceFinding(
        component: String,
        state: String,
        action: String,
        repaired: Boolean,
        critical: Boolean,
    ) = recordResilienceFindingImpl(component, state, action, repaired, critical)

    fun recordPackageQuarantineBlock(owner: String, destination: String, protocol: Int, port: Int) = recordPackageQuarantineBlockImpl(owner, destination, protocol, port)

    fun recordTitanLightState(enabled: Boolean) = recordTitanLightStateImpl(enabled)

    fun recordTitanLightPasswordFailure(attempts: Int) = recordTitanLightPasswordFailureImpl(attempts)

    fun recordTitanLightPasswordSuccess() = recordTitanLightPasswordSuccessImpl()

    fun recordTitanPolicyChange(policy: String, code: String, detail: String = "") = recordTitanPolicyChangeImpl(policy, code, detail)

    fun recordTitanPolicyFailure(policy: String, code: String, detail: String = "") = recordTitanPolicyFailureImpl(policy, code, detail)

    fun recordTitanPackageRemoval(packageName: String, success: Boolean, status: Int, detail: String) = recordTitanPackageRemovalImpl(packageName, success, status, detail)

    fun recordAppApproval(packageName: String, approved: Boolean, signerSha256: String?) = recordAppApprovalImpl(packageName, approved, signerSha256)

    fun recoverXdrEventStore(): XdrEventStore.RecoveryArchive? {
        val recovered = store.recoverCorruptStore() ?: return null
        emit(
            category = XdrCategory.RESPONSE,
            severity = XdrSeverity.HIGH,
            source = "trust-recovery",
            subject = "XDR local event store",
            title = "Corrupt XDR store recovered",
            detail = if (recovered.fileName != null && recovered.sha256 != null) {
                "archive=${recovered.fileName}; sha256=${recovered.sha256}"
            } else {
                "Corrupt XDR state was reset after authentication failure; a forensic archive could not be retained."
            },
            riskPoints = 12,
            incidentKey = "integrity:xdr-store",
            dedupeKey = "xdr-store-recovered:${recovered.sha256 ?: "no-archive"}",
            dedupeMs = 0L,
        )
        return recovered
    }

    fun resetPackageBaseline(): Boolean {
        if (!baselines.resetTrustedBaseline()) return false
        emit(
            category = XdrCategory.RESPONSE, severity = XdrSeverity.MEDIUM, source = "trust-recovery",
            subject = "Package trust baseline", title = "Package baseline re-established",
            detail = "The package signer/permission baseline was explicitly rebuilt from the currently installed package state.",
            riskPoints = 6, incidentKey = "integrity:package-baseline", dedupeKey = "package-baseline-reset", dedupeMs = 5_000L,
        )
        return true
    }

    fun resetFirewallPolicy(): Boolean {
        if (!firewallPolicy.resetPolicy()) return false
        emit(
            category = XdrCategory.RESPONSE, severity = XdrSeverity.HIGH, source = "trust-recovery",
            subject = "Firewall policy", title = "Firewall policy reset",
            detail = "Authenticated firewall state was reinitialized with an empty allowlist and quarantine set. Lockdown therefore defaults to deny.",
            riskPoints = 10, incidentKey = "integrity:firewall-policy", dedupeKey = "firewall-policy-reset", dedupeMs = 5_000L,
        )
        return true
    }

    fun recordEmergencyLockdown() {
        emit(
            category = XdrCategory.RESPONSE, severity = XdrSeverity.HIGH, source = "response-engine",
            subject = "local-device", title = "Emergency Lockdown activated",
            detail = "Default-deny network policy requested from the XDR Security Center.", riskPoints = 12,
            incidentKey = "response:lockdown", dedupeKey = "response:lockdown", dedupeMs = 10_000L,
        )
    }

    private fun incidentVisible(incident: XdrIncident, allEvents: List<XdrEvent>): Boolean {
        if (incident.score < INCIDENT_VISIBILITY_THRESHOLD) return false
        val pkg = incident.packageName ?: return true
        val events = allEvents.filter { it.incidentKey == incident.key }
        val approval = approvals.currentStatus(pkg)
        val approvedAt = approvals.approvedAt(pkg) ?: 0L
        val strongScanner = events.any { event ->
            event.source == "app-scanner" && event.forensicFacts.any { it.key == "threat_matches" && it.value.isNotBlank() }
        }
        val observed = events.any { event ->
            val afterApproval = approvedAt <= 0L || event.atMillis > approvedAt
            afterApproval && when (event.category) {
                XdrCategory.BEHAVIOR, XdrCategory.NETWORK, XdrCategory.SIGNER, XdrCategory.INTEGRITY -> event.riskPoints >= 20
                XdrCategory.PACKAGE, XdrCategory.PERMISSION -> event.severity == XdrSeverity.HIGH || event.severity == XdrSeverity.CRITICAL
                else -> false
            }
        }
        if (approval == AppApprovalState.APPROVED && !strongScanner && !observed) return false
        // Capability-only scanner context is intentionally retained in the authenticated event store
        // but does not become a user-facing incident until corroborated by independent evidence.
        val hasIndependentEvidence = events.any { it.source != "app-scanner" && it.category != XdrCategory.RESPONSE }
        return strongScanner || hasIndependentEvidence
    }

    internal fun recordTrustStoreFailure(storeName: String, reason: String?) {
        emit(
            category = XdrCategory.INTEGRITY,
            severity = XdrSeverity.CRITICAL,
            source = "trust-store",
            subject = storeName,
            title = "Authenticated security state degraded",
            detail = "store=$storeName; reason=${reason?.take(160) ?: "unknown"}",
            riskPoints = 92,
            incidentKey = "integrity:$storeName",
            dedupeKey = "trust-store:$storeName:${reason?.take(80)}",
            dedupeMs = 30L * 60L * 1000L,
        )
    }

    internal fun emit(
        category: XdrCategory,
        severity: XdrSeverity,
        source: String,
        subject: String,
        title: String,
        detail: String,
        riskPoints: Int,
        incidentKey: String,
        packageName: String? = null,
        dedupeKey: String = "",
        dedupeMs: Long = 0L,
        detectorScore: Int? = null,
        forensicReasons: List<XdrForensicReason> = emptyList(),
        forensicFacts: List<XdrForensicFact> = emptyList(),
    ): Boolean {
        if (!store.integrityOk()) return false
        if (dedupeMs > 0L && store.hasRecent(dedupeKey, dedupeMs)) return false
        val event = XdrEvent(
            id = store.newId(), atMillis = System.currentTimeMillis(), category = category,
            severity = severity, source = source, subject = subject.take(256), title = title.take(160),
            detail = detail.take(1200), riskPoints = riskPoints.coerceIn(0, 100), incidentKey = incidentKey.take(256),
            packageName = packageName?.take(256), dedupeKey = dedupeKey.take(300),
            detectorScore = detectorScore?.coerceIn(0, 100), forensicReasons = forensicReasons, forensicFacts = forensicFacts,
        )
        try {
            store.append(event)
        } catch (error: Exception) {
            reportXdrPersistenceFailure("event_write_failed", error)
            return false
        }
        try {
            evidence.append(EvidenceEvent("xdr.${category.name.lowercase()}", severity.name.lowercase(), event.subject,
                "title=${event.title}; risk=${event.riskPoints}; source=${event.source}; ${event.detail}".take(1900)))
        } catch (error: Exception) {
            reportEvidencePersistenceFailure(error)
        }
        return true
    }

    private fun reportXdrPersistenceFailure(code: String, error: Throwable) {
        try {
            runtimeState.recordXdrPersistenceFailure(code)
        } catch (stateError: RuntimeException) {
            RuntimeFailureLog.nonCritical("xdr-state-report", stateError)
        }
        RuntimeFailureLog.nonCritical("xdr-event-store", error)
    }

    private fun reportEvidencePersistenceFailure(error: Throwable) {
        try {
            runtimeState.recordEvidencePersistenceFailure(EvidenceWriteFailureClassifier.code(error))
        } catch (stateError: RuntimeException) {
            RuntimeFailureLog.nonCritical("xdr-evidence-state-report", stateError)
        }
        RuntimeFailureLog.nonCritical("xdr-evidence", error)
    }

    private fun pruneQuarantine() {
        if (!firewallPolicy.integrityOk()) return
        val installed = firewallPolicy.installedPackageNames() ?: return
        var changed = false
        firewallPolicy.quarantinedPackages().filterNot { it in installed }.forEach {
            if (firewallPolicy.setQuarantined(it, false)) changed = true
        }
        if (changed) NativeGaiaNet.syncPackageEgressQuarantine(firewallPolicy.quarantinedPackages())
    }

    companion object {
        private const val INCIDENT_VISIBILITY_THRESHOLD = 35
    }
}
