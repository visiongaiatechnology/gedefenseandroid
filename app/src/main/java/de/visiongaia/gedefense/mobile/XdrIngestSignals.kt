package de.visiongaia.gedefense.mobile

/** Detector ingest: install guard, scan, hardening, behaviour, network, DNS, STYX and file findings. */

internal fun XdrEngine.ingestInstallGuardImpl(
    packageName: String,
    verdict: String,
    riskScore: Int,
    reasonCodes: List<String>,
    suspended: Boolean,
    networkQuarantined: Boolean,
    elapsedMs: Long,
) {
    val safeVerdict = verdict.trim().uppercase().take(32)
    val reasons = reasonCodes.asSequence().map { it.trim().take(96) }.filter { it.isNotEmpty() }.distinct().take(12).toList()
    val severity = when (safeVerdict) {
        "BLOCK" -> XdrSeverity.CRITICAL
        "REVIEW", "INCOMPLETE" -> XdrSeverity.HIGH
        else -> XdrSeverity.INFO
    }
    val points = when (safeVerdict) {
        "BLOCK" -> maxOf(75, riskScore.coerceIn(0, 100))
        "REVIEW" -> maxOf(42, riskScore.coerceIn(0, 100))
        "INCOMPLETE" -> 35
        else -> 0
    }
    emit(
        category = if (safeVerdict == "PASS" || safeVerdict == "FAST_PASS_DEEP_PENDING") XdrCategory.RESPONSE else XdrCategory.MALWARE,
        severity = severity,
        source = "install-guard",
        subject = packageName,
        title = "InstallGuard $safeVerdict",
        detail = "package=$packageName; verdict=$safeVerdict; risk=${riskScore.coerceIn(0, 100)}; suspended=$suspended; network_quarantine=$networkQuarantined; elapsed_ms=${elapsedMs.coerceAtLeast(0L)}; reasons=${reasons.joinToString(",")}",
        riskPoints = points,
        incidentKey = "install:$packageName",
        packageName = packageName,
        dedupeKey = "installguard:$packageName:$safeVerdict:${reasons.joinToString("|")}",
        dedupeMs = if (safeVerdict == "PASS" || safeVerdict == "FAST_PASS_DEEP_PENDING") 10L * 60L * 1000L else 60L * 60L * 1000L,
        detectorScore = riskScore.coerceIn(0, 100),
        forensicReasons = reasons.map { XdrForensicReason(it, if (safeVerdict == "BLOCK") 20 else 8) },
        forensicFacts = listOf(
            XdrForensicFact("install_guard_verdict", safeVerdict),
            XdrForensicFact("network_quarantined", networkQuarantined.toString()),
            XdrForensicFact("package_suspended", suspended.toString()),
            XdrForensicFact("scan_elapsed_ms", elapsedMs.coerceAtLeast(0L).toString()),
        ),
    )
}

internal fun XdrEngine.ingestIntegrityImpl(snapshot: IntegritySnapshot) {
    if (snapshot.ok) return
    val codes = snapshot.issues.joinToString(",") { it.code }.take(420)
    emit(
        category = XdrCategory.INTEGRITY,
        severity = XdrSeverity.CRITICAL,
        source = "integrity",
        subject = "GeDefense integrity",
        title = "Application integrity degraded",
        detail = "state=${snapshot.state}; issues=$codes",
        riskPoints = 90,
        incidentKey = "integrity:local",
        dedupeKey = "integrity:${snapshot.state}:$codes",
        dedupeMs = 30L * 60L * 1000L,
    )
}

internal fun XdrEngine.ingestAppScanImpl(snapshot: AppScanSnapshot) {
    if (snapshot.state != "COMPLETE") return
    snapshot.results
        .filter { maxOf(it.capabilityScore, it.heuristicScore) >= 20 || it.threatMatches.isNotEmpty() || it.approvalState == AppApprovalState.STALE }
        .take(48)
        .forEach { result ->
            val blocking = result.threatMatches.any { it.endsWith(":BLOCK") }
            val correlated = result.threatMatches.any { it.endsWith(":CORRELATE") }
            val staticContextScore = maxOf(result.capabilityScore, result.heuristicScore).coerceIn(0, 100)
            val points = when {
                blocking -> 72
                correlated -> 42
                result.approvalState == AppApprovalState.APPROVED -> 4
                result.approvalState == AppApprovalState.STALE -> 28
                else -> (8 + staticContextScore / 4).coerceIn(8, 24)
            }
            val severity = when {
                blocking -> XdrSeverity.CRITICAL
                correlated -> XdrSeverity.HIGH
                result.approvalState == AppApprovalState.STALE -> XdrSeverity.MEDIUM
                points >= 20 -> XdrSeverity.MEDIUM
                else -> XdrSeverity.LOW
            }
            val findings = result.findings.joinToString(",") { "${it.code}:${it.weight}" }.take(700)
            val reasons = result.findings.map { XdrForensicReason(code = it.code, points = it.weight) }
            val rawScannerScore = reasons.sumOf { it.points }.coerceIn(0, 100)
            val facts = buildList {
                add(XdrForensicFact("package", result.packageName))
                if (result.versionName.isNotBlank()) add(XdrForensicFact("version", result.versionName))
                add(XdrForensicFact("installer", result.installer ?: "unknown"))
                add(XdrForensicFact("risk_level", result.riskLevel.name))
                add(XdrForensicFact("confidence", result.confidence.name))
                add(XdrForensicFact("capability_score", result.capabilityScore.toString()))
                add(XdrForensicFact("scanner_raw_score", rawScannerScore.toString()))
                add(XdrForensicFact("effective_static_score", result.riskScore.toString()))
                add(XdrForensicFact("approval_state", result.approvalState.name))
                add(XdrForensicFact("analysis_mode", result.analysisMode))
                result.signerSha256?.takeIf { it.isNotBlank() }?.let { add(XdrForensicFact("signer_sha256", it)) }
                result.apkSha256?.takeIf { it.isNotBlank() }?.let { add(XdrForensicFact("apk_sha256", it)) }
                if (result.threatMatches.isNotEmpty()) add(XdrForensicFact("threat_matches", result.threatMatches.joinToString(" | ").take(700)))
            }
            emit(
                category = XdrCategory.MALWARE,
                severity = severity,
                source = "app-scanner",
                subject = result.label,
                title = when {
                    blocking -> "Threat-intelligence match in application"
                    correlated -> "Correlated application indicator"
                    result.approvalState == AppApprovalState.STALE -> "Approved application changed"
                    else -> "Application capability context"
                },
                detail = "package=${result.packageName}; capability_score=${result.capabilityScore}; effective_static_score=${result.riskScore}; approval=${result.approvalState}; confidence=${result.confidence}; analysis=${result.analysisMode}; findings=$findings; threat_matches=${result.threatMatches.size}",
                riskPoints = points,
                incidentKey = "app:${result.packageName}",
                packageName = result.packageName,
                dedupeKey = "appscan:${result.packageName}:${result.capabilityScore}:${result.approvalState}:$findings",
                dedupeMs = 6L * 60L * 60L * 1000L,
                detectorScore = rawScannerScore,
                forensicReasons = reasons,
                forensicFacts = facts,
            )
        }
}

internal fun XdrEngine.ingestHardeningImpl(snapshot: HardeningSnapshot) {
    if (snapshot.checkedAtMillis <= 0L) return
    // Resolved posture findings must stop contributing to incidents immediately instead of
    // lingering for the seven-day event window. The authenticated event store remains the
    // source of truth; only events for a finding that now passes are removed.
    snapshot.findings.filter { it.status == HardeningStatus.PASS }.forEach { finding ->
        store.removeEvents("hardening:${finding.id}:", "hardening")
    }
    snapshot.findings.asSequence()
        .filter { it.status == HardeningStatus.FAIL || (it.status == HardeningStatus.REVIEW && it.severity >= HardeningSeverity.MEDIUM) }
        .take(16)
        .forEach { finding ->
            val severity = when (finding.severity) {
                HardeningSeverity.CRITICAL -> XdrSeverity.CRITICAL
                HardeningSeverity.HIGH -> XdrSeverity.HIGH
                HardeningSeverity.MEDIUM -> XdrSeverity.MEDIUM
                HardeningSeverity.LOW -> XdrSeverity.LOW
                HardeningSeverity.INFO -> XdrSeverity.INFO
            }
            val risk = when (finding.severity) {
                HardeningSeverity.CRITICAL -> 56
                HardeningSeverity.HIGH -> 38
                HardeningSeverity.MEDIUM -> 20
                HardeningSeverity.LOW -> 8
                HardeningSeverity.INFO -> 2
            }
            emit(
                category = XdrCategory.SYSTEM,
                severity = severity,
                source = "hardening",
                subject = "Local device posture",
                title = finding.title,
                detail = "status=${finding.status}; evidence=${finding.evidence}; remediation=${finding.remediation}".take(1100),
                riskPoints = risk,
                incidentKey = "system:hardening",
                dedupeKey = "hardening:${finding.id}:${finding.status}:${finding.evidence}",
                dedupeMs = 12L * 60L * 60L * 1000L,
            )
        }
}

internal fun XdrEngine.ingestDeviceScanImpl(snapshot: DeviceScanSnapshot) {
    if (snapshot.state != "COMPLETE") return
    ingestIntegrity(snapshot.integrity)
    ingestAppScan(snapshot.apps)
    snapshot.storage.results.filter { it.riskLevel == FileRiskLevel.HIGH || it.riskLevel == FileRiskLevel.SEVERE }.take(24).forEach { result ->
        val severe = result.riskLevel == FileRiskLevel.SEVERE
        emit(
            category = XdrCategory.MALWARE,
            severity = if (severe) XdrSeverity.CRITICAL else XdrSeverity.HIGH,
            source = "storage-scanner",
            subject = result.displayName,
            title = if (severe) "Severe file risk detected" else "High file risk detected",
            detail = "path=${result.path}; score=${result.riskScore}; kind=${result.kind}; threat_matches=${result.threatMatches.size}",
            riskPoints = if (severe) 68 else 45,
            incidentKey = "file:${result.sha256 ?: result.path}",
            dedupeKey = "filescan:${result.sha256 ?: result.path}:${result.riskScore}",
            dedupeMs = 6L * 60L * 60L * 1000L,
        )
    }
}

internal fun XdrEngine.recordBehaviorAnomalyImpl(anomaly: BehaviorAnomaly): Boolean = emit(
    category = XdrCategory.BEHAVIOR,
    severity = anomaly.severity,
    source = "behavior-engine",
    subject = anomaly.label.ifBlank { anomaly.packageName },
    title = anomaly.title,
    detail = "type=${anomaly.type}; package=${anomaly.packageName}; confidence=${anomaly.confidence}; baseline_observations=${anomaly.baselineObservations}; ${anomaly.detail}",
    riskPoints = behaviorRiskPoints(anomaly),
    incidentKey = "app:${anomaly.packageName}",
    packageName = anomaly.packageName,
    dedupeKey = "behavior:${anomaly.packageName}:${anomaly.type}:${anomaly.fingerprint}",
    dedupeMs = 30L * 60L * 1000L,
    detectorScore = anomaly.confidence,
    forensicReasons = listOf(XdrForensicReason("behavior_${anomaly.type.name.lowercase()}", anomaly.riskPoints, "confidence=${anomaly.confidence}")),
    forensicFacts = listOf(
        XdrForensicFact("behavior_type", anomaly.type.name),
        XdrForensicFact("behavior_confidence", anomaly.confidence.toString()),
        XdrForensicFact("baseline_observations", anomaly.baselineObservations.toString()),
    ),
)

private fun behaviorRiskPoints(anomaly: BehaviorAnomaly): Int {
    // Confidence modulates behavioral weight, but a high-confidence runtime anomaly remains an
    // independent signal. Low-confidence early-learning observations cannot dominate XDR.
    val confidence = anomaly.confidence.coerceIn(0, 100)
    val scaled = (anomaly.riskPoints * (60 + confidence)) / 160
    return scaled.coerceIn(8, anomaly.riskPoints.coerceIn(8, 100))
}

/**
 * Encrypted ClientHello is rare enough to surface as a zero-risk forensic observation. It is
 * diagnostic context only and must never raise the XDR score or trigger a block by itself.
 */
internal fun XdrEngine.recordClientHelloEchImpl(owner: String, transport: String, alpn: String?, ja4: String, ja3: String) {
    val packageName = owner.takeIf { it.contains('.') && !it.startsWith("uid-") }
    emit(
        category = XdrCategory.NETWORK,
        severity = XdrSeverity.INFO,
        source = "gaianet",
        subject = packageName ?: owner,
        title = "Encrypted ClientHello observed",
        detail = "transport=${transport.take(8)}; alpn=${alpn?.take(32) ?: "-"}; ja4=${ja4.take(64)}; ja3=${ja3.take(64)}",
        riskPoints = 0,
        incidentKey = packageName?.let { "app:$it" } ?: "network:${owner.take(120)}",
        packageName = packageName,
        dedupeKey = "ech:$owner:$transport:${ja4.take(64)}",
        dedupeMs = 24L * 60L * 60L * 1000L,
    )
}

internal fun XdrEngine.recordDnsTunnelImpl(finding: DnsTunnelFinding): Boolean {
    val packageName = finding.packageName.takeIf { it.contains('.') && !it.startsWith("uid-") }
    return emit(
        category = XdrCategory.NETWORK,
        severity = XdrSeverity.HIGH,
        source = "dns-tunnel",
        subject = packageName ?: finding.domain,
        title = "DNS tunnelling pattern (XDR.DNS_TUNNEL)",
        detail = "domain=${finding.domain.take(253)}; signals=${finding.signals.joinToString(",")}; " +
            "entropy=${"%.2f".format(java.util.Locale.ROOT, finding.entropy)}; " +
            "zipf=${"%.2f".format(java.util.Locale.ROOT, finding.zipfRatio)}; queries=${finding.queries}; " +
            "subdomains=${finding.distinctSubdomains}; txt_share=${"%.2f".format(java.util.Locale.ROOT, finding.txtNullShare)}; " +
            "hourly=${finding.hourlyDistinct}",
        riskPoints = 70,
        incidentKey = packageName?.let { "app:$it" } ?: "dns:${finding.domain.take(120)}",
        packageName = packageName,
        dedupeKey = "dns-tunnel:${finding.domain}",
        dedupeMs = 60L * 60L * 1000L,
        forensicFacts = listOf(
            XdrForensicFact("xdr_rule", "XDR.DNS_TUNNEL"),
            XdrForensicFact("dns_domain", finding.domain.take(253)),
            XdrForensicFact("dns_signals", finding.signals.joinToString(",")),
            XdrForensicFact("dns_samples", finding.sampleSubdomains.joinToString(",").take(300)),
        ),
    )
}

internal fun XdrEngine.recordStyxFindingImpl(finding: StyxFinding): Boolean {
    val packageName = finding.packageName.takeIf { it.contains('.') && !it.startsWith("uid-") }
    return emit(
        category = XdrCategory.BEHAVIOR,
        severity = finding.severity,
        source = "styx",
        subject = packageName ?: finding.packageName,
        title = finding.title,
        detail = finding.detail,
        riskPoints = finding.riskPoints,
        incidentKey = packageName?.let { "app:$it" } ?: "network:${finding.packageName.take(120)}",
        packageName = packageName,
        detectorScore = finding.confidence,
        dedupeKey = "styx:${finding.ruleId}:${finding.packageName}",
        dedupeMs = 30L * 60L * 1000L,
    )
}

internal fun XdrEngine.recordThreatBlockImpl(owner: String, destination: String, protocol: Int, port: Int) {
    val packageName = owner.takeIf { it.contains('.') && !it.startsWith("uid-") }
    emit(
        category = XdrCategory.NETWORK,
        severity = XdrSeverity.HIGH,
        source = "gaianet",
        subject = packageName ?: owner,
        title = "Threat-intelligence network block",
        detail = "destination=${destination.take(160)}; protocol=$protocol; port=$port",
        riskPoints = 42,
        incidentKey = packageName?.let { "app:$it" } ?: "network:${owner.take(120)}",
        packageName = packageName,
        dedupeKey = "net:$owner:$destination:$protocol:$port",
        dedupeMs = 15L * 60L * 1000L,
    )
}
