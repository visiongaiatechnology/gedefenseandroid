package de.visiongaia.gedefense.mobile

import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo

internal object AppRiskAssessment {
    data class Assessment(
        val rawScore: Int,
        val score: Int,
        val level: AppRiskLevel,
        val confidence: AppRiskConfidence,
    )

    fun assess(
        baseFindings: List<AppRiskFinding>,
        threatMatches: List<String>,
        threatFindingsAlreadyAdded: Boolean = false,
    ): Assessment {
        val findings = if (threatFindingsAlreadyAdded) {
            baseFindings
        } else {
            buildList {
                addAll(baseFindings)
                if (threatMatches.any { it.endsWith(":BLOCK") }) add(AppRiskFinding("embedded_blocklist_endpoint", 60))
                if (threatMatches.any { it.endsWith(":CORRELATE") }) add(AppRiskFinding("embedded_correlated_endpoint", 25))
            }
        }
        val raw = findings.sumOf { it.weight }.coerceIn(0, 100)
        val blockingEvidence = threatMatches.any { it.endsWith(":BLOCK") }
        val correlatedEvidence = threatMatches.any { it.endsWith(":CORRELATE") }
        // Capabilities are context, not a malware verdict. They remain available for forensics but
        // stay below the user-visible incident threshold until an independent signal arrives.
        val calibrated = when {
            blockingEvidence -> maxOf(85, raw)
            correlatedEvidence -> maxOf(48, minOf(raw, 62))
            else -> minOf(raw, AppRiskLimits.HEURISTIC_ONLY_SCORE_CAP)
        }.coerceIn(0, 100)
        val level = when {
            calibrated >= 80 -> AppRiskLevel.SEVERE
            calibrated >= 60 -> AppRiskLevel.HIGH
            calibrated >= AppRiskScanner.USER_VISIBLE_REVIEW_THRESHOLD -> AppRiskLevel.REVIEW
            else -> AppRiskLevel.LOW
        }
        val confidence = when {
            blockingEvidence -> AppRiskConfidence.HIGH
            correlatedEvidence -> AppRiskConfidence.MEDIUM
            else -> AppRiskConfidence.LOW
        }
        return Assessment(raw, calibrated, level, confidence)
    }

    fun requiresForensicHash(assessment: Assessment, threatMatches: List<String>): Boolean =
        assessment.score >= 20 || threatMatches.isNotEmpty()

    fun buildResult(
        approvals: AppApprovalStore,
        pkg: PackageInfo,
        app: ApplicationInfo,
        label: String,
        installer: String?,
        signer: String?,
        apkHash: String?,
        baseFindings: List<AppRiskFinding>,
        threatMatches: List<String>,
        analysisMode: String,
    ): AppRiskResult {
        val findings = ArrayList<AppRiskFinding>(baseFindings)
        if (installer.isNullOrBlank()) findings += AppRiskFinding("unknown_install_source", 2)
        if (threatMatches.any { it.endsWith(":BLOCK") }) findings += AppRiskFinding("embedded_blocklist_endpoint", 60)
        if (threatMatches.any { it.endsWith(":CORRELATE") }) findings += AppRiskFinding("embedded_correlated_endpoint", 25)
        val assessment = assess(findings, threatMatches, threatFindingsAlreadyAdded = true)
        val capabilityScore = baseFindings.asSequence()
            .filter { it.code in AppRiskLimits.CAPABILITY_FINDING_CODES }
            .sumOf { it.weight }
            .coerceIn(0, 100)
        val approvalState = approvals.status(pkg.packageName, signer, findings.map { it.code }.toSet())
        val adjusted = if (approvalState == AppApprovalState.APPROVED && threatMatches.isEmpty()) {
            assessment.copy(
                score = minOf(assessment.score, AppRiskLimits.APPROVED_CAPABILITY_SCORE_CAP),
                level = AppRiskLevel.LOW,
                confidence = AppRiskConfidence.LOW,
            )
        } else assessment
        return AppRiskResult(
            packageName = pkg.packageName,
            label = label,
            uid = app.uid,
            versionName = pkg.versionName?.take(80) ?: "",
            installer = installer?.take(160),
            systemApp = app.flags and ApplicationInfo.FLAG_SYSTEM != 0,
            capabilityScore = capabilityScore,
            riskScore = adjusted.score,
            riskLevel = adjusted.level,
            confidence = adjusted.confidence,
            heuristicScore = assessment.rawScore,
            analysisMode = analysisMode,
            approvalState = approvalState,
            apkSha256 = apkHash,
            signerSha256 = signer,
            threatMatches = threatMatches.take(AppRiskLimits.MAX_THREAT_MATCHES),
            findings = findings.sortedByDescending { it.weight }.take(AppRiskLimits.MAX_FINDINGS),
        )
    }
}
