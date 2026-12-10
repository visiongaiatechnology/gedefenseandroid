package de.visiongaia.gedefense.mobile

enum class AppRiskLevel { LOW, REVIEW, HIGH, SEVERE }
enum class AppRiskConfidence { LOW, MEDIUM, HIGH }
enum class AppApprovalState { NONE, APPROVED, STALE }

data class AppRiskFinding(val code: String, val weight: Int)

data class AppScanMetrics(
    val elapsedMs: Long,
    val packageQueryMs: Long,
    val metadataMs: Long,
    val staticAnalysisMs: Long,
    val hashingMs: Long,
    val correlationMs: Long,
    val cacheHits: Int,
    val cacheMisses: Int,
    val bytesStaticScanned: Long,
    val bytesHashed: Long,
) {
    companion object {
        fun empty() = AppScanMetrics(0L, 0L, 0L, 0L, 0L, 0L, 0, 0, 0L, 0L)
    }
}

data class AppRiskResult(
    val packageName: String,
    val label: String,
    val uid: Int,
    val versionName: String,
    val installer: String?,
    val systemApp: Boolean,
    val capabilityScore: Int,
    val riskScore: Int,
    val riskLevel: AppRiskLevel,
    val confidence: AppRiskConfidence,
    val heuristicScore: Int,
    val analysisMode: String,
    val approvalState: AppApprovalState,
    val apkSha256: String?,
    val signerSha256: String?,
    val threatMatches: List<String>,
    val findings: List<AppRiskFinding>,
)

data class AppPackageScanResult(
    val result: AppRiskResult?,
    val deepInspected: Boolean,
    val budgetLimited: Boolean,
    val elapsedMs: Long,
)

data class AppFastScanResult(
    val result: AppRiskResult?,
    val deepEvidenceReusable: Boolean,
    val signerContinuity: Boolean,
    val elapsedMs: Long,
)

data class AppScanSnapshot(
    val state: String,
    val scannedAtMillis: Long,
    val scannedPackages: Int,
    val userPackages: Int,
    val deepScannedPackages: Int,
    val highRiskPackages: Int,
    val threatMatchedPackages: Int,
    val truncated: Boolean,
    val results: List<AppRiskResult>,
    val metrics: AppScanMetrics = AppScanMetrics.empty(),
) {
    companion object {
        fun idle() = AppScanSnapshot("IDLE", 0L, 0, 0, 0, 0, 0, false, emptyList())
    }
}
