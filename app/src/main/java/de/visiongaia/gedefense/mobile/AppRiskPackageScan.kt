package de.visiongaia.gedefense.mobile

import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import de.visiongaia.gedefense.mobile.core.ThreatIndex

internal data class AppRiskScanOutcome(
    val result: AppRiskResult?,
    val deepInspected: Boolean,
    val budgetLimited: Boolean,
    val cacheRecord: AppPackageCacheRecord?,
)

internal class AppRiskPackageScanner(
    private val metadata: AppRiskMetadataAnalyzer,
    private val apk: AppRiskApkAnalyzer,
    private val approvals: AppApprovalStore,
) {
    fun scanOne(
        light: PackageInfo,
        app: ApplicationInfo,
        index: ThreatIndex,
        budget: AppRiskApkAnalyzer.ScanBudget,
        cached: AppPackageCacheRecord?,
        cancelled: () -> Boolean,
        metrics: AppRiskApkAnalyzer.MetricsAccumulator,
    ): AppRiskScanOutcome {
        appRiskCancelledCheck(cancelled)
        val apks = metadata.packageApks(app)
        val fingerprint = metadata.packageFingerprint(light, apks)
        val now = System.currentTimeMillis()
        if (cached != null && cached.packageName == light.packageName && cached.fingerprint == fingerprint && cached.deepComplete &&
            cached.inspectedAt > 0L && now - cached.inspectedAt in 0..AppRiskLimits.MAX_PACKAGE_CACHE_AGE_MS
        ) {
            metrics.cacheHits.incrementAndGet()
            // Runtime grants and active special capabilities can change without an APK/version change.
            // Re-evaluate cheap PackageManager/AppOps metadata on every cache hit and reuse only the
            // expensive authenticated APK indicator scan.
            val metadataStarted = System.nanoTime()
            val pkg = metadata.detailedPackageInfo(light.packageName) ?: return AppRiskScanOutcome(null, false, true, null)
            val detailedApp = pkg.applicationInfo ?: app
            val findings = metadata.metadataFindings(pkg, detailedApp)
            val installer = metadata.installSource(pkg.packageName)
            val signer = metadata.signerDigest(pkg)
            if (signer == null) findings += AppRiskFinding("signer_identity_unavailable", 18)
            metrics.metadataNanos.addAndGet(System.nanoTime() - metadataStarted)

            val correlationStarted = System.nanoTime()
            val threatMatches = ThreatTokenScanner.correlate(cached.indicators, index, AppRiskLimits.MAX_THREAT_MATCHES)
            metrics.correlationNanos.addAndGet(System.nanoTime() - correlationStarted)
            val assessment = AppRiskAssessment.assess(findings, threatMatches)
            var apkHash = cached.apkSha256
            var hashComplete = true
            if (AppRiskAssessment.requiresForensicHash(assessment, threatMatches) && apkHash == null && metadata.inspectable(apks)) {
                val hash = apk.packageHash(apks, budget, cancelled, metrics)
                apkHash = hash.hash
                hashComplete = hash.complete
            }
            val result = AppRiskAssessment.buildResult(
                approvals = approvals,
                pkg = pkg,
                app = detailedApp,
                label = metadata.applicationLabel(detailedApp, pkg.packageName),
                installer = installer,
                signer = signer,
                apkHash = apkHash,
                baseFindings = findings,
                threatMatches = threatMatches,
                analysisMode = "CACHE_RECORRELATED",
            )
            return AppRiskScanOutcome(
                result = result,
                deepInspected = false,
                budgetLimited = !hashComplete,
                cacheRecord = cached.copy(
                    installer = installer?.take(240),
                    signerSha256 = signer,
                    apkSha256 = apkHash,
                    baseFindings = findings.sortedByDescending { it.weight }.take(AppRiskLimits.MAX_FINDINGS),
                ),
            )
        }

        metrics.cacheMisses.incrementAndGet()
        val metadataStarted = System.nanoTime()
        val pkg = metadata.detailedPackageInfo(light.packageName) ?: return AppRiskScanOutcome(null, false, true, null)
        val detailedApp = pkg.applicationInfo ?: app
        val findings = metadata.metadataFindings(pkg, detailedApp)
        val installer = metadata.installSource(pkg.packageName)
        val signer = metadata.signerDigest(pkg)
        if (signer == null) findings += AppRiskFinding("signer_identity_unavailable", 18)
        metrics.metadataNanos.addAndGet(System.nanoTime() - metadataStarted)

        val isInspectable = metadata.inspectable(apks)
        val threatScan = if (isInspectable && budget.hasStaticBudget()) {
            apk.findEmbeddedThreatIps(apks, index, budget, cancelled, metrics)
        } else {
            AppRiskApkAnalyzer.ThreatScan(emptyList(), emptyList(), complete = false, coverageAvailable = false)
        }
        val assessment = AppRiskAssessment.assess(findings, threatScan.matches)
        val hashOutcome = if (isInspectable && AppRiskAssessment.requiresForensicHash(assessment, threatScan.matches)) {
            apk.packageHash(apks, budget, cancelled, metrics)
        } else {
            AppRiskApkAnalyzer.HashOutcome(null, true)
        }
        val result = AppRiskAssessment.buildResult(
            approvals = approvals,
            pkg = pkg,
            app = detailedApp,
            label = metadata.applicationLabel(detailedApp, pkg.packageName),
            installer = installer,
            signer = signer,
            apkHash = hashOutcome.hash,
            baseFindings = findings,
            threatMatches = threatScan.matches,
            analysisMode = "DEEP",
        )
        val cacheRecord = AppPackageCacheRecord(
            packageName = pkg.packageName,
            fingerprint = fingerprint,
            inspectedAt = now,
            installer = installer?.take(240),
            signerSha256 = signer,
            apkSha256 = hashOutcome.hash,
            baseFindings = findings.sortedByDescending { it.weight }.take(AppRiskLimits.MAX_FINDINGS),
            indicators = threatScan.indicators.take(AppRiskLimits.MAX_CACHED_INDICATORS_PER_PACKAGE),
            deepComplete = threatScan.complete && threatScan.coverageAvailable,
        )
        return AppRiskScanOutcome(
            result = result,
            deepInspected = isInspectable && threatScan.coverageAvailable,
            budgetLimited = isInspectable && (!threatScan.complete || !hashOutcome.complete),
            cacheRecord = cacheRecord,
        )
    }
}
