package de.visiongaia.gedefense.mobile

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import de.visiongaia.gedefense.mobile.core.ThreatIndex
import java.security.MessageDigest
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Bounded local app-risk scanner with authenticated whole-package incremental state.
 *
 * A lightweight package fingerprint (package/version/update-time + APK/split metadata) gates reuse.
 * Unchanged packages never reopen their APK ZIPs: cached static indicators are authenticated and are
 * re-correlated against the current ThreatIndex on every scan. Changed/new packages are deep-scanned
 * in a bounded worker pool. Full APK hashing is deferred until a package has review-worthy evidence,
 * avoiding a second whole-file read for clean packages.
 */
class AppRiskScanner(context: Context, val approvals: AppApprovalStore = AppApprovalStore(context)) {
    private val appContext = context.applicationContext
    private val cache = AppRiskCacheStore(appContext)
    private val metadata = AppRiskMetadataAnalyzer(appContext)
    private val packageScanner = AppRiskPackageScanner(metadata, AppRiskApkAnalyzer, approvals)

    fun hasReusableCache(): Boolean = cache.load().isNotEmpty()

    /**
     * Reconstructs the previous app-analysis from the authenticated 0.19+/0.20 package cache
     * without starting a deep APK scan. This path is intentionally read-only: if even one current
     * user package cannot be proven to match a complete cached package fingerprint, restoration
     * aborts and the caller falls back to an explicit fresh scan.
     *
     * Unlike [scan], this method is not synchronized. Startup restoration must never hold the
     * full-scan monitor and make a user-triggered device scan appear stuck in Integrity Guard.
     */
    fun restoreFromAuthenticatedCache(
        index: ThreatIndex,
        cancelled: () -> Boolean = { false },
        timeoutMillis: Long = RESTORE_TIMEOUT_MS,
    ): AppScanSnapshot? {
        val startedNanos = System.nanoTime()
        val timeoutNanos = TimeUnit.MILLISECONDS.toNanos(timeoutMillis.coerceIn(250L, RESTORE_TIMEOUT_MS))
        val deadlineNanos = startedNanos + timeoutNanos
        fun abortRequested(): Boolean = Thread.currentThread().isInterrupted || cancelled() || System.nanoTime() >= deadlineNanos

        val previous = cache.load()
        if (previous.isEmpty() || abortRequested()) return null

        val queryStarted = System.nanoTime()
        val all = try { metadata.installedPackagesLight().sortedBy { it.packageName }.take(AppRiskLimits.MAX_PACKAGES + 1) } catch (_: RuntimeException) { return null }
        val packageQueryMs = appRiskNanosToMillis(System.nanoTime() - queryStarted)
        if (abortRequested()) return null
        val truncated = all.size > AppRiskLimits.MAX_PACKAGES
        val selected = all.take(AppRiskLimits.MAX_PACKAGES)
        val userPackages = selected.filter { pkg ->
            val app = pkg.applicationInfo ?: return@filter false
            app.flags and ApplicationInfo.FLAG_SYSTEM == 0 || app.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP != 0
        }

        val results = ArrayList<AppRiskResult>(userPackages.size)
        var metadataNanos = 0L
        var correlationNanos = 0L
        var restoredAt = 0L

        for (light in userPackages) {
            if (abortRequested()) return null
            val app = light.applicationInfo ?: return null
            val cached = previous[light.packageName] ?: return null
            val now = System.currentTimeMillis()
            if (!cached.deepComplete || cached.inspectedAt <= 0L || now - cached.inspectedAt !in 0..AppRiskLimits.MAX_PACKAGE_CACHE_AGE_MS) return null
            val apks = metadata.packageApks(app)
            if (cached.fingerprint != metadata.packageFingerprint(light, apks)) return null

            val metadataStarted = System.nanoTime()
            val pkg = metadata.detailedPackageInfo(light.packageName) ?: return null
            val detailedApp = pkg.applicationInfo ?: app
            val findings = metadata.metadataFindings(pkg, detailedApp)
            val installer = metadata.installSource(pkg.packageName)
            val signer = metadata.signerDigest(pkg) ?: return null
            // A signer change invalidates restoration even if filesystem metadata happened to collide.
            if (cached.signerSha256 != null && !MessageDigest.isEqual(
                    cached.signerSha256.toByteArray(Charsets.US_ASCII),
                    signer.toByteArray(Charsets.US_ASCII),
                )) return null
            metadataNanos += System.nanoTime() - metadataStarted

            val correlationStarted = System.nanoTime()
            val threatMatches = ThreatTokenScanner.correlate(cached.indicators, index, AppRiskLimits.MAX_THREAT_MATCHES)
            correlationNanos += System.nanoTime() - correlationStarted
            results += AppRiskAssessment.buildResult(
                approvals = approvals,
                pkg = pkg,
                app = detailedApp,
                label = metadata.applicationLabel(detailedApp, pkg.packageName),
                installer = installer,
                signer = signer,
                apkHash = cached.apkSha256,
                baseFindings = findings,
                threatMatches = threatMatches,
                analysisMode = "RESTORED_CACHE",
            )
            restoredAt = maxOf(restoredAt, cached.inspectedAt)
        }

        if (abortRequested()) return null
        val sorted = results.sortedWith(compareByDescending<AppRiskResult> { it.riskScore }.thenBy { it.packageName })
        val elapsedMs = appRiskNanosToMillis(System.nanoTime() - startedNanos)
        return AppScanSnapshot(
            state = "COMPLETE",
            scannedAtMillis = restoredAt.coerceAtLeast(1L),
            scannedPackages = selected.size,
            userPackages = userPackages.size,
            deepScannedPackages = 0,
            highRiskPackages = sorted.count { it.riskLevel == AppRiskLevel.HIGH || it.riskLevel == AppRiskLevel.SEVERE },
            threatMatchedPackages = sorted.count { it.threatMatches.isNotEmpty() },
            truncated = truncated,
            results = sorted.take(AppRiskLimits.MAX_RESULTS),
            metrics = AppScanMetrics(
                elapsedMs = elapsedMs,
                packageQueryMs = packageQueryMs,
                metadataMs = appRiskNanosToMillis(metadataNanos),
                staticAnalysisMs = 0L,
                hashingMs = 0L,
                correlationMs = appRiskNanosToMillis(correlationNanos),
                cacheHits = userPackages.size,
                cacheMisses = 0,
                bytesStaticScanned = 0L,
                bytesHashed = 0L,
            ),
        )
    }

    /**
     * Cheap first-stage install verdict. This never hashes or opens APK payload entries. It uses
     * PackageManager-parsed manifest/capability state, installer identity, signer identity and,
     * only when the exact package fingerprint already has authenticated complete static evidence,
     * re-correlates that cached evidence against the current ThreatIndex. A metadata-only PASS is
     * therefore a release-to-background-deep-scan decision, not a final malware-clean claim.
     */
    @Synchronized
    fun fastScanPackage(packageName: String, index: ThreatIndex): AppFastScanResult {
        val started = System.nanoTime()
        if (!AppRiskLimits.PACKAGE_NAME_PATTERN.matches(packageName)) {
            return AppFastScanResult(null, false, false, 0L)
        }
        val light = try {
            metadata.packageInfoLight(packageName)
        } catch (_: Exception) {
            return AppFastScanResult(null, false, false, appRiskNanosToMillis(System.nanoTime() - started))
        }
        val app = light.applicationInfo
            ?: return AppFastScanResult(null, false, false, appRiskNanosToMillis(System.nanoTime() - started))
        val pkg = metadata.detailedPackageInfo(packageName)
            ?: return AppFastScanResult(null, false, false, appRiskNanosToMillis(System.nanoTime() - started))
        val detailedApp = pkg.applicationInfo ?: app
        val findings = metadata.metadataFindings(pkg, detailedApp)
        val installer = metadata.installSource(packageName)
        val signer = metadata.signerDigest(pkg)
        if (signer == null) findings += AppRiskFinding("signer_identity_unavailable", 18)

        val apks = metadata.packageApks(detailedApp)
        val fingerprint = metadata.packageFingerprint(light, apks)
        val cached = cache.load()[packageName]
        val exactReusable = cached != null && cached.fingerprint == fingerprint && cached.deepComplete &&
            cached.inspectedAt > 0L && System.currentTimeMillis() - cached.inspectedAt in 0..AppRiskLimits.MAX_PACKAGE_CACHE_AGE_MS
        val threatMatches = if (exactReusable) {
            ThreatTokenScanner.correlate(cached!!.indicators, index, AppRiskLimits.MAX_THREAT_MATCHES)
        } else emptyList()
        // "Continuity" means continuity with previously authenticated local evidence. A brand-new
        // package that merely has a readable signer is not released before deep inspection.
        val signerContinuity = signer != null && cached?.signerSha256 != null && cached.signerSha256 == signer
        val result = AppRiskAssessment.buildResult(
            approvals = approvals,
            pkg = pkg,
            app = detailedApp,
            label = metadata.applicationLabel(detailedApp, packageName),
            installer = installer,
            signer = signer,
            apkHash = if (exactReusable) cached?.apkSha256 else null,
            baseFindings = findings,
            threatMatches = threatMatches,
            analysisMode = if (exactReusable) "FAST_CACHE_RECORRELATED" else "FAST_METADATA",
        )
        return AppFastScanResult(
            result = result,
            deepEvidenceReusable = exactReusable,
            signerContinuity = signerContinuity,
            elapsedMs = appRiskNanosToMillis(System.nanoTime() - started),
        )
    }

    /**
     * Priority scan for one newly installed or updated package. This reuses the authenticated
     * incremental cache but applies a smaller per-package byte budget so installation protection
     * does not turn into a multi-minute foreground stall. The expensive whole-device scan remains
     * available independently.
     */
    @Synchronized
    fun scanPackage(
        packageName: String,
        index: ThreatIndex,
        cancelled: () -> Boolean = { false },
    ): AppPackageScanResult {
        val started = System.nanoTime()
        if (!AppRiskLimits.PACKAGE_NAME_PATTERN.matches(packageName)) {
            return AppPackageScanResult(null, deepInspected = false, budgetLimited = true, elapsedMs = 0L)
        }
        val light = try {
            metadata.packageInfoLight(packageName)
        } catch (_: PackageManager.NameNotFoundException) {
            return AppPackageScanResult(null, deepInspected = false, budgetLimited = false, elapsedMs = appRiskNanosToMillis(System.nanoTime() - started))
        } catch (_: RuntimeException) {
            return AppPackageScanResult(null, deepInspected = false, budgetLimited = true, elapsedMs = appRiskNanosToMillis(System.nanoTime() - started))
        }
        val app = light.applicationInfo
            ?: return AppPackageScanResult(null, deepInspected = false, budgetLimited = true, elapsedMs = appRiskNanosToMillis(System.nanoTime() - started))
        val previous = cache.load()
        val metrics = AppRiskApkAnalyzer.MetricsAccumulator()
        val budget = AppRiskApkAnalyzer.ScanBudget(metrics, AppRiskLimits.INSTALL_SCAN_HASH_BYTES, AppRiskLimits.INSTALL_SCAN_STATIC_BYTES)
        val outcome = try {
            packageScanner.scanOne(light, app, index, budget, previous[packageName], cancelled, metrics)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            return AppPackageScanResult(null, deepInspected = false, budgetLimited = true, elapsedMs = appRiskNanosToMillis(System.nanoTime() - started))
        }
        outcome.cacheRecord?.let { record ->
            val merged = LinkedHashMap(previous)
            merged[packageName] = record
            cache.save(merged.values)
        }
        return AppPackageScanResult(
            result = outcome.result,
            deepInspected = outcome.deepInspected,
            budgetLimited = outcome.budgetLimited,
            elapsedMs = appRiskNanosToMillis(System.nanoTime() - started),
        )
    }

    @Synchronized
    fun scan(
        index: ThreatIndex,
        cancelled: () -> Boolean = { false },
        onProgress: (processed: Int, total: Int, label: String) -> Unit = { _, _, _ -> },
    ): AppScanSnapshot {
        val scanStarted = System.nanoTime()
        val metrics = AppRiskApkAnalyzer.MetricsAccumulator()
        val queryStarted = System.nanoTime()
        val all = metadata.installedPackagesLight().sortedBy { it.packageName }.take(AppRiskLimits.MAX_PACKAGES + 1)
        metrics.packageQueryNanos.addAndGet(System.nanoTime() - queryStarted)
        val truncated = all.size > AppRiskLimits.MAX_PACKAGES
        val selected = all.take(AppRiskLimits.MAX_PACKAGES)
        val userPackages = selected.filter { pkg ->
            val app = pkg.applicationInfo ?: return@filter false
            app.flags and ApplicationInfo.FLAG_SYSTEM == 0 || app.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP != 0
        }
        val previous = cache.load()
        val nextPackages = ConcurrentHashMap<String, AppPackageCacheRecord>(minOf(userPackages.size, AppRiskLimits.MAX_PACKAGES))
        val results = Collections.synchronizedList(ArrayList<AppRiskResult>(userPackages.size))
        val budget = AppRiskApkAnalyzer.ScanBudget(metrics)
        val processed = AtomicInteger(0)
        val deepScanned = AtomicInteger(0)
        val bounded = java.util.concurrent.atomic.AtomicBoolean(truncated)
        val cursor = AtomicInteger(0)
        val progress = AppRiskApkAnalyzer.ProgressGate(onProgress)
        val workers = workerCount(userPackages.size)
        val executor = BoundedExecutors.direct("gedefense-app-scan", workers)
        val futures = (0 until workers).map {
            executor.submit {
                while (true) {
                    appRiskCancelledCheck(cancelled)
                    val i = cursor.getAndIncrement()
                    if (i >= userPackages.size) break
                    val light = userPackages[i]
                    val app = light.applicationInfo ?: continue
                    try {
                        val outcome = packageScanner.scanOne(light, app, index, budget, previous[light.packageName], cancelled, metrics)
                        outcome.cacheRecord?.let { nextPackages[light.packageName] = it }
                        outcome.result?.let(results::add)
                        if (outcome.deepInspected) deepScanned.incrementAndGet()
                        if (outcome.budgetLimited) bounded.set(true)
                    } catch (e: InterruptedException) {
                        throw e
                    } catch (_: Exception) {
                        bounded.set(true)
                    } finally {
                        val done = processed.incrementAndGet()
                        progress.emit(done, userPackages.size, light.packageName)
                    }
                }
            }
        }
        try {
            for (future in futures) future.get()
        } catch (e: ExecutionException) {
            val cause = e.cause
            if (cause is InterruptedException) throw cause
            throw (cause ?: e)
        } finally {
            futures.forEach { if (!it.isDone) it.cancel(true) }
            executor.shutdownNow()
        }
        cache.save(nextPackages.values)
        val sorted = results.toList().sortedWith(compareByDescending<AppRiskResult> { it.riskScore }.thenBy { it.packageName })
        val elapsed = appRiskNanosToMillis(System.nanoTime() - scanStarted)
        return AppScanSnapshot(
            state = "COMPLETE",
            scannedAtMillis = System.currentTimeMillis(),
            scannedPackages = selected.size,
            userPackages = userPackages.size,
            deepScannedPackages = deepScanned.get(),
            highRiskPackages = sorted.count { it.riskLevel == AppRiskLevel.HIGH || it.riskLevel == AppRiskLevel.SEVERE },
            threatMatchedPackages = sorted.count { it.threatMatches.isNotEmpty() },
            truncated = bounded.get(),
            results = sorted.take(AppRiskLimits.MAX_RESULTS),
            metrics = metrics.snapshot(elapsed),
        )
    }

    private fun workerCount(packageCount: Int): Int {
        if (packageCount <= 1) return 1
        val cores = Runtime.getRuntime().availableProcessors().coerceAtLeast(1)
        return minOf(AppRiskLimits.MAX_APP_WORKERS, maxOf(AppRiskLimits.MIN_APP_WORKERS, cores / 2), packageCount)
    }

    companion object {
        private const val RESTORE_TIMEOUT_MS = 8_000L
        const val USER_VISIBLE_REVIEW_THRESHOLD = 35
    }
}
