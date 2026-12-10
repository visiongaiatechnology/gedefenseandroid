package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.ThreatIndex
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.ZipFile

internal object AppRiskApkAnalyzer {
    data class ThreatScan(
        val indicators: List<String>,
        val matches: List<String>,
        val complete: Boolean,
        val coverageAvailable: Boolean,
    )

    data class HashOutcome(val hash: String?, val complete: Boolean)

    class ScanBudget(
        private val metrics: MetricsAccumulator,
        hashBytes: Long = AppRiskLimits.MAX_TOTAL_HASH_BYTES,
        staticBytes: Long = AppRiskLimits.MAX_TOTAL_STATIC_SCAN_BYTES,
    ) {
        private val hashRemaining = AtomicLong(hashBytes.coerceIn(0L, AppRiskLimits.MAX_TOTAL_HASH_BYTES))
        private val staticRemaining = AtomicLong(staticBytes.coerceIn(0L, AppRiskLimits.MAX_TOTAL_STATIC_SCAN_BYTES))

        fun reserveHash(bytes: Long): Boolean {
            if (bytes <= 0L) return false
            while (true) {
                val current = hashRemaining.get()
                if (bytes > current) return false
                if (hashRemaining.compareAndSet(current, current - bytes)) return true
            }
        }

        fun hasStaticBudget(): Boolean = staticRemaining.get() > 0L

        fun claimStatic(requested: Int): Int {
            if (requested <= 0) return 0
            while (true) {
                val current = staticRemaining.get()
                if (current <= 0L) return 0
                val allowed = minOf(requested.toLong(), current).toInt()
                if (staticRemaining.compareAndSet(current, current - allowed)) return allowed
            }
        }
    }

    class MetricsAccumulator {
        val packageQueryNanos = AtomicLong(0L)
        val metadataNanos = AtomicLong(0L)
        val staticAnalysisNanos = AtomicLong(0L)
        val hashingNanos = AtomicLong(0L)
        val correlationNanos = AtomicLong(0L)
        val cacheHits = AtomicInteger(0)
        val cacheMisses = AtomicInteger(0)
        val bytesStaticScanned = AtomicLong(0L)
        val bytesHashed = AtomicLong(0L)

        fun snapshot(elapsedMs: Long) = AppScanMetrics(
            elapsedMs = elapsedMs,
            packageQueryMs = TimeUnit.NANOSECONDS.toMillis(packageQueryNanos.get()),
            metadataMs = TimeUnit.NANOSECONDS.toMillis(metadataNanos.get()),
            staticAnalysisMs = TimeUnit.NANOSECONDS.toMillis(staticAnalysisNanos.get()),
            hashingMs = TimeUnit.NANOSECONDS.toMillis(hashingNanos.get()),
            correlationMs = TimeUnit.NANOSECONDS.toMillis(correlationNanos.get()),
            cacheHits = cacheHits.get(),
            cacheMisses = cacheMisses.get(),
            bytesStaticScanned = bytesStaticScanned.get(),
            bytesHashed = bytesHashed.get(),
        )
    }

    class ProgressGate(
        private val callback: (processed: Int, total: Int, label: String) -> Unit,
    ) {
        private val lastNanos = AtomicLong(0L)
        fun emit(processed: Int, total: Int, label: String) {
            val now = System.nanoTime()
            while (true) {
                val previous = lastNanos.get()
                val due = processed >= total || previous == 0L || now - previous >= AppRiskLimits.PROGRESS_INTERVAL_NANOS
                if (!due) return
                if (lastNanos.compareAndSet(previous, now)) {
                    callback(processed, total, label.take(120))
                    return
                }
            }
        }
    }

    fun findEmbeddedThreatIps(
        apks: List<File>,
        index: ThreatIndex,
        budget: ScanBudget,
        cancelled: () -> Boolean,
        metrics: MetricsAccumulator,
    ): ThreatScan {
        val started = System.nanoTime()
        val indicators = LinkedHashSet<String>()
        var perPackageBytes = 0L
        var coverageAvailable = false
        var complete = true
        try {
            outer@ for (apk in apks) {
                ZipFile(apk).use { zip ->
                    val enumeration = zip.entries()
                    var scannedEntries = 0
                    var enumeratedEntries = 0
                    while (enumeration.hasMoreElements()) {
                        appRiskCancelledCheck(cancelled)
                        if (enumeratedEntries >= AppRiskLimits.MAX_ENUMERATED_ZIP_ENTRIES || scannedEntries >= AppRiskLimits.MAX_ZIP_ENTRIES ||
                            perPackageBytes >= AppRiskLimits.MAX_DECOMPRESSED_SCAN_BYTES || indicators.size >= AppRiskLimits.MAX_CACHED_INDICATORS_PER_PACKAGE
                        ) {
                            complete = false
                            break
                        }
                        val entry = enumeration.nextElement()
                        enumeratedEntries++
                        if (entry.isDirectory || !shouldScanEntry(entry.name)) continue
                        scannedEntries++
                        if (entry.size > AppRiskLimits.MAX_ENTRY_BYTES || entry.size < 0L) { complete = false; continue }
                        val remainingPackage = AppRiskLimits.MAX_DECOMPRESSED_SCAN_BYTES - perPackageBytes
                        if (remainingPackage <= 0L || !budget.hasStaticBudget()) { complete = false; break }
                        zip.getInputStream(entry).use { input ->
                            val maxForEntry = minOf(entry.size, remainingPackage, AppRiskLimits.MAX_ENTRY_BYTES)
                            val scan = ThreatTokenScanner.extractPublicIndicators(
                                input = input,
                                maxBytes = maxForEntry,
                                maxIndicators = AppRiskLimits.MAX_CACHED_INDICATORS_PER_PACKAGE - indicators.size,
                                cancelled = cancelled,
                                allowance = { requested -> budget.claimStatic(requested) },
                                consumed = { bytes ->
                                    perPackageBytes += bytes.toLong()
                                    metrics.bytesStaticScanned.addAndGet(bytes.toLong())
                                },
                            )
                            if (scan.bytesRead > 0L || entry.size == 0L) coverageAvailable = true
                            val entryComplete = scan.complete || (maxForEntry == entry.size && scan.bytesRead == entry.size)
                            complete = complete && entryComplete
                            indicators += scan.indicators
                        }
                    }
                }
                if (!complete && (perPackageBytes >= AppRiskLimits.MAX_DECOMPRESSED_SCAN_BYTES || indicators.size >= AppRiskLimits.MAX_CACHED_INDICATORS_PER_PACKAGE || !budget.hasStaticBudget())) break@outer
            }
        } catch (e: InterruptedException) {
            throw e
        } catch (_: Exception) {
            complete = false
        } finally {
            metrics.staticAnalysisNanos.addAndGet(System.nanoTime() - started)
        }
        val correlationStarted = System.nanoTime()
        val matches = ThreatTokenScanner.correlate(indicators, index, AppRiskLimits.MAX_THREAT_MATCHES)
        metrics.correlationNanos.addAndGet(System.nanoTime() - correlationStarted)
        if (complete) coverageAvailable = true
        return ThreatScan(indicators.toList(), matches, complete, coverageAvailable)
    }

    fun packageHash(
        apks: List<File>,
        budget: ScanBudget,
        cancelled: () -> Boolean,
        metrics: MetricsAccumulator,
    ): HashOutcome {
        val started = System.nanoTime()
        val aggregate = MessageDigest.getInstance("SHA-256")
        var complete = true
        try {
            for (apk in apks) {
                appRiskCancelledCheck(cancelled)
                val size = apk.length().coerceAtLeast(0L)
                if (!budget.reserveHash(size)) { complete = false; break }
                val digest = sha256(apk, cancelled)
                metrics.bytesHashed.addAndGet(size)
                val name = apk.name.toByteArray(Charsets.UTF_8)
                aggregate.update((name.size ushr 8).toByte())
                aggregate.update(name.size.toByte())
                aggregate.update(name)
                aggregate.update(digest.toByteArray(Charsets.US_ASCII))
                aggregate.update(0)
            }
        } finally {
            metrics.hashingNanos.addAndGet(System.nanoTime() - started)
        }
        return if (complete) HashOutcome(appRiskHex(aggregate.digest()), true) else HashOutcome(null, false)
    }

    fun sha256(file: File, cancelled: () -> Boolean): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(128 * 1024)
        FileInputStream(file).use { input ->
            while (true) {
                appRiskCancelledCheck(cancelled)
                val read = input.read(buffer)
                if (read < 0) break
                digest.update(buffer, 0, read)
            }
        }
        return appRiskHex(digest.digest())
    }

    fun shouldScanEntry(name: String): Boolean {
        val lower = name.lowercase()
        if (lower.startsWith("classes") && lower.endsWith(".dex")) return true
        if (lower.startsWith("lib/") && lower.endsWith(".so")) return true
        return lower.startsWith("assets/") && (lower.endsWith(".json") || lower.endsWith(".txt") || lower.endsWith(".conf"))
    }
}
