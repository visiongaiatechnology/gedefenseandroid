package de.visiongaia.gedefense.mobile

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import java.io.BufferedReader
import java.io.FileInputStream
import java.io.InputStreamReader
import java.util.concurrent.atomic.AtomicBoolean

/** Reads the native engine's bounded telemetry channel and resolves UID/package/country locally. */
class FullFlowTelemetryReader(
    context: Context,
    internal val runtime: AppRuntime,
    private val descriptor: ParcelFileDescriptor,
    internal val onBlockObserved: (() -> Unit)? = null,
    internal val onFlowsChanged: ((Int) -> Unit)? = null,
    internal val onFatal: (String) -> Unit,
) : AutoCloseable {
    private val appContext = context.applicationContext
    internal val owners = ConnectionOwnerResolver(appContext, capacity = 8192, ttlMillis = 5 * 60_000L)
    private val running = AtomicBoolean(true)
    private val expectedClose = AtomicBoolean(false)
    internal val dedupe = EventDedupe(cap = 4096, windowMs = 60_000L)
    internal val asnDedupe = EventDedupe(cap = 8192, windowMs = 6L * 60L * 60L * 1000L)
    internal val retryStorms = TelemetryRetryStormTracker()
    private val readerThread = Thread(::loop, "gedefense-fullflow-telemetry").apply { isDaemon = true }
    internal val main = Handler(Looper.getMainLooper())
    private var lastBehaviorEvaluationMillis = 0L
    private var lastUiNotifyElapsedMillis = 0L
    private val labelCache = LinkedHashMap<String, String>(128, 0.75f, true)
    private val labelCacheLock = Any()

    init { readerThread.start() }

    private fun loop() {
        var fatal: String? = null
        try {
            BufferedReader(InputStreamReader(FileInputStream(descriptor.fileDescriptor), Charsets.US_ASCII), 16 * 1024).use { reader ->
                while (running.get()) {
                    val line = reader.readLine()
                    if (line == null) {
                        if (!expectedClose.get()) fatal = "fullflow_telemetry_eof"
                        break
                    }
                    if (line.length !in 2..1024) { fatal = "fullflow_telemetry_frame_invalid"; break }
                    if (!handleFrame(line)) { fatal = "fullflow_telemetry_frame_invalid"; break }
                }
            }
        } catch (_: Exception) {
            if (!expectedClose.get()) fatal = "fullflow_telemetry_io_failure"
        } finally {
            if (fatal != null && running.get()) main.post { onFatal(fatal!!) }
        }
    }

    internal fun notifyUi(force: Boolean = false) {
        if (!runtime.hasStateListeners()) return
        val now = SystemClock.elapsedRealtime()
        if (force || now - lastUiNotifyElapsedMillis >= UI_NOTIFY_MIN_INTERVAL_MS) {
            lastUiNotifyElapsedMillis = now
            runtime.notifyStateChanged()
        }
    }

    internal fun maybeEvaluateBehavior() {
        val now = System.currentTimeMillis()
        if (now - lastBehaviorEvaluationMillis < 30_000L) return
        lastBehaviorEvaluationMillis = now
        try { runtime.behavior.evaluateLive(runtime.fullFlowAnalytics.snapshot(), now) } catch (error: Exception) { RuntimeFailureLog.nonCritical("full-flow-analytics", error) }
    }

    internal fun labelFor(owner: String): String {
        if (owner.startsWith("uid:")) return owner
        val pkg = owner.substringBefore(',')
        synchronized(labelCacheLock) { labelCache[pkg]?.let { return it } }
        val label = try {
            val app = appContext.packageManager.getApplicationInfo(pkg, 0)
            appContext.packageManager.getApplicationLabel(app).toString().take(120)
        } catch (_: Exception) { pkg.take(120) }
        synchronized(labelCacheLock) {
            labelCache[pkg] = label
            while (labelCache.size > LABEL_CACHE_CAPACITY) {
                val iterator = labelCache.entries.iterator()
                if (!iterator.hasNext()) break
                iterator.next(); iterator.remove()
            }
        }
        return label
    }

    companion object {
        private const val UI_NOTIFY_MIN_INTERVAL_MS = 500L
        private const val LABEL_CACHE_CAPACITY = 512
    }

    internal class TelemetryRetryStormTracker(
        private val maxKeys: Int = 512,
        private val windowMillis: Long = 60_000L,
        private val threshold: Int = 25,
    ) {
        private data class Bucket(var windowStartMs: Long, var count: Int, var reportedInWindow: Boolean)

        private val buckets = object : LinkedHashMap<String, Bucket>(64, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Bucket>?): Boolean = size > maxKeys
        }

        @Synchronized
        fun recordBlockedHit(key: String, nowMs: Long = SystemClock.elapsedRealtime()): Int? {
            val entry = buckets[key]
            if (entry == null || nowMs - entry.windowStartMs >= windowMillis) {
                buckets[key] = Bucket(nowMs, 1, false)
                return null
            }
            entry.count++
            if (entry.count >= threshold && !entry.reportedInWindow) {
                entry.reportedInWindow = true
                return entry.count
            }
            return null
        }
    }

    override fun close() {
        expectedClose.set(true); running.set(false)
        try { descriptor.close() } catch (error: Exception) { RuntimeFailureLog.nonCritical("full-flow-analytics", error) }
        readerThread.interrupt(); owners.clear()
    }
}
