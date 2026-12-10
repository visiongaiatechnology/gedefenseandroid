package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.TelemetryLearningPolicy
import kotlin.math.sqrt

data class StyxFinding(
    val packageName: String,
    val ruleId: String,
    val severity: XdrSeverity,
    val riskPoints: Int,
    val confidence: Int,
    val title: String,
    val detail: String,
    val observedAtMillis: Long,
)

/**
 * Local, passive StyX beacon / idle-exfiltration detector.
 *
 * Periodicity uses the bounded flow-open timestamps exposed by FullFlowAnalytics and a Welford
 * coefficient of variation. Idle PCR uses only the delta between two consecutive snapshots; it never
 * claims a ratio when ingress telemetry is unavailable. Findings are evidence context and never
 * change enforcement authority.
 */
class StyxBeaconDetector {
    private data class ByteTotals(val tx: Long, val rx: Long)

    private val previous = HashMap<String, ByteTotals>()
    private val lastFindingAt = HashMap<String, Long>()

    fun observe(
        snapshot: FullFlowAnalyticsSnapshot,
        displayOff: Boolean,
        now: Long = System.currentTimeMillis(),
    ): List<StyxFinding> {
        if (snapshot.state != "ACTIVE" || snapshot.startedAtMillis <= 0L) return emptyList()
        val findings = ArrayList<StyxFinding>(2)
        val activeOwners = snapshot.apps.asSequence().map { it.owner }.toHashSet()
        previous.keys.retainAll(activeOwners)
        lastFindingAt.keys.removeIf { it.substringBefore(':') !in activeOwners }

        for (app in snapshot.apps.asSequence().filter { isPackage(it.owner) }) {
            val before = previous[app.owner]
            previous[app.owner] = ByteTotals(app.txBytes, app.rxBytes)

            val periodic = detectPeriodicity(app, now)
            if (periodic != null) findings += periodic

            if (before != null && displayOff) {
                val txDelta = (app.txBytes - before.tx).coerceAtLeast(0L)
                val rxDelta = (app.rxBytes - before.rx).coerceAtLeast(0L)
                val pcr = detectIdlePcr(app.owner, txDelta, rxDelta, now)
                if (pcr != null) findings += pcr
            }
        }
        return findings
    }

    private fun detectPeriodicity(app: AppFlowTraffic, now: Long): StyxFinding? {
        val times = app.flowOpenTimes.takeLast(MAX_PERIODICITY_SAMPLES)
        if (times.size < MIN_PERIODICITY_SAMPLES) return null
        val intervals = ArrayList<Long>(times.size - 1)
        for (index in 1 until times.size) {
            val interval = times[index] - times[index - 1]
            if (interval !in TelemetryLearningPolicy.MIN_BEACON_INTERVAL_MILLIS..TelemetryLearningPolicy.MAX_BEACON_INTERVAL_MILLIS) {
                return null
            }
            intervals += interval
        }
        var mean = 0.0
        var m2 = 0.0
        var count = 0
        for (interval in intervals) {
            count++
            val delta = interval.toDouble() - mean
            mean += delta / count
            m2 += delta * (interval.toDouble() - mean)
        }
        if (count < MIN_PERIODICITY_SAMPLES - 1 || mean <= 0.0) return null
        val variance = (m2 / count).coerceAtLeast(0.0)
        val deviation = sqrt(variance)
        val cv = deviation / mean
        if (cv >= MAX_PERIODICITY_CV) return null
        if (!TelemetryLearningPolicy.isPeriodicBeacon(
                intervalSamples = count,
                intervalEwmaMillis = mean.toLong().coerceAtLeast(0L),
                intervalDeviationEwmaMillis = deviation.toLong().coerceAtLeast(0L),
            )
        ) return null
        val rule = "STYX.BEACON.PERIODIC"
        if (!allowFinding(app.owner, rule, now)) return null
        return StyxFinding(
            packageName = app.owner,
            ruleId = rule,
            severity = XdrSeverity.HIGH,
            riskPoints = 62,
            confidence = (65 + count * 3).coerceIn(65, 90),
            title = "Periodic beacon pattern",
            detail = "samples=$count; mean_interval_ms=${mean.toLong()}; cv=${"%.3f".format(java.util.Locale.ROOT, cv)}; transport_opens=${app.openedFlows}",
            observedAtMillis = now,
        )
    }

    private fun detectIdlePcr(
        owner: String,
        txDelta: Long,
        rxDelta: Long,
        now: Long,
    ): StyxFinding? {
        val total = txDelta + rxDelta
        if (total < IDLE_PCR_MIN_TOTAL_BYTES || txDelta < IDLE_PCR_MIN_TX_BYTES) return null
        if (txDelta <= 4L * rxDelta.coerceAtLeast(1L)) return null
        val pcrPermille = ((txDelta - rxDelta) * 1000L) / total
        if (pcrPermille <= IDLE_PCR_MIN_PERMILLE) return null
        val rule = "STYX.EXFIL.ASYMMETRY"
        if (!allowFinding(owner, rule, now)) return null
        return StyxFinding(
            packageName = owner,
            ruleId = rule,
            severity = XdrSeverity.HIGH,
            riskPoints = 58,
            confidence = 70,
            title = "Idle outbound asymmetry",
            detail = "tx_delta=$txDelta; rx_delta=$rxDelta; pcr_permille=$pcrPermille; display_off=true",
            observedAtMillis = now,
        )
    }

    private fun allowFinding(owner: String, rule: String, now: Long): Boolean {
        val key = "$owner:$rule"
        val last = lastFindingAt[key]
        if (last != null && now - last < FINDING_COOLDOWN_MS) return false
        lastFindingAt[key] = now
        return true
    }

    private fun isPackage(value: String) =
        value.length in 3..256 && value.contains('.') && !value.startsWith("uid-") &&
            !value.startsWith("uid:") && value.none(Char::isWhitespace)

    companion object {
        private const val MIN_PERIODICITY_SAMPLES = 6
        private const val MAX_PERIODICITY_SAMPLES = 16
        private const val MAX_PERIODICITY_CV = 0.15
        private const val IDLE_PCR_MIN_TOTAL_BYTES = 512L * 1024L
        private const val IDLE_PCR_MIN_TX_BYTES = 256L * 1024L
        private const val IDLE_PCR_MIN_PERMILLE = 600L
        private const val FINDING_COOLDOWN_MS = 30L * 60L * 1000L
    }
}
