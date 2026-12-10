package de.visiongaia.gedefense.mobile

import java.util.Locale
import kotlin.math.ln
import kotlin.math.log2

data class DnsTunnelFinding(
    val packageName: String,
    val domain: String,
    val signalCount: Int,
    val signals: List<String>,
    val entropy: Double,
    val zipfRatio: Double,
    val queries: Int,
    val distinctSubdomains: Int,
    val txtNullShare: Double,
    val hourlyDistinct: Int,
    val sampleSubdomains: List<String>,
    val observedAtMillis: Long,
)

/**
 * Passive DNS tunnelling detector with the five VGT signals. It never blocks or changes policy;
 * findings are evidence for XDR only.
 */
class DnsTunnelDetector {
    private data class Observation(
        val atMillis: Long,
        val subdomain: String,
        val qname: String,
        val qtype: Int,
    )

    private class DomainState {
        val window = ArrayDeque<Observation>()
        val hourDistinct = LinkedHashMap<String, Long>()
        var lastIncidentAt = 0L
    }

    private val domains = LinkedHashMap<String, DomainState>()

    @Synchronized
    fun observe(owner: String, qname: String, qtype: Int, now: Long): DnsTunnelFinding? {
        val normalized = normalizeQName(qname) ?: return null
        if (qtype !in 0..65535) return null
        val labels = normalized.split('.')
        if (labels.size < 3) return null
        val domain = labels.takeLast(2).joinToString(".")
        val subdomain = labels.dropLast(2).joinToString(".")
        if (subdomain.isEmpty()) return null

        val state = domains[domain] ?: run {
            if (domains.size >= MAX_DOMAINS) return null
            DomainState().also { domains[domain] = it }
        }
        val cutoff = now - WINDOW_MS
        while (state.window.isNotEmpty() && state.window.first().atMillis < cutoff) {
            state.window.removeFirst()
        }
        while (state.window.size >= MAX_OBSERVATIONS_PER_DOMAIN) {
            state.window.removeFirst()
        }
        state.window.addLast(Observation(now, subdomain, normalized, qtype))
        state.hourDistinct.entries.removeIf { it.value <= now }
        if (subdomain !in state.hourDistinct) {
            if (state.hourDistinct.size >= MAX_HOUR_DISTINCT) {
                val oldest = state.hourDistinct.keys.firstOrNull() ?: return null
                state.hourDistinct.remove(oldest)
            }
            state.hourDistinct[subdomain] = now + HOUR_MS
        }

        if (state.window.size < MIN_QUERIES) return null
        if (state.window.size % EVALUATION_STRIDE != 0) return null
        if (state.lastIncidentAt != 0L && now - state.lastIncidentAt < INCIDENT_COOLDOWN_MS) return null

        val observations = state.window.toList()
        val distinct = observations.asSequence().map { it.subdomain }.distinct().toList()
        val signals = ArrayList<String>(5)
        val entropy = if (distinct.size >= 4) shannonEntropy(distinct, MAX_ENTROPY_BYTES) else 0.0
        if (distinct.size >= 4 && entropy > ENTROPY_THRESHOLD) signals += "entropy"
        val expected = zipfExpectedDistinct(observations.size)
        val zipf = if (expected > 0.0) distinct.size / expected else 0.0
        if (observations.size >= 8 && zipf >= ZIPF_THRESHOLD) signals += "zipf"
        if (observations.any { it.qname.length > LONG_FQDN }) signals += "fqdn_length"
        val txtNull = observations.count { it.qtype == 16 || it.qtype == 10 }
        val txtShare = if (observations.isEmpty()) 0.0 else txtNull.toDouble() / observations.size
        if (observations.size >= 20 && txtShare > TXT_NULL_SHARE) signals += "txt_null_share"
        val hourly = state.hourDistinct.size
        if (hourly > HOURLY_DISTINCT_LIMIT) signals += "subdomains_per_hour"
        if (signals.size < MIN_SIGNALS) return null
        state.lastIncidentAt = now
        return DnsTunnelFinding(
            packageName = owner,
            domain = domain,
            signalCount = signals.size,
            signals = signals.toList(),
            entropy = entropy,
            zipfRatio = zipf,
            queries = observations.size,
            distinctSubdomains = distinct.size,
            txtNullShare = txtShare,
            hourlyDistinct = hourly,
            sampleSubdomains = distinct.take(3),
            observedAtMillis = now,
        )
    }

    private fun normalizeQName(raw: String): String? {
        val value = raw.trim().lowercase(Locale.ROOT).trimEnd('.')
        if (value.length !in 3..253 || ".." in value) return null
        val labels = value.split('.')
        if (labels.any { it.isEmpty() || it.length > 63 }) return null
        if (labels.any { label -> label.any { it !in 'a'..'z' && it !in '0'..'9' && it != '-' && it != '_' } }) return null
        return value
    }

    private fun shannonEntropy(subdomains: List<String>, cap: Int): Double {
        val bytes = ArrayList<Byte>(cap)
        for (subdomain in subdomains) {
            for (char in subdomain) {
                if (bytes.size >= cap) break
                bytes += char.code.toByte()
            }
            if (bytes.size >= cap) break
        }
        if (bytes.size < 32) return 0.0
        val counts = IntArray(256)
        for (byte in bytes) counts[byte.toInt() and 0xff]++
        var entropy = 0.0
        for (count in counts) {
            if (count == 0) continue
            val p = count.toDouble() / bytes.size
            entropy -= p * log2(p)
        }
        return entropy
    }

    private fun zipfExpectedDistinct(observations: Int): Double {
        if (observations <= 1) return 1.0
        val expected = observations / ln(1.0 + observations)
        return expected.coerceIn(1.0, observations.toDouble())
    }

    companion object {
        private const val WINDOW_MS = 5L * 60L * 1000L
        private const val HOUR_MS = 60L * 60L * 1000L
        private const val INCIDENT_COOLDOWN_MS = HOUR_MS
        private const val MAX_DOMAINS = 2048
        private const val MAX_OBSERVATIONS_PER_DOMAIN = 512
        private const val MAX_HOUR_DISTINCT = 128
        private const val MAX_ENTROPY_BYTES = 4096
        private const val MIN_QUERIES = 20
        private const val EVALUATION_STRIDE = 4
        private const val ENTROPY_THRESHOLD = 3.5
        private const val ZIPF_THRESHOLD = 3.0
        private const val LONG_FQDN = 50
        private const val TXT_NULL_SHARE = 0.10
        private const val HOURLY_DISTINCT_LIMIT = 100
        private const val MIN_SIGNALS = 3
    }
}
