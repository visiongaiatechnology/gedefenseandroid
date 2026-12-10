package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.IpAddress
import java.util.Locale

/** Mutable aggregation ring shared by [FullFlowAnalytics]; internal to the package. */
internal data class FlowMeta(
    val owner: String,
    val label: String,
    var country: String,
    val action: Int,
    val destinationIp: IpAddress? = null,
    var tx: Long = 0L,
    var rx: Long = 0L,
)
internal data class MutableCountry(var bytes: Long = 0L, var flows: Int = 0)
internal data class MutableApp(
    val owner: String,
    val label: String,
    var tx: Long = 0L,
    var rx: Long = 0L,
    var active: Int = 0,
    var opened: Long = 0L,
    var blocked: Long = 0L,
    var correlated: Long = 0L,
    var annotated: Long = 0L,
    val countries: MutableMap<String, MutableCountry> = HashMap(),
    val domains: MutableMap<String, Long> = HashMap(),
    val clientHellos: ArrayDeque<ClientHelloTelemetry> = ArrayDeque(),
    val flowOpenTimes: ArrayDeque<Long> = ArrayDeque(),
)

internal data class UnresolvedSample(val owner: String, val ip: IpAddress, var bytes: Long = 0L, var flows: Int = 0)

internal class HourlyHistoryBucket(
    val hourStartMillis: Long,
    val apps: MutableMap<String, MutableApp> = HashMap(),
    val countries: MutableMap<String, MutableCountry> = HashMap(),
    val domains: MutableMap<String, Long> = HashMap(),
    var txBytes: Long = 0L,
    var rxBytes: Long = 0L,
    var blockedFlows: Long = 0L,
)

internal fun moveCountryStats(map: MutableMap<String, MutableCountry>, from: String, to: String, bytes: Long, flowsDelta: Int) {
    val src = map[from] ?: return
    val moveBytes = bytes.coerceIn(0L, src.bytes)
    val moveFlows = flowsDelta.coerceIn(0, src.flows)
    src.bytes = (src.bytes - moveBytes).coerceAtLeast(0L)
    src.flows = (src.flows - moveFlows).coerceAtLeast(0)
    if (src.flows == 0 && src.bytes == 0L) map.remove(from)
    val dst = map.getOrPut(to) { MutableCountry() }
    dst.bytes = saturatingAdd(dst.bytes, moveBytes)
    dst.flows += moveFlows
}

internal fun topCountries(source: Map<String, MutableCountry>): List<CountryTraffic> = source.entries.asSequence()
    .map { CountryTraffic(it.key, it.value.bytes, it.value.flows) }
    .sortedByDescending { it.bytes }
    .take(6)
    .toList()

internal fun topDomains(source: Map<String, Long>): List<DomainTraffic> = source.entries.asSequence()
    .map { DomainTraffic(it.key, it.value) }
    .sortedByDescending { it.queries }
    .take(8)
    .toList()

internal fun normalizeDomain(value: String): String? {
    val v = value.trim().lowercase(Locale.ROOT)
    if (v.length !in 1..253 || v.any { !(it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' || it == '.') }) return null
    val labels = v.split('.')
    if (labels.any { it.isEmpty() || it.length > 63 }) return null
    return v
}

internal fun trimCounterMap(map: MutableMap<String, Long>, limit: Int) {
    if (map.size <= limit) return
    val victims = map.entries.sortedBy { it.value }.take(map.size - limit)
    victims.forEach { map.remove(it.key) }
}

internal fun saturatingAdd(a: Long, b: Long): Long = if (b <= 0L) a else if (Long.MAX_VALUE - a < b) Long.MAX_VALUE else a + b
