package de.visiongaia.gedefense.mobile

/** Session-scoped full-flow analytics. Durable security events remain in EvidenceLedger. */
data class CountryTraffic(val countryCode: String, val bytes: Long, val flows: Int)
data class DomainTraffic(val domain: String, val queries: Long)

data class ClientHelloTelemetry(
    val transport: String,
    val alpn: String?,
    val ja4: String,
    val ja3: String,
    val ech: Boolean,
    val observedAtMillis: Long,
)

data class AppFlowTraffic(
    val owner: String,
    val label: String,
    val txBytes: Long,
    val rxBytes: Long,
    val activeFlows: Int,
    val openedFlows: Long,
    val blockedFlows: Long,
    val correlatedFlows: Long,
    val annotatedFlows: Long,
    val topCountries: List<CountryTraffic>,
    val topDomains: List<DomainTraffic>,
    val clientHellos: List<ClientHelloTelemetry> = emptyList(),
    val flowOpenTimes: List<Long> = emptyList(),
) {
    val totalBytes: Long get() = saturatingAdd(txBytes, rxBytes)
    private fun saturatingAdd(a: Long, b: Long): Long = if (Long.MAX_VALUE - a < b) Long.MAX_VALUE else a + b
}

data class FullFlowAnalyticsSnapshot(
    val state: String,
    val startedAtMillis: Long,
    val updatedAtMillis: Long,
    val txBytes: Long,
    val rxBytes: Long,
    val activeFlows: Int,
    val blockedFlows: Long,
    val correlatedFlows: Long,
    val annotatedFlows: Long,
    val topCountries: List<CountryTraffic>,
    val topDomains: List<DomainTraffic>,
    val apps: List<AppFlowTraffic>,
    val transportErrors: Long,
    val uniqueDestinations: Int = 0,
    val uniqueCountries: Int = 0,
    val openedFlows: Long = 0L,
    val privacyObserved: Long = 0L,
    val privacyBlocked: Long = 0L,
    val encryptedDnsObserved: Long = 0L,
    val encryptedDnsBlocked: Long = 0L,
) {
    val totalBytes: Long get() = if (Long.MAX_VALUE - txBytes < rxBytes) Long.MAX_VALUE else txBytes + rxBytes

    companion object {
        fun idle() = FullFlowAnalyticsSnapshot("IDLE", 0L, 0L, 0L, 0L, 0, 0L, 0L, 0L, emptyList(), emptyList(), emptyList(), 0L, 0, 0)
    }
}
