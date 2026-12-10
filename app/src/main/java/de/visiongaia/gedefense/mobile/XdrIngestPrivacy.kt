package de.visiongaia.gedefense.mobile

/** Telemetry-shield ingest: endpoint decisions and retry-storm suppression. */

internal fun XdrEngine.ingestPrivacyDecisionImpl(
    owner: String,
    domain: String,
    action: String,
    category: String,
    confidence: String,
    ruleId: String,
): Boolean {
    val safeAction = action.trim().uppercase().take(16)
    if (safeAction != "BLOCK" && safeAction != "OBSERVE") return false
    val safeDomain = domain.trim().lowercase().take(253)
    val safeCategory = category.trim().uppercase().take(48)
    val safeConfidence = confidence.trim().uppercase().take(16)
    val safeRule = ruleId.trim().take(96)
    val packageName = owner.substringBefore(',').takeIf { it.contains('.') && !it.startsWith("uid-") }
    val hostileTelemetry = safeAction == "BLOCK" && safeCategory == "MALICIOUS_TELEMETRY"
    val severity = when {
        hostileTelemetry -> XdrSeverity.HIGH
        safeAction == "BLOCK" -> XdrSeverity.MEDIUM
        else -> XdrSeverity.INFO
    }
    val threatClass = if (safeCategory == "MALICIOUS_TELEMETRY") "malicious_telemetry" else "standard_telemetry"
    val facts = mutableListOf(
        XdrForensicFact("privacy_domain", safeDomain),
        XdrForensicFact("privacy_action", safeAction),
        XdrForensicFact("privacy_category", safeCategory),
        XdrForensicFact("privacy_confidence", safeConfidence),
        XdrForensicFact("privacy_rule", safeRule),
        XdrForensicFact("privacy_threat_class", threatClass),
    )
    if (hostileTelemetry) facts += XdrForensicFact("sbc_family", "SBC-C2-05")
    return emit(
        category = XdrCategory.NETWORK,
        severity = severity,
        source = "telemetry-shield",
        subject = packageName ?: owner.take(120),
        title = when {
            hostileTelemetry -> "Hostile telemetry / covert SDK endpoint blocked"
            safeAction == "BLOCK" -> "Telemetry endpoint blocked"
            else -> "Telemetry endpoint observed"
        },
        detail = "domain=$safeDomain; action=$safeAction; category=$safeCategory; confidence=$safeConfidence; rule=$safeRule",
        riskPoints = when {
            hostileTelemetry -> 35
            safeAction == "BLOCK" -> 12
            else -> 0
        },
        incidentKey = packageName?.let { "app:$it" } ?: "privacy:${owner.take(120)}",
        packageName = packageName,
        dedupeKey = "privacy:$owner:$safeDomain:$safeAction:$safeRule",
        dedupeMs = 60L * 60L * 1000L,
        forensicFacts = facts,
    )
}

internal fun XdrEngine.ingestPrivacyRetryStormImpl(
    owner: String,
    domain: String,
    category: String,
    hitCount: Int,
    windowSeconds: Int,
) {
    val safeDomain = domain.trim().lowercase().take(253)
    val safeCategory = category.trim().uppercase().take(48)
    val packageName = owner.substringBefore(',').takeIf { it.contains('.') && !it.startsWith("uid-") }
    emit(
        category = XdrCategory.NETWORK,
        severity = XdrSeverity.HIGH,
        source = "telemetry-shield",
        subject = packageName ?: owner.take(120),
        title = "Telemetry retry storm suppressed",
        detail = "domain=$safeDomain; category=$safeCategory; hits=$hitCount; window_s=$windowSeconds",
        riskPoints = if (safeCategory == "MALICIOUS_TELEMETRY") 40 else 25,
        incidentKey = packageName?.let { "app:$it" } ?: "privacy:${owner.take(120)}",
        packageName = packageName,
        dedupeKey = "privacy-storm:$owner:$safeDomain",
        dedupeMs = 15L * 60L * 1000L,
        forensicFacts = listOf(
            XdrForensicFact("privacy_domain", safeDomain),
            XdrForensicFact("privacy_category", safeCategory),
            XdrForensicFact("retry_hits", hitCount.toString()),
            XdrForensicFact("retry_window_seconds", windowSeconds.toString()),
        ),
    )
}
