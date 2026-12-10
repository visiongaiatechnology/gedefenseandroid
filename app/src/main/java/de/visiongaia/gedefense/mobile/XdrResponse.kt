package de.visiongaia.gedefense.mobile

/** Response, policy and trust-recovery records emitted by the XDR engine. */

internal fun XdrEngine.recordResilienceFindingImpl(
    component: String,
    state: String,
    action: String,
    repaired: Boolean,
    critical: Boolean,
) {
    val safeComponent = sanitizeResilienceCode(component, "component")
    val safeState = sanitizeResilienceCode(state, "state")
    val safeAction = sanitizeResilienceCode(action, "action")
    val severity = when {
        repaired -> XdrSeverity.INFO
        critical -> XdrSeverity.CRITICAL
        else -> XdrSeverity.MEDIUM
    }
    emit(
        category = if (repaired) XdrCategory.RESPONSE else XdrCategory.INTEGRITY,
        severity = severity,
        source = "resilience-supervisor",
        subject = safeComponent,
        title = if (repaired) "Self-healing repair completed" else "Self-healing requires attention",
        detail = "component=$safeComponent; state=$safeState; action=$safeAction; repaired=$repaired",
        riskPoints = when {
            repaired -> 0
            critical -> 86
            else -> 18
        },
        incidentKey = "resilience:$safeComponent",
        dedupeKey = "resilience:$safeComponent:$safeState:$safeAction:$repaired",
        dedupeMs = 5L * 60L * 1000L,
    )
}

internal fun XdrEngine.recordPackageQuarantineBlockImpl(owner: String, destination: String, protocol: Int, port: Int) {
    val packageName = owner.substringBefore(',').takeIf { it.contains('.') && !it.startsWith("uid-") && !it.startsWith("uid:") }
    emit(
        category = XdrCategory.RESPONSE,
        severity = XdrSeverity.HIGH,
        source = "package-egress-gate",
        subject = packageName ?: owner.take(120),
        title = "Quarantined application egress blocked",
        detail = "destination=${destination.take(80)}; protocol=$protocol; port=${port.coerceIn(0, 65535)}; owner=${owner.take(256)}",
        riskPoints = 20,
        incidentKey = packageName?.let { "app:$it" } ?: "network:package-egress-gate",
        packageName = packageName,
        dedupeKey = "package-egress:$owner:$destination:$protocol:$port",
        dedupeMs = 60_000L,
        forensicFacts = listOf(
            XdrForensicFact("package_egress_gate", "blocked"),
            XdrForensicFact("destination", destination.take(80)),
            XdrForensicFact("protocol", protocol.toString()),
            XdrForensicFact("port", port.coerceIn(0, 65535).toString()),
        ),
    )
}

internal fun XdrEngine.recordTitanLightStateImpl(enabled: Boolean) {
    emit(
        category = XdrCategory.SYSTEM, severity = XdrSeverity.INFO, source = "titan-light",
        subject = "TITAN Light", title = if (enabled) "TITAN Light activated" else "TITAN Light disabled",
        detail = "legacy_device_admin=$enabled", riskPoints = 0, incidentKey = "system:titan-light",
        dedupeKey = "titan-light-state:$enabled", dedupeMs = 1_000L,
    )
}

internal fun XdrEngine.recordTitanLightPasswordFailureImpl(attempts: Int) {
    val points = when { attempts >= 8 -> 42; attempts >= 5 -> 30; else -> 16 }
    emit(
        category = XdrCategory.SYSTEM, severity = if (points >= 40) XdrSeverity.HIGH else XdrSeverity.MEDIUM, source = "titan-light",
        subject = "Device unlock", title = "Failed unlock attempt observed",
        detail = "failed_attempts=${attempts.coerceAtLeast(0)}", riskPoints = points, incidentKey = "system:titan-light-auth",
        dedupeKey = "titan-light-auth-failed:${attempts.coerceAtLeast(0)}", dedupeMs = 2_000L,
    )
}

internal fun XdrEngine.recordTitanLightPasswordSuccessImpl() {
    emit(
        category = XdrCategory.SYSTEM, severity = XdrSeverity.INFO, source = "titan-light",
        subject = "Device unlock", title = "Device unlock succeeded", detail = "unlock_success=true",
        riskPoints = 0, incidentKey = "system:titan-light-auth", dedupeKey = "titan-light-auth-success", dedupeMs = 5_000L,
    )
}

internal fun XdrEngine.recordTitanPolicyChangeImpl(policy: String, code: String, detail: String = "") {
    emit(
        category = XdrCategory.RESPONSE, severity = XdrSeverity.MEDIUM, source = "titan-dpc",
        subject = "Device Owner policy", title = "TITAN policy changed",
        detail = "policy=${policy.take(120)}; result=${code.take(120)}; detail=${detail.take(220)}",
        riskPoints = 4, incidentKey = "system:titan",
        dedupeKey = "titan-policy:${policy.take(120)}:${code.take(120)}", dedupeMs = 2_000L,
    )
}

internal fun XdrEngine.recordTitanPolicyFailureImpl(policy: String, code: String, detail: String = "") {
    emit(
        category = XdrCategory.SYSTEM, severity = XdrSeverity.HIGH, source = "titan-dpc",
        subject = "Device Owner policy", title = "TITAN policy enforcement failed",
        detail = "policy=${policy.take(120)}; result=${code.take(120)}; detail=${detail.take(220)}",
        riskPoints = 28, incidentKey = "system:titan",
        dedupeKey = "titan-failure:${policy.take(120)}:${code.take(120)}", dedupeMs = 5_000L,
    )
}

internal fun XdrEngine.recordTitanPackageRemovalImpl(packageName: String, success: Boolean, status: Int, detail: String) {
    emit(
        category = XdrCategory.RESPONSE, severity = if (success) XdrSeverity.HIGH else XdrSeverity.MEDIUM, source = "titan-dpc",
        subject = packageName, title = if (success) "TITAN package removal completed" else "TITAN package removal failed",
        detail = "status=$status; detail=${detail.take(240)}", riskPoints = if (success) 8 else 12,
        incidentKey = "app:$packageName", packageName = packageName,
        dedupeKey = "titan-uninstall:$packageName:$success:$status", dedupeMs = 2_000L,
    )
}

internal fun XdrEngine.recordAppApprovalImpl(packageName: String, approved: Boolean, signerSha256: String?) {
    emit(
        category = XdrCategory.RESPONSE,
        severity = XdrSeverity.INFO,
        source = "user-trust",
        subject = packageName,
        title = if (approved) "Application capability baseline approved" else "Application approval revoked",
        detail = "approved=$approved; signer=${signerSha256?.take(128) ?: "unknown"}",
        riskPoints = 0,
        incidentKey = "app:$packageName",
        packageName = packageName,
        dedupeKey = "approval:$packageName:$approved:${signerSha256?.take(32)}",
        dedupeMs = 1_000L,
    )
}

private fun sanitizeResilienceCode(value: String, fallback: String): String {
    val cleaned = value.asSequence()
        .map { character -> if (character.isLetterOrDigit() || character == '-' || character == '_') character.lowercaseChar() else '_' }
        .joinToString("")
        .take(64)
    return cleaned.ifBlank { fallback }
}
