package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.EvidenceEvent
import de.visiongaia.gedefense.mobile.core.IpPrefix
import de.visiongaia.gedefense.mobile.core.PrivacyAction
import de.visiongaia.gedefense.mobile.core.PrivacyCategory

/** Privacy-shield frames: local policy decisions, encrypted DNS and package-egress quarantine. */
internal fun FullFlowTelemetryReader.handlePrivacy(p: List<String>): Boolean {
    if (p.size != 9) return false
    val nativeAction = p[1].toIntOrNull()?.takeIf { it in 1..2 } ?: return false
    val proto = p[2].toIntOrNull() ?: return false
    val src = IpPrefix.parseAddress(p[3]) ?: return false
    val sport = p[4].toIntOrNull()?.takeIf { it in 1..65535 } ?: return false
    val dst = IpPrefix.parseAddress(p[5]) ?: return false
    val dport = p[6].toIntOrNull()?.takeIf { it in 1..65535 } ?: return false
    val domain = p[7].takeIf { it.length in 1..253 } ?: return false
    val nativeRuleId = p[8].takeIf { it.length in 3..96 } ?: return false
    val decision = runtime.privacyIntelligence.registry().decide(domain, runtime.state.privacyProfile())
    val expectedAction = when (decision.action) {
        PrivacyAction.OBSERVE -> 1
        PrivacyAction.BLOCK -> 2
        PrivacyAction.ALLOW -> 0
    }
    if (expectedAction != nativeAction || decision.ruleId != nativeRuleId) {
        runtime.fullFlowAnalytics.transportError()
        val desyncKey = "privacy-desync:$domain:$nativeRuleId:$nativeAction"
        if (dedupe.shouldEmit(desyncKey)) {
            try {
                runtime.evidence.append(
                    EvidenceEvent(
                        type = "privacy.policy_desync",
                        severity = "warning",
                        subject = domain,
                        detail = "native_rule=$nativeRuleId native_action=$nativeAction local_rule=${decision.ruleId ?: "none"} local_action=${decision.action.name}",
                    ),
                )
            } catch (error: Exception) { RuntimeFailureLog.nonCritical("full-flow-analytics", error) }
        }
        return true
    }
    runtime.fullFlowAnalytics.privacyDecision(decision.action, encryptedDns = false)
    val owner = owners.resolveTuple(proto, src, sport, dst, dport) ?: "uid-unresolved"
    val blocked = decision.action == PrivacyAction.BLOCK
    if (blocked) {
        val country = runtime.geoCountry.lookup(dst) ?: "ZZ"
        runtime.fullFlowAnalytics.blocked(owner, labelFor(owner), country, 64L, domain)
        runtime.metrics.recordBlockedFlow(domain, 64L, owner)
        onBlockObserved?.invoke()
        val stormHits = retryStorms.recordBlockedHit("$owner:$domain")
        if (stormHits != null) {
            try {
                runtime.evidence.append(
                    EvidenceEvent(
                        type = "privacy.retry_storm",
                        severity = "high",
                        subject = domain,
                        detail = "app=$owner category=${decision.category.name} hits=$stormHits window_s=60 rule=${decision.ruleId}",
                    ),
                )
            } catch (error: Exception) { RuntimeFailureLog.nonCritical("full-flow-analytics", error) }
            try {
                runtime.xdr.ingestPrivacyRetryStorm(
                    owner = owner,
                    domain = domain,
                    category = decision.category.name,
                    hitCount = stormHits,
                    windowSeconds = 60,
                )
            } catch (_: Exception) {
                runtime.state.recordXdrPersistenceFailure("write_failed")
            }
        }
    }
    val eventKey = "privacy:$owner:$domain:${decision.action.name}"
    if (dedupe.shouldEmit(eventKey)) {
        try {
            runtime.evidence.append(
                EvidenceEvent(
                    type = if (blocked) "privacy.block" else "privacy.observe",
                    severity = if (blocked) "medium" else "info",
                    subject = domain,
                    detail = "app=$owner category=${decision.category.name} confidence=${decision.confidence.name} breakage=${decision.breakageRisk.name} rule=${decision.ruleId} source=${decision.sourceId} profile=${runtime.state.privacyProfile().name}",
                ),
            )
        } catch (error: Exception) { RuntimeFailureLog.nonCritical("full-flow-analytics", error) }
        try {
            val emitted = runtime.xdr.ingestPrivacyDecision(
                owner = owner,
                domain = domain,
                action = decision.action.name,
                category = decision.category.name,
                confidence = decision.confidence.name,
                ruleId = decision.ruleId ?: nativeRuleId,
            )
            if (emitted && blocked && decision.category == PrivacyCategory.MALICIOUS_TELEMETRY) {
                val xdrRule = decision.ruleId ?: nativeRuleId
                runtime.behavior.ingestMaliciousTelemetry(owner, domain, xdrRule)
                runtime.installGuard.ingestMaliciousTelemetry(owner, domain, xdrRule)
                runtime.sbcFusion.ingest(
                    de.visiongaia.gedefense.mobile.core.SbcSignal(
                        family = de.visiongaia.gedefense.mobile.core.SbcFamily.C2,
                        entity = owner,
                        confidence = 75,
                        atMillis = System.currentTimeMillis(),
                        detail = domain,
                    ),
                )
                val corroboration = runtime.sbcFusion.snapshot(owner)
                if (runtime.installGuard.quarantineRecommendation(owner, corroboration)) {
                    runtime.xdr.setQuarantined(owner, true)
                }
            }
        } catch (_: Exception) {
            runtime.state.recordXdrPersistenceFailure("write_failed")
        }
    }
    notifyUi(force = blocked)
    return true
}

internal fun FullFlowTelemetryReader.handleEncryptedDns(p: List<String>): Boolean {
    if (p.size != 8) return false
    val nativeAction = p[1].toIntOrNull()?.takeIf { it in 1..2 } ?: return false
    val proto = p[2].toIntOrNull()?.takeIf { it == 6 || it == 17 } ?: return false
    val src = IpPrefix.parseAddress(p[3]) ?: return false
    val sport = p[4].toIntOrNull()?.takeIf { it in 1..65535 } ?: return false
    val dst = IpPrefix.parseAddress(p[5]) ?: return false
    val dport = p[6].toIntOrNull()?.takeIf { it == 853 } ?: return false
    val transport = p[7].takeIf { it == "dot" || it == "doq" } ?: return false
    val profile = runtime.state.privacyProfile()
    val expectedAction = when (profile) {
        de.visiongaia.gedefense.mobile.core.PrivacyProfile.OFF -> 0
        de.visiongaia.gedefense.mobile.core.PrivacyProfile.STRICT -> 2
        else -> 1
    }
    if (expectedAction != nativeAction) {
        runtime.fullFlowAnalytics.transportError()
        val key = "encrypted-dns-desync:$transport:$nativeAction:${profile.name}"
        if (dedupe.shouldEmit(key)) {
            try {
                runtime.evidence.append(
                    EvidenceEvent(
                        type = "privacy.policy_desync",
                        severity = "warning",
                        subject = "encrypted-dns-$transport",
                        detail = "native_action=$nativeAction expected_action=$expectedAction profile=${profile.name} dport=$dport",
                    ),
                )
            } catch (error: Exception) { RuntimeFailureLog.nonCritical("full-flow-analytics", error) }
        }
        return true
    }
    runtime.fullFlowAnalytics.privacyDecision(
        when (nativeAction) {
            0 -> PrivacyAction.ALLOW
            2 -> PrivacyAction.BLOCK
            else -> PrivacyAction.OBSERVE
        },
        encryptedDns = true,
    )
    val owner = owners.resolveTuple(proto, src, sport, dst, dport) ?: "uid-unresolved"
    val blocked = nativeAction == 2
    if (blocked) {
        val country = runtime.geoCountry.lookup(dst) ?: "ZZ"
        runtime.fullFlowAnalytics.blocked(owner, labelFor(owner), country, 64L, dst.toString())
        runtime.metrics.recordBlockedFlow(dst.toString(), 64L, owner)
        onBlockObserved?.invoke()
    }
    val eventKey = "encrypted-dns:$owner:$transport:${profile.name}:$blocked"
    if (dedupe.shouldEmit(eventKey)) {
        try {
            runtime.evidence.append(
                EvidenceEvent(
                    type = if (blocked) "privacy.encrypted_dns_block" else "privacy.encrypted_dns_observe",
                    severity = if (blocked) "medium" else "info",
                    subject = "encrypted-dns-$transport",
                    detail = "app=$owner transport=$transport destination=$dst port=$dport profile=${profile.name}",
                ),
            )
        } catch (error: Exception) { RuntimeFailureLog.nonCritical("full-flow-analytics", error) }
        try {
            runtime.xdr.ingestPrivacyDecision(
                owner = owner,
                domain = "encrypted-dns-$transport",
                action = if (blocked) "BLOCK" else "OBSERVE",
                category = "ENCRYPTED_DNS",
                confidence = "HIGH",
                ruleId = "transport-port-853",
            )
        } catch (_: Exception) {
            runtime.state.recordXdrPersistenceFailure("write_failed")
        }
    }
    notifyUi(force = blocked)
    return true
}

internal fun FullFlowTelemetryReader.handlePackageQuarantine(p: List<String>): Boolean {
    if (p.size != 8) return false
    val proto = p[1].toIntOrNull() ?: return false
    val src = IpPrefix.parseAddress(p[3]) ?: return false
    val sport = p[4].toIntOrNull()?.takeIf { it in 1..65535 } ?: return false
    val dst = IpPrefix.parseAddress(p[5]) ?: return false
    val dport = p[6].toIntOrNull()?.takeIf { it in 1..65535 } ?: return false
    val bytes = p[7].toLongOrNull()?.coerceIn(0L, 65_535L) ?: return false
    val owner = owners.resolveTuple(proto, src, sport, dst, dport) ?: "uid-unresolved"
    val country = runtime.geoCountry.lookup(dst) ?: "ZZ"
    runtime.fullFlowAnalytics.blocked(owner, labelFor(owner), country, bytes, dst.toString())
    runtime.metrics.recordBlockedFlow(dst.toString(), bytes, owner)
    onBlockObserved?.invoke()
    val key = "package-egress:$owner:$dst:$proto:$dport"
    if (dedupe.shouldEmit(key)) {
        try {
            runtime.evidence.append(
                EvidenceEvent(
                    type = "install_guard.network_block",
                    severity = "high",
                    subject = dst.toString(),
                    detail = "app=$owner protocol=$proto dport=$dport mode=full-flow reason=package_quarantine",
                ),
            )
        } catch (error: Exception) { RuntimeFailureLog.nonCritical("full-flow-analytics", error) }
        try {
            runtime.xdr.recordPackageQuarantineBlock(owner, dst.toString(), proto, dport)
        } catch (_: Exception) {
            runtime.state.recordXdrPersistenceFailure("write_failed")
        }
    }
    notifyUi(force = true)
    return true
}
