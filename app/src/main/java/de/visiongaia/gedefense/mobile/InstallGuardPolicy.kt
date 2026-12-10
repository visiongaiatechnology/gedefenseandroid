package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.PermitBroker
import de.visiongaia.gedefense.mobile.core.SbcFamily
import de.visiongaia.gedefense.mobile.core.SbcFusionEngine
import de.visiongaia.gedefense.mobile.core.SbcFusionResult
import de.visiongaia.gedefense.mobile.core.SbcSignal

// STATUS: PLATIN
enum class InstallFastRisk { LOW, REVIEW, HIGH, SEVERE }
enum class InstallFastVerdict { RELEASE_PENDING_DEEP, HOLD_FOR_DEEP, BLOCK }

data class InstallFastPolicyInput(
    val resultAvailable: Boolean,
    val blockThreat: Boolean,
    val correlateThreat: Boolean,
    val signerAvailable: Boolean,
    val signerContinuity: Boolean,
    val approvalStale: Boolean,
    val risk: InstallFastRisk,
)

/** Pure local policy for the stage-1 install/update verdict. */
object InstallGuardPolicy {
    fun fastVerdict(input: InstallFastPolicyInput): InstallFastVerdict {
        if (!input.resultAvailable) return InstallFastVerdict.HOLD_FOR_DEEP
        if (input.blockThreat || input.risk == InstallFastRisk.SEVERE) return InstallFastVerdict.BLOCK
        if (!input.signerAvailable || !input.signerContinuity || input.correlateThreat ||
            input.risk == InstallFastRisk.HIGH || input.risk == InstallFastRisk.REVIEW || input.approvalStale
        ) return InstallFastVerdict.HOLD_FOR_DEEP
        return InstallFastVerdict.RELEASE_PENDING_DEEP
    }
}

/**
 * Immutable proof that SBC corroboration crossed the multi-family quarantine threshold.
 *
 * Quarantine authority must never be derived from a single family. [from] re-derives the decisive
 * facts from [SbcFusionResult] instead of trusting only the convenience fields: a result that
 * declares `corroborated = true` and `familyCount = 2` while carrying fewer than two distinct
 * families is rejected, and the entity must be a valid package name.
 */
class SbcCorroborationProof private constructor(
    val entity: String,
    val familyCount: Int,
    val score: Int,
    val families: Set<SbcFamily>,
) {
    fun confirms(packageName: String): Boolean =
        InstallPackageNames.normalize(packageName)?.let { it == entity } == true

    override fun toString(): String =
        "SbcCorroborationProof(entity=$entity, familyCount=$familyCount, score=$score)"

    companion object {
        fun from(sbc: SbcFusionResult?): SbcCorroborationProof? {
            val result = sbc ?: return null
            if (!result.corroborated) return null
            val observedFamilies = result.families.toSet()
            if (observedFamilies.size < SbcFusionEngine.MIN_CORROBORATING_FAMILIES) return null
            if (result.familyCount < SbcFusionEngine.MIN_CORROBORATING_FAMILIES) return null
            val entity = InstallPackageNames.normalize(result.entity) ?: return null
            val declared = result.familyCount.coerceIn(0, SbcFamily.entries.size)
            return SbcCorroborationProof(
                entity = entity,
                familyCount = maxOf(declared, observedFamilies.size),
                score = result.score.coerceIn(0, 100),
                families = observedFamilies.toSet(),
            )
        }
    }
}

/** Decision context for a package-specific egress quarantine. Not an enforcement capability itself. */
data class InstallGuardQuarantineRecommendation(
    val packageName: String,
    val recommended: Boolean,
    val familyCount: Int,
    val score: Int,
    val reasonCodes: List<String>,
    val corroboration: SbcCorroborationProof?,
    val provenanceRiskScore: Int = 0,
    val provenanceReview: Boolean = false,
)

/**
 * Quarantine authorization policy.
 *
 * The only path to `recommended = true` is a corroborated multi-family SBC result for exactly this
 * package. Provenance findings and permits are never sufficient on their own.
 */
object InstallGuardQuarantinePolicy {
    const val MAX_REASONS = 8

    fun evaluate(
        packageName: String,
        sbc: SbcFusionResult?,
        selfPackageName: String? = null,
    ): InstallGuardQuarantineRecommendation {
        val safePackage = InstallPackageNames.normalize(packageName)
            ?: return denied(packageName, sbc, "invalid_package")
        if (selfPackageName != null && safePackage == selfPackageName) {
            return denied(safePackage, sbc, "self_package")
        }
        val proof = SbcCorroborationProof.from(sbc)
            ?: return denied(
                safePackage,
                sbc,
                when {
                    sbc == null -> "sbc_missing"
                    !sbc.corroborated -> "sbc_not_corroborated"
                    else -> "sbc_insufficient_families"
                },
            )
        if (!proof.confirms(safePackage)) return denied(safePackage, sbc, "sbc_entity_mismatch")
        return InstallGuardQuarantineRecommendation(
            packageName = safePackage,
            recommended = true,
            familyCount = proof.familyCount,
            score = proof.score,
            reasonCodes = listOf(
                "sbc_multi_family_corroboration",
                "sbc_family_count_${proof.familyCount}",
            ),
            corroboration = proof,
        )
    }

    private fun denied(
        packageName: String,
        sbc: SbcFusionResult?,
        vararg reasons: String,
    ): InstallGuardQuarantineRecommendation = InstallGuardQuarantineRecommendation(
        packageName = InstallPackageNames.normalize(packageName).orEmpty(),
        recommended = false,
        familyCount = sbc?.let { maxOf(it.familyCount, it.families.size).coerceIn(0, SbcFamily.entries.size) } ?: 0,
        score = sbc?.score?.coerceIn(0, 100) ?: 0,
        reasonCodes = reasons.asSequence()
            .map { it.trim().take(48) }
            .filter { it.isNotEmpty() }
            .distinct()
            .take(MAX_REASONS)
            .toList(),
        corroboration = null,
    )
}

/** Result of the explicit PermitV1 review path. `allowed = false` is the fail-closed default. */
data class InstallGuardReleaseReview(
    val allowed: Boolean,
    val reasonCodes: List<String>,
) {
    companion object {
        const val MAX_REASONS = 8
    }
}

/**
 * Explicit PermitV1 review/release policy for an existing package quarantine.
 *
 * A release requires all of the following, in this order:
 * 1. a currently quarantined, syntactically valid package (the policy store never quarantines self);
 * 2. no active `MALWARE.*` or `XDR.SELF_TAMPER` signal, which a permit can never suppress;
 * 3. a broker-backed permit that validates for the supplied binary digest;
 * 4. a corroborated multi-family SBC result for exactly this package.
 *
 * [activeRuleIds] must be supplied by the caller from the package's current XDR/engine findings.
 * An empty collection means "no signal known"; it is never inferred from a permit.
 */
object InstallGuardReleasePolicy {
    fun review(
        packageName: String,
        quarantined: Boolean,
        permits: PermitBroker?,
        permitId: String?,
        currentBinaryDigest: String?,
        sbc: SbcFusionResult?,
        activeRuleIds: Collection<String>,
    ): InstallGuardReleaseReview {
        val safePackage = InstallPackageNames.normalize(packageName)
            ?: return denied("invalid_package")
        if (!quarantined) return denied("package_not_quarantined")
        if (activeRuleIds.any { PermitBroker.isNonSuppressible(it) }) {
            return denied("non_suppressible_signal")
        }
        val broker = permits ?: return denied("permit_broker_unavailable")
        val id = permitId?.trim()?.takeIf { it.isNotEmpty() } ?: return denied("permit_missing")
        val validation = try {
            broker.validate(id, currentBinaryDigest)
        } catch (_: RuntimeException) {
            return denied("permit_validation_failed")
        }
        if (!validation.valid) {
            val reasons = mutableListOf("permit_invalid")
            permitReasonToken(validation.reason)?.let { reasons += "permit_reason_$it" }
            return review(allowed = false, reasons)
        }
        val permit = validation.permit ?: return denied("permit_unbound")
        if (permit.schema != PermitBroker.SCHEMA) return denied("permit_schema_mismatch")
        if (permit.suppressibleRules.any { PermitBroker.isNonSuppressible(it) }) {
            return denied("permit_non_suppressible_rule")
        }
        val proof = SbcCorroborationProof.from(sbc) ?: return denied("sbc_corroboration_missing")
        if (!proof.confirms(safePackage)) return denied("sbc_entity_mismatch")
        return InstallGuardReleaseReview(
            allowed = true,
            reasonCodes = listOf(
                "permit_valid",
                "permit_${permit.decision.name.lowercase()}",
                "sbc_multi_family_corroboration",
            ),
        )
    }

    private val REASON_PATTERN = Regex("[a-z0-9_]+")

    private fun permitReasonToken(value: String): String? {
        val normalized = value.trim().lowercase()
        return normalized.takeIf { it.length in 1..48 && REASON_PATTERN.matches(it) }
    }

    private fun denied(vararg reasons: String): InstallGuardReleaseReview =
        review(allowed = false, reasons.asList())

    private fun review(allowed: Boolean, reasons: Collection<String>): InstallGuardReleaseReview =
        InstallGuardReleaseReview(
            allowed = allowed,
            reasonCodes = reasons.asSequence()
                .map { it.trim().take(48) }
                .filter { it.isNotEmpty() }
                .distinct()
                .take(InstallGuardReleaseReview.MAX_REASONS)
                .toList(),
        )
}

/**
 * Pure admission rule for [PackageEgressGateResponder.applyConfirmedQuarantine].
 *
 * The egress gate may only widen its live deny set from a multi-family corroborated recommendation.
 * A missing proof, an entity mismatch, an invalid package or a full bounded set returns `null`,
 * which callers must treat as "do not touch the gate" (fail-closed).
 */
object PackageEgressQuarantinePolicy {
    fun confirmedQuarantine(
        current: Set<String>,
        packageName: String,
        corroboration: SbcCorroborationProof?,
    ): Set<String>? {
        val proof = corroboration ?: return null
        val safePackage = InstallPackageNames.normalize(packageName) ?: return null
        if (!proof.confirms(safePackage)) return null
        val sanitized = sanitizePackages(current)
        if (safePackage in sanitized) return sanitized
        val next = sanitizePackages(sanitized + safePackage)
        return next.takeIf { safePackage in it }
    }

    private fun sanitizePackages(input: Set<String>): Set<String> = input.asSequence()
        .mapNotNull(InstallPackageNames::normalize)
        .distinct()
        .take(MAX_PACKAGES)
        .toCollection(LinkedHashSet())

    private const val MAX_PACKAGES = 256
}

// -------------------------------------------------------------------------------------------------
// SBC-EXEC ingress: executable/payload-content static evidence only
// -------------------------------------------------------------------------------------------------

/**
 * Bounded input for the SBC `EXEC` family.
 *
 * [threatMatches] are the `indicator:CLASS` tokens produced by the bounded static scan of inspected
 * APK entries (`classes*.dex`, native `lib` `.so` entries and textual assets); [findingCodes] are the
 * derived [de.visiongaia.gedefense.mobile.AppRiskFinding] codes. Capability-only metadata findings
 * never appear here, so a caller cannot manufacture an EXEC family signal.
 */
data class InstallExecSignalInput(
    val analysisMode: String = "",
    val threatMatches: List<String> = emptyList(),
    val findingCodes: List<String> = emptyList(),
)

/**
 * Maps real executable-content evidence to one bounded [SbcSignal] of family [SbcFamily.EXEC].
 *
 * Fail-closed by construction: without a blocking/correlating token match or the derived
 * `embedded_*` payload finding there is no signal at all. The confidence is a fixed, documented
 * value per evidence class, never derived from a caller-supplied score.
 */
object InstallExecSignalPolicy {
    const val SCHEMA = "sbc-exec-ingress/v1"
    const val MAX_CONFIDENCE = 90
    private const val MAX_FINDING_CODES = 8
    private const val MAX_DETAIL_CHARS = 200
    private const val BLOCK_SUFFIX = ":BLOCK"
    private const val CORRELATE_SUFFIX = ":CORRELATE"
    private const val EMBEDDED_BLOCK = "embedded_blocklist_endpoint"
    private const val EMBEDDED_CORRELATE = "embedded_correlated_endpoint"

    fun signal(packageName: String, input: InstallExecSignalInput, atMillis: Long): SbcSignal? {
        val entity = InstallPackageNames.normalize(packageName) ?: return null
        val codes = input.findingCodes.asSequence()
            .map { it.trim().lowercase() }
            .filter { it.length in 1..64 }
            .distinct()
            .take(MAX_FINDING_CODES)
            .toList()
        val blockMatches = input.threatMatches.count { it.endsWith(BLOCK_SUFFIX) }
        val correlateMatches = input.threatMatches.count { it.endsWith(CORRELATE_SUFFIX) }
        val embeddedBlock = EMBEDDED_BLOCK in codes
        val embeddedCorrelate = EMBEDDED_CORRELATE in codes
        val confidence = when {
            blockMatches > 0 || embeddedBlock -> 85
            correlateMatches > 0 || embeddedCorrelate -> 65
            else -> return null
        }
        val detail = buildString {
            append("exec_content_static_scan")
            append(";mode=")
            append(input.analysisMode.trim().take(24).ifEmpty { "unknown" })
            if (blockMatches > 0) append(";block_matches=").append(blockMatches)
            if (correlateMatches > 0) append(";correlate_matches=").append(correlateMatches)
            if (embeddedBlock) append(";embedded_block")
            if (embeddedCorrelate) append(";embedded_correlate")
        }
        return SbcSignal(
            family = SbcFamily.EXEC,
            entity = entity,
            confidence = confidence.coerceIn(0, MAX_CONFIDENCE),
            atMillis = atMillis.coerceAtLeast(0L),
            detail = detail.take(MAX_DETAIL_CHARS),
        )
    }
}

// -------------------------------------------------------------------------------------------------
// Operator snapshot for the "Quarantine / Permit" surface
// -------------------------------------------------------------------------------------------------

/** One bounded, display-ready quarantine row. Display and audit data only, never enforcement. */
data class InstallQuarantineOperatorEntry(
    val packageName: String,
    val families: List<String>,
    val familyCount: Int,
    val score: Int,
    val provenanceReasons: List<String>,
    val provenanceRiskScore: Int,
    val activeRuleIds: List<String>,
    val permitRequired: Boolean,
    val releaseBlocked: Boolean,
    val recommended: Boolean,
    val reasonCodes: List<String>,
    val currentBinaryDigest: String?,
    val permitId: String?,
)

/** Bounded operator projection; [MAX_ENTRIES] reflects the maximum the UI is allowed to render. */
data class InstallQuarantineOperatorSnapshot(
    val entries: List<InstallQuarantineOperatorEntry>,
    val truncated: Boolean,
    val permitBrokerAvailable: Boolean,
    val generatedAtMillis: Long,
) {
    companion object {
        const val MAX_ENTRIES = 8
        val EMPTY = InstallQuarantineOperatorSnapshot(emptyList(), false, false, 0L)
    }
}

/** Pure mapping from quarantine authority + SBC/Provenance/XDR facts to a bounded operator view. */
object InstallQuarantineOperatorPolicy {
    const val MAX_ENTRIES = InstallQuarantineOperatorSnapshot.MAX_ENTRIES
    const val MAX_FAMILIES = 8
    const val MAX_RULES = 8
    const val MAX_PROVENANCE_REASONS = 4
    const val MAX_REASON_CODES = 6
    private const val MAX_DIGEST_CHARS = 128
    private const val MIN_DIGEST_CHARS = 16
    private const val PROVENANCE_PREFIX = "provenance_"
    private val RULE_PATTERN = Regex("[A-Za-z0-9_.:-]{1,96}")
    private val DIGEST_PATTERN = Regex("[A-Za-z0-9:_/+=.-]{16,128}")

    fun entry(
        recommendation: InstallGuardQuarantineRecommendation,
        sbc: SbcFusionResult?,
        activeRuleIds: Collection<String>,
        currentBinaryDigest: String?,
    ): InstallQuarantineOperatorEntry {
        val families = sbc?.families.orEmpty().asSequence()
            .map { it.id }
            .distinct()
            .sorted()
            .take(MAX_FAMILIES)
            .toList()
        val rules = sanitizeRuleIds(activeRuleIds)
        val releaseBlocked = rules.any { PermitBroker.isNonSuppressible(it) }
        val recommended = recommendation.recommended
        return InstallQuarantineOperatorEntry(
            packageName = recommendation.packageName,
            families = families,
            familyCount = maxOf(recommendation.familyCount, families.size).coerceIn(0, SbcFamily.entries.size),
            score = maxOf(recommendation.score, sbc?.score ?: 0).coerceIn(0, 100),
            provenanceReasons = recommendation.reasonCodes.asSequence()
                .filter { it.startsWith(PROVENANCE_PREFIX) }
                .distinct()
                .take(MAX_PROVENANCE_REASONS)
                .toList(),
            provenanceRiskScore = recommendation.provenanceRiskScore.coerceIn(0, 100),
            activeRuleIds = rules,
            permitRequired = recommended && !releaseBlocked,
            releaseBlocked = releaseBlocked,
            recommended = recommended,
            reasonCodes = recommendation.reasonCodes.asSequence()
                .map { it.trim().take(48) }
                .filter { it.isNotEmpty() }
                .distinct()
                .take(MAX_REASON_CODES)
                .toList(),
            currentBinaryDigest = normalizeBinaryDigest(currentBinaryDigest),
            permitId = InstallPermitIdPolicy.forPackage(recommendation.packageName),
        )
    }

    fun snapshot(
        entries: List<InstallQuarantineOperatorEntry>,
        truncated: Boolean,
        permitBrokerAvailable: Boolean,
        generatedAtMillis: Long,
    ): InstallQuarantineOperatorSnapshot {
        val ordered = entries.asSequence()
            .sortedWith(
                compareByDescending<InstallQuarantineOperatorEntry> { it.recommended }
                    .thenByDescending { it.releaseBlocked }
                    .thenByDescending { it.score }
                    .thenBy { it.packageName },
            )
            .take(MAX_ENTRIES)
            .toList()
        return InstallQuarantineOperatorSnapshot(
            entries = ordered,
            truncated = truncated || entries.size > MAX_ENTRIES,
            permitBrokerAvailable = permitBrokerAvailable,
            generatedAtMillis = generatedAtMillis.coerceAtLeast(0L),
        )
    }

    fun sanitizeRuleIds(ruleIds: Collection<String>): List<String> = ruleIds.asSequence()
        .map { it.trim() }
        .filter { RULE_PATTERN.matches(it) }
        .distinct()
        .take(MAX_RULES)
        .toList()

    /** Bounded binary-digest input for PermitV1 binding; case is preserved for base64 material. */
    fun normalizeBinaryDigest(value: String?): String? {
        val trimmed = value?.trim() ?: return null
        if (trimmed.length !in MIN_DIGEST_CHARS..MAX_DIGEST_CHARS) return null
        return trimmed.takeIf { DIGEST_PATTERN.matches(it) }
    }
}

/**
 * Deterministic permit identity for an operator-reviewed package.
 *
 * The id is stable so re-issuing a permit replaces the previous decision instead of accumulating
 * unreachable permits in the bounded [PermitBroker] state.
 */
object InstallPermitIdPolicy {
    const val PREFIX = "permit:"
    const val MAX_ID_CHARS = 96

    fun forPackage(packageName: String): String? {
        val safePackage = InstallPackageNames.normalize(packageName) ?: return null
        return (PREFIX + safePackage).take(MAX_ID_CHARS)
    }
}
