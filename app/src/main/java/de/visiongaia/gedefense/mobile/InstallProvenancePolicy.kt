package de.visiongaia.gedefense.mobile

// STATUS: PLATIN
/**
 * Pure install/update provenance policy.
 *
 * The Android adapter supplies facts that mirror [android.content.pm.PackageManager.getInstallSourceInfo]
 * plus persisted baseline facts (previous signer, previous installer). This file deliberately has no
 * Android imports and performs no PackageManager calls: it must stay unit-testable and must never
 * become an enforcement path with Binder side effects.
 *
 * The assessment is advisory. A provenance finding can require analyst review, but it is never
 * sufficient on its own to widen a package quarantine; that authority lives in
 * [InstallGuardQuarantinePolicy] and requires multi-family SBC corroboration.
 */
enum class ProvenanceFinding(val code: String, val weight: Int, val requiresReview: Boolean) {
    /** The signer digest differs from the persisted baseline. Highest-weight install drift signal. */
    SIGNER_CHANGED("provenance_signer_changed", 85, true),

    /** The current signer digest is missing or not a trustworthy digest. */
    SIGNER_MISSING("provenance_signer_missing", 70, true),

    /** An update introduces permissions the caller classified as critical. */
    CRITICAL_PERMISSION_ADDED("provenance_critical_permission_added", 55, true),

    /** The installed application is debuggable. */
    DEBUGGABLE_BUILD("provenance_debuggable_build", 45, true),

    /** The installer of an update differs from the persisted installer baseline. */
    INSTALLER_DRIFT("provenance_installer_drift", 40, true),

    /** An update has no install source at all. */
    INSTALLER_UNKNOWN_UPDATE("provenance_installer_unknown_update", 40, true),

    /** The application declares android:testOnly. */
    TEST_ONLY_BUILD("provenance_test_only_build", 35, true),

    /** An update is observed without a persisted signer baseline, so continuity cannot be proven. */
    UPDATE_WITHOUT_SIGNER_BASELINE("provenance_update_without_signer_baseline", 30, true),

    /** The originating (first) installer differs from the current installer. */
    ORIGIN_DRIFT("provenance_origin_drift", 30, true),

    /** The session initiator and the installer disagree; usually installer delegation. */
    SESSION_INSTALLER_MISMATCH("provenance_session_installer_mismatch", 20, false),

    /** The session initiator is absent (preload, adb, or an unverifiable install session). */
    SESSION_INSTALLER_UNKNOWN("provenance_session_installer_unknown", 20, false),

    /** A first install has no installer package (sideload / unknown source). */
    INSTALLER_UNVERIFIED("provenance_installer_unverified", 20, false),

    /**
     * The update targets a legacy platform API level ([InstallProvenancePolicy.MAX_REVIEWED_TARGET_SDK]
     * or lower). Such builds opt out of modern sandbox, storage and background restrictions.
     */
    LEGACY_TARGET_SDK("provenance_legacy_target_sdk", 25, true),
}

/**
 * Bounded facts for one observed install or update. Null means "not reported by the platform";
 * blank values are normalized to null by [InstallProvenancePolicy].
 *
 * [criticalPermissionAdditions] must already be diffed by the caller against the previously held
 * permissions and filtered to permissions the caller classifies as critical. Keeping that platform
 * classification outside this pure policy avoids duplicating Android's permission-risk model here.
 */
data class InstallProvenanceInput(
    val update: Boolean,
    val installerPackage: String? = null,
    val sessionInstallerPackage: String? = null,
    val firstInstallerPackage: String? = null,
    val knownInstallerPackage: String? = null,
    val signerSha256: String? = null,
    val knownSignerSha256: String? = null,
    val debuggable: Boolean = false,
    val testOnly: Boolean = false,
    val criticalPermissionAdditions: Set<String> = emptySet(),
    /** `ApplicationInfo.targetSdkVersion` of the observed build, or null when unknown. */
    val targetSdk: Int? = null,
)

/**
 * Platform-neutral facts for one observed install or update, as supplied by the Android
 * PackageManager adapter. The adapter performs bounded, read-only PackageManager queries; this class
 * deliberately carries no Binder references so the mapping stays unit-testable off-device.
 */
data class InstallProvenanceFacts(
    val update: Boolean,
    val installerPackage: String? = null,
    val sessionInstallerPackage: String? = null,
    val firstInstallerPackage: String? = null,
    val signerSha256: String? = null,
    val declaredPermissions: Set<String> = emptySet(),
    val debuggable: Boolean = false,
    val testOnly: Boolean = false,
    val targetSdk: Int? = null,
)

/**
 * Previously held install facts used to detect drift. Both values come from authenticated local
 * state (the scanner package cache) and may legitimately be null/empty when nothing is known yet;
 * an unknown baseline then produces the explicit "without baseline" findings, never a fake match.
 */
data class InstallProvenanceBaseline(
    val installerPackage: String? = null,
    val signerSha256: String? = null,
    val declaredPermissions: Set<String> = emptySet(),
)

/**
 * Pure adapter from observed [InstallProvenanceFacts] plus the persisted [InstallProvenanceBaseline]
 * to a bounded [InstallProvenanceInput].
 *
 * Permission additions are computed by the caller because the platform permission-risk model lives
 * in the caller; they are re-normalized by [InstallProvenancePolicy.assess].
 */
object InstallProvenanceCollector {
    const val MAX_DECLARED_PERMISSIONS = 256
    private const val MAX_PERMISSION_ADDITIONS = 32

    fun input(
        facts: InstallProvenanceFacts,
        baseline: InstallProvenanceBaseline,
        criticalPermissions: Set<String>,
    ): InstallProvenanceInput {
        val declared = normalizePermissions(facts.declaredPermissions)
        val previous = normalizePermissions(baseline.declaredPermissions)
        val additions = declared.asSequence()
            .filter { it !in previous }
            .filter { it in criticalPermissions }
            .take(MAX_PERMISSION_ADDITIONS)
            .toCollection(LinkedHashSet())
        return InstallProvenanceInput(
            update = facts.update,
            installerPackage = facts.installerPackage,
            sessionInstallerPackage = facts.sessionInstallerPackage,
            firstInstallerPackage = facts.firstInstallerPackage,
            knownInstallerPackage = baseline.installerPackage,
            signerSha256 = facts.signerSha256,
            knownSignerSha256 = baseline.signerSha256,
            debuggable = facts.debuggable,
            testOnly = facts.testOnly,
            criticalPermissionAdditions = additions,
            targetSdk = facts.targetSdk,
        )
    }

    private fun normalizePermissions(values: Set<String>): Set<String> = values.asSequence()
        .map { it.trim() }
        .filter { it.isNotEmpty() }
        .distinct()
        .take(MAX_DECLARED_PERMISSIONS)
        .toCollection(LinkedHashSet())
}

/** Bounded provenance result. [findings] is ordered by weight and contains no duplicates. */
data class ProvenanceAssessment(
    val findings: List<ProvenanceFinding>,
    val riskScore: Int,
    val requiresReview: Boolean,
) {
    /** Stable audit projection for XDR reason codes. */
    val codes: List<String> get() = findings.map { it.code }

    /**
     * Re-establishes the invariants relied on by [InstallGuard]: duplicate-free, at most
     * [MAX_FINDINGS] entries, riskScore in 0..100, and a review flag that can only be raised.
     * The flag is never cleared here, so a caller-supplied review requirement stays fail-safe.
     */
    fun bounded(): ProvenanceAssessment {
        val ordered = findings.asSequence()
            .distinct()
            .sortedWith(FINDING_ORDER)
            .take(MAX_FINDINGS)
            .toList()
        val computed = ordered.sumOf { it.weight }.coerceIn(0, 100)
        return ProvenanceAssessment(
            findings = ordered,
            riskScore = maxOf(riskScore.coerceIn(0, 100), computed),
            requiresReview = requiresReview || ordered.any { it.requiresReview },
        )
    }

    companion object {
        const val SCHEMA = "install-provenance/v1"
        const val MAX_FINDINGS = 12

        val EMPTY = ProvenanceAssessment(emptyList(), 0, false)
    }
}

/** Pure mapping from install-source-like facts to bounded [ProvenanceAssessment] findings. */
object InstallProvenancePolicy {
    fun assess(input: InstallProvenanceInput): ProvenanceAssessment {
        val findings = LinkedHashSet<ProvenanceFinding>(ProvenanceAssessment.MAX_FINDINGS)

        val signer = normalizeSigner(input.signerSha256)
        val knownSigner = normalizeSigner(input.knownSignerSha256)
        when {
            signer == null -> findings += ProvenanceFinding.SIGNER_MISSING
            knownSigner != null && signer != knownSigner -> findings += ProvenanceFinding.SIGNER_CHANGED
            knownSigner == null && input.update -> findings += ProvenanceFinding.UPDATE_WITHOUT_SIGNER_BASELINE
        }

        val installer = InstallPackageNames.normalize(input.installerPackage)
        val sessionInstaller = InstallPackageNames.normalize(input.sessionInstallerPackage)
        val firstInstaller = InstallPackageNames.normalize(input.firstInstallerPackage)
        val knownInstaller = InstallPackageNames.normalize(input.knownInstallerPackage)

        if (installer == null) {
            findings += if (input.update) {
                ProvenanceFinding.INSTALLER_UNKNOWN_UPDATE
            } else {
                ProvenanceFinding.INSTALLER_UNVERIFIED
            }
        }
        if (input.update && installer != null && knownInstaller != null && installer != knownInstaller) {
            findings += ProvenanceFinding.INSTALLER_DRIFT
        }
        if (installer != null && firstInstaller != null && installer != firstInstaller) {
            findings += ProvenanceFinding.ORIGIN_DRIFT
        }
        if (sessionInstaller == null) {
            findings += ProvenanceFinding.SESSION_INSTALLER_UNKNOWN
        } else if (installer != null && sessionInstaller != installer) {
            findings += ProvenanceFinding.SESSION_INSTALLER_MISMATCH
        }

        if (normalizePermissionAdditions(input.criticalPermissionAdditions).isNotEmpty()) {
            findings += ProvenanceFinding.CRITICAL_PERMISSION_ADDED
        }
        if (input.debuggable) findings += ProvenanceFinding.DEBUGGABLE_BUILD
        if (input.testOnly) findings += ProvenanceFinding.TEST_ONLY_BUILD
        val targetSdk = input.targetSdk
        if (targetSdk != null && targetSdk in 1..MAX_REVIEWED_TARGET_SDK) {
            findings += ProvenanceFinding.LEGACY_TARGET_SDK
        }

        return ProvenanceAssessment(
            findings = findings.sortedWith(FINDING_ORDER),
            riskScore = findings.sumOf { it.weight }.coerceIn(0, 100),
            requiresReview = findings.any { it.requiresReview },
        )
    }

    /** Highest `targetSdkVersion` that still counts as a legacy build for provenance review. */
    const val MAX_REVIEWED_TARGET_SDK = 29

    private const val MAX_PERMISSION_ADDITIONS = 32
    private const val MIN_SIGNER_CHARS = 16
    private const val MAX_SIGNER_CHARS = 128
    private val SIGNER_PATTERN = Regex("[a-z0-9:+_/=.-]+")
    private val PERMISSION_PATTERN = Regex("[A-Za-z0-9_]+(?:\\.[A-Za-z0-9_]+)+")

    private fun normalizeSigner(value: String?): String? {
        val normalized = value?.trim()?.lowercase() ?: return null
        if (normalized.length !in MIN_SIGNER_CHARS..MAX_SIGNER_CHARS) return null
        return normalized.takeIf { SIGNER_PATTERN.matches(it) }
    }

    private fun normalizePermissionAdditions(input: Set<String>): Set<String> = input.asSequence()
        .map { it.trim() }
        .filter { it.length in 3..128 && PERMISSION_PATTERN.matches(it) }
        .distinct()
        .take(MAX_PERMISSION_ADDITIONS)
        .toSet()
}

/** Shared package-name normalization for pure install policies. */
internal object InstallPackageNames {
    private val PACKAGE_PATTERN = Regex("[A-Za-z0-9_]+(?:\\.[A-Za-z0-9_]+)+")
    private val SENTINELS = setOf("unknown", "null", "undefined", "none")

    fun normalize(value: String?): String? {
        val trimmed = value?.trim() ?: return null
        if (trimmed.length !in 3..256) return null
        if (trimmed.lowercase() in SENTINELS) return null
        return trimmed.takeIf { PACKAGE_PATTERN.matches(it) }
    }
}

private val FINDING_ORDER: Comparator<ProvenanceFinding> =
    compareByDescending<ProvenanceFinding> { it.weight }.thenBy { it.ordinal }
