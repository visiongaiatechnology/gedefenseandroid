package de.visiongaia.gedefense.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pure mapping from fake PackageManager facts to a bounded [InstallProvenanceInput].
 *
 * The Android adapter (getInstallSourceInfo / getInstallerPackageName / signingInfo) is a thin shell
 * around these facts; the decision logic exercised here is exactly what [InstallGuard] ingests.
 */
class InstallProvenanceFactsTest {
    private val signerA = "a".repeat(64)
    private val signerB = "b".repeat(64)
    private val vending = "com.android.vending"
    private val unknownInstaller = "com.example.sideload"
    private val camera = "android.permission.CAMERA"
    private val internet = "android.permission.INTERNET"
    private val readSms = "android.permission.READ_SMS"
    private val networkState = "android.permission.ACCESS_NETWORK_STATE"

    private val criticalPermissions = setOf(camera, readSms, "android.permission.REQUEST_INSTALL_PACKAGES")

    private fun facts(
        update: Boolean = true,
        installer: String? = vending,
        sessionInstaller: String? = vending,
        firstInstaller: String? = vending,
        signerSha256: String? = signerA,
        declaredPermissions: Set<String> = setOf(internet, camera),
        debuggable: Boolean = false,
        testOnly: Boolean = false,
        targetSdk: Int? = 34,
    ) = InstallProvenanceFacts(
        update = update,
        installerPackage = installer,
        sessionInstallerPackage = sessionInstaller,
        firstInstallerPackage = firstInstaller,
        signerSha256 = signerSha256,
        declaredPermissions = declaredPermissions,
        debuggable = debuggable,
        testOnly = testOnly,
        targetSdk = targetSdk,
    )

    private fun baseline(
        installer: String? = vending,
        signer: String? = signerA,
        declared: Set<String> = setOf(internet, camera),
    ) = InstallProvenanceBaseline(
        installerPackage = installer,
        signerSha256 = signer,
        declaredPermissions = declared,
    )

    private fun assess(
        facts: InstallProvenanceFacts = facts(),
        baseline: InstallProvenanceBaseline = baseline(),
    ): ProvenanceAssessment = InstallProvenancePolicy.assess(
        InstallProvenanceCollector.input(facts, baseline, criticalPermissions),
    )

    @Test
    fun cleanKnownUpdateProducesNoFindings() {
        val assessment = assess()
        assertEquals(emptyList<ProvenanceFinding>(), assessment.findings)
        assertEquals(0, assessment.riskScore)
        assertFalse(assessment.requiresReview)
    }

    @Test
    fun signerAndInstallerDriftFromPersistedBaselineAreDetected() {
        val assessment = assess(
            facts = facts(signerSha256 = signerB, installer = unknownInstaller, sessionInstaller = unknownInstaller),
            baseline = baseline(signer = signerA, installer = vending),
        )
        assertTrue(ProvenanceFinding.SIGNER_CHANGED in assessment.findings)
        assertTrue(ProvenanceFinding.INSTALLER_DRIFT in assessment.findings)
        assertTrue(assessment.requiresReview)
        assertTrue(assessment.riskScore in 1..100)
    }

    @Test
    fun criticalPermissionAdditionIsDerivedAndNonCriticalIsIgnored() {
        val input = InstallProvenanceCollector.input(
            facts = facts(declaredPermissions = setOf(internet, camera, readSms, networkState)),
            baseline = baseline(declared = setOf(internet)),
            criticalPermissions = criticalPermissions,
        )
        assertEquals(setOf(camera, readSms), input.criticalPermissionAdditions)
        assertTrue(ProvenanceFinding.CRITICAL_PERMISSION_ADDED in assess(facts = facts(declaredPermissions = setOf(internet, camera, readSms, networkState)), baseline = baseline(declared = setOf(internet))).findings)
    }

    @Test
    fun firstInstallWithoutInstallerIsUnverifiedButNeverClaimsSignerBaselineDrift() {
        val assessment = assess(
            facts = facts(update = false, installer = null, sessionInstaller = null, firstInstaller = null),
            baseline = InstallProvenanceBaseline(),
        )
        assertTrue(ProvenanceFinding.INSTALLER_UNVERIFIED in assessment.findings)
        assertFalse(ProvenanceFinding.UPDATE_WITHOUT_SIGNER_BASELINE in assessment.findings)
        assertFalse(ProvenanceFinding.SIGNER_CHANGED in assessment.findings)
        assertTrue(ProvenanceFinding.SESSION_INSTALLER_UNKNOWN in assessment.findings)
    }

    @Test
    fun updateWithoutSignerOrInstallerBaselineRequiresReview() {
        val assessment = assess(
            facts = facts(),
            baseline = InstallProvenanceBaseline(),
        )
        assertTrue(ProvenanceFinding.UPDATE_WITHOUT_SIGNER_BASELINE in assessment.findings)
        assertTrue(assessment.requiresReview)
    }

    @Test
    fun legacyTargetSdkIsReviewContextAndModernTargetSdkIsNot() {
        val legacy = assess(facts = facts(targetSdk = 29))
        assertTrue(ProvenanceFinding.LEGACY_TARGET_SDK in legacy.findings)
        assertTrue(legacy.requiresReview)

        val modern = assess(facts = facts(targetSdk = 34))
        assertFalse(ProvenanceFinding.LEGACY_TARGET_SDK in modern.findings)
        assertFalse(modern.requiresReview)

        val unknown = assess(facts = facts(targetSdk = null))
        assertFalse(ProvenanceFinding.LEGACY_TARGET_SDK in unknown.findings)
    }

    @Test
    fun debuggableAndTestOnlyFlagsRequireReview() {
        val assessment = assess(facts = facts(debuggable = true, testOnly = true))
        assertTrue(ProvenanceFinding.DEBUGGABLE_BUILD in assessment.findings)
        assertTrue(ProvenanceFinding.TEST_ONLY_BUILD in assessment.findings)
        assertTrue(assessment.requiresReview)
    }

    @Test
    fun hostilePermissionNamesCannotBecomeFindings() {
        val hostile = setOf("two words", "android.permission.\nMALWARE.X", "", "x")
        val assessment = InstallProvenancePolicy.assess(
            InstallProvenanceCollector.input(
                facts = facts(declaredPermissions = hostile),
                baseline = baseline(declared = emptySet()),
                criticalPermissions = hostile,
            ),
        )
        assertFalse(ProvenanceFinding.CRITICAL_PERMISSION_ADDED in assessment.findings)
    }

    @Test
    fun permissionAdditionsAreBounded() {
        val declared = (0 until 400).mapTo(LinkedHashSet()) { "android.permission.TEST_$it" }
        val input = InstallProvenanceCollector.input(
            facts = facts(declaredPermissions = declared),
            baseline = baseline(declared = emptySet()),
            criticalPermissions = declared,
        )
        assertTrue(input.criticalPermissionAdditions.size <= 32)
    }

    @Test
    fun missingSignerIsReviewableAndNeverFabricatesContinuity() {
        val assessment = assess(facts = facts(signerSha256 = null), baseline = baseline(signer = signerA))
        assertTrue(ProvenanceFinding.SIGNER_MISSING in assessment.findings)
        assertFalse(ProvenanceFinding.SIGNER_CHANGED in assessment.findings)
        assertTrue(assessment.requiresReview)
    }
}
