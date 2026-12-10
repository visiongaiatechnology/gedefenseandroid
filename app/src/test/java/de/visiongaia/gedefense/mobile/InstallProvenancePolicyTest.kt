package de.visiongaia.gedefense.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class InstallProvenancePolicyTest {
    private val signerA = "a".repeat(64)
    private val signerB = "b".repeat(64)

    private fun input(
        update: Boolean = true,
        installer: String? = "com.android.vending",
        sessionInstaller: String? = "com.android.vending",
        firstInstaller: String? = "com.android.vending",
        knownInstaller: String? = "com.android.vending",
        signer: String? = signerA,
        knownSigner: String? = signerA,
        debuggable: Boolean = false,
        testOnly: Boolean = false,
        criticalPermissions: Set<String> = emptySet(),
    ) = InstallProvenanceInput(
        update = update,
        installerPackage = installer,
        sessionInstallerPackage = sessionInstaller,
        firstInstallerPackage = firstInstaller,
        knownInstallerPackage = knownInstaller,
        signerSha256 = signer,
        knownSignerSha256 = knownSigner,
        debuggable = debuggable,
        testOnly = testOnly,
        criticalPermissionAdditions = criticalPermissions,
    )

    @Test
    fun cleanUpdateAndCleanFirstInstallProduceNoFindings() {
        val update = InstallProvenancePolicy.assess(input())
        assertEquals(emptyList<ProvenanceFinding>(), update.findings)
        assertEquals(0, update.riskScore)
        assertFalse(update.requiresReview)

        val firstInstall = InstallProvenancePolicy.assess(
            input(update = false, knownSigner = null, knownInstaller = null),
        )
        assertEquals(emptyList<ProvenanceFinding>(), firstInstall.findings)
        assertFalse(firstInstall.requiresReview)
    }

    @Test
    fun signerChangeRequiresReview() {
        val assessment = InstallProvenancePolicy.assess(input(signer = signerB, knownSigner = signerA))
        assertEquals(listOf(ProvenanceFinding.SIGNER_CHANGED), assessment.findings)
        assertEquals(ProvenanceFinding.SIGNER_CHANGED.weight, assessment.riskScore)
        assertTrue(assessment.requiresReview)
    }

    @Test
    fun missingSignerRequiresReviewEvenWhenNothingElseChanged() {
        val assessment = InstallProvenancePolicy.assess(input(signer = null))
        assertEquals(listOf(ProvenanceFinding.SIGNER_MISSING), assessment.findings)
        assertTrue(assessment.requiresReview)
    }

    @Test
    fun updateWithoutSignerBaselineRequiresReview() {
        val assessment = InstallProvenancePolicy.assess(input(knownSigner = null))
        assertEquals(listOf(ProvenanceFinding.UPDATE_WITHOUT_SIGNER_BASELINE), assessment.findings)
        assertTrue(assessment.requiresReview)
    }

    @Test
    fun criticalPermissionExtensionRequiresReview() {
        val assessment = InstallProvenancePolicy.assess(
            input(
                criticalPermissions = setOf(
                    "android.permission.BIND_ACCESSIBILITY_SERVICE",
                    "android.permission.REQUEST_INSTALL_PACKAGES",
                ),
            ),
        )
        assertEquals(listOf(ProvenanceFinding.CRITICAL_PERMISSION_ADDED), assessment.findings)
        assertTrue(assessment.requiresReview)
    }

    @Test
    fun malformedPermissionAdditionsAreIgnored() {
        val assessment = InstallProvenancePolicy.assess(
            input(criticalPermissions = setOf("", "two words", "android.permission.\nMALWARE.X")),
        )
        assertFalse(ProvenanceFinding.CRITICAL_PERMISSION_ADDED in assessment.findings)
        assertFalse(assessment.requiresReview)
    }

    @Test
    fun debuggableAndTestOnlyRequireReview() {
        val assessment = InstallProvenancePolicy.assess(input(debuggable = true, testOnly = true))
        assertTrue(ProvenanceFinding.DEBUGGABLE_BUILD in assessment.findings)
        assertTrue(ProvenanceFinding.TEST_ONLY_BUILD in assessment.findings)
        assertTrue(assessment.requiresReview)
        assertEquals(
            ProvenanceFinding.DEBUGGABLE_BUILD.weight + ProvenanceFinding.TEST_ONLY_BUILD.weight,
            assessment.riskScore,
        )
    }

    @Test
    fun installerAndOriginDriftAreReported() {
        val assessment = InstallProvenancePolicy.assess(
            input(
                installer = "com.example.installer",
                sessionInstaller = "com.example.installer",
                firstInstaller = "com.example.first",
                knownInstaller = "com.example.known",
            ),
        )
        assertTrue(ProvenanceFinding.INSTALLER_DRIFT in assessment.findings)
        assertTrue(ProvenanceFinding.ORIGIN_DRIFT in assessment.findings)
        assertTrue(assessment.requiresReview)
    }

    @Test
    fun unknownUpdateInstallerRequiresReviewButUnknownFirstInstallerDoesNot() {
        val update = InstallProvenancePolicy.assess(input(installer = null))
        assertEquals(listOf(ProvenanceFinding.INSTALLER_UNKNOWN_UPDATE), update.findings)
        assertTrue(update.requiresReview)

        val firstInstall = InstallProvenancePolicy.assess(
            input(update = false, installer = null, knownSigner = null, knownInstaller = null),
        )
        assertTrue(ProvenanceFinding.INSTALLER_UNVERIFIED in firstInstall.findings)
        assertFalse(firstInstall.requiresReview)
    }

    @Test
    fun hostileMetadataCannotBecomeAnArbitraryFindingCode() {
        val assessment = InstallProvenancePolicy.assess(
            input(
                installer = "com.example.app\nMALWARE.X",
                sessionInstaller = "not a package",
                firstInstaller = null,
                knownInstaller = null,
                signer = "not a signer",
                knownSigner = null,
            ),
        )
        assertTrue(ProvenanceFinding.SIGNER_MISSING in assessment.findings)
        assertTrue(ProvenanceFinding.INSTALLER_UNKNOWN_UPDATE in assessment.findings)
        assertTrue(ProvenanceFinding.SESSION_INSTALLER_UNKNOWN in assessment.findings)
        assertTrue(assessment.codes.all { code -> code.startsWith("provenance_") })
        assertTrue(assessment.riskScore <= 100)
    }

    @Test
    fun boundedAssessmentDeduplicatesAndRaisesReview() {
        val assessment = ProvenanceAssessment(
            findings = listOf(
                ProvenanceFinding.SIGNER_CHANGED,
                ProvenanceFinding.SIGNER_CHANGED,
                ProvenanceFinding.DEBUGGABLE_BUILD,
            ),
            riskScore = 250,
            requiresReview = false,
        ).bounded()

        assertEquals(
            listOf(ProvenanceFinding.SIGNER_CHANGED, ProvenanceFinding.DEBUGGABLE_BUILD),
            assessment.findings,
        )
        assertEquals(100, assessment.riskScore)
        assertTrue(assessment.requiresReview)
    }

    @Test
    fun explicitReviewRequirementIsNeverClearedByBounding() {
        val assessment = ProvenanceAssessment(emptyList(), 0, requiresReview = true).bounded()
        assertTrue(assessment.requiresReview)
        assertEquals(0, assessment.riskScore)
    }
}
