package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.PermitBroker
import de.visiongaia.gedefense.mobile.core.PermitDecision
import de.visiongaia.gedefense.mobile.core.SbcFamily
import de.visiongaia.gedefense.mobile.core.SbcFusionEngine
import de.visiongaia.gedefense.mobile.core.SbcFusionResult
import de.visiongaia.gedefense.mobile.core.SbcSignal
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * JVM-level tests for the quarantine authority and PermitV1 release policy used by [InstallGuard].
 *
 * The Android shell needs a Context and is intentionally not constructed here; the pure policy
 * objects exercised below are the exact decision points the shell delegates to.
 */
class InstallGuardQuarantineTest {
    private val packageName = "com.example.app"
    private val otherPackage = "com.example.other"
    private val permitId = "permit-review-1"
    private val binaryDigest = "sha256:binary"

    private var clock = 1_700_000_000_000L

    private fun engine(): SbcFusionEngine = SbcFusionEngine(
        halfLifeMinutes = 30,
        maxEntities = 16,
        now = { clock },
    )

    private fun singleFamily(): SbcFusionResult = engine().ingest(
        SbcSignal(SbcFamily.PROV, packageName, 90, clock, "installer drift"),
    )

    private fun twoFamilies(): SbcFusionResult {
        val engine = engine()
        engine.ingest(SbcSignal(SbcFamily.PROV, packageName, 90, clock, "installer drift"))
        return engine.ingest(SbcSignal(SbcFamily.C2, packageName, 80, clock, "beacon egress"))
    }

    private fun brokerWithPermit(): PermitBroker {
        val broker = PermitBroker { clock }
        broker.issue(permitId, PermitDecision.AUTHORIZED, binaryDigest = binaryDigest)
        return broker
    }

    private fun review(
        sbc: SbcFusionResult?,
        permits: PermitBroker? = brokerWithPermit(),
        ruleIds: Collection<String> = emptyList(),
        quarantined: Boolean = true,
    ): InstallGuardReleaseReview = InstallGuardReleasePolicy.review(
        packageName = packageName,
        quarantined = quarantined,
        permits = permits,
        permitId = permitId,
        currentBinaryDigest = binaryDigest,
        sbc = sbc,
        activeRuleIds = ruleIds,
    )

    @Test
    fun singleFamilyNeverRecommendsQuarantine() {
        val result = singleFamily()
        assertEquals(1, result.familyCount)
        assertFalse(result.corroborated)
        assertNull(SbcCorroborationProof.from(result))

        val recommendation = InstallGuardQuarantinePolicy.evaluate(packageName, result)
        assertFalse(recommendation.recommended)
        assertNull(recommendation.corroboration)
        assertTrue("sbc_not_corroborated" in recommendation.reasonCodes)
        assertNull(PackageEgressQuarantinePolicy.confirmedQuarantine(setOf(otherPackage), packageName, null))
    }

    @Test
    fun twoFamiliesRecommendQuarantineAndTheGateAcceptsTheProof() {
        val result = twoFamilies()
        assertEquals(2, result.familyCount)
        assertTrue(result.corroborated)

        val recommendation = InstallGuardQuarantinePolicy.evaluate(packageName, result)
        assertTrue(recommendation.recommended)
        assertNotNull(recommendation.corroboration)
        assertEquals(2, recommendation.familyCount)

        val next = PackageEgressQuarantinePolicy.confirmedQuarantine(
            current = setOf(otherPackage),
            packageName = packageName,
            corroboration = recommendation.corroboration,
        )
        assertNotNull(next)
        val confirmed = next!!
        assertTrue(packageName in confirmed)
        assertTrue(otherPackage in confirmed)
    }

    @Test
    fun declaredCorroborationWithoutTwoDistinctFamiliesIsRejected() {
        val forged = SbcFusionResult(
            entity = packageName,
            families = setOf(SbcFamily.PROV),
            score = 99,
            corroborated = true,
            familyCount = 2,
        )
        assertNull(SbcCorroborationProof.from(forged))
        assertFalse(InstallGuardQuarantinePolicy.evaluate(packageName, forged).recommended)
    }

    @Test
    fun entityMismatchAndSelfPackageAreRejected() {
        val result = twoFamilies()
        val mismatched = result.copy(entity = otherPackage)
        val mismatchRecommendation = InstallGuardQuarantinePolicy.evaluate(packageName, mismatched)
        assertFalse(mismatchRecommendation.recommended)
        assertTrue("sbc_entity_mismatch" in mismatchRecommendation.reasonCodes)
        assertNull(
            PackageEgressQuarantinePolicy.confirmedQuarantine(
                current = emptySet(),
                packageName = packageName,
                corroboration = SbcCorroborationProof.from(mismatched),
            ),
        )

        val selfRecommendation = InstallGuardQuarantinePolicy.evaluate(
            packageName = packageName,
            sbc = result,
            selfPackageName = packageName,
        )
        assertFalse(selfRecommendation.recommended)
        assertTrue("self_package" in selfRecommendation.reasonCodes)
    }

    @Test
    fun gateRejectsMissingProofAndFullBoundedSet() {
        assertNull(PackageEgressQuarantinePolicy.confirmedQuarantine(emptySet(), packageName, null))

        val full = (0 until 256).mapTo(LinkedHashSet()) { "com.example.app$it" }
        assertNull(
            PackageEgressQuarantinePolicy.confirmedQuarantine(
                current = full,
                packageName = packageName,
                corroboration = SbcCorroborationProof.from(twoFamilies()),
            ),
        )
    }

    @Test
    fun signerChangeRequiresReview() {
        val assessment = InstallProvenancePolicy.assess(
            InstallProvenanceInput(
                update = true,
                installerPackage = "com.android.vending",
                sessionInstallerPackage = "com.android.vending",
                firstInstallerPackage = "com.android.vending",
                knownInstallerPackage = "com.android.vending",
                signerSha256 = "b".repeat(64),
                knownSignerSha256 = "a".repeat(64),
            ),
        )
        assertTrue(ProvenanceFinding.SIGNER_CHANGED in assessment.findings)
        assertTrue(assessment.requiresReview)
    }

    @Test
    fun permitWithoutSbcCorroborationCannotRelease() {
        val review = review(sbc = null)
        assertFalse(review.allowed)
        assertTrue("sbc_corroboration_missing" in review.reasonCodes)
    }

    @Test
    fun validPermitAndCorroboratedSbcCanRelease() {
        val review = review(sbc = twoFamilies())
        assertTrue(review.allowed)
        assertTrue("permit_valid" in review.reasonCodes)
        assertTrue("sbc_multi_family_corroboration" in review.reasonCodes)
    }

    @Test
    fun malwareAndSelfTamperSignalsCannotBeSuppressedByPermit() {
        val sbc = twoFamilies()
        for (rule in listOf("MALWARE.RANSOM", "malware.spyware", "XDR.SELF_TAMPER", "xdr.self_tamper")) {
            val review = review(sbc = sbc, ruleIds = listOf(rule))
            assertFalse("permit must not suppress $rule", review.allowed)
            assertTrue("non_suppressible_signal" in review.reasonCodes)
        }
    }

    @Test
    fun missingBrokerUnknownPermitExpiredPermitAndUnquarantinedPackageFailClosed() {
        val sbc = twoFamilies()

        val noBroker = review(sbc = sbc, permits = null)
        assertFalse(noBroker.allowed)
        assertTrue("permit_broker_unavailable" in noBroker.reasonCodes)

        val unknownPermit = InstallGuardReleasePolicy.review(
            packageName = packageName,
            quarantined = true,
            permits = PermitBroker { clock },
            permitId = "permit-does-not-exist",
            currentBinaryDigest = binaryDigest,
            sbc = sbc,
            activeRuleIds = emptyList(),
        )
        assertFalse(unknownPermit.allowed)
        assertTrue("permit_invalid" in unknownPermit.reasonCodes)

        val broker = brokerWithPermit()
        clock += PermitBroker.AUTHORIZED_TTL_MS
        val expired = review(sbc = sbc, permits = broker)
        assertFalse(expired.allowed)
        assertTrue("permit_invalid" in expired.reasonCodes)

        clock = 1_700_000_000_000L
        val notQuarantined = review(sbc = twoFamilies(), quarantined = false)
        assertFalse(notQuarantined.allowed)
        assertTrue("package_not_quarantined" in notQuarantined.reasonCodes)
    }
}
