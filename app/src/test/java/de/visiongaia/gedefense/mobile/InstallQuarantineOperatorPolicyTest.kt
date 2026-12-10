package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.SbcFamily
import de.visiongaia.gedefense.mobile.core.SbcFusionResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Bounded operator projection used by the Titan "Quarantine / Permit" surface. */
class InstallQuarantineOperatorPolicyTest {
    private val packageName = "com.example.app"
    private val digest = "a".repeat(64)

    private fun recommendation(
        recommended: Boolean = true,
        reasonCodes: List<String> = listOf("sbc_multi_family_corroboration", "provenance_signer_changed"),
        familyCount: Int = 2,
        score: Int = 78,
        provenanceRiskScore: Int = 85,
    ) = InstallGuardQuarantineRecommendation(
        packageName = packageName,
        recommended = recommended,
        familyCount = familyCount,
        score = score,
        reasonCodes = reasonCodes,
        corroboration = null,
        provenanceRiskScore = provenanceRiskScore,
        provenanceReview = true,
    )

    private fun fusion(families: Set<SbcFamily>, corroborated: Boolean): SbcFusionResult = SbcFusionResult(
        entity = packageName,
        families = families,
        score = 78,
        corroborated = corroborated,
        familyCount = families.size,
    )

    private fun entry(
        recommendation: InstallGuardQuarantineRecommendation = recommendation(),
        sbc: SbcFusionResult? = fusion(setOf(SbcFamily.PROV, SbcFamily.EXEC), corroborated = true),
        ruleIds: Collection<String> = listOf("sbc_multi_family_corroboration"),
        binaryDigest: String? = digest,
    ) = InstallQuarantineOperatorPolicy.entry(recommendation, sbc, ruleIds, binaryDigest)

    @Test
    fun corroboratedQuarantineRequiresAPermitAndCarriesReviewContext() {
        val entry = entry()
        assertTrue(entry.recommended)
        assertTrue(entry.permitRequired)
        assertFalse(entry.releaseBlocked)
        assertEquals(2, entry.familyCount)
        assertEquals(listOf("SBC-EXEC-02", "SBC-PROV-01"), entry.families)
        assertEquals(listOf("provenance_signer_changed"), entry.provenanceReasons)
        assertEquals(85, entry.provenanceRiskScore)
        assertEquals(78, entry.score)
        assertEquals("permit:com.example.app", entry.permitId)
        assertEquals(digest, entry.currentBinaryDigest)
    }

    @Test
    fun nonSuppressibleRuleBlocksReleaseAndMakesAPermitPointless() {
        val entry = entry(ruleIds = listOf("MALWARE.TROJAN", "privacy-rule"))
        assertTrue(entry.releaseBlocked)
        assertFalse(entry.permitRequired)
        assertTrue("MALWARE.TROJAN" in entry.activeRuleIds)
    }

    @Test
    fun singleFamilyOrMissingSbcNeverProducesAPermitRequirement() {
        val single = entry(
            recommendation = recommendation(recommended = false, reasonCodes = listOf("sbc_not_corroborated"), familyCount = 1),
            sbc = fusion(setOf(SbcFamily.PROV), corroborated = false),
        )
        assertFalse(single.recommended)
        assertFalse(single.permitRequired)
        assertFalse(single.releaseBlocked)

        val missing = entry(
            recommendation = recommendation(recommended = false, reasonCodes = listOf("sbc_missing"), familyCount = 0),
            sbc = null,
        )
        assertFalse(missing.permitRequired)
        assertEquals(0, missing.familyCount)
        assertTrue(missing.families.isEmpty())
    }

    @Test
    fun hostileRuleIdsAreSanitizedAndBounded() {
        val hostile = listOf(
            "<script>alert(1)</script>",
            "a".repeat(500),
            "malware.trojan",
            "privacy-rule",
            "xdr.self_tamper",
            "",
            "  spaced  ",
        ) + (0 until 50).map { "rule-$it" }
        val entry = entry(ruleIds = hostile)
        assertTrue(entry.activeRuleIds.size <= InstallQuarantineOperatorPolicy.MAX_RULES)
        assertTrue(entry.activeRuleIds.all { id -> id.length in 1..96 && id.none(Char::isWhitespace) })
        assertTrue("malware.trojan" in entry.activeRuleIds)
        assertTrue(entry.releaseBlocked)
    }

    @Test
    fun operatorSnapshotIsBoundedAndReportsTruncation() {
        val entries = (0 until 12).map { index ->
            entry().copy(packageName = "com.example.app$index", score = index)
        }
        val snapshot = InstallQuarantineOperatorPolicy.snapshot(
            entries = entries,
            truncated = false,
            permitBrokerAvailable = true,
            generatedAtMillis = 1_700_000_000_000L,
        )
        assertEquals(InstallQuarantineOperatorSnapshot.MAX_ENTRIES, snapshot.entries.size)
        assertTrue(snapshot.truncated)
        assertTrue(snapshot.permitBrokerAvailable)
        assertEquals(1_700_000_000_000L, snapshot.generatedAtMillis)
        assertTrue(snapshot.entries.first().score >= snapshot.entries.last().score)
    }

    @Test
    fun permitIdentityIsDeterministicBoundedAndRejectsInvalidPackages() {
        val id = InstallPermitIdPolicy.forPackage(packageName)
        assertEquals("permit:com.example.app", id)
        assertEquals(id, InstallPermitIdPolicy.forPackage(packageName))
        assertNull(InstallPermitIdPolicy.forPackage("not a package"))
        val longPackage = "com.example." + "a".repeat(200)
        val longId = InstallPermitIdPolicy.forPackage(longPackage)
        assertTrue(longId!!.length <= InstallPermitIdPolicy.MAX_ID_CHARS)
    }

    @Test
    fun binaryDigestNormalizationRejectsShortOrHostileValuesButPreservesBase64Case() {
        assertNull(InstallQuarantineOperatorPolicy.normalizeBinaryDigest("sha256:abc"))
        assertNull(InstallQuarantineOperatorPolicy.normalizeBinaryDigest("bad digest with spaces"))
        assertNull(InstallQuarantineOperatorPolicy.normalizeBinaryDigest(null))
        assertEquals(digest, InstallQuarantineOperatorPolicy.normalizeBinaryDigest("  $digest  "))
        val base64 = "AbCdEf0123456789+/AbCdEf0123456789+/"
        assertEquals(base64, InstallQuarantineOperatorPolicy.normalizeBinaryDigest(base64))
    }
}
