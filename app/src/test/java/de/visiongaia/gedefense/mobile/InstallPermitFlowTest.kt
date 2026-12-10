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
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * End-to-end JVM flow for executable-content quarantine and PermitV1 release.
 *
 * The Android shell of [InstallGuard] is not constructed here; every assertion targets the exact
 * pure decision points [InstallGuard.releaseQuarantinedPackage] delegates to.
 */
class InstallPermitFlowTest {
    private val packageName = "com.example.exec"
    private val permitId = InstallPermitIdPolicy.forPackage("com.example.exec")!!
    private val binaryDigest = "c".repeat(64)
    private var clock = 1_700_000_000_000L

    private fun engine(): SbcFusionEngine = SbcFusionEngine(halfLifeMinutes = 30, maxEntities = 16, now = { clock })

    /** PROV (install/update observed) + EXEC (real embedded executable-content finding). */
    private fun execCorroboration(): SbcFusionResult {
        val engine = engine()
        engine.ingest(SbcSignal(SbcFamily.PROV, packageName, 55, clock, "PACKAGE_REPLACED"))
        val exec = InstallExecSignalPolicy.signal(
            packageName,
            InstallExecSignalInput(analysisMode = "DEEP", threatMatches = listOf("203.0.113.7:BLOCK")),
            atMillis = clock,
        )
        assertNotNull(exec)
        return engine.ingest(exec!!)
    }

    private fun singleFamily(): SbcFusionResult = engine().ingest(
        SbcSignal(SbcFamily.PROV, packageName, 55, clock, "PACKAGE_ADDED"),
    )

    private fun review(
        sbc: SbcFusionResult?,
        permits: PermitBroker?,
        id: String? = permitId,
        ruleIds: Collection<String> = emptyList(),
        currentDigest: String? = binaryDigest,
        quarantined: Boolean = true,
    ): InstallGuardReleaseReview = InstallGuardReleasePolicy.review(
        packageName = packageName,
        quarantined = quarantined,
        permits = permits,
        permitId = id,
        currentBinaryDigest = currentDigest,
        sbc = sbc,
        activeRuleIds = ruleIds,
    )

    @Test
    fun twoSbcFamiliesWithAValidPermitAllowRelease() {
        val sbc = execCorroboration()
        assertEquals(setOf(SbcFamily.PROV, SbcFamily.EXEC), sbc.families)
        assertTrue(sbc.corroborated)

        val recommendation = InstallGuardQuarantinePolicy.evaluate(packageName, sbc)
        assertTrue(recommendation.recommended)
        val entry = InstallQuarantineOperatorPolicy.entry(recommendation, sbc, emptyList(), binaryDigest)
        assertTrue(entry.permitRequired)
        assertFalse(entry.releaseBlocked)

        val broker = PermitBroker { clock }
        val permit = broker.issue(permitId, PermitDecision.TOLERATED, binaryDigest = binaryDigest)
        assertEquals(permitId, permit.permitId)

        val allowed = review(sbc = sbc, permits = broker)
        assertTrue(allowed.allowed)
        assertTrue("permit_valid" in allowed.reasonCodes)
        assertTrue("sbc_multi_family_corroboration" in allowed.reasonCodes)
    }

    @Test
    fun releaseWithoutPermitIsDeniedEvenWithTwoFamilies() {
        val sbc = execCorroboration()
        val broker = PermitBroker { clock }
        val denied = review(sbc = sbc, permits = broker, id = null)
        assertFalse(denied.allowed)
        assertTrue("permit_missing" in denied.reasonCodes)

        val noBroker = review(sbc = sbc, permits = null)
        assertFalse(noBroker.allowed)
        assertTrue("permit_broker_unavailable" in noBroker.reasonCodes)

        val unknownPermit = review(sbc = sbc, permits = broker, id = "permit:does-not-exist")
        assertFalse(unknownPermit.allowed)
        assertTrue("permit_invalid" in unknownPermit.reasonCodes)
    }

    @Test
    fun releaseWithoutTwoSbcFamiliesIsDeniedEvenWithAPermit() {
        val broker = PermitBroker { clock }
        broker.issue(permitId, PermitDecision.AUTHORIZED)
        val denied = review(sbc = singleFamily(), permits = broker)
        assertFalse(denied.allowed)
        assertTrue("sbc_corroboration_missing" in denied.reasonCodes)

        val missing = review(sbc = null, permits = broker)
        assertFalse(missing.allowed)
        assertTrue("sbc_corroboration_missing" in missing.reasonCodes)
    }

    @Test
    fun nonSuppressibleSignalCannotBeReleasedByAnyPermit() {
        val broker = PermitBroker { clock }
        broker.issue(permitId, PermitDecision.AUTHORIZED)
        for (rule in listOf("MALWARE.RANSOM", "malware.spyware", "XDR.SELF_TAMPER")) {
            val denied = review(sbc = execCorroboration(), permits = broker, ruleIds = listOf(rule))
            assertFalse("permit must not suppress $rule", denied.allowed)
            assertTrue("non_suppressible_signal" in denied.reasonCodes)
            assertEquals("MALWARE.TROJAN", InstallQuarantineOperatorPolicy.sanitizeRuleIds(listOf("MALWARE.TROJAN")).first())
        }
    }

    @Test
    fun expiredPermitAndChangedBinaryFailClosed() {
        val broker = PermitBroker { clock }
        broker.issue(permitId, PermitDecision.AUTHORIZED, binaryDigest = binaryDigest)
        clock += PermitBroker.AUTHORIZED_TTL_MS
        val expired = review(sbc = execCorroboration(), permits = broker)
        assertFalse(expired.allowed)
        assertTrue("permit_invalid" in expired.reasonCodes)

        clock = 1_700_000_000_000L
        val freshBroker = PermitBroker { clock }
        freshBroker.issue(permitId, PermitDecision.AUTHORIZED, binaryDigest = binaryDigest)
        val changed = review(sbc = execCorroboration(), permits = freshBroker, currentDigest = "d".repeat(64))
        assertFalse(changed.allowed)
        assertTrue("permit_invalid" in changed.reasonCodes)
    }

    @Test
    fun unquarantinedPackageCannotBeReleased() {
        val broker = PermitBroker { clock }
        broker.issue(permitId, PermitDecision.AUTHORIZED)
        val denied = review(sbc = execCorroboration(), permits = broker, quarantined = false)
        assertFalse(denied.allowed)
        assertTrue("package_not_quarantined" in denied.reasonCodes)
    }

    @Test
    fun uiOperatorSnapshotIsBoundedForThePermitSurface() {
        val entries = (0 until 20).map { index ->
            InstallQuarantineOperatorPolicy.entry(
                recommendation = InstallGuardQuarantineRecommendation(
                    packageName = "com.example.p$index",
                    recommended = true,
                    familyCount = 2,
                    score = 50 + index,
                    reasonCodes = listOf("sbc_multi_family_corroboration", "provenance_installer_drift"),
                    corroboration = null,
                    provenanceRiskScore = 40,
                    provenanceReview = true,
                ),
                sbc = SbcFusionResult("com.example.p$index", setOf(SbcFamily.PROV, SbcFamily.EXEC), 50 + index, true, 2),
                activeRuleIds = listOf("sbc_multi_family_corroboration"),
                currentBinaryDigest = binaryDigest,
            )
        }
        val snapshot = InstallQuarantineOperatorPolicy.snapshot(entries, truncated = false, permitBrokerAvailable = true, generatedAtMillis = clock)
        assertEquals(InstallQuarantineOperatorSnapshot.MAX_ENTRIES, snapshot.entries.size)
        assertTrue(snapshot.truncated)
        assertTrue(snapshot.entries.all { it.permitId?.startsWith(InstallPermitIdPolicy.PREFIX) == true })
    }
}
