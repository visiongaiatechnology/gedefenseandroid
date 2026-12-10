package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.GiefCoverage
import de.visiongaia.gedefense.mobile.core.GiefEnvelope
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * GIEF wiring tests: the runtime envelope is built from real source posture and must never upgrade
 * coverage beyond the weakest source or hide a blindspot behind a FULL claim.
 */
class GiefPostureTest {
    private fun healthyPosture() = GiefPosture(
        feedTotal = 9,
        feedAvailable = 9,
        feedFresh = 9,
        routePolicyPresent = true,
        routeOverflow = false,
        deviceOwner = true,
        adminActive = true,
        titanPolicyStoreIntegrityOk = true,
        titanPlatformQueryOk = true,
        evidenceOk = true,
        evidenceRecords = 512L,
        privacyRuleCount = 2_000,
        privacyFailureReason = null,
        geoReady = true,
        asnReady = true,
        iocIndexState = ThreatIocIndexStatus.ABSENT,
        feedPolicyAccepted = true,
    )

    @Test
    fun allFullSourcesProduceAnHonestFullEnvelope() {
        val envelope = buildGiefEnvelopeFromPosture(healthyPosture(), now = 123L)

        assertEquals(GiefEnvelope.SCHEMA, envelope.schema)
        assertEquals(GiefCoverage.FULL, envelope.coverage)
        assertTrue(envelope.blindspots.isEmpty())
        assertEquals(5, envelope.sources.size)
        assertTrue(envelope.sources.all { it.coverage == GiefCoverage.FULL })
        assertEquals(123L, envelope.generatedAtMillis)
        assertTrue(envelope.isHonest())
    }

    @Test
    fun titanLightCoverageDowngradesToPartial() {
        val envelope = buildGiefEnvelopeFromPosture(
            healthyPosture().copy(deviceOwner = false, adminActive = true),
            now = 1L,
        )

        assertEquals(GiefCoverage.PARTIAL, envelope.coverage)
        assertTrue("device_owner_absent" in envelope.blindspots)
        assertEquals(5, envelope.sources.size)
        assertTrue(envelope.isHonest())
    }

    @Test
    fun unavailableEvidenceForcesMinimalCoverage() {
        val envelope = buildGiefEnvelopeFromPosture(
            healthyPosture().copy(evidenceOk = false, evidenceRecords = 0L),
            now = 1L,
        )

        assertEquals(GiefCoverage.MINIMAL, envelope.coverage)
        assertTrue("evidence_unavailable" in envelope.blindspots)
        assertFalse(envelope.coverage == GiefCoverage.FULL)
        assertTrue(envelope.isHonest())
    }

    @Test
    fun staleFeedsNeverClaimFullCoverage() {
        val envelope = buildGiefEnvelopeFromPosture(healthyPosture().copy(feedFresh = 4), now = 1L)

        assertEquals(GiefCoverage.PARTIAL, envelope.coverage)
        assertTrue("threat_feed_stale_or_missing" in envelope.blindspots)
    }

    @Test
    fun blockedFeedPolicyIsReportedAsBlindspot() {
        val envelope = buildGiefEnvelopeFromPosture(healthyPosture().copy(feedPolicyAccepted = false), now = 1L)

        assertEquals(GiefCoverage.PARTIAL, envelope.coverage)
        assertTrue("feed_policy_rejection_retained" in envelope.blindspots)
        assertTrue(envelope.isHonest())
    }

    @Test
    fun failedIocAssetIsReportedButShippedAbsenceIsNot() {
        val absent = buildGiefEnvelopeFromPosture(healthyPosture(), now = 1L)
        assertEquals(GiefCoverage.FULL, absent.coverage)
        assertFalse("threat_ioc_index_load_failed" in absent.blindspots)

        val failed = buildGiefEnvelopeFromPosture(
            healthyPosture().copy(iocIndexState = ThreatIocIndexStatus.FAILED),
            now = 1L,
        )
        assertEquals(GiefCoverage.PARTIAL, failed.coverage)
        assertTrue("threat_ioc_index_load_failed" in failed.blindspots)
    }

    @Test
    fun missingGeoOrAsnContextDowngradesAndNamesTheGap() {
        val envelope = buildGiefEnvelopeFromPosture(
            healthyPosture().copy(geoReady = false),
            now = 1L,
        )

        assertEquals(GiefCoverage.PARTIAL, envelope.coverage)
        assertTrue("geo_dataset_not_ready" in envelope.blindspots)
    }

    @Test
    fun neverWidensCoverageWhenEverySourceIsPartiallyBlind() {
        val envelope = buildGiefEnvelopeFromPosture(
            healthyPosture().copy(
                feedFresh = 3,
                deviceOwner = false,
                evidenceOk = false,
                privacyRuleCount = 0,
                geoReady = false,
                asnReady = false,
                iocIndexState = ThreatIocIndexStatus.FAILED,
            ),
            now = 1L,
        )

        assertTrue(envelope.coverage == GiefCoverage.MINIMAL || envelope.coverage == GiefCoverage.UNAVAILABLE)
        assertTrue(envelope.blindspots.size >= 5)
        assertTrue(envelope.isHonest())
    }
}
