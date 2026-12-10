package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.SbcFamily
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * SBC `EXEC` ingress: only real executable/payload-content evidence may create a family signal.
 *
 * The inputs mirror what [InstallGuard] reads from a completed bounded deep scan
 * ([AppRiskResult.threatMatches], [AppRiskResult.findings], [AppRiskResult.analysisMode]).
 */
class InstallExecSignalPolicyTest {
    private val packageName = "com.example.app"
    private val blockMatch = "203.0.113.7:BLOCK"
    private val correlateMatch = "evil.example:9999:CORRELATE"

    @Test
    fun metadataCapabilityFindingsNeverCreateAnExecSignal() {
        assertNull(
            InstallExecSignalPolicy.signal(
                packageName,
                InstallExecSignalInput(
                    analysisMode = "DEEP",
                    findingCodes = listOf("debuggable_release", "accessibility_active_network", "unknown_install_source"),
                ),
                atMillis = 1L,
            ),
        )
    }

    @Test
    fun blockingTokenMatchCreatesHighConfidenceExecSignal() {
        val signal = InstallExecSignalPolicy.signal(
            packageName,
            InstallExecSignalInput(analysisMode = "DEEP", threatMatches = listOf(blockMatch)),
            atMillis = 1_700_000_000_000L,
        )
        assertNotNull(signal)
        assertEquals(SbcFamily.EXEC, signal!!.family)
        assertEquals(packageName, signal.entity)
        assertEquals(85, signal.confidence)
        assertTrue("block_matches=1" in signal.detail)
        assertTrue(signal.detail.startsWith("exec_content_static_scan"))
        assertTrue(signal.detail.length <= 200)
    }

    @Test
    fun correlatingTokenMatchCreatesBoundedLowerConfidenceSignal() {
        val signal = InstallExecSignalPolicy.signal(
            packageName,
            InstallExecSignalInput(analysisMode = "CACHE_RECORRELATED", threatMatches = listOf(correlateMatch)),
            atMillis = 10L,
        )
        assertEquals(65, signal!!.confidence)
        assertTrue("correlate_matches=1" in signal.detail)
        assertTrue(signal.atMillis >= 0L)
    }

    @Test
    fun embeddedPayloadFindingsAreEvidenceEvenWithoutRawMatches() {
        val embeddedBlock = InstallExecSignalPolicy.signal(
            packageName,
            InstallExecSignalInput(analysisMode = "DEEP", findingCodes = listOf("embedded_blocklist_endpoint")),
            atMillis = 5L,
        )
        assertEquals(85, embeddedBlock!!.confidence)
        assertTrue("embedded_block" in embeddedBlock.detail)

        val embeddedCorrelate = InstallExecSignalPolicy.signal(
            packageName,
            InstallExecSignalInput(analysisMode = "DEEP", findingCodes = listOf("embedded_correlated_endpoint")),
            atMillis = 5L,
        )
        assertEquals(65, embeddedCorrelate!!.confidence)
    }

    @Test
    fun invalidEntityNeverProducesASignal() {
        assertNull(
            InstallExecSignalPolicy.signal(
                "not a package",
                InstallExecSignalInput(analysisMode = "DEEP", threatMatches = listOf(blockMatch)),
                atMillis = 1L,
            ),
        )
        assertNull(
            InstallExecSignalPolicy.signal(
                "",
                InstallExecSignalInput(analysisMode = "DEEP", threatMatches = listOf(blockMatch)),
                atMillis = 1L,
            ),
        )
    }

    @Test
    fun confidenceAndDetailAreBoundedEvenForHostileInput() {
        val hostileCodes = (0 until 200).map { "embedded_blocklist_endpoint" } +
            listOf("a".repeat(500), "embedded_correlated_endpoint")
        val hostileMatches = (0 until 500).map { "1.2.3.4:BLOCK" } + listOf("x".repeat(400))
        val signal = InstallExecSignalPolicy.signal(
            packageName,
            InstallExecSignalInput(
                analysisMode = "D".repeat(200),
                threatMatches = hostileMatches,
                findingCodes = hostileCodes,
            ),
            atMillis = Long.MIN_VALUE,
        )
        assertNotNull(signal)
        assertTrue(signal!!.confidence in 0..InstallExecSignalPolicy.MAX_CONFIDENCE)
        assertTrue(signal.detail.length <= 200)
        assertEquals(0L, signal.atMillis)
    }

    @Test
    fun provAndExecFamiliesCorroborateThroughTheFusionEngine() {
        val clock = 1_700_000_000_000L
        val engine = de.visiongaia.gedefense.mobile.core.SbcFusionEngine(
            halfLifeMinutes = 30,
            maxEntities = 16,
            now = { clock },
        )
        engine.ingest(
            de.visiongaia.gedefense.mobile.core.SbcSignal(
                family = SbcFamily.PROV,
                entity = packageName,
                confidence = 55,
                atMillis = clock,
                detail = "PACKAGE_REPLACED",
            ),
        )
        val exec = InstallExecSignalPolicy.signal(
            packageName,
            InstallExecSignalInput(analysisMode = "DEEP", threatMatches = listOf(blockMatch)),
            atMillis = clock,
        )
        val fusion = engine.ingest(exec!!)
        assertTrue(fusion.corroborated)
        assertEquals(setOf(SbcFamily.PROV, SbcFamily.EXEC), fusion.families)
        assertTrue(fusion.score in 1..100)
    }
}
