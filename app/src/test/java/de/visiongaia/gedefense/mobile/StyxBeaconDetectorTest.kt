package de.visiongaia.gedefense.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class StyxBeaconDetectorTest {
    private fun app(
        tx: Long = 0L,
        rx: Long = 0L,
        flowOpenTimes: List<Long> = emptyList(),
    ) = AppFlowTraffic(
        owner = "com.example.app",
        label = "Example",
        txBytes = tx,
        rxBytes = rx,
        activeFlows = 0,
        openedFlows = flowOpenTimes.size.toLong(),
        blockedFlows = 0L,
        correlatedFlows = 0L,
        annotatedFlows = 0L,
        topCountries = emptyList(),
        topDomains = emptyList(),
        flowOpenTimes = flowOpenTimes,
    )

    private fun snapshot(app: AppFlowTraffic, now: Long) = FullFlowAnalyticsSnapshot(
        state = "ACTIVE",
        startedAtMillis = 1L,
        updatedAtMillis = now,
        txBytes = app.txBytes,
        rxBytes = app.rxBytes,
        activeFlows = 0,
        blockedFlows = 0L,
        correlatedFlows = 0L,
        annotatedFlows = 0L,
        topCountries = emptyList(),
        topDomains = emptyList(),
        apps = listOf(app),
        transportErrors = 0L,
    )

    @Test
    fun periodicFlowOpensProduceBeaconFinding() {
        val times = (0L..5L).map { it * 60_000L }
        val findings = StyxBeaconDetector().observe(
            snapshot(app(flowOpenTimes = times), now = 1_000_000L),
            displayOff = false,
            now = 1_000_000L,
        )
        assertEquals(1, findings.size)
        assertEquals("STYX.BEACON.PERIODIC", findings.single().ruleId)
        assertTrue(findings.single().detail.contains("samples=5"))
    }

    @Test
    fun irregularFlowOpensDoNotProduceBeaconFinding() {
        val times = listOf(0L, 60_000L, 120_000L, 180_000L, 300_000L, 360_000L)
        val findings = StyxBeaconDetector().observe(
            snapshot(app(flowOpenTimes = times), now = 1_000_000L),
            displayOff = false,
            now = 1_000_000L,
        )
        assertTrue(findings.isEmpty())
    }

    @Test
    fun idlePcrRequiresDisplayOffAndDeltaThresholds() {
        val detector = StyxBeaconDetector()
        val first = snapshot(app(), now = 1_000_000L)
        detector.observe(first, displayOff = true, now = 1_000_000L)

        val second = snapshot(app(tx = 600L * 1024L, rx = 50L * 1024L), now = 1_300_000L)
        val findings = detector.observe(second, displayOff = true, now = 1_300_000L)
        assertEquals(1, findings.size)
        assertEquals("STYX.EXFIL.ASYMMETRY", findings.single().ruleId)

        val third = snapshot(app(tx = 1_200L * 1024L, rx = 100L * 1024L), now = 1_600_000L)
        assertTrue(detector.observe(third, displayOff = true, now = 1_600_000L).isEmpty())
    }

    @Test
    fun idlePcrDoesNotFireWhenDisplayIsOn() {
        val detector = StyxBeaconDetector()
        detector.observe(snapshot(app(), now = 1_000_000L), displayOff = false, now = 1_000_000L)
        val findings = detector.observe(
            snapshot(app(tx = 600L * 1024L, rx = 50L * 1024L), now = 1_300_000L),
            displayOff = false,
            now = 1_300_000L,
        )
        assertTrue(findings.isEmpty())
    }
}
