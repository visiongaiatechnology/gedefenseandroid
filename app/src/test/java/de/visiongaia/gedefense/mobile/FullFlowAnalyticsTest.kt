package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.PrivacyAction
import org.junit.Assert.assertEquals
import org.junit.Test

class FullFlowAnalyticsTest {
    @Test
    fun openedFlowsRemainVisibleAfterShortLivedFlowsClose() {
        val analytics = FullFlowAnalytics()
        analytics.reset(now = 1_000L)
        analytics.open(1L, "app.one", "One", "US", FullFlowAnalytics.ACTION_ANNOTATE, "203.0.113.1")
        analytics.open(2L, "app.two", "Two", "DE", FullFlowAnalytics.ACTION_ANNOTATE, "203.0.113.2")
        assertEquals(2, analytics.activeFlowCount())
        assertEquals(2L, analytics.openedFlowCount())
        assertEquals(2L, analytics.snapshot().openedFlows)

        analytics.close(1L, 10L, 20L)
        analytics.close(2L, 30L, 40L)
        assertEquals(0, analytics.activeFlowCount())
        assertEquals(2L, analytics.openedFlowCount())
        assertEquals(2L, analytics.snapshot().openedFlows)

        analytics.open(3L, "app.three", "Three", "FR", FullFlowAnalytics.ACTION_ANNOTATE, "203.0.113.3")
        assertEquals(3L, analytics.openedFlowCount())
        assertEquals(1, analytics.snapshot().activeFlows)
    }

    @Test
    fun observeAndBlockPrivacyCountersStaySeparate() {
        val analytics = FullFlowAnalytics()
        analytics.reset(now = 1_000L)
        analytics.privacyDecision(PrivacyAction.OBSERVE, encryptedDns = false)
        analytics.privacyDecision(PrivacyAction.OBSERVE, encryptedDns = true)
        var snapshot = analytics.snapshot()
        assertEquals(2L, snapshot.privacyObserved)
        assertEquals(0L, snapshot.privacyBlocked)
        assertEquals(1L, snapshot.encryptedDnsObserved)
        assertEquals(0L, snapshot.encryptedDnsBlocked)

        analytics.privacyDecision(PrivacyAction.BLOCK, encryptedDns = true)
        snapshot = analytics.snapshot()
        assertEquals(2L, snapshot.privacyObserved)
        assertEquals(1L, snapshot.privacyBlocked)
        assertEquals(1L, snapshot.encryptedDnsObserved)
        assertEquals(1L, snapshot.encryptedDnsBlocked)
    }

    @Test
    fun clientHelloRingIsBoundedAndKeepsTheNewestFingerprints() {
        val analytics = FullFlowAnalytics()
        analytics.reset(now = 1_000L)
        analytics.open(1L, "app.one", "One", "US", FullFlowAnalytics.ACTION_ANNOTATE, "203.0.113.1")
        repeat(200) { index ->
            analytics.clientHello(
                1L,
                transport = if (index % 2 == 0) "tls" else "quic",
                sni = "example$index.test",
                alpn = "h2",
                ja4 = "ja4-$index",
                ja3 = "ja3-$index",
                ech = index % 3 == 0,
            )
        }
        val hellos = analytics.snapshot().apps.single { it.owner == "app.one" }.clientHellos
        assertEquals(128, hellos.size)
        assertEquals("ja4-199", hellos.last().ja4)
        assertEquals("quic", hellos.last().transport)
    }

    @Test
    fun identicalClientHelloIsDeduplicated() {
        val analytics = FullFlowAnalytics()
        analytics.reset(now = 1_000L)
        analytics.open(1L, "app.one", "One", "US", FullFlowAnalytics.ACTION_ANNOTATE, "203.0.113.1")
        repeat(5) {
            analytics.clientHello(1L, "tls", "example.test", "h2", "ja4-fixed", "ja3-fixed", ech = false)
        }
        val hellos = analytics.snapshot().apps.single { it.owner == "app.one" }.clientHellos
        assertEquals(1, hellos.size)
        assertEquals("ja4-fixed", hellos.single().ja4)
    }

    @Test
    fun resetClearsSessionFlowCounters() {
        val analytics = FullFlowAnalytics()
        analytics.reset(now = 1_000L)
        analytics.open(1L, "app.one", "One", "US", FullFlowAnalytics.ACTION_ANNOTATE, "203.0.113.1")
        analytics.privacyDecision(PrivacyAction.OBSERVE, encryptedDns = true)
        analytics.reset(now = 2_000L)
        val snapshot = analytics.snapshot()
        assertEquals(0, snapshot.activeFlows)
        assertEquals(0L, snapshot.openedFlows)
        assertEquals(0L, snapshot.privacyObserved)
        assertEquals(0L, snapshot.encryptedDnsObserved)
    }
}
