package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.EnforcementClass
import de.visiongaia.gedefense.mobile.core.IpPrefix
import de.visiongaia.gedefense.mobile.core.ThreatIndex
import de.visiongaia.gedefense.mobile.core.ThreatRecord
import de.visiongaia.gedefense.mobile.core.TufDecision
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * S09 wiring tests: the guard must accept bounded monotone updates and must resolve every REJECT_* to
 * the previous enforcement index, so a refused generation can never reach a policy consumer.
 */
class FeedPolicyGuardTest {
    private fun policyState(
        epoch: Long,
        routeCidrs: List<String> = emptyList(),
        correlateCidrs: List<String> = emptyList(),
    ): FeedPolicyState {
        val records = ArrayList<ThreatRecord>(routeCidrs.size + correlateCidrs.size)
        routeCidrs.forEach { records += ThreatRecord(ROUTE_FEED, requireNotNull(IpPrefix.parse(it))) }
        correlateCidrs.forEach { records += ThreatRecord(CORRELATE_FEED, requireNotNull(IpPrefix.parse(it))) }
        return FeedPolicyState(ThreatIndex.build(records), epoch)
    }

    /** Ten /16 prefixes with even second octet; they are not siblings, so compaction keeps all ten. */
    private val tenRoutes: List<String> = (0 until 10).map { "45.${it * 2}.0.0/16" }

    @Test
    fun acceptsMonotoneUpdateWithinDeletionCap() {
        val previous = policyState(epoch = 10L, routeCidrs = tenRoutes)
        val next = policyState(epoch = 20L, routeCidrs = tenRoutes.drop(1) + "46.0.0.0/16")

        val publication = FeedPolicyGate.evaluate(previous, next)

        assertTrue(publication.audit.accepted)
        assertEquals(TufDecision.ACCEPT, publication.audit.decision)
        assertEquals(10, publication.audit.previousRules)
        assertEquals(10, publication.audit.nextRules)
        assertEquals(1, publication.audit.deletedRules)
        assertFalse(publication.audit.retainedPreviousPolicy)
        assertFalse(publication.revertRequired)
        assertSame(next.index, publication.publishedIndex)
    }

    @Test
    fun rejectsNonMonotoneEpochAndRetainsPreviousIndex() {
        val previous = policyState(epoch = 10L, routeCidrs = tenRoutes)
        // Same enforcement rules but a changed (correlate) policy fingerprint with no epoch advance.
        val next = policyState(epoch = 10L, routeCidrs = tenRoutes, correlateCidrs = listOf("91.1.0.0/16"))

        val publication = FeedPolicyGate.evaluate(previous, next)

        assertFalse(publication.audit.accepted)
        assertEquals(TufDecision.REJECT_EPOCH, publication.audit.decision)
        assertTrue(publication.audit.retainedPreviousPolicy)
        assertTrue(publication.revertRequired)
        assertSame(previous.index, publication.publishedIndex)
        assertEquals(previous.index.routePolicySha256, publication.publishedIndex.routePolicySha256)
    }

    @Test
    fun rejectsExcessiveRouteDeletionAndRetainsPreviousIndex() {
        val previous = policyState(epoch = 10L, routeCidrs = tenRoutes)
        val next = policyState(epoch = 20L, routeCidrs = tenRoutes.take(2))

        val publication = FeedPolicyGate.evaluate(previous, next)

        assertFalse(publication.audit.accepted)
        assertEquals(TufDecision.REJECT_DELETION, publication.audit.decision)
        assertEquals(8, publication.audit.deletedRules)
        assertSame(previous.index, publication.publishedIndex)
        assertTrue(publication.revertRequired)
    }

    @Test
    fun rejectsDropToEmptyEnforcementPolicy() {
        val previous = policyState(epoch = 10L, routeCidrs = tenRoutes)
        // Only correlate records remain: the enforcement rule set would become empty.
        val next = policyState(epoch = 20L, correlateCidrs = listOf("91.1.0.0/16"))

        val publication = FeedPolicyGate.evaluate(previous, next)

        assertFalse(publication.audit.accepted)
        assertEquals(TufDecision.REJECT_EMPTY, publication.audit.decision)
        assertSame(previous.index, publication.publishedIndex)
    }

    @Test
    fun rejectsUnrepresentableOverflowingRouteSet() {
        val previous = policyState(epoch = 10L, routeCidrs = tenRoutes)
        val next = FeedPolicyState(overflowingRouteIndex(), epoch = 20L)

        val publication = FeedPolicyGate.evaluate(previous, next)

        assertTrue(next.index.routeOverflow)
        assertFalse(publication.audit.accepted)
        assertEquals(TufDecision.REJECT_SIZE, publication.audit.decision)
        assertSame(previous.index, publication.publishedIndex)
    }

    @Test
    fun identicalPolicyIsAnAcceptedReplayWithoutEpochRequirement() {
        val previous = policyState(epoch = 10L, routeCidrs = tenRoutes)
        val replay = policyState(epoch = 10L, routeCidrs = tenRoutes)

        val publication = FeedPolicyGate.evaluate(previous, replay)

        assertTrue(publication.audit.accepted)
        assertTrue(publication.audit.identityReplay)
        assertFalse(publication.revertRequired)
        assertSame(replay.index, publication.publishedIndex)
    }

    @Test
    fun firstObservationBecomesTheBaseline() {
        val first = policyState(epoch = 5L, routeCidrs = tenRoutes)

        val publication = FeedPolicyGate.evaluate(previous = null, next = first)

        assertTrue(publication.audit.accepted)
        assertEquals(TufDecision.ACCEPT, publication.audit.decision)
        assertEquals(0, publication.audit.previousRules)
        assertEquals(10, publication.audit.nextRules)
        assertSame(first.index, publication.publishedIndex)
    }

    @Test
    fun ruleSetIsBoundedToCompactedRoutePolicy() {
        val state = policyState(epoch = 1L, routeCidrs = tenRoutes, correlateCidrs = listOf("91.1.0.0/16"))
        assertEquals(state.index.routePrefixes.size, state.index.tufRuleSet().size)
        assertTrue(state.index.tufRuleSet().all { it.startsWith("4/") })

        val correlateOnly = policyState(epoch = 1L, correlateCidrs = listOf("91.1.0.0/16"))
        assertEquals(1, correlateOnly.index.count)
        assertTrue(correlateOnly.index.tufRuleSet().isEmpty())
    }

    @Test
    fun epochIsDerivedFromNewestAuthenticatedFeedGeneration() {
        val health = listOf(
            FeedHealthStatus(ROUTE_FEED, "Feodo", available = true, fresh = true, records = 12, fetchedAtMillis = 1_000L, enforcement = EnforcementClass.ROUTE_BLOCK),
            FeedHealthStatus(CORRELATE_FEED, "CINS", available = true, fresh = false, records = 3, fetchedAtMillis = 4_000L, enforcement = EnforcementClass.CORRELATE_ONLY),
            FeedHealthStatus("ipsum", "IPsum", available = false, fresh = false, records = 0, fetchedAtMillis = 0L, enforcement = EnforcementClass.CORRELATE_ONLY),
        )
        assertEquals(4_000L, feedPolicyEpoch(health))
        assertEquals(0L, feedPolicyEpoch(emptyList()))
    }

    /** More than ThreatIndex.MAX_ROUTE_PREFIXES non-mergeable ROUTE_BLOCK prefixes force overflow. */
    private fun overflowingRouteIndex(): ThreatIndex {
        val records = ArrayList<ThreatRecord>(ThreatIndex.MAX_ROUTE_PREFIXES + 1)
        var firstOctet = 1
        var secondOctet = 0
        var thirdOctet = 0
        while (records.size <= ThreatIndex.MAX_ROUTE_PREFIXES) {
            // Even third octet: no two generated /24s are siblings, so compaction cannot merge them.
            val cidr = "$firstOctet.$secondOctet.$thirdOctet.0/24"
            records += ThreatRecord(ROUTE_FEED, requireNotNull(IpPrefix.parse(cidr)))
            thirdOctet += 2
            if (thirdOctet > 254) {
                thirdOctet = 0
                secondOctet++
            }
            if (secondOctet > 255) {
                secondOctet = 0
                firstOctet++
            }
        }
        return ThreatIndex.build(records)
    }

    private companion object {
        const val ROUTE_FEED = "feodo"
        const val CORRELATE_FEED = "cins"
    }
}
