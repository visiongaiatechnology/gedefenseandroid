package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.EvidencePriority
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * S12 wiring tests: the diagnostic selection is a real PriorityRing with per-class quotas, it keeps
 * the newest critical entries, evicts lower classes first and never grows past its capacity.
 */
class DiagnosticPrioritySelectionTest {
    private fun event(
        severity: XdrSeverity,
        atMillis: Long,
        id: String = "event-$atMillis",
    ) = XdrEvent(
        id = id,
        atMillis = atMillis,
        category = XdrCategory.INTEGRITY,
        severity = severity,
        source = "test",
        subject = "subject",
        title = "title",
        detail = "detail",
        riskPoints = 10,
        incidentKey = "test:$id",
    )

    private val fourClassQuotas = mapOf(
        EvidencePriority.CRITICAL to 8,
        EvidencePriority.HIGH to 8,
        EvidencePriority.NORMAL to 8,
        EvidencePriority.LOW to 8,
    )

    @Test
    fun severityMapsToPriorityClasses() {
        assertEquals(EvidencePriority.CRITICAL, diagnosticPriority(XdrSeverity.CRITICAL))
        assertEquals(EvidencePriority.HIGH, diagnosticPriority(XdrSeverity.HIGH))
        assertEquals(EvidencePriority.NORMAL, diagnosticPriority(XdrSeverity.MEDIUM))
        assertEquals(EvidencePriority.LOW, diagnosticPriority(XdrSeverity.LOW))
        assertEquals(EvidencePriority.LOW, diagnosticPriority(XdrSeverity.INFO))
    }

    @Test
    fun keepsNewestCriticalEntriesWithinQuota() {
        // Callers pass newest-first, as XdrEventStore.snapshot() returns them.
        val newestFirst = (1..40).map { event(XdrSeverity.CRITICAL, 1_000L + it) }.sortedByDescending { it.atMillis }

        val selection = selectPrioritizedDiagnostics(newestFirst, capacity = 96, quotas = fourClassQuotas)

        assertEquals(8, selection.acceptedCounts[EvidencePriority.CRITICAL])
        assertEquals(32, selection.rejectedCounts[EvidencePriority.CRITICAL])
        assertEquals(40, selection.sourceEvents)
        assertEquals(1_040L, selection.selected.first().atMillis)
        assertTrue(selection.selectedTotal <= 96)
    }

    @Test
    fun criticalEntriesEvictLowerPrioritiesAtCapacity() {
        val input = listOf(
            event(XdrSeverity.INFO, 100L),
            event(XdrSeverity.INFO, 101L),
            event(XdrSeverity.INFO, 102L),
            event(XdrSeverity.CRITICAL, 999L),
        )

        val selection = selectPrioritizedDiagnostics(input, capacity = 3, quotas = fourClassQuotas)

        assertEquals(3, selection.selectedTotal)
        assertTrue(selection.selected.any { it.severity == XdrSeverity.CRITICAL })
        assertEquals(2, selection.acceptedCounts[EvidencePriority.LOW])
        assertEquals(1, selection.acceptedCounts[EvidencePriority.CRITICAL])
    }

    @Test
    fun defaultSelectionIsBoundedIndependentlyOfTheEventWindow() {
        val flood = (0 until 500).map { event(if (it % 2 == 0) XdrSeverity.CRITICAL else XdrSeverity.INFO, 1L + it) }

        val selection = selectPrioritizedDiagnostics(flood)

        assertTrue(selection.selectedTotal <= 96)
        assertEquals(96, selection.capacity)
        assertTrue(selection.rejectedCounts.values.sum() > 0)
    }

    @Test
    fun emptyWindowYieldsEmptySelection() {
        val selection = selectPrioritizedDiagnostics(emptyList())

        assertEquals(0, selection.sourceEvents)
        assertEquals(0, selection.selectedTotal)
        assertTrue(selection.acceptedCounts.isEmpty())
        assertTrue(selection.rejectedCounts.isEmpty())
    }
}
