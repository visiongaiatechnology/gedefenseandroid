package de.visiongaia.gedefense.mobile

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NotificationPulsePolicyTest {
    private val intervalMillis = 1_000L

    @Test
    fun firstCallPulsesImmediatelyEvenWithoutActivity() {
        val policy = NotificationPulsePolicy(intervalMillis)

        assertTrue(
            policy.shouldPulse(
                nowElapsedMillis = 42_000L,
                activeFlows = 0,
                alertActive = false,
            ),
        )
    }

    @Test
    fun activeFlowsTransitionFromZeroToNonZeroPulsesImmediately() {
        val policy = NotificationPulsePolicy(intervalMillis)

        assertTrue(policy.shouldPulse(0L, 0, false))
        assertTrue(policy.shouldPulse(1L, 3, false))
        assertFalse(policy.shouldPulse(2L, 3, false))
    }

    @Test
    fun activeFlowsTransitionFromNonZeroToZeroPulsesImmediately() {
        val policy = NotificationPulsePolicy(intervalMillis)

        assertTrue(policy.shouldPulse(0L, 2, false))
        assertTrue(policy.shouldPulse(1L, 0, false))
        assertFalse(policy.shouldPulse(2L, 0, false))
    }

    @Test
    fun unchangedNonZeroFlowsAreThrottledInsideInterval() {
        val policy = NotificationPulsePolicy(intervalMillis)

        assertTrue(policy.shouldPulse(0L, 3, false))
        assertFalse(policy.shouldPulse(100L, 7, false))
        assertFalse(policy.shouldPulse(999L, 3, false))
    }

    @Test
    fun pulseIsAllowedWhenIntervalExpires() {
        val policy = NotificationPulsePolicy(intervalMillis)

        assertTrue(policy.shouldPulse(0L, 3, false))
        assertFalse(policy.shouldPulse(999L, 3, false))
        assertTrue(policy.shouldPulse(1_000L, 3, false))
        assertFalse(policy.shouldPulse(1_999L, 3, false))
        assertTrue(policy.shouldPulse(2_000L, 3, false))
    }

    @Test
    fun alertStateChangePulsesImmediately() {
        val policy = NotificationPulsePolicy(intervalMillis)

        assertTrue(policy.shouldPulse(0L, 0, false))
        assertFalse(policy.shouldPulse(1L, 0, false))
        assertTrue(policy.shouldPulse(2L, 0, true))
        assertFalse(policy.shouldPulse(3L, 0, true))
        assertTrue(policy.shouldPulse(4L, 0, false))
        assertFalse(policy.shouldPulse(5L, 0, false))
    }

    @Test
    fun activeFlowTransitionRestartsIntervalWindow() {
        val policy = NotificationPulsePolicy(intervalMillis)

        assertTrue(policy.shouldPulse(0L, 0, false))
        assertTrue(policy.shouldPulse(250L, 4, false))
        assertFalse(policy.shouldPulse(1_249L, 4, false))
        assertTrue(policy.shouldPulse(1_250L, 4, false))
    }

    @Test
    fun alertStateChangeRestartsIntervalWindow() {
        val policy = NotificationPulsePolicy(intervalMillis)

        assertTrue(policy.shouldPulse(0L, 0, false))
        assertTrue(policy.shouldPulse(250L, 0, true))
        assertFalse(policy.shouldPulse(1_249L, 0, true))
        assertTrue(policy.shouldPulse(1_250L, 0, true))
    }
}
