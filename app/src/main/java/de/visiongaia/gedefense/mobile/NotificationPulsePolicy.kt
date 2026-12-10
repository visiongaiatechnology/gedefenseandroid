package de.visiongaia.gedefense.mobile

// STATUS: GOLD

/**
 * Stateful notification-pulse throttle with no Android dependencies.
 *
 * A pulse is emitted on the first observation, whenever active flows cross between zero and
 * non-zero, and whenever the alert state changes. All other pulses are limited to one per
 * [intervalMillis], measured from the last emitted pulse. Immediate transition pulses also restart
 * that interval, so a normal refresh can never follow a transition more closely than the configured
 * interval.
 *
 * Calls are synchronized because the policy is fed from multiple telemetry lanes.
 */
internal class NotificationPulsePolicy(private val intervalMillis: Long) {
    private var initialized = false
    private var lastPulseElapsedMillis = 0L
    private var previousFlowsActive = false
    private var previousAlertActive = false

    @Synchronized
    fun shouldPulse(nowElapsedMillis: Long, activeFlows: Int, alertActive: Boolean): Boolean {
        val flowsActive = activeFlows > 0

        if (!initialized) {
            initialized = true
            lastPulseElapsedMillis = nowElapsedMillis
            previousFlowsActive = flowsActive
            previousAlertActive = alertActive
            return true
        }

        val flowPresenceChanged = flowsActive != previousFlowsActive
        val alertChanged = alertActive != previousAlertActive
        previousFlowsActive = flowsActive
        previousAlertActive = alertActive

        if (flowPresenceChanged || alertChanged) {
            lastPulseElapsedMillis = nowElapsedMillis
            return true
        }

        if (nowElapsedMillis - lastPulseElapsedMillis < intervalMillis) return false

        lastPulseElapsedMillis = nowElapsedMillis
        return true
    }
}
