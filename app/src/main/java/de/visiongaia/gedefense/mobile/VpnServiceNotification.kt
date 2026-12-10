package de.visiongaia.gedefense.mobile

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.graphics.Color
import android.graphics.drawable.Icon
import android.os.SystemClock
import android.widget.RemoteViews

/** Foreground notification channel, alert card rendering and pulse throttling. */

internal fun GeDefenseVpnService.createChannelImpl() {
    getSystemService(NotificationManager::class.java).createNotificationChannel(
        NotificationChannel(GeDefenseVpnService.CHANNEL_ID, getString(R.string.notification_channel), NotificationManager.IMPORTANCE_LOW).apply {
            description = getString(R.string.notification_channel_detail); setShowBadge(false)
        },
    )
}

internal fun GeDefenseVpnService.notificationImpl(text: String): Notification {
    val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    val stop = PendingIntent.getService(this, 1, Intent(this, GeDefenseVpnService::class.java).setAction(GeDefenseVpnService.ACTION_STOP), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    val alertState = isNotificationAlertActive()
    val blockedCount = if (runtimeReady.get()) {
        maxOf(runtime.metrics.snapshot().blockedPackets, runtime.fullFlowAnalytics.snapshot().blockedFlows)
    } else 0L
    val activeFlowsCount = if (runtimeReady.get()) {
        if (runtime.state.protectionMode() == ProtectionMode.FULL_FLOW_BETA) runtime.fullFlowAnalytics.activeFlowCount()
        else runtime.metrics.snapshot().activeFlows
    } else 0
    val cardTitle = getString(if (alertState) R.string.notif_card_title_alert else R.string.notif_card_title_clean)
    val cardBadge = getString(if (alertState) R.string.notif_card_badge_alert else R.string.notif_card_badge_clean)
    val metricsLine = getString(R.string.notif_card_metrics, activeFlowsCount, blockedCount)

    val bgRes = if (alertState) R.drawable.bg_notification_glass_red else R.drawable.bg_notification_glass_green
    val ringRes = if (alertState) R.drawable.bg_notification_logo_ring_red else R.drawable.bg_notification_logo_ring_green
    val badgeColor = if (alertState) Color.parseColor("#FFFCA5A5") else Color.parseColor("#FF6EE7B7")
    val subColor = if (alertState) Color.parseColor("#FFFECACA") else Color.parseColor("#FFCBE5DC")
    val metricsColor = if (alertState) Color.parseColor("#FFFDA4AF") else Color.parseColor("#FF9FE8D0")

    val compact = RemoteViews(packageName, R.layout.notification_gedefense_card).apply {
        setInt(R.id.notif_card_root, "setBackgroundResource", bgRes)
        setInt(R.id.notif_logo_ring, "setBackgroundResource", ringRes)
        setImageViewResource(R.id.notif_logo, R.drawable.gedefense_logo)
        setTextViewText(R.id.notif_title, "$cardTitle · $text")
        setTextColor(R.id.notif_title, if (alertState) Color.parseColor("#FFFEE2E2") else Color.parseColor("#FFF8FAFC"))
        setTextViewText(R.id.notif_subtitle, metricsLine)
        setTextColor(R.id.notif_subtitle, metricsColor)
    }
    val expanded = RemoteViews(packageName, R.layout.notification_gedefense_card_expanded).apply {
        setInt(R.id.notif_card_root_big, "setBackgroundResource", bgRes)
        setInt(R.id.notif_logo_ring_big, "setBackgroundResource", ringRes)
        setImageViewResource(R.id.notif_logo_big, R.drawable.gedefense_logo)
        setTextViewText(R.id.notif_badge_big, cardBadge)
        setTextColor(R.id.notif_badge_big, badgeColor)
        setTextViewText(R.id.notif_title_big, cardTitle)
        setTextViewText(R.id.notif_subtitle_big, text)
        setTextColor(R.id.notif_subtitle_big, subColor)
        setTextViewText(R.id.notif_metrics_big, metricsLine)
        setTextColor(R.id.notif_metrics_big, metricsColor)
    }

    val builder = Notification.Builder(this, GeDefenseVpnService.CHANNEL_ID)
        .setSmallIcon(android.R.drawable.ic_lock_lock)
        .setColor(if (alertState) Color.parseColor("#EF4444") else Color.parseColor("#10B981"))
        .setContentTitle(cardTitle)
        .setContentText("$text · $metricsLine")
        .setContentIntent(open)
        .addAction(
            Notification.Action.Builder(Icon.createWithResource(this, android.R.drawable.ic_delete), getString(R.string.notification_stop), stop).build(),
        )
        .setOngoing(true)
        .setOnlyAlertOnce(true)
        .setCategory(Notification.CATEGORY_SERVICE)
    try {
        builder.setCustomContentView(compact)
        builder.setCustomBigContentView(expanded)
        builder.setStyle(Notification.DecoratedCustomViewStyle())
    } catch (error: RuntimeException) {
        RuntimeFailureLog.nonCritical("notification-custom-card", error)
    }
    return builder.build()
}

internal fun GeDefenseVpnService.isNotificationAlertActiveImpl(): Boolean {
    if (!runtimeReady.get()) return false
    val status = runtime.state.lastVpnStatus()
    if (status !in setOf("GUARDED", "FULL_GUARDED", "LOCKDOWN_GUARDED", "STARTING")) return true
    if (!runtime.evidenceHealth.ok || !runtime.integritySnapshot.get().ok) return true
    val xdrSnap = try { runtime.xdr.snapshot() } catch (_: RuntimeException) { null }
    if (xdrSnap != null && (xdrSnap.criticalIncidents > 0 || xdrSnap.highIncidents > 0 || xdrSnap.quarantinedPackages.isNotEmpty())) return true
    return false
}

internal fun GeDefenseVpnService.updateNotificationImpl() {
    val status = if (runtimeReady.get()) runtime.state.lastVpnStatus() else "STARTING"
    val text = when (status) {
        "FULL_GUARDED" -> getString(R.string.vpn_full_guarded)
        "LOCKDOWN_GUARDED" -> getString(R.string.vpn_lockdown_guarded)
        "GUARDED" -> getString(R.string.vpn_guarded)
        else -> getString(R.string.vpn_degraded)
    }
    lastAlertProbeElapsed = SystemClock.elapsedRealtime()
    lastAlertProbeValue = isNotificationAlertActive()
    getSystemService(NotificationManager::class.java).notify(GeDefenseVpnService.NOTIFICATION_ID, notification(text))
}

internal fun GeDefenseVpnService.currentActiveFlowsImpl(): Int = if (!runtimeReady.get()) {
    0
} else if (runtime.state.protectionMode() == ProtectionMode.FULL_FLOW_BETA) {
    runtime.fullFlowAnalytics.activeFlowCount()
} else {
    runtime.metrics.snapshot().activeFlows
}

/**
 * Cheap, bounded alert probe. Policy transitions are checked on every flow/block event, while
 * the heavier XDR/evidence snapshot is sampled at most once per second.
 */
internal fun GeDefenseVpnService.currentAlertStateImpl(now: Long): Boolean {
    if (lastAlertProbeElapsed == 0L || now - lastAlertProbeElapsed >= GeDefenseVpnService.ALERT_PROBE_INTERVAL_MS) {
        lastAlertProbeElapsed = now
        lastAlertProbeValue = isNotificationAlertActive()
    }
    return lastAlertProbeValue
}

internal fun GeDefenseVpnService.maybePulseNotificationImpl(activeFlows: Int = currentActiveFlows()) {
    if (notificationPulseInFlight.get()) return
    val now = SystemClock.elapsedRealtime()
    if (!notificationPulsePolicy.shouldPulse(now, activeFlows, currentAlertState(now))) return
    if (!notificationPulseInFlight.compareAndSet(false, true)) return
    val accepted = submitControl {
        try {
            if (running.get()) updateNotification()
        } finally {
            notificationPulseInFlight.set(false)
        }
    }
    if (!accepted) {
        notificationPulseInFlight.set(false)
    }
}
