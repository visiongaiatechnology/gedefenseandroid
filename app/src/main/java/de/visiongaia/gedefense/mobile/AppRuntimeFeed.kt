package de.visiongaia.gedefense.mobile

/** Threat-feed, Geo/ASN sync and post-setup inventory scheduling. */

internal fun AppRuntime.activatePostSetupInventoryAsyncImpl() {
    if (!setup.isWizardCompleted()) return
    submitWorker("post-setup-inventory") {
        try {
            xdr.reconcilePackages()
        } catch (error: Throwable) {
            // Inventory enrichment is non-critical; failures remain local and retryable.
            recordXdrFailure("post_setup_inventory", error)
        } finally {
            notifyStateChanged()
        }
    }
}

/**
 * Reads the authenticated feed-health snapshot and publishes it only together with an S09 feed-policy
 * decision. The fresh index was already swapped in by ThreatIntelRepository; this audit is the point
 * where the runtime either accepts the new generation or atomically restores the previous one before
 * any consumer (feed-sync timestamp, VPN policy refresh, diagnostics) can observe it.
 */
internal fun AppRuntime.refreshFeedHealthImpl(): FeedPolicyAudit {
    val health = feeds.healthSnapshot()
    feedHealth.set(health)
    return auditFeedPolicyPublication(health)
}

internal fun AppRuntime.initialSetupFeedSyncStateImpl(): InitialSetupFeedSyncState = initialSetupFeedSync.get()

internal fun AppRuntime.startInitialSetupFeedSyncImpl(): Boolean {
    if (!initialSetupFeedSyncRunning.compareAndSet(false, true)) return false
    val total = de.visiongaia.gedefense.mobile.core.ThreatFeedCatalog.all.size
    initialSetupFeedSync.set(
        InitialSetupFeedSyncState(
            phase = InitialSetupFeedSyncPhase.SYNCING,
            completedFeeds = 0,
            totalFeeds = total,
        ),
    )
    notifyStateChanged()

    if (!submitWorker("setup-initial-feed-sync") {
        try {
            val report = feeds.syncDue { progress ->
                initialSetupFeedSync.set(
                    InitialSetupFeedSyncState(
                        phase = InitialSetupFeedSyncPhase.SYNCING,
                        completedFeeds = progress.completed,
                        totalFeeds = progress.total,
                        successfulFeeds = progress.successful,
                        totalRecords = threatIndex.get().count,
                        lastFeedId = progress.lastFeedId.take(AppRuntime.MAX_SETUP_FEED_ID_LENGTH),
                    ),
                )
                notifyStateChanged()
            }
            // S09: the new index is only accepted for publication when the TUF-style guard accepts the
            // enforcement rule set and the monotone epoch. A rejected generation keeps the previous
            // policy active; the sync timestamp is not advanced (so a retry stays possible).
            val audit = refreshFeedHealth()
            if (audit.accepted) state.setFeedSync(report.atMillis)
            try {
                val geo = geoCountry.syncDue()
                if (geo.ready) fullFlowAnalytics.reclassifyUnknownCountries(geoCountry::lookup)
            } catch (error: Throwable) { RuntimeFailureLog.nonCritical("app-runtime", error) }
            try { asnEvidence.syncDue() } catch (error: Throwable) { RuntimeFailureLog.nonCritical("app-runtime", error) }

            val policyRecords = threatIndex.get().count
            val ready = policyRecords > 0
            initialSetupFeedSync.set(
                InitialSetupFeedSyncState(
                    phase = if (ready) InitialSetupFeedSyncPhase.READY else InitialSetupFeedSyncPhase.FAILED,
                    completedFeeds = report.statuses.size,
                    totalFeeds = report.statuses.size,
                    successfulFeeds = report.statuses.count { it.ok },
                    totalRecords = policyRecords,
                    failureCode = when {
                        !audit.accepted -> "initial_feed_sync_policy_rejected"
                        !ready -> "initial_feed_sync_no_policy"
                        else -> null
                    },
                ),
            )
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            initialSetupFeedSync.set(
                InitialSetupFeedSyncState(
                    phase = InitialSetupFeedSyncPhase.FAILED,
                    totalFeeds = total,
                    failureCode = "initial_feed_sync_interrupted",
                ),
            )
        } catch (t: Throwable) {
            initialSetupFeedSync.set(
                InitialSetupFeedSyncState(
                    phase = InitialSetupFeedSyncPhase.FAILED,
                    totalFeeds = total,
                    failureCode = "initial_feed_sync_${t.javaClass.simpleName.ifBlank { "failure" }.lowercase()}".take(96),
                ),
            )
        } finally {
            initialSetupFeedSyncRunning.set(false)
            notifyStateChanged()
        }
    }) {
        initialSetupFeedSyncRunning.set(false)
        initialSetupFeedSync.set(
            InitialSetupFeedSyncState(
                phase = InitialSetupFeedSyncPhase.FAILED,
                totalFeeds = total,
                failureCode = "initial_feed_sync_queue_rejected",
            ),
        )
        notifyStateChanged()
        return false
    }
    return true
}

internal fun AppRuntime.ensureGeoCountryReadyAsyncImpl(nowMillis: Long = System.currentTimeMillis()) {
    if (!securityBootstrapComplete()) return
    if (geoCountry.snapshot().ready) return
    val prev = lastGeoRecoveryAttemptMillis.get()
    if (nowMillis - prev < AppRuntime.GEO_RETRY_COOLDOWN_MS) return
    if (!geoRecoveryRunning.compareAndSet(false, true)) return
    lastGeoRecoveryAttemptMillis.set(nowMillis)
    if (!executeBackground("geo-country-sync") {
        try {
            try { geoCountry.loadCached() } catch (error: Throwable) { RuntimeFailureLog.nonCritical("geo-country-sync", error) }
            if (!geoCountry.snapshot().ready) {
                val state = geoCountry.syncDue()
                if (state.ready) {
                    fullFlowAnalytics.reclassifyUnknownCountries(geoCountry::lookup)
                }
            } else {
                fullFlowAnalytics.reclassifyUnknownCountries(geoCountry::lookup)
            }
            notifyStateChanged()
        } catch (error: Throwable) {
            RuntimeFailureLog.nonCritical("geo-country-sync", error)
        } finally {
            geoRecoveryRunning.set(false)
        }
    }) {
        geoRecoveryRunning.set(false)
    }
}

internal fun AppRuntime.maybeAutoSyncThreatFeedsImpl(nowMillis: Long = System.currentTimeMillis()) {
    if (!securityBootstrapComplete()) return
    if (!geoCountry.snapshot().ready) {
        ensureGeoCountryReadyAsync(nowMillis)
    }
    val lastSync = state.lastFeedSync()
    val anyStale = feedHealth.get().any { !it.fresh }
    val dueByAge = lastSync <= 0L || (nowMillis - lastSync) >= AppRuntime.AUTO_FEED_SYNC_INTERVAL_MS
    val dueByStale = anyStale && (nowMillis - lastSync) >= AppRuntime.AUTO_FEED_STALE_RETRY_MS
    if (!dueByAge && !dueByStale) return
    val prevAttempt = lastAutoFeedSyncAttemptMillis.get()
    if (nowMillis - prevAttempt < AppRuntime.AUTO_FEED_ATTEMPT_COOLDOWN_MS) return
    if (!autoFeedSyncRunning.compareAndSet(false, true)) return
    lastAutoFeedSyncAttemptMillis.set(nowMillis)
    if (!executeBackground("auto-feed-sync") {
        try {
            val report = try {
                feeds.syncDue()
            } catch (error: Throwable) {
                RuntimeFailureLog.nonCritical("auto-feed-sync", error)
                null
            }
            try {
                val geo = geoCountry.syncDue()
                if (geo.ready) fullFlowAnalytics.reclassifyUnknownCountries(geoCountry::lookup)
            } catch (error: Throwable) {
                RuntimeFailureLog.nonCritical("auto-geo-sync", error)
            }
            try {
                asnEvidence.syncDue()
            } catch (error: Throwable) {
                RuntimeFailureLog.nonCritical("auto-asn-sync", error)
            }
            if (report != null) {
                // S09 gate: a rejected generation keeps the previous enforcement policy. Feed health is
                // still published (the downloads really happened), but neither the sync timestamp nor
                // the native policy refresh may claim the rejected generation.
                val audit = refreshFeedHealth()
                if (audit.accepted && report.statuses.any { it.ok }) {
                    state.setFeedSync(report.atMillis)
                }
                if (audit.accepted && state.isVpnActive()) {
                    try {
                        application.startService(
                            android.content.Intent(application, GeDefenseVpnService::class.java)
                                .setAction(GeDefenseVpnService.ACTION_REFRESH),
                        )
                    } catch (error: RuntimeException) {
                        RuntimeFailureLog.nonCritical("auto-feed-vpn-refresh", error)
                    }
                }
                notifyStateChanged()
            }
        } finally {
            autoFeedSyncRunning.set(false)
        }
    }) {
        autoFeedSyncRunning.set(false)
    }
}
