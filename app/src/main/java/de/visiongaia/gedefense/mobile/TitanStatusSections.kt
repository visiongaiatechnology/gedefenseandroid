package de.visiongaia.gedefense.mobile

import android.os.UserManager
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout

/**
 * Status area: the TITAN control-plane card plus the local Witness status card.
 *
 * [TitanActivity.render] only knows this single entry point, so the witness card is composed here
 * without changing the activity or the TITAN snapshot model.
 */
internal fun TitanActivity.statusCard(snapshot: TitanSnapshot): View {
    val column = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
    column.addView(titanCoreStatusCard(snapshot), LinearLayout.LayoutParams(-1, -2))
    column.addView(witnessCard(), LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(12) })
    return column
}

private fun TitanActivity.titanCoreStatusCard(snapshot: TitanSnapshot): View {
    val accent = when {
        !snapshot.policyStoreIntegrityOk -> GeDefenseUi.red
        snapshot.titanActive -> GeDefenseUi.gold
        snapshot.titanLightActive -> GeDefenseUi.cyan
        else -> GeDefenseUi.cyan
    }
    val title = when {
        !snapshot.policyStoreIntegrityOk -> getString(R.string.titan_state_degraded)
        snapshot.titanActive -> getString(R.string.titan_state_active)
        snapshot.titanLightActive -> getString(R.string.titan_light_state_active)
        else -> getString(R.string.titan_state_standard)
    }
    val body = when {
        !snapshot.policyStoreIntegrityOk -> getString(R.string.titan_store_failed, snapshot.policyStoreFailureReason ?: "unknown")
        snapshot.titanActive -> getString(R.string.titan_state_active_body)
        snapshot.titanLightActive -> getString(R.string.titan_light_state_body)
        else -> getString(R.string.titan_state_standard_body)
    }
    return LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = GeDefenseUi.heroPanelBackground(this@titanCoreStatusCard, snapshot.titanActive || snapshot.titanLightActive)
        setPadding(dp(20), dp(20), dp(20), dp(20))
        addView(LinearLayout(this@titanCoreStatusCard).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            val core = TitanCoreView(this@titanCoreStatusCard).apply { activeState = snapshot.titanActive || snapshot.titanLightActive }
            addView(core, LinearLayout.LayoutParams(dp(86), dp(86)))
            addView(LinearLayout(this@titanCoreStatusCard).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(15), 0, 0, 0)
                addView(GeDefenseUi.textView(this@titanCoreStatusCard, getString(R.string.titan_control_plane), 10.5f, accent, bold = true).apply {
                    letterSpacing = 0.14f
                    setAllCaps(true)
                })
                addView(GeDefenseUi.displayTextView(this@titanCoreStatusCard, title, 18.5f, GeDefenseUi.text).apply {
                    setPadding(0, dp(5), 0, dp(7))
                })
                addView(GeDefenseUi.pill(this@titanCoreStatusCard, getString(when { snapshot.titanActive -> R.string.titan_managed_online; snapshot.titanLightActive -> R.string.titan_light_mode; else -> R.string.titan_local_mode }), accent))
            }, LinearLayout.LayoutParams(0, -2, 1f))
        })
        addView(GeDefenseUi.textView(this@titanCoreStatusCard, body, 12.3f, GeDefenseUi.textMuted).apply {
            setLineSpacing(dp(2).toFloat(), 1.08f)
        }, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(16) })
        if (snapshot.titanActive) {
            addView(GeDefenseUi.monoTextView(this@titanCoreStatusCard, getString(R.string.titan_managed_stamp), 10.2f, GeDefenseUi.cyan).apply {
                letterSpacing = 0.07f
                setPadding(0, dp(13), 0, 0)
            })
        }
        if (!snapshot.policyStoreIntegrityOk) {
            addView(GeDefenseUi.actionButton(this@titanCoreStatusCard, getString(R.string.titan_reset_local_policy), goldStyle = true) {
                val accepted = runtime.executeBackground("titan-reset-local-policy") {
                    val ok = try { runtime.titan.policyStore.reset() } catch (_: RuntimeException) { false }
                    if (ok) runtime.titan.refreshSnapshot()
                    runOnUiThread {
                        if (isFinishing || isDestroyed) return@runOnUiThread
                        if (!ok) toast(R.string.titan_action_failed)
                        render()
                    }
                }
                if (!accepted) toast(R.string.titan_action_failed)
            }, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(15) })
        }
    }
}

/**
 * Honest local Witness status card.
 *
 * Reads the durably persisted [TitanWitnessStatus] plus the process-local last-refresh observation.
 * It never upgrades UNPAIRED to READY and never claims a hybrid signature: READY requires a persisted
 * checkpoint, and `signed`/`algorithm` mirror the stored envelope claim. Rendering performs no
 * refresh and no Evidence read; only the action button refreshes, on an AppRuntime worker.
 */
internal fun TitanActivity.witnessCard(): View {
    val status = try {
        runtime.witness.status()
    } catch (_: RuntimeException) {
        TitanWitnessStatus.INITIAL
    }
    val state = titanWitnessCardState(status, TitanWitnessRuntimeStatus.observe())
    val sequence = state.sequence
    val accent = if (state.ready) GeDefenseUi.green else GeDefenseUi.gold
    val rows = ArrayList<View>(9)
    rows += GeDefenseUi.textView(this, getString(R.string.titan_witness_body), 11.2f, GeDefenseUi.textMuted).apply {
        setLineSpacing(dp(2).toFloat(), 1.08f)
    }
    rows += LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        addView(
            GeDefenseUi.pill(
                this@witnessCard,
                getString(if (state.ready) R.string.titan_witness_state_ready else R.string.titan_witness_state_unpaired),
                accent,
            ),
        )
        addView(
            GeDefenseUi.monoTextView(
                this@witnessCard,
                getString(R.string.titan_witness_checkpoints, state.checkpointsCreated),
                9.4f,
                GeDefenseUi.textDim,
            ).apply { setPadding(dp(10), 0, 0, 0) },
        )
    }
    if (sequence != null) {
        rows += GeDefenseUi.monoTextView(this, getString(R.string.titan_witness_sequence, sequence), 9.8f, GeDefenseUi.text)
        rows += GeDefenseUi.monoTextView(
            this,
            getString(R.string.titan_witness_last_checkpoint, GeDefenseUi.formatTime(this, state.lastCheckpointAtMillis)),
            9.4f,
            GeDefenseUi.textDim,
        )
    } else {
        rows += GeDefenseUi.textView(this, getString(R.string.titan_witness_none), 9.8f, GeDefenseUi.textDim)
    }
    rows += GeDefenseUi.monoTextView(
        this,
        getString(
            R.string.titan_witness_signature,
            state.signatureAlgorithm ?: getString(R.string.titan_witness_unsigned),
        ),
        9.4f,
        if (state.signed) GeDefenseUi.green else GeDefenseUi.textDim,
    )
    rows += GeDefenseUi.monoTextView(
        this,
        getString(R.string.titan_witness_last_attempt, GeDefenseUi.formatTime(this, state.lastAttemptAtMillis)),
        9.4f,
        GeDefenseUi.textDim,
    )
    if (state.lastFailureCode != null) {
        rows += GeDefenseUi.monoTextView(
            this,
            getString(R.string.titan_witness_last_failure, state.lastFailureCode),
            9.4f,
            GeDefenseUi.orange,
        )
    } else {
        rows += GeDefenseUi.textView(this, getString(R.string.titan_witness_no_failure), 9.4f, GeDefenseUi.green)
    }
    rows += GeDefenseUi.actionButton(this, getString(R.string.titan_witness_refresh), goldStyle = true) {
        refreshWitnessNow()
    }
    return sectionCard(VgtIcon.EVIDENCE, accent, getString(R.string.titan_witness_title), rows)
}

/**
 * Runs one manual Witness refresh on an AppRuntime worker and re-renders the TITAN screen.
 *
 * Failures stay fail-soft: the process-local observation records the failure code, the durable status
 * is untouched and no exception escapes into the UI thread.
 */
internal fun TitanActivity.refreshWitnessNow() {
    val accepted = runtime.executeBackground("titan-witness-refresh") {
        try {
            val refresh = try {
                runtime.refreshWitness()
            } catch (error: Throwable) {
                RuntimeFailureLog.nonCritical("titan-witness-refresh", error)
                TitanWitnessRuntimeStatus.recordFailure(
                    TitanWitnessCoordinator.FAILURE_CHECKPOINT,
                    System.currentTimeMillis(),
                )
                null
            }
            if (refresh != null) TitanWitnessRuntimeStatus.record(refresh, System.currentTimeMillis())
        } finally {
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                render()
            }
        }
    }
    if (!accepted) toast(R.string.titan_action_failed)
}

internal fun TitanActivity.capabilityCard(snapshot: TitanSnapshot): View = sectionCard(
    VgtIcon.INTELLIGENCE,
    when { snapshot.titanActive -> GeDefenseUi.green; snapshot.titanLightActive -> GeDefenseUi.cyan; else -> GeDefenseUi.textDim },
    getString(R.string.titan_capabilities_title),
    if (snapshot.titanLightActive) listOf(
        capabilityRow(R.string.titan_light_cap_lock, true, VgtIcon.SHIELD),
        capabilityRow(R.string.titan_light_cap_password, true, VgtIcon.POLICY),
        capabilityRow(R.string.titan_light_cap_login_watch, true, VgtIcon.ACTIVITY),
        capabilityRow(R.string.titan_light_cap_wipe, true, VgtIcon.ALERT),
        capabilityRow(R.string.titan_cap_always_on, false, VgtIcon.TRAFFIC),
    ) else listOf(
        capabilityRow(R.string.titan_cap_quarantine, snapshot.titanActive, VgtIcon.BLOCK),
        capabilityRow(R.string.titan_cap_always_on, snapshot.titanActive, VgtIcon.TRAFFIC),
        capabilityRow(R.string.titan_cap_restrictions, snapshot.titanActive, VgtIcon.INTEGRITY),
        capabilityRow(R.string.titan_cap_credentials, snapshot.titanActive, VgtIcon.POLICY),
        capabilityRow(R.string.titan_cap_uninstall, snapshot.titanActive, VgtIcon.SHIELD),
    ),
)

internal fun TitanActivity.titanLightProtectionCard(snapshot: TitanSnapshot): View = sectionCard(
    VgtIcon.SHIELD,
    GeDefenseUi.cyan,
    getString(R.string.titan_light_controls_title),
    listOf(
        GeDefenseUi.textView(this, getString(R.string.titan_light_controls_body), 11.4f, GeDefenseUi.textMuted),
        GeDefenseUi.actionButton(this, getString(R.string.titan_light_lock_now), goldStyle = true) {
            runTitanAction("titan-light-lock") { runtime.titan.lockDeviceNow() }
        },
        stateLine(R.string.titan_light_auto_lock_label, snapshot.maxTimeToLockMillis in 1..TitanPolicyManager.TITAN_LIGHT_MAX_LOCK_MS),
        GeDefenseUi.actionButton(this, getString(if (snapshot.maxTimeToLockMillis > 0L) R.string.titan_light_auto_lock_disable else R.string.titan_light_auto_lock_enable)) {
            runTitanAction("titan-light-auto-lock") { runtime.titan.setLightAutoLock(snapshot.maxTimeToLockMillis <= 0L) }
        },
        stateLine(R.string.titan_password_complexity, snapshot.highPasswordComplexityRequired),
        GeDefenseUi.actionButton(this, getString(if (snapshot.highPasswordComplexityRequired) R.string.titan_disable_high_complexity else R.string.titan_enable_high_complexity)) {
            runTitanAction("titan-light-password") { runtime.titan.setHighPasswordComplexity(!snapshot.highPasswordComplexityRequired) }
        },
        GeDefenseUi.textView(this, getString(R.string.titan_light_wipe_warning, TitanPolicyManager.FAILED_PASSWORD_WIPE_THRESHOLD), 10.5f, GeDefenseUi.orange),
        stateLine(R.string.titan_wipe_label, snapshot.wipeAfterFailedAttempts > 0),
        GeDefenseUi.actionButton(this, getString(if (snapshot.wipeAfterFailedAttempts > 0) R.string.titan_disable_wipe else R.string.titan_enable_wipe), goldStyle = false) {
            if (snapshot.wipeAfterFailedAttempts > 0) runTitanAction("titan-light-wipe") { runtime.titan.setWipeThreshold(false) } else confirmWipeThreshold()
        },
    ),
)

internal fun TitanActivity.networkEnforcementCard(snapshot: TitanSnapshot): View = sectionCard(
    VgtIcon.TRAFFIC,
    if (snapshot.alwaysOnLockdown) GeDefenseUi.green else GeDefenseUi.gold,
    getString(R.string.titan_network_title),
    listOf(
        stateLine(R.string.titan_always_on_label, snapshot.alwaysOnVpn && snapshot.alwaysOnLockdown),
        GeDefenseUi.textView(this, getString(R.string.titan_always_on_body), 11.6f, GeDefenseUi.textMuted),
        GeDefenseUi.actionButton(this, getString(if (snapshot.alwaysOnLockdown) R.string.titan_disable_always_on else R.string.titan_enable_always_on), goldStyle = !snapshot.alwaysOnLockdown) {
            toggleAlwaysOn(snapshot.alwaysOnLockdown)
        },
        stateLine(R.string.titan_auto_suspend_label, snapshot.autoSuspendOnQuarantine),
        GeDefenseUi.textView(this, getString(R.string.titan_auto_suspend_body), 11.6f, GeDefenseUi.textMuted),
        GeDefenseUi.actionButton(this, getString(if (snapshot.autoSuspendOnQuarantine) R.string.titan_disable_auto_suspend else R.string.titan_enable_auto_suspend)) {
            runTitanAction("auto-suspend") { runtime.titan.setAutoSuspendOnQuarantine(!snapshot.autoSuspendOnQuarantine) }
        },
    ),
)

internal fun TitanActivity.hardwareHardeningCard(snapshot: TitanSnapshot): View = sectionCard(
    VgtIcon.INTEGRITY,
    GeDefenseUi.cyan,
    getString(R.string.titan_hardware_title),
    listOf(
        restrictionControl(R.string.titan_adb_lock, R.string.titan_adb_lock_body, UserManager.DISALLOW_DEBUGGING_FEATURES, snapshot.debuggingBlocked),
        restrictionControl(R.string.titan_unknown_sources, R.string.titan_unknown_sources_body, UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES, snapshot.unknownSourcesBlocked),
        restrictionControl(R.string.titan_safe_boot, R.string.titan_safe_boot_body, UserManager.DISALLOW_SAFE_BOOT, snapshot.safeBootBlocked),
        restrictionControl(R.string.titan_usb_transfer, R.string.titan_usb_transfer_body, UserManager.DISALLOW_USB_FILE_TRANSFER, snapshot.usbFileTransferBlocked),
        restrictionControl(R.string.titan_verify_apps, R.string.titan_verify_apps_body, UserManager.ENSURE_VERIFY_APPS, snapshot.verifyAppsEnforced),
    ),
)

internal fun TitanActivity.credentialCard(snapshot: TitanSnapshot): View = sectionCard(
    VgtIcon.POLICY,
    if (snapshot.highPasswordComplexityRequired) GeDefenseUi.green else GeDefenseUi.gold,
    getString(R.string.titan_credentials_title),
    listOf(
        stateLine(R.string.titan_password_complexity, snapshot.highPasswordComplexityRequired),
        GeDefenseUi.actionButton(this, getString(if (snapshot.highPasswordComplexityRequired) R.string.titan_disable_high_complexity else R.string.titan_enable_high_complexity)) {
            runTitanAction("password-policy") { runtime.titan.setHighPasswordComplexity(!snapshot.highPasswordComplexityRequired) }
        },
        GeDefenseUi.textView(this, getString(R.string.titan_wipe_body, TitanPolicyManager.FAILED_PASSWORD_WIPE_THRESHOLD), 11.6f, GeDefenseUi.textMuted),
        stateLine(R.string.titan_wipe_label, snapshot.wipeAfterFailedAttempts > 0),
        GeDefenseUi.actionButton(this, getString(if (snapshot.wipeAfterFailedAttempts > 0) R.string.titan_disable_wipe else R.string.titan_enable_wipe), goldStyle = snapshot.wipeAfterFailedAttempts == 0) {
            if (snapshot.wipeAfterFailedAttempts > 0) runTitanAction("wipe-threshold") { runtime.titan.setWipeThreshold(false) } else confirmWipeThreshold()
        },
    ),
)

internal fun TitanActivity.trustAnchorsCard(snapshot: TitanSnapshot): View = sectionCard(
    VgtIcon.POLICY,
    GeDefenseUi.cyan,
    getString(R.string.titan_trust_title),
    listOf(
        GeDefenseUi.textView(this, getString(R.string.titan_trust_body), 9f, GeDefenseUi.textMuted),
        GeDefenseUi.textView(this, getString(R.string.titan_trust_count, snapshot.managedCaCount), 9.3f, GeDefenseUi.text, bold = true),
        GeDefenseUi.actionButton(this, getString(R.string.titan_import_ca), goldStyle = true) { openCaCertificatePicker() },
    ),
)

internal fun TitanActivity.quarantineCard(snapshot: TitanSnapshot): View {
    val quarantined = runtime.firewallPolicy.quarantinedPackages().sorted()
    val views = mutableListOf<View>()
    views += GeDefenseUi.textView(this, getString(R.string.titan_quarantine_body), 11.6f, GeDefenseUi.textMuted)
    if (quarantined.isEmpty()) {
        views += GeDefenseUi.textView(this, getString(R.string.titan_no_quarantine), 11.6f, GeDefenseUi.textDim)
    } else {
        quarantined.take(64).forEach { packageName -> views += quarantinedPackageRow(packageName, snapshot) }
    }
    return sectionCard(VgtIcon.BLOCK, GeDefenseUi.orange, getString(R.string.titan_quarantine_title), views)
}

internal fun TitanActivity.quarantinedPackageRow(packageName: String, snapshot: TitanSnapshot): View {
    val shizukuReady = runtime.titan.isShizukuEnforcementReady()
    val canContain = snapshot.titanActive || shizukuReady
    val suspended = canContain && runtime.titan.isPackageSuspended(packageName)
    return LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = GeDefenseUi.softPanelBackground(this@quarantinedPackageRow, radius = 15, accent = if (suspended) GeDefenseUi.red else GeDefenseUi.gold)
        setPadding(dp(14), dp(14), dp(14), dp(14))
        addView(LinearLayout(this@quarantinedPackageRow).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            addView(GeDefenseUi.monoTextView(this@quarantinedPackageRow, packageName, 10.2f, GeDefenseUi.text), LinearLayout.LayoutParams(0, -2, 1f))
            addView(GeDefenseUi.pill(this@quarantinedPackageRow, getString(if (suspended) R.string.titan_suspended else R.string.titan_network_only), if (suspended) GeDefenseUi.red else GeDefenseUi.gold))
        })
        if (canContain) {
            addView(GeDefenseUi.actionButton(this@quarantinedPackageRow, getString(if (suspended) R.string.titan_unsuspend else R.string.titan_suspend)) {
                runTitanAction("package-suspension") { runtime.titan.setPackageSuspended(packageName, !suspended) }
            }, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(7) })
            addView(GeDefenseUi.actionButton(this@quarantinedPackageRow, getString(R.string.titan_uninstall), goldStyle = false) {
                confirmUninstall(packageName)
            }, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(6) })
        }
    }
}

internal fun TitanActivity.restrictionControl(titleRes: Int, bodyRes: Int, key: String, enabled: Boolean): View = LinearLayout(this).apply {
    orientation = LinearLayout.VERTICAL
    background = GeDefenseUi.softPanelBackground(this@restrictionControl, radius = 15, accent = if (enabled) GeDefenseUi.green else GeDefenseUi.cyan)
    setPadding(dp(14), dp(14), dp(14), dp(14))
    addView(GeDefenseUi.textView(this@restrictionControl, getString(titleRes), 12.3f, GeDefenseUi.text, bold = true))
    addView(GeDefenseUi.textView(this@restrictionControl, getString(bodyRes), 11.2f, GeDefenseUi.textDim).apply { setPadding(0, dp(6), 0, 0) })
    addView(GeDefenseUi.pill(this@restrictionControl, getString(if (enabled) R.string.titan_enforced else R.string.titan_not_enforced), if (enabled) GeDefenseUi.green else GeDefenseUi.gold), LinearLayout.LayoutParams(-2, -2).apply { topMargin = dp(9) })
    addView(GeDefenseUi.actionButton(this@restrictionControl, getString(if (enabled) R.string.titan_release_policy else R.string.titan_enforce_policy)) {
        runTitanAction("restriction:$key") { runtime.titan.setRestriction(key, !enabled) }
    }, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(9) })
}

internal fun TitanActivity.stateLine(labelRes: Int, enabled: Boolean): View = LinearLayout(this).apply {
    orientation = LinearLayout.VERTICAL
    setPadding(0, dp(2), 0, dp(2))
    addView(GeDefenseUi.textView(this@stateLine, getString(labelRes), 11.7f, GeDefenseUi.textMuted, bold = true))
    addView(GeDefenseUi.pill(this@stateLine, getString(if (enabled) R.string.titan_enforced else R.string.titan_not_enforced), if (enabled) GeDefenseUi.green else GeDefenseUi.gold), LinearLayout.LayoutParams(-2, -2).apply { topMargin = dp(7) })
}

internal fun TitanActivity.capabilityRow(labelRes: Int, available: Boolean, icon: VgtIcon): View = LinearLayout(this).apply {
    orientation = LinearLayout.HORIZONTAL
    gravity = Gravity.CENTER_VERTICAL
    background = GeDefenseUi.softPanelBackground(this@capabilityRow, radius = 14, accent = if (available) GeDefenseUi.green else GeDefenseUi.gold)
    setPadding(dp(13), dp(13), dp(13), dp(13))
    addView(VgtUiComponents.iconWell(this@capabilityRow, icon, if (available) GeDefenseUi.green else GeDefenseUi.gold, 34), LinearLayout.LayoutParams(dp(34), dp(34)))
    addView(LinearLayout(this@capabilityRow).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(11), 0, 0, 0)
        addView(GeDefenseUi.textView(this@capabilityRow, getString(labelRes), 11.7f, GeDefenseUi.text, bold = true))
        addView(GeDefenseUi.pill(this@capabilityRow, getString(if (available) R.string.titan_enforced else R.string.titan_not_enforced), if (available) GeDefenseUi.green else GeDefenseUi.gold), LinearLayout.LayoutParams(-2, -2).apply { topMargin = dp(6) })
    }, LinearLayout.LayoutParams(0, -2, 1f))
}
