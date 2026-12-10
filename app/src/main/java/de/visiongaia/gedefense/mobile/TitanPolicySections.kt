package de.visiongaia.gedefense.mobile

import android.os.Build
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout

// ---- MP-5: Device-Owner enterprise policy surface -------------------------
// Every control is confirm-gated, disabled without Device Owner and reports the
// raw TitanActionResult code instead of optimistically assuming success.

internal data class PolicyField(val label: String, val hint: String, val inputType: Int)

internal data class PolicyOutcome(
    val label: String,
    val ok: Boolean,
    val code: String,
    val detail: String,
)

internal fun TitanActivity.appendEnterprisePolicy(snapshot: TitanSnapshot) {
    gap(14)
    rootLayout.addView(enterprisePolicyCard(snapshot))
    gap(14)
    rootLayout.addView(installPermitCard())
}

internal fun TitanActivity.enterprisePolicyCard(snapshot: TitanSnapshot): View {
    val owner = snapshot.isDeviceOwner && snapshot.adminActive
    val api30 = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
    val api31 = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
    val api34 = Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE
    val views = mutableListOf<View>()

    views += GeDefenseUi.textView(this, getString(R.string.titan_pol_body), 11.3f, GeDefenseUi.textMuted).apply {
        setLineSpacing(dp(2).toFloat(), 1.06f)
    }
    if (!owner) {
        views += ownerRequirementNote()
    }
    views += GeDefenseUi.monoTextView(this, getString(R.string.titan_pol_state_hint), 9.7f, GeDefenseUi.textDim).apply {
        setLineSpacing(dp(2).toFloat(), 1.05f)
    }
    lastPolicyOutcome?.let { outcome -> views += enterpriseOutcomeBlock(outcome) }

    views += policyGroup(
        R.string.titan_pol_group_telemetry,
        listOf(
            loggingPolicyBlock(snapshot, network = true),
            loggingPolicyBlock(snapshot, network = false),
        ),
    )
    views += policyGroup(
        R.string.titan_pol_group_connectivity,
        listOf(
            policyBlock(
                title = getString(R.string.titan_pol_usb_title),
                body = getString(R.string.titan_pol_usb_body),
                accent = GeDefenseUi.cyan,
                state = null,
                unavailableApi = if (api31) null else Build.VERSION_CODES.S,
                actions = listOf(
                    policyAction(getString(R.string.titan_pol_disable), owner && api31) {
                        confirmAndRun(R.string.titan_pol_usb_title, R.string.titan_pol_disable, "titan-usb-data-signaling", destructive = true) {
                            runtime.titan.setUsbDataSignalingEnabled(false)
                        }
                    },
                    policyAction(getString(R.string.titan_pol_restore), owner && api31) {
                        confirmAndRun(R.string.titan_pol_usb_title, R.string.titan_pol_restore, "titan-usb-data-signaling") {
                            runtime.titan.setUsbDataSignalingEnabled(true)
                        }
                    },
                ),
            ),
            policyBlock(
                title = getString(R.string.titan_pol_2g_title),
                body = getString(R.string.titan_pol_2g_body),
                accent = GeDefenseUi.cyan,
                state = null,
                unavailableApi = if (api34) null else Build.VERSION_CODES.UPSIDE_DOWN_CAKE,
                actions = listOf(
                    policyAction(getString(R.string.titan_pol_disable), owner && api34) {
                        confirmAndRun(R.string.titan_pol_2g_title, R.string.titan_pol_disable, "titan-cellular-2g", destructive = true) {
                            runtime.titan.setCellular2gDisabled(true)
                        }
                    },
                    policyAction(getString(R.string.titan_pol_restore), owner && api34) {
                        confirmAndRun(R.string.titan_pol_2g_title, R.string.titan_pol_restore, "titan-cellular-2g") {
                            runtime.titan.setCellular2gDisabled(false)
                        }
                    },
                ),
            ),
            policyBlock(
                title = getString(R.string.titan_pol_dns_title),
                body = getString(R.string.titan_pol_dns_body),
                accent = GeDefenseUi.cyan,
                state = null,
                unavailableApi = null,
                actions = listOf(
                    policyAction(getString(R.string.titan_pol_pin_host), owner, gold = true) { promptPrivateDnsHost() },
                ),
            ),
        ),
    )
    views += policyGroup(
        R.string.titan_pol_group_sensors,
        listOf(
            policyBlock(
                title = getString(R.string.titan_pol_a11y_title),
                body = getString(R.string.titan_pol_a11y_body),
                accent = GeDefenseUi.orange,
                state = null,
                unavailableApi = null,
                actions = listOf(
                    policyAction(getString(R.string.titan_pol_set_list), owner, gold = true) { promptAccessibilityServices() },
                ),
            ),
            policyBlock(
                title = getString(R.string.titan_pol_sensor_title),
                body = getString(R.string.titan_pol_sensor_body),
                accent = GeDefenseUi.orange,
                state = null,
                unavailableApi = null,
                actions = listOf(
                    policyAction(getString(R.string.titan_pol_grant), owner) { promptSensorPermission(granted = true) },
                    policyAction(getString(R.string.titan_pol_deny), owner) { promptSensorPermission(granted = false) },
                ),
            ),
            policyBlock(
                title = getString(R.string.titan_pol_camera_title),
                body = getString(R.string.titan_pol_camera_body),
                accent = GeDefenseUi.orange,
                state = null,
                unavailableApi = null,
                actions = listOf(
                    policyAction(getString(R.string.titan_pol_disable), owner) {
                        confirmAndRun(R.string.titan_pol_camera_title, R.string.titan_pol_disable, "titan-camera", destructive = true) {
                            runtime.titan.setCameraDisabled(true)
                        }
                    },
                    policyAction(getString(R.string.titan_pol_allow), owner) {
                        confirmAndRun(R.string.titan_pol_camera_title, R.string.titan_pol_allow, "titan-camera") {
                            runtime.titan.setCameraDisabled(false)
                        }
                    },
                ),
            ),
            policyBlock(
                title = getString(R.string.titan_pol_capture_title),
                body = getString(R.string.titan_pol_capture_body),
                accent = GeDefenseUi.orange,
                state = null,
                unavailableApi = null,
                actions = listOf(
                    policyAction(getString(R.string.titan_pol_disable), owner) {
                        confirmAndRun(R.string.titan_pol_capture_title, R.string.titan_pol_disable, "titan-screen-capture", destructive = true) {
                            runtime.titan.setScreenCaptureDisabled(true)
                        }
                    },
                    policyAction(getString(R.string.titan_pol_allow), owner) {
                        confirmAndRun(R.string.titan_pol_capture_title, R.string.titan_pol_allow, "titan-screen-capture") {
                            runtime.titan.setScreenCaptureDisabled(false)
                        }
                    },
                ),
            ),
        ),
    )
    views += policyGroup(
        R.string.titan_pol_group_platform,
        listOf(
            policyBlock(
                title = getString(R.string.titan_pol_mte_title),
                body = getString(R.string.titan_pol_mte_body),
                accent = GeDefenseUi.gold,
                state = if (api34) snapshot.mtePolicyEnforced else null,
                unavailableApi = if (api34) null else Build.VERSION_CODES.UPSIDE_DOWN_CAKE,
                actions = listOf(
                    policyAction(getString(R.string.titan_pol_enable), owner && api34 && !snapshot.mtePolicyEnforced) {
                        confirmAndRun(R.string.titan_pol_mte_title, R.string.titan_pol_enable, "titan-mte-policy") {
                            runtime.titan.setMtePolicy(true)
                        }
                    },
                    policyAction(getString(R.string.titan_pol_disable), owner && api34 && snapshot.mtePolicyEnforced) {
                        confirmAndRun(R.string.titan_pol_mte_title, R.string.titan_pol_disable, "titan-mte-policy") {
                            runtime.titan.setMtePolicy(false)
                        }
                    },
                ),
            ),
            policyBlock(
                title = getString(R.string.titan_pol_cc_title),
                body = getString(R.string.titan_pol_cc_body),
                accent = GeDefenseUi.gold,
                state = if (api30) snapshot.commonCriteriaModeEnabled else null,
                unavailableApi = if (api30) null else Build.VERSION_CODES.R,
                actions = listOf(
                    policyAction(getString(R.string.titan_pol_enable), owner && api30 && !snapshot.commonCriteriaModeEnabled) {
                        confirmAndRun(R.string.titan_pol_cc_title, R.string.titan_pol_enable, "titan-common-criteria") {
                            runtime.titan.setCommonCriteriaModeEnabled(true)
                        }
                    },
                    policyAction(getString(R.string.titan_pol_disable), owner && api30 && snapshot.commonCriteriaModeEnabled) {
                        confirmAndRun(R.string.titan_pol_cc_title, R.string.titan_pol_disable, "titan-common-criteria") {
                            runtime.titan.setCommonCriteriaModeEnabled(false)
                        }
                    },
                ),
            ),
        ),
    )

    return sectionCard(VgtIcon.POLICY, GeDefenseUi.gold, getString(R.string.titan_pol_title), views)
}

internal fun TitanActivity.loggingPolicyBlock(snapshot: TitanSnapshot, network: Boolean): View {
    val owner = snapshot.isDeviceOwner && snapshot.adminActive
    val enabled = if (network) snapshot.networkLoggingEnabled else snapshot.securityLoggingEnabled
    val titleRes = if (network) R.string.titan_pol_netlog_title else R.string.titan_pol_seclog_title
    val bodyRes = if (network) R.string.titan_pol_netlog_body else R.string.titan_pol_seclog_body
    val policy = if (network) "titan-network-logging" else "titan-security-logging"
    return policyBlock(
        title = getString(titleRes),
        body = getString(bodyRes),
        accent = if (enabled) GeDefenseUi.green else GeDefenseUi.cyan,
        state = enabled,
        unavailableApi = null,
        actions = listOf(
            policyAction(getString(R.string.titan_pol_enable), owner && !enabled) {
                confirmAndRun(titleRes, R.string.titan_pol_enable, policy + "-enable") {
                    if (network) runtime.titan.setNetworkLoggingEnabled(true) else runtime.titan.setSecurityLoggingEnabled(true)
                }
            },
            policyAction(getString(R.string.titan_pol_disable), owner && enabled) {
                confirmAndRun(titleRes, R.string.titan_pol_disable, policy + "-disable") {
                    if (network) runtime.titan.setNetworkLoggingEnabled(false) else runtime.titan.setSecurityLoggingEnabled(false)
                }
            },
            policyAction(getString(R.string.titan_pol_retrieve), owner, gold = true) {
                confirmRetrieveLogs(preReboot = !network)
            },
        ),
    )
}

internal fun TitanActivity.policyBlock(
    title: String,
    body: String,
    accent: Int,
    state: Boolean?,
    unavailableApi: Int?,
    actions: List<View>,
): View = LinearLayout(this).apply {
    orientation = LinearLayout.VERTICAL
    background = GeDefenseUi.softPanelBackground(this@policyBlock, radius = 14, accent = accent)
    setPadding(dp(13), dp(13), dp(13), dp(13))
    addView(LinearLayout(this@policyBlock).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        addView(GeDefenseUi.textView(this@policyBlock, title, 11.7f, GeDefenseUi.text, bold = true), LinearLayout.LayoutParams(0, -2, 1f))
        if (state != null) {
            addView(
                GeDefenseUi.pill(
                    this@policyBlock,
                    getString(if (state) R.string.titan_pol_state_on else R.string.titan_pol_state_off),
                    if (state) GeDefenseUi.green else GeDefenseUi.gold,
                ),
                LinearLayout.LayoutParams(-2, -2).apply { marginStart = dp(9) },
            )
        }
    })
    addView(GeDefenseUi.textView(this@policyBlock, body, 10.5f, GeDefenseUi.textDim).apply {
        setPadding(0, dp(7), 0, 0)
        setLineSpacing(dp(1).toFloat(), 1.04f)
    })
    if (unavailableApi != null) {
        addView(
            GeDefenseUi.monoTextView(
                this@policyBlock,
                getString(R.string.titan_pol_api_unavailable, androidReleaseName(unavailableApi), unavailableApi),
                9.7f,
                GeDefenseUi.orange,
            ).apply {
                setPadding(0, dp(8), 0, 0)
                setLineSpacing(dp(1).toFloat(), 1.04f)
            },
        )
    }
    if (actions.isNotEmpty()) {
        addView(policyActionRows(actions), LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(10) })
    }
}

internal fun TitanActivity.policyActionRows(actions: List<View>): View = LinearLayout(this).apply {
    orientation = LinearLayout.VERTICAL
    actions.chunked(2).forEachIndexed { rowIndex, row ->
        addView(LinearLayout(this@policyActionRows).apply {
            orientation = LinearLayout.HORIZONTAL
            row.forEachIndexed { index, action ->
                addView(action, LinearLayout.LayoutParams(0, -2, 1f).apply { if (index > 0) marginStart = dp(8) })
            }
        }, LinearLayout.LayoutParams(-1, -2).apply { if (rowIndex > 0) topMargin = dp(8) })
    }
}

internal fun TitanActivity.policyGroup(titleRes: Int, blocks: List<View>): View = LinearLayout(this).apply {
    orientation = LinearLayout.VERTICAL
    addView(GeDefenseUi.monoTextView(this@policyGroup, getString(titleRes), 9.2f, GeDefenseUi.goldSoft).apply {
        letterSpacing = 0.12f
        setPadding(0, dp(3), 0, 0)
    })
    blocks.forEach { block ->
        addView(block, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) })
    }
}

internal fun TitanActivity.policyAction(label: String, enabled: Boolean, gold: Boolean = false, onClick: () -> Unit): View =
    GeDefenseUi.actionButton(this, label, goldStyle = gold) { onClick() }.apply {
        if (!enabled) {
            isEnabled = false
            isClickable = false
            isFocusable = false
            alpha = 0.38f
        }
    }

internal fun TitanActivity.ownerRequirementNote(): View = LinearLayout(this).apply {
    orientation = LinearLayout.VERTICAL
    background = GeDefenseUi.softPanelBackground(this@ownerRequirementNote, radius = 14, accent = GeDefenseUi.orange)
    setPadding(dp(13), dp(12), dp(13), dp(12))
    addView(GeDefenseUi.pill(this@ownerRequirementNote, getString(R.string.titan_pol_owner_required), GeDefenseUi.orange))
    addView(GeDefenseUi.textView(this@ownerRequirementNote, getString(R.string.titan_pol_owner_hint), 11.2f, GeDefenseUi.textMuted).apply {
        setPadding(0, dp(8), 0, 0)
        setLineSpacing(dp(1).toFloat(), 1.04f)
    })
}

internal fun TitanActivity.enterpriseOutcomeBlock(outcome: PolicyOutcome): View = LinearLayout(this).apply {
    orientation = LinearLayout.VERTICAL
    background = GeDefenseUi.softPanelBackground(this@enterpriseOutcomeBlock, radius = 14, accent = if (outcome.ok) GeDefenseUi.green else GeDefenseUi.red)
    setPadding(dp(13), dp(12), dp(13), dp(12))
    addView(LinearLayout(this@enterpriseOutcomeBlock).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        addView(
            GeDefenseUi.monoTextView(this@enterpriseOutcomeBlock, getString(R.string.titan_pol_last_result), 9.2f, GeDefenseUi.textDim).apply { letterSpacing = 0.11f },
            LinearLayout.LayoutParams(0, -2, 1f),
        )
        addView(
            GeDefenseUi.pill(
                this@enterpriseOutcomeBlock,
                getString(if (outcome.ok) R.string.titan_pol_result_ok else R.string.titan_pol_result_failed),
                if (outcome.ok) GeDefenseUi.green else GeDefenseUi.red,
            ),
        )
    })
    addView(GeDefenseUi.textView(this@enterpriseOutcomeBlock, outcome.label, 11.4f, GeDefenseUi.text, bold = true).apply {
        setPadding(0, dp(7), 0, 0)
    })
    val detail = if (outcome.detail.isBlank()) outcome.code else "${outcome.code} · ${outcome.detail}".take(220)
    addView(GeDefenseUi.monoTextView(this@enterpriseOutcomeBlock, detail, 9.6f, if (outcome.ok) GeDefenseUi.textMuted else GeDefenseUi.orange).apply {
        setPadding(0, dp(5), 0, 0)
        setLineSpacing(dp(1).toFloat(), 1.04f)
    })
}

internal fun TitanActivity.androidReleaseName(api: Int): String = when (api) {
    Build.VERSION_CODES.R -> "Android 11"
    Build.VERSION_CODES.S -> "Android 12"
    Build.VERSION_CODES.UPSIDE_DOWN_CAKE -> "Android 14"
    else -> "API $api"
}
