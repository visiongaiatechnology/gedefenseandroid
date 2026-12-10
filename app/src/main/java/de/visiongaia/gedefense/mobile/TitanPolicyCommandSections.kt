package de.visiongaia.gedefense.mobile

import android.app.AlertDialog
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.Toast
import de.visiongaia.gedefense.mobile.core.PermitBroker
import de.visiongaia.gedefense.mobile.core.PermitDecision
import de.visiongaia.gedefense.mobile.core.PermitV1
import de.visiongaia.gedefense.mobile.core.SbcFusionEngine

internal const val MAX_POLICY_LIST_PREVIEW = 12

internal fun TitanActivity.confirmAndRun(
    titleRes: Int,
    actionRes: Int,
    policy: String,
    destructive: Boolean = false,
    action: () -> TitanActionResult,
) {
    val title = getString(titleRes)
    val actionLabel = getString(actionRes)
    confirmPolicyAction(title, actionLabel, destructive) {
        runTitanAction(
            policy = policy,
            onResult = { result -> lastPolicyOutcome = PolicyOutcome("$title: $actionLabel", result.ok, result.code, result.detail) },
        ) { action() }
    }
}

internal fun TitanActivity.confirmPolicyAction(title: String, actionLabel: String, destructive: Boolean = false, onConfirm: () -> Unit) {
    val bodyRes = when {
        destructive -> R.string.titan_pol_confirm_destructive_body
        else -> R.string.titan_pol_confirm_body
    }
    showPolicyConfirm(
        title = getString(R.string.titan_pol_confirm_title),
        message = getString(bodyRes, "$title: $actionLabel"),
        confirmLabel = actionLabel,
        onConfirm = onConfirm,
    )
}

internal fun TitanActivity.showPolicyConfirm(title: String, message: String, confirmLabel: String, onConfirm: () -> Unit) {
    if (isFinishing || isDestroyed) return
    AlertDialog.Builder(this)
        .setTitle(title)
        .setMessage(message)
        .setNegativeButton(android.R.string.cancel, null)
        .setPositiveButton(confirmLabel) { _, _ -> onConfirm() }
        .show()
}

internal fun TitanActivity.confirmRetrieveLogs(preReboot: Boolean) {
    val title = getString(if (preReboot) R.string.titan_pol_seclog_title else R.string.titan_pol_netlog_title)
    val actionLabel = getString(R.string.titan_pol_retrieve)
    showPolicyConfirm(
        title = getString(R.string.titan_pol_confirm_title),
        message = getString(R.string.titan_pol_confirm_read_body, "$title: $actionLabel"),
        confirmLabel = actionLabel,
    ) { retrieveTitanLogs(preReboot) }
}

internal fun TitanActivity.retrieveTitanLogs(preReboot: Boolean) {
    val title = getString(if (preReboot) R.string.titan_pol_seclog_title else R.string.titan_pol_netlog_title)
    val actionLabel = getString(R.string.titan_pol_retrieve)
    val policy = if (preReboot) "titan-security-logs" else "titan-network-logs"
    val accepted = runtime.executeBackground("titan-log-retrieval") {
        val result = try {
            if (preReboot) runtime.titan.retrieveSecurityLogs(preReboot = true) else runtime.titan.retrieveNetworkLogs()
        } catch (_: RuntimeException) {
            TitanLogResult(false, if (preReboot) "PRE_REBOOT_SECURITY_LOGS_FAILED" else "NETWORK_LOGS_FAILED", detail = "platform_unavailable")
        }
        runCatching {
            if (result.ok) runtime.xdr.recordTitanPolicyChange(policy, result.code, "events=${result.count}")
            else runtime.xdr.recordTitanPolicyFailure(policy, result.code, result.detail)
        }
        runOnUiThread {
            if (isFinishing || isDestroyed) return@runOnUiThread
            val detail = if (result.ok) getString(R.string.titan_pol_result_events, result.count) else result.detail
            lastPolicyOutcome = PolicyOutcome("$title: $actionLabel", result.ok, result.code, detail)
            if (result.ok) {
                Toast.makeText(this, getString(R.string.titan_pol_result_events, result.count), Toast.LENGTH_SHORT).show()
            } else {
                Toast.makeText(this, getString(R.string.titan_action_failed_detail, result.code, result.detail), Toast.LENGTH_LONG).show()
            }
            runtime.notifyStateChanged()
            render()
        }
    }
    if (!accepted) toast(R.string.titan_action_failed)
}

internal fun TitanActivity.promptPrivateDnsHost() {
    showPolicyInputDialog(
        title = getString(R.string.titan_pol_dns_title),
        fields = listOf(
            PolicyField(
                getString(R.string.titan_pol_dns_label),
                getString(R.string.titan_pol_dns_hint),
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI,
            ),
        ),
    ) { values ->
        val host = values.firstOrNull().orEmpty()
        val title = getString(R.string.titan_pol_dns_title)
        showPolicyConfirm(
            title = title,
            message = getString(R.string.titan_pol_dns_confirm, host),
            confirmLabel = getString(R.string.titan_pol_pin_host),
        ) {
            runTitanAction(
                policy = "titan-private-dns",
                onResult = { result -> lastPolicyOutcome = PolicyOutcome("$title: $host", result.ok, result.code, result.detail) },
            ) { runtime.titan.setPrivateDnsHost(host) }
        }
    }
}

internal fun TitanActivity.promptAccessibilityServices() {
    showPolicyInputDialog(
        title = getString(R.string.titan_pol_a11y_title),
        fields = listOf(
            PolicyField(getString(R.string.titan_pol_a11y_label), getString(R.string.titan_pol_a11y_hint), InputType.TYPE_CLASS_TEXT),
        ),
    ) { values ->
        val packages = values.firstOrNull().orEmpty()
            .split(',')
            .map(String::trim)
            .filter(String::isNotEmpty)
            .distinct()
        val title = getString(R.string.titan_pol_a11y_title)
        val actionLabel = getString(R.string.titan_pol_set_list)
        val message = if (packages.isEmpty()) {
            getString(R.string.titan_pol_a11y_confirm_empty)
        } else {
            getString(R.string.titan_pol_a11y_confirm, packages.take(MAX_POLICY_LIST_PREVIEW).joinToString(", "))
        }
        showPolicyConfirm(title, message, actionLabel) {
            runTitanAction(
                policy = "titan-accessibility-services",
                onResult = { result -> lastPolicyOutcome = PolicyOutcome("$title: $actionLabel (${packages.size})", result.ok, result.code, result.detail) },
            ) { runtime.titan.setPermittedAccessibilityServices(packages) }
        }
    }
}

internal fun TitanActivity.promptSensorPermission(granted: Boolean) {
    showPolicyInputDialog(
        title = getString(R.string.titan_pol_sensor_title),
        fields = listOf(
            PolicyField(getString(R.string.titan_pol_sensor_package_label), getString(R.string.titan_pol_sensor_package_hint), InputType.TYPE_CLASS_TEXT),
            PolicyField(getString(R.string.titan_pol_sensor_permission_label), getString(R.string.titan_pol_sensor_permission_hint), InputType.TYPE_CLASS_TEXT),
        ),
    ) { values ->
        val packageName = values.getOrElse(0) { "" }
        val permission = values.getOrElse(1) { "" }
        val title = getString(R.string.titan_pol_sensor_title)
        val actionLabel = getString(if (granted) R.string.titan_pol_grant else R.string.titan_pol_deny)
        showPolicyConfirm(
            title = title,
            message = getString(
                R.string.titan_pol_sensor_confirm,
                permission,
                getString(if (granted) R.string.titan_pol_sensor_granted else R.string.titan_pol_sensor_denied),
                packageName,
            ),
            confirmLabel = actionLabel,
        ) {
            runTitanAction(
                policy = if (granted) "titan-sensor-grant" else "titan-sensor-deny",
                onResult = { result -> lastPolicyOutcome = PolicyOutcome("$title: $actionLabel $permission", result.ok, result.code, result.detail) },
            ) { runtime.titan.setSensorPermissionGrant(packageName, permission, granted) }
        }
    }
}

internal fun TitanActivity.showPolicyInputDialog(title: String, fields: List<PolicyField>, onReview: (List<String>) -> Unit) {
    if (isFinishing || isDestroyed || fields.isEmpty()) return
    val inputs = fields.map { field ->
        EditText(this).apply {
            hint = field.hint
            inputType = field.inputType
            setSingleLine(true)
            textSize = 14f
            setTextColor(GeDefenseUi.text)
            setHintTextColor(GeDefenseUi.textDim)
            background = GeDefenseUi.softPanelBackground(this@showPolicyInputDialog, radius = 12, accent = GeDefenseUi.cyan)
            setPadding(dp(12), dp(10), dp(12), dp(10))
        }
    }
    val column = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(20), dp(4), dp(20), 0)
        fields.forEachIndexed { index, field ->
            if (index > 0) addView(View(this@showPolicyInputDialog), LinearLayout.LayoutParams(1, dp(10)))
            addView(GeDefenseUi.textView(this@showPolicyInputDialog, field.label, 10.6f, GeDefenseUi.textMuted, bold = true))
            addView(inputs[index], LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(6) })
        }
    }
    val dialog = AlertDialog.Builder(this)
        .setTitle(title)
        .setView(column)
        .setNegativeButton(android.R.string.cancel, null)
        .setPositiveButton(R.string.titan_pol_review, null)
        .create()
    dialog.setOnShowListener {
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
            val values = inputs.map { it.text.toString().trim() }
            val missing = values.indexOfFirst { it.isEmpty() }
            if (missing >= 0) {
                inputs[missing].error = getString(R.string.titan_pol_required_field)
                inputs[missing].requestFocus()
                return@setOnClickListener
            }
            dialog.dismiss()
            onReview(values)
        }
    }
    dialog.show()
}

// ---- Quarantine / Permit: operator review of the InstallGuard quarantine -------------------------

/**
 * Operator view of the current install quarantine.
 *
 * The card is display-only until the operator explicitly confirms an action: issuing a PermitV1
 * never releases a quarantine, and releasing always goes through
 * [InstallGuard.releaseQuarantinedPackage], which enforces quarantine state, non-suppressible rules,
 * a valid permit and multi-family SBC corroboration.
 */
internal fun TitanActivity.installPermitCard(): View {
    // The quarantine set is already cached by FirewallPolicyStore; only build the full operator
    // snapshot (which forces InstallGuard) when there is actually something to review.
    val quarantined = runtime.firewallPolicy.quarantinedPackages()
    val snapshot = if (quarantined.isEmpty()) {
        InstallQuarantineOperatorSnapshot(emptyList(), false, permitBrokerAvailable = true, generatedAtMillis = 0L)
    } else {
        runtime.installGuard.quarantineOperatorSnapshot()
    }
    val activePermits = runtime.permits.activePermits()
    val views = mutableListOf<View>()
    views += GeDefenseUi.textView(this, getString(R.string.titan_permit_body), 11.3f, GeDefenseUi.textMuted).apply {
        setLineSpacing(dp(2).toFloat(), 1.06f)
    }
    if (!snapshot.permitBrokerAvailable) {
        views += GeDefenseUi.textView(this, getString(R.string.titan_permit_no_broker), 10.8f, GeDefenseUi.orange)
    }
    if (snapshot.entries.isEmpty()) {
        views += GeDefenseUi.textView(this, getString(R.string.titan_permit_empty), 11.3f, GeDefenseUi.textDim)
    } else {
        snapshot.entries.forEach { entry -> views += permitEntryRow(entry, activePermits) }
        if (snapshot.truncated) {
            views += GeDefenseUi.monoTextView(
                this,
                getString(R.string.titan_permit_truncated, snapshot.entries.size),
                9.6f,
                GeDefenseUi.textDim,
            )
        }
    }
    return sectionCard(VgtIcon.BLOCK, GeDefenseUi.orange, getString(R.string.titan_permit_title), views)
}

internal fun TitanActivity.permitEntryRow(
    entry: InstallQuarantineOperatorEntry,
    activePermits: List<PermitV1>,
): View {
    val activePermit = activePermits.firstOrNull { it.permitId == entry.permitId }
    val accent = when {
        entry.releaseBlocked -> GeDefenseUi.red
        activePermit != null -> GeDefenseUi.green
        entry.recommended -> GeDefenseUi.orange
        else -> GeDefenseUi.gold
    }
    return LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = GeDefenseUi.softPanelBackground(this@permitEntryRow, radius = 15, accent = accent)
        setPadding(dp(14), dp(14), dp(14), dp(14))
        addView(LinearLayout(this@permitEntryRow).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            addView(
                GeDefenseUi.monoTextView(this@permitEntryRow, entry.packageName, 10.2f, GeDefenseUi.text),
                LinearLayout.LayoutParams(0, -2, 1f),
            )
            addView(
                GeDefenseUi.pill(
                    this@permitEntryRow,
                    getString(R.string.titan_permit_metrics, entry.familyCount, entry.score),
                    if (entry.familyCount >= SbcFusionEngine.MIN_CORROBORATING_FAMILIES) GeDefenseUi.green else GeDefenseUi.gold,
                ),
                LinearLayout.LayoutParams(-2, -2).apply { marginStart = dp(9) },
            )
        })
        val statePill = when {
            entry.releaseBlocked -> GeDefenseUi.pill(this@permitEntryRow, getString(R.string.titan_permit_pill_blocked), GeDefenseUi.red)
            activePermit != null -> GeDefenseUi.pill(
                this@permitEntryRow,
                getString(R.string.titan_permit_pill_active, activePermit.decision.name),
                GeDefenseUi.green,
            )
            entry.permitRequired -> GeDefenseUi.pill(this@permitEntryRow, getString(R.string.titan_permit_pill_required), GeDefenseUi.orange)
            else -> GeDefenseUi.pill(this@permitEntryRow, getString(R.string.titan_permit_pill_incomplete), GeDefenseUi.gold)
        }
        addView(statePill, LinearLayout.LayoutParams(-2, -2).apply { topMargin = dp(8) })
        addView(
            GeDefenseUi.monoTextView(
                this@permitEntryRow,
                if (entry.provenanceReasons.isEmpty()) {
                    getString(R.string.titan_permit_provenance_none)
                } else {
                    getString(R.string.titan_permit_provenance, entry.provenanceReasons.joinToString(","))
                },
                9.5f,
                GeDefenseUi.textMuted,
            ).apply {
                setPadding(0, dp(7), 0, 0)
                setLineSpacing(dp(1).toFloat(), 1.04f)
            },
        )
        addView(
            GeDefenseUi.monoTextView(
                this@permitEntryRow,
                if (entry.activeRuleIds.isEmpty()) {
                    getString(R.string.titan_permit_rules_none)
                } else {
                    getString(R.string.titan_permit_rules, entry.activeRuleIds.joinToString(","))
                },
                9.5f,
                GeDefenseUi.textDim,
            ).apply {
                setPadding(0, dp(4), 0, 0)
                setLineSpacing(dp(1).toFloat(), 1.04f)
            },
        )
        addView(
            GeDefenseUi.monoTextView(
                this@permitEntryRow,
                entry.currentBinaryDigest?.let { getString(R.string.titan_permit_digest, it) }
                    ?: getString(R.string.titan_permit_digest_none),
                9.5f,
                GeDefenseUi.textDim,
            ).apply { setPadding(0, dp(4), 0, 0) },
        )
        addView(
            GeDefenseUi.actionButton(this@permitEntryRow, getString(R.string.titan_permit_issue), goldStyle = true) {
                promptIssueInstallPermit(entry)
            },
            LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(10) },
        )
        addView(
            GeDefenseUi.actionButton(this@permitEntryRow, getString(R.string.titan_permit_release), destructive = true) {
                promptReleaseQuarantinedPackage(entry)
            },
            LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(7) },
        )
    }
}

internal fun TitanActivity.promptIssueInstallPermit(entry: InstallQuarantineOperatorEntry) {
    if (isFinishing || isDestroyed) return
    val permitId = entry.permitId
    if (permitId == null) {
        toast(R.string.titan_action_failed)
        return
    }
    val column = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(20), dp(4), dp(20), 0)
    }
    val group = RadioGroup(this).apply { orientation = LinearLayout.VERTICAL }
    val authorized = RadioButton(this).apply {
        id = View.generateViewId()
        text = getString(R.string.titan_permit_ttl_authorized)
        isChecked = true
        setTextColor(GeDefenseUi.text)
    }
    val tolerated = RadioButton(this).apply {
        id = View.generateViewId()
        text = getString(R.string.titan_permit_ttl_tolerated)
        setTextColor(GeDefenseUi.text)
    }
    group.addView(authorized)
    group.addView(tolerated)
    column.addView(group)
    column.addView(GeDefenseUi.textView(this, getString(R.string.titan_permit_digest_label), 10.6f, GeDefenseUi.textMuted, bold = true).apply {
        setPadding(0, dp(10), 0, 0)
    })
    val digestInput = EditText(this).apply {
        hint = getString(R.string.titan_permit_digest_hint)
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
        setSingleLine(true)
        textSize = 13f
        setTextColor(GeDefenseUi.text)
        setHintTextColor(GeDefenseUi.textDim)
        setText(entry.currentBinaryDigest.orEmpty())
    }
    column.addView(digestInput, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(6) })
    val dialog = AlertDialog.Builder(this)
        .setTitle(getString(R.string.titan_permit_issue_title))
        .setMessage(getString(R.string.titan_permit_issue_body, entry.packageName))
        .setView(column)
        .setNegativeButton(android.R.string.cancel, null)
        .setPositiveButton(R.string.titan_pol_review, null)
        .create()
    dialog.setOnShowListener {
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
            val digestText = digestInput.text.toString().trim()
            val digest = if (digestText.isEmpty()) null else InstallQuarantineOperatorPolicy.normalizeBinaryDigest(digestText)
            if (digestText.isNotEmpty() && digest == null) {
                digestInput.error = getString(R.string.titan_permit_digest_invalid)
                digestInput.requestFocus()
                return@setOnClickListener
            }
            val decision = if (tolerated.isChecked) PermitDecision.TOLERATED else PermitDecision.AUTHORIZED
            dialog.dismiss()
            confirmIssueInstallPermit(permitId, decision, digest, entry)
        }
    }
    dialog.show()
}

internal fun TitanActivity.confirmIssueInstallPermit(
    permitId: String,
    decision: PermitDecision,
    binaryDigest: String?,
    entry: InstallQuarantineOperatorEntry,
) {
    showPolicyConfirm(
        title = getString(R.string.titan_permit_issue_title),
        message = getString(R.string.titan_permit_issue_confirm, decision.name, entry.packageName),
        confirmLabel = getString(R.string.titan_permit_issue),
    ) {
        runIssueInstallPermit(permitId, decision, binaryDigest, entry)
    }
}

private fun TitanActivity.runIssueInstallPermit(
    permitId: String,
    decision: PermitDecision,
    binaryDigest: String?,
    entry: InstallQuarantineOperatorEntry,
) {
    val accepted = runtime.executeBackground("install-permit-issue") {
        val suppressibleRules = entry.activeRuleIds.filterNot { PermitBroker.isNonSuppressible(it) }
        val permit = try {
            runtime.permits.issue(
                permitId = permitId,
                decision = decision,
                binaryDigest = binaryDigest,
                suppressibleRules = suppressibleRules.toSet(),
            )
        } catch (_: IllegalArgumentException) {
            null
        }
        if (permit != null) {
            runtime.installGuard.auditPermitAction(
                packageName = entry.packageName,
                permitId = permit.permitId,
                decision = decision.name,
                issued = true,
                code = "PERMIT_ISSUED",
                detail = "rules=${suppressibleRules.size}; binary_bound=${binaryDigest != null}",
            )
        } else {
            runtime.installGuard.auditPermitAction(
                packageName = entry.packageName,
                permitId = permitId,
                decision = decision.name,
                issued = false,
                code = "PERMIT_ISSUE_REJECTED",
                detail = "invalid_permit_arguments",
            )
        }
        runOnUiThread {
            if (isFinishing || isDestroyed) return@runOnUiThread
            lastPolicyOutcome = if (permit != null) {
                PolicyOutcome("Permit: ${entry.packageName}", true, "PERMIT_ISSUED", decision.name)
            } else {
                PolicyOutcome("Permit: ${entry.packageName}", false, "PERMIT_ISSUE_REJECTED", "invalid_permit_arguments")
            }
            if (permit != null) {
                Toast.makeText(this, getString(R.string.titan_permit_outcome_issued, decision.name), Toast.LENGTH_SHORT).show()
            } else {
                toast(R.string.titan_action_failed)
            }
            runtime.notifyStateChanged()
            render()
        }
    }
    if (!accepted) toast(R.string.titan_action_failed)
}

internal fun TitanActivity.promptReleaseQuarantinedPackage(entry: InstallQuarantineOperatorEntry) {
    if (isFinishing || isDestroyed) return
    showPolicyConfirm(
        title = getString(R.string.titan_permit_release),
        message = getString(R.string.titan_permit_release_confirm, entry.packageName),
        confirmLabel = getString(R.string.titan_permit_release),
    ) {
        runQuarantineRelease(entry)
    }
}

private fun TitanActivity.runQuarantineRelease(entry: InstallQuarantineOperatorEntry) {
    val accepted = runtime.executeBackground("install-permit-release") {
        val review = try {
            runtime.installGuard.releaseQuarantinedPackage(
                packageName = entry.packageName,
                permitId = entry.permitId,
                sbc = runtime.sbcFusion.snapshot(entry.packageName),
                activeRuleIds = entry.activeRuleIds,
                currentBinaryDigest = entry.currentBinaryDigest,
            )
        } catch (_: RuntimeException) {
            InstallGuardReleaseReview(false, listOf("quarantine_release_runtime_failure"))
        }
        runOnUiThread {
            if (isFinishing || isDestroyed) return@runOnUiThread
            val code = if (review.allowed) "QUARANTINE_RELEASED" else "QUARANTINE_RELEASE_DENIED"
            val detail = review.reasonCodes.joinToString(",")
            lastPolicyOutcome = PolicyOutcome("Release: ${entry.packageName}", review.allowed, code, detail)
            if (!review.allowed) {
                Toast.makeText(this, getString(R.string.titan_permit_outcome_denied, detail.take(160)), Toast.LENGTH_LONG).show()
            }
            runtime.notifyStateChanged()
            render()
        }
    }
    if (!accepted) toast(R.string.titan_action_failed)
}
