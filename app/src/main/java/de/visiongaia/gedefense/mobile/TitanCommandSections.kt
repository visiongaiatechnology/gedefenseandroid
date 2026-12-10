package de.visiongaia.gedefense.mobile

import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import java.io.ByteArrayOutputStream
import java.text.DateFormat
import java.util.Date

internal fun TitanActivity.provisioningCard(): View {
    val command = "adb shell dpm set-device-owner --user 0 ${TitanPolicyManager.ADB_COMPONENT}"
    val xiaomiDevice = Build.MANUFACTURER.contains("xiaomi", ignoreCase = true) ||
        Build.BRAND.contains("xiaomi", ignoreCase = true) || Build.BRAND.contains("redmi", ignoreCase = true) ||
        Build.BRAND.contains("poco", ignoreCase = true)
    return sectionCard(VgtIcon.POLICY, GeDefenseUi.gold, getString(R.string.titan_activation_title), listOf(
        GeDefenseUi.textView(this, getString(R.string.titan_activation_body), 12.2f, GeDefenseUi.textMuted),
        activationMethodCard(
            number = "01",
            title = getString(R.string.titan_qr_title),
            badge = getString(R.string.titan_recommended),
            body = getString(R.string.titan_qr_body),
            accent = GeDefenseUi.green,
        ),
        activationMethodCard(
            number = "02",
            title = getString(R.string.titan_adb_title),
            badge = getString(R.string.titan_manual),
            body = getString(R.string.titan_adb_requirements),
            accent = GeDefenseUi.cyan,
            extra = adbCommandWell(command),
            actionLabel = getString(R.string.titan_copy_adb),
            action = { copyToClipboard(command) },
        ),
        activationMethodCard(
            number = "03",
            title = getString(R.string.titan_xiaomi_title),
            badge = getString(if (xiaomiDevice) R.string.titan_xiaomi_detected else R.string.titan_xiaomi_oem),
            body = getString(R.string.titan_xiaomi_body),
            accent = GeDefenseUi.gold,
            extra = xiaomiProvisioningGuide(xiaomiDevice),
            actionLabel = getString(R.string.titan_open_android_settings),
            action = { try { startActivity(Intent(Settings.ACTION_SETTINGS)) } catch (_: RuntimeException) { toast(R.string.titan_action_failed) } },
        ),
    ))
}

internal fun TitanActivity.commandDeck(snapshot: TitanSnapshot): View = LinearLayout(this).apply {
    orientation = LinearLayout.VERTICAL
    background = GeDefenseUi.glassPanelBackground(this@commandDeck, accent = GeDefenseUi.gold, radius = 20)
    setPadding(dp(18), dp(17), dp(18), dp(17))
    addView(GeDefenseUi.textView(this@commandDeck, getString(R.string.titan_command_deck), 10.4f, GeDefenseUi.goldSoft, bold = true).apply {
        letterSpacing = 0.13f
        setAllCaps(true)
    })
    addView(LinearLayout(this@commandDeck).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        addView(commandTile(
            getString(R.string.titan_deck_dpc),
            getString(when { snapshot.titanActive -> R.string.titan_deck_owner; snapshot.titanLightActive -> R.string.titan_deck_light; else -> R.string.titan_deck_standard }),
            when { snapshot.titanActive -> GeDefenseUi.green; snapshot.titanLightActive -> GeDefenseUi.cyan; else -> GeDefenseUi.textDim },
        ), LinearLayout.LayoutParams(0, -2, 1f))
        addView(commandTile(
            getString(R.string.titan_deck_vpn),
            getString(if (snapshot.alwaysOnLockdown) R.string.titan_deck_locked else R.string.titan_deck_user),
            if (snapshot.alwaysOnLockdown) GeDefenseUi.green else GeDefenseUi.gold,
        ), LinearLayout.LayoutParams(0, -2, 1f).apply { marginStart = dp(8) })
        addView(commandTile(
            getString(R.string.titan_deck_xdr),
            getString(if (snapshot.titanActive && snapshot.autoSuspendOnQuarantine) R.string.titan_deck_os else R.string.titan_deck_network_only),
            if (snapshot.titanActive && snapshot.autoSuspendOnQuarantine) GeDefenseUi.green else GeDefenseUi.orange,
        ), LinearLayout.LayoutParams(0, -2, 1f).apply { marginStart = dp(8) })
    }, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(11) })
}

internal fun TitanActivity.commandTile(label: String, value: String, accent: Int): View = LinearLayout(this).apply {
    orientation = LinearLayout.VERTICAL
    gravity = Gravity.CENTER
    background = GeDefenseUi.softPanelBackground(this@commandTile, radius = 13, accent = accent)
    setPadding(dp(10), dp(11), dp(10), dp(11))
    addView(GeDefenseUi.monoTextView(this@commandTile, label, 8.3f, GeDefenseUi.textDim).apply {
        gravity = Gravity.CENTER
        letterSpacing = 0.05f
        setAllCaps(true)
    })
    addView(GeDefenseUi.textView(this@commandTile, value, 10.4f, accent, bold = true).apply {
        gravity = Gravity.CENTER
        setPadding(0, dp(5), 0, 0)
        maxLines = 2
    })
}

internal fun TitanActivity.xiaomiProvisioningGuide(xiaomiDevice: Boolean): View = LinearLayout(this).apply {
    orientation = LinearLayout.VERTICAL
    addView(GeDefenseUi.monoTextView(this@xiaomiProvisioningGuide, getString(R.string.titan_xiaomi_path), 10.4f, GeDefenseUi.goldSoft).apply {
        background = GeDefenseUi.softPanelBackground(this@xiaomiProvisioningGuide, radius = 13, accent = GeDefenseUi.gold)
        setPadding(dp(12), dp(11), dp(12), dp(11))
    })
    addView(provisioningStep("1", getString(R.string.titan_xiaomi_step1_title), getString(R.string.titan_xiaomi_step1_body), GeDefenseUi.gold), LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(9) })
    addView(provisioningStep("2", getString(R.string.titan_xiaomi_step2_title), getString(R.string.titan_xiaomi_step2_body), GeDefenseUi.cyan), LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) })
    addView(provisioningStep("3", getString(R.string.titan_xiaomi_step3_title), getString(R.string.titan_xiaomi_step3_body), GeDefenseUi.cyan), LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) })
    addView(provisioningStep("4", getString(R.string.titan_xiaomi_step4_title), getString(R.string.titan_xiaomi_step4_body), GeDefenseUi.green), LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) })
    if (xiaomiDevice) {
        addView(GeDefenseUi.pill(this@xiaomiProvisioningGuide, getString(R.string.titan_xiaomi_detected_hint), GeDefenseUi.gold), LinearLayout.LayoutParams(-2, -2).apply { topMargin = dp(10) })
    }
}

internal fun TitanActivity.provisioningStep(number: String, title: String, body: String, accent: Int): View = LinearLayout(this).apply {
    orientation = LinearLayout.HORIZONTAL
    gravity = Gravity.TOP
    addView(GeDefenseUi.pill(this@provisioningStep, number, accent), LinearLayout.LayoutParams(-2, -2))
    addView(LinearLayout(this@provisioningStep).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(10), 0, 0, 0)
        addView(GeDefenseUi.textView(this@provisioningStep, title, 11.7f, GeDefenseUi.text, bold = true))
        addView(GeDefenseUi.textView(this@provisioningStep, body, 10.9f, GeDefenseUi.textDim).apply {
            setPadding(0, dp(4), 0, 0)
            setLineSpacing(dp(1).toFloat(), 1.04f)
        })
    }, LinearLayout.LayoutParams(0, -2, 1f))
}

internal fun TitanActivity.activationMethodCard(
    number: String,
    title: String,
    badge: String,
    body: String,
    accent: Int,
    extra: View? = null,
    actionLabel: String? = null,
    action: (() -> Unit)? = null,
): View = LinearLayout(this).apply {
    orientation = LinearLayout.VERTICAL
    background = GeDefenseUi.softPanelBackground(this@activationMethodCard, radius = 16, accent = accent)
    setPadding(dp(16), dp(16), dp(16), dp(16))
    addView(LinearLayout(this@activationMethodCard).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        addView(GeDefenseUi.monoTextView(this@activationMethodCard, number, 11f, accent).apply {
            gravity = Gravity.CENTER
            minWidth = dp(34)
        })
        addView(GeDefenseUi.textView(this@activationMethodCard, title, 13.2f, GeDefenseUi.text, bold = true), LinearLayout.LayoutParams(0, -2, 1f).apply { marginStart = dp(9) })
        addView(GeDefenseUi.pill(this@activationMethodCard, badge, accent))
    })
    addView(GeDefenseUi.textView(this@activationMethodCard, body, 11.6f, GeDefenseUi.textMuted).apply {
        setLineSpacing(dp(1).toFloat(), 1.06f)
    }, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(11) })
    extra?.let { addView(it, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(11) }) }
    if (actionLabel != null && action != null) {
        addView(GeDefenseUi.actionButton(this@activationMethodCard, actionLabel, goldStyle = accent == GeDefenseUi.gold, action = action), LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(11) })
    }
}

internal fun TitanActivity.adbCommandWell(command: String): View = HorizontalScrollView(this).apply {
    isHorizontalScrollBarEnabled = false
    background = GeDefenseUi.softPanelBackground(this@adbCommandWell, radius = 13, accent = GeDefenseUi.cyan)
    addView(GeDefenseUi.monoTextView(this@adbCommandWell, command, 10.6f, GeDefenseUi.cyan).apply {
        setTextIsSelectable(true)
        setPadding(dp(12), dp(12), dp(12), dp(12))
    })
}

internal fun TitanActivity.shizukuBridgeCard(): View {
    val shell = de.visiongaia.gedefense.mobile.titan.privilege.TitanShell(this)
    val status = GeDefenseUi.textView(
        this,
        getString(R.string.titan_shizuku_status, shell.capabilityLevel()),
        11.6f,
        GeDefenseUi.textMuted,
    )
    return sectionCard(
        VgtIcon.SHIELD,
        GeDefenseUi.cyan,
        getString(R.string.titan_shizuku_title),
        listOf(
            GeDefenseUi.textView(this, getString(R.string.titan_shizuku_body), 11.8f, GeDefenseUi.textMuted),
            status,
            GeDefenseUi.actionButton(this, getString(R.string.titan_shizuku_authorize), goldStyle = false) {
                val accepted = runtime.executeBackground("titan-shizuku-permission") {
                    val state = shell.requestPermission()
                    runOnUiThread {
                        if (isFinishing || isDestroyed) return@runOnUiThread
                        status.text = getString(
                            R.string.titan_shizuku_authorize_result,
                            shell.capabilityLevel(),
                            state.name,
                        )
                    }
                }
                if (!accepted) {
                    status.text = getString(R.string.titan_shizuku_status, shell.capabilityLevel())
                }
            },
            GeDefenseUi.actionButton(this, getString(R.string.titan_shizuku_audit), goldStyle = true) {
                val accepted = runtime.executeBackground("titan-shizuku-spyware-audit") {
                    val report = runtime.titan.shizukuOps.runSpywareSurfaceAudit(runtime.sbcFusion)
                    runOnUiThread {
                        if (isFinishing || isDestroyed) return@runOnUiThread
                        status.text = if (report.ok) {
                            getString(
                                R.string.titan_shizuku_audit_result,
                                report.capabilityLevel,
                                report.accessibilityPackages,
                                report.clipboardPackages,
                                report.micPackages,
                                report.overlayPackages,
                                report.sbcSignalsEmitted,
                                report.privateDnsSummary,
                            )
                        } else {
                            getString(
                                R.string.titan_shizuku_probe_result,
                                report.capabilityLevel,
                                "false",
                                report.diagnosticCode,
                            )
                        }
                    }
                }
                if (!accepted) {
                    status.text = getString(R.string.titan_shizuku_status, shell.capabilityLevel())
                }
            },
            GeDefenseUi.actionButton(this, getString(R.string.titan_shizuku_harden), goldStyle = false) {
                AlertDialog.Builder(this)
                    .setTitle(R.string.titan_shizuku_harden)
                    .setMessage(R.string.titan_shizuku_harden_confirm)
                    .setNegativeButton(android.R.string.cancel, null)
                    .setPositiveButton(R.string.titan_shizuku_harden_apply) { _, _ ->
                        runTitanAction("shizuku-os-hardening") {
                            runtime.titan.shizukuOps.applyOsHardening(privateDnsHost = "dns.quad9.net")
                        }
                    }
                    .show()
            },
            GeDefenseUi.actionButton(this, getString(R.string.titan_shizuku_probe), goldStyle = false) {
                val accepted = runtime.executeBackground("titan-shizuku-appops-probe") {
                    val result = shell.probeBackgroundAppOps()
                    runOnUiThread {
                        if (isFinishing || isDestroyed) return@runOnUiThread
                        status.text = getString(
                            R.string.titan_shizuku_probe_result,
                            result.capabilityLevel,
                            result.ok.toString(),
                            result.output.take(400),
                        )
                    }
                }
                if (!accepted) {
                    status.text = getString(R.string.titan_shizuku_status, shell.capabilityLevel())
                }
            },
        ),
    )
}

@Suppress("DEPRECATION")
internal fun TitanActivity.openCaCertificatePicker() {
    val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
        addCategory(Intent.CATEGORY_OPENABLE)
        type = "*/*"
        putExtra(
            Intent.EXTRA_MIME_TYPES,
            arrayOf("application/x-x509-ca-cert", "application/pkix-cert", "application/x-pem-file", "application/octet-stream"),
        )
    }
    startActivityForResult(intent, TitanActivity.REQUEST_CA_CERTIFICATE)
}

internal fun TitanActivity.readCertificateUri(uri: Uri): ByteArray? = try {
    contentResolver.openInputStream(uri)?.use { input ->
        val output = ByteArrayOutputStream(minOf(8192, TitanPolicyManager.MAX_CA_CERT_BYTES))
        val buffer = ByteArray(8192)
        var total = 0
        while (true) {
            val read = input.read(buffer)
            if (read < 0) break
            total += read
            if (total > TitanPolicyManager.MAX_CA_CERT_BYTES) return null
            output.write(buffer, 0, read)
        }
        if (total == 0) null else output.toByteArray()
    }
} catch (_: Exception) {
    null
}

internal fun TitanActivity.confirmCaInstall(bytes: ByteArray, info: TitanCaCertificateInfo) {
    val expiry = DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(info.notAfterMillis))
    AlertDialog.Builder(this)
        .setTitle(R.string.titan_ca_confirm_title)
        .setMessage(
            getString(
                R.string.titan_ca_confirm_body,
                info.subject,
                info.issuer,
                expiry,
                info.sha256Fingerprint,
            ),
        )
        .setNegativeButton(android.R.string.cancel, null)
        .setPositiveButton(R.string.titan_ca_install) { _, _ ->
            runTitanAction("managed-ca-install") { runtime.titan.installCaCertificate(bytes) }
        }
        .show()
}

internal fun TitanActivity.confirmWipeThreshold() {
    AlertDialog.Builder(this)
        .setTitle(R.string.titan_wipe_confirm_title)
        .setMessage(getString(R.string.titan_wipe_confirm_body, TitanPolicyManager.FAILED_PASSWORD_WIPE_THRESHOLD))
        .setNegativeButton(android.R.string.cancel, null)
        .setPositiveButton(R.string.titan_enable_wipe) { _, _ -> runTitanAction("wipe-threshold") { runtime.titan.setWipeThreshold(true) } }
        .show()
}

internal fun TitanActivity.confirmUninstall(packageName: String) {
    AlertDialog.Builder(this)
        .setTitle(R.string.titan_uninstall_confirm_title)
        .setMessage(getString(R.string.titan_uninstall_confirm_body, packageName))
        .setNegativeButton(android.R.string.cancel, null)
        .setPositiveButton(R.string.titan_uninstall) { _, _ -> runTitanAction("uninstall:$packageName") { runtime.titan.uninstallUserPackage(packageName) } }
        .show()
}

internal fun TitanActivity.copyToClipboard(text: String) {
    val clipboard = getSystemService(ClipboardManager::class.java)
    clipboard.setPrimaryClip(ClipData.newPlainText(getString(R.string.titan_adb_title), text))
    toast(R.string.titan_copied)
}
