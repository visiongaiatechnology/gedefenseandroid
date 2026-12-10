package de.visiongaia.gedefense.mobile

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.view.View
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Toast

class TitanActivity : Activity() {
    internal lateinit var runtime: AppRuntime
    internal lateinit var rootLayout: LinearLayout
    internal var lastPolicyOutcome: PolicyOutcome? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        VgtWindowInsets.secureWindow(window)
        runtime = RuntimeActivityEntry.requireReady(this) ?: return
        setContentView(buildRoot())
        render()
    }

    override fun onResume() {
        super.onResume()
        if (TitanVisualMode.refresh(this)) {
            recreate()
            return
        }
        if (::rootLayout.isInitialized) render()
        runtime.refreshTitanSnapshotAsync {
            runOnUiThread {
                if (!isFinishing && !isDestroyed && ::rootLayout.isInitialized) render()
            }
        }
    }

    private fun buildRoot(): View {
        val root = FrameLayout(this).apply { setBackgroundColor(GeDefenseUi.bg) }
        root.addView(CyberBackgroundView(this), FrameLayout.LayoutParams(-1, -1))
        val scroll = ScrollView(this).apply { clipToPadding = false; overScrollMode = View.OVER_SCROLL_NEVER }
        VgtUiPerformance.bindScroll(scroll)
        rootLayout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(16), dp(18), dp(48))
        }
        scroll.addView(rootLayout, FrameLayout.LayoutParams(-1, -2))
        root.addView(scroll, FrameLayout.LayoutParams(-1, -1))
        root.setOnApplyWindowInsetsListener { _, insets ->
            val safe = VgtWindowInsets.safeArea(insets)
            rootLayout.setPadding(dp(18) + safe.left, dp(16) + safe.top, dp(18) + safe.right, dp(48) + safe.bottom)
            insets
        }
        root.post { root.requestApplyInsets() }
        return root
    }

    internal fun render() {
        val snapshot = runtime.titan.snapshot()
        rootLayout.removeAllViews()
        rootLayout.addView(VgtUiComponents.screenHeader(this, getString(R.string.titan_title), getString(R.string.titan_subtitle)))
        gap(14)
        rootLayout.addView(statusCard(snapshot))
        gap(12)
        rootLayout.addView(commandDeck(snapshot))
        gap(12)
        rootLayout.addView(shizukuBridgeCard())

        if (snapshot.titanLightActive) {
            gap(14)
            rootLayout.addView(titanLightProtectionCard(snapshot))
            gap(14)
            rootLayout.addView(capabilityCard(snapshot))
            gap(14)
            rootLayout.addView(provisioningCard())
            appendEnterprisePolicy(snapshot)
            gap(14)
            rootLayout.addView(quarantineCard(snapshot))
            return
        }
        if (!snapshot.titanActive) {
            gap(14)
            rootLayout.addView(provisioningCard())
            gap(14)
            rootLayout.addView(capabilityCard(snapshot))
            appendEnterprisePolicy(snapshot)
            gap(14)
            rootLayout.addView(quarantineCard(snapshot))
            return
        }

        gap(14)
        rootLayout.addView(capabilityCard(snapshot))
        gap(14)
        rootLayout.addView(networkEnforcementCard(snapshot))
        gap(14)
        rootLayout.addView(hardwareHardeningCard(snapshot))
        gap(14)
        rootLayout.addView(credentialCard(snapshot))
        gap(14)
        rootLayout.addView(trustAnchorsCard(snapshot))
        appendEnterprisePolicy(snapshot)
        gap(14)
        rootLayout.addView(quarantineCard(snapshot))
    }

    @Deprecated("Platform callback retained intentionally because this module has zero AndroidX dependencies.")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_VPN_DISCLOSURE) {
            if (resultCode == RESULT_OK) toggleAlwaysOn(false)
            return
        }
        if (requestCode != REQUEST_CA_CERTIFICATE || resultCode != RESULT_OK) return
        val uri = data?.data ?: return
        val bytes = readCertificateUri(uri)
        if (bytes == null) {
            toast(R.string.titan_ca_invalid)
            return
        }
        val info = runtime.titan.inspectCaCertificate(bytes)
        if (info == null) {
            toast(R.string.titan_ca_invalid)
            return
        }
        confirmCaInstall(bytes, info)
    }

    internal fun toggleAlwaysOn(currentlyEnabled: Boolean) {
        if (!currentlyEnabled) {
            if (!runtime.vpnDisclosure.isAccepted()) {
                startActivityForResult(Intent(this, VpnDisclosureActivity::class.java), REQUEST_VPN_DISCLOSURE)
                return
            }
            val ready = runtime.evidenceHealth.ok && runtime.integritySnapshot.get().ok && NativeGaiaNet.available && runtime.threatIndex.get().count > 0
            if (!ready) {
                toast(R.string.titan_always_on_not_ready)
                return
            }
            if (!runtime.state.canMutateProtectionConfiguration()) {
                toast(R.string.titan_always_on_not_ready)
                return
            }
            try {
                runtime.state.setProtectionMode(ProtectionMode.FULL_FLOW_BETA)
            } catch (_: IllegalArgumentException) {
                toast(R.string.titan_always_on_not_ready)
                return
            }
        }
        runTitanAction(
            policy = "always-on-vpn",
            onSuccessUi = {
                if (!currentlyEnabled) {
                    try { startForegroundService(Intent(this, GeDefenseVpnService::class.java).setAction(GeDefenseVpnService.ACTION_START)) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("titan-activity", error) }
                }
            },
        ) { runtime.titan.setAlwaysOnVpnLockdown(!currentlyEnabled) }
    }

    internal fun runTitanAction(
        policy: String,
        onSuccessUi: (() -> Unit)? = null,
        onResult: ((TitanActionResult) -> Unit)? = null,
        action: () -> TitanActionResult,
    ) {
        val accepted = runtime.executeBackground("titan-action") {
            val result = try {
                action()
            } catch (_: RuntimeException) {
                TitanActionResult(false, "PLATFORM_OPERATION_FAILED", "platform_unavailable")
            }
            runCatching {
                if (result.ok) runtime.xdr.recordTitanPolicyChange(policy, result.code, result.detail)
                else runtime.xdr.recordTitanPolicyFailure(policy, result.code, result.detail)
            }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                onResult?.invoke(result)
                if (result.ok) {
                    onSuccessUi?.invoke()
                    toast(R.string.titan_action_ok)
                } else {
                    Toast.makeText(this, getString(R.string.titan_action_failed_detail, result.code, result.detail), Toast.LENGTH_LONG).show()
                }
                runtime.notifyStateChanged()
                render()
            }
        }
        if (!accepted) toast(R.string.titan_action_failed)
    }

    companion object {
        internal const val REQUEST_CA_CERTIFICATE = 0x5443
        internal const val REQUEST_VPN_DISCLOSURE = 0x5444
    }
}
