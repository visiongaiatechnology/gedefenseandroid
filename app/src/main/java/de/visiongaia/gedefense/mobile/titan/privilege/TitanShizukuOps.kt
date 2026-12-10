package de.visiongaia.gedefense.mobile.titan.privilege

import android.content.Context
import android.content.pm.ApplicationInfo
import de.visiongaia.gedefense.mobile.TitanActionResult
import de.visiongaia.gedefense.mobile.core.SbcFamily
import de.visiongaia.gedefense.mobile.core.SbcFusionEngine
import de.visiongaia.gedefense.mobile.core.SbcSignal

data class ShizukuSpywareAuditResult(
    val ok: Boolean,
    val capabilityLevel: String,
    val accessibilityPackages: Int,
    val clipboardPackages: Int,
    val micPackages: Int,
    val overlayPackages: Int,
    val sbcSignalsEmitted: Int,
    val privateDnsSummary: String,
    val diagnosticCode: String = "",
)

/**
 * Level-2 Shizuku enforcement and OS telemetry bridge.
 *
 * Allows non-Device-Owner devices with an authorized Shizuku bridge to apply real containment
 * (force-stop, suspend/disable, AppOps spyware sensor locks, Doze self-protection, Private DNS)
 * and feed real OS-level accessibility/credential surface signals into [SbcFusionEngine].
 */
class TitanShizukuOps(context: Context) {
    private val appContext = context.applicationContext
    private val shell = TitanShell(appContext)

    fun hasBinder(): Boolean = shell.hasBinder()

    fun isAuthorized(): Boolean = shell.isAuthorized()

    fun capabilityLevel(): String = shell.capabilityLevel()

    fun quarantinePackage(packageName: String, quarantine: Boolean): TitanActionResult {
        if (packageName == appContext.packageName || !PACKAGE_PATTERN.matches(packageName)) {
            return TitanActionResult(false, "PROTECTED_PACKAGE")
        }
        if (quarantine && isProtectedSystemPackage(packageName)) {
            return TitanActionResult(false, "SYSTEM_PACKAGE_NOT_SUSPENDED")
        }
        if (!shell.isAuthorized()) {
            return TitanActionResult(false, "SHIZUKU_NOT_AUTHORIZED")
        }

        if (quarantine) {
            shell.execute("am", listOf("force-stop", packageName))
            var appOpsLocked = 0
            for (op in SPYWARE_APP_OPS) {
                if (shell.execute("cmd", listOf("appops", "set", packageName, op, "deny")).ok) {
                    appOpsLocked++
                }
            }
            val suspended = shell.execute("pm", listOf("suspend", "--user", "0", packageName))
            if (suspended.ok) {
                return TitanActionResult(true, "SHIZUKU_PACKAGE_SUSPENDED", "appops=$appOpsLocked", changed = true)
            }
            val disabled = shell.execute("pm", listOf("disable-user", "--user", "0", packageName))
            if (disabled.ok) {
                return TitanActionResult(true, "SHIZUKU_PACKAGE_DISABLED", "appops=$appOpsLocked", changed = true)
            }
            return TitanActionResult(false, "SHIZUKU_CONTAINMENT_FAILED", disabled.output.ifBlank { suspended.output }.take(96))
        }

        val unsuspended = shell.execute("pm", listOf("unsuspend", "--user", "0", packageName))
        val enabled = shell.execute("pm", listOf("enable", packageName))
        for (op in SPYWARE_APP_OPS) {
            shell.execute("cmd", listOf("appops", "set", packageName, op, "default"))
        }
        return if (unsuspended.ok || enabled.ok) {
            TitanActionResult(true, "SHIZUKU_PACKAGE_RELEASED", changed = true)
        } else {
            TitanActionResult(false, "SHIZUKU_RELEASE_FAILED", enabled.output.take(96))
        }
    }

    fun uninstallUserPackage(packageName: String): TitanActionResult {
        if (packageName == appContext.packageName || !PACKAGE_PATTERN.matches(packageName)) {
            return TitanActionResult(false, "PROTECTED_PACKAGE")
        }
        if (isProtectedSystemPackage(packageName)) {
            return TitanActionResult(false, "SYSTEM_PACKAGE_NOT_REMOVED")
        }
        if (!shell.isAuthorized()) {
            return TitanActionResult(false, "SHIZUKU_NOT_AUTHORIZED")
        }
        shell.execute("am", listOf("force-stop", packageName))
        val res = shell.execute("pm", listOf("uninstall", "-k", "--user", "0", packageName))
        return if (res.ok) {
            TitanActionResult(true, "SHIZUKU_UNINSTALLED", packageName, changed = true)
        } else {
            TitanActionResult(false, "SHIZUKU_UNINSTALL_FAILED", res.output.take(96))
        }
    }

    fun setPrivateDnsHost(host: String): TitanActionResult {
        val safeHost = host.trim().lowercase()
        if (safeHost.length !in 3..253 || !PRIVATE_DNS_HOST.matches(safeHost)) {
            return TitanActionResult(false, "INVALID_PRIVATE_DNS_HOST")
        }
        if (!shell.isAuthorized()) {
            return TitanActionResult(false, "SHIZUKU_NOT_AUTHORIZED")
        }
        val mode = shell.execute("settings", listOf("put", "global", "private_dns_mode", "hostname"))
        val spec = shell.execute("settings", listOf("put", "global", "private_dns_specifier", safeHost))
        return if (mode.ok && spec.ok) {
            TitanActionResult(true, "SHIZUKU_PRIVATE_DNS_SET", "host=$safeHost", changed = true)
        } else {
            TitanActionResult(false, "SHIZUKU_PRIVATE_DNS_FAILED", spec.output.ifBlank { mode.output }.take(96))
        }
    }

    fun applyOsHardening(privateDnsHost: String? = null): TitanActionResult {
        if (!shell.isAuthorized()) {
            return TitanActionResult(false, "SHIZUKU_NOT_AUTHORIZED")
        }
        var applied = 0
        if (shell.execute("settings", listOf("put", "secure", "package_verifier_enable", "1")).ok) applied++
        if (shell.execute("settings", listOf("put", "global", "verifier_verify_adb_installs", "1")).ok) applied++
        if (shell.execute("dumpsys", listOf("deviceidle", "whitelist", "+${appContext.packageName}")).ok) applied++
        if (shell.execute("cmd", listOf("appops", "set", appContext.packageName, "RUN_ANY_IN_BACKGROUND", "allow")).ok) applied++
        if (!privateDnsHost.isNullOrBlank()) {
            val dnsRes = setPrivateDnsHost(privateDnsHost)
            if (dnsRes.ok) applied++
        }
        return if (applied > 0) {
            TitanActionResult(true, "SHIZUKU_OS_HARDENED", "controls=$applied", changed = true)
        } else {
            TitanActionResult(false, "SHIZUKU_OS_HARDEN_FAILED")
        }
    }

    fun runSpywareSurfaceAudit(
        sbcFusion: SbcFusionEngine?,
        nowMillis: Long = System.currentTimeMillis(),
    ): ShizukuSpywareAuditResult {
        val ensure = if (!shell.isAuthorized()) shell.requestPermission() else TitanShizukuClient.PermissionState.GRANTED
        if (ensure != TitanShizukuClient.PermissionState.GRANTED) {
            return ShizukuSpywareAuditResult(
                ok = false,
                capabilityLevel = shell.capabilityLevel(),
                accessibilityPackages = 0,
                clipboardPackages = 0,
                micPackages = 0,
                overlayPackages = 0,
                sbcSignalsEmitted = 0,
                privateDnsSummary = "unknown",
                diagnosticCode = "shizuku_permission_${ensure.name.lowercase()}",
            )
        }

        val accRes = shell.execute("settings", listOf("get", "secure", "enabled_accessibility_services"))
        val clipRes = shell.execute("cmd", listOf("appops", "query-op", "READ_CLIPBOARD", "allow"))
        val micRes = shell.execute("cmd", listOf("appops", "query-op", "RECORD_AUDIO", "allow"))
        val overlayRes = shell.execute("cmd", listOf("appops", "query-op", "SYSTEM_ALERT_WINDOW", "allow"))
        val dnsModeRes = shell.execute("settings", listOf("get", "global", "private_dns_mode"))
        val dnsSpecRes = shell.execute("settings", listOf("get", "global", "private_dns_specifier"))

        val accPkgs = parseAccessibilityPackages(accRes.output)
        val clipPkgs = parseQueryOpPackages(clipRes.output)
        val micPkgs = parseQueryOpPackages(micRes.output)
        val overlayPkgs = parseQueryOpPackages(overlayRes.output)

        var signals = 0
        if (sbcFusion != null) {
            for (pkg in accPkgs) {
                if (pkg != appContext.packageName && !isProtectedSystemPackage(pkg)) {
                    sbcFusion.ingest(
                        SbcSignal(
                            family = SbcFamily.PERSIST,
                            entity = pkg,
                            confidence = 72,
                            atMillis = nowMillis,
                            detail = "shizuku:accessibility_service",
                        ),
                    )
                    signals++
                }
            }
            for (pkg in (clipPkgs + micPkgs).distinct()) {
                if (pkg != appContext.packageName && !isProtectedSystemPackage(pkg)) {
                    sbcFusion.ingest(
                        SbcSignal(
                            family = SbcFamily.CRED,
                            entity = pkg,
                            confidence = 58,
                            atMillis = nowMillis,
                            detail = "shizuku:sensitive_appop",
                        ),
                    )
                    signals++
                }
            }
        }

        val dnsMode = dnsModeRes.output.trim().ifEmpty { "unset" }
        val dnsSpec = dnsSpecRes.output.trim().takeIf { it.isNotEmpty() && it != "null" }
        val dnsSummary = if (dnsSpec != null) "$dnsMode ($dnsSpec)" else dnsMode

        val anyOk = accRes.ok || clipRes.ok || micRes.ok || overlayRes.ok
        return ShizukuSpywareAuditResult(
            ok = anyOk,
            capabilityLevel = shell.capabilityLevel(),
            accessibilityPackages = accPkgs.size,
            clipboardPackages = clipPkgs.size,
            micPackages = micPkgs.size,
            overlayPackages = overlayPkgs.size,
            sbcSignalsEmitted = signals,
            privateDnsSummary = dnsSummary,
            diagnosticCode = if (anyOk) "" else clipRes.output.ifBlank { "shizuku_audit_failed" },
        )
    }

    private fun isProtectedSystemPackage(packageName: String): Boolean = try {
        val info = appContext.packageManager.getApplicationInfo(packageName, 0)
        (info.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
    } catch (_: Exception) {
        true
    }

    companion object {
        private val PACKAGE_PATTERN = Regex("[A-Za-z0-9_]+(?:\\.[A-Za-z0-9_]+)+")
        private val PRIVATE_DNS_HOST = Regex("[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
        private val SPYWARE_APP_OPS = listOf(
            "CAMERA",
            "RECORD_AUDIO",
            "FINE_LOCATION",
            "COARSE_LOCATION",
            "READ_CLIPBOARD",
            "SYSTEM_ALERT_WINDOW",
            "RUN_IN_BACKGROUND",
            "RUN_ANY_IN_BACKGROUND",
        )

        fun parseAccessibilityPackages(raw: String): List<String> {
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed == "null") return emptyList()
            val out = LinkedHashSet<String>()
            trimmed.split(':').forEach { entry ->
                val pkg = entry.substringBefore('/').trim()
                if (PACKAGE_PATTERN.matches(pkg)) out += pkg
            }
            return out.toList()
        }

        fun parseQueryOpPackages(raw: String): List<String> {
            if (raw.isBlank()) return emptyList()
            val out = LinkedHashSet<String>()
            raw.lineSequence().forEach { line ->
                val trimmed = line.trim()
                if (trimmed.isEmpty()) return@forEach
                val pkg = trimmed.substringAfter("Package ", trimmed).substringBefore(':').trim()
                if (PACKAGE_PATTERN.matches(pkg)) out += pkg
            }
            return out.toList()
        }
    }
}
