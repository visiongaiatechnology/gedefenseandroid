package de.visiongaia.gedefense.mobile

/** Ordered severity for pre-install review findings. Higher ordinal means more severe. */
enum class PreInstallSeverity { INFO, REVIEW, HIGH, CRITICAL }

/**
 * Facts about a candidate APK and, when available, the installed package it would touch.
 *
 * The caller collects these facts from `PackageManager`/APK parsing outside this policy. The policy
 * itself performs no device, file system or package manager access.
 */
data class PreInstallFacts(
    val packageName: String,
    val candidateSigners: List<String>,
    val installedSigners: List<String>,
    val installedPackageName: String?,
    val installerPackage: String?,
    val declaredPermissions: Set<String>,
    val debuggable: Boolean,
    val targetSdk: Int,
)

/**
 * Pure pre-install APK policy.
 *
 * The policy turns facts into an ordered list of findings with severity and reason. It never
 * installs, blocks, deletes or otherwise acts: a caller decides what to do with the review result.
 * Findings are ordered by severity (CRITICAL first) and then by code so the output is deterministic.
 */
object PreInstallInspectorPolicy {

    data class Finding(val code: String, val severity: PreInstallSeverity, val reason: String)

    data class Inspection(val findings: List<Finding>) {
        val highestSeverity: PreInstallSeverity? get() = findings.firstOrNull()?.severity
        val requiresReview: Boolean get() = findings.any { it.severity != PreInstallSeverity.INFO }
    }

    /** Android 10 is the oldest target this policy treats as current enough for review-free installs. */
    const val MIN_TARGET_SDK = 29

    private const val SHA256_CHARS = 64
    private val HEX = "0123456789abcdef".toCharArray()

    private val CAMERA = setOf("android.permission.CAMERA")
    private val MICROPHONE = setOf("android.permission.RECORD_AUDIO")
    private val LOCATION = setOf(
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
    )
    private val SMS = setOf(
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
    )
    private val ACCESSIBILITY = setOf("android.permission.BIND_ACCESSIBILITY_SERVICE")
    private val OVERLAY = setOf("android.permission.SYSTEM_ALERT_WINDOW")
    private val INSTALL_PACKAGES = setOf(
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.INSTALL_PACKAGES",
    )
    private val DEVICE_ADMIN = setOf("android.permission.BIND_DEVICE_ADMIN")
    private val INTERNET = setOf("android.permission.INTERNET")

    fun inspect(facts: PreInstallFacts): Inspection {
        val findings = ArrayList<Finding>(12)
        val permissions = facts.declaredPermissions
        val signers = normalizeSigners(facts.candidateSigners)
        val installedSigners = normalizeSigners(facts.installedSigners)
        val installedName = facts.installedPackageName
        val nameValid = isPackageName(facts.packageName)

        if (!nameValid) {
            findings += Finding(
                "apk_package_name_invalid",
                PreInstallSeverity.HIGH,
                "declared package name is not a valid Android package name",
            )
        }
        if (installedName != null && nameValid && installedName != facts.packageName &&
            installedName.equals(facts.packageName, ignoreCase = true)
        ) {
            findings += Finding(
                "apk_package_name_case_collision",
                PreInstallSeverity.HIGH,
                "package name differs from installed ${trimForReason(installedName)} only by letter case",
            )
        }
        if (installedName != null && installedName == facts.packageName) {
            findings += Finding(
                "apk_package_name_collision",
                PreInstallSeverity.REVIEW,
                "package name already installed; install would follow the replacement/update path",
            )
        }

        if (signers.isEmpty()) {
            findings += Finding(
                "apk_signer_missing",
                PreInstallSeverity.CRITICAL,
                "no usable SHA-256 APK signer certificate was supplied",
            )
        }
        if (installedName != null && signers.isNotEmpty() && installedSigners.isNotEmpty() &&
            signers.none { it in installedSigners }
        ) {
            findings += Finding(
                "apk_signer_changed",
                PreInstallSeverity.CRITICAL,
                "APK signer differs from the installed package signer",
            )
        }
        if (installedName == facts.packageName && installedSigners.isEmpty()) {
            findings += Finding(
                "apk_signer_baseline_missing",
                PreInstallSeverity.REVIEW,
                "installed signer baseline is unavailable; signer continuity cannot be verified",
            )
        }

        val installer = facts.installerPackage?.trim()
        when {
            installer.isNullOrEmpty() -> findings += Finding(
                "apk_installer_unknown",
                PreInstallSeverity.HIGH,
                "install session has no known installer package",
            )
            else -> when (OfflineForensicsParser.classifyInstaller(installer)) {
                OfflineForensicsParser.InstallerOrigin.THIRD_PARTY -> findings += Finding(
                    "apk_installer_third_party",
                    PreInstallSeverity.HIGH,
                    "installer ${trimForReason(installer)} is an arbitrary third-party application",
                )
                OfflineForensicsParser.InstallerOrigin.SYSTEM_INSTALLER -> findings += Finding(
                    "apk_installer_sideload",
                    PreInstallSeverity.REVIEW,
                    "APK is delivered through the system installer/adb flow",
                )
                OfflineForensicsParser.InstallerOrigin.STORE -> Unit
                OfflineForensicsParser.InstallerOrigin.UNKNOWN -> findings += Finding(
                    "apk_installer_unknown",
                    PreInstallSeverity.HIGH,
                    "installer package could not be classified",
                )
            }
        }

        if (permissions.containsAll(ACCESSIBILITY) && permissions.containsAll(OVERLAY)) {
            findings += Finding(
                "apk_accessibility_overlay",
                PreInstallSeverity.CRITICAL,
                "accessibility service combined with overlay window control",
            )
        }
        if (permissions.containsAll(ACCESSIBILITY) && permissions.any { it in SMS }) {
            findings += Finding(
                "apk_accessibility_sms",
                PreInstallSeverity.CRITICAL,
                "accessibility service combined with SMS access",
            )
        }
        if (permissions.containsAll(DEVICE_ADMIN) &&
            (permissions.containsAll(ACCESSIBILITY) || permissions.containsAll(OVERLAY))
        ) {
            findings += Finding(
                "apk_device_admin_ui_control",
                PreInstallSeverity.CRITICAL,
                "device administrator combined with accessibility or overlay control",
            )
        }
        if (permissions.containsAll(ACCESSIBILITY) && permissions.any { it in INSTALL_PACKAGES }) {
            findings += Finding(
                "apk_accessibility_install",
                PreInstallSeverity.HIGH,
                "accessibility service combined with package installation",
            )
        }
        if (permissions.containsAll(OVERLAY) && permissions.any { it in INSTALL_PACKAGES }) {
            findings += Finding(
                "apk_overlay_install",
                PreInstallSeverity.HIGH,
                "overlay window control combined with package installation",
            )
        }
        if (permissions.any { it in SMS } && permissions.containsAll(INTERNET)) {
            findings += Finding(
                "apk_sms_network",
                PreInstallSeverity.REVIEW,
                "SMS access combined with network access",
            )
        }
        if (permissions.containsAll(CAMERA) && permissions.containsAll(MICROPHONE) &&
            permissions.any { it in LOCATION }
        ) {
            findings += Finding(
                "apk_surveillance_stack",
                PreInstallSeverity.REVIEW,
                "camera, microphone and location permissions declared together",
            )
        }

        if (facts.debuggable) {
            findings += Finding(
                "apk_debuggable",
                PreInstallSeverity.HIGH,
                "APK is flagged debuggable",
            )
        }
        if (facts.targetSdk <= 0) {
            findings += Finding(
                "apk_target_sdk_unknown",
                PreInstallSeverity.REVIEW,
                "targetSdkVersion is missing or unreadable",
            )
        } else if (facts.targetSdk < MIN_TARGET_SDK) {
            findings += Finding(
                "apk_target_sdk_old",
                PreInstallSeverity.HIGH,
                "targetSdk ${facts.targetSdk} is below the supported baseline $MIN_TARGET_SDK",
            )
        }

        findings.sortWith(compareByDescending<Finding> { it.severity.ordinal }.thenBy { it.code })
        return Inspection(findings.toList())
    }

    private fun normalizeSigners(values: List<String>): Set<String> {
        if (values.isEmpty()) return emptySet()
        val out = LinkedHashSet<String>(values.size)
        for (raw in values) {
            val normalized = normalizeSha256(raw) ?: continue
            out += normalized
        }
        return out
    }

    private fun normalizeSha256(raw: String?): String? {
        if (raw == null || raw.length != SHA256_CHARS) return null
        val out = CharArray(SHA256_CHARS)
        for (index in 0 until SHA256_CHARS) {
            val value = when (val c = raw[index]) {
                in '0'..'9' -> c - '0'
                in 'a'..'f' -> c - 'a' + 10
                in 'A'..'F' -> c - 'A' + 10
                else -> return null
            }
            out[index] = HEX[value]
        }
        return String(out)
    }

    private fun isPackageName(value: String): Boolean {
        if (value.length < 3 || value.length > 255) return false
        val first = value[0]
        if (!(first in 'a'..'z' || first in 'A'..'Z')) return false
        var labels = 0
        var labelLength = 0
        for (c in value) {
            if (c == '.') {
                if (labelLength == 0) return false
                labels++
                labelLength = 0
                continue
            }
            if (!(c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c == '_')) return false
            labelLength++
            if (labelLength > 64) return false
        }
        return labelLength > 0 && labels >= 1
    }

    private fun trimForReason(value: String): String = value.take(96)
}
