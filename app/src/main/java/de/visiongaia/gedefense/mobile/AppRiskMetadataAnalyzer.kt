package de.visiongaia.gedefense.mobile

import android.Manifest
import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import java.io.File
import java.security.MessageDigest

internal class AppRiskMetadataAnalyzer(context: Context) {
    private val appContext = context.applicationContext
    private val pm = appContext.packageManager
    private val appOps = appContext.getSystemService(AppOpsManager::class.java)
    private val dpm = appContext.getSystemService(DevicePolicyManager::class.java)

    fun metadataFindings(pkg: PackageInfo, app: ApplicationInfo): ArrayList<AppRiskFinding> {
        val findings = ArrayList<AppRiskFinding>()
        val requested = pkg.requestedPermissions?.toSet().orEmpty()
        val debuggable = app.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0
        val hasInternet = Manifest.permission.INTERNET in requested
        val hasBoot = Manifest.permission.RECEIVE_BOOT_COMPLETED in requested
        val canInstall = Manifest.permission.REQUEST_INSTALL_PACKAGES in requested
        val overlayDeclared = "android.permission.SYSTEM_ALERT_WINDOW" in requested
        val smsDeclared = requested.any { it in AppRiskLimits.SMS_PERMISSIONS }
        val smsGranted = AppRiskLimits.SMS_PERMISSIONS.any { permissionGranted(pkg.packageName, it) }
        val callLogDeclared = requested.any { it in AppRiskLimits.CALL_LOG_PERMISSIONS }
        val callLogGranted = AppRiskLimits.CALL_LOG_PERMISSIONS.any { permissionGranted(pkg.packageName, it) }
        val requestedSensors = AppRiskLimits.SENSITIVE_PERMISSIONS.count { it in requested }
        val grantedSensors = AppRiskLimits.SENSITIVE_PERMISSIONS.count { permissionGranted(pkg.packageName, it) }
        val accessibilityDeclared = pkg.services?.any { it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE" } == true
        val accessibilityActive = accessibilityDeclared && accessibilityEnabled(pkg.packageName)
        val deviceAdminDeclared = pkg.receivers?.any { it.permission == "android.permission.BIND_DEVICE_ADMIN" } == true
        val deviceAdminActive = deviceAdminDeclared && deviceAdminActive(pkg.packageName)
        val overlayActive = overlayDeclared && overlayAllowed(pkg.packageName, app.uid)

        if (debuggable) findings += AppRiskFinding("debuggable_release", 12)
        if (canInstall && hasInternet) findings += AppRiskFinding("package_install_capability_network", 8)
        if (canInstall && hasBoot) findings += AppRiskFinding("boot_persistent_installer", 6)
        if (overlayActive && hasInternet) findings += AppRiskFinding("overlay_active_network", 14)
        else if (overlayDeclared && hasInternet) findings += AppRiskFinding("overlay_declared_network", 3)
        if (smsGranted && hasInternet) findings += AppRiskFinding("sms_granted_network", 12)
        else if (smsDeclared && hasInternet) findings += AppRiskFinding("sms_declared_network", 4)
        if (callLogGranted && hasInternet) findings += AppRiskFinding("calllog_granted_network", 10)
        else if (callLogDeclared && hasInternet) findings += AppRiskFinding("calllog_declared_network", 3)
        if (accessibilityActive && hasInternet) findings += AppRiskFinding("accessibility_active_network", 26)
        else if (accessibilityDeclared && hasInternet) findings += AppRiskFinding("accessibility_capability_network", 7)
        if (deviceAdminActive) findings += AppRiskFinding("device_admin_active", 14)
        else if (deviceAdminDeclared) findings += AppRiskFinding("device_admin_capability", 4)
        if (grantedSensors >= 3 && hasBoot && hasInternet) findings += AppRiskFinding("persistent_granted_sensor_bundle", 10)
        else if (requestedSensors >= 3 && hasBoot && hasInternet) findings += AppRiskFinding("persistent_declared_sensor_bundle", 3)
        return findings
    }

    fun permissionGranted(packageName: String, permission: String): Boolean =
        runCatching { pm.checkPermission(permission, packageName) == PackageManager.PERMISSION_GRANTED }.getOrDefault(false)

    fun accessibilityEnabled(packageName: String): Boolean = try {
        val enabled = Settings.Secure.getString(appContext.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES).orEmpty()
        enabled.split(':').any { component -> component.substringBefore('/').equals(packageName, ignoreCase = false) }
    } catch (_: RuntimeException) { false }

    fun deviceAdminActive(packageName: String): Boolean = try {
        dpm.activeAdmins.orEmpty().any { it.packageName == packageName }
    } catch (_: RuntimeException) { false }

    fun overlayAllowed(packageName: String, uid: Int): Boolean = try {
        val mode = appOps.checkOpNoThrow(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, uid, packageName)
        mode == AppOpsManager.MODE_ALLOWED
    } catch (_: RuntimeException) { false }

    fun packageInfoLight(packageName: String): PackageInfo = if (Build.VERSION.SDK_INT >= 33) {
        pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0L))
    } else {
        @Suppress("DEPRECATION")
        pm.getPackageInfo(packageName, 0)
    }

    fun installedPackagesLight(): List<PackageInfo> = if (Build.VERSION.SDK_INT >= 33) {
        pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0L))
    } else {
        @Suppress("DEPRECATION")
        pm.getInstalledPackages(0)
    }

    fun detailedPackageInfo(packageName: String): PackageInfo? {
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS
        return try {
            if (Build.VERSION.SDK_INT >= 33) pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(flags.toLong()))
            else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, flags)
            }
        } catch (_: PackageManager.NameNotFoundException) {
            null
        } catch (_: RuntimeException) {
            null
        }
    }

    fun installSource(packageName: String): String? = try {
        if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(packageName).installingPackageName
        else {
            @Suppress("DEPRECATION")
            pm.getInstallerPackageName(packageName)
        }
    } catch (_: RuntimeException) { null }

    fun signerDigest(pkg: PackageInfo): String? {
        val signers = pkg.signingInfo?.apkContentsSigners ?: return null
        if (signers.isEmpty()) return null
        val digests = signers.map { signature -> appRiskHex(MessageDigest.getInstance("SHA-256").digest(signature.toByteArray())) }.sorted()
        val aggregate = MessageDigest.getInstance("SHA-256")
        digests.forEach { aggregate.update(it.toByteArray(Charsets.US_ASCII)); aggregate.update(0) }
        return appRiskHex(aggregate.digest())
    }

    fun applicationLabel(app: ApplicationInfo, fallback: String): String = try {
        pm.getApplicationLabel(app).toString().take(120)
    } catch (_: RuntimeException) {
        fallback.take(120)
    }

    fun packageApks(app: ApplicationInfo): List<File> = buildList {
        app.sourceDir?.let { add(File(it)) }
        app.splitSourceDirs?.forEach { add(File(it)) }
    }.distinctBy { it.absolutePath }.sortedBy { it.absolutePath }

    fun inspectable(apks: List<File>): Boolean {
        val combinedBytes = combinedLength(apks)
        return apks.isNotEmpty() && apks.size <= AppRiskLimits.MAX_APK_PARTS && apks.all { it.isFile && it.canRead() } && combinedBytes in 1..AppRiskLimits.MAX_APK_BYTES
    }

    fun combinedLength(files: List<File>): Long {
        var total = 0L
        for (file in files) {
            val length = file.length().coerceAtLeast(0L)
            if (Long.MAX_VALUE - total < length) return Long.MAX_VALUE
            total += length
        }
        return total
    }

    fun packageFingerprint(pkg: PackageInfo, apks: List<File>): String {
        val digest = MessageDigest.getInstance("SHA-256")
        updateFingerprint(digest, pkg.packageName)
        updateFingerprint(digest, pkg.longVersionCode.toString())
        updateFingerprint(digest, pkg.firstInstallTime.toString())
        updateFingerprint(digest, pkg.lastUpdateTime.toString())
        for (apk in apks) {
            updateFingerprint(digest, apk.absolutePath)
            updateFingerprint(digest, apk.length().coerceAtLeast(0L).toString())
            updateFingerprint(digest, apk.lastModified().coerceAtLeast(0L).toString())
        }
        return appRiskHex(digest.digest())
    }

    fun updateFingerprint(digest: MessageDigest, value: String) {
        val bytes = value.toByteArray(Charsets.UTF_8)
        digest.update((bytes.size ushr 24).toByte())
        digest.update((bytes.size ushr 16).toByte())
        digest.update((bytes.size ushr 8).toByte())
        digest.update(bytes.size.toByte())
        digest.update(bytes)
    }
}
