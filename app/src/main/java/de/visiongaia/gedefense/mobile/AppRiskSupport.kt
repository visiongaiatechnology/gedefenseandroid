package de.visiongaia.gedefense.mobile

import android.Manifest
import java.util.concurrent.TimeUnit

internal object AppRiskLimits {
    const val MAX_PACKAGES = 768
    const val MAX_RESULTS = 64
    const val MAX_FINDINGS = 12
    const val MAX_THREAT_MATCHES = 32
    const val MAX_APK_BYTES = 512L * 1024L * 1024L
    const val MAX_APK_PARTS = 32
    const val MAX_TOTAL_HASH_BYTES = 1024L * 1024L * 1024L
    const val MAX_TOTAL_STATIC_SCAN_BYTES = 512L * 1024L * 1024L
    const val MAX_ZIP_ENTRIES = 256
    const val MAX_ENUMERATED_ZIP_ENTRIES = 32_768
    const val MAX_ENTRY_BYTES = 64L * 1024L * 1024L
    const val MAX_DECOMPRESSED_SCAN_BYTES = 48L * 1024L * 1024L
    const val MAX_CACHED_INDICATORS_PER_PACKAGE = 1024
    const val MAX_PACKAGE_CACHE_AGE_MS = 7L * 24L * 60L * 60L * 1000L
    const val INSTALL_SCAN_HASH_BYTES = 192L * 1024L * 1024L
    const val INSTALL_SCAN_STATIC_BYTES = 96L * 1024L * 1024L
    const val HEURISTIC_ONLY_SCORE_CAP = 34
    const val APPROVED_CAPABILITY_SCORE_CAP = 12
    const val MIN_APP_WORKERS = 2
    const val MAX_APP_WORKERS = 4
    val PROGRESS_INTERVAL_NANOS = TimeUnit.MILLISECONDS.toNanos(80)
    val SMS_PERMISSIONS = setOf(Manifest.permission.READ_SMS, Manifest.permission.RECEIVE_SMS, Manifest.permission.SEND_SMS)
    val CALL_LOG_PERMISSIONS = setOf(Manifest.permission.READ_CALL_LOG, Manifest.permission.WRITE_CALL_LOG)
    val SENSITIVE_PERMISSIONS = listOf(Manifest.permission.RECORD_AUDIO, Manifest.permission.CAMERA, Manifest.permission.ACCESS_FINE_LOCATION)
    val CAPABILITY_FINDING_CODES = setOf(
        "package_install_capability_network",
        "boot_persistent_installer",
        "overlay_active_network",
        "overlay_declared_network",
        "sms_granted_network",
        "sms_declared_network",
        "calllog_granted_network",
        "calllog_declared_network",
        "accessibility_active_network",
        "accessibility_capability_network",
        "device_admin_active",
        "device_admin_capability",
        "persistent_granted_sensor_bundle",
        "persistent_declared_sensor_bundle",
    )
    val HEX = "0123456789abcdef".toCharArray()
    val PACKAGE_NAME_PATTERN = Regex("[A-Za-z0-9_]+(?:\\.[A-Za-z0-9_]+)+")
}

internal fun appRiskHex(bytes: ByteArray): String {
    val out = CharArray(bytes.size * 2)
    var cursor = 0
    for (byte in bytes) {
        val value = byte.toInt() and 0xff
        out[cursor++] = AppRiskLimits.HEX[value ushr 4]
        out[cursor++] = AppRiskLimits.HEX[value and 0x0f]
    }
    return String(out)
}

internal fun appRiskNanosToMillis(value: Long): Long = TimeUnit.NANOSECONDS.toMillis(value.coerceAtLeast(0L))

internal fun appRiskCancelledCheck(cancelled: () -> Boolean) {
    if (Thread.currentThread().isInterrupted || cancelled()) throw InterruptedException("app scan interrupted")
}
