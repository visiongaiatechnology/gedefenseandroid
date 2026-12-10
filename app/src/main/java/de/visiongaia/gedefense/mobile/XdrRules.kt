package de.visiongaia.gedefense.mobile

/** Shared XDR rule constants; values are unchanged from the original engine companion. */
internal val SENSITIVE_PERMISSIONS = setOf(
    android.Manifest.permission.RECORD_AUDIO,
    android.Manifest.permission.CAMERA,
    android.Manifest.permission.ACCESS_FINE_LOCATION,
    android.Manifest.permission.READ_CONTACTS,
    android.Manifest.permission.WRITE_CONTACTS,
    android.Manifest.permission.READ_CALL_LOG,
    android.Manifest.permission.WRITE_CALL_LOG,
    android.Manifest.permission.READ_SMS,
    android.Manifest.permission.RECEIVE_SMS,
    android.Manifest.permission.SEND_SMS,
    android.Manifest.permission.REQUEST_INSTALL_PACKAGES,
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
)

internal val HIGH_RISK_CAPABILITIES = setOf("ACCESSIBILITY_SERVICE", "DEVICE_ADMIN", "PACKAGE_INSTALLER", "OVERLAY")

internal val HIGH_RISK_LAN_PORTS = setOf(23, 3389, 5555, 5900)

internal val HIGH_RISK_DNS_SD_SERVICES = setOf(
    "_adb-tls-connect._tcp.local", "_adb-tls-pairing._tcp.local", "_telnet._tcp.local",
    "_rdp._tcp.local", "_rfb._tcp.local", "_smb._tcp.local", "_afpovertcp._tcp.local", "_ssh._tcp.local",
)
