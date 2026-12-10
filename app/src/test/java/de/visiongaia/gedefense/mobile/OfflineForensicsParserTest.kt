package de.visiongaia.gedefense.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OfflineForensicsParserTest {
    private val bugreport = """
        == dumpstate: 2026-01-02 03:04:05
        ------ dumpsys package (package) ------
        DUMP OF SERVICE package:
        Packages:
          Package [com.android.chrome] (1a2b3c):
            userId=10001
            versionCode=12345 minSdk=29 targetSdk=34
            versionName=120.0.6099.230
            installerPackageName=com.android.vending
            requested permissions:
              android.permission.INTERNET
              android.permission.CAMERA
            install permissions:
              android.permission.INTERNET: granted=true
            User 0:
              runtime permissions:
                android.permission.CAMERA: granted=true
          Package [com.example.spy] (d4e5f6):
            versionName=1.1
            installerPackageName=com.evil.installer
            requested permissions:
              android.permission.BIND_ACCESSIBILITY_SERVICE
              android.permission.SYSTEM_ALERT_WINDOW
              android.permission.READ_SMS
              android.permission.INTERNET
            install permissions:
              android.permission.SYSTEM_ALERT_WINDOW: granted=true
    """.trimIndent()

    private val packagesJson = """
        [
          {
            "user_id": 0,
            "name": "com.example.stalker",
            "installer": "com.whatsapp",
            "uid": 10123,
            "disabled": false,
            "system": false,
            "third_party": true,
            "files": [
              {"path": "/data/app/com.example.stalker/base.apk", "sha256": "${"AB".repeat(32)}"}
            ],
            "permissions": [
              "android.permission.CAMERA",
              "android.permission.RECORD_AUDIO",
              "android.permission.ACCESS_FINE_LOCATION",
              "android.permission.INTERNET"
            ]
          },
          {
            "user_id": 0,
            "name": "com.android.vending",
            "installer": "com.android.vending",
            "system": true,
            "files": []
          },
          {
            "user_id": 0,
            "name": "com.example.updated",
            "installer": "com.android.packageinstaller",
            "version_name": "2.3.4",
            "system": false
          }
        ]
    """.trimIndent()

    @Test
    fun parsesBugreportPackageBlocks() {
        val report = OfflineForensicsParser.parseText(bugreport)
        assertEquals(OfflineForensicsParser.Format.BUGREPORT, report.format)
        assertEquals(2, report.packages.size)
        assertFalse(report.truncated)

        val chrome = report.packages.first { it.packageName == "com.android.chrome" }
        assertEquals("120.0.6099.230", chrome.versionName)
        assertEquals("com.android.vending", chrome.installer)
        assertEquals(OfflineForensicsParser.InstallerOrigin.STORE, chrome.installerOrigin)
        assertNull(chrome.systemPackage)
        assertEquals(listOf(OfflineForensicsParser.CriticalPermission.CAMERA), chrome.criticalPermissions)
        assertEquals(listOf("android.permission.CAMERA"), chrome.criticalPermissionNames)

        val spy = report.packages.first { it.packageName == "com.example.spy" }
        assertEquals("1.1", spy.versionName)
        assertEquals(OfflineForensicsParser.InstallerOrigin.THIRD_PARTY, spy.installerOrigin)
        assertEquals(
            listOf(
                OfflineForensicsParser.CriticalPermission.SMS,
                OfflineForensicsParser.CriticalPermission.ACCESSIBILITY,
                OfflineForensicsParser.CriticalPermission.OVERLAY,
            ),
            spy.criticalPermissions,
        )
    }

    @Test
    fun parsesPlainDumpsysAndDetectsFormat() {
        val dumpsys = """
            Packages:
              Package [com.example.plain] (aa11):
                versionName=7.0
                installerPackageName=com.android.vending
                requested permissions:
                  android.permission.SEND_SMS
        """.trimIndent()
        assertEquals(OfflineForensicsParser.Format.DUMPSYS_PACKAGE, OfflineForensicsParser.detectFormat(dumpsys))
        val report = OfflineForensicsParser.parseText(dumpsys)
        assertEquals(OfflineForensicsParser.Format.DUMPSYS_PACKAGE, report.format)
        val record = report.packages.single()
        assertEquals("7.0", record.versionName)
        assertEquals(listOf("android.permission.SEND_SMS"), record.criticalPermissionNames)
    }

    @Test
    fun parsesAndroidQfPackagesJson() {
        val report = OfflineForensicsParser.parseText(packagesJson)
        assertEquals(OfflineForensicsParser.Format.PACKAGES_JSON, report.format)
        assertEquals(3, report.packages.size)

        val stalker = report.packages.first { it.packageName == "com.example.stalker" }
        assertEquals(OfflineForensicsParser.InstallerOrigin.THIRD_PARTY, stalker.installerOrigin)
        assertEquals(false, stalker.systemPackage)
        assertNull(stalker.versionName)
        assertEquals(
            listOf(
                OfflineForensicsParser.CriticalPermission.CAMERA,
                OfflineForensicsParser.CriticalPermission.MICROPHONE,
                OfflineForensicsParser.CriticalPermission.LOCATION,
            ),
            stalker.criticalPermissions,
        )

        val play = report.packages.first { it.packageName == "com.android.vending" }
        assertEquals(OfflineForensicsParser.InstallerOrigin.STORE, play.installerOrigin)
        assertEquals(true, play.systemPackage)

        val updated = report.packages.first { it.packageName == "com.example.updated" }
        assertEquals(OfflineForensicsParser.InstallerOrigin.SYSTEM_INSTALLER, updated.installerOrigin)
        assertEquals("2.3.4", updated.versionName)
        assertTrue(updated.criticalPermissions.isEmpty())
    }

    @Test
    fun enforcesPackageLimit() {
        val text = buildString {
            append("DUMP OF SERVICE package:\n")
            repeat(OfflineForensicsParser.MAX_PACKAGES + 40) {
                append("  Package [com.example.p$it] (hash):\n    versionName=1.0\n")
            }
        }
        val report = OfflineForensicsParser.parseText(text)
        assertEquals(OfflineForensicsParser.MAX_PACKAGES, report.packages.size)
        assertTrue(report.packageLimitReached)
        assertTrue(report.truncated)
    }

    @Test
    fun enforcesPermissionLimitWithoutHidingCriticalGrant() {
        val text = buildString {
            append("DUMP OF SERVICE package:\n")
            append("  Package [com.example.many] (hash):\n    requested permissions:\n")
            repeat(OfflineForensicsParser.MAX_PERMISSIONS_PER_PACKAGE + 5) {
                append("      android.permission.CUSTOM_$it\n")
            }
            append("      android.permission.BIND_ACCESSIBILITY_SERVICE\n")
        }
        val report = OfflineForensicsParser.parseText(text)
        assertTrue(report.permissionLimitReached)
        val record = report.packages.single()
        assertEquals(
            listOf(OfflineForensicsParser.CriticalPermission.ACCESSIBILITY),
            record.criticalPermissions,
        )
    }

    @Test
    fun truncatesOversizedInput() {
        val header = "DUMP OF SERVICE package:\n"
        val bytes = (header + "x".repeat(OfflineForensicsParser.MAX_TEXT_BYTES + 8)).toByteArray()
        val report = OfflineForensicsParser.parse(bytes)
        assertTrue(report.inputTruncated)
        assertEquals(OfflineForensicsParser.Format.BUGREPORT, report.format)
    }

    @Test
    fun rejectsUnknownTextAndInvalidPackages() {
        val unknown = OfflineForensicsParser.parseText("hello world\njust some text\n")
        assertEquals(OfflineForensicsParser.Format.UNKNOWN, unknown.format)
        assertTrue(unknown.packages.isEmpty())
        assertFalse(unknown.truncated)

        val invalid = OfflineForensicsParser.parseText(
            "DUMP OF SERVICE package:\n  Package [not a package] (hash):\n    versionName=1.0\n",
        )
        assertTrue(invalid.packages.isEmpty())

        val invalidJson = OfflineForensicsParser.parseText("[{\"name\":\"not a package\",\"installer\":\"com.x.y\"}]")
        assertTrue(invalidJson.packages.isEmpty())
    }

    @Test
    fun classifiesInstallerOrigins() {
        assertEquals(OfflineForensicsParser.InstallerOrigin.STORE, OfflineForensicsParser.classifyInstaller("com.android.vending"))
        assertEquals(OfflineForensicsParser.InstallerOrigin.STORE, OfflineForensicsParser.classifyInstaller("org.fdroid.fdroid"))
        assertEquals(
            OfflineForensicsParser.InstallerOrigin.SYSTEM_INSTALLER,
            OfflineForensicsParser.classifyInstaller("com.android.packageinstaller"),
        )
        assertEquals(OfflineForensicsParser.InstallerOrigin.THIRD_PARTY, OfflineForensicsParser.classifyInstaller("com.whatsapp"))
        assertEquals(OfflineForensicsParser.InstallerOrigin.UNKNOWN, OfflineForensicsParser.classifyInstaller(null))
        assertEquals(OfflineForensicsParser.InstallerOrigin.UNKNOWN, OfflineForensicsParser.classifyInstaller("null"))
        assertEquals(OfflineForensicsParser.InstallerOrigin.UNKNOWN, OfflineForensicsParser.classifyInstaller("../evil"))
    }
}
