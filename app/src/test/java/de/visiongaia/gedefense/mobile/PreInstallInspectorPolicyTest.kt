package de.visiongaia.gedefense.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PreInstallInspectorPolicyTest {
    private val signerA = "a".repeat(64)
    private val signerB = "b".repeat(64)

    private fun facts(
        packageName: String = "com.example.app",
        candidateSigners: List<String> = listOf(signerA),
        installedSigners: List<String> = emptyList(),
        installedPackageName: String? = null,
        installerPackage: String? = "com.android.vending",
        declaredPermissions: Set<String> = setOf("android.permission.INTERNET"),
        debuggable: Boolean = false,
        targetSdk: Int = 34,
    ) = PreInstallFacts(
        packageName = packageName,
        candidateSigners = candidateSigners,
        installedSigners = installedSigners,
        installedPackageName = installedPackageName,
        installerPackage = installerPackage,
        declaredPermissions = declaredPermissions,
        debuggable = debuggable,
        targetSdk = targetSdk,
    )

    private fun codes(inspection: PreInstallInspectorPolicy.Inspection): List<String> =
        inspection.findings.map { it.code }

    @Test
    fun detectsSignerChangeOnInstalledPackage() {
        val inspection = PreInstallInspectorPolicy.inspect(
            facts(installedPackageName = "com.example.app", installedSigners = listOf(signerB)),
        )
        assertTrue(inspection.requiresReview)
        assertEquals("apk_signer_changed", codes(inspection).first())
        assertEquals(PreInstallSeverity.CRITICAL, inspection.highestSeverity)
        assertTrue(codes(inspection).contains("apk_package_name_collision"))
    }

    @Test
    fun detectsDangerousAccessibilityOverlayCombination() {
        val inspection = PreInstallInspectorPolicy.inspect(
            facts(
                declaredPermissions = setOf(
                    "android.permission.BIND_ACCESSIBILITY_SERVICE",
                    "android.permission.SYSTEM_ALERT_WINDOW",
                    "android.permission.READ_SMS",
                    "android.permission.BIND_DEVICE_ADMIN",
                ),
            ),
        )
        assertTrue(codes(inspection).contains("apk_accessibility_overlay"))
        assertTrue(codes(inspection).contains("apk_accessibility_sms"))
        assertTrue(codes(inspection).contains("apk_device_admin_ui_control"))
        assertEquals(PreInstallSeverity.CRITICAL, inspection.highestSeverity)
        assertEquals(
            listOf("apk_accessibility_overlay", "apk_accessibility_sms", "apk_device_admin_ui_control"),
            codes(inspection),
        )
    }

    @Test
    fun cleanStoreInstallProducesNoFindings() {
        val inspection = PreInstallInspectorPolicy.inspect(facts())
        assertTrue(inspection.findings.isEmpty())
        assertNull(inspection.highestSeverity)
        assertFalse(inspection.requiresReview)
    }

    @Test
    fun flagsUnknownInstallerDebuggableAndOldTarget() {
        val inspection = PreInstallInspectorPolicy.inspect(
            facts(installerPackage = null, debuggable = true, targetSdk = 28),
        )
        assertEquals(
            listOf("apk_debuggable", "apk_installer_unknown", "apk_target_sdk_old"),
            codes(inspection),
        )
        assertTrue(inspection.findings.all { it.severity == PreInstallSeverity.HIGH })
    }

    @Test
    fun flagsThirdPartyInstallerAndMissingSigner() {
        val thirdParty = PreInstallInspectorPolicy.inspect(facts(installerPackage = "com.whatsapp"))
        assertTrue(codes(thirdParty).contains("apk_installer_third_party"))

        val noSigner = PreInstallInspectorPolicy.inspect(facts(candidateSigners = listOf("not-a-sha256")))
        assertEquals("apk_signer_missing", codes(noSigner).first())
        assertEquals(PreInstallSeverity.CRITICAL, noSigner.highestSeverity)
    }

    @Test
    fun flagsCaseVariantPackageCollision() {
        val inspection = PreInstallInspectorPolicy.inspect(
            facts(packageName = "com.example.app", installedPackageName = "com.example.App"),
        )
        assertTrue(codes(inspection).contains("apk_package_name_case_collision"))
        assertFalse(codes(inspection).contains("apk_package_name_collision"))
    }

    @Test
    fun findingsAreOrderedBySeverityThenCode() {
        val inspection = PreInstallInspectorPolicy.inspect(
            facts(
                installedPackageName = "com.example.app",
                installedSigners = listOf(signerB),
                declaredPermissions = setOf("android.permission.SYSTEM_ALERT_WINDOW", "android.permission.REQUEST_INSTALL_PACKAGES"),
                debuggable = true,
            ),
        )
        val severities = inspection.findings.map { it.severity.ordinal }
        assertEquals(severities.sortedDescending(), severities)
        val critical = inspection.findings.filter { it.severity == PreInstallSeverity.CRITICAL }.map { it.code }
        assertEquals(listOf("apk_signer_changed"), critical)
    }
}
