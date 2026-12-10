package de.visiongaia.gedefense.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.Random
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * JVM tests for the bounded ZIP bugreport/AndroidQF path.
 *
 * No Android runtime is required: the parser works on plain byte arrays and its ZIP reader uses only
 * `java.util.zip` types available on the JVM. The storage scanner's `ZipFile` extraction is a thin
 * I/O adapter around [OfflineForensicsParser.parseZipEntries] and is not instantiated here.
 */
class OfflineForensicsZipTest {

    private val bugreport = """
        == dumpstate: 2026-01-02 03:04:05
        ------ dumpsys package (package) ------
        DUMP OF SERVICE package:
        Packages:
          Package [com.example.zipspy] (aa11):
            versionName=1.2.3
            installerPackageName=com.evil.installer
            requested permissions:
              android.permission.BIND_ACCESSIBILITY_SERVICE
              android.permission.SYSTEM_ALERT_WINDOW
    """.trimIndent()

    private val dumpsys = """
        Packages:
          Package [com.example.plainzip] (bb22):
            versionName=7.0
            installerPackageName=com.android.vending
            requested permissions:
              android.permission.SEND_SMS
    """.trimIndent()

    private val packagesJson =
        """[{"name":"com.example.stalker","installer":"com.whatsapp","system":false,"permissions":["android.permission.CAMERA"]}]"""

    private fun zipOf(vararg entries: Pair<String, ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { stream ->
            for ((name, bytes) in entries) {
                stream.putNextEntry(ZipEntry(name))
                stream.write(bytes)
                stream.closeEntry()
            }
        }
        return out.toByteArray()
    }

    private fun bugreportFor(packageName: String): ByteArray =
        "DUMP OF SERVICE package:\n  Package [$packageName] (hash):\n    versionName=1.0\n".toByteArray()

    @Test
    fun detectsAndMergesZipBugreportEntries() {
        val archive = zipOf(
            "bugreport-2026-01-02.txt" to bugreport.toByteArray(),
            "androidqf/dumpsys_package.txt" to dumpsys.toByteArray(),
            "packages.json" to packagesJson.toByteArray(),
            "readme.txt" to "ignored analysis notes".toByteArray(),
        )

        assertTrue(OfflineForensicsParser.isZipContainer(archive))
        assertEquals(OfflineForensicsParser.Format.BUGREPORT_ZIP, OfflineForensicsParser.detectFormat(archive))
        val report = OfflineForensicsParser.parse(archive)

        assertEquals(OfflineForensicsParser.Format.BUGREPORT_ZIP, report.format)
        assertFalse(report.inputTruncated)
        assertEquals(
            listOf("com.example.zipspy", "com.example.plainzip", "com.example.stalker"),
            report.packages.map { it.packageName },
        )
        val spy = report.packages.first { it.packageName == "com.example.zipspy" }
        assertEquals(OfflineForensicsParser.InstallerOrigin.THIRD_PARTY, spy.installerOrigin)
        assertEquals(
            listOf(
                OfflineForensicsParser.CriticalPermission.ACCESSIBILITY,
                OfflineForensicsParser.CriticalPermission.OVERLAY,
            ),
            spy.criticalPermissions,
        )
        val plain = report.packages.first { it.packageName == "com.example.plainzip" }
        assertEquals(OfflineForensicsParser.InstallerOrigin.STORE, plain.installerOrigin)
        val json = report.packages.first { it.packageName == "com.example.stalker" }
        assertEquals(OfflineForensicsParser.InstallerOrigin.THIRD_PARTY, json.installerOrigin)
        assertEquals(false, json.systemPackage)
    }

    @Test
    fun capsZipTextEntriesAtEight() {
        val archive = zipOf(
            *Array(10) { index -> "bugreport-$index.txt" to bugreportFor("com.example.entry$index") },
        )
        val report = OfflineForensicsParser.parse(archive)

        assertEquals(OfflineForensicsParser.Format.BUGREPORT_ZIP, report.format)
        assertEquals(OfflineForensicsParser.MAX_ZIP_TEXT_ENTRIES, report.packages.size)
        assertTrue(report.inputTruncated)
    }

    @Test
    fun capsUncompressedBudgetAtFourMebibytes() {
        val builder = StringBuilder(OfflineForensicsParser.MAX_TEXT_BYTES + 1_048_576)
        builder.append("DUMP OF SERVICE package:\n")
        val random = Random(42L)
        val alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
        while (builder.length < OfflineForensicsParser.MAX_TEXT_BYTES + 1_048_576) {
            builder.append(alphabet[random.nextInt(alphabet.length)])
        }
        val archive = zipOf("bugreport-budget.txt" to builder.toString().toByteArray())

        val report = OfflineForensicsParser.parse(archive)

        assertEquals(OfflineForensicsParser.Format.BUGREPORT_ZIP, report.format)
        assertTrue(report.inputTruncated)
        assertTrue(report.packages.isEmpty())
    }

    @Test
    fun refusesToInflateHighRatioBombEntry() {
        val bomb = "DUMP OF SERVICE package:\n" + "A".repeat(OfflineForensicsParser.MAX_TEXT_BYTES * 2)
        val archive = zipOf("bugreport-bomb.txt" to bomb.toByteArray())

        val report = OfflineForensicsParser.parse(archive)

        // The declared expansion ratio is far above the policy, so the entry is never inflated and
        // the container reports incompleteness instead of a parsed document.
        assertEquals(OfflineForensicsParser.Format.UNKNOWN, report.format)
        assertTrue(report.inputTruncated)
    }

    @Test
    fun nestedArchivePayloadIsNeverDescended() {
        val inner = zipOf("bugreport-inner.txt" to bugreport.toByteArray())
        val archive = zipOf("bugreport-nested.txt" to inner)

        val report = OfflineForensicsParser.parse(archive)

        assertEquals(OfflineForensicsParser.Format.UNKNOWN, report.format)
        assertTrue(report.inputTruncated)
    }

    @Test
    fun plainTextParsingIsUnchangedByZipSupport() {
        val bytes = bugreport.toByteArray()

        assertEquals(OfflineForensicsParser.Format.BUGREPORT, OfflineForensicsParser.detectFormat(bytes))
        val report = OfflineForensicsParser.parse(bytes)
        assertEquals(OfflineForensicsParser.Format.BUGREPORT, report.format)
        assertFalse(report.inputTruncated)
        assertEquals(1, report.packages.size)
        assertEquals(OfflineForensicsParser.parseText(bugreport), report)
        assertFalse(OfflineForensicsParser.isZipContainer(bytes))
    }

    @Test
    fun entryNameGateAcceptsOnlyBoundedTextDumps() {
        assertTrue(OfflineForensicsParser.isForensicsEntryName("bugreport-2026-01-02.txt"))
        assertTrue(OfflineForensicsParser.isForensicsEntryName("androidqf/bugreport-demo.txt"))
        assertTrue(OfflineForensicsParser.isForensicsEntryName("dumpsys_package.txt"))
        assertTrue(OfflineForensicsParser.isForensicsEntryName("packages.json"))
        assertFalse(OfflineForensicsParser.isForensicsEntryName("readme.txt"))
        assertFalse(OfflineForensicsParser.isForensicsEntryName("bugreport.zip"))
        assertFalse(OfflineForensicsParser.isForensicsEntryName("dumpsys.txt.bak"))
        assertFalse(OfflineForensicsParser.isForensicsEntryName("packages.json.bak"))
    }

    @Test
    fun zipMagicDetectionMatchesSpecifiedSignature() {
        assertTrue(OfflineForensicsParser.isZipContainer(byteArrayOf(0x50, 0x4b, 3, 4)))
        assertFalse(OfflineForensicsParser.isZipContainer(byteArrayOf(0x50, 0x4b, 5, 6)))
        assertFalse(OfflineForensicsParser.isZipContainer("PK".toByteArray()))
        assertEquals(OfflineForensicsParser.Format.UNKNOWN, OfflineForensicsParser.detectFormat("hello".toByteArray()))
    }
}
