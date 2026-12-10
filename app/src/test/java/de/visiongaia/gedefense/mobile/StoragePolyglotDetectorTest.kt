package de.visiongaia.gedefense.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class StoragePolyglotDetectorTest {
    @Test
    fun detectsElfTrailerAfterJpeg() {
        val jpeg = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 1, 2, 3, 0xFF.toByte(), 0xD9.toByte()) +
            ByteArray(64) { 'A'.code.toByte() } +
            byteArrayOf(0x7F, 0x45, 0x4C, 0x46)
        val findings = StoragePolyglotDetector.scan(jpeg, "jpg")
        assertTrue(findings.any { it.code == "embedded_elf" })
    }

    @Test
    fun detectsZipTrailerAfterPng() {
        val png = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47) +
            byteArrayOf(0x49, 0x45, 0x4E, 0x44, 0xAE.toByte(), 0x42, 0x60, 0x82.toByte()) +
            ByteArray(32) { 1 } +
            byteArrayOf(0x50, 0x4B, 0x03, 0x04)
        val findings = StoragePolyglotDetector.scan(png, "png")
        assertTrue(findings.any { it.code == "embedded_zip" })
    }

    @Test
    fun cleanJpegHasNoPolyglotFinding() {
        val jpeg = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 1, 2, 3, 0xFF.toByte(), 0xD9.toByte())
        assertTrue(StoragePolyglotDetector.scan(jpeg, "jpg").isEmpty())
    }

    @Test
    fun detectsWebpAppendedTrailer() {
        val webp = ByteArrayOutputStream().apply {
            write("RIFF".toByteArray())
            write(byteArrayOf(4, 0, 0, 0))
            write("WEBP".toByteArray())
            write(ByteArray(8) { 7 })
            write(ByteArray(64) { 9 })
        }.toByteArray()
        val findings = StoragePolyglotDetector.scan(webp, "webp")
        assertTrue(findings.any { it.code == "trailer_appended_data" || it.code == "trailer_high_entropy" })
    }

    @Test
    fun enforcesArchiveUncompressedBudget() {
        val zip = zipOf("bomb.bin", ByteArray(1024 * 1024))
        val findings = StoragePolyglotDetector.scan(
            zip,
            "zip",
            StoragePolyglotDetector.ArchiveBudget(maxUncompressedBytes = 1024),
        )
        assertTrue(findings.any { it.code == "archive_uncompressed_budget" })
    }

    @Test
    fun acceptsSmallArchive() {
        val zip = zipOf("safe.txt", "hello".toByteArray())
        assertEquals(emptyList<StoragePolyglotDetector.PolyglotFinding>(), StoragePolyglotDetector.scan(zip, "zip"))
    }

    private fun zipOf(name: String, payload: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            zip.putNextEntry(ZipEntry(name))
            zip.write(payload)
            zip.closeEntry()
        }
        return out.toByteArray()
    }
}
