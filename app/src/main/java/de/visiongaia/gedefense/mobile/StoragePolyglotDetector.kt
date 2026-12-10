package de.visiongaia.gedefense.mobile

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.zip.ZipInputStream
import kotlin.math.min

/**
 * Bounded polyglot/trailer inspection. Pure byte analysis, no file-system or package-manager access.
 * All limits are hard caps; a caller never gets to raise them at runtime.
 */
object StoragePolyglotDetector {
    data class PolyglotFinding(val code: String, val detail: String)

    data class ArchiveBudget(
        val maxDepth: Int = 8,
        val maxEntries: Int = 256,
        val maxUncompressedBytes: Long = 64L * 1024 * 1024,
        val maxCompressionRatio: Int = 1_000,
    ) {
        init {
            require(maxDepth in 1..8)
            require(maxEntries in 1..4_096)
            require(maxUncompressedBytes in 1..256L * 1024 * 1024)
            require(maxCompressionRatio in 10..10_000)
        }
    }

    fun scan(bytes: ByteArray, kind: String, budget: ArchiveBudget = ArchiveBudget()): List<PolyglotFinding> {
        if (bytes.isEmpty()) return emptyList()
        val findings = LinkedHashSet<PolyglotFinding>()
        val normalized = kind.lowercase()
        when (normalized) {
            "jpg", "jpeg" -> scanJpeg(bytes, findings)
            "png" -> scanPng(bytes, findings)
            "webp" -> scanWebp(bytes, findings)
            "tif", "tiff", "dng" -> scanTiff(bytes, findings)
            "zip", "apk" -> scanArchive(bytes, 0, budget, findings)
            else -> scanEmbeddedAt(bytes, 0, findings)
        }
        return findings.toList()
    }

    private fun scanJpeg(bytes: ByteArray, findings: MutableSet<PolyglotFinding>) {
        val eoi = lastIndexOf(bytes, byteArrayOf(0xFF.toByte(), 0xD9.toByte()))
        if (eoi < 0) {
            findings += PolyglotFinding("image_missing_eoi", "jpeg")
            return
        }
        scanTrailer(bytes, eoi + 2, "jpeg", findings)
    }

    private fun scanPng(bytes: ByteArray, findings: MutableSet<PolyglotFinding>) {
        val iend = lastIndexOf(
            bytes,
            byteArrayOf(0x49, 0x45, 0x4E, 0x44, 0xAE.toByte(), 0x42, 0x60, 0x82.toByte()),
        )
        if (iend < 0) {
            findings += PolyglotFinding("image_missing_iend", "png")
            return
        }
        scanTrailer(bytes, iend + 8, "png", findings)
    }

    private fun scanWebp(bytes: ByteArray, findings: MutableSet<PolyglotFinding>) {
        if (bytes.size < 12 || !matches(bytes, 0, "RIFF") || !matches(bytes, 8, "WEBP")) {
            findings += PolyglotFinding("image_invalid_riff", "webp")
            return
        }
        val declared = readLe32(bytes, 4) + 8L
        if (declared < 12L || declared > Int.MAX_VALUE) {
            findings += PolyglotFinding("image_invalid_riff", "webp")
            return
        }
        if (bytes.size > declared) scanTrailer(bytes, declared.toInt(), "webp", findings)
    }

    private fun scanTiff(bytes: ByteArray, findings: MutableSet<PolyglotFinding>) {
        // TIFF/DNG payloads can carry appended data after the first IFD; scan the tail as well as
        // embedded executable signatures. This is intentionally conservative.
        val tailStart = maxOf(16, bytes.size - MAX_TRAILER_BYTES)
        scanEmbeddedAt(bytes, 8, findings)
        if (tailStart < bytes.size) scanTrailer(bytes, tailStart, "tiff", findings, requireMarker = false)
    }

    private fun scanTrailer(
        bytes: ByteArray,
        start: Int,
        kind: String,
        findings: MutableSet<PolyglotFinding>,
        requireMarker: Boolean = true,
    ) {
        val safeStart = start.coerceIn(0, bytes.size)
        val length = bytes.size - safeStart
        if (length < MIN_TRAILER_BYTES) return
        val trailer = bytes.copyOfRange(safeStart, bytes.size)
        scanEmbeddedAt(trailer, 0, findings, kind)
        if (entropy(trailer) >= HIGH_ENTROPY_THRESHOLD && length >= MIN_HIGH_ENTROPY_BYTES) {
            findings += PolyglotFinding("trailer_high_entropy", "$kind:$length")
        } else if (requireMarker && !hasKnownMarker(trailer)) {
            findings += PolyglotFinding("trailer_appended_data", "$kind:$length")
        }
    }

    private fun scanEmbeddedAt(
        bytes: ByteArray,
        start: Int,
        findings: MutableSet<PolyglotFinding>,
        kind: String = "file",
    ) {
        val from = start.coerceIn(0, bytes.size)
        if (from >= bytes.size) return
        if (indexOf(bytes, ELF, from) >= 0) findings += PolyglotFinding("embedded_elf", kind)
        if (indexOf(bytes, DEX, from) >= 0) findings += PolyglotFinding("embedded_dex", kind)
        if (indexOf(bytes, ZIP_LOCAL, from) >= 0 || indexOf(bytes, ZIP_EMPTY, from) >= 0) {
            findings += PolyglotFinding("embedded_zip", kind)
        }
    }

    private fun scanArchive(
        bytes: ByteArray,
        depth: Int,
        budget: ArchiveBudget,
        findings: MutableSet<PolyglotFinding>,
    ) {
        if (depth >= budget.maxDepth) {
            findings += PolyglotFinding("archive_depth_limit", depth.toString())
            return
        }
        var entries = 0
        var total = 0L
        try {
            ZipInputStream(ByteArrayInputStream(bytes)).use { zip ->
                while (true) {
                    val entry = zip.nextEntry ?: break
                    entries++
                    if (entries > budget.maxEntries) {
                        findings += PolyglotFinding("archive_entry_limit", entries.toString())
                        return
                    }
                    if (entry.isDirectory) continue
                    val declared = entry.size
                    if (declared > 0 && bytes.size > 0 && declared / bytes.size > budget.maxCompressionRatio) {
                        findings += PolyglotFinding("archive_ratio_bomb", "$declared")
                    }
                    val entryBytes = readBounded(zip, budget.maxUncompressedBytes - total)
                    total += entryBytes.size
                    if (total >= budget.maxUncompressedBytes) {
                        findings += PolyglotFinding("archive_uncompressed_budget", total.toString())
                        return
                    }
                    if (entryBytes.size >= 4 && entryBytes[0] == 0x50.toByte() && entryBytes[1] == 0x4B.toByte()) {
                        if (depth + 1 < budget.maxDepth) {
                            scanArchive(entryBytes, depth + 1, budget, findings)
                        } else {
                            findings += PolyglotFinding("archive_depth_limit", (depth + 1).toString())
                        }
                    }
                }
            }
        } catch (_: Exception) {
            findings += PolyglotFinding("archive_unreadable", "depth=$depth")
        }
    }

    private fun readBounded(zip: ZipInputStream, remaining: Long): ByteArray {
        val cap = min(remaining.coerceAtLeast(0L), MAX_ENTRY_BYTES.toLong()).toInt()
        if (cap <= 0) return ByteArray(0)
        val out = ByteArrayOutputStream(min(cap, 8192))
        val buffer = ByteArray(8192)
        var total = 0
        while (total < cap) {
            val read = zip.read(buffer, 0, min(buffer.size, cap - total))
            if (read <= 0) break
            out.write(buffer, 0, read)
            total += read
        }
        return out.toByteArray()
    }

    private fun entropy(data: ByteArray): Double {
        if (data.isEmpty()) return 0.0
        val frequencies = IntArray(256)
        for (byte in data) frequencies[byte.toInt() and 0xFF]++
        var value = 0.0
        for (count in frequencies) {
            if (count == 0) continue
            val p = count.toDouble() / data.size
            value -= p * kotlin.math.ln(p) / kotlin.math.ln(2.0)
        }
        return value
    }

    private fun hasKnownMarker(data: ByteArray): Boolean =
        indexOf(data, JPEG_SOI, 0) >= 0 || indexOf(data, PNG_IEND, 0) >= 0

    private fun indexOf(haystack: ByteArray, needle: ByteArray, start: Int): Int {
        if (needle.isEmpty() || start < 0 || start > haystack.size - needle.size) return -1
        outer@ for (i in start..haystack.size - needle.size) {
            for (j in needle.indices) if (haystack[i + j] != needle[j]) continue@outer
            return i
        }
        return -1
    }

    private fun lastIndexOf(haystack: ByteArray, needle: ByteArray): Int {
        var index = -1
        var from = 0
        while (true) {
            val found = indexOf(haystack, needle, from)
            if (found < 0) return index
            index = found
            from = found + 1
        }
    }

    private fun matches(bytes: ByteArray, offset: Int, text: String): Boolean {
        if (offset < 0 || offset + text.length > bytes.size) return false
        for (i in text.indices) if (bytes[offset + i] != text[i].code.toByte()) return false
        return true
    }

    private fun readLe32(bytes: ByteArray, offset: Int): Long =
        (bytes[offset].toLong() and 0xff) or
            ((bytes[offset + 1].toLong() and 0xff) shl 8) or
            ((bytes[offset + 2].toLong() and 0xff) shl 16) or
            ((bytes[offset + 3].toLong() and 0xff) shl 24)

    private val ELF = byteArrayOf(0x7F, 0x45, 0x4C, 0x46)
    private val DEX = byteArrayOf(0x64, 0x65, 0x78, 0x0A)
    private val ZIP_LOCAL = byteArrayOf(0x50, 0x4B, 0x03, 0x04)
    private val ZIP_EMPTY = byteArrayOf(0x50, 0x4B, 0x05, 0x06)
    private val JPEG_SOI = byteArrayOf(0xFF.toByte(), 0xD8.toByte())
    private val PNG_IEND = byteArrayOf(0x49, 0x45, 0x4E, 0x44)
    private const val MIN_TRAILER_BYTES = 16
    private const val MAX_TRAILER_BYTES = 512 * 1024
    private const val MIN_HIGH_ENTROPY_BYTES = 512
    private const val HIGH_ENTROPY_THRESHOLD = 7.2
    private const val MAX_ENTRY_BYTES = 8 * 1024 * 1024
}
