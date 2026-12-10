package de.visiongaia.gedefense.mobile

import java.util.Locale

// STATUS: PLATIN
/**
 * Pure input and format gate for the pre-install APK inspector.
 *
 * This object is deliberately free of Android types so every boundary can be unit-tested on the
 * JVM. [PreInstallInspectorActivity] calls it before it touches ContentResolver, the bounded cache
 * copy or PackageManager: a rejected input never reaches framework parsing code.
 *
 * Boundaries covered here:
 * - content-URI allowlist (`content://` only, authority syntax, control characters, percent-decoded
 *   path-traversal gate over a bounded number of decode passes)
 * - MIME pre-filter (APK archive plus generic container labels only)
 * - declared/copied size ceiling (256 MiB) and APK magic/structural cross-check
 * - signer SHA-256 canonicalization/display formatting and display-name sanitization
 *
 * The signer canonical form (64 lowercase hex characters) is identical to the private normalizer in
 * [PreInstallInspectorPolicy] so policy facts and UI display share one representation.
 */
internal object PreInstallUriPolicy {

    /** Hard ceiling for the raw URI taken from the incoming Intent. */
    const val MAX_URI_CHARS = 2048

    /** Hard ceiling for the staged APK copy in app cache: 256 MiB. */
    const val MAX_APK_BYTES = 256L * 1024L * 1024L

    /** Fixed read chunk for the bounded cache copy. */
    const val COPY_CHUNK_BYTES = 64 * 1024

    /** Upper bound of archive entries listed for the APK structure gate. */
    const val MAX_ARCHIVE_ENTRIES = 50_000

    /** Upper bound of the declared ZIP central directory size (memory budget for ZipFile). */
    const val MAX_CENTRAL_DIRECTORY_BYTES = 16L * 1024L * 1024L

    /** Tail window that always covers a ZIP end-of-central-directory record plus max comment. */
    const val EOCD_TAIL_BYTES = 22 + 65_535

    /** Upper bound for a sanitized file display name. */
    const val MAX_DISPLAY_NAME_CHARS = 160

    /** Canonical Android package MIME type. */
    const val APK_MIME_TYPE = "application/vnd.android.package-archive"

    private const val MAX_AUTHORITY_CHARS = 255
    private const val MAX_PERCENT_DECODE_PASSES = 4
    private const val SHA256_HEX_CHARS = 64
    private const val HEX = "0123456789abcdef"

    /** Reasons a raw Intent URI can be rejected before any content is read. */
    enum class UriRejection {
        EMPTY,
        TOO_LONG,
        INVALID_CHARACTER,
        SCHEME_MISSING,
        SCHEME_FORBIDDEN,
        AUTHORITY_MISSING,
        AUTHORITY_INVALID,
        FRAGMENT_PRESENT,
        PATH_TRAVERSAL,
        MALFORMED_ESCAPE,
    }

    /** Result of the strict `content://` gate. */
    sealed class UriGate {
        data class Accepted(val raw: String, val authority: String) : UriGate()
        data class Rejected(val reason: UriRejection) : UriGate()
    }

    /** MIME pre-filter decision; only [UNKNOWN] still needs the structural cross-check. */
    enum class MimeGate { APK, GENERIC_CONTAINER, UNKNOWN, FORBIDDEN }

    /** Reasons a declared ZIP central directory is outside the inspection budget. */
    enum class ZipDirectoryRejection {
        MISSING_EOCD,
        UNSUPPORTED_ZIP64,
        MULTI_DISK,
        ENTRY_LIMIT,
        DIRECTORY_SIZE_LIMIT,
        OFFSET_INVALID,
        TRUNCATED,
    }

    /** Result of the bounded ZIP central-directory budget gate. */
    sealed class ZipDirectoryGate {
        data class Accepted(val entryCount: Int, val centralDirectoryBytes: Long) : ZipDirectoryGate()
        data class Rejected(val reason: ZipDirectoryRejection) : ZipDirectoryGate()
    }

    /**
     * Bounded ZIP end-of-central-directory budget gate.
     *
     * `java.util.zip.ZipFile` allocates from attacker-controlled EOCD values before any entry can be
     * counted. This gate reads only the fixed [EOCD_TAIL_BYTES] tail, locates the same EOCD record
     * the JDK scans for (signature backwards, comment length must match the file end), rejects
     * zip64/multi-disk/disproportionate declarations and bounds entries plus central-directory bytes
     * so the later [java.util.zip.ZipFile] parse operates on a bounded archive.
     */
    fun checkCentralDirectory(tail: ByteArray, fileSize: Long): ZipDirectoryGate {
        if (fileSize < EOCD_MIN_BYTES || tail.size < EOCD_MIN_BYTES || tail.size.toLong() > fileSize) {
            return ZipDirectoryGate.Rejected(ZipDirectoryRejection.TRUNCATED)
        }
        var recordStart = -1
        var index = tail.size - EOCD_MIN_BYTES
        while (index >= 0) {
            if (littleEndianInt(tail, index) == EOCD_SIGNATURE) {
                val commentLength = littleEndianShort(tail, index + 20)
                if (index + EOCD_MIN_BYTES + commentLength == tail.size) {
                    recordStart = index
                    break
                }
            }
            index--
        }
        if (recordStart < 0) return ZipDirectoryGate.Rejected(ZipDirectoryRejection.MISSING_EOCD)
        val diskNumber = littleEndianShort(tail, recordStart + 4)
        val centralDirectoryDisk = littleEndianShort(tail, recordStart + 6)
        val entriesOnDisk = littleEndianShort(tail, recordStart + 8)
        val totalEntries = littleEndianShort(tail, recordStart + 10)
        val centralDirectoryBytes = littleEndianUnsignedInt(tail, recordStart + 12)
        val centralDirectoryOffset = littleEndianUnsignedInt(tail, recordStart + 16)
        if (diskNumber != 0 || centralDirectoryDisk != 0 || entriesOnDisk != totalEntries) {
            return ZipDirectoryGate.Rejected(ZipDirectoryRejection.MULTI_DISK)
        }
        if (totalEntries == ZIP64_MARKER || centralDirectoryBytes == ZIP64_SIZE_MARKER) {
            return ZipDirectoryGate.Rejected(ZipDirectoryRejection.UNSUPPORTED_ZIP64)
        }
        if (totalEntries > MAX_ARCHIVE_ENTRIES) return ZipDirectoryGate.Rejected(ZipDirectoryRejection.ENTRY_LIMIT)
        if (centralDirectoryBytes > MAX_CENTRAL_DIRECTORY_BYTES) {
            return ZipDirectoryGate.Rejected(ZipDirectoryRejection.DIRECTORY_SIZE_LIMIT)
        }
        if (centralDirectoryOffset < 0L || centralDirectoryOffset + centralDirectoryBytes > fileSize) {
            return ZipDirectoryGate.Rejected(ZipDirectoryRejection.OFFSET_INVALID)
        }
        return ZipDirectoryGate.Accepted(totalEntries, centralDirectoryBytes)
    }

    /**
     * Validates a raw Intent URI string against the strict `content://` allowlist.
     *
     * `file://`, `http(s)://`, `content://`-lookalikes with other schemes and every URI carrying
     * control characters, fragments, invalid authority syntax or traversal sequences are rejected.
     */
    fun validateContentUri(raw: String?): UriGate {
        if (raw.isNullOrEmpty()) return UriGate.Rejected(UriRejection.EMPTY)
        if (raw.length > MAX_URI_CHARS) return UriGate.Rejected(UriRejection.TOO_LONG)
        for (index in raw.indices) {
            val character = raw[index]
            if (character <= ' ' || character == '\u007f') return UriGate.Rejected(UriRejection.INVALID_CHARACTER)
        }
        val schemeSeparator = raw.indexOf("://")
        if (schemeSeparator <= 0) return UriGate.Rejected(UriRejection.SCHEME_MISSING)
        // Strict lowercase "content": the platform resolver also compares the scheme verbatim.
        if (schemeSeparator != SCHEME_CONTENT.length || !raw.regionMatches(0, SCHEME_CONTENT, 0, SCHEME_CONTENT.length)) {
            return UriGate.Rejected(UriRejection.SCHEME_FORBIDDEN)
        }
        if (raw.indexOf('#') >= 0) return UriGate.Rejected(UriRejection.FRAGMENT_PRESENT)

        val authorityStart = schemeSeparator + 3
        var authorityEnd = authorityStart
        while (authorityEnd < raw.length) {
            val character = raw[authorityEnd]
            if (character == '/' || character == '?' || character == '#') break
            authorityEnd++
        }
        val authority = raw.substring(authorityStart, authorityEnd)
        if (authority.isEmpty()) return UriGate.Rejected(UriRejection.AUTHORITY_MISSING)
        if (!isValidAuthority(authority)) return UriGate.Rejected(UriRejection.AUTHORITY_INVALID)

        val pathEnd = run {
            val query = raw.indexOf('?', authorityEnd)
            if (query < 0) raw.length else query
        }
        val rawPath = raw.substring(authorityEnd, pathEnd)
        if (hasTraversalSegment(rawPath)) return UriGate.Rejected(UriRejection.PATH_TRAVERSAL)

        var decoded = rawPath
        var passes = 0
        while (true) {
            val next = percentDecode(decoded) ?: return UriGate.Rejected(UriRejection.MALFORMED_ESCAPE)
            if (next == decoded) break
            passes++
            if (passes > MAX_PERCENT_DECODE_PASSES) return UriGate.Rejected(UriRejection.PATH_TRAVERSAL)
            for (character in next) {
                if (character < ' ' || character == '\u007f') return UriGate.Rejected(UriRejection.INVALID_CHARACTER)
            }
            if (hasTraversalSegment(next)) return UriGate.Rejected(UriRejection.PATH_TRAVERSAL)
            decoded = next
        }
        return UriGate.Accepted(raw, authority)
    }

    /**
     * MIME allowlist for the candidate file.
     *
     * A null/blank type is treated as [MimeGate.UNKNOWN] and must pass the APK magic + ZIP layout
     * cross-check. Anything outside the archive/container allowlist is rejected outright.
     */
    fun mimeGate(type: String?): MimeGate {
        if (type.isNullOrBlank()) return MimeGate.UNKNOWN
        val base = type.substringBefore(';').trim().lowercase(Locale.ROOT)
        if (base.isEmpty()) return MimeGate.UNKNOWN
        return when (base) {
            APK_MIME_TYPE -> MimeGate.APK
            "application/octet-stream",
            "application/zip",
            "application/x-zip",
            "application/x-zip-compressed",
            -> MimeGate.GENERIC_CONTAINER
            else -> MimeGate.FORBIDDEN
        }
    }

    /**
     * Early declared-size gate.
     *
     * `null`, `0` and negative values are treated as "unknown" because providers may omit or zero
     * the SIZE column; the bounded copy still enforces the real ceiling. A declared size above
     * [MAX_APK_BYTES] is rejected before a single byte is read.
     */
    fun isDeclaredSizeAllowed(declaredBytes: Long?): Boolean = declaredBytes == null || declaredBytes <= MAX_APK_BYTES

    /** Enforced on every copied chunk so a lying SIZE column cannot bypass the 256 MiB ceiling. */
    fun isCopiedSizeAllowed(totalBytes: Long): Boolean = totalBytes in 1..MAX_APK_BYTES

    /** ZIP local-file-header magic `PK\x03\x04`; an APK always starts with a non-empty archive. */
    fun hasApkMagic(header: ByteArray): Boolean =
        header.size >= 4 &&
            header[0] == 0x50.toByte() && header[1] == 0x4B.toByte() &&
            header[2] == 0x03.toByte() && header[3] == 0x04.toByte()

    /**
     * Structural APK cross-check over the ZIP entry names.
     *
     * Requires exactly one root entry named `AndroidManifest.xml`; duplicate manifest entries are a
     * known ZIP ambiguity class and are rejected instead of being parsed. The entry budget comes
     * from [MAX_ARCHIVE_ENTRIES] so an oversized central directory is rejected as anomalous.
     */
    fun isApkArchiveLayout(entryNames: List<String>): Boolean {
        if (entryNames.isEmpty() || entryNames.size > MAX_ARCHIVE_ENTRIES) return false
        var manifests = 0
        for (name in entryNames) {
            if (name == APK_MANIFEST_ENTRY) manifests++
        }
        return manifests == 1
    }

    /**
     * Canonicalizes a SHA-256 hex fingerprint to the 64 lowercase characters used by
     * [PreInstallInspectorPolicy]. Returns null for any other length/character set.
     */
    fun normalizeSha256(raw: String?): String? {
        if (raw == null || raw.length != SHA256_HEX_CHARS) return null
        val out = CharArray(SHA256_HEX_CHARS)
        for (index in 0 until SHA256_HEX_CHARS) {
            val value = when (val character = raw[index]) {
                in '0'..'9' -> character - '0'
                in 'a'..'f' -> character - 'a' + 10
                in 'A'..'F' -> character - 'A' + 10
                else -> return null
            }
            out[index] = HEX[value]
        }
        return String(out)
    }

    /**
     * Human-readable signer fingerprint, e.g. `AB:CD:...` (uppercase, colon-grouped).
     * Returns null when the value is not a canonical SHA-256 fingerprint.
     */
    fun formatSha256Display(raw: String?): String? {
        val normalized = normalizeSha256(raw) ?: return null
        val builder = StringBuilder(95)
        for (index in normalized.indices) {
            if (index > 0 && index % 2 == 0) builder.append(':')
            builder.append(normalized[index].uppercaseChar())
        }
        return builder.toString()
    }

    /**
     * Sanitizes a provider-supplied display name for UI text.
     *
     * Path separators are removed by taking the last path segment, control and Unicode bidi-format
     * characters are stripped (filename spoofing), the result is length-capped and empty, `.` and
     * `..` names are rejected.
     */
    fun sanitizeDisplayName(raw: String?): String? {
        if (raw.isNullOrEmpty()) return null
        val base = raw.substringAfterLast('/').substringAfterLast('\\')
        val builder = StringBuilder(minOf(base.length, MAX_DISPLAY_NAME_CHARS))
        for (character in base) {
            if (builder.length >= MAX_DISPLAY_NAME_CHARS) break
            if (isUnsafeDisplayCharacter(character)) continue
            builder.append(character)
        }
        val cleaned = builder.toString().trim()
        if (cleaned.isEmpty() || cleaned == "." || cleaned == "..") return null
        return cleaned
    }

    private const val SCHEME_CONTENT = "content"
    private const val APK_MANIFEST_ENTRY = "AndroidManifest.xml"
    private const val EOCD_MIN_BYTES = 22
    private const val EOCD_SIGNATURE = 0x06054b50
    private const val ZIP64_MARKER = 0xffff
    private const val ZIP64_SIZE_MARKER = 0xffffffffL

    private fun littleEndianShort(bytes: ByteArray, offset: Int): Int =
        (bytes[offset].toInt() and 0xff) or ((bytes[offset + 1].toInt() and 0xff) shl 8)

    private fun littleEndianInt(bytes: ByteArray, offset: Int): Int =
        littleEndianShort(bytes, offset) or (littleEndianShort(bytes, offset + 2) shl 16)

    private fun littleEndianUnsignedInt(bytes: ByteArray, offset: Int): Long =
        littleEndianInt(bytes, offset).toLong() and 0xFFFFFFFFL

    private fun isUnsafeDisplayCharacter(character: Char): Boolean {
        if (character < ' ' || character == '\u007f') return true
        // Unicode bidi controls can visually reorder or spoof a file extension in the UI.
        return character in '\u200e'..'\u200f' ||
            character in '\u202a'..'\u202e' ||
            character in '\u2066'..'\u2069'
    }

    private fun isValidAuthority(authority: String): Boolean {
        if (authority.length > MAX_AUTHORITY_CHARS) return false
        for (character in authority) {
            val allowed = character in 'a'..'z' || character in 'A'..'Z' || character in '0'..'9' ||
                character == '.' || character == '_' || character == '-'
            if (!allowed) return false
        }
        return true
    }

    private fun hasTraversalSegment(path: String): Boolean {
        var segmentStart = 0
        for (index in 0..path.length) {
            val atEnd = index == path.length
            if (atEnd || path[index] == '/' || path[index] == '\\') {
                if (index - segmentStart == 2 && path[segmentStart] == '.' && path[segmentStart + 1] == '.') return true
                segmentStart = index + 1
            }
        }
        return false
    }

    /**
     * Byte-wise percent decoding used only for the ASCII safety gate (dots, slashes, controls).
     * Multi-byte UTF-8 sequences decode to placeholder characters; they are never displayed.
     */
    private fun percentDecode(value: String): String? {
        if (value.indexOf('%') < 0) return value
        val out = StringBuilder(value.length)
        var index = 0
        while (index < value.length) {
            val character = value[index]
            if (character != '%') {
                out.append(character)
                index++
                continue
            }
            if (index + 2 >= value.length) return null
            val high = hexValue(value[index + 1])
            val low = hexValue(value[index + 2])
            if (high < 0 || low < 0) return null
            out.append(((high shl 4) or low).toChar())
            index += 3
        }
        return out.toString()
    }

    private fun hexValue(character: Char): Int = when (character) {
        in '0'..'9' -> character - '0'
        in 'a'..'f' -> character - 'a' + 10
        in 'A'..'F' -> character - 'A' + 10
        else -> -1
    }
}
