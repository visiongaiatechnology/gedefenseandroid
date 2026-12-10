package de.visiongaia.gedefense.mobile

import java.io.ByteArrayOutputStream
import java.util.Locale
import java.util.zip.DataFormatException
import java.util.zip.Inflater

/**
 * Bounded, dependency-free parser for offline Android forensics texts.
 *
 * Supported inputs are Android `bugreport` text, plain `dumpsys package` output and AndroidQF-style
 * `packages.json` bundles. Plain text is parsed as before; a ZIP container (`PK\x03\x04`) is detected
 * and only its bounded `bugreport*.txt`, `dumpsys*.txt` and `packages.json` entries are decoded and
 * merged. The parser is a pure byte/string analyzer: it never touches the file system, the
 * `PackageManager` or any network resource, and it produces analyst-review metadata, never an
 * install/block decision.
 *
 * Hard limits (not raiseable at runtime):
 * - input text: [MAX_TEXT_BYTES] (4 MiB), longer input is truncated and flagged;
 * - packages: [MAX_PACKAGES] (512), additional package blocks are dropped and flagged;
 * - permissions per package: [MAX_PERMISSIONS_PER_PACKAGE] declared entries are counted; critical
 *   names are filtered to the eight critical groups and are still evaluated past that entry cap;
 * - ZIP containers: [MAX_ZIP_TEXT_ENTRIES] (8) matching text entries, [MAX_TEXT_BYTES] uncompressed
 *   bytes in total, [MAX_ZIP_ENUMERATED_ENTRIES] (64) enumerated entries and a
 *   [MAX_ZIP_RATIO]-bounded expansion ratio; nested ZIP payloads are never descended into;
 * - no regular expressions are used, so the parser cannot be driven into regex backtracking.
 */
object OfflineForensicsParser {

    /** Detected input dialect. */
    enum class Format { UNKNOWN, BUGREPORT, DUMPSYS_PACKAGE, PACKAGES_JSON, BUGREPORT_ZIP }


    /**
     * Provenance class of the recorded installer package.
     *
     * [STORE] covers Google Play and well-known alternative stores, [SYSTEM_INSTALLER] covers the
     * platform package-installer flow and adb (`com.android.shell`), [THIRD_PARTY] means an arbitrary
     * application acted as installer and [UNKNOWN] means no usable installer was recorded.
     */
    enum class InstallerOrigin { STORE, SYSTEM_INSTALLER, THIRD_PARTY, UNKNOWN }

    /** Critical permission groups tracked by the parser. */
    enum class CriticalPermission {
        CAMERA,
        MICROPHONE,
        LOCATION,
        SMS,
        ACCESSIBILITY,
        OVERLAY,
        INSTALL_PACKAGES,
        DEVICE_ADMIN,
    }

    /**
     * One parsed package record.
     *
     * [systemPackage] is only known for AndroidQF JSON bundles (`system` flag); dumpsys rows keep it
     * null because the text format does not expose a reliable equivalent.
     */
    data class PackageRecord(
        val packageName: String,
        val versionName: String?,
        val installer: String?,
        val installerOrigin: InstallerOrigin,
        val systemPackage: Boolean?,
        val criticalPermissions: List<CriticalPermission>,
        val criticalPermissionNames: List<String>,
    )

    /**
     * Parse result with explicit bound flags.
     *
     * [inputTruncated] means a hard bound was hit: the [MAX_TEXT_BYTES] cap, a ZIP entry/byte/ratio
     * bound, a nested-archive skip or unreadable container data. [packageLimitReached] means more than
     * [MAX_PACKAGES] packages were present and [permissionLimitReached] means at least one package
     * declared more than [MAX_PERMISSIONS_PER_PACKAGE] permission entries.
     */
    data class Report(
        val format: Format,
        val packages: List<PackageRecord>,
        val inputTruncated: Boolean = false,
        val packageLimitReached: Boolean = false,
        val permissionLimitReached: Boolean = false,
    ) {
        val truncated: Boolean
            get() = inputTruncated || packageLimitReached || permissionLimitReached
    }

    /** One bounded text entry extracted from a ZIP bugreport/AndroidQF container. */
    class ZipTextEntry(val name: String, val bytes: ByteArray)

    const val MAX_PACKAGES = 512
    const val MAX_PERMISSIONS_PER_PACKAGE = 64
    const val MAX_TEXT_BYTES = 4 * 1024 * 1024
    const val MAX_PACKAGE_NAME_CHARS = 255
    const val MAX_VERSION_NAME_CHARS = 64

    /** Maximum number of matching text entries read from one ZIP container. */
    const val MAX_ZIP_TEXT_ENTRIES = 8

    /** Maximum number of ZIP entries enumerated before the scan decides the container is unbounded. */
    const val MAX_ZIP_ENUMERATED_ENTRIES = 64

    /** Maximum accepted ZIP entry name length; longer names are ignored and flagged. */
    const val MAX_ZIP_ENTRY_NAME_CHARS = 256

    private const val MAX_PERMISSION_CHARS = 128
    private const val MAX_JSON_KEY_CHARS = 64
    private const val MAX_JSON_STRING_CHARS = 512
    private const val MAX_JSON_PERMISSION_ENTRIES = MAX_PERMISSIONS_PER_PACKAGE * 4
    private const val MAX_LABEL_CHARS = 64

    /** Hard cap on decompressed/compressed expansion for one ZIP text entry. */
    private const val MAX_ZIP_RATIO = 256L

    /** Upper bound on an in-memory ZIP container accepted by [parse]; larger input is not expanded. */
    private const val MAX_ZIP_INPUT_BYTES = 32 * 1024 * 1024

    private const val EOCD_MIN_BYTES = 22
    private const val CENTRAL_HEADER_BYTES = 46
    private const val LOCAL_HEADER_BYTES = 30
    private const val EOCD_SIGNATURE = 0x06054b50L
    private const val CENTRAL_SIGNATURE = 0x02014b50L
    private const val LOCAL_SIGNATURE = 0x04034b50L
    private const val FLAG_ENCRYPTED = 1
    private const val METHOD_STORED = 0
    private const val METHOD_DEFLATED = 8

    /** Bytes probed for NUL before a ZIP entry is rejected as binary instead of text. */
    private const val BINARY_PROBE_BYTES = 1024

    private val ZIP_MAGIC = byteArrayOf(0x50, 0x4b, 0x03, 0x04)

    private val STORE_INSTALLERS = setOf(
        "com.android.vending",
        "com.aurora.store",
        "org.fdroid.fdroid",
        "com.sec.android.app.samsungapps",
        "com.amazon.venezia",
        "com.huawei.appmarket",
        "com.xiaomi.market",
        "com.oppo.market",
        "com.heytap.market",
        "com.vivo.appstore",
        "com.bbk.appstore",
    )

    private val SYSTEM_INSTALLERS = setOf(
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
        "com.android.shell",
    )

    // ---------------------------------------------------------------- public API

    /** Detects the dialect of [bytes] without keeping the decoded text. */
    fun detectFormat(bytes: ByteArray): Format {
        if (bytes.isEmpty()) return Format.UNKNOWN
        if (isZipContainer(bytes)) return Format.BUGREPORT_ZIP
        val length = minOf(bytes.size, MAX_TEXT_BYTES)
        return detectFormat(String(bytes, 0, length, Charsets.UTF_8))
    }

    /** Detects the dialect of [text] over at most [MAX_TEXT_BYTES] characters. */
    fun detectFormat(text: CharSequence): Format = detectFormatInternal(text, minOf(text.length, MAX_TEXT_BYTES))

    /**
     * Parses [bytes] as bugreport/dumpsys/packages.json text or as a ZIP bugreport/AndroidQF container.
     *
     * ZIP detection is limited to the `PK\x03\x04` magic; the container is then walked incrementally
     * and bounded without ever touching the file system.
     */
    fun parse(bytes: ByteArray): Report {
        if (bytes.isEmpty()) return Report(Format.UNKNOWN, emptyList())
        if (isZipContainer(bytes)) return parseZipBytes(bytes)
        val length = minOf(bytes.size, MAX_TEXT_BYTES)
        val text = String(bytes, 0, length, Charsets.UTF_8)
        return parseInternal(text, bytes.size > MAX_TEXT_BYTES)
    }

    /** Parses [text] as bugreport/dumpsys/packages.json text. */
    fun parseText(text: CharSequence): Report {
        if (text.isEmpty()) return Report(Format.UNKNOWN, emptyList())
        return parseInternal(text, text.length > MAX_TEXT_BYTES)
    }

    // ---------------------------------------------------------------- ZIP layer

    /** True when [bytes] starts with the ZIP local-file-header magic `PK\x03\x04`. */
    fun isZipContainer(bytes: ByteArray): Boolean {
        if (bytes.size < ZIP_MAGIC.size) return false
        for (index in ZIP_MAGIC.indices) if (bytes[index] != ZIP_MAGIC[index]) return false
        return true
    }

    /**
     * Name gate for ZIP entries that may carry package metadata.
     *
     * Only the basename is considered, so a container path cannot widen the accepted set. Accepted
     * basenames are `bugreport*.txt`, `dumpsys*.txt` and exactly `packages.json`.
     */
    fun isForensicsEntryName(name: String): Boolean {
        if (name.isEmpty() || name.length > MAX_ZIP_ENTRY_NAME_CHARS) return false
        val separator = maxOf(name.lastIndexOf('/'), name.lastIndexOf('\\'))
        val base = if (separator >= 0) name.substring(separator + 1) else name
        if (base.isEmpty()) return false
        val lower = base.lowercase(Locale.ROOT)
        return when {
            lower == "packages.json" -> true
            lower.startsWith("bugreport") && lower.endsWith(".txt") -> true
            lower.startsWith("dumpsys") && lower.endsWith(".txt") -> true
            else -> false
        }
    }

    /**
     * Parses and merges already-extracted ZIP text entries.
     *
     * The caller supplies bounded entry bytes (the storage scanner reads them from a sized ZIP); this
     * function still enforces [MAX_ZIP_TEXT_ENTRIES], the [MAX_TEXT_BYTES] total and the name gate, and
     * it never descends into nested archives: an entry whose payload starts with the ZIP magic is
     * skipped and reported as truncated. The result is [Format.BUGREPORT_ZIP] only when at least one
     * entry yielded a recognized text dialect; otherwise it is [Format.UNKNOWN].
     */
    fun parseZipEntries(entries: List<ZipTextEntry>): Report {
        val records = LinkedHashMap<String, PackageRecord>()
        var truncated = false
        var packageLimit = false
        var permissionLimit = false
        var consumed = 0
        var parsedAny = false
        var considered = 0
        for (entry in entries) {
            if (considered >= MAX_ZIP_TEXT_ENTRIES) {
                truncated = true
                break
            }
            considered++
            if (entry.name.length > MAX_ZIP_ENTRY_NAME_CHARS || !isForensicsEntryName(entry.name)) {
                truncated = true
                continue
            }
            if (entry.bytes.isEmpty()) {
                truncated = true
                continue
            }
            if (isZipContainer(entry.bytes)) {
                // Nested archives are never expanded or descended into.
                truncated = true
                continue
            }
            val remaining = MAX_TEXT_BYTES - consumed
            if (remaining <= 0) {
                truncated = true
                break
            }
            val window = minOf(entry.bytes.size, remaining)
            consumed += window
            val text = decodeTextEntry(entry.bytes, window)
            if (text == null) {
                truncated = true
                continue
            }
            if (text.isEmpty()) continue
            val inner = parseInternal(text, entry.bytes.size > window)
            if (inner.format == Format.UNKNOWN) {
                truncated = true
                continue
            }
            parsedAny = true
            packageLimit = packageLimit || inner.packageLimitReached
            permissionLimit = permissionLimit || inner.permissionLimitReached
            truncated = truncated || inner.inputTruncated
            for (record in inner.packages) {
                if (records.size >= MAX_PACKAGES && !records.containsKey(record.packageName)) {
                    packageLimit = true
                    continue
                }
                mergeRecord(records, record)
            }
        }
        if (!parsedAny) return Report(Format.UNKNOWN, emptyList(), truncated)
        return Report(Format.BUGREPORT_ZIP, ArrayList(records.values), truncated, packageLimit, permissionLimit)
    }

    /**
     * Random-access ZIP reader over the central directory.
     *
     * Streaming (`ZipInputStream`) is deliberately not used: skipping a non-matching entry would
     * decompress attacker-controlled bytes with no output bound. The central directory supplies
     * name, method and both sizes, so only selected entries are ever inflated, and only into the
     * caller's [MAX_TEXT_BYTES] window. ZIP64, encryption and unknown methods are skipped and
     * reported as truncated instead of being guessed.
     */
    private fun parseZipBytes(bytes: ByteArray): Report {
        if (bytes.size > MAX_ZIP_INPUT_BYTES) return Report(Format.UNKNOWN, emptyList(), inputTruncated = true)
        val directory = readCentralDirectory(bytes)
            ?: return Report(Format.UNKNOWN, emptyList(), inputTruncated = true)
        val entries = ArrayList<ZipTextEntry>(MAX_ZIP_TEXT_ENTRIES)
        var truncated = directory.truncated
        var consumed = 0
        for (entry in directory.entries) {
            if (!isForensicsEntryName(entry.name)) continue
            if (entries.size >= MAX_ZIP_TEXT_ENTRIES) {
                truncated = true
                break
            }
            if (entry.uncompressedSize <= 0L || entry.compressedSize <= 0L) {
                truncated = true
                continue
            }
            if (entry.uncompressedSize > entry.compressedSize * MAX_ZIP_RATIO) {
                // Declared expansion exceeds the ratio policy: never inflate a suspected bomb.
                truncated = true
                continue
            }
            val remaining = MAX_TEXT_BYTES - consumed
            if (remaining <= 0) {
                truncated = true
                break
            }
            val read = readZipEntryPayload(bytes, entry, remaining)
            if (read == null) {
                truncated = true
                continue
            }
            if (read.truncated) truncated = true
            if (read.payload.isEmpty()) {
                // Nested archive payloads are reported as truncated and never descended into.
                truncated = true
                continue
            }
            consumed += read.payload.size
            entries += ZipTextEntry(entry.name, read.payload)
        }
        if (entries.isEmpty()) return Report(Format.UNKNOWN, emptyList(), truncated)
        val merged = parseZipEntries(entries)
        return merged.copy(inputTruncated = merged.inputTruncated || truncated)
    }

    private class ZipDirectoryEntry(
        val name: String,
        val flags: Int,
        val method: Int,
        val compressedSize: Long,
        val uncompressedSize: Long,
        val localHeaderOffset: Long,
    )

    private class ZipDirectory(val entries: List<ZipDirectoryEntry>, val truncated: Boolean)

    private class ZipPayloadRead(val payload: ByteArray, val truncated: Boolean)

    private fun readCentralDirectory(bytes: ByteArray): ZipDirectory? {
        val eocd = findEndOfCentralDirectory(bytes) ?: return null
        if (eocd + EOCD_MIN_BYTES > bytes.size) return null
        val totalEntries = u16(bytes, eocd + 10)
        val directorySize = u32(bytes, eocd + 12)
        val directoryOffset = u32(bytes, eocd + 16)
        // ZIP64 markers or out-of-window offsets are not guessed at.
        if (totalEntries == 0xFFFF || directorySize == 0xFFFFFFFFL || directoryOffset == 0xFFFFFFFFL) return null
        val directoryEnd = directoryOffset + directorySize
        if (directoryOffset < 0L || directorySize < 0L || directoryEnd > bytes.size.toLong()) return null
        val end = directoryEnd.toInt()
        val entries = ArrayList<ZipDirectoryEntry>(minOf(totalEntries, MAX_ZIP_ENUMERATED_ENTRIES))
        var truncated = false
        var cursor = directoryOffset.toInt()
        var count = 0
        while (count < totalEntries) {
            if (count >= MAX_ZIP_ENUMERATED_ENTRIES) {
                truncated = true
                break
            }
            if (cursor + CENTRAL_HEADER_BYTES > end) {
                truncated = true
                break
            }
            if (u32(bytes, cursor) != CENTRAL_SIGNATURE) {
                truncated = true
                break
            }
            val flags = u16(bytes, cursor + 8)
            val method = u16(bytes, cursor + 10)
            val compressed = u32(bytes, cursor + 20)
            val uncompressed = u32(bytes, cursor + 24)
            val nameLength = u16(bytes, cursor + 28)
            val extraLength = u16(bytes, cursor + 30)
            val commentLength = u16(bytes, cursor + 32)
            val localOffset = u32(bytes, cursor + 42)
            val recordLength = CENTRAL_HEADER_BYTES + nameLength + extraLength + commentLength
            if (cursor + recordLength > end) {
                truncated = true
                break
            }
            if (compressed == 0xFFFFFFFFL || uncompressed == 0xFFFFFFFFL || localOffset == 0xFFFFFFFFL) {
                truncated = true
                break
            }
            val name = String(bytes, cursor + 46, nameLength, Charsets.UTF_8)
            entries += ZipDirectoryEntry(name, flags, method, compressed, uncompressed, localOffset)
            cursor += recordLength
            count++
        }
        return ZipDirectory(entries, truncated)
    }

    /**
     * Resolves the local header of one central-directory entry and returns its bounded payload.
     *
     * The local header sizes are ignored (Java writes data descriptors); the authoritative sizes come
     * from the central directory. Only [maxBytes] of decompressed output are ever produced.
     */
    private fun readZipEntryPayload(
        bytes: ByteArray,
        entry: ZipDirectoryEntry,
        maxBytes: Int,
    ): ZipPayloadRead? {
        if (entry.flags and FLAG_ENCRYPTED != 0) return null
        val localOffset = entry.localHeaderOffset
        if (localOffset < 0L || localOffset + LOCAL_HEADER_BYTES > bytes.size.toLong()) return null
        val local = localOffset.toInt()
        if (u32(bytes, local) != LOCAL_SIGNATURE) return null
        val nameLength = u16(bytes, local + 26)
        val extraLength = u16(bytes, local + 28)
        val dataStartLong = localOffset + LOCAL_HEADER_BYTES.toLong() + nameLength + extraLength
        if (dataStartLong < 0L || dataStartLong >= bytes.size.toLong()) return null
        val dataStart = dataStartLong.toInt()
        val available = (bytes.size - dataStart).toLong()
        val compressedLength = minOf(entry.compressedSize, available).toInt()
        if (compressedLength <= 0) return null
        var truncated = compressedLength.toLong() < entry.compressedSize
        val payload = when (entry.method) {
            METHOD_STORED -> {
                val take = minOf(entry.uncompressedSize, maxBytes.toLong(), compressedLength.toLong()).toInt()
                if (entry.uncompressedSize > maxBytes.toLong() || take.toLong() < entry.uncompressedSize) {
                    truncated = true
                }
                bytes.copyOfRange(dataStart, dataStart + take)
            }
            METHOD_DEFLATED -> {
                val inflated = inflateEntry(bytes, dataStart, compressedLength, maxBytes)
                truncated = truncated || inflated.truncated
                inflated.payload
            }
            else -> return null
        }
        if (payload.isEmpty()) return null
        if (isBinaryPrefix(payload, payload.size)) return null
        if (isZipContainer(payload)) return ZipPayloadRead(ByteArray(0), truncated = true)
        return ZipPayloadRead(payload, truncated)
    }

    private fun inflateEntry(
        bytes: ByteArray,
        dataStart: Int,
        compressedLength: Int,
        maxBytes: Int,
    ): ZipPayloadRead {
        val out = ByteArrayOutputStream(minOf(maxBytes, 64 * 1024))
        val buffer = ByteArray(8192)
        val inflater = Inflater(true)
        var truncated = false
        try {
            inflater.setInput(bytes, dataStart, compressedLength)
            while (out.size() < maxBytes) {
                val produced = try {
                    inflater.inflate(buffer, 0, minOf(buffer.size, maxBytes - out.size()))
                } catch (_: DataFormatException) {
                    truncated = true
                    break
                }
                if (produced <= 0) {
                    if (inflater.finished()) break
                    // needsInput, needsDictionary or an unproductive inflater: bounded stop.
                    truncated = true
                    break
                }
                out.write(buffer, 0, produced)
            }
            if (out.size() >= maxBytes && !inflater.finished()) truncated = true
            return ZipPayloadRead(out.toByteArray(), truncated)
        } finally {
            inflater.end()
        }
    }

    private fun findEndOfCentralDirectory(bytes: ByteArray): Int? {
        if (bytes.size < EOCD_MIN_BYTES) return null
        val lowest = maxOf(0, bytes.size - EOCD_MIN_BYTES - 0xFFFF)
        var cursor = bytes.size - EOCD_MIN_BYTES
        while (cursor >= lowest) {
            if (u32(bytes, cursor) == EOCD_SIGNATURE) return cursor
            cursor--
        }
        return null
    }

    private fun u16(bytes: ByteArray, offset: Int): Int =
        (bytes[offset].toInt() and 0xff) or ((bytes[offset + 1].toInt() and 0xff) shl 8)

    private fun u32(bytes: ByteArray, offset: Int): Long =
        (bytes[offset].toLong() and 0xffL) or
            ((bytes[offset + 1].toLong() and 0xffL) shl 8) or
            ((bytes[offset + 2].toLong() and 0xffL) shl 16) or
            ((bytes[offset + 3].toLong() and 0xffL) shl 24)

    private fun isBinaryPrefix(bytes: ByteArray, length: Int): Boolean {
        val probe = minOf(length, BINARY_PROBE_BYTES)
        for (index in 0 until probe) if (bytes[index] == 0.toByte()) return true
        return false
    }

    private fun decodeTextEntry(bytes: ByteArray, length: Int): String? {
        val end = minOf(bytes.size, length)
        if (end <= 0) return null
        if (isBinaryPrefix(bytes, end)) return null
        return String(bytes, 0, end, Charsets.UTF_8)
    }

    /**
     * Merges a record across ZIP entries without inventing metadata: the first non-null version,
     * installer and system flag win, and critical permissions are unioned in enum order.
     */
    private fun mergeRecord(records: LinkedHashMap<String, PackageRecord>, record: PackageRecord) {
        val existing = records[record.packageName]
        if (existing == null) {
            records[record.packageName] = record
            return
        }
        val names = LinkedHashSet<String>(existing.criticalPermissionNames + record.criticalPermissionNames)
        val kinds = names.mapNotNull { criticalPermissionOf(it) }.toSet()
        records[record.packageName] = existing.copy(
            versionName = existing.versionName ?: record.versionName,
            installer = existing.installer ?: record.installer,
            installerOrigin = if (existing.installer != null) existing.installerOrigin else record.installerOrigin,
            systemPackage = existing.systemPackage ?: record.systemPackage,
            criticalPermissions = CriticalPermission.entries.filter { it in kinds },
            criticalPermissionNames = names.toList(),
        )
    }

    /** Classifies an installer package name without any device lookup. */
    fun classifyInstaller(installer: String?): InstallerOrigin {
        if (installer == null) return InstallerOrigin.UNKNOWN
        val trimmed = installer.trim()
        if (trimmed.isEmpty()) return InstallerOrigin.UNKNOWN
        var dot = false
        val lowered = StringBuilder(trimmed.length)
        for (c in trimmed) {
            when {
                c == '.' -> {
                    dot = true
                    lowered.append(c)
                }
                c in 'a'..'z' || c in '0'..'9' || c == '_' -> lowered.append(c)
                c in 'A'..'Z' -> lowered.append(c + 32)
                else -> return InstallerOrigin.UNKNOWN
            }
        }
        if (!dot) return InstallerOrigin.UNKNOWN
        val key = lowered.toString()
        return when {
            key in STORE_INSTALLERS -> InstallerOrigin.STORE
            key in SYSTEM_INSTALLERS -> InstallerOrigin.SYSTEM_INSTALLER
            else -> InstallerOrigin.THIRD_PARTY
        }
    }

    /** Maps an Android permission name to its critical group, or null for non-critical names. */
    fun criticalPermissionOf(permission: String): CriticalPermission? = when (permission) {
        "android.permission.CAMERA" -> CriticalPermission.CAMERA
        "android.permission.RECORD_AUDIO" -> CriticalPermission.MICROPHONE
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
        -> CriticalPermission.LOCATION
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
        -> CriticalPermission.SMS
        "android.permission.BIND_ACCESSIBILITY_SERVICE" -> CriticalPermission.ACCESSIBILITY
        "android.permission.SYSTEM_ALERT_WINDOW" -> CriticalPermission.OVERLAY
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.INSTALL_PACKAGES",
        -> CriticalPermission.INSTALL_PACKAGES
        "android.permission.BIND_DEVICE_ADMIN" -> CriticalPermission.DEVICE_ADMIN
        else -> null
    }

    // ------------------------------------------------------------ dispatch layer

    private fun parseInternal(text: CharSequence, oversizedInput: Boolean): Report {
        val end = minOf(text.length, MAX_TEXT_BYTES)
        val format = detectFormatInternal(text, end)
        if (format == Format.UNKNOWN) return Report(format, emptyList(), oversizedInput)
        val parsed = if (format == Format.PACKAGES_JSON) {
            parseJsonPackages(text, end)
        } else {
            parseDumpsysPackages(text, end, format)
        }
        return parsed.copy(inputTruncated = parsed.inputTruncated || oversizedInput)
    }

    private fun detectFormatInternal(text: CharSequence, end: Int): Format {
        if (end <= 0) return Format.UNKNOWN
        if (looksLikeJsonDocument(text, end)) return Format.PACKAGES_JSON
        val packageBlocks = containsIgnoreCase(text, end, "Package [") &&
            (
                containsIgnoreCase(text, end, "versionName=") ||
                    containsIgnoreCase(text, end, "installerPackageName=") ||
                    containsIgnoreCase(text, end, "requested permissions:")
                )
        val bugreportHeader = containsIgnoreCase(text, end, "DUMP OF SERVICE") ||
            containsIgnoreCase(text, end, "== dumpstate") ||
            containsIgnoreCase(text, end, "------ dumpsys")
        return when {
            bugreportHeader && packageBlocks -> Format.BUGREPORT
            packageBlocks -> Format.DUMPSYS_PACKAGE
            bugreportHeader -> Format.BUGREPORT
            else -> Format.UNKNOWN
        }
    }

    private fun looksLikeJsonDocument(text: CharSequence, end: Int): Boolean {
        var index = 0
        while (index < end) {
            val c = text[index]
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                index++
                continue
            }
            return c == '[' || c == '{'
        }
        return false
    }

    // ----------------------------------------------------------- dumpsys parsing

    private fun parseDumpsysPackages(text: CharSequence, end: Int, format: Format): Report {
        val builders = LinkedHashMap<String, PackageBuilder>()
        var current: PackageBuilder? = null
        var inRequestedPermissions = false
        var packageLimit = false
        var lineStart = 0
        var position = 0
        while (position <= end) {
            val atEnd = position == end
            if (!atEnd) {
                val c = text[position]
                if (c != '\n' && c != '\r') {
                    position++
                    continue
                }
            }
            var start = lineStart
            var stop = position
            while (start < stop && (text[start] == ' ' || text[start] == '\t')) start++
            while (stop > start && (text[stop - 1] == ' ' || text[stop - 1] == '\t' || text[stop - 1] == '\r')) stop--
            if (start < stop) {
                val nameStart = matchPackageHeader(text, start, stop)
                if (nameStart >= 0) {
                    inRequestedPermissions = false
                    val name = readPackageNameToken(text, nameStart, stop, ']')
                    if (name == null) {
                        current = null
                    } else {
                        val existing = builders[name]
                        if (existing != null) {
                            current = existing
                        } else if (builders.size >= MAX_PACKAGES) {
                            packageLimit = true
                            break
                        } else {
                            val created = PackageBuilder(name)
                            builders[name] = created
                            current = created
                        }
                    }
                } else {
                    val builder = current
                    if (builder != null) {
                        when {
                            equalsAscii(text, start, stop, "requested permissions:") -> inRequestedPermissions = true
                            isPermissionSectionBoundary(text, start, stop) -> inRequestedPermissions = false
                            startsWithAscii(text, start, stop, "versionName=") -> {
                                val value = readVersionName(text, start + 12, stop)
                                if (value != null) builder.versionName = value
                            }
                            startsWithAscii(text, start, stop, "installerPackageName=") -> {
                                val value = readInstallerName(text, start + 21, stop)
                                if (value != null) builder.installer = value
                            }
                            startsWithAscii(text, start, stop, "installSource=") -> {
                                val value = findInstallerName(text, start, stop)
                                if (value != null && builder.installer == null) builder.installer = value
                            }
                            inRequestedPermissions -> {
                                val permission = readPermissionName(text, start, stop)
                                if (permission != null) recordPermission(builder, permission)
                            }
                        }
                    }
                }
            }
            if (atEnd) break
            lineStart = position + 1
            position++
        }
        var permissionLimit = false
        for (builder in builders.values) if (builder.permissionLimit) permissionLimit = true
        val records = ArrayList<PackageRecord>(builders.size)
        for (builder in builders.values) records += toRecord(builder)
        return Report(format, records, false, packageLimit, permissionLimit)
    }

    private fun matchPackageHeader(text: CharSequence, start: Int, stop: Int): Int {
        val prefix = "Package ["
        if (stop - start <= prefix.length) return -1
        for (index in prefix.indices) if (text[start + index] != prefix[index]) return -1
        return start + prefix.length
    }

    private fun isPermissionSectionBoundary(text: CharSequence, start: Int, stop: Int): Boolean =
        equalsAscii(text, start, stop, "install permissions:") ||
            equalsAscii(text, start, stop, "runtime permissions:") ||
            equalsAscii(text, start, stop, "granted permissions:") ||
            equalsAscii(text, start, stop, "declared permissions:") ||
            equalsAscii(text, start, stop, "Packages:") ||
            equalsAscii(text, start, stop, "Hidden system packages:") ||
            startsWithAscii(text, start, stop, "User ")

    /**
     * Records one declared permission entry for [builder].
     *
     * At most [MAX_PERMISSIONS_PER_PACKAGE] declared entries are counted per package; going beyond
     * that sets the package limit flag. Critical permission names are evaluated independently and
     * kept in their own bounded set, so padding a manifest with non-critical permissions cannot hide
     * a critical grant from the parser.
     */
    private fun recordPermission(builder: PackageBuilder, permission: String) {
        if (builder.declaredCount < MAX_PERMISSIONS_PER_PACKAGE) {
            builder.declaredCount++
        } else {
            builder.permissionLimit = true
        }
        if (criticalPermissionOf(permission) == null) return
        if (builder.criticalNames.size >= MAX_PERMISSIONS_PER_PACKAGE) {
            builder.permissionLimit = true
            return
        }
        builder.criticalNames += permission
    }

    private fun toRecord(builder: PackageBuilder): PackageRecord {
        val names = builder.criticalNames.toList()
        val kinds = LinkedHashSet<CriticalPermission>(names.size)
        for (name in names) criticalPermissionOf(name)?.let(kinds::add)
        return PackageRecord(
            packageName = builder.packageName,
            versionName = builder.versionName,
            installer = builder.installer,
            installerOrigin = classifyInstaller(builder.installer),
            systemPackage = builder.systemPackage,
            criticalPermissions = CriticalPermission.entries.filter { it in kinds },
            criticalPermissionNames = names,
        )
    }

    private fun mergeBuilder(target: PackageBuilder, source: PackageBuilder) {
        if (target.versionName == null) target.versionName = source.versionName
        if (target.installer == null) target.installer = source.installer
        if (target.systemPackage == null) target.systemPackage = source.systemPackage
        target.declaredCount = maxOf(target.declaredCount, source.declaredCount)
        target.permissionLimit = target.permissionLimit || source.permissionLimit
        target.criticalNames += source.criticalNames
    }

    // -------------------------------------------------------------- JSON parsing

    private fun parseJsonPackages(text: CharSequence, end: Int): Report {
        val builders = LinkedHashMap<String, PackageBuilder>()
        var packageLimit = false
        val cursor = JsonCursor(text, end)
        cursor.skipWhitespace()
        when (cursor.peek()) {
            '[' -> {
                cursor.advance()
                while (true) {
                    cursor.skipWhitespace()
                    val c = cursor.peek() ?: break
                    if (c == ']') {
                        cursor.advance()
                        break
                    }
                    if (c == ',') {
                        cursor.advance()
                        continue
                    }
                    if (c == '{') {
                        if (builders.size >= MAX_PACKAGES) {
                            packageLimit = true
                            break
                        }
                        val json = cursor.readPackageObject(::isCriticalPermission) ?: break
                        val name = json.name
                        if (name != null && isPackageName(name)) {
                            val existing = builders[name]
                            if (existing == null) {
                                builders[name] = toBuilder(json, name)
                            } else {
                                mergeBuilder(existing, toBuilder(json, name))
                            }
                        }
                    } else if (c == '"') {
                        val name = cursor.readString(MAX_JSON_STRING_CHARS)
                        if (name != null && isPackageName(name)) {
                            if (builders.size >= MAX_PACKAGES) {
                                packageLimit = true
                                break
                            }
                            if (builders[name] == null) builders[name] = PackageBuilder(name)
                        }
                    } else {
                        cursor.skipValue()
                    }
                }
            }
            '{' -> {
                val json = cursor.readPackageObject(::isCriticalPermission)
                val name = json?.name
                if (json != null && name != null && isPackageName(name)) {
                    builders[name] = toBuilder(json, name)
                }
            }
            else -> Unit
        }
        var permissionLimit = false
        for (builder in builders.values) if (builder.permissionLimit) permissionLimit = true
        val records = ArrayList<PackageRecord>(builders.size)
        for (builder in builders.values) records += toRecord(builder)
        return Report(Format.PACKAGES_JSON, records, false, packageLimit, permissionLimit)
    }

    private fun toBuilder(json: JsonPackage, name: String): PackageBuilder {
        val builder = PackageBuilder(name)
        builder.versionName = json.versionName
        builder.installer = json.installer
        builder.systemPackage = json.systemPackage
        builder.declaredCount = json.declaredCount
        builder.permissionLimit = json.permissionLimit
        builder.criticalNames += json.criticalNames
        return builder
    }

    private fun isCriticalPermission(permission: String): Boolean = criticalPermissionOf(permission) != null

    private class PackageBuilder(val packageName: String) {
        var versionName: String? = null
        var installer: String? = null
        var systemPackage: Boolean? = null
        val criticalNames = LinkedHashSet<String>()
        var declaredCount: Int = 0
        var permissionLimit: Boolean = false
    }

    private class JsonPackage {
        var name: String? = null
        var versionName: String? = null
        var installer: String? = null
        var systemPackage: Boolean? = null
        val criticalNames = LinkedHashSet<String>()
        var declaredCount: Int = 0
        var permissionLimit: Boolean = false
    }

    private data class StringArray(val values: List<String>, val capped: Boolean)

    /**
     * Minimal tolerant JSON cursor. It validates structure only as far as needed to walk objects,
     * strings and arrays; malformed input terminates the current object instead of throwing.
     */
    private class JsonCursor(private val text: CharSequence, private val end: Int) {
        private var position: Int = 0

        fun peek(): Char? = if (position < end) text[position] else null

        fun advance() {
            if (position < end) position++
        }

        fun skipWhitespace() {
            while (position < end) {
                val c = text[position]
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') position++ else break
            }
        }

        fun readString(maxChars: Int): String? {
            skipWhitespace()
            if (peek() != '"') return null
            position++
            val out = StringBuilder(32)
            var overflow = false
            while (position < end) {
                val c = text[position]
                position++
                if (c == '"') return if (overflow) null else out.toString()
                if (c == '\\') {
                    if (position >= end) return null
                    val escape = text[position]
                    position++
                    val decoded = when (escape) {
                        '"' -> '"'
                        '\\' -> '\\'
                        '/' -> '/'
                        'b' -> '\b'
                        'f' -> '\u000C'
                        'n' -> '\n'
                        'r' -> '\r'
                        't' -> '\t'
                        'u' -> {
                            if (position + 4 > end) return null
                            var value = 0
                            var valid = true
                            for (offset in 0 until 4) {
                                val digit = hexDigit(text[position + offset])
                                if (digit < 0) {
                                    valid = false
                                    break
                                }
                                value = (value shl 4) or digit
                            }
                            if (!valid) return null
                            position += 4
                            value.toChar()
                        }
                        else -> return null
                    }
                    if (out.length < maxChars) out.append(decoded) else overflow = true
                } else if (out.length < maxChars) {
                    out.append(c)
                } else {
                    overflow = true
                }
            }
            return null
        }

        fun readPackageObject(isCritical: (String) -> Boolean): JsonPackage? {
            skipWhitespace()
            if (peek() != '{') return null
            position++
            val out = JsonPackage()
            while (true) {
                skipWhitespace()
                val c = peek() ?: return null
                if (c == '}') {
                    position++
                    return out
                }
                if (c == ',') {
                    position++
                    continue
                }
                if (c != '"') {
                    skipValue()
                    continue
                }
                val key = readString(MAX_JSON_KEY_CHARS) ?: return null
                skipWhitespace()
                if (peek() != ':') {
                    skipValue()
                    continue
                }
                position++
                when (key) {
                    "name", "package", "packageName", "package_name", "pkg" -> {
                        val value = readString(MAX_JSON_STRING_CHARS)
                        if (value == null) skipValue() else if (out.name == null) out.name = value
                    }
                    "versionName", "version_name", "version" -> {
                        val value = readString(MAX_JSON_STRING_CHARS)
                        if (value == null) skipValue() else if (out.versionName == null) out.versionName = sanitizeVersionName(value)
                    }
                    "installer", "installerPackageName", "installer_package_name", "installerPackage" -> {
                        val value = readString(MAX_JSON_STRING_CHARS)
                        if (value == null) {
                            skipValue()
                        } else if (out.installer == null) {
                            val candidate = value.trim()
                            if (isPackageName(candidate)) out.installer = candidate
                        }
                    }
                    "system", "isSystem", "system_app" -> {
                        val value = readBooleanStrict()
                        if (value == null) skipValue() else out.systemPackage = value
                    }
                    "permissions", "requested_permissions", "requestedPermissions", "declared_permissions" -> {
                        val array = readStringArray(MAX_JSON_PERMISSION_ENTRIES, MAX_PERMISSION_CHARS)
                        if (array == null) {
                            skipValue()
                        } else {
                            for (raw in array.values) {
                                if (out.declaredCount < MAX_PERMISSIONS_PER_PACKAGE) {
                                    out.declaredCount++
                                } else {
                                    out.permissionLimit = true
                                }
                                if (!isCritical(raw)) continue
                                if (out.criticalNames.size >= MAX_PERMISSIONS_PER_PACKAGE) {
                                    out.permissionLimit = true
                                    continue
                                }
                                out.criticalNames += raw
                            }
                            if (array.capped) out.permissionLimit = true
                        }
                    }
                    else -> skipValue()
                }
            }
        }

        private fun readBooleanStrict(): Boolean? {
            skipWhitespace()
            if (matchLiteral("true")) return true
            if (matchLiteral("false")) return false
            return null
        }

        private fun matchLiteral(literal: String): Boolean {
            if (position + literal.length > end) return false
            for (index in literal.indices) if (text[position + index] != literal[index]) return false
            position += literal.length
            return true
        }

        private fun readStringArray(maxEntries: Int, maxChars: Int): StringArray? {
            skipWhitespace()
            if (peek() != '[') return null
            position++
            val values = ArrayList<String>(minOf(maxEntries, 8))
            var capped = false
            while (true) {
                skipWhitespace()
                val c = peek() ?: return null
                if (c == ']') {
                    position++
                    return StringArray(values, capped)
                }
                if (c == ',') {
                    position++
                    continue
                }
                if (c == '"') {
                    val value = readString(maxChars) ?: return null
                    if (values.size < maxEntries) values += value else capped = true
                } else {
                    skipValue()
                }
            }
        }

        fun skipValue() {
            skipWhitespace()
            when (peek()) {
                '"' -> readString(MAX_JSON_STRING_CHARS)
                '{' -> skipComposite('{', '}')
                '[' -> skipComposite('[', ']')
                null -> Unit
                else -> {
                    while (position < end) {
                        val c = text[position]
                        if (c == ',' || c == '}' || c == ']' || c == ' ' || c == '\n' || c == '\t' || c == '\r') break
                        position++
                    }
                }
            }
        }

        private fun skipComposite(open: Char, close: Char) {
            var depth = 0
            while (position < end) {
                val c = text[position]
                if (c == '"') {
                    readString(MAX_JSON_STRING_CHARS)
                    continue
                }
                position++
                if (c == open) depth++
                else if (c == close) {
                    depth--
                    if (depth <= 0) return
                }
            }
        }

        private fun hexDigit(c: Char): Int = when (c) {
            in '0'..'9' -> c - '0'
            in 'a'..'f' -> c - 'a' + 10
            in 'A'..'F' -> c - 'A' + 10
            else -> -1
        }
    }

    // ------------------------------------------------------------- scalar helpers

    private fun readPackageNameToken(text: CharSequence, start: Int, stop: Int, terminator: Char): String? {
        var limit = start
        while (limit < stop && text[limit] != terminator) limit++
        if (limit >= stop) return null
        val end = limit
        var index = start
        val name = StringBuilder(minOf(end - start, MAX_PACKAGE_NAME_CHARS + 1))
        while (index < end) {
            name.append(text[index])
            index++
            if (name.length > MAX_PACKAGE_NAME_CHARS) return null
        }
        val value = name.toString()
        return if (isPackageName(value)) value else null
    }

    private fun readVersionName(text: CharSequence, start: Int, stop: Int): String? {
        var index = start
        while (index < stop && (text[index] == ' ' || text[index] == '\t')) index++
        var finish = index
        while (finish < stop) {
            val c = text[finish]
            if (c == ' ' || c == '\t' || c == ',' || c == ';') break
            finish++
        }
        if (finish <= index) return null
        val limit = minOf(finish, index + MAX_VERSION_NAME_CHARS)
        val out = StringBuilder(limit - index)
        for (position in index until limit) {
            val c = text[position]
            if (c < ' ' || c == '\u007f') continue
            out.append(c)
        }
        return sanitizeVersionName(out.toString())
    }

    private fun sanitizeVersionName(raw: String?): String? {
        if (raw == null) return null
        val out = StringBuilder(minOf(raw.length, MAX_VERSION_NAME_CHARS))
        for (c in raw) {
            if (c < ' ' || c == '\u007f') continue
            out.append(c)
            if (out.length >= MAX_VERSION_NAME_CHARS) break
        }
        return if (out.isEmpty()) null else out.toString()
    }

    private fun readInstallerName(text: CharSequence, start: Int, stop: Int): String? {
        var index = start
        while (index < stop && (text[index] == ' ' || text[index] == '\t')) index++
        var finish = index
        while (finish < stop) {
            val c = text[finish]
            if (c == ',' || c == '}' || c == ' ' || c == '\t' || c == ';' || c == ')' || c == ':') break
            finish++
        }
        if (finish <= index) return null
        if (finish - index > MAX_PACKAGE_NAME_CHARS) return null
        val value = copyRange(text, index, finish)
        return if (isPackageName(value)) value else null
    }

    private fun findInstallerName(text: CharSequence, start: Int, stop: Int): String? {
        val needle = "installerPackageName="
        var index = start
        while (index + needle.length <= stop) {
            if (text[index] != needle[0]) {
                index++
                continue
            }
            var match = true
            for (offset in 1 until needle.length) {
                if (text[index + offset] != needle[offset]) {
                    match = false
                    break
                }
            }
            if (match) return readInstallerName(text, index + needle.length, stop)
            index++
        }
        return null
    }

    private fun readPermissionName(text: CharSequence, start: Int, stop: Int): String? {
        var index = start
        val limit = minOf(stop, start + MAX_PERMISSION_CHARS)
        while (index < limit) {
            val c = text[index]
            val allowed = c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c == '.' || c == '_'
            if (!allowed) break
            index++
        }
        if (index <= start) return null
        if (index == start + MAX_PERMISSION_CHARS) return null
        val value = copyRange(text, start, index)
        return if (isPermissionName(value)) value else null
    }

    private fun isPermissionName(value: String): Boolean {
        if (value.length < 3 || value.length > MAX_PERMISSION_CHARS) return false
        var dot = false
        for (c in value) {
            when {
                c == '.' -> dot = true
                c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c == '_' -> Unit
                else -> return false
            }
        }
        return dot
    }

    private fun isPackageName(value: String): Boolean {
        if (value.length < 3 || value.length > MAX_PACKAGE_NAME_CHARS) return false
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
            if (labelLength > MAX_LABEL_CHARS) return false
        }
        return labelLength > 0 && labels >= 1
    }

    private fun copyRange(text: CharSequence, start: Int, end: Int): String {
        if (start >= end) return ""
        return text.subSequence(start, end).toString()
    }

    private fun equalsAscii(text: CharSequence, start: Int, stop: Int, literal: String): Boolean {
        if (stop - start != literal.length) return false
        for (index in literal.indices) if (text[start + index] != literal[index]) return false
        return true
    }

    private fun startsWithAscii(text: CharSequence, start: Int, stop: Int, literal: String): Boolean {
        if (stop - start < literal.length) return false
        for (index in literal.indices) if (text[start + index] != literal[index]) return false
        return true
    }

    private fun containsIgnoreCase(text: CharSequence, end: Int, needle: String): Boolean {
        if (needle.isEmpty()) return true
        val limit = end - needle.length
        if (limit < 0) return false
        val first = lowerAscii(needle[0])
        var index = 0
        while (index <= limit) {
            if (lowerAscii(text[index]) != first) {
                index++
                continue
            }
            var match = true
            for (offset in 1 until needle.length) {
                if (lowerAscii(text[index + offset]) != lowerAscii(needle[offset])) {
                    match = false
                    break
                }
            }
            if (match) return true
            index++
        }
        return false
    }

    private fun lowerAscii(c: Char): Char = if (c in 'A'..'Z') c + 32 else c
}
