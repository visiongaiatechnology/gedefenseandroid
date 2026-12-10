package de.visiongaia.gedefense.mobile.core

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.StandardCopyOption
import java.security.SecureRandom
import java.time.Instant
import java.util.Base64
import javax.crypto.SecretKey

/**
 * Verified capacity rollover for the active Evidence segment.
 *
 * The archive is never produced from an unverified ledger. The new active segment starts with an
 * HMAC-authenticated header (sequence 0) that binds the predecessor archive hash, manifest hash and
 * last chain hash, so deleting the header or resetting the sequence fails verification instead of
 * silently starting a new chain.
 */
internal object EvidenceLedgerRollover {
    data class Rotation(
        val header: ByteArray,
        val anchorLastHash: String,
        val archive: File,
        val manifest: File,
    )

    private data class Manifest(
        val archive: String,
        val sha256: String,
        val size: Long,
        val records: Long,
        val lastHash: String,
    )

    const val HEADER_MAGIC = "4H"
    private const val HEADER_FIELD_COUNT = 9
    private const val MANIFEST_FIELD_COUNT = 9
    private const val KIND_ROLLOVER = "rollover"
    private const val KIND_RECOVERY = "recovery"
    private const val MANIFEST_VERSION = "4"
    private const val MAX_HEADER_BYTES = 4096
    private const val MAX_MANIFEST_BYTES = 8192L
    private const val MAX_ARCHIVED_SEGMENTS = 4
    private const val MAX_DIRECTORY_ENTRIES = 4096
    private val ARCHIVE_NAME = Regex("events\\.v3\\.\\d{13}-[0-9a-f]{16}\\.log")
    private val RECOVERY_ARCHIVE_REF = Regex("[A-Za-z0-9_-]{1,64}/evidence-\\d{13}-[0-9a-f]{16}\\.log")

    fun isHeader(line: String): Boolean = line.startsWith("$HEADER_MAGIC|")

    fun hasCompletedArchives(parent: File): Boolean {
        if (!parent.isDirectory) return false
        var scanned = 0
        try {
            Files.newDirectoryStream(parent.toPath()).use { stream ->
                for (entry in stream) {
                    // With an empty active segment, an unreadable or oversized archive directory
                    // cannot prove absence of history. Fail closed instead of accepting a reset.
                    if (++scanned > MAX_DIRECTORY_ENTRIES) return true
                    val name = entry.fileName.toString()
                    if (!ARCHIVE_NAME.matches(name)) continue
                    if (Files.isRegularFile(entry, LinkOption.NOFOLLOW_LINKS) &&
                        Files.isRegularFile(parent.toPath().resolve(manifestName(name)), LinkOption.NOFOLLOW_LINKS)
                    ) {
                        return true
                    }
                }
            }
        } catch (_: Exception) {
            // A directory that cannot be enumerated cannot prove a fresh install.
            return true
        }
        return false
    }

    fun rotate(
        file: File,
        key: SecretKey,
        maxBytes: Long,
        lastHash: String,
        records: Long,
        reason: String = "capacity",
    ): Rotation {
        require(EvidenceLedgerCodec.HEX_64.matches(lastHash))
        require(records > 0L)
        val parent = file.parentFile ?: throw IOException("evidence parent missing")
        require(parent.mkdirs() || parent.isDirectory)
        val archiveName = nextArchiveName(parent)
        val manifestName = manifestName(archiveName)
        val archive = File(parent, archiveName)
        val manifest = File(parent, manifestName)
        val sourceHash = EvidenceLedgerCodec.sha256(file)
        val size = file.length()
        if (size <= 0L || size > maxBytes) throw IOException("evidence rollover archive size invalid")
        val archiveStage = Files.createTempFile(parent.toPath(), ".${file.name}.roll-", ".tmp").toFile()
        var archivePublished = false
        var activeReplacementAttempted = false
        try {
            // SELinux forbids untrusted_app from creating hard links. Stage an independent copy in
            // the same directory, fsync it, verify the exact SHA-256, then publish it atomically.
            // The active ledger remains authoritative until the final segment replacement.
            Files.copy(file.toPath(), archiveStage.toPath(), StandardCopyOption.REPLACE_EXISTING)
            FileOutputStream(archiveStage, true).use { it.fd.sync() }
            if (archiveStage.length() != size ||
                !EvidenceLedgerCodec.constantEquals(sourceHash, EvidenceLedgerCodec.sha256(archiveStage))
            ) {
                throw IOException("evidence rollover archive verification failed")
            }
            DurableAtomicFiles.replace(archiveStage, archive)
            archivePublished = true

            val manifestBytes = buildManifest(
                created = System.currentTimeMillis(),
                archive = archiveName,
                sha256 = sourceHash,
                size = size,
                records = records,
                lastHash = lastHash,
                reason = reason,
            )
            val manifestStage = Files.createTempFile(parent.toPath(), ".${file.name}.manifest-", ".tmp").toFile()
            try {
                FileOutputStream(manifestStage, false).use { output ->
                    output.write(manifestBytes)
                    output.fd.sync()
                }
                if (!EvidenceLedgerCodec.constantEquals(
                        EvidenceLedgerCodec.sha256(manifestStage),
                        EvidenceLedgerCodec.sha256(manifestBytes),
                    )
                ) {
                    throw IOException("evidence rollover manifest verification failed")
                }
                DurableAtomicFiles.replace(manifestStage, manifest)
            } finally {
                if (manifestStage.exists()) manifestStage.delete()
            }

            val manifestHash = EvidenceLedgerCodec.sha256(manifest)
            val header = buildHeader(
                created = System.currentTimeMillis(),
                kind = KIND_ROLLOVER,
                archive = archiveName,
                archiveSha256 = sourceHash,
                records = records,
                lastHash = lastHash,
                manifestSha256 = manifestHash,
                key = key,
            )
            val segmentStage = Files.createTempFile(parent.toPath(), ".${file.name}.new-", ".tmp").toFile()
            try {
                writeSynced(segmentStage, header)
                val headerText = String(header, StandardCharsets.UTF_8).trimEnd('\n')
                if (verifyHeader(headerText, parent, key, maxBytes) != lastHash) {
                    throw IOException("evidence rollover header verification failed")
                }
                activeReplacementAttempted = true
                DurableAtomicFiles.replace(segmentStage, file)
            } finally {
                if (segmentStage.exists()) segmentStage.delete()
            }
            prune(parent, archiveName)
            return Rotation(header, lastHash, archive, manifest)
        } catch (error: Throwable) {
            // Before the active replacement is attempted, the independent archive is unreferenced
            // and can be removed safely. After the attempt we cannot know whether the atomic rename
            // completed, so we leave the archive in place rather than break a newly published header.
            if (archivePublished && !activeReplacementAttempted) {
                archive.delete()
                manifest.delete()
            }
            throw error
        } finally {
            if (archiveStage.exists()) archiveStage.delete()
        }
    }

    fun writeRecoveryHeader(
        key: SecretKey,
        lastHash: String,
        records: Long,
        archiveRef: String,
        archiveSha256: String,
        manifestSha256: String,
    ): ByteArray {
        require(records >= 0L)
        require(EvidenceLedgerCodec.HEX_64.matches(lastHash))
        require(RECOVERY_ARCHIVE_REF.matches(archiveRef))
        require(EvidenceLedgerCodec.HEX_64.matches(archiveSha256))
        require(EvidenceLedgerCodec.HEX_64.matches(manifestSha256))
        return buildHeader(
            created = System.currentTimeMillis(),
            kind = KIND_RECOVERY,
            archive = archiveRef,
            archiveSha256 = archiveSha256,
            records = records,
            lastHash = lastHash,
            manifestSha256 = manifestSha256,
            key = key,
        )
    }

    /**
     * Verifies the rollover header and, for a rollover anchor, the referenced archive and manifest.
     * Returns the predecessor chain hash on success and null on any malformed or unverifiable input.
     */
    fun verifyHeader(line: String, parent: File, key: SecretKey, maxBytes: Long): String? {
        if (line.length > MAX_HEADER_BYTES) return null
        return try {
            val fields = line.split('|')
            if (fields.size != HEADER_FIELD_COUNT || fields[0] != HEADER_MAGIC) return null
            val body = fields.subList(0, HEADER_FIELD_COUNT - 1).joinToString("|")
            if (!EvidenceLedgerCodec.constantEquals(EvidenceLedgerCodec.hmac(key, body), fields[8])) return null
            val created = fields[1].toLongOrNull() ?: return null
            if (created <= 0L) return null
            val records = fields[5].toLongOrNull() ?: return null
            if (records < 0L) return null
            val lastHash = fields[6]
            if (!EvidenceLedgerCodec.HEX_64.matches(lastHash)) return null
            when (fields[2]) {
                KIND_ROLLOVER -> {
                    if (records == 0L) return null
                    val archiveName = fields[3]
                    if (!ARCHIVE_NAME.matches(archiveName)) return null
                    if (!EvidenceLedgerCodec.HEX_64.matches(fields[4])) return null
                    if (!EvidenceLedgerCodec.HEX_64.matches(fields[7])) return null
                    val archive = File(parent, archiveName)
                    if (!Files.isRegularFile(archive.toPath(), LinkOption.NOFOLLOW_LINKS)) return null
                    if (archive.length() <= 0L || archive.length() > maxBytes) return null
                    if (!EvidenceLedgerCodec.constantEquals(EvidenceLedgerCodec.sha256(archive), fields[4])) {
                        return null
                    }
                    val manifest = File(parent, manifestName(archiveName))
                    if (!Files.isRegularFile(manifest.toPath(), LinkOption.NOFOLLOW_LINKS)) return null
                    if (manifest.length() !in 1..MAX_MANIFEST_BYTES) return null
                    if (!EvidenceLedgerCodec.constantEquals(EvidenceLedgerCodec.sha256(manifest), fields[7])) {
                        return null
                    }
                    val parsed = readManifest(manifest, maxBytes) ?: return null
                    if (parsed.archive != archiveName || parsed.sha256 != fields[4]) return null
                    if (parsed.records != records || parsed.lastHash != lastHash) return null
                    if (parsed.size != archive.length()) return null
                }
                KIND_RECOVERY -> {
                    val archiveRef = fields[3]
                    if (!RECOVERY_ARCHIVE_REF.matches(archiveRef)) return null
                    if (!EvidenceLedgerCodec.HEX_64.matches(fields[4])) return null
                    if (!EvidenceLedgerCodec.HEX_64.matches(fields[7])) return null
                    val archive = File(parent, archiveRef)
                    if (!Files.isRegularFile(archive.toPath(), LinkOption.NOFOLLOW_LINKS)) return null
                    if (archive.length() > maxBytes + EvidenceLedgerCodec.MAX_LINE_BYTES) return null
                    if (!EvidenceLedgerCodec.constantEquals(EvidenceLedgerCodec.sha256(archive), fields[4])) {
                        return null
                    }
                    val manifest = File(parent, archiveRef.removeSuffix(".log") + ".manifest")
                    if (!Files.isRegularFile(manifest.toPath(), LinkOption.NOFOLLOW_LINKS)) return null
                    if (manifest.length() !in 1..MAX_MANIFEST_BYTES) return null
                    if (!EvidenceLedgerCodec.constantEquals(EvidenceLedgerCodec.sha256(manifest), fields[7])) {
                        return null
                    }
                    if (!recoveryManifestMatches(manifest, archiveRef, archive, fields[4])) return null
                }
                else -> return null
            }
            lastHash
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Recovery manifests are HMAC-bound to the key that existed at recovery time. The active
     * header instead binds the manifest by SHA-256, so key rotation must not invalidate the header.
     * This check therefore validates the archive relationship, not the legacy manifest MAC.
     */
    private fun recoveryManifestMatches(
        manifest: File,
        archiveRef: String,
        archive: File,
        archiveSha256: String,
    ): Boolean {
        if (manifest.length() !in 1..MAX_MANIFEST_BYTES) return false
        val lines = manifest.readLines(StandardCharsets.UTF_8)
        if (lines.size != 8) return false
        val fields = LinkedHashMap<String, String>()
        for (line in lines) {
            val index = line.indexOf('=')
            if (index <= 0) return false
            if (fields.put(line.substring(0, index), line.substring(index + 1)) != null) return false
        }
        if (fields.keys != linkedSetOf(
                "version", "created", "archive", "sha256", "size", "reason_b64", "invalid_line", "mac",
            )
        ) {
            return false
        }
        if (fields["version"] !in setOf("2", "3")) return false
        if (fields["archive"] != File(archiveRef).name) return false
        if (fields["sha256"] != archiveSha256) return false
        return fields["size"]?.toLongOrNull() == archive.length()
    }

    private fun readManifest(manifest: File, maxBytes: Long): Manifest? {
        if (manifest.length() !in 1..MAX_MANIFEST_BYTES) return null
        val lines = try {
            manifest.readLines(StandardCharsets.UTF_8)
        } catch (_: IOException) {
            return null
        }
        if (lines.size != MANIFEST_FIELD_COUNT) return null
        val fields = LinkedHashMap<String, String>()
        for (line in lines) {
            val index = line.indexOf('=')
            if (index <= 0) return null
            val name = line.substring(0, index)
            if (fields.put(name, line.substring(index + 1)) != null) return null
        }
        if (fields.keys != linkedSetOf(
                "version", "kind", "created", "archive", "sha256", "size", "records", "last_hash", "reason_b64",
            )
        ) {
            return null
        }
        if (fields["version"] != MANIFEST_VERSION || fields["kind"] != KIND_ROLLOVER) return null
        try {
            Instant.parse(fields["created"])
        } catch (_: Exception) {
            return null
        }
        val archive = fields["archive"] ?: return null
        if (!ARCHIVE_NAME.matches(archive)) return null
        val sha256 = fields["sha256"] ?: return null
        if (!EvidenceLedgerCodec.HEX_64.matches(sha256)) return null
        val size = fields["size"]?.toLongOrNull() ?: return null
        if (size <= 0L || size > maxBytes) return null
        val records = fields["records"]?.toLongOrNull() ?: return null
        if (records <= 0L) return null
        val lastHash = fields["last_hash"] ?: return null
        if (!EvidenceLedgerCodec.HEX_64.matches(lastHash)) return null
        try {
            Base64.getUrlDecoder().decode(fields["reason_b64"])
        } catch (_: IllegalArgumentException) {
            return null
        }
        return Manifest(archive, sha256, size, records, lastHash)
    }

    private fun buildManifest(
        created: Long,
        archive: String,
        sha256: String,
        size: Long,
        records: Long,
        lastHash: String,
        reason: String,
    ): ByteArray = listOf(
        "version=$MANIFEST_VERSION",
        "kind=$KIND_ROLLOVER",
        "created=${Instant.ofEpochMilli(created)}",
        "archive=$archive",
        "sha256=$sha256",
        "size=$size",
        "records=$records",
        "last_hash=$lastHash",
        "reason_b64=${EvidenceLedgerCodec.b64(reason.take(480))}",
    ).joinToString("\n", postfix = "\n").toByteArray(StandardCharsets.UTF_8)

    private fun buildHeader(
        created: Long,
        kind: String,
        archive: String,
        archiveSha256: String,
        records: Long,
        lastHash: String,
        manifestSha256: String,
        key: SecretKey,
    ): ByteArray {
        val body = listOf(
            HEADER_MAGIC,
            created.toString(),
            kind,
            archive,
            archiveSha256,
            records.toString(),
            lastHash,
            manifestSha256,
        ).joinToString("|")
        return "$body|${EvidenceLedgerCodec.hmac(key, body)}\n".toByteArray(StandardCharsets.UTF_8)
    }

    private fun writeSynced(file: File, bytes: ByteArray) {
        FileOutputStream(file, false).use { output ->
            output.write(bytes)
            output.fd.sync()
        }
    }

    private fun nextArchiveName(parent: File): String {
        repeat(16) {
            val timestamp = System.currentTimeMillis()
            val suffix = ByteArray(8).also { SecureRandom().nextBytes(it) }
                .joinToString("") { byte -> "%02x".format(byte) }
            val name = "events.v3.$timestamp-$suffix.log"
            if (!File(parent, name).exists() && !File(parent, manifestName(name)).exists()) return name
        }
        throw IOException("evidence rollover archive name unavailable")
    }

    private fun manifestName(archiveName: String): String = "$archiveName.manifest"

    private fun prune(parent: File, currentArchive: String) {
        val names = ArrayList<String>(MAX_ARCHIVED_SEGMENTS + 1)
        try {
            Files.newDirectoryStream(parent.toPath()).use { stream ->
                for (entry in stream) {
                    if (names.size > MAX_DIRECTORY_ENTRIES) return
                    val name = entry.fileName.toString()
                    if (!ARCHIVE_NAME.matches(name)) continue
                    if (!Files.isRegularFile(entry, LinkOption.NOFOLLOW_LINKS)) continue
                    if (!Files.isRegularFile(
                            parent.toPath().resolve(manifestName(name)),
                            LinkOption.NOFOLLOW_LINKS,
                        )
                    ) {
                        continue
                    }
                    names.add(name)
                }
            }
        } catch (_: Exception) {
            return
        }
        names.sortDescending()
        val keep = LinkedHashSet<String>(MAX_ARCHIVED_SEGMENTS)
        keep.add(currentArchive)
        for (name in names) {
            if (keep.size >= MAX_ARCHIVED_SEGMENTS) break
            keep.add(name)
        }
        for (name in names) {
            if (name in keep) continue
            try {
                File(parent, name).delete()
                File(parent, manifestName(name)).delete()
            } catch (_: Exception) {
                // Retention is best effort; the active anchor remains valid if a delete fails.
            }
        }
    }
}
