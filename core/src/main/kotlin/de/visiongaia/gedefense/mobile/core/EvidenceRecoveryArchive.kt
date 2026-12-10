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
 * Operator-confirmed recovery archive publication and verification.
 *
 * Recovery is intentionally separate from automatic rollover. It may archive an unhealthy prefix,
 * while the fresh active segment is anchored by [EvidenceLedgerRollover] to the last verified hash.
 */
internal object EvidenceRecoveryArchive {
    fun create(
        archiveDir: File,
        source: File,
        reason: String,
        invalidLine: Long,
        key: SecretKey,
        maxBytes: Long,
    ): RecoveryResult {
        require(reason.trim().length in 8..512)
        require(archiveDir.mkdirs() || archiveDir.isDirectory)
        val sourcePath = source.toPath()
        if (Files.isSymbolicLink(sourcePath) || !Files.isRegularFile(sourcePath, LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("evidence recovery source is not a regular file")
        }
        if (source.length() > maxBytes + EvidenceLedgerCodec.MAX_LINE_BYTES) {
            throw IOException("evidence recovery source exceeds archive bound")
        }
        val suffix = ByteArray(8).also { SecureRandom().nextBytes(it) }
            .joinToString("") { byte -> "%02x".format(byte) }
        val stem = "evidence-${System.currentTimeMillis()}-$suffix"
        val archive = File(archiveDir, "$stem.log")
        val archiveStage = Files.createTempFile(archiveDir.toPath(), ".evidence-archive-", ".tmp").toFile()
        var archivePublished = false
        var manifest: File? = null
        try {
            // SELinux forbids untrusted_app hard links. Copy into a hidden same-directory staging
            // file, fsync it, compare the exact SHA-256, then publish atomically. The source remains
            // authoritative until EvidenceLedger.recover() replaces the active segment later.
            Files.copy(sourcePath, archiveStage.toPath(), StandardCopyOption.REPLACE_EXISTING)
            FileOutputStream(archiveStage, true).use { it.fd.sync() }
            val sourceHash = EvidenceLedgerCodec.sha256(source)
            if (archiveStage.length() != source.length() ||
                !EvidenceLedgerCodec.constantEquals(sourceHash, EvidenceLedgerCodec.sha256(archiveStage))
            ) {
                throw IOException("evidence archive verification failed")
            }
            DurableAtomicFiles.replace(archiveStage, archive)
            archivePublished = true

            val payload = listOf(
                "version=3",
                "created=${Instant.now()}",
                "archive=${archive.name}",
                "sha256=$sourceHash",
                "size=${archive.length()}",
                "reason_b64=${EvidenceLedgerCodec.b64(reason.trim())}",
                "invalid_line=$invalidLine",
            ).joinToString("\n", postfix = "\n")
            val manifestFile = File(archiveDir, "$stem.manifest")
            manifest = manifestFile
            val manifestStage = Files.createTempFile(archiveDir.toPath(), ".evidence-manifest-", ".tmp").toFile()
            try {
                val text = payload + "mac=${EvidenceLedgerCodec.hmac(key, payload)}\n"
                FileOutputStream(manifestStage, false).use { output ->
                    output.write(text.toByteArray(StandardCharsets.UTF_8))
                    output.fd.sync()
                }
                DurableAtomicFiles.replace(manifestStage, manifestFile)
            } finally {
                if (manifestStage.exists()) manifestStage.delete()
            }
            if (!verify(manifestFile, maxBytes, key).ok) {
                throw IOException("recovery archive manifest verification failed")
            }
            return RecoveryResult(archive, manifestFile, sourceHash)
        } catch (error: Throwable) {
            if (archivePublished) {
                archive.delete()
                manifest?.delete()
            }
            throw error
        } finally {
            if (archiveStage.exists()) archiveStage.delete()
        }
    }

    fun verify(manifest: File, maxBytes: Long, key: SecretKey): RecoveryArchiveHealth {
        if (!manifest.isFile || manifest.length() !in 1..EvidenceLedgerCodec.MAX_RECOVERY_MANIFEST_BYTES) {
            return RecoveryArchiveHealth(false, "manifest missing or oversized")
        }
        val lines = try {
            manifest.readLines(StandardCharsets.UTF_8)
        } catch (_: IOException) {
            return RecoveryArchiveHealth(false, "manifest read failed")
        }
        if (lines.size != 8) return RecoveryArchiveHealth(false, "manifest field count invalid")
        val fields = LinkedHashMap<String, String>()
        for (line in lines) {
            val index = line.indexOf('=')
            if (index <= 0) return RecoveryArchiveHealth(false, "manifest field invalid")
            val name = line.substring(0, index)
            if (fields.put(name, line.substring(index + 1)) != null) {
                return RecoveryArchiveHealth(false, "manifest duplicate field")
            }
        }
        if (fields.keys != linkedSetOf(
                "version", "created", "archive", "sha256", "size", "reason_b64", "invalid_line", "mac",
            )
        ) {
            return RecoveryArchiveHealth(false, "manifest schema invalid")
        }
        if (fields["version"] !in setOf("2", "3")) return RecoveryArchiveHealth(false, "manifest version invalid")
        val name = fields["archive"] ?: return RecoveryArchiveHealth(false, "archive name missing")
        if (name.contains('/') || name.contains('\\') || name.startsWith('.')) {
            return RecoveryArchiveHealth(false, "archive name invalid")
        }
        val expectedHash = fields["sha256"] ?: return RecoveryArchiveHealth(false, "archive hash missing")
        if (!EvidenceLedgerCodec.HEX_64.matches(expectedHash)) {
            return RecoveryArchiveHealth(false, "archive hash invalid")
        }
        val expectedSize = fields["size"]?.toLongOrNull()
            ?: return RecoveryArchiveHealth(false, "archive size invalid")
        if (expectedSize < 0 || expectedSize > maxBytes + EvidenceLedgerCodec.MAX_LINE_BYTES) {
            return RecoveryArchiveHealth(false, "archive size out of bounds")
        }
        val invalidLine = fields["invalid_line"]?.toLongOrNull()
            ?: return RecoveryArchiveHealth(false, "invalid line invalid")
        if (invalidLine < 0) return RecoveryArchiveHealth(false, "invalid line out of bounds")
        try {
            Instant.parse(fields["created"])
        } catch (_: Exception) {
            return RecoveryArchiveHealth(false, "created timestamp invalid")
        }
        try {
            Base64.getUrlDecoder().decode(fields["reason_b64"])
        } catch (_: IllegalArgumentException) {
            return RecoveryArchiveHealth(false, "reason encoding invalid")
        }
        val macValue = fields["mac"] ?: return RecoveryArchiveHealth(false, "manifest MAC missing")
        if (!EvidenceLedgerCodec.HEX_64.matches(macValue)) {
            return RecoveryArchiveHealth(false, "manifest MAC invalid")
        }
        val payload = lines.take(7).joinToString("\n", postfix = "\n")
        if (!EvidenceLedgerCodec.constantEquals(EvidenceLedgerCodec.hmac(key, payload), macValue)) {
            return RecoveryArchiveHealth(false, "manifest authentication failed")
        }
        val archive = File(manifest.parentFile, name)
        if (!archive.isFile || archive.length() != expectedSize) {
            return RecoveryArchiveHealth(false, "archive file mismatch")
        }
        val actualHash = try {
            EvidenceLedgerCodec.sha256(archive)
        } catch (_: IOException) {
            return RecoveryArchiveHealth(false, "archive read failed")
        }
        if (!EvidenceLedgerCodec.constantEquals(actualHash, expectedHash)) {
            return RecoveryArchiveHealth(false, "archive hash mismatch")
        }
        return RecoveryArchiveHealth(true)
    }
}
