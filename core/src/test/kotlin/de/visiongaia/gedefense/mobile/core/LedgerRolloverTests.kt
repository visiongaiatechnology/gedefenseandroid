package de.visiongaia.gedefense.mobile.core

import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.security.MessageDigest
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

internal object LedgerRolloverTests {
    private fun checkTrue(value: Boolean, message: String) {
        if (!value) throw AssertionError(message)
    }

    private fun checkEq(actual: Any?, expected: Any?, message: String) {
        if (actual != expected) throw AssertionError("$message: expected=$expected actual=$actual")
    }

    private const val MAX_BYTES = 1L shl 20
    private const val AT_MILLIS = 1_700_000_000_000L
    private val ARCHIVE = Regex("events\\.v3\\.\\d{13}-[0-9a-f]{16}\\.log")
    private val KEY: SecretKey = SecretKeySpec(ByteArray(32) { it.toByte() }, "HmacSHA256")

    fun runAll() {
        testCapacityRolloverAndAnchor()
        testAnchoredLegacyMigration()
        testTamperedFullLedgerIsNotRotated()
        testRecoverFullHealthyLedger()
        testArchiveRetention()
    }

    private fun testCapacityRolloverAndAnchor() {
        val dir = kotlin.io.path.createTempDirectory("gdm-rollover-").toFile()
        try {
            val file = File(dir, "events.v3.log")
            val ledger = EvidenceLedger(file, KEY, MAX_BYTES)
            checkTrue(ledger.open().ok, "fresh rollover ledger opens")
            var appended = 0
            var rolled = false
            while (appended < 800 && !rolled) {
                ledger.append(event("rollover", "x".repeat(2048)))
                appended++
                rolled = appended > 20 && file.length() in 1..8192L
            }
            checkTrue(rolled, "capacity rollover occurred")
            val health = ledger.verify()
            checkTrue(health.ok, "rotated ledger healthy")
            checkEq(health.records, 1L, "new segment sequence restarts at one")

            val text = file.readText()
            val header = text.substringBefore('\n')
            val fields = header.split('|')
            checkEq(fields[0], EvidenceLedgerRollover.HEADER_MAGIC, "rollover header magic")
            checkEq(fields[2], "rollover", "rollover header kind")
            checkTrue(fields[6].matches(Regex("[0-9a-f]{64}")), "header carries predecessor hash")
            checkTrue(fields[4].matches(Regex("[0-9a-f]{64}")), "header carries archive hash")
            checkTrue(fields[7].matches(Regex("[0-9a-f]{64}")), "header carries manifest hash")
            val head = EvidenceLedgerHead.read(file, KEY)
            checkTrue(head != null, "rollover head exists outside the evidence directory")
            val headState = head ?: throw AssertionError("rollover head missing")
            checkEq(headState.generation, 1L, "first rollover generation")
            checkEq(
                headState.headerSha256,
                EvidenceLedgerHead.headerSha256(header),
                "rollover head binds the active header",
            )

            val archives = archives(dir)
            checkEq(archives.size, 1, "one rotated archive")
            val archive = archives.single()
            checkTrue(!Files.isSameFile(archive.toPath(), file.toPath()), "archive is an independent copied file")
            val archiveLines = archive.readLines().filter { it.isNotBlank() }
            checkEq(archiveLines.last().substringAfterLast('|'), fields[6], "header anchors archive chain")
            checkEq(sha256(archive), fields[4], "header anchors archive bytes")
            checkTrue(
                dir.listFiles().orEmpty().none { it.name.startsWith(".events.v3.log.") && it.name.endsWith(".tmp") },
                "rollover staging files are removed",
            )
            val manifest = File(dir, archive.name + ".manifest")
            checkEq(sha256(manifest), fields[7], "header anchors manifest bytes")
            checkTrue(manifest.readText().contains("records="), "rollover manifest records count")

            val reopened = EvidenceLedger(file, KEY, MAX_BYTES)
            checkTrue(reopened.open().ok, "rotated ledger reopens")
            checkEq(reopened.verify().records, 1L, "rotated chain verifies")
            reopened.append(event("after-rollover", "second segment"))
            checkEq(reopened.verify().records, 2L, "append continues anchored chain")

            val backup = file.readBytes()
            val badBody = fields.toMutableList()
            badBody[6] = (if (badBody[6].first() == '0') "1" else "0") + badBody[6].substring(1)
            val badMac = EvidenceLedgerCodec.hmac(KEY, badBody.subList(0, 8).joinToString("|"))
            badBody[8] = badMac
            val badText = badBody.joinToString("|") + "\n" + text.substringAfter('\n')
            file.writeBytes(badText.toByteArray(Charsets.UTF_8))
            checkTrue(!reopened.verify().ok, "forged chain anchor rejected")

            file.writeBytes(backup)
            checkTrue(reopened.verify().ok, "restored ledger verifies")
            file.writeBytes(text.substringAfter('\n').toByteArray(Charsets.UTF_8))
            checkTrue(!reopened.verify().ok, "missing rollover header breaks anchor")
            file.writeBytes(backup)
            checkTrue(reopened.verify().ok, "restored header verifies again")

            val headFile = EvidenceLedgerHead.fileFor(file)
            val headBackup = headFile.readBytes()
            checkTrue(file.delete(), "active segment removed for rollback test")
            checkTrue(!reopened.verify().ok, "missing active segment fails the rollover head")
            file.writeBytes(backup)
            checkTrue(reopened.verify().ok, "restored active segment verifies")
            val tamperedHead = headBackup.copyOf()
            tamperedHead[tamperedHead.size / 2] = (tamperedHead[tamperedHead.size / 2].toInt() xor 0x01).toByte()
            headFile.writeBytes(tamperedHead)
            checkTrue(!reopened.verify().ok, "tampered rollover head is rejected")
            headFile.writeBytes(headBackup)
            checkTrue(reopened.verify().ok, "restored rollover head verifies")

            val unterminated = file.readBytes()
            file.writeBytes(unterminated.copyOf(unterminated.size - 1))
            checkTrue(!reopened.verify().ok, "unterminated final record is rejected")
            file.writeBytes(backup)
            checkTrue(reopened.verify().ok, "terminated ledger verifies again")

            val rotatedKey = SecretKeySpec(ByteArray(32) { (it + 91).toByte() }, "HmacSHA256")
            val rekeyedHealth = reopened.rotateAuthenticationKey(rotatedKey)
            checkTrue(rekeyedHealth.ok, "anchored ledger key rotation succeeds")
            val rekeyed = EvidenceLedger(file, rotatedKey, MAX_BYTES)
            checkTrue(rekeyed.open().ok, "rekeyed anchored ledger opens")
            checkEq(rekeyed.verify().records, 2L, "rekeyed anchored chain survives")
            checkTrue(!EvidenceLedger(file, KEY, MAX_BYTES).verify().ok, "old key rejected after rekey")
        } finally {
            cleanupEvidenceDir(dir)
        }
    }

    private fun testAnchoredLegacyMigration() {
        val dir = kotlin.io.path.createTempDirectory("gdm-anchored-legacy-").toFile()
        try {
            val file = File(dir, "events.v3.log")
            val legacy = EvidenceLedger(file, KEY, MAX_BYTES)
            checkTrue(legacy.open().ok, "legacy segment opens")
            repeat(3) { legacy.append(event("legacy", "plain")) }
            var appended = 3
            while (appended < 800 && !(appended > 20 && file.length() in 1..8192L)) {
                legacy.append(event("legacy", "x".repeat(2048)))
                appended++
            }
            checkTrue(file.readLines().first().startsWith("4H|"), "legacy segment rolled over")
            val protector = object : EvidencePayloadProtector {
                override fun protect(sequence: Long, atMillis: Long, plaintext: ByteArray): ByteArray =
                    plaintext.copyOf()

                override fun unprotect(sequence: Long, atMillis: Long, protectedPayload: ByteArray): ByteArray =
                    protectedPayload.copyOf()
            }
            val migrated = EvidenceLedger(file, KEY, MAX_BYTES, protector)
            val health = migrated.open()
            checkTrue(health.ok, "anchored legacy segment migrates under a protector")
            checkTrue(migrated.verify().ok, "migrated anchored segment verifies")
            checkTrue(file.readText().contains("3|"), "anchored segment now uses encrypted records")
        } finally {
            cleanupEvidenceDir(dir)
        }
    }

    private fun testTamperedFullLedgerIsNotRotated() {
        val dir = kotlin.io.path.createTempDirectory("gdm-full-tamper-").toFile()
        try {
            val file = File(dir, "events.v3.log")
            buildFullLedger(file)
            val ledger = EvidenceLedger(file, KEY, MAX_BYTES)
            val opened = ledger.open()
            checkTrue(opened.ok && opened.capacityExhausted, "full healthy ledger reports capacity")

            val bytes = file.readBytes()
            val index = bytes.size / 2
            bytes[index] = (bytes[index].toInt() xor 0x01).toByte()
            file.writeBytes(bytes)
            checkTrue(!EvidenceLedger(file, KEY, MAX_BYTES).verify().ok, "tamper detected")

            var rejected = false
            try {
                ledger.append(event("must-not-rotate", "full but corrupt"))
            } catch (_: EvidenceLedgerFullException) {
                throw AssertionError("corruption was misclassified as ledger-full")
            } catch (_: java.io.IOException) {
                rejected = true
            }
            checkTrue(rejected, "append rejected on tampered full ledger")
            checkEq(archives(dir).size, 0, "tampered full ledger was not rotated")
        } finally {
            cleanupEvidenceDir(dir)
        }
    }

    private fun testRecoverFullHealthyLedger() {
        val dir = kotlin.io.path.createTempDirectory("gdm-full-recover-").toFile()
        try {
            val file = File(dir, "events.v3.log")
            buildFullLedger(file)
            val ledger = EvidenceLedger(file, KEY, MAX_BYTES)
            val opened = ledger.open()
            checkTrue(opened.ok && opened.capacityExhausted, "full ledger is recoverable")
            val recovery = ledger.recover(File(dir, "recovery"), "Operator confirmed capacity recovery")
            checkTrue(recovery.archive.isFile && recovery.manifest.isFile, "capacity recovery archive published")
            checkTrue(
                !Files.isSameFile(recovery.archive.toPath(), file.toPath()),
                "recovery archive is an independent copied file",
            )
            checkTrue(ledger.verifyRecoveryArchive(recovery.manifest).ok, "capacity recovery manifest verifies")
            val fresh = ledger.verify()
            checkTrue(fresh.ok && fresh.records == 0L, "fresh anchored ledger healthy")
            val header = file.readLines().first().split('|')
            checkEq(header[2], "recovery", "recovery header is explicit")
            checkTrue(header[3].startsWith("recovery/"), "recovery header binds the archive path")
            checkTrue(header[4].matches(Regex("[0-9a-f]{64}")), "recovery header binds the archive hash")
            checkTrue(header[7].matches(Regex("[0-9a-f]{64}")), "recovery header binds the manifest hash")
            checkTrue(header[6].matches(Regex("[0-9a-f]{64}")), "recovery header anchors the verified prefix")

            val rotatedKey = SecretKeySpec(ByteArray(32) { (it + 17).toByte() }, "HmacSHA256")
            checkTrue(ledger.rotateAuthenticationKey(rotatedKey).ok, "header-only recovery segment rekeys")
            val rekeyed = EvidenceLedger(file, rotatedKey, MAX_BYTES)
            checkTrue(rekeyed.open().ok, "rekeyed recovery segment opens")
            checkEq(rekeyed.verify().records, 0L, "rekeyed recovery segment remains empty")

            val recoveryBackup = File(recovery.archive.parentFile, recovery.archive.name + ".bak")
            checkTrue(recovery.archive.renameTo(recoveryBackup), "recovery archive moved for binding test")
            checkTrue(!rekeyed.verify().ok, "missing recovery archive breaks the anchor")
            checkTrue(recoveryBackup.renameTo(recovery.archive), "recovery archive restored")
            checkTrue(rekeyed.verify().ok, "restored recovery archive verifies")

            var refused = false
            try {
                rekeyed.recover(File(dir, "recovery"), "Second recovery while already healthy")
            } catch (_: IllegalArgumentException) {
                refused = true
            }
            checkTrue(refused, "recovery refused for healthy non-full ledger")
        } finally {
            cleanupEvidenceDir(dir)
        }
    }

    private fun testArchiveRetention() {
        val dir = kotlin.io.path.createTempDirectory("gdm-retention-").toFile()
        try {
            val file = File(dir, "events.v3.log")
            val ledger = EvidenceLedger(file, KEY, MAX_BYTES)
            checkTrue(ledger.open().ok, "retention ledger opens")
            val seen = HashSet<String>()
            var created = 0
            var iterations = 0
            while (created < 5 && iterations < 2600) {
                ledger.append(event("retention", "x".repeat(2048)))
                iterations++
                val names = archives(dir).map { it.name }.toSet()
                val fresh = names - seen
                if (fresh.isNotEmpty()) {
                    created += fresh.size
                    seen.addAll(names)
                }
                checkTrue(names.size <= 4, "archive retention exceeds four segments")
            }
            checkTrue(created >= 5, "five rollovers exercised retention")
            checkTrue(archives(dir).size in 1..4, "bounded archive retention")
        } finally {
            cleanupEvidenceDir(dir)
        }
    }

    private fun buildFullLedger(file: File) {
        FileOutputStream(file, false).use { output ->
            var sequence = 1L
            var previous = EvidenceLedgerCodec.ZERO_HASH
            var remaining = MAX_BYTES
            while (remaining > 2000L) {
                val line = EvidenceLedgerCodec.encodeLegacyLine(
                    sequence,
                    event("capacity", "z".repeat(1024)),
                    previous,
                    KEY,
                )
                if (line.size > remaining) break
                output.write(line)
                previous = line.toString(Charsets.UTF_8).trimEnd('\n').substringAfterLast('|')
                sequence++
                remaining -= line.size
            }
            if (remaining > 0L) {
                val filler = exactFiller(sequence, previous, remaining.toInt())
                    ?: throw AssertionError("could not build exact full ledger")
                output.write(filler)
            }
            output.fd.sync()
        }
    }

    private fun exactFiller(sequence: Long, previous: String, target: Int): ByteArray? {
        val typeLength = base64Length("TEST".length)
        val severityLength = base64Length("INFO".length)
        for (subjectLength in 0..256) {
            for (detailLength in 0..2048) {
                val bodyLength = sequence.toString().length + 1 + AT_MILLIS.toString().length + 1 +
                    typeLength + 1 + severityLength + 1 + base64Length(subjectLength) + 1 +
                    base64Length(detailLength) + 1 + previous.length
                if (bodyLength + 1 + 64 + 1 != target) continue
                return EvidenceLedgerCodec.encodeLegacyLine(
                    sequence,
                    EvidenceEvent(
                        type = "TEST",
                        severity = "INFO",
                        subject = "s".repeat(subjectLength),
                        detail = "d".repeat(detailLength),
                        atMillis = AT_MILLIS,
                    ),
                    previous,
                    KEY,
                )
            }
        }
        return null
    }

    private fun base64Length(length: Int): Int {
        if (length == 0) return 0
        val remainder = length % 3
        return if (remainder == 0) (length / 3) * 4 else ((length + 2) / 3) * 4 - (3 - remainder)
    }

    private fun event(kind: String, detail: String) = EvidenceEvent(
        type = "TEST",
        severity = "INFO",
        subject = kind,
        detail = detail,
        atMillis = AT_MILLIS,
    )

    private fun cleanupEvidenceDir(dir: File) {
        dir.parentFile?.listFiles()
            ?.filter { it.isFile && it.name.startsWith("${dir.name}.") && it.name.endsWith(".head") }
            ?.forEach { it.delete() }
        dir.deleteRecursively()
    }

    private fun archives(dir: File): List<File> = dir.listFiles()
        .orEmpty()
        .filter { it.isFile && ARCHIVE.matches(it.name) && File(dir, it.name + ".manifest").isFile }
        .sortedBy { it.name }

    private fun sha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(8192)
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                if (read > 0) digest.update(buffer, 0, read)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}
