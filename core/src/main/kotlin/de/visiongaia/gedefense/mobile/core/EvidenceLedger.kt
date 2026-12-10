package de.visiongaia.gedefense.mobile.core

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.file.Files
import javax.crypto.SecretKey

/**
 * Bounded, append-only, HMAC-chained evidence ledger.
 *
 * Format v3 adds per-record authenticated encryption while retaining the independent HMAC chain.
 * A full, healthy segment is rotated into an authenticated archive before a new anchored segment is
 * published. Unhealthy or corrupted segments are never rotated: they fail closed until an operator
 * explicitly archives them through [recover].
 */
class EvidenceLedger(
    private val file: File,
    private val key: SecretKey,
    private val maxBytes: Long = 16L shl 20,
    private val protector: EvidencePayloadProtector? = null,
) : EvidenceStore {
    private enum class Format { EMPTY, LEGACY_V2, ENCRYPTED_V3 }

    private data class VerifyState(
        val health: LedgerHealth,
        val lastHash: String,
        val length: Long,
        val format: Format,
        val anchored: Boolean,
        val headerSha256: String = EvidenceLedgerCodec.ZERO_HASH,
        val headerAnchor: String = EvidenceLedgerCodec.ZERO_HASH,
    )

    private data class TailLine(
        val line: String,
        val sequence: Long,
        val previous: String,
        val encrypted: Boolean,
        val lineNo: Long,
    )

    /** Bounded FIFO of lines that already passed [verifyLine] in the same scan. */
    private class TailCollector(private val limit: Int) {
        private val lines = ArrayDeque<TailLine>(limit)

        fun accept(line: TailLine) {
            if (lines.size == limit) lines.removeFirst()
            lines.addLast(line)
        }

        fun lines(): List<TailLine> = lines.toList()
    }

    private val lock = Any()
    private var seq = 0L
    private var prev = EvidenceLedgerCodec.ZERO_HASH
    private var expectedLength = 0L
    private var opened = false

    init {
        require(maxBytes in (1L shl 20)..(128L shl 20))
    }

    override fun open(): LedgerHealth = synchronized(lock) {
        var verified = verifyState()
        if (verified.health.ok && verified.format == Format.LEGACY_V2 &&
            protector != null && verified.health.records > 0L
        ) {
            try {
                migrateLegacyLedger()
                verified = verifyState()
            } catch (_: Exception) {
                opened = false
                return@synchronized LedgerHealth(false, verified.health.records, "evidence encryption migration failed")
            }
        }
        if (verified.health.ok) {
            try {
                ensureHead(verified)
            } catch (_: Exception) {
                opened = false
                return@synchronized LedgerHealth(
                    false,
                    verified.health.records,
                    "evidence rollover head write failed",
                )
            }
            seq = verified.health.records
            prev = verified.lastHash
            expectedLength = verified.length
            opened = true
        } else {
            opened = false
        }
        verified.health
    }

    override fun append(event: EvidenceEvent) = synchronized(lock) {
        EvidenceLedgerCodec.validateEvent(event)
        if (!opened) {
            val health = open()
            check(health.ok) { "evidence ledger degraded: ${health.reason}" }
        }
        var actualLength = currentLength()
        check(actualLength == expectedLength) { "evidence ledger changed outside writer" }
        if (actualLength > 0L && !EvidenceLedgerCodec.hasTrailingRecordSeparator(file)) {
            throw IOException("evidence ledger record terminator missing")
        }
        var bytes = if (actualLength < maxBytes) {
            encodeLine(seq + 1L, event, prev)
        } else {
            null
        }
        if (bytes == null || actualLength + bytes.size > maxBytes) {
            rolloverLocked(actualLength)
            actualLength = currentLength()
            check(actualLength == expectedLength) { "evidence ledger changed outside writer" }
            bytes = encodeLine(seq + 1L, event, prev)
        }
        if (actualLength + bytes.size > maxBytes) {
            throw EvidenceLedgerFullException("verified rollover segment cannot accommodate the next event")
        }
        file.parentFile?.let { require(it.mkdirs() || it.isDirectory) }
        try {
            FileOutputStream(file, true).use { output ->
                output.write(bytes)
                output.fd.sync()
            }
        } catch (error: Throwable) {
            // A torn append must not leave an unterminated record that later verifies. Restore the
            // exact durable length; if truncation itself fails, the next expectedLength check
            // still fails closed.
            try {
                if (file.exists() && file.length() > actualLength) {
                    RandomAccessFile(file, "rw").use { it.setLength(actualLength) }
                }
            } catch (_: Throwable) {
                // Preserve the original write error; recovery remains explicit.
            }
            throw error
        }
        val line = bytes.toString(Charsets.UTF_8).trimEnd('\n')
        seq += 1L
        prev = line.substringAfterLast('|')
        expectedLength = actualLength + bytes.size
    }

    /**
     * Returns at most [limit] most recent events from a fully re-verified ledger snapshot.
     *
     * The bound applies to the returned rows only: the complete active segment is authenticated,
     * decrypted and chain-checked through the same codec used by [verify], so a corrupted,
     * truncated, re-ordered or partially written segment yields an empty list instead of a partial
     * tail. The method is read-only and never opens, rolls over, migrates or mutates writer state.
     *
     * A local device that can write the app-private ledger and also holds the HMAC key can always
     * forge a new self-consistent ledger; this method detects inconsistency, not a compromised
     * key store.
     */
    fun tailEvents(limit: Int): List<EvidenceEvent> = synchronized(lock) {
        if (limit <= 0) return emptyList()
        val collector = TailCollector(minOf(limit, MAX_TAIL_EVENTS))
        val verified = try {
            verifyState(collector)
        } catch (_: Exception) {
            return emptyList()
        }
        if (!verified.health.ok) return emptyList()
        try {
            collector.lines().map(::decodeVerifiedTailLine)
        } catch (_: Exception) {
            emptyList()
        }
    }

    /**
     * Atomically re-authenticates an already verified ledger under a new HMAC key.
     *
     * Payload bytes (including encrypted v3 records) are preserved exactly; only the independent
     * HMAC chain is rebuilt. Archive manifests are hash-bound by the active header, so they remain
     * valid across a key rotation without rewriting historical encrypted payloads.
     */
    fun rotateAuthenticationKey(newKey: SecretKey): LedgerHealth = synchronized(lock) {
        val verified = verifyState()
        if (!verified.health.ok) return@synchronized verified.health
        if (!file.exists() || (verified.health.records == 0L && !verified.anchored)) {
            return@synchronized verified.health
        }

        val parent = file.parentFile
            ?: return@synchronized LedgerHealth(false, verified.health.records, "evidence parent missing")
        if (!(parent.mkdirs() || parent.isDirectory)) {
            return@synchronized LedgerHealth(false, verified.health.records, "evidence parent unavailable")
        }
        val previousHead = try {
            EvidenceLedgerHead.read(file, key)
        } catch (_: Exception) {
            return@synchronized LedgerHealth(false, verified.health.records, "evidence rekey head invalid")
        }
        val temp = Files.createTempFile(parent.toPath(), ".${file.name}.rekey-", ".tmp").toFile()
        var previous = EvidenceLedgerCodec.ZERO_HASH
        var records = 0L
        var newHeaderLine: String? = null
        try {
            FileOutputStream(temp, false).use { output ->
                EvidenceLedgerCodec.boundedLines(file, EvidenceLedgerCodec.MAX_LINE_BYTES) { line ->
                    val fields = line.split('|')
                    val body = when {
                        fields.firstOrNull() == EvidenceLedgerRollover.HEADER_MAGIC && fields.size == 9 ->
                            fields.subList(0, 8).joinToString("|")
                        fields.firstOrNull() == EvidenceLedgerCodec.RECORD_VERSION_V3 && fields.size == 6 ->
                            listOf(fields[0], fields[1], fields[2], fields[3], previous).joinToString("|")
                        fields.size == 8 ->
                            listOf(fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], previous)
                                .joinToString("|")
                        else -> throw IOException("evidence rekey format mismatch")
                    }
                    val nextMac = EvidenceLedgerCodec.hmac(newKey, body)
                    val newLine = "$body|$nextMac"
                    output.write("$newLine\n".toByteArray(Charsets.UTF_8))
                    // The header MAC is not part of the event chain. Subsequent records chain from
                    // the header's archived last-hash field, not from the header authentication tag.
                    if (fields.firstOrNull() == EvidenceLedgerRollover.HEADER_MAGIC) {
                        newHeaderLine = newLine
                        previous = fields[6]
                    } else {
                        previous = nextMac
                    }
                    if (fields.firstOrNull() != EvidenceLedgerRollover.HEADER_MAGIC) records++
                    if (temp.length() > maxBytes) throw IOException("evidence rekey exceeds size limit")
                }
                output.fd.sync()
            }
            val candidateHealth = EvidenceLedger(temp, newKey, maxBytes, protector).verify()
            if (!candidateHealth.ok || candidateHealth.records != records) {
                return@synchronized LedgerHealth(false, records, "evidence rekey verification failed")
            }
            DurableAtomicFiles.replace(temp, file)
            try {
                val headerLine = newHeaderLine
                if (headerLine != null) {
                    val headerFields = headerLine.split('|')
                    EvidenceLedgerHead.write(
                        file,
                        newKey,
                        EvidenceLedgerHead.State(
                            generation = previousHead?.generation ?: 1L,
                            headerSha256 = EvidenceLedgerHead.headerSha256(headerLine),
                            lastHash = headerFields[6],
                            created = System.currentTimeMillis(),
                        ),
                    )
                } else if (previousHead != null) {
                    EvidenceLedgerHead.write(file, newKey, previousHead.copy(created = System.currentTimeMillis()))
                }
            } catch (_: Exception) {
                opened = false
                return@synchronized LedgerHealth(false, records, "evidence rekey head update failed")
            }
            opened = false
            candidateHealth
        } catch (_: Exception) {
            LedgerHealth(false, records, "evidence rekey failed")
        } finally {
            if (temp.exists()) temp.delete()
        }
    }

    override fun verify(): LedgerHealth = synchronized(lock) {
        val verified = verifyState()
        if (verified.health.ok) {
            seq = verified.health.records
            prev = verified.lastHash
            expectedLength = verified.length
            opened = true
        } else {
            opened = false
        }
        verified.health
    }

    override fun recover(archiveDir: File, reason: String): RecoveryResult = synchronized(lock) {
        require(reason.trim().length in 8..512)
        val verified = verifyState()
        val capacityBlocked = verified.health.ok && verified.health.capacityExhausted
        require(!verified.health.ok || capacityBlocked) {
            "recovery refused: ledger is healthy and within capacity"
        }
        val parent = file.parentFile ?: throw IOException("evidence parent missing")
        require(parent.mkdirs() || parent.isDirectory)
        val parentCanonical = parent.canonicalFile
        val archiveDirCanonical = archiveDir.canonicalFile
        if (archiveDirCanonical.parentFile != parentCanonical ||
            !archiveDirCanonical.name.matches(Regex("[A-Za-z0-9_-]{1,64}"))
        ) {
            throw IOException("recovery archive directory must be a direct child of the evidence directory")
        }
        val recovery = EvidenceRecoveryArchive.create(
            archiveDir = archiveDirCanonical,
            source = file,
            reason = reason,
            invalidLine = verified.health.invalidLine ?: 0L,
            key = key,
            maxBytes = maxBytes,
        )
        val archiveRef = "${archiveDirCanonical.name}/${recovery.archive.name}"
        val manifestSha256 = EvidenceLedgerCodec.sha256(recovery.manifest)
        val header = EvidenceLedgerRollover.writeRecoveryHeader(
            key = key,
            lastHash = verified.lastHash,
            records = verified.health.records,
            archiveRef = archiveRef,
            archiveSha256 = recovery.sha256,
            manifestSha256 = manifestSha256,
        )

        val temp = Files.createTempFile(parent.toPath(), ".${file.name}.new-", ".tmp").toFile()
        try {
            FileOutputStream(temp, false).use { output ->
                output.write(header)
                output.fd.sync()
            }
            val stagedFresh = EvidenceLedger(temp, key, maxBytes, protector).verify()
            if (!stagedFresh.ok || stagedFresh.records != 0L) {
                throw IOException(
                    "fresh evidence candidate verification failed: ${stagedFresh.reason ?: "records=${stagedFresh.records}"}",
                )
            }
            val previousHead = try {
                EvidenceLedgerHead.read(file, key)
            } catch (_: Exception) {
                null
            }
            val headerLine = String(header, Charsets.UTF_8).trimEnd('\n')
            EvidenceLedgerHead.write(
                file,
                key,
                EvidenceLedgerHead.State(
                    generation = (previousHead?.generation ?: 0L) + 1L,
                    headerSha256 = EvidenceLedgerHead.headerSha256(headerLine),
                    lastHash = verified.lastHash,
                    created = System.currentTimeMillis(),
                ),
            )
            DurableAtomicFiles.replace(temp, file)
        } finally {
            if (temp.exists()) temp.delete()
        }

        val fresh = verifyState()
        if (!fresh.health.ok || fresh.health.records != 0L) {
            opened = false
            throw IOException("fresh evidence ledger verification failed")
        }
        seq = 0L
        prev = verified.lastHash
        expectedLength = fresh.length
        opened = true
        recovery
    }

    override fun verifyRecoveryArchive(manifest: File): RecoveryArchiveHealth =
        EvidenceRecoveryArchive.verify(manifest, maxBytes, key)

    private fun rolloverLocked(actualLength: Long) {
        val verified = verifyState()
        if (!verified.health.ok || verified.length != actualLength || verified.health.records <= 0L) {
            val detail = verified.health.reason ?: "ledger unhealthy"
            throw IOException("evidence ledger rollover refused: $detail")
        }
        val previousHead = EvidenceLedgerHead.read(file, key)
        val rotation = EvidenceLedgerRollover.rotate(
            file = file,
            key = key,
            maxBytes = maxBytes,
            lastHash = verified.lastHash,
            records = verified.health.records,
        )
        val headerLine = String(rotation.header, Charsets.UTF_8).trimEnd('\n')
        EvidenceLedgerHead.write(
            file,
            key,
            EvidenceLedgerHead.State(
                generation = (previousHead?.generation ?: 0L) + 1L,
                headerSha256 = EvidenceLedgerHead.headerSha256(headerLine),
                lastHash = rotation.anchorLastHash,
                created = System.currentTimeMillis(),
            ),
        )
        seq = 0L
        prev = rotation.anchorLastHash
        expectedLength = file.length()
        opened = true
    }

    private fun verifyState(tail: TailCollector? = null): VerifyState {
        val parent = file.parentFile
        val head = try {
            EvidenceLedgerHead.read(file, key)
        } catch (_: Exception) {
            return VerifyState(
                LedgerHealth(false, 0L, "rollover head invalid"),
                EvidenceLedgerCodec.ZERO_HASH,
                if (file.exists()) file.length() else 0L,
                Format.EMPTY,
                false,
            )
        }
        if (!file.exists()) {
            if (head != null) {
                return VerifyState(
                    LedgerHealth(false, 0L, "rollover head mismatch"),
                    EvidenceLedgerCodec.ZERO_HASH,
                    0L,
                    Format.EMPTY,
                    false,
                )
            }
            if (parent != null && EvidenceLedgerRollover.hasCompletedArchives(parent)) {
                return VerifyState(
                    LedgerHealth(false, 0L, "rollover anchor missing", 0L),
                    EvidenceLedgerCodec.ZERO_HASH,
                    0L,
                    Format.EMPTY,
                    false,
                )
            }
            return VerifyState(
                LedgerHealth(true, 0L),
                EvidenceLedgerCodec.ZERO_HASH,
                0L,
                Format.EMPTY,
                false,
            )
        }
        val length = file.length()
        if (length > maxBytes + EvidenceLedgerCodec.MAX_LINE_BYTES) {
            return VerifyState(
                LedgerHealth(false, 0L, "ledger exceeds size limit"),
                EvidenceLedgerCodec.ZERO_HASH,
                length,
                Format.EMPTY,
                false,
            )
        }
        val oversized = length > maxBytes
        val terminated = length == 0L || EvidenceLedgerCodec.hasTrailingRecordSeparator(file)
        if (length == 0L && (head != null ||
                (parent != null && EvidenceLedgerRollover.hasCompletedArchives(parent)))
        ) {
            return VerifyState(
                LedgerHealth(false, 0L, "rollover head mismatch", 0L),
                EvidenceLedgerCodec.ZERO_HASH,
                0L,
                Format.EMPTY,
                false,
            )
        }
        var expectedSeq = 1L
        var previous = EvidenceLedgerCodec.ZERO_HASH
        var lineNo = 0L
        var detectedFormat = Format.EMPTY
        var anchored = false
        var headerSha256 = EvidenceLedgerCodec.ZERO_HASH
        var headerAnchor = EvidenceLedgerCodec.ZERO_HASH
        try {
            EvidenceLedgerCodec.boundedLines(file, EvidenceLedgerCodec.MAX_LINE_BYTES) { line ->
                lineNo++
                if (lineNo == 1L && EvidenceLedgerRollover.isHeader(line)) {
                    val anchor = if (parent == null) {
                        null
                    } else {
                        EvidenceLedgerRollover.verifyHeader(line, parent, key, maxBytes)
                    }
                    previous = anchor ?: throw LedgerInvalid("rollover anchor invalid", 1L)
                    headerAnchor = previous
                    headerSha256 = EvidenceLedgerHead.headerSha256(line)
                    anchored = true
                } else {
                    val parsed = verifyLine(line, expectedSeq, previous, lineNo)
                    if (detectedFormat == Format.EMPTY) detectedFormat = parsed.first
                    else if (detectedFormat != parsed.first) throw LedgerInvalid("mixed ledger formats", lineNo)
                    tail?.accept(
                        TailLine(
                            line = line,
                            sequence = expectedSeq,
                            previous = previous,
                            encrypted = parsed.first == Format.ENCRYPTED_V3,
                            lineNo = lineNo,
                        ),
                    )
                    previous = parsed.second
                    expectedSeq++
                }
            }
        } catch (error: LedgerInvalid) {
            return VerifyState(
                LedgerHealth(false, expectedSeq - 1L, error.message, error.line),
                previous,
                length,
                detectedFormat,
                anchored,
            )
        } catch (_: LineTooLong) {
            return VerifyState(
                LedgerHealth(false, expectedSeq - 1L, "line exceeds limit", lineNo + 1L),
                previous,
                length,
                detectedFormat,
                anchored,
            )
        } catch (_: IOException) {
            return VerifyState(
                LedgerHealth(false, expectedSeq - 1L, "ledger read failed", lineNo + 1L),
                previous,
                length,
                detectedFormat,
                anchored,
            )
        }
        val capacityExhausted = length >= maxBytes ||
            length + EvidenceLedgerCodec.MAX_LINE_BYTES > maxBytes
        val headMatches = head == null ||
            (anchored && headerSha256 == head.headerSha256 && headerAnchor == head.lastHash)
        return when {
            oversized -> VerifyState(
                LedgerHealth(false, expectedSeq - 1L, "ledger exceeds size limit"),
                previous,
                length,
                detectedFormat,
                anchored,
                headerSha256,
                headerAnchor,
            )
            !terminated -> VerifyState(
                LedgerHealth(false, expectedSeq - 1L, "ledger record terminator missing"),
                previous,
                length,
                detectedFormat,
                anchored,
                headerSha256,
                headerAnchor,
            )
            !headMatches -> VerifyState(
                LedgerHealth(false, expectedSeq - 1L, "rollover head mismatch"),
                previous,
                length,
                detectedFormat,
                anchored,
                headerSha256,
                headerAnchor,
            )
            else -> VerifyState(
                LedgerHealth(true, expectedSeq - 1L, capacityExhausted = capacityExhausted),
                previous,
                length,
                detectedFormat,
                anchored,
                headerSha256,
                headerAnchor,
            )
        }
    }

    private fun ensureHead(verified: VerifyState) {
        if (!verified.anchored || verified.headerSha256 == EvidenceLedgerCodec.ZERO_HASH) return
        if (EvidenceLedgerHead.read(file, key) != null) return
        EvidenceLedgerHead.write(
            file,
            key,
            EvidenceLedgerHead.State(
                generation = 1L,
                headerSha256 = verified.headerSha256,
                lastHash = verified.headerAnchor,
                created = System.currentTimeMillis(),
            ),
        )
    }

    private fun verifyLine(line: String, expectedSeq: Long, previous: String, lineNo: Long): Pair<Format, String> {
        val parsed = EvidenceLedgerCodec.verifyLine(line, expectedSeq, previous, lineNo, key, protector)
        return if (parsed.first) Format.ENCRYPTED_V3 to parsed.second else Format.LEGACY_V2 to parsed.second
    }

    /**
     * Decodes one [TailLine] that [verifyLine] already authenticated in this scan.
     *
     * The codec's verification entry point intentionally discards the decoded event, and the codec
     * must not be modified here. This helper therefore repeats only the tail-window decode (never
     * the HMAC/chain decision) for at most [MAX_TAIL_EVENTS] rows and fails closed on any mismatch.
     */
    private fun decodeVerifiedTailLine(item: TailLine): EvidenceEvent {
        val fields = item.line.split('|')
        if (!item.encrypted) {
            if (fields.size != 8) throw LedgerInvalid("invalid field count", item.lineNo)
            return EvidenceLedgerCodec.decodeLegacyEvent(fields, item.lineNo)
        }
        if (fields.size != 6) throw LedgerInvalid("invalid field count", item.lineNo)
        val sequence = fields[1].toLongOrNull() ?: throw LedgerInvalid("invalid sequence", item.lineNo)
        val atMillis = fields[2].toLongOrNull() ?: throw LedgerInvalid("invalid timestamp", item.lineNo)
        if (sequence != item.sequence || fields[4] != item.previous) {
            throw LedgerInvalid("chain mismatch", item.lineNo)
        }
        val activeProtector = protector ?: throw LedgerInvalid("encrypted ledger protector unavailable", item.lineNo)
        val protectedBytes = EvidenceLedgerCodec.decodeB64(fields[3], item.lineNo)
        val plaintext = try {
            activeProtector.unprotect(sequence, atMillis, protectedBytes)
        } catch (_: Exception) {
            throw LedgerInvalid("evidence decryption failed", item.lineNo)
        } finally {
            protectedBytes.fill(0)
        }
        try {
            val event = EvidenceLedgerCodec.decodeEvent(plaintext, item.lineNo)
            if (event.atMillis != atMillis) throw LedgerInvalid("evidence timestamp mismatch", item.lineNo)
            return event
        } finally {
            plaintext.fill(0)
        }
    }

    private fun migrateLegacyLedger() {
        val activeProtector = protector ?: return
        val parent = file.parentFile ?: throw IOException("evidence parent missing")
        require(parent.mkdirs() || parent.isDirectory)
        val temp = Files.createTempFile(parent.toPath(), ".${file.name}.enc-", ".tmp").toFile()
        var previous = EvidenceLedgerCodec.ZERO_HASH
        var expectedSeq = 1L
        var lineNo = 0L
        try {
            FileOutputStream(temp, false).use { output ->
                EvidenceLedgerCodec.boundedLines(file, EvidenceLedgerCodec.MAX_LINE_BYTES) { line ->
                    lineNo++
                    if (lineNo == 1L && EvidenceLedgerRollover.isHeader(line)) {
                        val headerFields = line.split('|')
                        if (headerFields.size != 9 || !EvidenceLedgerCodec.HEX_64.matches(headerFields[6])) {
                            throw IOException("legacy evidence header format mismatch")
                        }
                        output.write("$line\n".toByteArray(Charsets.UTF_8))
                        previous = headerFields[6]
                    } else {
                        val fields = line.split('|')
                        if (fields.size != 8) {
                            throw IOException("legacy evidence migration format mismatch")
                        }
                        val sequence = fields[0].toLongOrNull()
                            ?: throw IOException("legacy evidence sequence invalid")
                        if (sequence != expectedSeq || fields[6] != previous) {
                            throw IOException("legacy evidence chain mismatch")
                        }
                        val body = fields.subList(0, 7).joinToString("|")
                        if (!EvidenceLedgerCodec.constantEquals(EvidenceLedgerCodec.hmac(key, body), fields[7])) {
                            throw IOException("legacy evidence authentication failed")
                        }
                        val event = EvidenceLedgerCodec.decodeLegacyEvent(fields, expectedSeq)
                        val encrypted = EvidenceLedgerCodec.encodeEncryptedLine(
                            sequence, event, previous, key, activeProtector,
                        )
                        output.write(encrypted)
                        previous = encrypted.toString(Charsets.UTF_8).trimEnd('\n').substringAfterLast('|')
                        expectedSeq++
                    }
                    if (temp.length() > maxBytes) throw IOException("encrypted evidence migration exceeds size limit")
                }
                output.fd.sync()
            }
            val candidate = EvidenceLedger(temp, key, maxBytes, activeProtector).verify()
            if (!candidate.ok || candidate.records != expectedSeq - 1L) {
                throw IOException("encrypted evidence migration verification failed")
            }
            DurableAtomicFiles.replace(temp, file)
        } finally {
            if (temp.exists()) temp.delete()
        }
    }

    private fun encodeLine(sequence: Long, event: EvidenceEvent, previous: String): ByteArray {
        val activeProtector = protector
        return if (activeProtector == null) {
            EvidenceLedgerCodec.encodeLegacyLine(sequence, event, previous, key)
        } else {
            EvidenceLedgerCodec.encodeEncryptedLine(sequence, event, previous, key, activeProtector)
        }
    }

    private fun currentLength(): Long = if (file.exists()) file.length() else 0L

    companion object {
        /** Hard upper bound for [tailEvents]; the witness coordinator asks for 64. */
        const val MAX_TAIL_EVENTS = 256
    }
}
