package de.visiongaia.gedefense.mobile.core

import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.SecretKey

internal class LedgerInvalid(message: String, val line: Long) : IOException(message)
internal class LineTooLong : IOException()

internal object EvidenceLedgerCodec {
    const val RECORD_VERSION_V3 = "3"
    const val MAX_LINE_BYTES = 24 * 1024
    const val ZERO_HASH = "0000000000000000000000000000000000000000000000000000000000000000"
    const val MAX_RECOVERY_MANIFEST_BYTES = 8192L

    private const val MAX_TYPE_BYTES = 320
    private const val MAX_SEVERITY_BYTES = 96
    private const val MAX_SUBJECT_BYTES = 1024
    private const val MAX_DETAIL_BYTES = 8192
    private const val MAX_EVENT_PLAINTEXT_BYTES = 12 * 1024
    private val EVENT_MAGIC = "VGTEVT01".toByteArray(StandardCharsets.US_ASCII)
    private val EVENT_MIN_BYTES = EVENT_MAGIC.size + 8 + (4 * 4)
    val HEX_64 = Regex("[0-9a-f]{64}")

    fun encodeLegacyLine(
        sequence: Long,
        event: EvidenceEvent,
        previous: String,
        key: SecretKey,
    ): ByteArray {
        val body = listOf(
            sequence.toString(),
            event.atMillis.toString(),
            b64(event.type),
            b64(event.severity),
            b64(event.subject),
            b64(event.detail),
            previous,
        ).joinToString("|")
        return "$body|${hmac(key, body)}\n".toByteArray(StandardCharsets.UTF_8)
    }

    fun encodeEncryptedLine(
        sequence: Long,
        event: EvidenceEvent,
        previous: String,
        key: SecretKey,
        protector: EvidencePayloadProtector,
    ): ByteArray {
        val plaintext = encodeEvent(event)
        val protectedPayload = try {
            protector.protect(sequence, event.atMillis, plaintext)
        } finally {
            plaintext.fill(0)
        }
        return try {
            val body = listOf(
                RECORD_VERSION_V3,
                sequence.toString(),
                event.atMillis.toString(),
                Base64.getUrlEncoder().withoutPadding().encodeToString(protectedPayload),
                previous,
            ).joinToString("|")
            "$body|${hmac(key, body)}\n".toByteArray(StandardCharsets.UTF_8)
        } finally {
            protectedPayload.fill(0)
        }
    }

    fun verifyLine(
        line: String,
        expectedSeq: Long,
        previous: String,
        lineNo: Long,
        key: SecretKey,
        protector: EvidencePayloadProtector?,
    ): Pair<Boolean, String> {
        val fields = line.split('|')
        val encrypted = fields.firstOrNull() == RECORD_VERSION_V3 && fields.size == 6
        return if (encrypted) {
            val sequence = fields[1].toLongOrNull() ?: throw LedgerInvalid("invalid sequence", lineNo)
            val atMillis = fields[2].toLongOrNull() ?: throw LedgerInvalid("invalid timestamp", lineNo)
            if (sequence != expectedSeq || fields[4] != previous) throw LedgerInvalid("chain mismatch", lineNo)
            val body = fields.subList(0, 5).joinToString("|")
            if (!constantEquals(hmac(key, body), fields[5])) throw LedgerInvalid("authentication failed", lineNo)
            val activeProtector = protector ?: throw LedgerInvalid("encrypted ledger protector unavailable", lineNo)
            val protectedBytes = decodeB64(fields[3], lineNo)
            val plaintext = try {
                activeProtector.unprotect(sequence, atMillis, protectedBytes)
            } catch (_: Exception) {
                throw LedgerInvalid("evidence decryption failed", lineNo)
            } finally {
                protectedBytes.fill(0)
            }
            try {
                val event = decodeEvent(plaintext, lineNo)
                if (event.atMillis != atMillis) throw LedgerInvalid("evidence timestamp mismatch", lineNo)
            } finally {
                plaintext.fill(0)
            }
            true to fields[5]
        } else {
            if (fields.size != 8) throw LedgerInvalid("invalid field count", lineNo)
            val sequence = fields[0].toLongOrNull() ?: throw LedgerInvalid("invalid sequence", lineNo)
            if (sequence != expectedSeq || fields[6] != previous) throw LedgerInvalid("chain mismatch", lineNo)
            val body = fields.subList(0, 7).joinToString("|")
            if (!constantEquals(hmac(key, body), fields[7])) throw LedgerInvalid("authentication failed", lineNo)
            decodeLegacyEvent(fields, lineNo)
            false to fields[7]
        }
    }

    fun decodeEvent(payload: ByteArray, lineNo: Long): EvidenceEvent {
        if (payload.size !in EVENT_MIN_BYTES..MAX_EVENT_PLAINTEXT_BYTES) {
            throw LedgerInvalid("evidence payload size invalid", lineNo)
        }
        try {
            DataInputStream(ByteArrayInputStream(payload)).use { input ->
                val eventMagic = ByteArray(EVENT_MAGIC.size).also(input::readFully)
                if (!MessageDigest.isEqual(eventMagic, EVENT_MAGIC)) {
                    throw LedgerInvalid("evidence payload magic mismatch", lineNo)
                }
                val atMillis = input.readLong()
                val event = EvidenceEvent(
                    type = readString(input, MAX_TYPE_BYTES),
                    severity = readString(input, MAX_SEVERITY_BYTES),
                    subject = readString(input, MAX_SUBJECT_BYTES),
                    detail = readString(input, MAX_DETAIL_BYTES),
                    atMillis = atMillis,
                )
                if (input.read() != -1) throw LedgerInvalid("evidence payload trailing bytes", lineNo)
                validateEvent(event)
                return event
            }
        } catch (error: LedgerInvalid) {
            throw error
        } catch (_: Exception) {
            throw LedgerInvalid("evidence payload decode failed", lineNo)
        }
    }

    fun decodeLegacyEvent(fields: List<String>, lineNo: Long): EvidenceEvent {
        try {
            val event = EvidenceEvent(
                type = String(Base64.getUrlDecoder().decode(fields[2]), StandardCharsets.UTF_8),
                severity = String(Base64.getUrlDecoder().decode(fields[3]), StandardCharsets.UTF_8),
                subject = String(Base64.getUrlDecoder().decode(fields[4]), StandardCharsets.UTF_8),
                detail = String(Base64.getUrlDecoder().decode(fields[5]), StandardCharsets.UTF_8),
                atMillis = fields[1].toLongOrNull() ?: throw LedgerInvalid("invalid timestamp", lineNo),
            )
            validateEvent(event)
            return event
        } catch (error: LedgerInvalid) {
            throw error
        } catch (_: Exception) {
            throw LedgerInvalid("legacy evidence payload invalid", lineNo)
        }
    }

    fun validateEvent(event: EvidenceEvent) {
        require(event.type.length in 1..80)
        require(event.severity.length in 1..24)
        require(event.subject.length <= 256)
        require(event.detail.length <= 2048)
        require(event.atMillis > 0L)
    }

    fun decodeB64(value: String, lineNo: Long): ByteArray = try {
        Base64.getUrlDecoder().decode(value)
    } catch (_: IllegalArgumentException) {
        throw LedgerInvalid("evidence encoding invalid", lineNo)
    }

    fun constantEquals(left: String, right: String): Boolean = MessageDigest.isEqual(
        left.toByteArray(StandardCharsets.US_ASCII),
        right.toByteArray(StandardCharsets.US_ASCII),
    )

    fun hasTrailingRecordSeparator(file: File): Boolean {
        if (!file.isFile || file.length() == 0L) return true
        RandomAccessFile(file, "r").use { input ->
            input.seek(input.length() - 1L)
            return input.read() == '\n'.code
        }
    }

    fun boundedLines(source: File, maxLine: Int, accept: (String) -> Unit) {
        BufferedInputStream(FileInputStream(source), 8192).use { input ->
            val line = ByteArrayOutputStream(minOf(maxLine, 512))
            while (true) {
                val value = input.read()
                if (value < 0) {
                    if (line.size() > 0) accept(line.toString(StandardCharsets.UTF_8.name()))
                    break
                }
                if (value == 10) {
                    accept(line.toString(StandardCharsets.UTF_8.name()))
                    line.reset()
                    continue
                }
                if (value != 13) {
                    if (line.size() >= maxLine) throw LineTooLong()
                    line.write(value)
                }
            }
        }
    }

    fun hmac(key: SecretKey, body: String): String =
        hex(BoundedSecretKeyCrypto.execute(key) {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(key)
            mac.doFinal(body.toByteArray(StandardCharsets.UTF_8))
        })

    fun b64(value: String): String = Base64.getUrlEncoder().withoutPadding()
        .encodeToString(value.toByteArray(StandardCharsets.UTF_8))

    fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    fun sha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { input ->
            val buffer = ByteArray(8192)
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                if (read > 0) digest.update(buffer, 0, read)
            }
            buffer.fill(0)
        }
        return hex(digest.digest())
    }

    fun sha256(bytes: ByteArray): String = hex(MessageDigest.getInstance("SHA-256").digest(bytes))

    private fun encodeEvent(event: EvidenceEvent): ByteArray {
        validateEvent(event)
        return ByteArrayOutputStream(256).use { bytes ->
            DataOutputStream(bytes).use { output ->
                output.write(EVENT_MAGIC)
                output.writeLong(event.atMillis)
                writeString(output, event.type, MAX_TYPE_BYTES)
                writeString(output, event.severity, MAX_SEVERITY_BYTES)
                writeString(output, event.subject, MAX_SUBJECT_BYTES)
                writeString(output, event.detail, MAX_DETAIL_BYTES)
                output.flush()
            }
            bytes.toByteArray()
        }
    }

    private fun writeString(output: DataOutputStream, value: String, maxBytes: Int) {
        val bytes = value.toByteArray(StandardCharsets.UTF_8)
        require(bytes.size <= maxBytes)
        output.writeInt(bytes.size)
        output.write(bytes)
    }

    private fun readString(input: DataInputStream, maxBytes: Int): String {
        val length = input.readInt()
        if (length !in 0..maxBytes) throw IOException("evidence string length invalid")
        val bytes = ByteArray(length).also(input::readFully)
        return bytes.toString(StandardCharsets.UTF_8)
    }
}
