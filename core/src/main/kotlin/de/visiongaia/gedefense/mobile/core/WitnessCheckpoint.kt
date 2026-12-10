package de.visiongaia.gedefense.mobile.core

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.SecretKey

/**
 * Mobile vgt-gedefense-witness-checkpoint-v1.
 *
 * This is the local HMAC-authenticated ledger-tail checkpoint. The P-256/ML-DSA-87 hybrid signature
 * is produced by the platform HybridArtifactSigner boundary when available; this core factory only
 * builds/verifies the deterministic checkpoint body and its HMAC possession proof.
 */
data class WitnessCheckpoint(
    val schema: String,
    val deviceId: String,
    val sequence: Long,
    val issuedAtMillis: Long,
    val ledgerDigestHex: String,
    val hmacHex: String,
)

object WitnessCheckpointFactory {
    const val SCHEMA = "vgt-gedefense-witness-checkpoint-v1"
    const val MAX_ROWS = 200
    private const val DOMAIN = "$SCHEMA\n"
    private const val LEDGER_DOMAIN = "vgt-gedefense-witness-ledger-v1\n"
    private val DEVICE = Regex("[A-Za-z0-9._:-]{3,96}")
    private val HEX64 = Regex("[0-9a-f]{64}")

    data class LedgerRow(val atMillis: Long, val type: String, val subject: String) {
        init {
            require(atMillis >= 0L)
            require(type.matches(Regex("[a-z][a-z0-9._-]{0,63}")))
            require(subject.length in 1..256)
            require(subject.all { it.code in 0x20..0x7e })
        }
    }

    fun ledgerDigest(rows: List<LedgerRow>): String {
        require(rows.size <= MAX_ROWS)
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(LEDGER_DOMAIN.toByteArray(StandardCharsets.UTF_8))
        for (row in rows) {
            digest.update("${row.atMillis}|${row.type}|${row.subject}\n".toByteArray(StandardCharsets.UTF_8))
        }
        return hex(digest.digest())
    }

    fun create(
        deviceId: String,
        sequence: Long,
        issuedAtMillis: Long,
        rows: List<LedgerRow>,
        key: SecretKey,
    ): WitnessCheckpoint {
        require(DEVICE.matches(deviceId))
        require(sequence >= 1L)
        require(issuedAtMillis > 0L)
        require(rows.size <= MAX_ROWS)
        val digest = ledgerDigest(rows)
        val mac = hmacHex(payload(deviceId, sequence, issuedAtMillis, digest), key)
        return WitnessCheckpoint(SCHEMA, deviceId, sequence, issuedAtMillis, digest, mac)
    }

    fun verify(
        checkpoint: WitnessCheckpoint,
        deviceId: String,
        rows: List<LedgerRow>,
        key: SecretKey,
    ): Boolean {
        if (checkpoint.schema != SCHEMA || checkpoint.deviceId != deviceId) return false
        if (!DEVICE.matches(deviceId) || checkpoint.sequence < 1L || checkpoint.issuedAtMillis <= 0L) return false
        if (rows.size > MAX_ROWS) return false
        if (!HEX64.matches(checkpoint.ledgerDigestHex) || !HEX64.matches(checkpoint.hmacHex)) return false
        val digest = ledgerDigest(rows)
        val expected = try {
            hmacHex(payload(deviceId, checkpoint.sequence, checkpoint.issuedAtMillis, digest), key)
        } catch (_: RuntimeException) {
            return false
        }
        return MessageDigest.isEqual(digest.toByteArray(StandardCharsets.UTF_8), checkpoint.ledgerDigestHex.toByteArray(StandardCharsets.UTF_8)) &&
            MessageDigest.isEqual(expected.toByteArray(StandardCharsets.UTF_8), checkpoint.hmacHex.toByteArray(StandardCharsets.UTF_8))
    }

    private fun payload(deviceId: String, sequence: Long, issuedAt: Long, digest: String): String =
        "$DOMAIN$deviceId\n$sequence\n$issuedAt\n$digest"

    private fun hmacHex(payload: String, key: SecretKey): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(key)
        return hex(mac.doFinal(payload.toByteArray(StandardCharsets.UTF_8)))
    }

    private fun hex(bytes: ByteArray): String = buildString(bytes.size * 2) {
        for (byte in bytes) {
            val value = byte.toInt() and 0xff
            append("0123456789abcdef"[value ushr 4])
            append("0123456789abcdef"[value and 0x0f])
        }
    }
}
