package de.visiongaia.gedefense.mobile.core

import java.io.File
import java.io.IOException

data class EvidenceEvent(
    val type: String,
    val severity: String,
    val subject: String,
    val detail: String,
    val atMillis: Long = System.currentTimeMillis(),
)

data class LedgerHealth(
    val ok: Boolean,
    val records: Long,
    val reason: String? = null,
    val invalidLine: Long? = null,
    val capacityExhausted: Boolean = false,
)

data class RecoveryResult(val archive: File, val manifest: File, val sha256: String)
data class RecoveryArchiveHealth(val ok: Boolean, val reason: String? = null)

// STATUS: DIAMANT VGT SUPREME
interface EvidenceStore {
    fun open(): LedgerHealth
    fun append(event: EvidenceEvent)
    fun verify(): LedgerHealth
    fun recover(archiveDir: File, reason: String): RecoveryResult
    fun verifyRecoveryArchive(manifest: File): RecoveryArchiveHealth
}

class EvidenceStoreUnavailableException(val reasonCode: String) :
    IOException("evidence store unavailable: $reasonCode")

/**
 * The active segment reached its hard byte ceiling and no safe, verified rollover was possible.
 *
 * This is intentionally distinct from [IOException]: callers must not classify a capacity event as
 * a disk failure, and a corrupt/full ledger must never be silently treated as a healthy rollover.
 */
class EvidenceLedgerFullException(message: String = "evidence ledger full") : IOException(message) {
    val reasonCode: String get() = REASON_CODE

    companion object {
        const val REASON_CODE = "evidence_ledger_full"
    }
}

/**
 * Explicit fail-closed Evidence capability used when key custody cannot be established.
 *
 * It never creates files, accepts writes, or reports a healthy empty ledger. This keeps process
 * availability independent from Android Keystore availability without weakening the protection
 * readiness invariant.
 */
class UnavailableEvidenceStore(reasonCode: String) : EvidenceStore {
    private val reason = reasonCode.also {
        require(FAILURE_CODE.matches(it)) { "invalid evidence failure code" }
    }

    override fun open(): LedgerHealth = unhealthy()

    override fun append(event: EvidenceEvent): Nothing = throw EvidenceStoreUnavailableException(reason)

    override fun verify(): LedgerHealth = unhealthy()

    override fun recover(archiveDir: File, reason: String): Nothing =
        throw IOException("evidence recovery unavailable while key custody is offline")

    override fun verifyRecoveryArchive(manifest: File): RecoveryArchiveHealth =
        RecoveryArchiveHealth(false, "evidence key custody unavailable")

    private fun unhealthy(): LedgerHealth = LedgerHealth(ok = false, records = 0L, reason = reason)

    companion object {
        private val FAILURE_CODE = Regex("evidence_[a-z0-9_]{3,80}")
    }
}

/**
 * Pluggable record confidentiality for EvidenceLedger.
 *
 * Implementations are responsible for authenticated encryption and must bind sequence/timestamp
 * to the protected payload. The core module deliberately knows nothing about AndroidKeyStore.
 */
interface EvidencePayloadProtector {
    @Throws(Exception::class)
    fun protect(sequence: Long, atMillis: Long, plaintext: ByteArray): ByteArray

    @Throws(Exception::class)
    fun unprotect(sequence: Long, atMillis: Long, protectedPayload: ByteArray): ByteArray
}
