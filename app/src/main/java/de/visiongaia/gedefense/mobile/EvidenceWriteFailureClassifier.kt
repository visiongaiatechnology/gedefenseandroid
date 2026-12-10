package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.EvidenceLedgerFullException
import de.visiongaia.gedefense.mobile.core.EvidenceStoreUnavailableException
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStoreException
import java.security.ProviderException
import javax.crypto.AEADBadTagException

// STATUS: DIAMANT VGT SUPREME
object EvidenceWriteFailureClassifier {
    fun code(error: Throwable): String {
        // Strong typed markers take precedence over a generic wrapper such as IOException. A
        // capacity or key-custody failure must never be downgraded to evidence_io_failure just
        // because an intermediate layer wrapped it.
        strongTypedCode(error)?.let { return it }
        var current: Throwable? = error
        repeat(8) {
            val candidate = current
            when (candidate) {
                is EvidenceStoreUnavailableException -> return candidate.reasonCode
                // Capacity exhaustion is not a disk/IO fault. It must remain a distinct reason so
                // operators and recovery tooling can reason about rollover instead of storage loss.
                is EvidenceLedgerFullException -> return candidate.reasonCode
                is AEADBadTagException -> return "evidence_crypto_auth_failure"
                is GeneralSecurityException,
                is KeyStoreException,
                is ProviderException -> return "evidence_crypto_failure"
                is IOException -> return "evidence_io_failure"
                is IllegalArgumentException -> return "evidence_validation_failure"
                is IllegalStateException -> {
                    val message = candidate.message.orEmpty()
                    if (message.contains("changed outside writer")) return "evidence_state_race"
                    if (message.contains("degraded")) return "evidence_integrity_unhealthy"
                    return "evidence_state_failure"
                }
            }
            current = candidate?.cause ?: return "evidence_write_failure"
        }
        return "evidence_write_failure"
    }

    private fun strongTypedCode(error: Throwable): String? {
        var current: Throwable? = error
        repeat(8) {
            val candidate = current ?: return null
            when (candidate) {
                is EvidenceStoreUnavailableException -> return candidate.reasonCode
                is EvidenceLedgerFullException -> return candidate.reasonCode
                is AEADBadTagException -> return "evidence_crypto_auth_failure"
                is GeneralSecurityException,
                is KeyStoreException,
                is ProviderException -> return "evidence_crypto_failure"
            }
            current = candidate.cause
        }
        return null
    }
}
