package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.EvidenceLedgerFullException
import de.visiongaia.gedefense.mobile.core.EvidenceStoreUnavailableException
import java.io.IOException
import javax.crypto.AEADBadTagException
import org.junit.Assert.assertEquals
import org.junit.Test

class EvidenceWriteFailureClassifierTest {
    @Test
    fun typedCapacityErrorIsNotAnIoFailure() {
        assertEquals(
            "evidence_ledger_full",
            EvidenceWriteFailureClassifier.code(EvidenceLedgerFullException()),
        )
    }

    @Test
    fun unavailableStorePreservesItsReasonCode() {
        assertEquals(
            "evidence_crypto_failure",
            EvidenceWriteFailureClassifier.code(EvidenceStoreUnavailableException("evidence_crypto_failure")),
        )
    }

    @Test
    fun cryptographicFailuresAreDistinguished() {
        assertEquals(
            "evidence_crypto_auth_failure",
            EvidenceWriteFailureClassifier.code(AEADBadTagException("bad tag")),
        )
    }

    @Test
    fun genericIoIsStillAnIoFailure() {
        assertEquals(
            "evidence_io_failure",
            EvidenceWriteFailureClassifier.code(IOException("disk denied")),
        )
    }

    @Test
    fun stateRaceAndDegradedStateAreSeparated() {
        assertEquals(
            "evidence_state_race",
            EvidenceWriteFailureClassifier.code(IllegalStateException("ledger changed outside writer")),
        )
        assertEquals(
            "evidence_integrity_unhealthy",
            EvidenceWriteFailureClassifier.code(IllegalStateException("evidence ledger degraded: chain mismatch")),
        )
    }

    @Test
    fun validationAndUnknownErrorsStayBounded() {
        assertEquals(
            "evidence_validation_failure",
            EvidenceWriteFailureClassifier.code(IllegalArgumentException("bad event")),
        )
        assertEquals(
            "evidence_write_failure",
            EvidenceWriteFailureClassifier.code(RuntimeException("unknown")),
        )
    }

    @Test
    fun wrappedTypedErrorsAreFoundInTheCauseChain() {
        val wrapped = RuntimeException("outer", IOException("io", EvidenceLedgerFullException()))
        assertEquals("evidence_ledger_full", EvidenceWriteFailureClassifier.code(wrapped))
    }
}
