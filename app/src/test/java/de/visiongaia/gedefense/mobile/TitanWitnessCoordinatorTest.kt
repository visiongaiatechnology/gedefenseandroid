package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.EvidenceEvent
import de.visiongaia.gedefense.mobile.core.EvidenceLedger
import de.visiongaia.gedefense.mobile.core.EvidencePayloadProtector
import de.visiongaia.gedefense.mobile.core.EvidenceStore
import de.visiongaia.gedefense.mobile.core.LedgerHealth
import de.visiongaia.gedefense.mobile.core.RecoveryArchiveHealth
import de.visiongaia.gedefense.mobile.core.RecoveryResult
import de.visiongaia.gedefense.mobile.core.WitnessCheckpoint
import de.visiongaia.gedefense.mobile.core.WitnessCheckpointFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

/**
 * JVM tests for the evidence tail and the pure witness orchestration.
 *
 * No Android runtime is required: the coordinator is constructed with an in-memory status store,
 * a fake tail and its own EvidenceStore. The Android factory, SharedPreferences store and Advanced
 * Protection probe are intentionally not exercised here (no Robolectric in this project).
 */
class TitanWitnessCoordinatorTest {

    @get:Rule
    val temporary = TemporaryFolder()

    @Test
    fun tailEventsReturnsMostRecentVerifiedEvents() {
        val ledger = newLedger()
        ledger.append(event(1))
        ledger.append(event(2))
        ledger.append(event(3))

        assertEquals(listOf("state-2", "state-3"), ledger.tailEvents(2).map { it.subject })
        assertEquals(listOf("state-1", "state-2", "state-3"), ledger.tailEvents(10).map { it.subject })
        assertTrue(ledger.tailEvents(0).isEmpty())
        assertTrue(ledger.tailEvents(-1).isEmpty())
    }

    @Test
    fun tailEventsDecodesEncryptedV3Records() {
        val ledger = newLedger(PassThroughProtector)
        ledger.append(event(1))
        ledger.append(event(2))

        assertEquals(listOf("state-1", "state-2"), ledger.tailEvents(2).map { it.subject })
    }

    @Test
    fun tailEventsFailClosedOnTamperedRecord() {
        val ledger = newLedger()
        ledger.append(event(1))
        ledger.append(event(2))
        val file = evidenceFile()
        val original = file.readText()
        val tampered = original.replaceFirst("|1001|", "|1009|")
        assertTrue("test setup must alter the ledger", tampered != original)
        file.writeText(tampered)

        assertTrue(ledger.tailEvents(10).isEmpty())
    }

    @Test
    fun tailEventsFailClosedOnMissingRecordTerminator() {
        val ledger = newLedger()
        ledger.append(event(1))
        ledger.append(event(2))
        val file = evidenceFile()
        val bytes = file.readBytes()
        file.writeBytes(bytes.copyOf(bytes.size - 1))

        assertTrue(ledger.tailEvents(10).isEmpty())
    }

    @Test
    fun emptyLedgerHasEmptyTail() {
        assertTrue(newLedger().tailEvents(64).isEmpty())
    }

    @Test
    fun refreshCreatesVerifiesAndPersistsCheckpoint() {
        val ledger = newLedger()
        ledger.append(event(1))
        ledger.append(event(2))
        val coveredTail = ledger.tailEvents(64)
        val store = FakeStatusStore()
        val coordinator = coordinator({ coveredTail }, store, ledger)

        val refresh = coordinator.refresh(60_000L)

        val checkpoint = requireNotNull(refresh.checkpoint)
        assertEquals(TitanWitnessState.READY, refresh.status.state)
        assertEquals(1L, refresh.status.checkpointsCreated)
        assertEquals(checkpoint, refresh.status.lastCheckpoint)
        assertEquals(60_000L, refresh.status.lastCheckpointAtMillis)
        assertEquals(16, refresh.status.lastLedgerDigestPrefix?.length)
        assertTrue(refresh.evidenceEventAppended)
        assertNull(refresh.failure)
        assertEquals(1, store.allocations)
        assertEquals(1, store.saves)

        val rows = coveredTail.map { witnessLedgerRow(it) ?: error("row") }
        assertTrue(WitnessCheckpointFactory.verify(checkpoint, DEVICE_ID, rows, TEST_KEY))

        val journal = ledger.tailEvents(10).last()
        assertEquals(TitanWitnessCoordinator.WITNESS_EVENT_TYPE, journal.type)
        assertEquals(DEVICE_ID, journal.subject)
        assertTrue(journal.detail.contains("seq=${checkpoint.sequence}"))
        assertTrue(journal.detail.contains(checkpoint.ledgerDigestHex))
        assertEquals(checkpoint.issuedAtMillis, journal.atMillis)
    }

    @Test
    fun refreshKeepsSequenceMonotonic() {
        val ledger = newLedger()
        ledger.append(event(1))
        val store = FakeStatusStore()
        val coordinator = coordinator({ ledger.tailEvents(64) }, store, ledger)

        val first = coordinator.refresh(10_000L)
        val second = coordinator.refresh(11_000L)

        assertEquals(1L, first.checkpoint?.sequence)
        assertEquals(2L, second.checkpoint?.sequence)
        assertEquals(2L, second.status.checkpointsCreated)
        assertEquals(2, store.allocations)
        assertEquals(2, store.load().checkpointsCreated)

        // The second checkpoint covers the original event plus the first witness journal row.
        val covered = ledger.tailEvents(64).dropLast(1).map { witnessLedgerRow(it) ?: error("row") }
        assertTrue(WitnessCheckpointFactory.verify(requireNotNull(second.checkpoint), DEVICE_ID, covered, TEST_KEY))
    }

    @Test
    fun refreshWithoutTailDoesNotAllocateOrInvent() {
        val store = FakeStatusStore()
        val evidence = FakeEvidenceStore()
        val coordinator = coordinator({ emptyList() }, store, evidence)

        val refresh = coordinator.refresh(1L)

        assertNull(refresh.checkpoint)
        assertEquals(TitanWitnessState.UNPAIRED, refresh.status.state)
        assertEquals(0, store.allocations)
        assertEquals(0, store.saves)
        assertTrue(evidence.events.isEmpty())
    }

    @Test
    fun refreshWithoutKeyDoesNotAllocateOrInvent() {
        val store = FakeStatusStore()
        val evidence = FakeEvidenceStore()
        val coordinator = coordinator({ listOf(event(1)) }, store, evidence, key = null)

        val refresh = coordinator.refresh(1L)

        assertNull(refresh.checkpoint)
        assertEquals(TitanWitnessState.UNPAIRED, refresh.status.state)
        assertEquals(0, store.allocations)
        assertEquals(TitanWitnessCoordinator.FAILURE_KEY, refresh.failureCode)
        assertTrue(evidence.events.isEmpty())
    }

    @Test
    fun refreshDoesNotClaimReadyWhenStatusCannotPersist() {
        val store = FakeStatusStore(allowSave = false)
        val evidence = FakeEvidenceStore()
        val coordinator = coordinator({ listOf(event(1)) }, store, evidence)

        val refresh = coordinator.refresh(1L)

        assertNull(refresh.checkpoint)
        assertEquals(TitanWitnessState.UNPAIRED, refresh.status.state)
        assertEquals(TitanWitnessCoordinator.FAILURE_STATUS_SAVE, refresh.failureCode)
        assertEquals(1, store.allocations)
        assertTrue(evidence.events.isEmpty())
    }

    @Test
    fun checkpointSurvivesJournalAppendFailureWithoutFakeSuccess() {
        val ledger = newLedger()
        ledger.append(event(1))
        val store = FakeStatusStore()
        val failingEvidence = FakeEvidenceStore().apply { appendFailure = IOException("append rejected") }
        val coordinator = coordinator({ ledger.tailEvents(64) }, store, failingEvidence)

        val refresh = coordinator.refresh(5_000L)

        assertNotNull(refresh.checkpoint)
        assertEquals(TitanWitnessState.READY, refresh.status.state)
        assertEquals(refresh.checkpoint, store.load().lastCheckpoint)
        assertFalse(refresh.evidenceEventAppended)
        assertEquals(TitanWitnessCoordinator.FAILURE_EVIDENCE_APPEND, refresh.failureCode)
        assertNotNull(refresh.failure)
    }

    @Test
    fun changedDeviceIdInvalidatesOldCheckpointView() {
        val oldCheckpoint = WitnessCheckpoint(
            schema = WitnessCheckpointFactory.SCHEMA,
            deviceId = "device-2",
            sequence = 4L,
            issuedAtMillis = 9_000L,
            ledgerDigestHex = "a".repeat(64),
            hmacHex = "b".repeat(64),
        )
        val store = FakeStatusStore(
            status = TitanWitnessStatus(
                state = TitanWitnessState.READY,
                checkpointsCreated = 4L,
                lastCheckpoint = oldCheckpoint,
            ),
        )
        val coordinator = coordinator({ emptyList() }, store, FakeEvidenceStore(), deviceId = DEVICE_ID)

        val refresh = coordinator.refresh(1L)

        assertEquals(TitanWitnessState.UNPAIRED, refresh.status.state)
        assertNull(refresh.status.lastCheckpoint)
        assertEquals(4L, refresh.status.checkpointsCreated)
    }

    @Test
    fun canonicalRowsAreDeterministicAndFactoryValid() {
        val rows = listOf(
            event(1).copy(type = "VPN.State", subject = "Grüße\nWelt"),
            event(2).copy(type = "1234", subject = ""),
        ).map { witnessLedgerRow(it) ?: error("row") }

        assertEquals("vpn.state", rows[0].type)
        assertEquals("Gr??e?Welt", rows[0].subject)
        assertTrue(rows[1].type.startsWith("event-"))
        assertEquals("-", rows[1].subject)

        val checkpoint = WitnessCheckpointFactory.create(DEVICE_ID, 1L, 100L, rows, TEST_KEY)
        assertTrue(WitnessCheckpointFactory.verify(checkpoint, DEVICE_ID, rows, TEST_KEY))
        assertFalse(WitnessCheckpointFactory.verify(checkpoint, DEVICE_ID, rows.dropLast(1), TEST_KEY))
    }

    @Test
    fun statusNeverReportsPaired() {
        val states = TitanWitnessState.values().map { it.name }.toSet()
        assertEquals(setOf("UNPAIRED", "READY"), states)
    }

    private fun coordinator(
        tail: () -> List<EvidenceEvent>,
        store: FakeStatusStore,
        evidence: EvidenceStore,
        key: SecretKey? = TEST_KEY,
        deviceId: String = DEVICE_ID,
        protection: WitnessAdvancedProtection = WitnessAdvancedProtection.UNAVAILABLE,
    ): TitanWitnessCoordinator = TitanWitnessCoordinator(
        deviceIdProvider = { deviceId },
        tailSource = { limit -> tail().take(limit) },
        statusStore = store,
        keyProvider = { key },
        advancedProtection = { protection },
        evidence = evidence,
        clock = { 50_000L },
    )

    private fun newLedger(protector: EvidencePayloadProtector? = null): EvidenceLedger {
        val ledger = EvidenceLedger(evidenceFile(), TEST_KEY, 1L shl 20, protector)
        assertTrue("ledger must open", ledger.open().ok)
        return ledger
    }

    private fun evidenceFile(): File = File(temporary.root, "evidence/events.v3.log")

    private fun event(index: Int): EvidenceEvent = EvidenceEvent(
        type = "vpn.state",
        severity = "info",
        subject = "state-$index",
        detail = "detail-$index",
        atMillis = 1_000L + index,
    )

    private object PassThroughProtector : EvidencePayloadProtector {
        override fun protect(sequence: Long, atMillis: Long, plaintext: ByteArray): ByteArray = plaintext.copyOf()

        override fun unprotect(sequence: Long, atMillis: Long, protectedPayload: ByteArray): ByteArray =
            protectedPayload.copyOf()
    }

    private class FakeStatusStore(
        var status: TitanWitnessStatus = TitanWitnessStatus.INITIAL,
        var allowSave: Boolean = true,
        var deviceId: String = DEVICE_ID,
    ) : WitnessStatusStore {
        var allocations = 0
        var saves = 0
        private var sequence = 0L

        override fun load(): TitanWitnessStatus = status

        override fun allocateSequence(): Long {
            allocations += 1
            sequence += 1L
            return sequence
        }

        override fun save(status: TitanWitnessStatus): Boolean {
            saves += 1
            if (allowSave) this.status = status
            return allowSave
        }

        override fun deviceId(): String? = deviceId
    }

    private class FakeEvidenceStore : EvidenceStore {
        val events = mutableListOf<EvidenceEvent>()
        var appendFailure: Exception? = null

        override fun open(): LedgerHealth = LedgerHealth(ok = true, records = events.size.toLong())

        override fun append(event: EvidenceEvent) {
            appendFailure?.let { throw it }
            events += event
        }

        override fun verify(): LedgerHealth = LedgerHealth(ok = true, records = events.size.toLong())

        override fun recover(archiveDir: File, reason: String): RecoveryResult =
            throw UnsupportedOperationException("not used")

        override fun verifyRecoveryArchive(manifest: File): RecoveryArchiveHealth =
            RecoveryArchiveHealth(ok = false, reason = "not used")
    }

    private companion object {
        const val DEVICE_ID = "device-1"
        val TEST_KEY: SecretKey = SecretKeySpec(ByteArray(32) { 7 }, "HmacSHA256")
    }
}
