package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.WitnessCheckpoint
import de.visiongaia.gedefense.mobile.core.WitnessCheckpointFactory
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * JVM tests for the Witness wiring: refresh cadence and the truthful status-card projection.
 *
 * No Android runtime is required. [WitnessRefreshCadence] is pure arithmetic, and
 * [titanWitnessCardState] only maps an in-memory [TitanWitnessStatus] plus
 * [TitanWitnessRuntimeStatus.Observation]. The activity card, the worker dispatch and the
 * ScannerActivity intent are deliberately NOT_TESTED here (no Robolectric, no Android runtime).
 */
class TitanWitnessWiringTest {

    @Before
    fun resetObservationBefore() = TitanWitnessRuntimeStatus.resetForTest()

    @After
    fun resetObservationAfter() = TitanWitnessRuntimeStatus.resetForTest()

    @Test
    fun refreshIsDueEverySixthBehaviorCheckpoint() {
        val due = (0L..18L).filter { WitnessRefreshCadence.isRefreshDue(it) }
        assertEquals(listOf(6L, 12L, 18L), due)
        assertFalse(WitnessRefreshCadence.isRefreshDue(0L))
        assertFalse(WitnessRefreshCadence.isRefreshDue(-6L))
    }

    @Test
    fun sixBehaviorCyclesEqualThirtyMinutes() {
        assertEquals(
            30L * 60L * 1000L,
            WitnessRefreshCadence.BEHAVIOR_CHECKPOINTS_PER_REFRESH *
                GeDefenseVpnService.BEHAVIOR_CHECKPOINT_INTERVAL_MS,
        )
    }

    @Test
    fun initialStatusIsHonestlyUnpaired() {
        val state = titanWitnessCardState(TitanWitnessStatus.INITIAL, TitanWitnessRuntimeStatus.observe())

        assertEquals(TitanWitnessState.UNPAIRED, state.state)
        assertFalse(state.ready)
        assertNull(state.sequence)
        assertFalse(state.signed)
        assertNull(state.signatureAlgorithm)
        assertNull(state.lastFailureCode)
        assertEquals(0L, state.lastCheckpointAtMillis)
        assertEquals(0L, state.lastAttemptAtMillis)
    }

    @Test
    fun readyStatusExposesSequenceSignatureAndLastFailure() {
        val checkpoint = checkpoint(sequence = 7L)
        val status = TitanWitnessStatus(
            state = TitanWitnessState.READY,
            checkpointsCreated = 7L,
            lastCheckpoint = checkpoint,
            signature = signature(),
        )
        val observation = TitanWitnessRuntimeStatus.Observation(
            lastAttemptAtMillis = 9_000L,
            lastSuccessAtMillis = 9_000L,
            lastFailureCode = TitanWitnessCoordinator.FAILURE_SIGNATURE,
        )

        val state = titanWitnessCardState(status, observation)

        assertTrue(state.ready)
        assertEquals(TitanWitnessState.READY, state.state)
        assertEquals(7L, state.sequence)
        assertEquals(7L, state.checkpointsCreated)
        assertTrue(state.signed)
        assertEquals(WitnessCheckpointSigner.ALGORITHM_ECDSA_P256_SHA256, state.signatureAlgorithm)
        assertEquals(1_234L, state.lastCheckpointAtMillis)
        assertEquals(9_000L, state.lastAttemptAtMillis)
        assertEquals(TitanWitnessCoordinator.FAILURE_SIGNATURE, state.lastFailureCode)
    }

    @Test
    fun hmacOnlyCheckpointNeverClaimsASignature() {
        val status = TitanWitnessStatus(
            state = TitanWitnessState.READY,
            checkpointsCreated = 3L,
            lastCheckpoint = checkpoint(sequence = 3L),
            signature = null,
        )

        val state = titanWitnessCardState(status, TitanWitnessRuntimeStatus.observe())

        assertTrue(state.ready)
        assertFalse(state.signed)
        assertNull(state.signatureAlgorithm)
        assertEquals(3L, state.sequence)
    }

    @Test
    fun runtimeObservationRecordsFailuresWithoutInventingSuccess() {
        TitanWitnessRuntimeStatus.record(
            TitanWitnessRefresh(
                status = TitanWitnessStatus.INITIAL,
                failureCode = TitanWitnessCoordinator.FAILURE_TAIL,
            ),
            atMillis = 5_000L,
        )

        var observation = TitanWitnessRuntimeStatus.observe()
        assertEquals(5_000L, observation.lastAttemptAtMillis)
        assertEquals(TitanWitnessCoordinator.FAILURE_TAIL, observation.lastFailureCode)
        assertEquals(0L, observation.lastSuccessAtMillis)

        TitanWitnessRuntimeStatus.recordFailure(TitanWitnessCoordinator.FAILURE_SIGNATURE, 6_000L)
        observation = TitanWitnessRuntimeStatus.observe()
        assertEquals(6_000L, observation.lastAttemptAtMillis)
        assertEquals(TitanWitnessCoordinator.FAILURE_SIGNATURE, observation.lastFailureCode)
        assertEquals(0L, observation.lastSuccessAtMillis)
    }

    @Test
    fun runtimeObservationRecordsDurableCheckpointAsSuccess() {
        val checkpoint = checkpoint(sequence = 4L)
        TitanWitnessRuntimeStatus.record(
            TitanWitnessRefresh(
                status = TitanWitnessStatus(state = TitanWitnessState.READY, lastCheckpoint = checkpoint),
                checkpoint = checkpoint,
                evidenceEventAppended = true,
            ),
            atMillis = 8_000L,
        )

        val observation = TitanWitnessRuntimeStatus.observe()
        assertEquals(8_000L, observation.lastAttemptAtMillis)
        assertEquals(8_000L, observation.lastSuccessAtMillis)
        assertNull(observation.lastFailureCode)
    }

    @Test
    fun checkpointWithoutEvidenceAppendIsNotMarkedAsFailure() {
        val checkpoint = checkpoint(sequence = 5L)
        val status = TitanWitnessStatus(
            state = TitanWitnessState.READY,
            lastCheckpoint = checkpoint,
        )
        val state = titanWitnessCardState(
            status,
            TitanWitnessRuntimeStatus.Observation(lastAttemptAtMillis = 4_000L, lastFailureCode = null),
        )

        assertEquals(5L, state.sequence)
        assertNull(state.lastFailureCode)
    }

    private fun checkpoint(sequence: Long): WitnessCheckpoint = WitnessCheckpoint(
        schema = WitnessCheckpointFactory.SCHEMA,
        deviceId = "device-1",
        sequence = sequence,
        issuedAtMillis = 1_234L,
        ledgerDigestHex = "a".repeat(64),
        hmacHex = "b".repeat(64),
    )

    private fun signature(): WitnessHybridSignature = WitnessHybridSignature(
        schema = WitnessCheckpointSigner.SCHEMA,
        keyId = "c".repeat(64),
        algorithm = WitnessCheckpointSigner.ALGORITHM_ECDSA_P256_SHA256,
        ecdsaDerBase64 = "AA==",
        mlDsaBase64 = null,
        signedDigestHex = "d".repeat(64),
        createdAt = 1_234L,
        ecdsaPublicKeyDerBase64 = "AA==",
    )
}
