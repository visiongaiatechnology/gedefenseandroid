package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.EvidenceEvent
import de.visiongaia.gedefense.mobile.core.EvidenceStore
import de.visiongaia.gedefense.mobile.core.LedgerHealth
import de.visiongaia.gedefense.mobile.core.RecoveryArchiveHealth
import de.visiongaia.gedefense.mobile.core.RecoveryResult
import de.visiongaia.gedefense.mobile.core.WitnessCheckpoint
import de.visiongaia.gedefense.mobile.core.WitnessCheckpointFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

/**
 * JVM tests for the detached witness checkpoint signature plane and its coordinator persistence.
 *
 * No Android runtime is required: the AndroidKeyStore/HybridArtifactSigner file engine is replaced by
 * a software P-256 engine, the status store by in-memory fakes (plus one real
 * [SharedPreferencesWitnessStatusStore] against a memory-backed SharedPreferences), and the Evidence
 * store by a fake. The Android engines (Keystore signing, JSON document parsing, ML-DSA-87 hardware)
 * are deliberately NOT exercised here and remain NOT_TESTED on a real device.
 *
 * The tests are split into three groups: signer/envelope crypto, fail-closed verification, and
 * coordinator integration (`signed` flag, HMAC-only fallback, persistence).
 */
class WitnessCheckpointSignerTest {

    @Test
    fun canonicalBodyMatchesDocumentedRendering() {
        val checkpoint = checkpoint()

        val body = WitnessCheckpointSigner.canonicalCheckpointBytes(checkpoint)

        assertEquals(
            "vgt-gedefense-witness-checkpoint-v1|device-1|1|500000|" +
                "${checkpoint.ledgerDigestHex}|${checkpoint.hmacHex}",
            String(body, StandardCharsets.US_ASCII),
        )
        assertEquals(sha256Hex(body), WitnessCheckpointSigner.canonicalCheckpointDigestHex(checkpoint))
    }

    @Test
    fun canonicalBodyRejectsInvalidCheckpoint() {
        val valid = checkpoint()
        val invalidBodies = listOf(
            valid.copy(schema = "vgt-gedefense-witness-checkpoint-v2"),
            valid.copy(deviceId = ""),
            valid.copy(sequence = 0L),
            valid.copy(issuedAtMillis = 0L),
            valid.copy(ledgerDigestHex = "xyz"),
            valid.copy(hmacHex = "ABC"),
        )
        for (candidate in invalidBodies) {
            val rejected = runCatching { WitnessCheckpointSigner.canonicalCheckpointBytes(candidate) }.isFailure
            assertTrue("invalid checkpoint must be rejected: $candidate", rejected)
        }
    }

    @Test
    fun signProducesClassicalEnvelopeWithoutHybridClaim() {
        val signer = signer(SoftwareSignatureEngine())
        val checkpoint = checkpoint()

        val signature = signer.sign(checkpoint)

        assertEquals(WitnessCheckpointSigner.SCHEMA, signature.schema)
        assertEquals(WitnessCheckpointSigner.ALGORITHM_ECDSA_P256_SHA256, signature.algorithm)
        assertEquals(CREATED_AT, signature.createdAt)
        assertNull(signature.mlDsaBase64)
        assertNull(signature.mlDsaPublicKeyDerBase64)
        assertEquals("UNAVAILABLE", signature.mlDsaStatus)
        assertFalse(signature.isHybridClaimed)
        assertFalse(signature.hasPostQuantumSignature)
        assertEquals(
            WitnessCheckpointSigner.canonicalCheckpointDigestHex(checkpoint),
            signature.signedDigestHex,
        )
        assertEquals(sha256Hex(Base64.getDecoder().decode(signature.ecdsaPublicKeyDerBase64)), signature.keyId)
        assertTrue(signature.ecdsaDerBase64.isNotBlank())
    }

    @Test
    fun signedEnvelopeVerifiesAndReportsHonestMlDsaAbsence() {
        val signer = signer(SoftwareSignatureEngine())
        val checkpoint = checkpoint()
        val signature = signer.sign(checkpoint)

        val verdict = signer.verify(checkpoint, signature)

        assertTrue(verdict.valid)
        assertTrue(verdict.classicalValid)
        assertTrue(verdict.digestMatches)
        assertTrue(verdict.claimConsistent)
        assertEquals(WitnessMlDsaState.NOT_PRESENT, verdict.mlDsa)
        assertFalse(verdict.hybridVerified)
        assertNull(verdict.failureCode)
    }

    @Test
    fun verifyRejectsEveryTamperedCheckpointField() {
        val signer = signer(SoftwareSignatureEngine())
        val checkpoint = checkpoint()
        val signature = signer.sign(checkpoint)
        val tampered = listOf(
            checkpoint.copy(deviceId = "device-2"),
            checkpoint.copy(sequence = 2L),
            checkpoint.copy(issuedAtMillis = 500_001L),
            checkpoint.copy(ledgerDigestHex = "0".repeat(64)),
            checkpoint.copy(hmacHex = "f".repeat(64)),
        )
        for (candidate in tampered) {
            val verdict = signer.verify(candidate, signature)
            assertFalse("tampered checkpoint must not verify: $candidate", verdict.valid)
            assertFalse(verdict.digestMatches)
            assertEquals(WitnessCheckpointSigner.REASON_VERIFY_DIGEST_MISMATCH, verdict.failureCode)
        }
    }

    @Test
    fun verifyRejectsStructurallyInvalidCheckpoint() {
        val signer = signer(SoftwareSignatureEngine())
        val signature = signer.sign(checkpoint())

        val verdict = signer.verify(checkpoint().copy(sequence = 0L), signature)

        assertFalse(verdict.valid)
        assertEquals(WitnessCheckpointSigner.REASON_VERIFY_CHECKPOINT_INVALID, verdict.failureCode)
    }

    @Test
    fun verifyRejectsTamperedSignatureBytes() {
        val signer = signer(SoftwareSignatureEngine())
        val checkpoint = checkpoint()
        val signature = signer.sign(checkpoint)
        val signatureDer = Base64.getDecoder().decode(signature.ecdsaDerBase64)
        val corrupted = signatureDer.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0xff).toByte() }
        val tampered = signature.copy(
            ecdsaDerBase64 = Base64.getEncoder().encodeToString(corrupted),
        )

        val verdict = signer.verify(checkpoint, tampered)

        assertFalse(verdict.valid)
        assertFalse(verdict.classicalValid)
        assertEquals(WitnessCheckpointSigner.REASON_VERIFY_ECDSA_INVALID, verdict.failureCode)
    }

    @Test
    fun verifyRejectsHybridClaimWithoutMlDsaBytes() {
        val signer = signer(SoftwareSignatureEngine())
        val checkpoint = checkpoint()
        val classical = signer.sign(checkpoint)
        val forged = classical.copy(algorithm = WitnessCheckpointSigner.ALGORITHM_ECDSA_P256_SHA256_ML_DSA_87)

        val verdict = signer.verify(checkpoint, forged)

        assertFalse(verdict.valid)
        assertFalse(verdict.claimConsistent)
        assertFalse(verdict.hybridVerified)
        assertEquals(WitnessCheckpointSigner.REASON_VERIFY_ENVELOPE_INVALID, verdict.failureCode)
    }

    @Test
    fun verifyRejectsMlDsaBytesUnderClassicalClaim() {
        val signer = signer(SoftwareSignatureEngine(includeMlDsa = true))
        val checkpoint = checkpoint()
        val hybrid = signer.sign(checkpoint)
        assertTrue(hybrid.isHybridClaimed)
        assertTrue(hybrid.hasPostQuantumSignature)

        val disguised = hybrid.copy(algorithm = WitnessCheckpointSigner.ALGORITHM_ECDSA_P256_SHA256)

        val verdict = signer.verify(checkpoint, disguised)
        assertFalse(verdict.valid)
        assertFalse(verdict.claimConsistent)
    }

    @Test
    fun verifyNeverClaimsFabricatedMlDsaAsVerified() {
        val signer = signer(SoftwareSignatureEngine(includeMlDsa = true))
        val checkpoint = checkpoint()
        val hybrid = signer.sign(checkpoint)

        val verdict = signer.verify(checkpoint, hybrid)

        // The test engine reports real-looking but cryptographically fabricated ML-DSA-87 bytes.
        // Either no JCA provider can parse them (UNAVAILABLE) or a provider rejects them (INVALID);
        // both must fail closed and never report a verified hybrid.
        assertFalse(verdict.valid)
        assertTrue(
            "fabricated ML-DSA must never verify, got ${verdict.mlDsa}",
            verdict.mlDsa == WitnessMlDsaState.UNAVAILABLE || verdict.mlDsa == WitnessMlDsaState.INVALID,
        )
        assertFalse(verdict.hybridVerified)
        assertNotNull(verdict.failureCode)
    }

    @Test
    fun verifyHonoursPinnedKeyId() {
        val signer = signer(SoftwareSignatureEngine())
        val checkpoint = checkpoint()
        val signature = signer.sign(checkpoint)

        assertTrue(signer.verify(checkpoint, signature, expectedKeyId = signature.keyId).valid)
        val pinnedFailure = signer.verify(checkpoint, signature, expectedKeyId = "a".repeat(64))
        assertFalse(pinnedFailure.valid)
        assertEquals(WitnessCheckpointSigner.REASON_VERIFY_PINNED_KEY_ID_MISMATCH, pinnedFailure.failureCode)
    }

    @Test
    fun envelopeCodecRoundTripsAndRejectsMalformedValues() {
        val signer = signer(SoftwareSignatureEngine())
        val checkpoint = checkpoint()
        val signature = signer.sign(checkpoint)

        val encoded = WitnessSignatureCodec.encode(signature)
        assertEquals(signature, WitnessSignatureCodec.decode(encoded))
        assertTrue(WitnessSignatureCodec.matchesCheckpoint(checkpoint, signature))
        assertFalse(WitnessSignatureCodec.matchesCheckpoint(checkpoint.copy(sequence = 2L), signature))

        assertNull(WitnessSignatureCodec.decode(""))
        assertNull(WitnessSignatureCodec.decode("not-a-signature"))
        assertNull(WitnessSignatureCodec.decode(encoded.substringBeforeLast('|')))
        assertNull(WitnessSignatureCodec.decode("$encoded|extra"))
        assertNull(WitnessSignatureCodec.decode(encoded.replace(signature.keyId, "A".repeat(64))))
        assertNull(WitnessSignatureCodec.decode(encoded.replace(signature.algorithm, "ECDSA-P256-SHA1")))
        assertNull(WitnessSignatureCodec.decode(encoded.replace(signature.ecdsaDerBase64, "!!!!")))

        val tamperedDigest = signature.copy(signedDigestHex = "0".repeat(64))
        val decodedTampered = WitnessSignatureCodec.decode(WitnessSignatureCodec.encode(tamperedDigest))
        assertNotNull(decodedTampered)
        assertFalse(WitnessSignatureCodec.matchesCheckpoint(checkpoint, requireNotNull(decodedTampered)))
    }

    @Test
    fun coordinatorPersistsSignatureAndReportsSigned() {
        val engine = SoftwareSignatureEngine()
        val signer = signer(engine)
        val store = FakeStatusStore()
        val evidence = FakeEvidenceStore()
        val coordinator = coordinator(store, evidence, signer)

        val refresh = coordinator.refresh(60_000L)

        val checkpoint = requireNotNull(refresh.checkpoint)
        assertTrue(refresh.evidenceEventAppended)
        assertNull(refresh.failureCode)
        assertEquals(TitanWitnessState.READY, refresh.status.state)
        assertTrue(refresh.status.signed)
        assertEquals(WitnessCheckpointSigner.ALGORITHM_ECDSA_P256_SHA256, refresh.status.signatureAlgorithm)
        val persisted = store.load()
        assertTrue(persisted.signed)
        assertNotNull(persisted.signature)
        assertEquals(refresh.status.signature, persisted.signature)
        assertEquals(
            WitnessCheckpointSigner.canonicalCheckpointDigestHex(checkpoint),
            persisted.signature?.signedDigestHex,
        )
        assertTrue(signer.verify(checkpoint, requireNotNull(persisted.signature)).valid)
        assertTrue(evidence.events.last().detail.contains("signed=true"))
        assertTrue(
            evidence.events.last().detail.contains(
                "algorithm=${WitnessCheckpointSigner.ALGORITHM_ECDSA_P256_SHA256}",
            ),
        )
    }

    @Test
    fun coordinatorWithoutSignerStaysHmacOnly() {
        val store = FakeStatusStore()
        val evidence = FakeEvidenceStore()
        val coordinator = coordinator(store, evidence, signer = null)

        val refresh = coordinator.refresh(60_000L)

        val checkpoint = requireNotNull(refresh.checkpoint)
        assertNull(refresh.failureCode)
        assertFalse(refresh.status.signed)
        assertNull(refresh.status.signature)
        assertNull(refresh.status.signatureAlgorithm)
        assertNull(store.load().signature)
        assertTrue(WitnessCheckpointFactory.verify(checkpoint, DEVICE_ID, coordinatorTailRows(), TEST_KEY))
        assertTrue(evidence.events.last().detail.contains("signed=false"))
    }

    @Test
    fun coordinatorKeepsHmacCheckpointWhenSignerFails() {
        val engine = SoftwareSignatureEngine()
        val signer = signer(engine)
        val store = FakeStatusStore()
        val evidence = FakeEvidenceStore()
        val coordinator = coordinator(store, evidence, signer)
        // Simulate a Keystore/signing outage after construction.
        engine.failure = IOException("keystore unavailable")
        try {
            val refresh = coordinator.refresh(60_000L)

            val checkpoint = requireNotNull(refresh.checkpoint)
            assertFalse(refresh.status.signed)
            assertNull(store.load().signature)
            assertEquals(TitanWitnessCoordinator.FAILURE_SIGNATURE, refresh.failureCode)
            assertNotNull(refresh.failure)
            assertTrue(refresh.evidenceEventAppended)
            assertTrue(WitnessCheckpointFactory.verify(checkpoint, DEVICE_ID, coordinatorTailRows(), TEST_KEY))
        } finally {
            engine.failure = null
        }
    }

    @Test
    fun coordinatorDropsSignatureThatFailsSelfVerification() {
        val signer = signer(SoftwareSignatureEngine(signOtherBody = true))
        val store = FakeStatusStore()
        val coordinator = coordinator(store, FakeEvidenceStore(), signer)

        val refresh = coordinator.refresh(60_000L)

        assertNotNull(refresh.checkpoint)
        assertFalse(refresh.status.signed)
        assertNull(store.load().signature)
        assertEquals(TitanWitnessCoordinator.FAILURE_SIGNATURE, refresh.failureCode)
    }

    @Test
    fun sharedPreferencesStorePersistsAndRestoresSignature() {
        val preferences = MemoryPreferences()
        val store = SharedPreferencesWitnessStatusStore(preferences)
        val signer = signer(SoftwareSignatureEngine())
        val deviceId = requireNotNull(store.deviceId())
        val checkpoint = checkpoint(deviceId = deviceId)
        val signature = signer.sign(checkpoint)
        val status = TitanWitnessStatus(
            state = TitanWitnessState.READY,
            checkpointsCreated = 1L,
            lastCheckpoint = checkpoint,
            signature = signature,
        )

        assertTrue(store.save(status))
        val loaded = store.load()

        assertEquals(TitanWitnessState.READY, loaded.state)
        assertEquals(checkpoint, loaded.lastCheckpoint)
        assertEquals(signature, loaded.signature)
        assertTrue(loaded.signed)
        assertTrue(signer.verify(checkpoint, requireNotNull(loaded.signature)).valid)
    }

    @Test
    fun sharedPreferencesStoreRejectsSignatureForAnotherCheckpoint() {
        val preferences = MemoryPreferences()
        val store = SharedPreferencesWitnessStatusStore(preferences)
        val signer = signer(SoftwareSignatureEngine())
        val deviceId = requireNotNull(store.deviceId())
        val checkpoint = checkpoint(deviceId = deviceId)
        val otherSignature = signer.sign(checkpoint.copy(sequence = 2L, hmacHex = "1".repeat(64)))
        val status = TitanWitnessStatus(
            state = TitanWitnessState.READY,
            checkpointsCreated = 1L,
            lastCheckpoint = checkpoint,
            signature = otherSignature,
        )

        assertFalse(store.save(status))
        assertFalse(store.load().signed)
    }

    @Test
    fun sharedPreferencesStoreDropsTamperedSignatureValue() {
        val preferences = MemoryPreferences()
        val store = SharedPreferencesWitnessStatusStore(preferences)
        val signer = signer(SoftwareSignatureEngine())
        val deviceId = requireNotNull(store.deviceId())
        val checkpoint = checkpoint(deviceId = deviceId)
        assertTrue(
            store.save(
                TitanWitnessStatus(
                    state = TitanWitnessState.READY,
                    checkpointsCreated = 1L,
                    lastCheckpoint = checkpoint,
                    signature = signer.sign(checkpoint),
                ),
            ),
        )

        preferences.edit().putString("witness.cp.signature", "tampered|value").commit()
        val loaded = store.load()

        assertEquals(checkpoint, loaded.lastCheckpoint)
        assertFalse(loaded.signed)
        assertNull(loaded.signature)
    }

    @Test
    fun unsignedStatusIsNeverReportedSigned() {
        val status = TitanWitnessStatus(state = TitanWitnessState.READY, lastCheckpoint = checkpoint())
        assertFalse(status.signed)
        assertNull(status.signatureAlgorithm)

        val unpairedWithSignature = TitanWitnessStatus(signature = signer(SoftwareSignatureEngine()).sign(checkpoint()))
        assertFalse(unpairedWithSignature.signed)
    }

    @Test
    fun envelopeSchemaAndAlgorithmsAreStable() {
        assertEquals("vgt-gedefense-witness-checkpoint-signature-v1", WitnessCheckpointSigner.SCHEMA)
        assertEquals("ECDSA-P256-SHA256", WitnessCheckpointSigner.ALGORITHM_ECDSA_P256_SHA256)
        assertEquals(
            "ECDSA-P256-SHA256+ML-DSA-87",
            WitnessCheckpointSigner.ALGORITHM_ECDSA_P256_SHA256_ML_DSA_87,
        )
        assertNotEquals(
            WitnessCheckpointSigner.ALGORITHM_ECDSA_P256_SHA256,
            WitnessCheckpointSigner.ALGORITHM_ECDSA_P256_SHA256_ML_DSA_87,
        )
    }

    // ---------------------------------------------------------------------------------------------
    // Fixtures
    // ---------------------------------------------------------------------------------------------

    private fun signer(engine: SoftwareSignatureEngine): WitnessCheckpointSigner =
        WitnessCheckpointSigner(engine) { CREATED_AT }

    private fun checkpoint(
        deviceId: String = DEVICE_ID,
        sequence: Long = 1L,
        issuedAtMillis: Long = 500_000L,
    ): WitnessCheckpoint = WitnessCheckpointFactory.create(deviceId, sequence, issuedAtMillis, rows(), TEST_KEY)

    private fun rows(): List<WitnessCheckpointFactory.LedgerRow> = listOf(
        WitnessCheckpointFactory.LedgerRow(atMillis = 1_000L, type = "vpn.state", subject = "state-1"),
        WitnessCheckpointFactory.LedgerRow(atMillis = 2_000L, type = "vpn.state", subject = "state-2"),
    )

    /** The canonical rows the coordinator actually covers: one tail event, therefore one row. */
    private fun coordinatorTailRows(): List<WitnessCheckpointFactory.LedgerRow> = listOf(rows().first())

    private fun coordinator(
        store: FakeStatusStore,
        evidence: EvidenceStore,
        signer: WitnessCheckpointSigner?,
    ): TitanWitnessCoordinator = TitanWitnessCoordinator(
        deviceIdProvider = { DEVICE_ID },
        tailSource = { limit -> listOf(evidenceEvent()).take(limit) },
        statusStore = store,
        keyProvider = { TEST_KEY },
        advancedProtection = { WitnessAdvancedProtection.UNAVAILABLE },
        evidence = evidence,
        checkpointSigner = signer,
        clock = { CREATED_AT },
    )

    private fun evidenceEvent(): EvidenceEvent = EvidenceEvent(
        type = "vpn.state",
        severity = "info",
        subject = "state-1",
        detail = "detail-1",
        atMillis = 1_000L,
    )

    /**
     * Software P-256 engine that mirrors the [HybridArtifactSigner] JSON contract as components.
     *
     * It signs the canonical body with a real JCA ECDSA P-256 key. When [includeMlDsa] is set it
     * fabricates random ML-DSA-87 bytes to prove that verification fail-closes on a hybrid claim; it
     * never produces a valid ML-DSA signature.
     */
    private class SoftwareSignatureEngine(
        val keyPair: KeyPair = newP256KeyPair(),
        var includeMlDsa: Boolean = false,
        var signOtherBody: Boolean = false,
        val declaredKeyPair: KeyPair? = null,
    ) : WitnessDetachedSignatureEngine {
        var failure: Exception? = null

        override fun sign(body: ByteArray): WitnessDetachedSignatureEngine.DetachedSignature {
            failure?.let { throw it }
            val payload = if (signOtherBody) body + byteArrayOf(0x01) else body
            val signature = Signature.getInstance("SHA256withECDSA").run {
                initSign(keyPair.private)
                update(payload)
                sign()
            }
            val publicKeyDer = (declaredKeyPair ?: keyPair).public.encoded
            val keyId = sha256Hex(publicKeyDer)
            val ecdsa = WitnessCheckpointSignature(
                algorithm = WitnessCheckpointSigner.ECDSA_SIGNATURE_ALGORITHM,
                keyId = keyId,
                signatureBase64 = Base64.getEncoder().encodeToString(signature),
                publicKeyBase64 = Base64.getEncoder().encodeToString(publicKeyDer),
                status = "SIGNED",
            )
            val mlDsa = if (includeMlDsa) {
                val publicKey = ByteArray(64) { index -> (index + 1).toByte() }
                WitnessCheckpointSignature(
                    algorithm = WitnessCheckpointSigner.ML_DSA_87_ALGORITHM,
                    keyId = sha256Hex(publicKey),
                    signatureBase64 = Base64.getEncoder().encodeToString(ByteArray(128) { index -> (255 - index).toByte() }),
                    publicKeyBase64 = Base64.getEncoder().encodeToString(publicKey),
                    status = "SIGNED_HARDWARE",
                )
            } else {
                null
            }
            return WitnessDetachedSignatureEngine.DetachedSignature(
                ecdsa = ecdsa,
                mlDsa = mlDsa,
                mlDsaUnavailableStatus = if (mlDsa == null) "UNAVAILABLE" else null,
            )
        }

        companion object {
            fun newP256KeyPair(): KeyPair {
                val generator = KeyPairGenerator.getInstance("EC")
                generator.initialize(ECGenParameterSpec("secp256r1"))
                return generator.generateKeyPair()
            }
        }
    }

    private class FakeStatusStore(
        var status: TitanWitnessStatus = TitanWitnessStatus.INITIAL,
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
            this.status = status
            return true
        }

        override fun deviceId(): String = DEVICE_ID
    }

    private class FakeEvidenceStore : EvidenceStore {
        val events = mutableListOf<EvidenceEvent>()

        override fun open(): LedgerHealth = LedgerHealth(ok = true, records = events.size.toLong())

        override fun append(event: EvidenceEvent) {
            events += event
        }

        override fun verify(): LedgerHealth = LedgerHealth(ok = true, records = events.size.toLong())

        override fun recover(archiveDir: File, reason: String): RecoveryResult =
            throw UnsupportedOperationException("not used")

        override fun verifyRecoveryArchive(manifest: File): RecoveryArchiveHealth =
            RecoveryArchiveHealth(ok = false, reason = "not used")
    }

    /** Minimal in-memory [android.content.SharedPreferences] used to exercise the real store class. */
    private class MemoryPreferences : android.content.SharedPreferences {
        private val values = linkedMapOf<String, Any>()
        private val listeners = mutableSetOf<android.content.SharedPreferences.OnSharedPreferenceChangeListener>()

        override fun getAll(): MutableMap<String, *> = values.toMutableMap()

        override fun getString(key: String?, defValue: String?): String? = values[key] as? String ?: defValue

        override fun getStringSet(key: String?, defValues: Set<String>?): Set<String>? =
            @Suppress("UNCHECKED_CAST")
            (values[key] as? Set<String>) ?: defValues

        override fun getInt(key: String?, defValue: Int): Int = values[key] as? Int ?: defValue

        override fun getLong(key: String?, defValue: Long): Long = values[key] as? Long ?: defValue

        override fun getFloat(key: String?, defValue: Float): Float = values[key] as? Float ?: defValue

        override fun getBoolean(key: String?, defValue: Boolean): Boolean = values[key] as? Boolean ?: defValue

        override fun contains(key: String?): Boolean = values.containsKey(key)

        override fun edit(): android.content.SharedPreferences.Editor = MemoryEditor()

        override fun registerOnSharedPreferenceChangeListener(
            listener: android.content.SharedPreferences.OnSharedPreferenceChangeListener?,
        ) {
            if (listener != null) listeners += listener
        }

        override fun unregisterOnSharedPreferenceChangeListener(
            listener: android.content.SharedPreferences.OnSharedPreferenceChangeListener?,
        ) {
            if (listener != null) listeners -= listener
        }

        private inner class MemoryEditor : android.content.SharedPreferences.Editor {
            private val updates = linkedMapOf<String, Any>()
            private val removals = mutableSetOf<String>()
            private var clearRequested = false

            override fun putString(key: String?, value: String?) = stage(key, value)

            override fun putStringSet(key: String?, values: MutableSet<String>?) = stage(key, values)

            override fun putInt(key: String?, value: Int) = stage(key, value)

            override fun putLong(key: String?, value: Long) = stage(key, value)

            override fun putFloat(key: String?, value: Float) = stage(key, value)

            override fun putBoolean(key: String?, value: Boolean) = stage(key, value)

            override fun remove(key: String?): android.content.SharedPreferences.Editor {
                if (key != null) removals += key
                return this
            }

            override fun clear(): android.content.SharedPreferences.Editor {
                clearRequested = true
                return this
            }

            override fun commit(): Boolean {
                if (clearRequested) values.clear()
                removals.forEach(values::remove)
                updates.forEach { (key, value) -> values[key] = value }
                updates.clear()
                removals.clear()
                clearRequested = false
                return true
            }

            override fun apply() {
                commit()
            }

            private fun stage(key: String?, value: Any?): android.content.SharedPreferences.Editor {
                if (key != null && value != null) updates[key] = value
                return this
            }
        }
    }

    private companion object {
        const val DEVICE_ID = "device-1"
        const val CREATED_AT = 60_000L
        val TEST_KEY: SecretKey = SecretKeySpec(ByteArray(32) { 7 }, "HmacSHA256")

        fun sha256Hex(bytes: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
            return buildString(digest.size * 2) {
                for (byte in digest) {
                    val value = byte.toInt() and 0xff
                    append("0123456789abcdef"[value ushr 4])
                    append("0123456789abcdef"[value and 0x0f])
                }
            }
        }
    }
}
