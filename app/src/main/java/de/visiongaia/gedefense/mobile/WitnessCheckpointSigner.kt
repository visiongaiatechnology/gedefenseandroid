package de.visiongaia.gedefense.mobile

import android.content.Context
import de.visiongaia.gedefense.mobile.core.WitnessCheckpoint
import de.visiongaia.gedefense.mobile.core.WitnessCheckpointFactory
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

// STATUS: PLATIN
/**
 * Detached P-256 / ML-DSA-87 signature plane for [WitnessCheckpoint] bodies.
 *
 * Cryptographic statement (exact, no more and no less):
 *  - The signed message is exactly the canonical UTF-8 body
 *    `schema|deviceId|sequence|issuedAtMillis|ledgerDigestHex|hmacHex` of one structurally valid
 *    [WitnessCheckpoint]. [canonicalCheckpointBytes] and [canonicalCheckpointDigestHex] expose that
 *    rendering; [WitnessHybridSignature.signedDigestHex] is the SHA-256 of the same bytes.
 *  - The classical signature is ECDSA over NIST P-256 with SHA-256 (`SHA256withECDSA`), produced by
 *    the existing [HybridArtifactSigner] AndroidKeyStore key (StrongBox preferred, TEE fallback,
 *    keystore-software fallback possible). The DER signature and the X.509 SubjectPublicKeyInfo are
 *    persisted in the envelope; `keyId` is the lowercase SHA-256 of that public key DER.
 *  - The post-quantum component is ML-DSA-87 (FIPS 204) and only exists when the platform
 *    `AndroidKeyStore` on Android 17+ / KeyMint 5 hardware actually produced it through
 *    [HybridArtifactSigner]. When the platform cannot produce it, [WitnessHybridSignature.mlDsaBase64]
 *    is honestly `null` and the envelope algorithm is [ALGORITHM_ECDSA_P256_SHA256]; a hybrid claim
 *    ([ALGORITHM_ECDSA_P256_SHA256_ML_DSA_87]) is never written without real ML-DSA-87 bytes.
 *  - [verify] is fail-closed. A claimed hybrid signature is only `valid` when its ML-DSA-87 bytes
 *    were cryptographically verified by the local JCA provider; if no provider can verify them, the
 *    verdict is [WitnessMlDsaState.UNAVAILABLE] and `valid == false` (the classical component is then
 *    still reported separately via [WitnessSignatureVerdict.classicalValid]).
 *
 * Honest boundaries:
 *  - This class does not emit Android Key Attestation, so the envelope proves possession of the
 *    embedded signing key and nothing about which physical device or security level produced it.
 *    `ecdsaStatus` / `mlDsaStatus` preserve the signer-reported status strings
 *    (`SIGNED`, `SIGNED_HARDWARE`, `UNAVAILABLE`); they are evidence from [HybridArtifactSigner], not
 *    verified here.
 *  - The envelope is self-contained: any verifier that trusts the embedded public key accepts it.
 *    Binding an installation identity requires external pinning of [WitnessHybridSignature.keyId]
 *    (the optional `expectedKeyId` parameter exists for that) or future attestation.
 *  - ML-DSA-87 exists on a device only if the platform exposes it through AndroidKeyStore/JCA; the
 *    JVM unit-test path and all non-Android-17 devices exercise the honest P-256-only case.
 *  - The checkpoint HMAC-SHA256 body remains an independent possession proof. The detached signature
 *    does not replace it and is not an encryption primitive (FIPS 204 is signature-only).
 *
 * File mechanics: because [HybridArtifactSigner] only signs files, the signer writes the canonical
 * body to a random, app-private 0600 temporary file below `cacheDir`, asks the existing artifact
 * signer for the detached `.sig.json`, parses that file, and shreds (zero-overwrite then delete) both
 * temporary files in a `finally` block. Flash storage cannot guarantee physical erasure; this is a
 * best-effort overwrite of the app-private copies.
 */
class WitnessCheckpointSigner internal constructor(
    private val engine: WitnessDetachedSignatureEngine,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    /**
     * Produces one detached signature envelope for [checkpoint].
     *
     * Throws [WitnessSignatureException] when the checkpoint body is not structurally valid, the
     * hardware engine fails, the engine output does not satisfy the envelope contract, or the
     * assembled envelope fails its own structural/digest/key-id consistency check. Callers must treat
     * any throw as "not signed" and must never invent a signature.
     */
    @Throws(WitnessSignatureException::class)
    fun sign(checkpoint: WitnessCheckpoint): WitnessHybridSignature {
        if (!isWellFormedCheckpoint(checkpoint)) {
            throw WitnessSignatureException(
                REASON_CHECKPOINT_INVALID,
                "witness checkpoint body is not structurally valid",
            )
        }
        val body = canonicalCheckpointBytes(checkpoint)
        val digestHex: String
        val detached: WitnessDetachedSignatureEngine.DetachedSignature
        try {
            digestHex = sha256Hex(body)
            detached = engine.sign(body.copyOf())
        } catch (error: WitnessSignatureException) {
            throw error
        } catch (error: Exception) {
            throw WitnessSignatureException(REASON_ENGINE_FAILED, "hardware detached signature failed", error)
        } finally {
            body.fill(0)
        }

        val ecdsa = detached.ecdsa
        if (ecdsa.algorithm != ECDSA_SIGNATURE_ALGORITHM || !isWellFormedSignatureComponent(ecdsa) ||
            !ecdsa.status.startsWith(SIGNED_STATUS_PREFIX)
        ) {
            throw WitnessSignatureException(REASON_ENGINE_OUTPUT_INVALID, "detached ECDSA component is invalid")
        }
        val mlDsa = detached.mlDsa
        if (mlDsa != null) {
            if (mlDsa.algorithm != ML_DSA_87_ALGORITHM || !isWellFormedSignatureComponent(mlDsa) ||
                !mlDsa.status.startsWith(SIGNED_STATUS_PREFIX)
            ) {
                throw WitnessSignatureException(REASON_ENGINE_OUTPUT_INVALID, "detached ML-DSA-87 component is invalid")
            }
        }
        detached.mlDsaUnavailableStatus?.let { unavailableStatus ->
            if (mlDsa != null || !SIGNER_STATUS.matches(unavailableStatus)) {
                throw WitnessSignatureException(REASON_ENGINE_OUTPUT_INVALID, "contradictory ML-DSA-87 availability record")
            }
        }

        val createdAt = clock()
        if (createdAt <= 0L) {
            throw WitnessSignatureException(REASON_CLOCK_INVALID, "signature timestamp unavailable")
        }
        val signature = WitnessHybridSignature(
            schema = SCHEMA,
            keyId = ecdsa.keyId,
            algorithm = if (mlDsa == null) ALGORITHM_ECDSA_P256_SHA256 else ALGORITHM_ECDSA_P256_SHA256_ML_DSA_87,
            ecdsaDerBase64 = ecdsa.signatureBase64,
            mlDsaBase64 = mlDsa?.signatureBase64,
            signedDigestHex = digestHex,
            createdAt = createdAt,
            ecdsaPublicKeyDerBase64 = ecdsa.publicKeyBase64,
            mlDsaPublicKeyDerBase64 = mlDsa?.publicKeyBase64,
            ecdsaStatus = ecdsa.status,
            mlDsaStatus = mlDsa?.status ?: detached.mlDsaUnavailableStatus,
        )
        if (!isWellFormedEnvelope(signature) || !WitnessSignatureCodec.matchesCheckpoint(checkpoint, signature)) {
            throw WitnessSignatureException(REASON_ENGINE_OUTPUT_INVALID, "assembled witness signature envelope is invalid")
        }
        return signature
    }

    /**
     * Verifies [signature] against [checkpoint], fail-closed.
     *
     * Checks the envelope structure, the canonical body digest, the public-key/keyId binding, the
     * ECDSA P-256 signature and (only when the envelope claims it) the ML-DSA-87 signature. A hybrid
     * claim without post-quantum bytes, ML-DSA-87 bytes under a classical claim, a digest mismatch or
     * even a single invalid primitive all yield `valid == false`. `expectedKeyId` optionally pins the
     * verification to one previously trusted SHA-256 public-key identifier.
     */
    fun verify(
        checkpoint: WitnessCheckpoint,
        signature: WitnessHybridSignature,
        expectedKeyId: String? = null,
    ): WitnessSignatureVerdict {
        if (!isWellFormedCheckpoint(checkpoint)) {
            return WitnessSignatureVerdict(
                valid = false,
                classicalValid = false,
                digestMatches = false,
                claimConsistent = false,
                mlDsa = WitnessMlDsaState.NOT_PRESENT,
                failureCode = REASON_VERIFY_CHECKPOINT_INVALID,
            )
        }
        val claimConsistent = isClaimConsistent(signature)
        if (!isWellFormedEnvelope(signature)) {
            return WitnessSignatureVerdict(
                valid = false,
                classicalValid = false,
                digestMatches = false,
                claimConsistent = claimConsistent,
                mlDsa = WitnessMlDsaState.NOT_PRESENT,
                failureCode = REASON_VERIFY_ENVELOPE_INVALID,
            )
        }

        val body = canonicalCheckpointBytes(checkpoint)
        try {
            val digestMatches = constantTimeEquals(sha256Hex(body), signature.signedDigestHex)
            val ecdsaPublicKeyBytes = decodeBase64Capped(
                signature.ecdsaPublicKeyDerBase64,
                MAX_P256_PUBLIC_KEY_DER_BYTES,
            )
            val keyIdMatches = ecdsaPublicKeyBytes != null &&
                constantTimeEquals(sha256Hex(ecdsaPublicKeyBytes), signature.keyId)
            val ecdsaDer = decodeBase64Capped(signature.ecdsaDerBase64, MAX_ECDSA_SIGNATURE_BYTES)
            val ecdsaPublicKey = ecdsaPublicKeyBytes?.let(::parseP256PublicKey)
            val classicalValid = keyIdMatches && ecdsaDer != null && ecdsaPublicKey != null &&
                verifyEcdsa(body, ecdsaDer, ecdsaPublicKey)
            val mlDsaState = when {
                signature.mlDsaBase64 == null -> WitnessMlDsaState.NOT_PRESENT
                else -> verifyMlDsa87(body, signature)
            }
            val expectedKeyIdMatches = expectedKeyId == null || constantTimeEquals(expectedKeyId, signature.keyId)
            val failureCode = when {
                !claimConsistent -> REASON_VERIFY_CLAIM_INCONSISTENT
                !digestMatches -> REASON_VERIFY_DIGEST_MISMATCH
                !keyIdMatches -> REASON_VERIFY_KEY_ID_MISMATCH
                !expectedKeyIdMatches -> REASON_VERIFY_PINNED_KEY_ID_MISMATCH
                !classicalValid -> REASON_VERIFY_ECDSA_INVALID
                mlDsaState == WitnessMlDsaState.INVALID -> REASON_VERIFY_ML_DSA_INVALID
                mlDsaState == WitnessMlDsaState.UNAVAILABLE -> REASON_VERIFY_ML_DSA_UNAVAILABLE
                else -> null
            }
            val valid = failureCode == null &&
                (mlDsaState == WitnessMlDsaState.NOT_PRESENT || mlDsaState == WitnessMlDsaState.VERIFIED)
            return WitnessSignatureVerdict(
                valid = valid,
                classicalValid = classicalValid,
                digestMatches = digestMatches,
                claimConsistent = claimConsistent,
                mlDsa = mlDsaState,
                failureCode = failureCode,
            )
        } finally {
            body.fill(0)
        }
    }

    private fun verifyEcdsa(body: ByteArray, signatureDer: ByteArray, publicKey: ECPublicKey): Boolean = try {
        val verifier = Signature.getInstance(ECDSA_SIGNATURE_ALGORITHM)
        verifier.initVerify(publicKey)
        verifier.update(body)
        verifier.verify(signatureDer)
    } catch (_: Exception) {
        false
    }

    /**
     * Best-effort ML-DSA-87 verification through the platform JCA provider.
     *
     * The platform naming is not assumed: both `ML-DSA-87` and the generic `ML-DSA` names are
     * attempted as the JCA KeyFactory and Signature algorithm. No provider that can parse the embedded
     * X.509 key and verify the signature yields [WitnessMlDsaState.UNAVAILABLE], never `true`; a
     * provider that parses the key and rejects the signature yields [WitnessMlDsaState.INVALID].
     */
    private fun verifyMlDsa87(body: ByteArray, signature: WitnessHybridSignature): WitnessMlDsaState {
        val signatureBytes = decodeBase64Capped(
            signature.mlDsaBase64 ?: return WitnessMlDsaState.INVALID,
            MAX_ML_DSA_SIGNATURE_BYTES,
        ) ?: return WitnessMlDsaState.INVALID
        val publicKeyBytes = decodeBase64Capped(
            signature.mlDsaPublicKeyDerBase64 ?: return WitnessMlDsaState.INVALID,
            MAX_ML_DSA_PUBLIC_KEY_DER_BYTES,
        ) ?: return WitnessMlDsaState.INVALID
        val keySpec = X509EncodedKeySpec(publicKeyBytes)
        for (keyFactoryAlgorithm in ML_DSA_KEY_FACTORY_ALGORITHMS) {
            val publicKey = try {
                KeyFactory.getInstance(keyFactoryAlgorithm).generatePublic(keySpec)
            } catch (_: java.security.NoSuchAlgorithmException) {
                continue
            } catch (_: java.security.spec.InvalidKeySpecException) {
                continue
            } catch (_: RuntimeException) {
                continue
            }
            for (signatureAlgorithm in ML_DSA_SIGNATURE_ALGORITHMS) {
                val verifier = try {
                    Signature.getInstance(signatureAlgorithm)
                } catch (_: java.security.NoSuchAlgorithmException) {
                    continue
                }
                try {
                    verifier.initVerify(publicKey)
                    verifier.update(body)
                    return if (verifier.verify(signatureBytes)) {
                        WitnessMlDsaState.VERIFIED
                    } else {
                        WitnessMlDsaState.INVALID
                    }
                } catch (_: java.security.InvalidKeyException) {
                    // Key/algorithm combination rejected; try the next provider name.
                } catch (_: java.security.SignatureException) {
                    return WitnessMlDsaState.INVALID
                } catch (_: RuntimeException) {
                    return WitnessMlDsaState.INVALID
                }
            }
        }
        return WitnessMlDsaState.UNAVAILABLE
    }

    companion object {
        /** Envelope schema version for a detached witness checkpoint signature. */
        const val SCHEMA = "vgt-gedefense-witness-checkpoint-signature-v1"

        /** Honest classical-only claim: ECDSA P-256 / SHA-256, no post-quantum component present. */
        const val ALGORITHM_ECDSA_P256_SHA256 = "ECDSA-P256-SHA256"

        /** Hybrid claim, written only when a real ML-DSA-87 signature is present in the envelope. */
        const val ALGORITHM_ECDSA_P256_SHA256_ML_DSA_87 = "ECDSA-P256-SHA256+ML-DSA-87"

        /** JCA name of the classical signature algorithm used by [HybridArtifactSigner]. */
        const val ECDSA_SIGNATURE_ALGORITHM = "SHA256withECDSA"

        /** FIPS 204 signature algorithm name used by the platform. */
        const val ML_DSA_87_ALGORITHM = "ML-DSA-87"

        internal const val REASON_CHECKPOINT_INVALID = "witness_checkpoint_body_invalid"
        internal const val REASON_ENGINE_FAILED = "witness_signature_engine_failed"
        internal const val REASON_ENGINE_OUTPUT_INVALID = "witness_signature_engine_output_invalid"
        internal const val REASON_CLOCK_INVALID = "witness_signature_clock_invalid"

        internal const val REASON_VERIFY_CHECKPOINT_INVALID = "signature_checkpoint_invalid"
        internal const val REASON_VERIFY_ENVELOPE_INVALID = "signature_envelope_invalid"
        internal const val REASON_VERIFY_CLAIM_INCONSISTENT = "signature_claim_inconsistent"
        internal const val REASON_VERIFY_DIGEST_MISMATCH = "signature_digest_mismatch"
        internal const val REASON_VERIFY_KEY_ID_MISMATCH = "signature_key_id_mismatch"
        internal const val REASON_VERIFY_PINNED_KEY_ID_MISMATCH = "signature_pinned_key_id_mismatch"
        internal const val REASON_VERIFY_ECDSA_INVALID = "signature_ecdsa_invalid"
        internal const val REASON_VERIFY_ML_DSA_INVALID = "signature_mldsa_invalid"
        internal const val REASON_VERIFY_ML_DSA_UNAVAILABLE = "signature_mldsa_unavailable"

        /** Android-backed signer used by [TitanWitnessCoordinator]; construction performs no key I/O. */
        fun create(context: Context): WitnessCheckpointSigner =
            WitnessCheckpointSigner(HybridArtifactSignerEngine(context.applicationContext))

        /**
         * Exact canonical bytes covered by every witness checkpoint signature.
         *
         * The pipe-separated rendering is unambiguous because a structurally valid checkpoint
         * restricts `deviceId`, `ledgerDigestHex` and `hmacHex` to ASCII without `|`, and both numeric
         * fields are decimal. Throws [IllegalArgumentException] for an invalid checkpoint.
         */
        fun canonicalCheckpointBytes(checkpoint: WitnessCheckpoint): ByteArray {
            require(isWellFormedCheckpoint(checkpoint)) { "witness checkpoint body is not structurally valid" }
            return buildString(64 + checkpoint.deviceId.length + checkpoint.ledgerDigestHex.length + checkpoint.hmacHex.length) {
                append(checkpoint.schema)
                append('|')
                append(checkpoint.deviceId)
                append('|')
                append(checkpoint.sequence)
                append('|')
                append(checkpoint.issuedAtMillis)
                append('|')
                append(checkpoint.ledgerDigestHex)
                append('|')
                append(checkpoint.hmacHex)
            }.toByteArray(StandardCharsets.US_ASCII)
        }

        /** Lowercase SHA-256 of [canonicalCheckpointBytes]; the value stored as `signedDigestHex`. */
        fun canonicalCheckpointDigestHex(checkpoint: WitnessCheckpoint): String =
            sha256Hex(canonicalCheckpointBytes(checkpoint))
    }
}

/** One detached primitive signature (classical or post-quantum) with its public-key identifier. */
data class WitnessCheckpointSignature(
    /** JCA algorithm name: `SHA256withECDSA` or `ML-DSA-87`. */
    val algorithm: String,
    /** Lowercase SHA-256 of [publicKeyBase64]'s decoded X.509 SubjectPublicKeyInfo. */
    val keyId: String,
    /** Base64 of the detached signature (ECDSA DER for P-256, FIPS 204 encoding for ML-DSA-87). */
    val signatureBase64: String,
    /** Base64 X.509 SubjectPublicKeyInfo of the verifying key. */
    val publicKeyBase64: String,
    /** Signer-reported status string; evidence from the signer, not verified by [verify]. */
    val status: String,
)

/**
 * Persisted detached signature envelope for one [WitnessCheckpoint].
 *
 * The `algorithm` field is a claim and is validated by [WitnessCheckpointSigner.verify]:
 * [WitnessCheckpointSigner.ALGORITHM_ECDSA_P256_SHA256_ML_DSA_87] requires real ML-DSA-87 bytes,
 * [WitnessCheckpointSigner.ALGORITHM_ECDSA_P256_SHA256] forbids them.
 */
data class WitnessHybridSignature(
    val schema: String,
    /** SHA-256 of the classical P-256 public key; also the envelope's signing-key identifier. */
    val keyId: String,
    val algorithm: String,
    /** Base64 DER of the ECDSA P-256 signature over the canonical checkpoint body. */
    val ecdsaDerBase64: String,
    /** Base64 ML-DSA-87 signature, or `null` when the platform did not produce one. */
    val mlDsaBase64: String?,
    /** Lowercase SHA-256 of the canonical checkpoint body that was signed. */
    val signedDigestHex: String,
    val createdAt: Long,
    /** Base64 X.509 SubjectPublicKeyInfo of the ECDSA P-256 signing key. */
    val ecdsaPublicKeyDerBase64: String,
    /** Base64 X.509 SubjectPublicKeyInfo of the ML-DSA-87 key, or `null`. */
    val mlDsaPublicKeyDerBase64: String? = null,
    /** Signer-reported classical status (`SIGNED` on the current [HybridArtifactSigner] path). */
    val ecdsaStatus: String = "SIGNED",
    /** Signer-reported ML-DSA status (`SIGNED_HARDWARE` or `UNAVAILABLE`), or `null`. */
    val mlDsaStatus: String? = null,
) {
    /** True only when the envelope claims a P-256 + ML-DSA-87 hybrid signature. */
    val isHybridClaimed: Boolean get() = algorithm == WitnessCheckpointSigner.ALGORITHM_ECDSA_P256_SHA256_ML_DSA_87

    /** True only when real ML-DSA-87 bytes are present (the truthful hybrid prerequisite). */
    val hasPostQuantumSignature: Boolean get() = mlDsaBase64 != null
}

/** Result state of the optional ML-DSA-87 verification component. */
enum class WitnessMlDsaState {
    /** Envelope carries a classical P-256 signature only; no hybrid claim was made. */
    NOT_PRESENT,

    /** ML-DSA-87 signature was cryptographically verified by a local JCA provider. */
    VERIFIED,

    /** ML-DSA-87 signature or key is cryptographically invalid. */
    INVALID,

    /** No local JCA provider could parse/verify ML-DSA-87; the hybrid claim remains unverified. */
    UNAVAILABLE,
}

/** Fail-closed verification result of one [WitnessHybridSignature]. */
data class WitnessSignatureVerdict(
    /** True only when every claimed component verified and the envelope is internally consistent. */
    val valid: Boolean,
    /** True when the ECDSA P-256 signature over the canonical body verified with the embedded key. */
    val classicalValid: Boolean,
    /** True when `signedDigestHex` equals the SHA-256 of the canonical checkpoint body. */
    val digestMatches: Boolean,
    /** True when the algorithm claim and the presence/absence of ML-DSA-87 bytes agree. */
    val claimConsistent: Boolean,
    /** State of the optional ML-DSA-87 component. */
    val mlDsa: WitnessMlDsaState,
    /** Machine-readable rejection reason, or `null` when [valid] is true. */
    val failureCode: String?,
) {
    /** True only when the envelope claims and cryptographically proved a hybrid signature. */
    val hybridVerified: Boolean
        get() = claimConsistent && mlDsa == WitnessMlDsaState.VERIFIED
}

/** Typed, non-user-facing failure of the detached witness checkpoint signing path. */
class WitnessSignatureException(
    val reasonCode: String,
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

/**
 * Narrow signing-engine boundary: the only place that knows how a detached signature is produced.
 *
 * The production implementation ([HybridArtifactSignerEngine]) delegates to the existing
 * [HybridArtifactSigner]; the JVM tests substitute a software P-256 engine. The engine must return
 * honest components: no ML-DSA component unless real ML-DSA-87 bytes were produced.
 */
internal interface WitnessDetachedSignatureEngine {
    data class DetachedSignature(
        val ecdsa: WitnessCheckpointSignature,
        val mlDsa: WitnessCheckpointSignature?,
        /** Signer-reported reason when [mlDsa] is `null` (for example `UNAVAILABLE`). */
        val mlDsaUnavailableStatus: String? = null,
    )

    fun sign(body: ByteArray): DetachedSignature
}

/**
 * Production engine: signs the canonical body as an app-private file through the existing
 * [HybridArtifactSigner] and parses its detached `.sig.json` document.
 *
 * Only the JSON contract of [HybridArtifactSigner] is consumed, no new crypto library is introduced.
 * The temporary body file and the detached signature file are shredded after parsing and on every
 * failure. The engine does not claim ML-DSA-87 when the platform reports `UNAVAILABLE`.
 */
internal class HybridArtifactSignerEngine(context: Context) : WitnessDetachedSignatureEngine {
    private val appContext: Context = context.applicationContext
    private val artifactSigner: HybridArtifactSigner by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        HybridArtifactSigner(appContext)
    }

    override fun sign(body: ByteArray): WitnessDetachedSignatureEngine.DetachedSignature {
        if (body.isEmpty() || body.size > MAX_SIGNED_BODY_BYTES) {
            throw WitnessSignatureException(
                WitnessCheckpointSigner.REASON_ENGINE_FAILED,
                "detached signature body is empty or oversized",
            )
        }
        val directory = File(appContext.cacheDir, TEMP_DIRECTORY)
        var source: File? = null
        var detachedFile: File? = null
        try {
            val bodyFile = SecureFiles.createPrivateTempFile(directory, TEMP_FILE_PREFIX, TEMP_FILE_SUFFIX)
            source = bodyFile
            FileOutputStream(bodyFile, false).use { output ->
                output.write(body)
                output.fd.sync()
            }
            val produced = artifactSigner.writeDetachedSignature(bodyFile)
            detachedFile = produced
            val canonicalDirectory = directory.canonicalFile
            if (produced.parentFile?.canonicalFile != canonicalDirectory ||
                produced.name != bodyFile.name + DETACHED_SIGNATURE_SUFFIX ||
                !produced.isFile ||
                produced.length() !in 1L..MAX_SIGNATURE_JSON_BYTES
            ) {
                throw WitnessSignatureException(
                    WitnessCheckpointSigner.REASON_ENGINE_OUTPUT_INVALID,
                    "detached signature file contract violated",
                )
            }
            val root = JSONObject(produced.readText(StandardCharsets.UTF_8))
            return parseDetachedSignature(root, bodyFile, body)
        } catch (error: WitnessSignatureException) {
            throw error
        } catch (error: Exception) {
            throw WitnessSignatureException(
                WitnessCheckpointSigner.REASON_ENGINE_FAILED,
                "detached file signing failed",
                error,
            )
        } finally {
            detachedFile?.let(::shredPrivateTempFile)
            source?.let(::shredPrivateTempFile)
        }
    }

    private fun parseDetachedSignature(
        root: JSONObject,
        source: File,
        body: ByteArray,
    ): WitnessDetachedSignatureEngine.DetachedSignature {
        if (root.optInt("schema", -1) != SIGNATURE_DOCUMENT_SCHEMA) {
            throw invalidOutput("unsupported detached signature document schema")
        }
        if (root.optString("signed_file") != source.name) {
            throw invalidOutput("detached signature document names another file")
        }
        if (!constantTimeEquals(root.optString("sha256"), sha256Hex(body))) {
            throw invalidOutput("detached signature document digest mismatch")
        }

        val classical = root.optJSONObject("classical")
            ?: throw invalidOutput("classical signature component missing")
        if (classical.optString("algorithm") != WitnessCheckpointSigner.ECDSA_SIGNATURE_ALGORITHM) {
            throw invalidOutput("classical signature algorithm mismatch")
        }
        val ecdsaStatus = classical.optString("status")
        if (!ecdsaStatus.startsWith(SIGNED_STATUS_PREFIX)) {
            throw invalidOutput("classical signature not reported as signed")
        }
        val ecdsaPublicKey = classical.optString("public_key_der_b64")
        val ecdsaPublicKeyBytes = decodeBase64Capped(ecdsaPublicKey, MAX_P256_PUBLIC_KEY_DER_BYTES)
            ?: throw invalidOutput("classical public key encoding invalid")
        val ecdsaKeyId = sha256Hex(ecdsaPublicKeyBytes)
        if (!constantTimeEquals(classical.optString("public_key_sha256"), ecdsaKeyId)) {
            throw invalidOutput("classical public key digest mismatch")
        }
        val ecdsa = WitnessCheckpointSignature(
            algorithm = WitnessCheckpointSigner.ECDSA_SIGNATURE_ALGORITHM,
            keyId = ecdsaKeyId,
            signatureBase64 = classical.optString("signature_b64"),
            publicKeyBase64 = ecdsaPublicKey,
            status = ecdsaStatus,
        )
        if (!isWellFormedSignatureComponent(ecdsa)) {
            throw invalidOutput("classical signature component invalid")
        }

        val postQuantum = root.optJSONObject("post_quantum")
            ?: throw invalidOutput("post-quantum availability record missing")
        val postQuantumStatus = postQuantum.optString("status")
        var mlDsa: WitnessCheckpointSignature? = null
        var mlDsaUnavailableStatus: String? = null
        when {
            postQuantumStatus.startsWith(SIGNED_STATUS_PREFIX) -> {
                if (postQuantum.optString("algorithm") != WitnessCheckpointSigner.ML_DSA_87_ALGORITHM) {
                    throw invalidOutput("post-quantum signature algorithm mismatch")
                }
                val publicKey = postQuantum.optString("public_key_der_b64")
                val publicKeyBytes = decodeBase64Capped(publicKey, MAX_ML_DSA_PUBLIC_KEY_DER_BYTES)
                    ?: throw invalidOutput("post-quantum public key encoding invalid")
                val keyId = sha256Hex(publicKeyBytes)
                if (!constantTimeEquals(postQuantum.optString("public_key_sha256"), keyId)) {
                    throw invalidOutput("post-quantum public key digest mismatch")
                }
                val component = WitnessCheckpointSignature(
                    algorithm = WitnessCheckpointSigner.ML_DSA_87_ALGORITHM,
                    keyId = keyId,
                    signatureBase64 = postQuantum.optString("signature_b64"),
                    publicKeyBase64 = publicKey,
                    status = postQuantumStatus,
                )
                if (!isWellFormedSignatureComponent(component)) {
                    throw invalidOutput("post-quantum signature component invalid")
                }
                mlDsa = component
            }

            postQuantumStatus == UNAVAILABLE_STATUS -> {
                mlDsaUnavailableStatus = postQuantumStatus
            }

            else -> throw invalidOutput("unrecognized post-quantum status")
        }
        return WitnessDetachedSignatureEngine.DetachedSignature(ecdsa, mlDsa, mlDsaUnavailableStatus)
    }

    private fun invalidOutput(message: String): WitnessSignatureException =
        WitnessSignatureException(WitnessCheckpointSigner.REASON_ENGINE_OUTPUT_INVALID, message)

    private companion object {
        const val SIGNATURE_DOCUMENT_SCHEMA = 1
        const val TEMP_DIRECTORY = "witness-checkpoint-signing"
        const val TEMP_FILE_PREFIX = "witness-"
        const val TEMP_FILE_SUFFIX = ".body"
        const val DETACHED_SIGNATURE_SUFFIX = ".sig.json"
        const val MAX_SIGNED_BODY_BYTES = 4_096
        const val MAX_SIGNATURE_JSON_BYTES = 65_536L
        const val UNAVAILABLE_STATUS = "UNAVAILABLE"
    }
}

/**
 * Persistence codec for [WitnessHybridSignature] (SharedPreferences value, app-private).
 *
 * The line format is `schema|keyId|algorithm|ecdsaDerBase64|mlDsaBase64|signedDigestHex|createdAt|
 * ecdsaPublicKeyDerBase64|mlDsaPublicKeyDerBase64|ecdsaStatus|mlDsaStatus`; absent post-quantum parts
 * are empty fields. Every decoded envelope is re-validated structurally; a malformed value yields
 * `null`, never a partially trusted signature.
 */
internal object WitnessSignatureCodec {
    private const val FIELD_COUNT = 11

    fun encode(signature: WitnessHybridSignature): String {
        require(isWellFormedEnvelope(signature)) { "invalid witness signature envelope" }
        val line = listOf(
            signature.schema,
            signature.keyId,
            signature.algorithm,
            signature.ecdsaDerBase64,
            signature.mlDsaBase64.orEmpty(),
            signature.signedDigestHex,
            signature.createdAt.toString(),
            signature.ecdsaPublicKeyDerBase64,
            signature.mlDsaPublicKeyDerBase64.orEmpty(),
            signature.ecdsaStatus,
            signature.mlDsaStatus.orEmpty(),
        ).joinToString("|")
        require(line.length <= MAX_ENVELOPE_CHARS) { "witness signature envelope oversized" }
        return line
    }

    fun decode(raw: String): WitnessHybridSignature? {
        if (raw.length !in 1..MAX_ENVELOPE_CHARS) return null
        val fields = raw.split('|')
        if (fields.size != FIELD_COUNT) return null
        val createdAt = fields[6].toLongOrNull() ?: return null
        val signature = WitnessHybridSignature(
            schema = fields[0],
            keyId = fields[1],
            algorithm = fields[2],
            ecdsaDerBase64 = fields[3],
            mlDsaBase64 = fields[4].ifEmpty { null },
            signedDigestHex = fields[5],
            createdAt = createdAt,
            ecdsaPublicKeyDerBase64 = fields[7],
            mlDsaPublicKeyDerBase64 = fields[8].ifEmpty { null },
            ecdsaStatus = fields[9],
            mlDsaStatus = fields[10].ifEmpty { null },
        )
        return if (isWellFormedEnvelope(signature)) signature else null
    }

    /** True when [signature] structurally belongs to [checkpoint] (schema, digest and key binding). */
    fun matchesCheckpoint(checkpoint: WitnessCheckpoint, signature: WitnessHybridSignature): Boolean {
        if (!isWellFormedCheckpoint(checkpoint) || !isWellFormedEnvelope(signature)) return false
        val body = WitnessCheckpointSigner.canonicalCheckpointBytes(checkpoint)
        return try {
            constantTimeEquals(sha256Hex(body), signature.signedDigestHex)
        } finally {
            body.fill(0)
        }
    }
}

private const val MAX_ECDSA_SIGNATURE_BYTES = 256
private const val MAX_P256_PUBLIC_KEY_DER_BYTES = 256
private const val MAX_ML_DSA_SIGNATURE_BYTES = 8_192
private const val MAX_ML_DSA_PUBLIC_KEY_DER_BYTES = 8_192
private const val MAX_ENVELOPE_CHARS = 32_768
private const val SHRED_CHUNK_BYTES = 4_096
private const val SIGNED_STATUS_PREFIX = "SIGNED"
private const val HEX_DIGITS = "0123456789abcdef"

private val HEX_64 = Regex("[0-9a-f]{64}")
private val DEVICE_ID = Regex("[A-Za-z0-9._:-]{3,96}")
private val SIGNER_STATUS = Regex("[A-Z][A-Z0-9_]{0,63}")
private val ML_DSA_KEY_FACTORY_ALGORITHMS = listOf("ML-DSA-87", "ML-DSA")
private val ML_DSA_SIGNATURE_ALGORITHMS = listOf("ML-DSA-87", "ML-DSA")

/** NIST P-256 parameters resolved through the local JCA provider; `null` when unavailable. */
private val P256_PARAMETERS: ECParameterSpec? = runCatching {
    AlgorithmParameters.getInstance("EC")
        .apply { init(ECGenParameterSpec("secp256r1")) }
        .getParameterSpec(ECParameterSpec::class.java)
}.getOrNull()

private fun isWellFormedCheckpoint(checkpoint: WitnessCheckpoint): Boolean =
    checkpoint.schema == WitnessCheckpointFactory.SCHEMA &&
        DEVICE_ID.matches(checkpoint.deviceId) &&
        checkpoint.sequence >= 1L &&
        checkpoint.issuedAtMillis > 0L &&
        HEX_64.matches(checkpoint.ledgerDigestHex) &&
        HEX_64.matches(checkpoint.hmacHex)

private fun isWellFormedSignatureComponent(component: WitnessCheckpointSignature): Boolean {
    if (!HEX_64.matches(component.keyId) || !SIGNER_STATUS.matches(component.status)) return false
    val signatureLimit = when (component.algorithm) {
        WitnessCheckpointSigner.ECDSA_SIGNATURE_ALGORITHM -> MAX_ECDSA_SIGNATURE_BYTES
        WitnessCheckpointSigner.ML_DSA_87_ALGORITHM -> MAX_ML_DSA_SIGNATURE_BYTES
        else -> return false
    }
    val publicKeyLimit = when (component.algorithm) {
        WitnessCheckpointSigner.ECDSA_SIGNATURE_ALGORITHM -> MAX_P256_PUBLIC_KEY_DER_BYTES
        WitnessCheckpointSigner.ML_DSA_87_ALGORITHM -> MAX_ML_DSA_PUBLIC_KEY_DER_BYTES
        else -> return false
    }
    if (decodeBase64Capped(component.signatureBase64, signatureLimit) == null) return false
    val publicKeyBytes = decodeBase64Capped(component.publicKeyBase64, publicKeyLimit) ?: return false
    return constantTimeEquals(sha256Hex(publicKeyBytes), component.keyId)
}

private fun isClaimConsistent(signature: WitnessHybridSignature): Boolean = when (signature.algorithm) {
    WitnessCheckpointSigner.ALGORITHM_ECDSA_P256_SHA256 ->
        signature.mlDsaBase64 == null && signature.mlDsaPublicKeyDerBase64 == null

    WitnessCheckpointSigner.ALGORITHM_ECDSA_P256_SHA256_ML_DSA_87 ->
        signature.mlDsaBase64 != null && signature.mlDsaPublicKeyDerBase64 != null && signature.mlDsaStatus != null

    else -> false
}

private fun isWellFormedEnvelope(signature: WitnessHybridSignature): Boolean {
    if (signature.schema != WitnessCheckpointSigner.SCHEMA) return false
    if (!HEX_64.matches(signature.keyId) || !HEX_64.matches(signature.signedDigestHex)) return false
    if (signature.createdAt <= 0L) return false
    if (!SIGNER_STATUS.matches(signature.ecdsaStatus)) return false
    if (signature.mlDsaStatus != null && !SIGNER_STATUS.matches(signature.mlDsaStatus)) return false
    if (!isClaimConsistent(signature)) return false
    val ecdsaComponent = WitnessCheckpointSignature(
        algorithm = WitnessCheckpointSigner.ECDSA_SIGNATURE_ALGORITHM,
        keyId = signature.keyId,
        signatureBase64 = signature.ecdsaDerBase64,
        publicKeyBase64 = signature.ecdsaPublicKeyDerBase64,
        status = signature.ecdsaStatus,
    )
    if (!isWellFormedSignatureComponent(ecdsaComponent)) return false
    val mlDsaBase64 = signature.mlDsaBase64 ?: return true
    val mlDsaPublicKeyBase64 = signature.mlDsaPublicKeyDerBase64 ?: return false
    if (decodeBase64Capped(mlDsaBase64, MAX_ML_DSA_SIGNATURE_BYTES) == null) return false
    return decodeBase64Capped(mlDsaPublicKeyBase64, MAX_ML_DSA_PUBLIC_KEY_DER_BYTES) != null
}

private fun parseP256PublicKey(encoded: ByteArray): ECPublicKey? = try {
    val publicKey = KeyFactory.getInstance("EC")
        .generatePublic(X509EncodedKeySpec(encoded)) as? ECPublicKey
    if (publicKey == null || !isP256Parameters(publicKey.params)) null else publicKey
} catch (_: Exception) {
    null
}

private fun isP256Parameters(actual: ECParameterSpec): Boolean {
    val expected = P256_PARAMETERS
        ?: return actual.curve.field.fieldSize == 256 && actual.order.bitLength() == 256
    return actual.curve == expected.curve &&
        actual.generator == expected.generator &&
        actual.order == expected.order &&
        actual.cofactor == expected.cofactor
}

private fun decodeBase64Capped(value: String, maxBytes: Int): ByteArray? {
    if (value.isEmpty()) return null
    val maximumEncodedChars = ((maxBytes + 2) / 3) * 4 + 4
    if (value.length > maximumEncodedChars) return null
    val decoded = try {
        Base64.getDecoder().decode(value)
    } catch (_: IllegalArgumentException) {
        return null
    }
    if (decoded.isEmpty() || decoded.size > maxBytes) return null
    return decoded
}

private fun sha256Hex(bytes: ByteArray): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
    return buildString(digest.size * 2) {
        for (byte in digest) {
            val value = byte.toInt() and 0xff
            append(HEX_DIGITS[value ushr 4])
            append(HEX_DIGITS[value and 0x0f])
        }
    }
}

private fun constantTimeEquals(left: String, right: String): Boolean = MessageDigest.isEqual(
    left.toByteArray(StandardCharsets.US_ASCII),
    right.toByteArray(StandardCharsets.US_ASCII),
)

/** Best-effort zero-overwrite and delete of an app-private temporary file. */
private fun shredPrivateTempFile(file: File) {
    try {
        if (file.isFile && file.length() > 0L) {
            RandomAccessFile(file, "rw").use { randomAccess ->
                val zeros = ByteArray(SHRED_CHUNK_BYTES)
                var remaining = randomAccess.length()
                while (remaining > 0L) {
                    val chunk = minOf(remaining, zeros.size.toLong()).toInt()
                    randomAccess.write(zeros, 0, chunk)
                    remaining -= chunk
                }
                randomAccess.fd.sync()
            }
        }
    } catch (_: Exception) {
        // Overwrite is best-effort; the deletion below is the authoritative cleanup of the handle.
    } finally {
        runCatching { file.delete() }
    }
}
