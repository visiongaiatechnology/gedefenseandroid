package de.visiongaia.gedefense.mobile

import android.annotation.SuppressLint
import android.annotation.TargetApi
import android.content.Context
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.os.Build
import android.security.advancedprotection.AdvancedProtectionManager
import de.visiongaia.gedefense.mobile.core.EvidenceEvent
import de.visiongaia.gedefense.mobile.core.EvidenceStore
import de.visiongaia.gedefense.mobile.core.WitnessCheckpoint
import de.visiongaia.gedefense.mobile.core.WitnessCheckpointFactory
import java.security.SecureRandom
import java.util.Locale
import javax.crypto.SecretKey

/**
 * Local-only witness state.
 *
 * This build has no pairing, transport or remote verifier, so [READY] only means "at least one
 * locally persisted, HMAC-authenticated checkpoint exists". There is deliberately no PAIRED state.
 */
enum class TitanWitnessState { UNPAIRED, READY }

/**
 * Android Advanced Protection Mode as far as this application may observe it.
 *
 * [UNAVAILABLE] is not "disabled": it means the API level, system service or required query
 * permission is absent, so no truthful boolean can be derived.
 */
enum class WitnessAdvancedProtection { UNAVAILABLE, DISABLED, ENABLED }

/**
 * Durable witness status: the last checkpoint, its allocation counters and its optional detached
 * signature.
 *
 * The checkpoint body itself is always HMAC-SHA256 (`vgt-gedefense-witness-checkpoint-v1`). When
 * [signature] is present, it is a detached [HybridArtifactSigner]-based signature over the canonical
 * checkpoint body; [signatureAlgorithm] states truthfully whether that envelope is classical
 * (`ECDSA-P256-SHA256`) or hybrid (`ECDSA-P256-SHA256+ML-DSA-87`). A missing signature means the
 * checkpoint stays HMAC-only and [signed] is `false`; no hybrid claim is ever derived from an absent
 * post-quantum component.
 */
data class TitanWitnessStatus(
    val state: TitanWitnessState = TitanWitnessState.UNPAIRED,
    val checkpointsCreated: Long = 0L,
    val lastCheckpoint: WitnessCheckpoint? = null,
    val advancedProtection: WitnessAdvancedProtection = WitnessAdvancedProtection.UNAVAILABLE,
    val signature: WitnessHybridSignature? = null,
) {
    val lastCheckpointAtMillis: Long get() = lastCheckpoint?.issuedAtMillis ?: 0L
    val lastLedgerDigestPrefix: String? get() = lastCheckpoint?.ledgerDigestHex?.take(16)

    /**
     * True only when a detached signature envelope was produced and persisted for the checkpoint.
     *
     * It does not assert independent verification of the optional ML-DSA-87 component: [signed] means
     * the P-256/digest/claim self-check passed at issuance and the envelope is durably stored.
     */
    val signed: Boolean get() = lastCheckpoint != null && signature != null

    /**
     * Honest signature-suite claim of the persisted envelope, or `null` when unsigned.
     *
     * `ECDSA-P256-SHA256` means P-256 only; `ECDSA-P256-SHA256+ML-DSA-87` is only written when real
     * ML-DSA-87 bytes were returned by the platform signer.
     */
    val signatureAlgorithm: String? get() = if (signed) signature?.algorithm else null

    companion object {
        val INITIAL = TitanWitnessStatus()

        /** Counter high-water mark; far above any realistic checkpoint count, far below Long.MAX. */
        internal const val MAX_CHECKPOINTS = 9_000_000_000_000_000L
    }
}

/**
 * One refresh result.
 *
 * A null [checkpoint] with [failureCode] set is a fail-soft outcome: the previously persisted status
 * is returned and no checkpoint or sequence is invented. [evidenceEventAppended] is true only after
 * [EvidenceStore.append] returned normally.
 *
 * [failureCode] can also be set together with a non-null [checkpoint]: that is the honest
 * "checkpoint persisted, but its detached signature or journal row failed" case. In particular
 * [TitanWitnessCoordinator.FAILURE_SIGNATURE] means the HMAC checkpoint is durable but
 * `status.signed == false`; the caller must not report a signed checkpoint then.
 */
data class TitanWitnessRefresh(
    val status: TitanWitnessStatus,
    val checkpoint: WitnessCheckpoint? = null,
    val evidenceEventAppended: Boolean = false,
    val failureCode: String? = null,
    val failure: Throwable? = null,
)

/**
 * Process-local observation of the most recent witness refresh.
 *
 * [lastFailureCode] is the failure code of the latest attempt ([TitanWitnessRefresh.failureCode]) or
 * `null` when that attempt reported no failure. [lastSuccessAtMillis] only moves when an attempt
 * produced a durable checkpoint without any failure code. Nothing here is persisted: after a process
 * restart the card truthfully reports "no failure recorded" and the durable checkpoint remains in
 * [TitanWitnessStatus].
 */
internal object TitanWitnessRuntimeStatus {
    data class Observation(
        val lastAttemptAtMillis: Long = 0L,
        val lastSuccessAtMillis: Long = 0L,
        val lastFailureCode: String? = null,
    )

    private val lock = Any()
    private var observation = Observation()

    fun record(refresh: TitanWitnessRefresh, atMillis: Long) {
        synchronized(lock) {
            val now = atMillis.coerceAtLeast(1L)
            val durableCheckpoint = refresh.checkpoint != null && refresh.failureCode == null
            observation = Observation(
                lastAttemptAtMillis = now,
                lastSuccessAtMillis = if (durableCheckpoint) now else observation.lastSuccessAtMillis,
                lastFailureCode = refresh.failureCode,
            )
        }
    }

    fun recordFailure(failureCode: String, atMillis: Long) {
        synchronized(lock) {
            observation = observation.copy(
                lastAttemptAtMillis = atMillis.coerceAtLeast(1L),
                lastFailureCode = failureCode,
            )
        }
    }

    fun observe(): Observation = synchronized(lock) { observation }

    /** Test hook; production code never resets the observation. */
    fun resetForTest() {
        synchronized(lock) { observation = Observation() }
    }
}

/**
 * Render-ready, truth-preserving view of the witness status card.
 *
 * [sequence] stays `null` until a checkpoint is durably persisted, [signed] mirrors
 * [TitanWitnessStatus.signed] and [signatureAlgorithm] is the honest persisted envelope claim or
 * `null`. [lastFailureCode] comes from [TitanWitnessRuntimeStatus] and is process-local.
 */
internal data class TitanWitnessCardState(
    val state: TitanWitnessState,
    val checkpointsCreated: Long,
    val sequence: Long?,
    val signed: Boolean,
    val signatureAlgorithm: String?,
    val lastCheckpointAtMillis: Long,
    val lastAttemptAtMillis: Long,
    val lastFailureCode: String?,
) {
    val ready: Boolean get() = state == TitanWitnessState.READY
}

internal fun titanWitnessCardState(
    status: TitanWitnessStatus,
    observation: TitanWitnessRuntimeStatus.Observation,
): TitanWitnessCardState = TitanWitnessCardState(
    state = status.state,
    checkpointsCreated = status.checkpointsCreated,
    sequence = status.lastCheckpoint?.sequence,
    signed = status.signed,
    signatureAlgorithm = status.signatureAlgorithm,
    lastCheckpointAtMillis = status.lastCheckpointAtMillis,
    lastAttemptAtMillis = observation.lastAttemptAtMillis,
    lastFailureCode = observation.lastFailureCode,
)

/** Small app-private sequence/status persistence boundary (SharedPreferences on Android). */
internal interface WitnessStatusStore {
    fun load(): TitanWitnessStatus

    /** Reserves and durably persists the next sequence before a checkpoint is issued; 0 on failure. */
    fun allocateSequence(): Long

    /** Persists the complete status synchronously; false means the caller must not claim it. */
    fun save(status: TitanWitnessStatus): Boolean

    /** Stable, app-generated installation identifier; null when it cannot be established durably. */
    fun deviceId(): String?
}

/**
 * Produces, persists and journals local Witness checkpoints over the Evidence ledger tail.
 *
 * Scope and honesty boundaries:
 *  - reads at most [TAIL_LIMIT] verified ledger events through the injected `tailSource`, which must
 *    be in ledger order (oldest first) so a verifier can reproduce the same row digest;
 *  - creates the HMAC-SHA256 checkpoint body with [WitnessCheckpointFactory], self-verifies it and
 *    persists sequence/status *before* appending the `witness.checkpoint` evidence event;
 *  - never performs network I/O, pairing, push delivery or a PAIRED claim;
 *  - never creates a checkpoint without a verified tail, an available HMAC key, a durable sequence
 *    and a successful status write. Every failure path returns the previously persisted status.
 *
 * Cryptographic boundary: when a [WitnessCheckpointSigner] is injected (the production [create]
 * factory always supplies one), the coordinator asks it for a detached signature over the canonical
 * checkpoint body, self-checks the returned envelope and only then persists it inside
 * [TitanWitnessStatus.signature]. The existing `HybridArtifactSigner` supplies the AndroidKeyStore
 * P-256 key and, *only* on Android 17+ / KeyMint 5 hardware that actually exposes it, a second
 * ML-DSA-87 signature. If the signer is absent or the signing/self-check step fails, the checkpoint
 * stays HMAC-only, `status.signed` is `false` and no hybrid claim is stored. The HMAC body and the
 * detached signature are independent proofs; neither is used for encryption.
 *
 * Advanced Protection: [AndroidAdvancedProtection] reads the public API 36
 * `AdvancedProtectionManager` behind an SDK/permission gate. The public API 36 SDK contains no
 * Intrusion-Log API, and the query permission is intentionally not declared (no manifest change in
 * this scope), so the hook currently resolves to [WitnessAdvancedProtection.UNAVAILABLE]. No
 * reflection and no placeholder API are used.
 */
class TitanWitnessCoordinator internal constructor(
    private val deviceIdProvider: () -> String?,
    private val tailSource: (Int) -> List<EvidenceEvent>,
    private val statusStore: WitnessStatusStore,
    private val keyProvider: () -> SecretKey?,
    private val advancedProtection: () -> WitnessAdvancedProtection,
    private val evidence: EvidenceStore,
    private val checkpointSigner: WitnessCheckpointSigner? = null,
    private val clock: () -> Long = { System.currentTimeMillis() },
) {
    private val refreshLock = Any()

    /** Last durably persisted status; never throws and never invents a READY state. */
    fun status(): TitanWitnessStatus = synchronized(refreshLock) {
        try {
            statusStore.load()
        } catch (_: Exception) {
            TitanWitnessStatus.INITIAL
        }
    }

    /**
     * Performs one bounded witness refresh.
     *
     * Call off the main thread: tail verification decrypts the complete active Evidence segment and
     * the status store commits synchronously. The method itself is safe to call concurrently.
     */
    fun refresh(nowMillis: Long = clock()): TitanWitnessRefresh = synchronized(refreshLock) {
        refreshLocked(nowMillis.coerceAtLeast(1L))
    }

    private fun refreshLocked(now: Long): TitanWitnessRefresh {
        val stored = try {
            statusStore.load()
        } catch (error: Exception) {
            return failure(TitanWitnessStatus.INITIAL, FAILURE_STATUS_LOAD, error)
        }
        val deviceId = try {
            deviceIdProvider()
        } catch (error: Exception) {
            return failure(stored, FAILURE_DEVICE_ID, error)
        } ?: return failure(stored, FAILURE_DEVICE_ID, null)
        if (!DEVICE_ID.matches(deviceId)) return failure(stored, FAILURE_DEVICE_ID, null)

        // A changed installation identifier invalidates the binding of the old checkpoint. Keep the
        // historical counter but never present the old checkpoint or its signature as current.
        val base = if (stored.lastCheckpoint != null && stored.lastCheckpoint.deviceId != deviceId) {
            stored.copy(state = TitanWitnessState.UNPAIRED, lastCheckpoint = null, signature = null)
        } else {
            stored
        }

        val protection = try {
            advancedProtection()
        } catch (_: Exception) {
            WitnessAdvancedProtection.UNAVAILABLE
        }

        val rows = try {
            tailSource(TAIL_LIMIT).asSequence()
                .take(TAIL_LIMIT)
                .map { event -> witnessLedgerRow(event) ?: throw IllegalArgumentException("witness row rejected") }
                .toList()
        } catch (error: Exception) {
            return failure(base.copy(advancedProtection = protection), FAILURE_TAIL, error)
        }
        if (rows.isEmpty()) {
            return TitanWitnessRefresh(base.copy(advancedProtection = protection))
        }

        val key = try {
            keyProvider()
        } catch (error: Exception) {
            return failure(base.copy(advancedProtection = protection), FAILURE_KEY, error)
        } ?: return failure(base.copy(advancedProtection = protection), FAILURE_KEY, null)

        val sequence = try {
            statusStore.allocateSequence()
        } catch (error: Exception) {
            return failure(base.copy(advancedProtection = protection), FAILURE_SEQUENCE, error)
        }
        if (sequence <= 0L || sequence > TitanWitnessStatus.MAX_CHECKPOINTS) {
            return failure(base.copy(advancedProtection = protection), FAILURE_SEQUENCE, null)
        }

        val checkpoint = try {
            WitnessCheckpointFactory.create(deviceId, sequence, now, rows, key)
        } catch (error: Exception) {
            return failure(base.copy(advancedProtection = protection), FAILURE_CHECKPOINT, error)
        }
        val verified = try {
            WitnessCheckpointFactory.verify(checkpoint, deviceId, rows, key)
        } catch (_: Exception) {
            false
        }
        if (!verified) {
            return failure(base.copy(advancedProtection = protection), FAILURE_CHECKPOINT, null)
        }

        // Detached-signature plane: optional, locally self-verified and fail-soft. A signer failure
        // never downgrades or hides the HMAC checkpoint, but it must also never leave a signed claim.
        val issued = issueSignature(checkpoint)

        val checkpointsCreated = if (base.checkpointsCreated >= TitanWitnessStatus.MAX_CHECKPOINTS) {
            TitanWitnessStatus.MAX_CHECKPOINTS
        } else {
            base.checkpointsCreated + 1L
        }
        val persisted = TitanWitnessStatus(
            state = TitanWitnessState.READY,
            checkpointsCreated = checkpointsCreated,
            lastCheckpoint = checkpoint,
            advancedProtection = protection,
            signature = issued.signature,
        )
        if (!statusStore.save(persisted)) {
            return failure(base.copy(advancedProtection = protection), FAILURE_STATUS_SAVE, null)
        }

        return try {
            evidence.append(witnessEvidenceEvent(deviceId, checkpoint, rows.size, protection, issued.signature))
            TitanWitnessRefresh(
                status = persisted,
                checkpoint = checkpoint,
                evidenceEventAppended = true,
                failureCode = issued.failureCode,
                failure = issued.failure,
            )
        } catch (error: Exception) {
            // The checkpoint and status are already durable; only the journal row is missing. The
            // caller must not report a healthy Evidence write in this branch.
            TitanWitnessRefresh(persisted, checkpoint, failureCode = FAILURE_EVIDENCE_APPEND, failure = error)
        }
    }

    /**
     * Attempts the detached signature and verifies it with this signer before anything is persisted.
     *
     * Returns all-`null` when no signer is configured (HMAC-only deployment). A present signer that
     * fails, or whose own envelope does not pass the local P-256/digest/claim self-check, yields
     * [FAILURE_SIGNATURE] and no signature; ML-DSA-87 that the local JCA provider cannot verify is
     * tolerated for persistence only when the signer reported genuine bytes, because `verify` then
     * reports [WitnessMlDsaState.UNAVAILABLE] instead of a false positive.
     */
    private fun issueSignature(checkpoint: WitnessCheckpoint): WitnessSignatureIssue {
        val signer = checkpointSigner ?: return WitnessSignatureIssue(null, null, null)
        return try {
            val signature = signer.sign(checkpoint)
            val verdict = signer.verify(checkpoint, signature)
            val accepted = verdict.classicalValid &&
                verdict.digestMatches &&
                verdict.claimConsistent &&
                verdict.mlDsa != WitnessMlDsaState.INVALID
            if (accepted) {
                WitnessSignatureIssue(signature, null, null)
            } else {
                WitnessSignatureIssue(
                    signature = null,
                    failureCode = FAILURE_SIGNATURE,
                    failure = WitnessSignatureException(
                        SIGNATURE_SELF_CHECK_FAILED,
                        "detached witness signature rejected by local self-verification",
                    ),
                )
            }
        } catch (error: Exception) {
            WitnessSignatureIssue(null, FAILURE_SIGNATURE, error)
        }
    }

    private fun failure(status: TitanWitnessStatus, code: String, error: Throwable?): TitanWitnessRefresh =
        TitanWitnessRefresh(status = status, failureCode = code, failure = error)

    private fun witnessEvidenceEvent(
        deviceId: String,
        checkpoint: WitnessCheckpoint,
        rows: Int,
        protection: WitnessAdvancedProtection,
        signature: WitnessHybridSignature?,
    ): EvidenceEvent = EvidenceEvent(
        type = WITNESS_EVENT_TYPE,
        severity = "info",
        subject = deviceId,
        detail = buildString {
            append("schema=").append(checkpoint.schema)
            append("; seq=").append(checkpoint.sequence)
            append("; issued_at=").append(checkpoint.issuedAtMillis)
            append("; digest=").append(checkpoint.ledgerDigestHex)
            append("; hmac=").append(checkpoint.hmacHex)
            append("; rows=").append(rows)
            append("; advanced_protection=").append(protection.name.lowercase(Locale.ROOT))
            append("; signed=").append(signature != null)
            if (signature != null) append("; algorithm=").append(signature.algorithm)
        }.take(MAX_EVENT_DETAIL_CHARS),
        atMillis = checkpoint.issuedAtMillis,
    )

    companion object {
        /** Bounded number of ledger rows requested per refresh; must stay below the factory cap. */
        const val TAIL_LIMIT = 64

        const val WITNESS_EVENT_TYPE = "witness.checkpoint"

        internal const val FAILURE_DEVICE_ID = "witness_device_id_unavailable"
        internal const val FAILURE_TAIL = "witness_tail_unavailable"
        internal const val FAILURE_KEY = "witness_key_unavailable"
        internal const val FAILURE_SEQUENCE = "witness_sequence_unavailable"
        internal const val FAILURE_CHECKPOINT = "witness_checkpoint_unavailable"
        internal const val FAILURE_STATUS_LOAD = "witness_status_load_failed"
        internal const val FAILURE_STATUS_SAVE = "witness_status_save_failed"
        internal const val FAILURE_EVIDENCE_APPEND = "witness_evidence_append_failed"

        /** Detached signature could not be produced or did not pass local self-verification. */
        internal const val FAILURE_SIGNATURE = "witness_signature_unavailable"

        private const val SIGNATURE_SELF_CHECK_FAILED = "witness_signature_self_check_failed"
        private const val MAX_EVENT_DETAIL_CHARS = 1900
        private const val PREFERENCES_NAME = "gedefense_witness"
        private const val KEY_PURPOSE = "witness-checkpoint"

        private val DEVICE_ID = Regex("[A-Za-z0-9._:-]{3,96}")

        /**
         * Builds the Android-backed coordinator.
         *
         * The status store is app-private SharedPreferences: it contains no secret (an HMAC tag and a
         * detached signature are proofs, not keys), and the checkpoint body is independently
         * authenticated. Android app sandboxing, not SharedPreferences, is the integrity boundary for
         * the anti-rollback counter.
         *
         * The detached [WitnessCheckpointSigner] is wired here because this scope forbids an
         * `AppRuntime` edit. Its construction performs no key I/O; if signing later fails, the
         * coordinator persists an HMAC-only checkpoint with `signed = false`.
         */
        fun create(
            context: Context,
            evidence: EvidenceStore,
            tailSource: (Int) -> List<EvidenceEvent>,
        ): TitanWitnessCoordinator {
            val appContext = context.applicationContext
            val store = SharedPreferencesWitnessStatusStore(
                appContext.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE),
            )
            return TitanWitnessCoordinator(
                deviceIdProvider = store::deviceId,
                tailSource = tailSource,
                statusStore = store,
                keyProvider = { StableSecurityKeys.hmacOrNull(KEY_PURPOSE) },
                advancedProtection = { AndroidAdvancedProtection.read(appContext) },
                evidence = evidence,
                checkpointSigner = WitnessCheckpointSigner.create(appContext),
                clock = System::currentTimeMillis,
            )
        }
    }
}

/**
 * Internal outcome of one detached-signature attempt.
 *
 * A `null` signature with a `null` failure code means "no signer configured"; a `null` signature
 * with [TitanWitnessCoordinator.FAILURE_SIGNATURE] means the HMAC checkpoint is kept and the caller
 * must report `signed = false`.
 */
private data class WitnessSignatureIssue(
    val signature: WitnessHybridSignature?,
    val failureCode: String?,
    val failure: Throwable?,
)

/**
 * Canonical witness row for one ledger event.
 *
 * The checkpoint digest covers exactly this rendering, so a verifier must apply the same two
 * functions to the same event tail. Invalid timestamps are rejected rather than coerced silently.
 */
internal fun witnessLedgerRow(event: EvidenceEvent): WitnessCheckpointFactory.LedgerRow? = try {
    WitnessCheckpointFactory.LedgerRow(
        atMillis = event.atMillis,
        type = canonicalWitnessType(event.type),
        subject = canonicalWitnessSubject(event.subject),
    )
} catch (_: IllegalArgumentException) {
    null
}

/**
 * Deterministic, locale-independent event-type rendering accepted by the checkpoint factory.
 *
 * Allowed characters are lower-case `a-z`, digits, `.`, `-` and `_`; every other rune becomes `-`.
 * A value that does not start with `a-z` is prefixed with `event-`, and the result is capped at 64
 * characters. The mapping never throws and always produces a factory-valid type.
 */
internal fun canonicalWitnessType(raw: String): String {
    val mapped = buildString(minOf(raw.length, MAX_TYPE_CHARS)) {
        raw.lowercase(Locale.ROOT).take(MAX_TYPE_CHARS).forEach { character ->
            append(
                when {
                    character in 'a'..'z' || character in '0'..'9' -> character
                    character == '.' || character == '-' || character == '_' -> character
                    else -> '-'
                },
            )
        }
    }
    val candidate = when {
        mapped.isEmpty() -> "event"
        mapped[0] in 'a'..'z' -> mapped
        else -> "event-$mapped"
    }
    return candidate.take(MAX_TYPE_CHARS)
}

/**
 * Deterministic printable-ASCII rendering of a ledger subject, capped at the factory maximum.
 *
 * Control characters, non-ASCII runes and line breaks become `?`; surrounding whitespace is
 * trimmed; the empty string becomes `-`.
 */
internal fun canonicalWitnessSubject(raw: String): String {
    val mapped = buildString(minOf(raw.length, MAX_SUBJECT_CHARS)) {
        raw.take(MAX_SUBJECT_CHARS).forEach { character ->
            append(if (character.code in 0x20..0x7e) character else '?')
        }
    }.trim()
    return mapped.take(MAX_SUBJECT_CHARS).ifEmpty { "-" }
}

private const val MAX_TYPE_CHARS = 64
private const val MAX_SUBJECT_CHARS = 256
private val HEX_64 = Regex("[0-9a-f]{64}")
private val DEVICE_ID = Regex("[A-Za-z0-9._:-]{3,96}")

/**
 * SharedPreferences-backed sequence/status store.
 *
 * `allocateSequence()` commits synchronously *before* the checkpoint is created, so a crash between
 * allocation and status write can only skip a number, never reuse one. Corrupt or partially wiped
 * state fails closed: the status becomes UNPAIRED and no checkpoint is returned.
 */
@SuppressLint("ApplySharedPref")
internal class SharedPreferencesWitnessStatusStore(
    private val prefs: SharedPreferences,
) : WitnessStatusStore {
    private val lock = Any()
    private val random = SecureRandom()

    override fun load(): TitanWitnessStatus = try {
        synchronized(lock) { loadLocked() }
    } catch (_: Exception) {
        TitanWitnessStatus.INITIAL
    }

    override fun allocateSequence(): Long = try {
        synchronized(lock) {
            val stored = prefs.getLong(KEY_SEQUENCE, 0L)
                .coerceIn(0L, TitanWitnessStatus.MAX_CHECKPOINTS)
            val created = loadLocked().checkpointsCreated
            val next = maxOf(stored, created) + 1L
            if (next <= 0L || next > TitanWitnessStatus.MAX_CHECKPOINTS) {
                0L
            } else {
                if (prefs.edit().putLong(KEY_SEQUENCE, next).commit()) next else 0L
            }
        }
    } catch (_: Exception) {
        0L
    }

    override fun save(status: TitanWitnessStatus): Boolean = try {
        synchronized(lock) { saveLocked(status) }
    } catch (_: Exception) {
        false
    }

    override fun deviceId(): String? = try {
        synchronized(lock) {
            val existing = prefs.getString(KEY_DEVICE, null)
            if (existing != null && DEVICE_ID.matches(existing)) {
                existing
            } else {
                val generated = generateDeviceId()
                if (prefs.edit().putString(KEY_DEVICE, generated).commit()) generated else null
            }
        }
    } catch (_: Exception) {
        null
    }

    private fun loadLocked(): TitanWitnessStatus {
        if (prefs.getInt(KEY_SCHEMA, 0) != SCHEMA_VERSION) return TitanWitnessStatus.INITIAL
        val storedState = parseState(prefs.getString(KEY_STATE, null)) ?: return TitanWitnessStatus.INITIAL
        val checkpoints = prefs.getLong(KEY_CHECKPOINTS, 0L)
            .coerceIn(0L, TitanWitnessStatus.MAX_CHECKPOINTS)
        val protection = parseProtection(prefs.getString(KEY_PROTECTION, null))
        val checkpoint = readCheckpoint()
        val storedDevice = prefs.getString(KEY_DEVICE, null)
        val bound = checkpoint != null && storedDevice != null &&
            DEVICE_ID.matches(storedDevice) && checkpoint.deviceId == storedDevice
        val effectiveCheckpoint = if (storedState == TitanWitnessState.READY && bound) checkpoint else null
        return TitanWitnessStatus(
            state = if (effectiveCheckpoint != null) TitanWitnessState.READY else TitanWitnessState.UNPAIRED,
            checkpointsCreated = checkpoints,
            lastCheckpoint = effectiveCheckpoint,
            advancedProtection = protection,
            signature = effectiveCheckpoint?.let(::readSignature),
        )
    }

    private fun saveLocked(status: TitanWitnessStatus): Boolean {
        val active = if (status.state == TitanWitnessState.READY) {
            val candidate = status.lastCheckpoint ?: return false
            if (!isStructurallyValid(candidate)) return false
            candidate
        } else {
            null
        }
        // A signature may only be persisted together with a checkpoint it structurally covers. Any
        // mismatch fails the whole status write, so a caller can never observe a signed claim that
        // was not durably stored in exactly this shape.
        val signatureLine = status.signature?.let { candidate ->
            if (active == null || !WitnessSignatureCodec.matchesCheckpoint(active, candidate)) return false
            WitnessSignatureCodec.encode(candidate)
        }
        val editor = prefs.edit()
        editor.putInt(KEY_SCHEMA, SCHEMA_VERSION)
        editor.putString(KEY_STATE, status.state.name)
        editor.putLong(
            KEY_CHECKPOINTS,
            status.checkpointsCreated.coerceIn(0L, TitanWitnessStatus.MAX_CHECKPOINTS),
        )
        editor.putString(KEY_PROTECTION, status.advancedProtection.name)
        if (active != null) {
            editor.putString(KEY_CP_SCHEMA, active.schema)
            editor.putString(KEY_CP_DEVICE, active.deviceId)
            editor.putLong(KEY_CP_SEQUENCE, active.sequence)
            editor.putLong(KEY_CP_ISSUED, active.issuedAtMillis)
            editor.putString(KEY_CP_DIGEST, active.ledgerDigestHex)
            editor.putString(KEY_CP_HMAC, active.hmacHex)
            if (signatureLine != null) editor.putString(KEY_CP_SIGNATURE, signatureLine) else editor.remove(KEY_CP_SIGNATURE)
        } else {
            editor.remove(KEY_CP_SCHEMA)
            editor.remove(KEY_CP_DEVICE)
            editor.remove(KEY_CP_SEQUENCE)
            editor.remove(KEY_CP_ISSUED)
            editor.remove(KEY_CP_DIGEST)
            editor.remove(KEY_CP_HMAC)
            editor.remove(KEY_CP_SIGNATURE)
        }
        return editor.commit()
    }

    /**
     * Reads the persisted signature envelope for [checkpoint].
     *
     * A structurally malformed envelope, a digest/pinning mismatch or a tampered SharedPreferences
     * value is dropped: the status then truthfully reports `signed = false` while the HMAC checkpoint
     * remains usable. The cryptographic verification itself is repeated by the coordinator's signer
     * at issuance time; this store only enforces structural binding.
     */
    private fun readSignature(checkpoint: WitnessCheckpoint): WitnessHybridSignature? = try {
        val raw = prefs.getString(KEY_CP_SIGNATURE, null)
        val decoded = raw?.let(WitnessSignatureCodec::decode)
        if (decoded != null && WitnessSignatureCodec.matchesCheckpoint(checkpoint, decoded)) decoded else null
    } catch (_: Exception) {
        null
    }

    private fun readCheckpoint(): WitnessCheckpoint? {
        val schema = prefs.getString(KEY_CP_SCHEMA, null) ?: return null
        val device = prefs.getString(KEY_CP_DEVICE, null) ?: return null
        val sequence = prefs.getLong(KEY_CP_SEQUENCE, 0L)
        val issued = prefs.getLong(KEY_CP_ISSUED, 0L)
        val digest = prefs.getString(KEY_CP_DIGEST, null) ?: return null
        val hmac = prefs.getString(KEY_CP_HMAC, null) ?: return null
        val checkpoint = WitnessCheckpoint(schema, device, sequence, issued, digest, hmac)
        return if (isStructurallyValid(checkpoint)) checkpoint else null
    }

    private fun isStructurallyValid(checkpoint: WitnessCheckpoint): Boolean =
        checkpoint.schema == WitnessCheckpointFactory.SCHEMA &&
            DEVICE_ID.matches(checkpoint.deviceId) &&
            checkpoint.sequence in 1L..TitanWitnessStatus.MAX_CHECKPOINTS &&
            checkpoint.issuedAtMillis > 0L &&
            HEX_64.matches(checkpoint.ledgerDigestHex) &&
            HEX_64.matches(checkpoint.hmacHex)

    private fun generateDeviceId(): String {
        val bytes = ByteArray(16).also(random::nextBytes)
        return try {
            buildString(37) {
                append("inst-")
                for (byte in bytes) {
                    val value = byte.toInt() and 0xff
                    append(HEX[value ushr 4])
                    append(HEX[value and 0x0f])
                }
            }
        } finally {
            bytes.fill(0)
        }
    }

    private fun parseState(value: String?): TitanWitnessState? = try {
        value?.let { TitanWitnessState.valueOf(it) }
    } catch (_: IllegalArgumentException) {
        null
    }

    private fun parseProtection(value: String?): WitnessAdvancedProtection = try {
        value?.let { WitnessAdvancedProtection.valueOf(it) } ?: WitnessAdvancedProtection.UNAVAILABLE
    } catch (_: IllegalArgumentException) {
        WitnessAdvancedProtection.UNAVAILABLE
    }

    private companion object {
        const val SCHEMA_VERSION = 1

        const val KEY_SCHEMA = "witness.schema"
        const val KEY_STATE = "witness.state"
        const val KEY_CHECKPOINTS = "witness.checkpoints"
        const val KEY_PROTECTION = "witness.advanced_protection"
        const val KEY_SEQUENCE = "witness.sequence"
        const val KEY_DEVICE = "witness.device"

        const val KEY_CP_SCHEMA = "witness.cp.schema"
        const val KEY_CP_DEVICE = "witness.cp.device"
        const val KEY_CP_SEQUENCE = "witness.cp.sequence"
        const val KEY_CP_ISSUED = "witness.cp.issued"
        const val KEY_CP_DIGEST = "witness.cp.digest"
        const val KEY_CP_HMAC = "witness.cp.hmac"
        const val KEY_CP_SIGNATURE = "witness.cp.signature"

        const val HEX = "0123456789abcdef"
    }
}

/**
 * Reflection-free Advanced Protection probe for API 36+.
 *
 * `android.security.advancedprotection.AdvancedProtectionManager` exists in compileSdk 36. Reading
 * `isAdvancedProtectionEnabled` requires `android.permission.QUERY_ADVANCED_PROTECTION_MODE`, which
 * this change intentionally does not add to the manifest, so the probe reports UNAVAILABLE unless a
 * future manifest change grants it. Callback registration is deliberately omitted: it needs its own
 * permission/lifecycle and would otherwise be a half-wired API.
 *
 * compileSdk 36 contains no Intrusion-Log API. No such manager, method or event class is fabricated
 * here; the only API-36 hook is the Advanced Protection read above.
 */
internal object AndroidAdvancedProtection {
    private const val API_LEVEL_36 = 36
    private const val QUERY_PERMISSION = "android.permission.QUERY_ADVANCED_PROTECTION_MODE"

    fun read(context: Context): WitnessAdvancedProtection {
        if (Build.VERSION.SDK_INT < API_LEVEL_36) return WitnessAdvancedProtection.UNAVAILABLE
        return Api36.read(context)
    }

    /**
     * Isolated so the API-36 type is only resolved on devices that can execute it.
     *
     * Lint cannot prove the dynamic `checkSelfPermission` guard because the permission is
     * deliberately absent from the manifest; the explicit check below remains authoritative.
     */
    @SuppressLint("MissingPermission")
    @TargetApi(API_LEVEL_36)
    private object Api36 {
        fun read(context: Context): WitnessAdvancedProtection {
            if (context.checkSelfPermission(QUERY_PERMISSION) != PackageManager.PERMISSION_GRANTED) {
                return WitnessAdvancedProtection.UNAVAILABLE
            }
            return try {
                val manager = context.getSystemService(AdvancedProtectionManager::class.java)
                    ?: return WitnessAdvancedProtection.UNAVAILABLE
                if (manager.isAdvancedProtectionEnabled) {
                    WitnessAdvancedProtection.ENABLED
                } else {
                    WitnessAdvancedProtection.DISABLED
                }
            } catch (_: SecurityException) {
                WitnessAdvancedProtection.UNAVAILABLE
            } catch (_: RuntimeException) {
                WitnessAdvancedProtection.UNAVAILABLE
            }
        }
    }
}
