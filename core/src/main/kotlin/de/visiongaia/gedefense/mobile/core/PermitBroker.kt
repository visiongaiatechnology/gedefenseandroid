package de.visiongaia.gedefense.mobile.core

/**
 * vgt-gedefense-permit-v1 policy core.
 *
 * The broker only decides whether a scoped exception is still valid. Signature creation/verification
 * belongs to the Android Keystore/HybridArtifactSigner layer; this class deliberately has no keys and
 * no external dependencies.
 */
enum class PermitDecision { AUTHORIZED, TOLERATED, ANALYST_MODE }

data class PermitV1(
    val permitId: String,
    val decision: PermitDecision,
    val issuedAtMillis: Long,
    val expiresAtMillis: Long,
    val binaryDigest: String?,
    val suppressibleRules: Set<String>,
) {
    val schema: String get() = PermitBroker.SCHEMA
}

data class PermitValidation(
    val valid: Boolean,
    val reason: String,
    val permit: PermitV1? = null,
)

class PermitBroker(private val now: () -> Long = System::currentTimeMillis) {
    private val permits = LinkedHashMap<String, PermitV1>()

    fun issue(
        permitId: String,
        decision: PermitDecision,
        binaryDigest: String? = null,
        suppressibleRules: Set<String> = emptySet(),
    ): PermitV1 {
        val id = permitId.trim()
        require(id.length in 1..96 && id.all { it.isLetterOrDigit() || it in "._:-" }) {
            "invalid permit id"
        }
        val normalizedRules = suppressibleRules.map { it.trim() }.filter { it.isNotEmpty() }.toSet()
        require(normalizedRules.none(::isNonSuppressible)) {
            "non-suppressible rule in permit"
        }
        val issuedAt = now().coerceAtLeast(0L)
        val ttl = when (decision) {
            PermitDecision.AUTHORIZED -> AUTHORIZED_TTL_MS
            PermitDecision.TOLERATED, PermitDecision.ANALYST_MODE -> TOLERATED_TTL_MS
        }
        val permit = PermitV1(
            permitId = id,
            decision = decision,
            issuedAtMillis = issuedAt,
            expiresAtMillis = issuedAt + ttl,
            binaryDigest = binaryDigest?.trim()?.takeIf { it.isNotEmpty() }?.take(128),
            suppressibleRules = normalizedRules.take(MAX_RULES).toSet(),
        )
        synchronized(permits) {
            purgeExpiredLocked(issuedAt)
            permits[id] = permit
            while (permits.size > MAX_PERMITS) {
                val eldest = permits.keys.firstOrNull() ?: break
                permits.remove(eldest)
            }
        }
        return permit
    }

    fun revoke(permitId: String): Boolean = synchronized(permits) {
        permits.remove(permitId.trim()) != null
    }

    /** A binary change invalidates every permit that was bound to the old binary. */
    fun invalidateOnBinaryChange(binaryDigest: String): Int = synchronized(permits) {
        val digest = binaryDigest.trim().take(128)
        val before = permits.size
        permits.entries.removeIf { (_, permit) -> permit.binaryDigest != null && permit.binaryDigest != digest }
        before - permits.size
    }

    fun validate(permitId: String, currentBinaryDigest: String? = null): PermitValidation = synchronized(permits) {
        val at = now()
        purgeExpiredLocked(at)
        val permit = permits[permitId.trim()]
            ?: return@synchronized PermitValidation(false, "unknown_or_expired")
        if (permit.expiresAtMillis <= at) return@synchronized PermitValidation(false, "expired")
        if (permit.suppressibleRules.any(::isNonSuppressible)) {
            return@synchronized PermitValidation(false, "non_suppressible_rule", permit)
        }
        if (permit.binaryDigest != null) {
            val current = currentBinaryDigest?.trim()?.take(128)
            if (current == null || current != permit.binaryDigest) {
                return@synchronized PermitValidation(false, "binary_changed", permit)
            }
        }
        PermitValidation(true, "valid", permit)
    }

    fun activePermits(): List<PermitV1> = synchronized(permits) {
        purgeExpiredLocked(now())
        permits.values.toList()
    }

    private fun purgeExpiredLocked(at: Long) {
        permits.entries.removeIf { (_, permit) -> permit.expiresAtMillis <= at }
    }

    companion object {
        const val SCHEMA = "vgt-gedefense-permit-v1"
        const val AUTHORIZED_TTL_MS = 30L * 24L * 60L * 60L * 1000L
        const val TOLERATED_TTL_MS = 24L * 60L * 60L * 1000L
        private const val MAX_PERMITS = 256
        private const val MAX_RULES = 256

        fun isNonSuppressible(ruleId: String): Boolean {
            val normalized = ruleId.trim().uppercase()
            return normalized.startsWith("MALWARE.") || normalized == "XDR.SELF_TAMPER"
        }
    }
}
