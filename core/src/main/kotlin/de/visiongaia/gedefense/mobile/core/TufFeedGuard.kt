package de.visiongaia.gedefense.mobile.core

/** S09 TUF-style feed acceptance guard: monotonic epoch + bounded deletion + hard size cap. */
data class TufFeedSnapshot(
    val epoch: Long,
    val rules: Set<String>,
    val generatedAtMillis: Long = 0L,
)

enum class TufDecision { ACCEPT, REJECT_EPOCH, REJECT_DELETION, REJECT_EMPTY, REJECT_SIZE }

object TufFeedGuard {
    const val MAX_RULES = 8192
    const val MAX_DELETION_PERCENT = 20

    fun evaluate(
        previous: TufFeedSnapshot?,
        next: TufFeedSnapshot,
        maxRules: Int = MAX_RULES,
        deletionPercent: Int = MAX_DELETION_PERCENT,
    ): TufDecision {
        if (next.rules.isEmpty()) return TufDecision.REJECT_EMPTY
        if (next.rules.size > maxRules.coerceIn(1, MAX_RULES)) return TufDecision.REJECT_SIZE
        if (previous == null) return TufDecision.ACCEPT
        if (next.epoch <= previous.epoch) return TufDecision.REJECT_EPOCH
        if (previous.rules.isNotEmpty()) {
            val deleted = previous.rules.count { it !in next.rules }
            val deletedPercent = deleted * 100L / previous.rules.size.coerceAtLeast(1)
            if (deletedPercent > deletionPercent.coerceIn(0, 100)) return TufDecision.REJECT_DELETION
        }
        return TufDecision.ACCEPT
    }
}
