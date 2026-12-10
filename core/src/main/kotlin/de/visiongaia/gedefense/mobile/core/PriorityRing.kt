package de.visiongaia.gedefense.mobile.core

/** S12 priority classes for high-value telemetry/evidence. */
enum class EvidencePriority { CRITICAL, HIGH, NORMAL, LOW }

data class PriorityEntry<T>(
    val priority: EvidencePriority,
    val value: T,
    val atMillis: Long,
)

/**
 * Bounded S12 priority ring with per-class quotas. It prefers evicting LOW/NORMAL/HIGH entries
 * before CRITICAL, and rejects new entries when only CRITICAL entries would have to be evicted.
 */
class PriorityRing<T>(
    private val capacity: Int = DEFAULT_CAPACITY,
    private val quotas: Map<EvidencePriority, Int> = DEFAULT_QUOTAS,
) {
    private val entries = ArrayDeque<PriorityEntry<T>>()

    init {
        require(capacity in 1..65_536)
        require(quotas.keys.containsAll(EvidencePriority.entries))
    }

    @Synchronized
    fun offer(priority: EvidencePriority, value: T, atMillis: Long = System.currentTimeMillis()): Boolean {
        if (countLocked(priority) >= quotas.getValue(priority).coerceAtLeast(0)) return false
        if (entries.size >= capacity && !evictOneLocked()) return false
        entries.addLast(PriorityEntry(priority, value, atMillis.coerceAtLeast(0L)))
        return true
    }

    @Synchronized
    fun drain(): List<T> {
        val out = entries.map { it.value }
        entries.clear()
        return out
    }

    @Synchronized
    fun size(): Int = entries.size

    @Synchronized
    fun size(priority: EvidencePriority): Int = countLocked(priority)

    private fun countLocked(priority: EvidencePriority): Int = entries.count { it.priority == priority }

    private fun evictOneLocked(): Boolean {
        for (candidate in EVICTION_ORDER) {
            val index = entries.indexOfFirst { it.priority == candidate }
            if (index >= 0) {
                entries.removeAt(index)
                return true
            }
        }
        return false
    }

    companion object {
        const val DEFAULT_CAPACITY = 4096
        private val EVICTION_ORDER = listOf(
            EvidencePriority.LOW,
            EvidencePriority.NORMAL,
            EvidencePriority.HIGH,
        )
        val DEFAULT_QUOTAS: Map<EvidencePriority, Int> = mapOf(
            EvidencePriority.CRITICAL to 512,
            EvidencePriority.HIGH to 1024,
            EvidencePriority.NORMAL to 1536,
            EvidencePriority.LOW to 1024,
        )
    }
}
