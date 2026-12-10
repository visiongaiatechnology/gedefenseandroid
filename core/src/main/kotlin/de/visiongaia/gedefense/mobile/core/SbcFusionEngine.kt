package de.visiongaia.gedefense.mobile.core

import kotlin.math.pow

/** Closed VGT SBC families. Unknown family identifiers are never accepted. */
enum class SbcFamily(val id: String) {
    PROV("SBC-PROV-01"),
    EXEC("SBC-EXEC-02"),
    KERNL("SBC-KERNL-03"),
    CRED("SBC-CRED-04"),
    C2("SBC-C2-05"),
    PERSIST("SBC-PERSIST-06"),
    EVASION("SBC-EVASION-07"),
    EVID("SBC-EVID-08"),
}

data class SbcSignal(
    val family: SbcFamily,
    val entity: String,
    val confidence: Int,
    val atMillis: Long,
    val detail: String = "",
)

data class SbcFusionResult(
    val entity: String,
    val families: Set<SbcFamily>,
    val score: Int,
    val corroborated: Boolean,
    val familyCount: Int,
)

/**
 * sbc/fusion/v1: bounded, time-decayed multi-family corroboration. A single family is never enough
 * for quarantine/response authority; callers must still apply their own policy.
 */
class SbcFusionEngine(
    private val halfLifeMinutes: Int = DEFAULT_HALF_LIFE_MINUTES,
    private val maxEntities: Int = DEFAULT_MAX_ENTITIES,
    private val now: () -> Long = System::currentTimeMillis,
) {
    private data class FamilyState(var confidence: Int, var atMillis: Long, var detail: String)

    private val lock = Any()
    private val entities = LinkedHashMap<String, MutableMap<SbcFamily, FamilyState>>()

    init {
        require(halfLifeMinutes in 15..60) { "half-life outside 15..60 minutes" }
        require(maxEntities in 1..512) { "entity cap outside 1..512" }
    }

    fun ingest(signal: SbcSignal): SbcFusionResult = synchronized(lock) {
        val at = now()
        val entity = signal.entity.trim().take(MAX_ENTITY_CHARS)
        if (entity.isEmpty()) return@synchronized emptyResult("")
        val states = entities.getOrPut(entity) { LinkedHashMap() }
        val existing = states[signal.family]
        states[signal.family] = FamilyState(
            confidence = signal.confidence.coerceIn(0, 100),
            atMillis = signal.atMillis.coerceAtLeast(0L).coerceAtMost(at),
            detail = signal.detail.take(MAX_DETAIL_CHARS),
        )
        if (existing == null && entities.size > maxEntities) {
            val oldest = entities.entries.minByOrNull { entry ->
                entry.value.values.maxOfOrNull { it.atMillis } ?: 0L
            }
            if (oldest != null && oldest.key != entity) entities.remove(oldest.key)
        }
        evaluateLocked(entity, states, at)
    }

    fun snapshot(entity: String): SbcFusionResult = synchronized(lock) {
        val states = entities[entity.trim().take(MAX_ENTITY_CHARS)] ?: return@synchronized emptyResult(entity)
        evaluateLocked(entity, states, now())
    }

    fun activeEntities(): Int = synchronized(lock) { entities.size }

    private fun evaluateLocked(entity: String, states: MutableMap<SbcFamily, FamilyState>, at: Long): SbcFusionResult {
        states.entries.removeIf { (_, state) -> weight(state, at) < MIN_WEIGHT }
        val weighted = states.mapValues { (_, state) -> weight(state, at) }
        val score = weighted.values.sum().coerceIn(0.0, 100.0).toInt()
        val families = weighted.filterValues { it >= MIN_FAMILY_WEIGHT }.keys.toSet()
        return SbcFusionResult(
            entity = entity,
            families = families,
            score = score,
            corroborated = families.size >= MIN_CORROBORATING_FAMILIES,
            familyCount = families.size,
        )
    }

    private fun weight(state: FamilyState, at: Long): Double {
        val ageMinutes = ((at - state.atMillis).coerceAtLeast(0L)).toDouble() / 60_000.0
        val decay = 0.5.pow(ageMinutes / halfLifeMinutes.toDouble())
        return state.confidence.toDouble() * decay
    }

    private fun emptyResult(entity: String) = SbcFusionResult(
        entity = entity,
        families = emptySet(),
        score = 0,
        corroborated = false,
        familyCount = 0,
    )

    companion object {
        const val SCHEMA = "sbc/fusion/v1"
        const val DEFAULT_HALF_LIFE_MINUTES = 30
        const val DEFAULT_MAX_ENTITIES = 512
        const val MIN_CORROBORATING_FAMILIES = 2
        private const val MIN_FAMILY_WEIGHT = 20.0
        private const val MIN_WEIGHT = 1.0
        private const val MAX_ENTITY_CHARS = 160
        private const val MAX_DETAIL_CHARS = 240
    }
}
