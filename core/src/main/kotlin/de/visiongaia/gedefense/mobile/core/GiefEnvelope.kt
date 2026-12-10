package de.visiongaia.gedefense.mobile.core

/**
 * gief/v1.0 coverage envelope. A partially blind sensor must say so; the envelope never upgrades
 * coverage merely because another source is healthy.
 */
enum class GiefCoverage { FULL, PARTIAL, MINIMAL, UNAVAILABLE }

data class GiefSource(
    val id: String,
    val coverage: GiefCoverage,
    val detail: String = "",
)

data class GiefEnvelope(
    val schema: String,
    val coverage: GiefCoverage,
    val generatedAtMillis: Long,
    val sources: List<GiefSource>,
    val blindspots: List<String>,
) {
    fun isHonest(): Boolean =
        schema == SCHEMA &&
            sources.all { it.id.isNotBlank() && it.detail.length <= MAX_DETAIL_CHARS } &&
            blindspots.all { it.isNotBlank() && it.length <= MAX_BLINDSPOT_CHARS } &&
            (coverage != GiefCoverage.FULL || (blindspots.isEmpty() && sources.all { it.coverage == GiefCoverage.FULL }))

    fun canonical(): String = buildString {
        append(SCHEMA).append('|').append(coverage.name).append('|').append(generatedAtMillis)
        append('|').append(sources.joinToString(";") { "${it.id}:${it.coverage.name}:${it.detail}" })
        append('|').append(blindspots.joinToString(";"))
    }

    companion object {
        const val SCHEMA = "gief/v1.0"
        private const val MAX_SOURCES = 32
        private const val MAX_BLINDSPOTS = 32
        private const val MAX_DETAIL_CHARS = 240
        private const val MAX_BLINDSPOT_CHARS = 160

        fun build(
            sources: Collection<GiefSource>,
            blindspots: Collection<String> = emptyList(),
            now: Long = System.currentTimeMillis(),
        ): GiefEnvelope {
            val boundedSources = sources.asSequence()
                .filter { it.id.isNotBlank() }
                .distinctBy { it.id }
                .take(MAX_SOURCES)
                .map { it.copy(id = it.id.take(96), detail = it.detail.take(MAX_DETAIL_CHARS)) }
                .toList()
            val boundedBlindspots = blindspots.asSequence()
                .map(String::trim)
                .filter(String::isNotEmpty)
                .distinct()
                .take(MAX_BLINDSPOTS)
                .map { it.take(MAX_BLINDSPOT_CHARS) }
                .toList()
            val coverage = when {
                boundedSources.isEmpty() -> GiefCoverage.UNAVAILABLE
                boundedSources.any { it.coverage == GiefCoverage.UNAVAILABLE } -> GiefCoverage.MINIMAL
                boundedSources.any { it.coverage == GiefCoverage.MINIMAL } -> GiefCoverage.MINIMAL
                boundedSources.any { it.coverage == GiefCoverage.PARTIAL } -> GiefCoverage.PARTIAL
                boundedBlindspots.isNotEmpty() -> GiefCoverage.PARTIAL
                else -> GiefCoverage.FULL
            }
            return GiefEnvelope(
                schema = SCHEMA,
                coverage = coverage,
                generatedAtMillis = now.coerceAtLeast(0L),
                sources = boundedSources,
                blindspots = boundedBlindspots,
            )
        }
    }
}
