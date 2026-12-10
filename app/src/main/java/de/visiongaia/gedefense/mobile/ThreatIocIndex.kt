package de.visiongaia.gedefense.mobile

import java.util.Collections

/**
 * Bounded, dependency-free IOC index for domain names and SHA-256 file hashes.
 *
 * Boundaries:
 * - at most [MAX_ENTRIES] records in total (domains + hashes); duplicates are collapsed;
 * - domains are stored as lowercase ASCII without the root dot, require at least two labels and are
 *   matched exactly or as a suffix on a DNS label boundary: `evil.com` matches `a.evil.com` but not
 *   `notevil.com`;
 * - SHA-256 values are stored only as exactly 64 lowercase hex characters;
 * - an index is immutable after [Builder.build] and safe for concurrent readers.
 *
 * This type performs no network, no file system and no package manager access. It holds only
 * attacker-independent policy data; callers decide how a match is surfaced.
 */
class ThreatIocIndex private constructor(
    private val domains: Set<String>,
    private val hashes: Set<String>,
    val truncated: Boolean,
) {
    val domainCount: Int get() = domains.size
    val sha256Count: Int get() = hashes.size
    val entryCount: Int get() = domains.size + hashes.size
    val hasDomains: Boolean get() = domains.isNotEmpty()
    val hasSha256Hashes: Boolean get() = hashes.isNotEmpty()
    val isEmpty: Boolean get() = domains.isEmpty() && hashes.isEmpty()

    /**
     * Returns the indexed IOC domain that matches [host], or null.
     *
     * Exact matches win over suffix matches. Suffix matching walks every label boundary of [host]
     * (`a.b.evil.com` -> `b.evil.com`, `evil.com`, `com`) and never performs infix matching.
     */
    fun matchDomain(host: String?): String? {
        val normalized = normalizeDomain(host) ?: return null
        if (normalized in domains) return normalized
        var index = normalized.indexOf('.')
        while (index >= 0) {
            val suffixStart = index + 1
            if (suffixStart >= normalized.length) return null
            val suffix = normalized.substring(suffixStart)
            if (suffix in domains) return suffix
            index = normalized.indexOf('.', suffixStart)
        }
        return null
    }

    /**
     * Returns the canonical lowercase SHA-256 value when [hash] is an indexed IOC, or null.
     * Inputs that are not exactly 64 hex characters never match.
     */
    fun matchSha256(hash: String?): String? {
        val normalized = normalizeSha256(hash) ?: return null
        return if (normalized in hashes) normalized else null
    }

    /** Incremental, bounded builder. Not thread-safe; [build] produces the immutable index. */
    class Builder {
        private val domains = LinkedHashSet<String>()
        private val hashes = LinkedHashSet<String>()
        private var truncated = false

        val domainCount: Int get() = domains.size
        val sha256Count: Int get() = hashes.size
        val entryCount: Int get() = domains.size + hashes.size

        fun addDomain(raw: String?): Builder {
            val normalized = normalizeDomain(raw) ?: return this
            if (normalized in domains) return this
            if (entryCount >= MAX_ENTRIES) {
                truncated = true
                return this
            }
            domains += normalized
            return this
        }

        fun addDomains(values: Iterable<String>?): Builder {
            values?.forEach { addDomain(it) }
            return this
        }

        fun addSha256(raw: String?): Builder {
            val normalized = normalizeSha256(raw) ?: return this
            if (normalized in hashes) return this
            if (entryCount >= MAX_ENTRIES) {
                truncated = true
                return this
            }
            hashes += normalized
            return this
        }

        fun addSha256Hashes(values: Iterable<String>?): Builder {
            values?.forEach { addSha256(it) }
            return this
        }

        fun build(): ThreatIocIndex = ThreatIocIndex(
            Collections.unmodifiableSet(LinkedHashSet(domains)),
            Collections.unmodifiableSet(LinkedHashSet(hashes)),
            truncated,
        )
    }

    companion object {
        const val MAX_ENTRIES = 8192
        const val MAX_DOMAIN_CHARS = 253

        private const val MAX_LABEL_CHARS = 63
        private const val SHA256_CHARS = 64
        private const val MIN_CANDIDATE_CHARS = 4
        private const val MAX_DOMAIN_CANDIDATES = 4096
        private val EMPTY = ThreatIocIndex(emptySet(), emptySet(), false)
        private val HEX = "0123456789abcdef".toCharArray()

        fun empty(): ThreatIocIndex = EMPTY

        /**
         * Extracts at most [limit] distinct domain-shaped tokens from [bytes].
         *
         * Bytes are read once, no string decoding of the whole buffer happens, and every candidate
         * is validated by the same normalization used for index entries, so the returned values can
         * be cached and matched later without creating false label boundaries.
         */
        fun domainCandidates(bytes: ByteArray, limit: Int): List<String> {
            if (bytes.isEmpty() || limit <= 0) return emptyList()
            val max = limit.coerceAtMost(MAX_DOMAIN_CANDIDATES)
            val candidates = LinkedHashSet<String>(minOf(max, 32))
            val token = StringBuilder(64)
            var overflow = false
            for (value in bytes) {
                val code = value.toInt() and 0xff
                if (isDomainTokenByte(code)) {
                    if (token.length < MAX_DOMAIN_CHARS) token.append(code.toChar()) else overflow = true
                } else {
                    if (!overflow) collectCandidate(token, candidates, max)
                    token.setLength(0)
                    overflow = false
                    if (candidates.size >= max) return candidates.toList()
                }
            }
            if (!overflow) collectCandidate(token, candidates, max)
            return candidates.toList()
        }

        private fun collectCandidate(token: StringBuilder, out: MutableSet<String>, max: Int) {
            if (out.size >= max) return
            if (token.length < MIN_CANDIDATE_CHARS) return
            val normalized = normalizeDomain(token.toString()) ?: return
            out += normalized
        }

        private fun isDomainTokenByte(code: Int): Boolean =
            code in 'a'.code..'z'.code || code in 'A'.code..'Z'.code || code in '0'.code..'9'.code ||
                code == '.'.code || code == '-'.code

        private fun normalizeDomain(raw: String?): String? {
            if (raw == null) return null
            var start = 0
            var end = raw.length
            while (start < end && raw[start].isWhitespace()) start++
            while (end > start && raw[end - 1].isWhitespace()) end--
            if (end - start > MAX_DOMAIN_CHARS) return null
            if (end > start && raw[end - 1] == '.') end--
            val length = end - start
            if (length < 3) return null
            var labels = 0
            var labelLength = 0
            var labelStart = start
            var hasLetter = false
            var index = start
            while (index < end) {
                val lower = raw[index].lowercaseChar()
                if (lower == '.') {
                    if (labelLength == 0) return null
                    if (raw[index - 1] == '-' || raw[labelStart] == '-') return null
                    labels++
                    labelLength = 0
                    labelStart = index + 1
                } else {
                    if (lower == '-') {
                        if (labelLength == 0) return null
                    } else if (lower in 'a'..'z') {
                        hasLetter = true
                    } else if (lower !in '0'..'9') {
                        return null
                    }
                    labelLength++
                    if (labelLength > MAX_LABEL_CHARS) return null
                }
                index++
            }
            if (labelLength == 0 || raw[end - 1] == '-') return null
            labels++
            if (labels < 2 || !hasLetter) return null
            val out = StringBuilder(length)
            for (i in start until end) out.append(raw[i].lowercaseChar())
            return out.toString()
        }

        private fun normalizeSha256(raw: String?): String? {
            if (raw == null || raw.length != SHA256_CHARS) return null
            val out = CharArray(SHA256_CHARS)
            for (index in 0 until SHA256_CHARS) {
                val value = hexValue(raw[index]) ?: return null
                out[index] = HEX[value]
            }
            return String(out)
        }

        private fun hexValue(c: Char): Int? = when (c) {
            in '0'..'9' -> c - '0'
            in 'a'..'f' -> c - 'a' + 10
            in 'A'..'F' -> c - 'A' + 10
            else -> null
        }
    }
}
