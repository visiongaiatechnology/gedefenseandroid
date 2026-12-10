package de.visiongaia.gedefense.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Wiring tests for the optional app-internal `threat_iocs_v1.tsv` asset. The parser is pure, bounded
 * and network-free; it must reject malformed lines and never exceed the ThreatIocIndex hard cap.
 */
class ThreatIocAssetParserTest {
    @Test
    fun parsesDomainAndSha256WithSourceColumn() {
        val hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        val result = ThreatIocAsset.parse(
            sequenceOf(
                "# threat_iocs_v1.tsv (documentation only)",
                "",
                "Evil.COM\tsome-source",
                "${hash.uppercase()}\tsome-source",
                "not a domain\tsome-source",
                "singlelabel\tsome-source",
                "evil.com",
                "evil.com\tsome-source",
                "evil.com\tsource\twith-tab",
            ),
        )

        assertEquals(ThreatIocIndexStatus.LOADED, result.status.state)
        assertEquals(1, result.index.domainCount)
        assertEquals(1, result.index.sha256Count)
        assertEquals("evil.com", result.index.matchDomain("a.evil.com"))
        assertEquals(hash, result.index.matchSha256(hash))
        // rejected: "not a domain", "singlelabel", missing TAB, third TAB column
        assertEquals(4, result.status.rejectedLines)
        assertFalse(result.status.truncated)
        assertNull(result.status.failureCode)
    }

    @Test
    fun enforcesHardEntryCapAndReportsTruncation() {
        val lines = (0 until ThreatIocIndex.MAX_ENTRIES + 64).asSequence()
            .map { "d$it.example.com\tsome-source" }
        val result = ThreatIocAsset.parse(lines)

        assertEquals(ThreatIocIndexStatus.LOADED, result.status.state)
        assertEquals(ThreatIocIndex.MAX_ENTRIES, result.index.entryCount)
        assertTrue(result.status.truncated)
        assertTrue(result.index.truncated || result.status.truncated)
    }

    @Test
    fun emptyOrCommentOnlyAssetStaysEmptyWithoutError() {
        val result = ThreatIocAsset.parse(sequenceOf("# only comments", "   ", ""))

        assertEquals(ThreatIocIndexStatus.EMPTY, result.status.state)
        assertTrue(result.index.isEmpty)
        assertNull(result.status.failureCode)
    }

    @Test
    fun rejectsMalformedIndicatorsAndOversizedLines() {
        val result = ThreatIocAsset.parse(
            sequenceOf(
                "${"g".repeat(64)}\tsome-source",     // not hex -> not a hash and not a domain
                "${"A".repeat(64)}\tsome-source",     // valid uppercase hash -> normalized
                "x".repeat(ThreatIocAsset.MAX_LINE_CHARS + 1) + "\tsome-source",
                "ok.example.org\t" + "s".repeat(65),  // source column too long
                "ok2.example.org\tok",
            ),
        )

        assertEquals(ThreatIocIndexStatus.LOADED, result.status.state)
        assertEquals(1, result.index.sha256Count)
        assertEquals(1, result.index.domainCount)
        assertEquals("a".repeat(64), result.index.matchSha256("A".repeat(64)))
        assertEquals("ok2.example.org", result.index.matchDomain("ok2.example.org"))
        assertEquals(3, result.status.rejectedLines)
    }

    @Test
    fun boundsDomainAndHashClassification() {
        // 63/65 hex characters are not SHA-256 values and are not valid two-label domains either.
        val result = ThreatIocAsset.parse(
            sequenceOf(
                "${"a".repeat(63)}\tsome-source",
                "${"a".repeat(65)}\tsome-source",
                "${"a".repeat(64)}.example.com\tsome-source",
            ),
        )

        assertEquals(ThreatIocIndexStatus.EMPTY, result.status.state)
        assertTrue(result.index.isEmpty)
        assertEquals(3, result.status.rejectedLines)
    }
}
