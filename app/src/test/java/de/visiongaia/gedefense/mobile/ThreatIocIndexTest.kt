package de.visiongaia.gedefense.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ThreatIocIndexTest {
    @Test
    fun matchesExactAndSuffixOnlyOnLabelBoundaries() {
        val index = ThreatIocIndex.Builder().addDomain("Evil.COM").build()
        assertEquals("evil.com", index.matchDomain("evil.com"))
        assertEquals("evil.com", index.matchDomain("a.b.EVIL.com"))
        assertEquals("evil.com", index.matchDomain("evil.com."))
        assertNull(index.matchDomain("notevil.com"))
        assertNull(index.matchDomain("evil.com.attacker.net"))
        assertNull(index.matchDomain("evilxcom"))
        assertNull(index.matchDomain("1.2.3.4"))
        assertNull(index.matchDomain(null))
    }

    @Test
    fun exactEntryWinsOverSuffixEntry() {
        val index = ThreatIocIndex.Builder().addDomain("evil.com").addDomain("sub.evil.com").build()
        assertEquals("sub.evil.com", index.matchDomain("sub.evil.com"))
        assertEquals("evil.com", index.matchDomain("other.evil.com"))
        assertNull(index.matchDomain("sub.evil.com.attacker.net"))
    }

    @Test
    fun rejectsMalformedDomainsAndIpLiterals() {
        val index = ThreatIocIndex.Builder()
            .addDomain("")
            .addDomain("com")
            .addDomain("-bad.com")
            .addDomain("bad-.com")
            .addDomain("a..com")
            .addDomain("1.2.3.4")
            .addDomain("under_score.com")
            .addDomain("com")
            .build()
        assertTrue(index.isEmpty)
        assertEquals(0, index.domainCount)
    }

    @Test
    fun matchesOnlyExactSha256AndNormalizesCase() {
        val hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        val index = ThreatIocIndex.Builder().addSha256(hash.uppercase()).build()
        assertEquals(hash, index.matchSha256(hash))
        assertEquals(hash, index.matchSha256(hash.uppercase()))
        assertNull(index.matchSha256(hash.dropLast(1)))
        assertNull(index.matchSha256(hash + "0"))
        assertNull(index.matchSha256("z".repeat(64)))
        assertNull(index.matchSha256(""))
        assertNull(index.matchSha256(null))
    }

    @Test
    fun enforcesTotalEntryCapAndDeduplicates() {
        val builder = ThreatIocIndex.Builder()
        repeat(ThreatIocIndex.MAX_ENTRIES + 32) { builder.addDomain("d$it.example.com") }
        repeat(8) { builder.addDomain("d0.example.com") }
        repeat(8) { builder.addSha256("a".repeat(64)) }
        val index = builder.build()
        assertEquals(ThreatIocIndex.MAX_ENTRIES, index.domainCount + index.sha256Count)
        assertTrue(index.truncated)
        assertEquals("d0.example.com", index.matchDomain("d0.example.com"))
        assertNull(index.matchSha256("a".repeat(64)))
        assertNull(index.matchDomain("d9000.example.com"))
        assertFalse(index.isEmpty)
        assertTrue(index.hasDomains)
        assertFalse(index.hasSha256Hashes)
    }

    @Test
    fun extractsBoundedDomainCandidatesFromBytes() {
        val text = "see https://Evil.com/x, 1.2.3.4, ok.example.org and evil.com:443"
        val candidates = ThreatIocIndex.domainCandidates(text.toByteArray(), 8)
        assertEquals(listOf("evil.com", "ok.example.org"), candidates)
        assertEquals(listOf("evil.com"), ThreatIocIndex.domainCandidates(text.toByteArray(), 1))
        assertTrue(ThreatIocIndex.domainCandidates(ByteArray(0), 8).isEmpty())
        assertTrue(ThreatIocIndex.domainCandidates(text.toByteArray(), 0).isEmpty())
    }
}
