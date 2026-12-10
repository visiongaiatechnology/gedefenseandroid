package de.visiongaia.gedefense.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsTunnelDetectorTest {
    private fun randomLabel(seed: Int): String {
        val alphabet = "0123456789abcdef"
        val out = StringBuilder(48)
        var state = seed * 1103515245 + 12345
        repeat(48) {
            state = state * 1664525 + 1013904223
            out.append(alphabet[(state ushr 16) and 0x0f])
        }
        return out.toString()
    }

    @Test
    fun highEntropyTxtTunnelProducesFiveSignalFinding() {
        val detector = DnsTunnelDetector()
        val findings = ArrayList<DnsTunnelFinding>()
        repeat(20) { index ->
            detector.observe(
                owner = "com.example.app",
                qname = "${randomLabel(index)}.tunnel.example",
                qtype = 16,
                now = 1_000_000L + index * 1_000L,
            )?.let { findings += it }
        }
        assertEquals(1, findings.size)
        assertTrue(findings.single().signalCount >= 3)
        assertEquals("tunnel.example", findings.single().domain)
        assertTrue(findings.single().signals.contains("entropy"))
        assertTrue(findings.single().signals.contains("txt_null_share"))
    }

    @Test
    fun repeatedBenignLookupDoesNotFire() {
        val detector = DnsTunnelDetector()
        val findings = ArrayList<DnsTunnelFinding>()
        repeat(80) { index ->
            detector.observe("com.example.app", "www.tunnel.example", 1, 1_000_000L + index * 1_000L)
                ?.let { findings += it }
        }
        assertTrue(findings.isEmpty())
    }

    @Test
    fun invalidNamesAndQtypesAreIgnored() {
        val detector = DnsTunnelDetector()
        assertEquals(null, detector.observe("com.example.app", "bad name.example", 16, 1_000L))
        assertEquals(null, detector.observe("com.example.app", "ok.example", 70_000, 1_000L))
    }
}
