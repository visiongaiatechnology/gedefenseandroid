package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.PacketParser
import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PackageEgressProtocolTest {
    private fun request(requestId: Int = 7, protocol: Int = PacketParser.TCP, version: Int = 4): ByteArray {
        val out = ByteArray(PackageEgressProtocol.REQUEST_BYTES)
        "GDQ1".toByteArray(Charsets.US_ASCII).copyInto(out, 0)
        ByteBuffer.wrap(out).order(ByteOrder.BIG_ENDIAN).apply {
            position(4); putInt(requestId)
            put(protocol.toByte()); put(version.toByte()); put(0); put(0)
            repeat(10) { put(0) }
            put(0xff.toByte()); put(0xff.toByte())
            put(10); put(0); put(0); put(2)
            repeat(10) { put(0) }
            put(0xff.toByte()); put(0xff.toByte())
            put(203.toByte()); put(0); put(113.toByte()); put(9)
            putShort(41000.toShort()); putShort(443.toShort())
        }
        return out
    }

    @Test
    fun parsesFixedRequestAndEncodesBoundedResponse() {
        val parsed = PackageEgressProtocol.parse(request())
        assertNotNull(parsed)
        assertEquals(7, parsed!!.requestId)
        assertEquals(PacketParser.TCP, parsed.protocol)
        assertEquals(41000, parsed.sourcePort)
        assertEquals(443, parsed.destinationPort)

        val response = PackageEgressProtocol.encodeResponse(parsed.requestId, PackageEgressProtocol.VERDICT_DENY)
        assertEquals(PackageEgressProtocol.RESPONSE_BYTES, response.size)
        assertEquals("GDAQ", response.copyOfRange(0, 4).toString(Charsets.US_ASCII))
        assertEquals(7, ByteBuffer.wrap(response, 4, 4).order(ByteOrder.BIG_ENDIAN).int)
        assertEquals(PackageEgressProtocol.VERDICT_DENY, response[8])
        assertEquals(0.toByte(), response[9])
    }

    @Test
    fun rejectsMalformedOrUnboundedRequests() {
        assertNull(PackageEgressProtocol.parse(ByteArray(0)))
        assertNull(PackageEgressProtocol.parse(request(requestId = 0)))
        val badMagic = request().also { it[0] = 'X'.code.toByte() }
        assertNull(PackageEgressProtocol.parse(badMagic))
        val badProtocol = request(protocol = 1)
        assertNull(PackageEgressProtocol.parse(badProtocol))
        val badVersion = request(version = 5)
        assertNull(PackageEgressProtocol.parse(badVersion))
    }

    @Test
    fun sanitizesAndBoundsQuarantinePackages() {
        val input = (0 until 400).map { "com.example.app$it" }.toMutableSet()
        input += "  com.example.trimmed  "
        input += "not a package"
        val sanitized = PackageEgressProtocol.sanitizePackages(input)
        assertEquals(256, sanitized.size)
        assertTrue("com.example.app0" in sanitized)
        assertTrue("com.example.app255" in sanitized)
        assertTrue("com.example.app256" !in sanitized)
        assertTrue(sanitized.none { it.contains(' ') })
    }
}
