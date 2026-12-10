package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.IpAddress
import de.visiongaia.gedefense.mobile.core.PacketParser
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Fixed-size GaiaNet package-egress request/response protocol, kept pure for JVM tests. */
internal object PackageEgressProtocol {
    data class Request(
        val requestId: Int,
        val protocol: Int,
        val source: IpAddress,
        val sourcePort: Int,
        val destination: IpAddress,
        val destinationPort: Int,
    )

    const val REQUEST_BYTES = 48
    const val RESPONSE_BYTES = 12
    const val VERDICT_ALLOW: Byte = 1
    const val VERDICT_DENY: Byte = 2
    private const val MAX_PACKAGES = 256
    private val REQUEST_MAGIC = byteArrayOf('G'.code.toByte(), 'D'.code.toByte(), 'Q'.code.toByte(), '1'.code.toByte())
    private val RESPONSE_MAGIC = byteArrayOf('G'.code.toByte(), 'D'.code.toByte(), 'A'.code.toByte(), 'Q'.code.toByte())
    private val PACKAGE_PATTERN = Regex("[A-Za-z0-9_]+(?:\\.[A-Za-z0-9_]+)+")

    fun parse(bytes: ByteArray): Request? {
        if (bytes.size != REQUEST_BYTES ||
            bytes[0] != REQUEST_MAGIC[0] || bytes[1] != REQUEST_MAGIC[1] ||
            bytes[2] != REQUEST_MAGIC[2] || bytes[3] != REQUEST_MAGIC[3]
        ) return null
        val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
        buffer.position(4)
        val requestId = buffer.int
        if (requestId == 0) return null
        val protocol = buffer.get().toInt() and 0xff
        val version = buffer.get().toInt() and 0xff
        if (buffer.get().toInt() != 0 || buffer.get().toInt() != 0) return null
        if (protocol != PacketParser.TCP && protocol != PacketParser.UDP) return null
        if (version != 4 && version != 6) return null
        val src = ByteArray(16).also(buffer::get)
        val dst = ByteArray(16).also(buffer::get)
        val sourcePort = buffer.short.toInt() and 0xffff
        val destinationPort = buffer.short.toInt() and 0xffff
        if (sourcePort !in 1..65535 || destinationPort !in 1..65535) return null
        val source = decodeAddress(version, src) ?: return null
        val destination = decodeAddress(version, dst) ?: return null
        return Request(requestId, protocol, source, sourcePort, destination, destinationPort)
    }

    fun encodeResponse(requestId: Int, verdict: Byte): ByteArray {
        val response = ByteArray(RESPONSE_BYTES)
        RESPONSE_MAGIC.copyInto(response, 0)
        response[4] = (requestId ushr 24).toByte()
        response[5] = (requestId ushr 16).toByte()
        response[6] = (requestId ushr 8).toByte()
        response[7] = requestId.toByte()
        response[8] = verdict
        return response
    }

    fun requestIdOrZero(bytes: ByteArray): Int = if (bytes.size >= 8) {
        ByteBuffer.wrap(bytes, 4, 4).order(ByteOrder.BIG_ENDIAN).int
    } else 0

    fun sanitizePackages(input: Set<String>): Set<String> = input.asSequence()
        .map(String::trim)
        .filter(::validPackageName)
        .distinct()
        .take(MAX_PACKAGES)
        .toCollection(LinkedHashSet())

    fun validPackageName(value: String): Boolean = value.length in 3..256 && PACKAGE_PATTERN.matches(value)

    private fun decodeAddress(version: Int, bytes: ByteArray): IpAddress? {
        if (bytes.size != 16) return null
        return if (version == 4) {
            // Go netip.Addr.As16() represents IPv4 as ::ffff:a.b.c.d.
            if ((0 until 10).any { bytes[it] != 0.toByte() } || bytes[10] != 0xff.toByte() || bytes[11] != 0xff.toByte()) {
                return null
            }
            val value = ((bytes[12].toInt() and 0xff) shl 24) or
                ((bytes[13].toInt() and 0xff) shl 16) or
                ((bytes[14].toInt() and 0xff) shl 8) or
                (bytes[15].toInt() and 0xff)
            IpAddress(4, v4 = value)
        } else {
            IpAddress(6, v6Hi = readLong(bytes, 0), v6Lo = readLong(bytes, 8))
        }
    }

    private fun readLong(bytes: ByteArray, offset: Int): Long {
        var value = 0L
        for (i in 0 until 8) value = (value shl 8) or (bytes[offset + i].toLong() and 0xffL)
        return value
    }
}
