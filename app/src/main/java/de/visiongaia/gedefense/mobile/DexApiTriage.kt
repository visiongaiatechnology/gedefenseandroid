package de.visiongaia.gedefense.mobile

/**
 * Lightweight, bounded DEX API triage. This is a string-level signal, not a full DEX verifier: it
 * deliberately only reports API markers an analyst must review, never an automatic verdict.
 */
object DexApiTriage {
    data class ApiSignal(val api: String, val weight: Int, val offset: Int)

    fun scan(bytes: ByteArray, maxSignals: Int = MAX_SIGNALS): List<ApiSignal> {
        if (bytes.size < 8 || !hasDexMagic(bytes)) return emptyList()
        val signals = ArrayList<ApiSignal>()
        for (marker in MARKERS) {
            if (signals.size >= maxSignals.coerceIn(1, MAX_SIGNALS)) break
            val offset = indexOf(bytes, marker.bytes, 0)
            if (offset >= 0) signals += ApiSignal(marker.label, marker.weight, offset)
        }
        return signals
    }

    private fun hasDexMagic(bytes: ByteArray): Boolean {
        if (bytes[0] != 'd'.code.toByte() || bytes[1] != 'e'.code.toByte() || bytes[2] != 'x'.code.toByte()) return false
        if (bytes[3] != '\n'.code.toByte()) return false
        return bytes[4] == '0'.code.toByte() && bytes[5] == '3'.code.toByte() &&
            bytes[6] in '5'.code.toByte()..'9'.code.toByte() && bytes[7] == 0.toByte()
    }

    private fun indexOf(haystack: ByteArray, needle: ByteArray, start: Int): Int {
        if (needle.isEmpty() || start < 0 || start > haystack.size - needle.size) return -1
        outer@ for (i in start..haystack.size - needle.size) {
            for (j in needle.indices) if (haystack[i + j] != needle[j]) continue@outer
            return i
        }
        return -1
    }

    private data class Marker(val label: String, val weight: Int, val text: String) {
        val bytes: ByteArray = text.toByteArray(Charsets.US_ASCII)
    }

    private val MARKERS = listOf(
        Marker("Runtime.exec", 35, "Ljava/lang/Runtime;->exec"),
        Marker("ProcessBuilder", 30, "Ljava/lang/ProcessBuilder;"),
        Marker("DexClassLoader", 30, "Ldalvik/system/DexClassLoader;"),
        Marker("AccessibilityService", 28, "Landroid/accessibilityservice/AccessibilityService;"),
        Marker("getDeviceId", 22, "Landroid/telephony/TelephonyManager;->getDeviceId"),
        Marker("JNI.loadLibrary", 25, "Ljava/lang/System;->loadLibrary"),
    )

    private const val MAX_SIGNALS = 32
}
