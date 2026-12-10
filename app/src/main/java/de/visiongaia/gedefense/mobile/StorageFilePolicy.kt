package de.visiongaia.gedefense.mobile

import java.util.Locale

/** Pure file-kind/extension policy used by StorageMalwareScanner. */
internal object StorageFilePolicy {
    private val PNG_MAGIC = byteArrayOf(0x89.toByte(), 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)

    fun classify(bytes: ByteArray, lowerName: String): String {
        if (bytes.size >= 4 && bytes[0] == 0x7f.toByte() && bytes[1] == 'E'.code.toByte() &&
            bytes[2] == 'L'.code.toByte() && bytes[3] == 'F'.code.toByte()
        ) return "elf"
        if (bytes.size >= 2 && bytes[0] == 'M'.code.toByte() && bytes[1] == 'Z'.code.toByte()) return "pe"
        if (bytes.size >= 4 && String(bytes, 0, 4, Charsets.US_ASCII) == "dex\n") return "dex"
        if (bytes.size >= 2 && bytes[0] == '#'.code.toByte() && bytes[1] == '!'.code.toByte()) return "script"
        if (bytes.size >= 4 && bytes[0] == 'P'.code.toByte() && bytes[1] == 'K'.code.toByte()) {
            return if (lowerName.endsWith(".apk")) "apk" else "zip"
        }
        if (bytes.size >= 4 && String(bytes, 0, 4, Charsets.US_ASCII) == "%PDF") return "pdf"
        if (bytes.size >= 8 && bytes.copyOfRange(0, 8).contentEquals(PNG_MAGIC)) return "png"
        if (bytes.size >= 3 && bytes[0] == 0xff.toByte() && bytes[1] == 0xd8.toByte() &&
            bytes[2] == 0xff.toByte()
        ) return "jpeg"
        return "unknown"
    }

    fun expectedKind(name: String): String? = when {
        name.endsWith(".apk") -> "apk"
        name.endsWith(".dex") -> "dex"
        name.endsWith(".so") || name.endsWith(".elf") -> "elf"
        name.endsWith(".exe") || name.endsWith(".dll") -> "pe"
        name.endsWith(".sh") -> "script"
        name.endsWith(".zip") || name.endsWith(".jar") -> "zip"
        name.endsWith(".pdf") -> "pdf"
        name.endsWith(".png") -> "png"
        name.endsWith(".jpg") || name.endsWith(".jpeg") -> "jpeg"
        else -> null
    }

    fun shouldInspectArchiveEntry(name: String): Boolean {
        val lower = name.lowercase(Locale.ROOT)
        return (lower.startsWith("classes") && lower.endsWith(".dex")) ||
            (lower.startsWith("lib/") && lower.endsWith(".so")) || lower.startsWith("assets/") ||
            lower.endsWith(".json") || lower.endsWith(".txt")
    }
}
