package de.visiongaia.gedefense.mobile.core

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import javax.crypto.SecretKey

/**
 * HMAC-authenticated rollover head stored beside, not inside, the Evidence directory.
 *
 * The head binds the currently published active-segment header and its predecessor hash. Replacing
 * the active segment with an older rollover generation therefore fails verification even when the
 * attacker can manipulate the Evidence directory itself. The HMAC key remains the Keystore-derived
 * Evidence domain key. This is a segment rollback guard, not a per-record append head.
 */
internal object EvidenceLedgerHead {
    data class State(
        val generation: Long,
        val headerSha256: String,
        val lastHash: String,
        val created: Long,
    )

    private const val VERSION = "1"
    private const val MAX_HEAD_BYTES = 4096L
    private const val LINE_COUNT = 6
    private val HEADER_SHA = Regex("[0-9a-f]{64}")

    fun fileFor(ledger: File): File {
        val parent = ledger.absoluteFile.parentFile ?: return File("${ledger.absolutePath}.head")
        val grandParent = parent.parentFile ?: parent
        val stem = parent.name.ifBlank { "evidence" }
        val ledgerName = ledger.name.ifBlank { "ledger" }
        return File(grandParent, "$stem.$ledgerName.head")
    }

    fun headerSha256(headerLine: String): String =
        EvidenceLedgerCodec.sha256(headerLine.toByteArray(StandardCharsets.UTF_8))

    @Throws(IOException::class)
    fun read(ledger: File, key: SecretKey): State? {
        val head = fileFor(ledger)
        if (!head.exists()) return null
        if (!Files.isRegularFile(head.toPath(), LinkOption.NOFOLLOW_LINKS) ||
            Files.isSymbolicLink(head.toPath()) ||
            head.length() !in 1..MAX_HEAD_BYTES
        ) {
            throw IOException("evidence rollover head invalid")
        }
        val lines = head.readLines(StandardCharsets.UTF_8)
        if (lines.size != LINE_COUNT) throw IOException("evidence rollover head field count invalid")
        val fields = LinkedHashMap<String, String>()
        for (line in lines) {
            val index = line.indexOf('=')
            if (index <= 0) throw IOException("evidence rollover head field invalid")
            if (fields.put(line.substring(0, index), line.substring(index + 1)) != null) {
                throw IOException("evidence rollover head duplicate field")
            }
        }
        if (fields.keys != linkedSetOf(
                "version", "generation", "header_sha256", "last_hash", "created", "mac",
            )
        ) {
            throw IOException("evidence rollover head schema invalid")
        }
        if (fields["version"] != VERSION) throw IOException("evidence rollover head version invalid")
        val generation = fields["generation"]?.toLongOrNull()
            ?: throw IOException("evidence rollover head generation invalid")
        if (generation < 0L) throw IOException("evidence rollover head generation out of range")
        val headerSha = fields["header_sha256"] ?: throw IOException("evidence rollover head hash missing")
        if (!HEADER_SHA.matches(headerSha)) throw IOException("evidence rollover head hash invalid")
        val lastHash = fields["last_hash"] ?: throw IOException("evidence rollover head chain missing")
        if (!EvidenceLedgerCodec.HEX_64.matches(lastHash)) throw IOException("evidence rollover head chain invalid")
        val created = fields["created"]?.toLongOrNull()
            ?: throw IOException("evidence rollover head timestamp invalid")
        if (created <= 0L) throw IOException("evidence rollover head timestamp out of range")
        val mac = fields["mac"] ?: throw IOException("evidence rollover head MAC missing")
        if (!EvidenceLedgerCodec.HEX_64.matches(mac)) throw IOException("evidence rollover head MAC invalid")
        val payload = lines.take(LINE_COUNT - 1).joinToString("\n", postfix = "\n")
        if (!EvidenceLedgerCodec.constantEquals(EvidenceLedgerCodec.hmac(key, payload), mac)) {
            throw IOException("evidence rollover head authentication failed")
        }
        return State(generation, headerSha, lastHash, created)
    }

    @Throws(IOException::class)
    fun write(ledger: File, key: SecretKey, state: State) {
        require(state.generation >= 0L)
        require(HEADER_SHA.matches(state.headerSha256))
        require(EvidenceLedgerCodec.HEX_64.matches(state.lastHash))
        val head = fileFor(ledger)
        val parent = head.parentFile ?: throw IOException("evidence rollover head parent missing")
        require(parent.mkdirs() || parent.isDirectory)
        val payload = listOf(
            "version=$VERSION",
            "generation=${state.generation}",
            "header_sha256=${state.headerSha256}",
            "last_hash=${state.lastHash}",
            "created=${System.currentTimeMillis()}",
        ).joinToString("\n", postfix = "\n")
        val text = payload + "mac=${EvidenceLedgerCodec.hmac(key, payload)}\n"
        val bytes = text.toByteArray(StandardCharsets.UTF_8)
        val stage = Files.createTempFile(parent.toPath(), ".${head.name}.", ".tmp").toFile()
        try {
            FileOutputStream(stage, false).use { output ->
                output.write(bytes)
                output.fd.sync()
            }
            if (!EvidenceLedgerCodec.constantEquals(
                    EvidenceLedgerCodec.sha256(stage),
                    EvidenceLedgerCodec.sha256(bytes),
                )
            ) {
                throw IOException("evidence rollover head write verification failed")
            }
            DurableAtomicFiles.replace(stage, head)
        } finally {
            if (stage.exists()) stage.delete()
        }
    }
}
