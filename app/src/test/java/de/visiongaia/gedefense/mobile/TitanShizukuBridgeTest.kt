package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.titan.privilege.TitanShizukuOps
import de.visiongaia.gedefense.mobile.titan.privilege.TitanShizukuUserService
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.util.concurrent.atomic.AtomicReference

/**
 * JVM unit tests for the Shizuku Level-2 bridge allowlist, bounded pipe draining,
 * protected-package boundaries, and telemetry parsers.
 */
class TitanShizukuBridgeTest {

    @Test
    fun userServiceAllowlistPermitsLevel2DefenseAndBlocksShellAndCoreSystem() {
        val service = TitanShizukuUserService()
        assertTrue(service.isAllowed("dumpsys", listOf("appops")))
        assertTrue(service.isAllowed("cmd", listOf("appops", "get", "de.visiongaia.gedefense.mobile")))
        assertTrue(service.isAllowed("cmd", listOf("appops", "query-op", "READ_CLIPBOARD", "allow")))
        assertTrue(service.isAllowed("cmd", listOf("appops", "query-op", "RECORD_AUDIO")))
        assertTrue(service.isAllowed("cmd", listOf("appops", "set", "com.example.spy", "CAMERA", "deny")))
        assertTrue(service.isAllowed("pm", listOf("list", "packages", "-3")))
        assertTrue(service.isAllowed("pm", listOf("suspend", "--user", "0", "com.example.spy")))
        assertTrue(service.isAllowed("pm", listOf("disable-user", "--user", "0", "com.example.spy")))
        assertTrue(service.isAllowed("pm", listOf("uninstall", "-k", "--user", "0", "com.example.spy")))
        assertTrue(service.isAllowed("am", listOf("force-stop", "com.example.spy")))
        assertTrue(service.isAllowed("settings", listOf("get", "secure", "enabled_accessibility_services")))
        assertTrue(service.isAllowed("settings", listOf("put", "global", "private_dns_mode", "hostname")))
        assertTrue(service.isAllowed("settings", listOf("put", "global", "private_dns_specifier", "dns.quad9.net")))
        assertTrue(service.isAllowed("settings", listOf("put", "secure", "package_verifier_enable", "1")))

        assertFalse(service.isAllowed("sh", listOf("-c", "id")))
        assertFalse(service.isAllowed("su", emptyList()))
        assertFalse(service.isAllowed("dumpsys", listOf("appops;id")))
        assertFalse(service.isAllowed("cmd", listOf("package", "list")))
        assertFalse(service.isAllowed("am", listOf("force-stop", "com.android.systemui")))
        assertFalse(service.isAllowed("pm", listOf("suspend", "--user", "0", "moe.shizuku.privileged.api")))
        assertFalse(service.isAllowed("pm", listOf("disable-user", "--user", "0", "android")))
        assertFalse(service.isAllowed("settings", listOf("put", "global", "adb_enabled", "0")))
    }

    @Test
    fun auditParsersExtractUniqueValidPackages() {
        val acc = TitanShizukuOps.parseAccessibilityPackages(
            "com.example.spy/.AccService:com.example.spy/.Other:org.clean.helper/.Svc:invalid_entry",
        )
        assertEquals(listOf("com.example.spy", "org.clean.helper"), acc)

        val clip = TitanShizukuOps.parseQueryOpPackages(
            """
            com.google.android.inputmethod.latin
            com.example.clip
            Package com.example.clip:
            Package org.other.app
            bad line
            """.trimIndent(),
        )
        assertEquals(
            listOf("com.google.android.inputmethod.latin", "com.example.clip", "org.other.app"),
            clip,
        )
    }

    @Test
    fun largeStreamDrainsCompletelyWithoutBrokenPipe() {
        val service = TitanShizukuUserService()
        val input = PipedInputStream(4096)
        val output = PipedOutputStream(input)
        val writerError = AtomicReference<Throwable?>(null)
        val payloadSize = 512 * 1024
        val chunk = ByteArray(4096) { 'A'.code.toByte() }

        val writer = Thread {
            try {
                output.use { out ->
                    var written = 0
                    while (written < payloadSize) {
                        val next = minOf(chunk.size, payloadSize - written)
                        out.write(chunk, 0, next)
                        written += next
                    }
                    out.flush()
                }
            } catch (error: Throwable) {
                writerError.set(error)
            }
        }
        writer.start()

        val cap = 256 * 1024
        val (captured, truncated) = service.captureBoundedStream(input, cap)
        writer.join(5_000L)

        assertFalse("writer should finish without timeout", writer.isAlive)
        assertEquals("writer must not hit SIGPIPE/Broken pipe when truncated", null, writerError.get())
        assertTrue("oversized stream must mark truncated=true", truncated)
        assertEquals(cap, captured.size)
    }
}
