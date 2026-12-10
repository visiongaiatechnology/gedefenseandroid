package de.visiongaia.gedefense.mobile.titan.privilege

import android.content.Context
import android.os.Binder
import android.os.Bundle
import android.util.Log
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Process-isolated Shizuku UserService. It never invokes a shell: only an explicit argv allowlist
 * reaches ProcessBuilder, and every caller must be this app or the process owning the bridge.
 */
class TitanShizukuUserService : ITitanShizukuBridge.Stub {
    private val appContext: Context?
    @Volatile private var cachedOwnerUid: Int? = null

    constructor() {
        appContext = null
    }

    constructor(context: Context) {
        appContext = context.applicationContext ?: context
    }

    override fun probeIdentity(): String {
        verifyCaller()
        val result = runProcess("id", emptyList(), 2_500L, 4_096)
        return if (result.getBoolean(KEY_OK)) result.getString(KEY_OUTPUT, "").take(256) else ""
    }

    override fun runAllowlisted(
        program: String?,
        args: Array<out String>?,
        timeoutMillis: Long,
        maxBytes: Int,
    ): Bundle {
        verifyCaller()
        val safeProgram = program?.trim().orEmpty()
        val safeArgs = args?.toList().orEmpty()
        if (!isAllowed(safeProgram, safeArgs)) return failureBundle()
        return runProcess(safeProgram, safeArgs, timeoutMillis, maxBytes)
    }

    override fun destroy() {
        verifyCaller()
        System.exit(0)
    }

    private fun verifyCaller() {
        val callingUid = Binder.getCallingUid()
        if (callingUid == android.os.Process.myUid()) return
        val context = appContext ?: throw SecurityException("owner context unavailable")
        val ownerUid = cachedOwnerUid ?: try {
            context.packageManager.getPackageUid(context.packageName, 0).also { cachedOwnerUid = it }
        } catch (_: Throwable) {
            throw SecurityException("owner uid unresolved")
        }
        if (callingUid != ownerUid) throw SecurityException("unauthorized caller uid=$callingUid")
    }

    internal fun isAllowed(program: String, args: List<String>): Boolean {
        if (args.size > MAX_ARGS || args.any { it.length !in 1..MAX_ARG_CHARS || !SAFE_ARG.matches(it) }) return false
        return when (program) {
            "dumpsys" -> isAllowedDumpsys(args)
            "cmd" -> isAllowedCmd(args)
            "pm" -> isAllowedPm(args)
            "am" -> args.size == 2 && args[0] == "force-stop" && isMutableThirdPartyPackage(args[1])
            "settings" -> isAllowedSettings(args)
            "logcat" -> args.all { it == "-d" || it == "-s" || it == "-t" || it.all(Char::isDigit) || SAFE_TAG.matches(it) }
            else -> false
        }
    }

    private fun ownerPackageName(): String? = appContext?.packageName

    private fun isMutableThirdPartyPackage(packageName: String): Boolean {
        if (!PACKAGE_ARG.matches(packageName)) return false
        if (packageName in CORE_PROTECTED_PACKAGES) return false
        if (packageName == ownerPackageName()) return false
        return true
    }

    private fun isAllowedDumpsys(args: List<String>): Boolean {
        if (args.isEmpty()) return false
        val service = args.first()
        if (service in DUMP_SYS_SERVICES) return true
        if (service == "deviceidle") {
            if (args == listOf("deviceidle", "whitelist")) return true
            val owner = ownerPackageName()
            return owner != null && args == listOf("deviceidle", "whitelist", "+$owner")
        }
        return false
    }

    private fun isAllowedPm(args: List<String>): Boolean {
        if (args == listOf("list", "packages") ||
            args == listOf("list", "packages", "-f") ||
            args == listOf("list", "packages", "-3")
        ) {
            return true
        }
        if (args.size == 4 &&
            (args[0] == "suspend" || args[0] == "unsuspend" || args[0] == "disable-user") &&
            args[1] == "--user" && args[2] == "0"
        ) {
            return isMutableThirdPartyPackage(args[3])
        }
        if (args.size == 5 && args[0] == "uninstall" && args[1] == "-k" && args[2] == "--user" && args[3] == "0") {
            return isMutableThirdPartyPackage(args[4])
        }
        if (args.size == 2 && args[0] == "enable") {
            return isMutableThirdPartyPackage(args[1])
        }
        return false
    }

    private fun isAllowedCmd(args: List<String>): Boolean {
        if (args.size < 2 || args[0] != "appops") return false
        return when (args[1]) {
            "get" -> args.size == 3 && PACKAGE_ARG.matches(args[2])
            "query-op" ->
                (args.size == 3 && args[2] in ALLOWED_APP_OPS) ||
                    (args.size == 4 && args[2] in ALLOWED_APP_OPS && args[3] in ALLOWED_APP_OP_MODES)
            "set" -> {
                if (args.size != 5) return false
                val targetPkg = args[2]
                val op = args[3]
                val mode = args[4]
                if (op !in ALLOWED_APP_OPS || mode !in ALLOWED_APP_OP_MODES) return false
                val owner = ownerPackageName()
                if (owner != null && targetPkg == owner) {
                    mode == "allow" && (op == "RUN_IN_BACKGROUND" || op == "RUN_ANY_IN_BACKGROUND")
                } else {
                    isMutableThirdPartyPackage(targetPkg)
                }
            }
            else -> false
        }
    }

    private fun isAllowedSettings(args: List<String>): Boolean {
        if (args.size == 3 && args[0] == "get") {
            return when (args[1]) {
                "global" -> args[2] in READABLE_GLOBAL_SETTINGS
                "secure" -> args[2] in READABLE_SECURE_SETTINGS
                else -> false
            }
        }
        if (args.size == 4 && args[0] == "put") {
            return when {
                args[1] == "global" && args[2] == "private_dns_mode" -> args[3] in ALLOWED_PRIVATE_DNS_MODES
                args[1] == "global" && args[2] == "private_dns_specifier" -> DNS_HOST_ARG.matches(args[3])
                args[1] == "global" && args[2] == "verifier_verify_adb_installs" -> args[3] == "1"
                args[1] == "secure" && args[2] == "package_verifier_enable" -> args[3] == "1"
                else -> false
            }
        }
        return false
    }

    private fun runProcess(program: String, args: List<String>, timeoutMillis: Long, maxBytes: Int): Bundle {
        val cap = maxBytes.coerceIn(MIN_OUTPUT_BYTES, MAX_OUTPUT_BYTES)
        val timeout = timeoutMillis.coerceIn(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS)
        val argv = ArrayList<String>(1 + args.size).apply {
            add(program)
            addAll(args)
        }
        val process = try {
            ProcessBuilder(argv).redirectErrorStream(true).start()
        } catch (_: Throwable) {
            return failureBundle()
        }
        val captured = ByteArrayOutputStream(4096)
        val truncated = AtomicBoolean(false)
        val drain = Thread({ drain(process.inputStream, cap, captured, truncated) }, "gedefense-shizuku-drain").apply {
            isDaemon = true
            start()
        }
        val finished = try {
            process.waitFor(timeout, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        } catch (_: Throwable) {
            false
        }
        if (!finished) {
            process.destroyForcibly()
            closeQuietly(process.inputStream)
            joinQuietly(drain)
            return Bundle().apply {
                putBoolean(KEY_STARTED, true)
                putBoolean(KEY_OK, false)
                putInt(KEY_EXIT_CODE, -2)
                putBoolean(KEY_TIMED_OUT, true)
                putBoolean(KEY_TRUNCATED, truncated.get())
                putString(KEY_OUTPUT, snapshot(captured))
            }
        }
        joinQuietly(drain)
        if (drain.isAlive) closeQuietly(process.inputStream)
        joinQuietly(drain)
        val exitCode = try { process.exitValue() } catch (_: Throwable) { -1 }
        return Bundle().apply {
            putBoolean(KEY_STARTED, true)
            putBoolean(KEY_OK, exitCode == 0)
            putInt(KEY_EXIT_CODE, exitCode)
            putBoolean(KEY_TIMED_OUT, false)
            putBoolean(KEY_TRUNCATED, truncated.get())
            putString(KEY_OUTPUT, snapshot(captured))
        }
    }

    internal fun captureBoundedStream(input: InputStream, cap: Int): Pair<ByteArray, Boolean> {
        val sink = ByteArrayOutputStream(minOf(cap, 4096))
        val truncated = AtomicBoolean(false)
        drain(input, cap, sink, truncated)
        return sink.toByteArray() to truncated.get()
    }

    private fun drain(input: InputStream, cap: Int, sink: ByteArrayOutputStream, truncated: AtomicBoolean) {
        val buffer = ByteArray(4096)
        try {
            input.use {
                while (true) {
                    val read = it.read(buffer)
                    if (read < 0) break
                    val remaining = cap - sink.size()
                    if (remaining <= 0) {
                        truncated.set(true)
                        continue
                    }
                    val keep = minOf(read, remaining)
                    sink.write(buffer, 0, keep)
                    if (keep < read) {
                        truncated.set(true)
                    }
                }
            }
        } catch (error: IOException) {
            Log.w(TAG, "shizuku_drain_failure:${error.javaClass.simpleName}")
        }
    }

    private fun failureBundle() = Bundle().apply {
        putBoolean(KEY_STARTED, false)
        putBoolean(KEY_OK, false)
        putInt(KEY_EXIT_CODE, -1)
        putBoolean(KEY_TIMED_OUT, false)
        putBoolean(KEY_TRUNCATED, false)
        putString(KEY_OUTPUT, "")
    }

    private fun snapshot(sink: ByteArrayOutputStream): String =
        sink.toString(Charsets.UTF_8.name()).take(MAX_OUTPUT_CHARS)

    private fun closeQuietly(input: InputStream) {
        try {
            input.close()
        } catch (error: IOException) {
            Log.w(TAG, "shizuku_close_failure:${error.javaClass.simpleName}")
        }
    }

    private fun joinQuietly(thread: Thread) {
        try { thread.join(500L) } catch (_: InterruptedException) { Thread.currentThread().interrupt() }
    }

    companion object {
        const val KEY_STARTED = "started"
        const val KEY_OK = "ok"
        const val KEY_EXIT_CODE = "exit"
        const val KEY_TIMED_OUT = "timed_out"
        const val KEY_TRUNCATED = "truncated"
        const val KEY_OUTPUT = "output"

        val ALLOWED_PROGRAMS = setOf("dumpsys", "cmd", "pm", "am", "settings", "logcat")
        private val DUMP_SYS_SERVICES = setOf(
            "appops", "package", "activity", "device_policy", "connectivity", "netstats",
            "usagestats", "battery", "power", "wifi", "telephony.registry",
        )
        private val ALLOWED_APP_OPS = setOf(
            "CAMERA", "RECORD_AUDIO", "FINE_LOCATION", "COARSE_LOCATION",
            "READ_CLIPBOARD", "WRITE_CLIPBOARD", "SYSTEM_ALERT_WINDOW",
            "RUN_IN_BACKGROUND", "RUN_ANY_IN_BACKGROUND", "PROJECT_MEDIA",
            "READ_SMS", "RECEIVE_SMS", "READ_CALL_LOG", "READ_CONTACTS",
            "ACCESS_ACCESSIBILITY",
        )
        private val ALLOWED_APP_OP_MODES = setOf("allow", "ignore", "deny", "default")
        private val READABLE_GLOBAL_SETTINGS = setOf(
            "private_dns_mode", "private_dns_specifier", "adb_enabled", "verifier_verify_adb_installs",
        )
        private val READABLE_SECURE_SETTINGS = setOf(
            "enabled_accessibility_services", "package_verifier_enable",
        )
        private val ALLOWED_PRIVATE_DNS_MODES = setOf("hostname", "opportunistic", "off")
        private val CORE_PROTECTED_PACKAGES = setOf(
            "android",
            "com.android.systemui",
            "com.android.settings",
            "com.android.shell",
            "com.android.providers.settings",
            "moe.shizuku.privileged.api",
        )
        private val PACKAGE_ARG = Regex("[A-Za-z0-9_]+(?:\\.[A-Za-z0-9_]+)+")
        private val DNS_HOST_ARG = Regex("[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
        private val SAFE_ARG = Regex("[A-Za-z0-9_./:=@+-]{1,96}")
        private val SAFE_TAG = Regex("[A-Za-z0-9_.-]{1,64}")
        private const val MAX_ARGS = 8
        private const val MAX_ARG_CHARS = 96
        private const val MIN_TIMEOUT_MS = 1_000L
        private const val MAX_TIMEOUT_MS = 15_000L
        private const val MIN_OUTPUT_BYTES = 1_024
        private const val MAX_OUTPUT_BYTES = 256 * 1024
        private const val MAX_OUTPUT_CHARS = 256 * 1024
        private const val TAG = "GeDefenseShizukuService"
    }
}
