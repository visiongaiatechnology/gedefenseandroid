package de.visiongaia.gedefense.mobile.titan.privilege

import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.os.Bundle
import android.os.IBinder
import android.util.Log
import de.visiongaia.gedefense.mobile.BuildConfig
import moe.shizuku.server.IShizukuApplication
import moe.shizuku.server.IShizukuService
import moe.shizuku.server.IShizukuServiceConnection
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

data class TitanShizukuResult(
    val ok: Boolean,
    val started: Boolean,
    val exitCode: Int,
    val timedOut: Boolean,
    val truncated: Boolean,
    val output: String,
    val capabilityLevel: String = TitanShizukuClient.CAPABILITY_PARTIAL,
)

/**
 * Zero-dependency, fail-closed Shizuku client. The privileged Binder is only ever used through the
 * fixed `ITitanShizukuBridge` allowlist; `sh`/`su` and arbitrary command strings do not exist here.
 */
object TitanShizukuClient {
    const val CAPABILITY_FULL = "full"
    const val CAPABILITY_PARTIAL = "partial"
    const val CAPABILITY_UNAVAILABLE = "unavailable"

    enum class PermissionState { UNAVAILABLE, GRANTED, DENIED, TIMEOUT }

    private val lock = Any()
    private val deathListeners = CopyOnWriteArrayList<() -> Unit>()
    private val nextRequestCode = AtomicInteger(400)

    @Volatile private var binder: IBinder? = null
    @Volatile private var service: IShizukuService? = null
    @Volatile private var bridge: ITitanShizukuBridge? = null
    @Volatile private var connection: IShizukuServiceConnection? = null
    @Volatile private var attached = false
    @Volatile private var permissionGranted = false
    @Volatile private var serverApiVersion = -1
    @Volatile private var userServiceLatch: CountDownLatch? = null
    @Volatile private var permissionLatch: CountDownLatch? = null
    @Volatile private var pendingPermissionCode = -1
    @Volatile private var pendingPermissionAllowed = false

    private val applicationStub = object : IShizukuApplication.Stub() {
        override fun bindApplication(data: Bundle?) {
            data?.let {
                serverApiVersion = it.getInt(KEY_REPLY_VERSION, -1)
                permissionGranted = it.getBoolean(KEY_REPLY_PERMISSION_GRANTED, false)
            }
            attached = true
        }

        override fun dispatchRequestPermissionResult(requestCode: Int, data: Bundle?) {
            if (requestCode != pendingPermissionCode) return
            pendingPermissionAllowed = data?.getBoolean(KEY_PERMISSION_ALLOWED, false) == true
            if (pendingPermissionAllowed) permissionGranted = true
            permissionLatch?.countDown()
        }

        override fun showPermissionConfirmation(
            requestUid: Int,
            requestPid: Int,
            requestPackageName: String?,
            requestCode: Int,
        ) = Unit
    }

    private val deathRecipient = IBinder.DeathRecipient {
        clearState(notifyListeners = true)
    }

    fun capabilityLevel(): String = when {
        currentBinder() == null -> CAPABILITY_UNAVAILABLE
        synchronized(lock) { bridge } != null -> CAPABILITY_FULL
        else -> CAPABILITY_PARTIAL
    }

    fun hasBinder(): Boolean = currentBinder() != null

    fun hasPermissionCached(): Boolean = synchronized(lock) {
        val b = binder ?: return false
        if (!b.pingBinder()) return false
        if (permissionGranted) return true
        val svc = service ?: return false
        safeCheckSelfPermission(svc).also { if (it) permissionGranted = true }
    }

    fun addDeathListener(listener: () -> Unit) {
        deathListeners.addIfAbsent(listener)
    }

    fun removeDeathListener(listener: () -> Unit) {
        deathListeners.remove(listener)
    }

    fun currentBinder(): IBinder? = synchronized(lock) {
        binder?.takeIf { it.pingBinder() }
    }

    fun onBinderReceived(newBinder: IBinder, packageName: String) {
        synchronized(lock) {
            if (binder === newBinder && newBinder.pingBinder()) return
            clearLocked()
            binder = newBinder
            service = IShizukuService.Stub.asInterface(newBinder)
            try {
                newBinder.linkToDeath(deathRecipient, 0)
            } catch (_: Throwable) {
                // Dead binder is detected by the next ping/attach.
            }
        }
        attachHandshake(newBinder, packageName)
    }

    fun tryDiscoverBinder(context: Context): Boolean {
        val current = synchronized(lock) { binder }
        if (current != null) {
            if (current.pingBinder()) {
                if (!attached) attachHandshake(current, context.packageName)
                return true
            }
            clearState(notifyListeners = true)
        }
        // The supported Shizuku flow is the protected provider push. Hidden ServiceManager
        // reflection is intentionally not used on Android 9+ (non-SDK restrictions).
        return false
    }

    fun isManagerInstalled(context: Context): Boolean = try {
        @Suppress("DEPRECATION")
        context.packageManager.getPackageInfo(SHIZUKU_MANAGER_PACKAGE, 0)
        true
    } catch (_: Throwable) {
        false
    }

    fun requestPermission(context: Context, timeoutMillis: Long = PERMISSION_WAIT_MS): PermissionState =
        ensurePermission(context, timeoutMillis)

    fun ensurePermission(context: Context, timeoutMillis: Long = PERMISSION_WAIT_MS): PermissionState {
        if (!tryDiscoverBinder(context)) return PermissionState.UNAVAILABLE
        val svc = synchronized(lock) { service } ?: return PermissionState.UNAVAILABLE
        if (permissionGranted || safeCheckSelfPermission(svc)) {
            permissionGranted = true
            return PermissionState.GRANTED
        }
        if (context.checkSelfPermission(SHIZUKU_PERMISSION) == PackageManager.PERMISSION_GRANTED &&
            safeCheckSelfPermission(svc)
        ) {
            permissionGranted = true
            return PermissionState.GRANTED
        }
        val requestCode = nextRequestCode.incrementAndGet()
        val latch = CountDownLatch(1)
        pendingPermissionCode = requestCode
        pendingPermissionAllowed = false
        permissionLatch = latch
        try {
            svc.requestPermission(requestCode)
        } catch (_: Throwable) {
            permissionLatch = null
            return PermissionState.UNAVAILABLE
        }
        val completed = try {
            latch.await(timeoutMillis.coerceIn(1_000L, 45_000L), TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        } finally {
            permissionLatch = null
        }
        if (!completed) return if (safeCheckSelfPermission(svc)) PermissionState.GRANTED else PermissionState.TIMEOUT
        return if (pendingPermissionAllowed) PermissionState.GRANTED else PermissionState.DENIED
    }

    fun execute(
        context: Context,
        program: String,
        args: List<String>,
        timeoutMillis: Long = 8_000L,
        maxBytes: Int = 256 * 1024,
        requestPermissionOnDemand: Boolean = false,
    ): TitanShizukuResult {
        if (program !in TitanShizukuUserService.ALLOWED_PROGRAMS) {
            return unavailable("shizuku_disallowed_program")
        }
        if (!tryDiscoverBinder(context)) {
            val code = if (isManagerInstalled(context)) "shizuku_binder_unavailable" else "shizuku_manager_not_installed"
            return unavailable(code)
        }
        val svc = synchronized(lock) { service } ?: return unavailable("shizuku_binder_unavailable")
        if (!permissionGranted && !safeCheckSelfPermission(svc)) {
            if (!requestPermissionOnDemand) return unavailable("shizuku_permission_required")
            when (ensurePermission(context)) {
                PermissionState.GRANTED -> Unit
                PermissionState.DENIED -> return unavailable("shizuku_permission_denied")
                PermissionState.TIMEOUT -> return unavailable("shizuku_permission_timeout")
                PermissionState.UNAVAILABLE -> return unavailable("shizuku_permission_unavailable")
            }
        }
        val userBridge = ensureUserService(context, svc) ?: return unavailable("shizuku_user_service_unavailable")
        return try {
            val bundle = userBridge.runAllowlisted(program, args.toTypedArray(), timeoutMillis, maxBytes)
            TitanShizukuResult(
                ok = bundle?.getBoolean(TitanShizukuUserService.KEY_OK, false) == true,
                started = bundle?.getBoolean(TitanShizukuUserService.KEY_STARTED, false) == true,
                exitCode = bundle?.getInt(TitanShizukuUserService.KEY_EXIT_CODE, -1) ?: -1,
                timedOut = bundle?.getBoolean(TitanShizukuUserService.KEY_TIMED_OUT, false) == true,
                truncated = bundle?.getBoolean(TitanShizukuUserService.KEY_TRUNCATED, false) == true,
                output = bundle?.getString(TitanShizukuUserService.KEY_OUTPUT, "")?.take(maxBytes) ?: "",
                capabilityLevel = CAPABILITY_FULL,
            )
        } catch (_: Throwable) {
            synchronized(lock) { bridge = null }
            unavailable("shizuku_bridge_ipc_failed")
        }
    }

    private fun ensureUserService(context: Context, svc: IShizukuService): ITitanShizukuBridge? {
        synchronized(lock) { bridge }?.let { if (it.asBinder().pingBinder()) return it }
        if (serverApiVersion in 1..11) return null
        val latch = CountDownLatch(1)
        userServiceLatch = latch
        val conn = object : IShizukuServiceConnection.Stub() {
            override fun connected(service: IBinder?) {
                if (service != null && service.pingBinder()) {
                    synchronized(lock) { bridge = ITitanShizukuBridge.Stub.asInterface(service) }
                }
                userServiceLatch?.countDown()
            }

            override fun died() {
                synchronized(lock) { bridge = null }
            }
        }
        synchronized(lock) { connection = conn }
        val args = Bundle().apply {
            putParcelable(
                KEY_USER_SERVICE_COMPONENT,
                ComponentName(context.packageName, TitanShizukuUserService::class.java.name),
            )
            putBoolean(KEY_USER_SERVICE_DEBUGGABLE, BuildConfig.DEBUG)
            putInt(KEY_USER_SERVICE_VERSION_CODE, BuildConfig.VERSION_CODE)
            putBoolean(KEY_USER_SERVICE_DAEMON, false)
            putBoolean(KEY_USER_SERVICE_32_BIT, false)
            putString(KEY_USER_SERVICE_PROCESS_NAME, USER_SERVICE_PROCESS_SUFFIX)
            putString(KEY_USER_SERVICE_TAG, USER_SERVICE_TAG)
        }
        return try {
            svc.addUserService(conn, args)
            latch.await(USER_SERVICE_WAIT_MS, TimeUnit.MILLISECONDS)
            synchronized(lock) { bridge }
        } catch (_: Throwable) {
            null
        } finally {
            userServiceLatch = null
        }
    }

    private fun attachHandshake(target: IBinder, packageName: String) {
        val svc = synchronized(lock) { service } ?: return
        try {
            val args = Bundle().apply {
                putInt(KEY_ATTACH_API_VERSION, SHIZUKU_API_VERSION)
                putString(KEY_ATTACH_PACKAGE_NAME, packageName)
            }
            svc.attachApplication(applicationStub, args)
            attached = true
        } catch (_: Throwable) {
            try {
                if (target.pingBinder() && svc.checkSelfPermission()) {
                    permissionGranted = true
                    attached = true
                }
            } catch (_: Throwable) {
                // Remains partial/unavailable until a probe succeeds.
            }
        }
    }

    private fun safeCheckSelfPermission(svc: IShizukuService): Boolean = try {
        svc.checkSelfPermission()
    } catch (_: Throwable) {
        false
    }

    private fun clearState(notifyListeners: Boolean) {
        synchronized(lock) { clearLocked() }
        if (!notifyListeners) return
        for (listener in deathListeners) {
            try {
                listener()
            } catch (_: Throwable) {
                Log.w(TAG, "shizuku_death_listener_failure")
            }
        }
    }

    private fun clearLocked() {
        try {
            binder?.unlinkToDeath(deathRecipient, 0)
        } catch (_: Throwable) {
            Log.w(TAG, "shizuku_unlink_failure")
        }
        binder = null
        service = null
        bridge = null
        connection = null
        attached = false
        permissionGranted = false
        serverApiVersion = -1
    }

    private fun unavailable(diagnosticCode: String = "") = TitanShizukuResult(
        ok = false,
        started = false,
        exitCode = -1,
        timedOut = false,
        truncated = false,
        output = diagnosticCode,
        capabilityLevel = CAPABILITY_PARTIAL,
    )

    private const val TAG = "GeDefenseShizuku"
    private const val SHIZUKU_MANAGER_PACKAGE = "moe.shizuku.privileged.api"
    private const val SHIZUKU_API_VERSION = 13
    private const val SHIZUKU_PERMISSION = "moe.shizuku.manager.permission.API_V23"
    private const val USER_SERVICE_TAG = "titan-shizuku-bridge"
    private const val USER_SERVICE_PROCESS_SUFFIX = "titan_shizuku"
    private const val KEY_ATTACH_PACKAGE_NAME = "shizuku:attach-package-name"
    private const val KEY_ATTACH_API_VERSION = "shizuku:attach-api-version"
    private const val KEY_REPLY_VERSION = "shizuku:attach-reply-version"
    private const val KEY_REPLY_PERMISSION_GRANTED = "shizuku:attach-reply-permission-granted"
    private const val KEY_PERMISSION_ALLOWED = "shizuku:request-permission-reply-allowed"
    private const val KEY_USER_SERVICE_COMPONENT = "shizuku:user-service-arg-component"
    private const val KEY_USER_SERVICE_DEBUGGABLE = "shizuku:user-service-arg-debuggable"
    private const val KEY_USER_SERVICE_VERSION_CODE = "shizuku:user-service-arg-version-code"
    private const val KEY_USER_SERVICE_DAEMON = "shizuku:user-service-arg-daemon"
    private const val KEY_USER_SERVICE_32_BIT = "shizuku:user-service-arg-use-32-bit-app-process"
    private const val KEY_USER_SERVICE_PROCESS_NAME = "shizuku:user-service-arg-process-name"
    private const val KEY_USER_SERVICE_TAG = "shizuku:user-service-arg-tag"
    private const val USER_SERVICE_WAIT_MS = 6_000L
    private const val PERMISSION_WAIT_MS = 25_000L
}
