package de.visiongaia.gedefense.mobile

import android.app.Application
import android.content.Context
import android.os.Looper
import android.util.Log
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** Process-scoped AppRuntime construction gate; every entry point stays off the Android main thread. */
internal object AppRuntimeInitialization {
    @Volatile private var INSTANCE: AppRuntime? = null
    private val initializationStarted = AtomicBoolean(false)
    private val initializationComplete = CountDownLatch(1)
    private val initializationFailure = AtomicReference<String?>(null)
    private val initializer = ThreadPoolExecutor(
        1, 1, 0L, TimeUnit.MILLISECONDS, SynchronousQueue(),
        { runnable -> Thread(runnable, "gedefense-runtime-init").apply { isDaemon = true } },
        ThreadPoolExecutor.AbortPolicy(),
    )
    private val constructorExecutor = ThreadPoolExecutor(
        1, 1, 0L, TimeUnit.MILLISECONDS, SynchronousQueue(),
        { runnable -> Thread(runnable, "gedefense-runtime-constructor").apply { isDaemon = true } },
        ThreadPoolExecutor.AbortPolicy(),
    )
    private val readinessExecutor = ThreadPoolExecutor(
        2, 2, 0L, TimeUnit.MILLISECONDS, ArrayBlockingQueue(AppRuntime.READINESS_QUEUE_CAPACITY),
        { runnable -> Thread(runnable, "gedefense-runtime-gate").apply { isDaemon = true } },
        ThreadPoolExecutor.AbortPolicy(),
    )

    fun initializeAsync(context: Context) {
        if (!initializationStarted.compareAndSet(false, true)) return
        val app = context.applicationContext as? Application
        if (app == null) {
            initializationFailure.set("application_context_unavailable")
            initializationComplete.countDown()
            return
        }
        initializer.execute {
            val future = constructorExecutor.submit<AppRuntime> {
                SecureTelemetryVault.initialize(app)
                AppRuntime.create(app)
            }
            try {
                val runtime = future.get(AppRuntime.RUNTIME_BOOTSTRAP_DEADLINE_MS, TimeUnit.MILLISECONDS)
                synchronized(this) {
                    if (INSTANCE == null) INSTANCE = runtime
                }
            } catch (_: TimeoutException) {
                initializationFailure.compareAndSet(null, "runtime_bootstrap_deadline")
                future.cancel(true)
                Log.e(AppRuntime.RUNTIME_LOG_TAG, "runtime_bootstrap_deadline")
            } catch (error: Throwable) {
                val cause = error.cause ?: error
                val code = "runtime_${cause.javaClass.simpleName.ifBlank { "initialization_failure" }.lowercase()}".take(96)
                initializationFailure.set(code)
                Log.e(AppRuntime.RUNTIME_LOG_TAG, code)
            } finally {
                future.cancel(true)
                constructorExecutor.shutdownNow()
                initializationComplete.countDown()
                initializer.shutdown()
            }
        }
    }

    fun awaitInitialized(context: Context, timeoutMillis: Long): AppRuntime? {
        INSTANCE?.let { return it }
        initializeAsync(context)
        if (timeoutMillis <= 0L) return INSTANCE
        val completed = try {
            initializationComplete.await(timeoutMillis, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            return null
        }
        if (!completed) initializationFailure.compareAndSet(null, "runtime_initialization_timeout")
        return INSTANCE
    }

    fun initializationFailure(): String? = initializationFailure.get()

    fun peek(): AppRuntime? = INSTANCE

    fun executeWhenReady(
        context: Context,
        timeoutMillis: Long,
        action: (AppRuntime?) -> Unit,
    ) {
        val appContext = context.applicationContext
        try {
            readinessExecutor.execute {
                val runtime = awaitInitialized(appContext, timeoutMillis)
                try {
                    action(runtime)
                } catch (error: RuntimeException) {
                    // Each Android component owns its recovery semantics. The readiness gate must
                    // never crash the process when a receiver/job is already being torn down.
                    RuntimeFailureLog.nonCritical("runtime-ready-callback", error)
                }
            }
        } catch (error: RejectedExecutionException) {
            RuntimeFailureLog.nonCritical("runtime-ready-rejected", error)
            try { action(null) } catch (callbackError: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", callbackError) }
        }
    }

    fun initialize(context: Context): AppRuntime {
        check(Looper.myLooper() != Looper.getMainLooper()) {
            "AppRuntime initialization is forbidden on the Android main thread"
        }
        return awaitInitialized(context, AppRuntime.DIRECT_GET_TIMEOUT_MS)
            ?: throw IllegalStateException(initializationFailure() ?: "AppRuntime initialization timed out")
    }

    fun get(context: Context): AppRuntime = INSTANCE ?: run {
        check(Looper.myLooper() != Looper.getMainLooper()) {
            "AppRuntime is not ready on the Android main thread"
        }
        initialize(context)
    }
}
