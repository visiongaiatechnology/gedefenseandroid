package de.visiongaia.gedefense.mobile

import android.app.ActivityManager
import android.content.Context
import android.net.ConnectivityManager
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

// STATUS: PLATIN
/**
 * Session-scoped Android authority for package-specific Full-Flow egress quarantine.
 *
 * GaiaNet owns forwarding but Android owns UID attribution. While the quarantine snapshot is
 * non-empty, GaiaNet asks this responder about each new TCP/UDP flow before opening any direct
 * upstream socket or handing the packet to WireGuard. The request/response protocol is fixed-size.
 * Resolver timeout, malformed framing and unknown ownership deny the queried flow while active.
 *
 * This provides enforcement from the point the PACKAGE_* response policy has been staged. Android
 * does not guarantee that a normal third-party app receives PACKAGE_ADDED before every conceivable
 * first packet. A hard pre-first-launch hold remains a Device Owner / controlled installer feature.
 */
class PackageEgressGateResponder(
    context: Context,
    private val descriptor: ParcelFileDescriptor,
    initialQuarantine: Set<String>,
) : AutoCloseable {
    private val appContext = context.applicationContext
    private val connectivity = appContext.getSystemService(ConnectivityManager::class.java)
    private val activityManager = appContext.getSystemService(ActivityManager::class.java)
    private val packages = AtomicReference(PackageEgressProtocol.sanitizePackages(initialQuarantine))
    private val running = AtomicBoolean(true)
    private val closed = AtomicBoolean(false)
    private val foregroundCacheLock = Any()
    private var foregroundCacheAtElapsed = 0L
    private var foregroundPackagesCache: Set<String> = emptySet()
    private val worker = Thread(::loop, "gedefense-package-egress-gate").apply { isDaemon = true }

    init {
        worker.start()
    }

    fun updateQuarantine(next: Set<String>) {
        packages.set(PackageEgressProtocol.sanitizePackages(next))
    }

    /**
     * Applies an already staged quarantine recommendation to the live egress deny set.
     *
     * Deliberately separate from [updateQuarantine]: the persisted policy snapshot may be restored
     * from authenticated storage, but an SBC-confirmed recommendation is only honoured when it
     * carries a proof with at least two corroborating families for exactly this package. Missing
     * proof, an entity mismatch, a closed responder or a full bounded set leave the gate untouched
     * and return false (fail-closed). Existing protocol tokens and verdicts are unchanged.
     */
    fun applyConfirmedQuarantine(packageName: String, corroboration: SbcCorroborationProof?): Boolean {
        if (closed.get() || packageName == appContext.packageName) return false
        while (true) {
            val current = packages.get()
            val next = PackageEgressQuarantinePolicy.confirmedQuarantine(current, packageName, corroboration) ?: return false
            if (next == current) return packageName in next
            if (packages.compareAndSet(current, next)) return true
        }
    }

    /** Overload for an already evaluated recommendation; the embedded proof is re-validated. */
    fun applyConfirmedQuarantine(packageName: String, recommendation: InstallGuardQuarantineRecommendation): Boolean {
        if (!recommendation.recommended) return false
        if (InstallPackageNames.normalize(packageName) != recommendation.packageName) return false
        return applyConfirmedQuarantine(packageName, recommendation.corroboration)
    }

    fun enabled(): Boolean = packages.get().isNotEmpty() ||
        AppRuntime.peek()?.firewallPolicy?.hasActiveEgressGatePolicies() == true

    private fun loop() {
        val input = FileInputStream(descriptor.fileDescriptor)
        val output = FileOutputStream(descriptor.fileDescriptor)
        val request = ByteArray(PackageEgressProtocol.REQUEST_BYTES)
        try {
            while (running.get()) {
                if (!readFully(input, request)) break
                val parsed = PackageEgressProtocol.parse(request)
                val verdict = if (parsed == null) PackageEgressProtocol.VERDICT_DENY else resolveVerdict(parsed)
                val requestId = parsed?.requestId ?: PackageEgressProtocol.requestIdOrZero(request)
                val response = PackageEgressProtocol.encodeResponse(requestId, verdict)
                try {
                    output.write(response)
                    output.flush()
                } catch (_: IOException) {
                    break
                }
            }
        } catch (_: IOException) {
            // Session teardown closes the descriptor to wake this blocking reader.
        } finally {
            running.set(false)
        }
    }

    private fun resolveVerdict(request: PackageEgressProtocol.Request): Byte {
        val quarantine = packages.get()
        val runtime = AppRuntime.peek()
        val smartRules = runtime?.firewallPolicy?.smartRulesSnapshot().orEmpty()
        if (quarantine.isEmpty() && smartRules.isEmpty()) return PackageEgressProtocol.VERDICT_ALLOW
        val ownerPackages = try {
            BoundedAndroidCall.call(OWNER_RESOLVE_TIMEOUT_MS) {
                val uid = connectivity.getConnectionOwnerUid(
                    request.protocol,
                    InetSocketAddress(request.source.toInetAddress(), request.sourcePort),
                    InetSocketAddress(request.destination.toInetAddress(), request.destinationPort),
                )
                if (uid < 0) return@call emptyList<String>()
                appContext.packageManager.getPackagesForUid(uid)
                    ?.asSequence()
                    ?.filter(PackageEgressProtocol::validPackageName)
                    ?.distinct()
                    ?.take(MAX_PACKAGES_PER_UID)
                    ?.toList()
                    .orEmpty()
            }
        } catch (_: RuntimeException) {
            emptyList()
        }
        if (ownerPackages.isEmpty()) return PackageEgressProtocol.VERDICT_DENY
        if (ownerPackages.any { it in quarantine }) return PackageEgressProtocol.VERDICT_DENY
        if (smartRules.isNotEmpty()) {
            for (pkg in ownerPackages) {
                when (smartRules[pkg] ?: AppEgressRule.ALLOW_ALL) {
                    AppEgressRule.ALLOW_ALL -> Unit
                    AppEgressRule.BLOCK_ALL -> return PackageEgressProtocol.VERDICT_DENY
                    AppEgressRule.LAN_ONLY -> {
                        if (request.destination.isPublic()) return PackageEgressProtocol.VERDICT_DENY
                    }
                    AppEgressRule.NO_BACKGROUND -> {
                        if (!isPackageInForeground(pkg)) return PackageEgressProtocol.VERDICT_DENY
                    }
                    AppEgressRule.NO_NEW_DOMAINS -> {
                        if (request.destination.isPublic() && !isAllowedByLearnedDomains(runtime, pkg, request)) {
                            return PackageEgressProtocol.VERDICT_DENY
                        }
                    }
                }
            }
        }
        return PackageEgressProtocol.VERDICT_ALLOW
    }

    private fun isPackageInForeground(packageName: String): Boolean {
        val now = SystemClock.elapsedRealtime()
        val foreground = synchronized(foregroundCacheLock) {
            if (now - foregroundCacheAtElapsed <= FOREGROUND_CACHE_TTL_MS) {
                foregroundPackagesCache
            } else {
                val refreshed = queryForegroundPackages()
                foregroundPackagesCache = refreshed
                foregroundCacheAtElapsed = now
                refreshed
            }
        }
        return packageName in foreground
    }

    private fun queryForegroundPackages(): Set<String> = try {
        val processes = activityManager?.runningAppProcesses.orEmpty()
        val out = LinkedHashSet<String>(16)
        for (proc in processes) {
            if (proc.importance <= ActivityManager.RunningAppProcessInfo.IMPORTANCE_VISIBLE) {
                proc.pkgList?.forEach { pkg ->
                    if (PackageEgressProtocol.validPackageName(pkg)) out += pkg
                }
            }
        }
        out
    } catch (_: RuntimeException) {
        emptySet()
    }

    private fun isAllowedByLearnedDomains(runtime: AppRuntime?, packageName: String, request: PackageEgressProtocol.Request): Boolean {
        val rt = runtime ?: return false
        val profile = try { rt.behavior.profile(packageName) } catch (_: RuntimeException) { null } ?: return false
        if (profile.knownDomains.isEmpty()) return false
        val country = try { rt.geoCountry.lookup(request.destination) } catch (_: RuntimeException) { null }
        if (country != null && profile.knownCountries.isNotEmpty() && country !in profile.knownCountries) {
            return false
        }
        val appTraffic = try {
            rt.fullFlowAnalytics.snapshot().apps.firstOrNull { it.owner == packageName }
        } catch (_: RuntimeException) { null }
        if (appTraffic != null && appTraffic.topDomains.any { it.domain !in profile.knownDomains }) {
            return false
        }
        return true
    }

    private fun readFully(input: FileInputStream, out: ByteArray): Boolean {
        var offset = 0
        while (offset < out.size && running.get()) {
            val read = input.read(out, offset, out.size - offset)
            if (read < 0) return false
            if (read == 0) continue
            offset += read
        }
        return offset == out.size
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        running.set(false)
        try { descriptor.close() } catch (error: IOException) { RuntimeFailureLog.nonCritical("package-egress-gate", error) }
        if (Thread.currentThread() !== worker) {
            try { worker.join(250L) } catch (_: InterruptedException) { Thread.currentThread().interrupt() }
        }
    }

    companion object {
        private const val OWNER_RESOLVE_TIMEOUT_MS = 250L
        private const val FOREGROUND_CACHE_TTL_MS = 2_000L
        private const val MAX_PACKAGES_PER_UID = 8
    }
}
