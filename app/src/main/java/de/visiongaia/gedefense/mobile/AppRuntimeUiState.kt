package de.visiongaia.gedefense.mobile

/** UI state fan-out: listener registry, titan/traffic/origin snapshots and change notification. */

internal fun AppRuntime.refreshTitanSnapshotAsyncImpl(after: ((TitanSnapshot) -> Unit)? = null) {
    val accepted = submitWorker("titan-refresh") {
        val snapshot = titan.refreshSnapshot()
        after?.let { callback -> try { callback(snapshot) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
        notifyStateChanged()
    }
    if (!accepted) after?.let { callback -> try { callback(titan.snapshot()) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
}

internal fun AppRuntime.refreshTrafficAsyncImpl(after: ((TrafficUsageSnapshot) -> Unit)? = null) {
    if (!trafficQueryRunning.compareAndSet(false, true)) {
        after?.let { callback -> try { callback(trafficSnapshot.get()) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
        return
    }
    if (!submitWorker("traffic-query") {
        val snapshot = try {
            trafficUsage.queryLast24Hours()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            TrafficUsageSnapshot.idle()
        } catch (error: Throwable) {
            RuntimeFailureLog.nonCritical("traffic-query", error)
            TrafficUsageSnapshot("FAILED", System.currentTimeMillis(), 0L, 0L, 0L, emptyList(), "FULL_FLOW_REQUIRED")
        }
        trafficSnapshot.set(snapshot)
        trafficQueryRunning.set(false)
        after?.let { callback -> try { callback(snapshot) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
        notifyStateChanged()
    }) {
        trafficQueryRunning.set(false)
        val failed = TrafficUsageSnapshot("FAILED", System.currentTimeMillis(), 0L, 0L, 0L, emptyList(), "WORKER_BUSY")
        trafficSnapshot.set(failed)
        after?.let { callback -> try { callback(failed) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
        notifyStateChanged()
    }
}

internal fun AppRuntime.refreshOriginLocationAsyncImpl(after: ((OriginLocationSnapshot) -> Unit)? = null) {
    if (!submitWorker("origin-refresh") {
        val snapshot = originLocator.refresh()
        notifyStateChanged()
        after?.let { callback -> try { callback(snapshot) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
    }) {
        after?.let { callback -> try { callback(originLocator.snapshot()) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
    }
}

internal fun AppRuntime.addStateListenerImpl(listener: () -> Unit) {
    if (listeners.add(listener) && listeners.size == 1) NativeGaiaNet.setTelemetryDetailed(true)
}

internal fun AppRuntime.removeStateListenerImpl(listener: () -> Unit) {
    if (listeners.remove(listener) && listeners.isEmpty()) NativeGaiaNet.setTelemetryDetailed(false)
}

internal fun AppRuntime.hasStateListenersImpl(): Boolean = listeners.isNotEmpty()

internal fun AppRuntime.notifyStateChangedImpl() {
    listeners.forEach { listener -> try { listener() } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
}
