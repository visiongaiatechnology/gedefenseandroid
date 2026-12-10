package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.EvidenceEvent

/** LAN discovery and Port Sentinel snapshots/mutations published to the UI. */

internal fun AppRuntime.startNetworkDiscoveryAsyncImpl(after: ((NetworkDiscoverySnapshot) -> Unit)? = null) {
    if (!networkDiscoveryRunning.compareAndSet(false, true)) {
        after?.let { callback -> try { callback(networkDiscoverySnapshot.get()) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
        return
    }
    networkDiscoveryCancel.set(false)
    val started = NetworkDiscoverySnapshot.idle().copy(state = "SCANNING", startedAtMillis = System.currentTimeMillis())
    networkDiscoverySnapshot.set(started)
    notifyStateChanged()
    if (!submitWorker("network-discovery") {
        val result = try {
            networkDiscoveryScanner.scan(
                cancelled = { networkDiscoveryCancel.get() },
                onProgress = { progress ->
                    val current = networkDiscoverySnapshot.get()
                    networkDiscoverySnapshot.set(current.copy(
                        state = "SCANNING",
                        scannedHosts = progress.scannedHosts,
                        totalHosts = progress.totalHosts,
                    ))
                    if (progress.scannedHosts == progress.totalHosts || progress.scannedHosts % 8 == 0) notifyStateChanged()
                },
            )
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            NetworkDiscoverySnapshot.idle().copy(state = "CANCELLED", completedAtMillis = System.currentTimeMillis())
        } catch (t: Exception) {
            NetworkDiscoverySnapshot.idle().copy(
                state = "FAILED",
                completedAtMillis = System.currentTimeMillis(),
                baselineIntegrityOk = networkDiscoveryStore.integrityOk(),
                baselineFailureReason = networkDiscoveryStore.integrityFailureReason(),
                errorReason = t.javaClass.simpleName.take(80),
            )
        }
        networkDiscoverySnapshot.set(result)
        if (result.state == "COMPLETE") {
            try { xdr.ingestNetworkDiscovery(result) } catch (error: Exception) { recordXdrFailure("network_discovery_ingest", error) }
            try {
                evidence.append(EvidenceEvent(
                    type = "NETWORK_DISCOVERY_COMPLETE",
                    severity = if (result.elevatedDevices > 0) "WARNING" else "INFO",
                    subject = "local-network",
                    detail = "transport=${result.transport};network=${result.networkId.take(16)};hosts=${result.scannedHosts};devices=${result.devices.size};new=${result.newDevices};elevated=${result.elevatedDevices};dns_sd=${result.dnsSdServices};baseline_ok=${result.baselineIntegrityOk}",
                ))
                refreshEvidenceHealth()
            } catch (error: Exception) { recordEvidenceFailure("network_discovery", error) }
        } else if (!result.baselineIntegrityOk) {
            try { xdr.recordNetworkDiscoveryIntegrityFailure(result.baselineFailureReason) } catch (error: Exception) { recordXdrFailure("network_discovery_integrity", error) }
        }
        networkDiscoveryRunning.set(false)
        networkDiscoveryCancel.set(false)
        after?.let { callback -> try { callback(result) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
        notifyStateChanged()
    }) {
        networkDiscoveryRunning.set(false)
        networkDiscoveryCancel.set(false)
        val failed = NetworkDiscoverySnapshot.idle().copy(
            state = "FAILED",
            completedAtMillis = System.currentTimeMillis(),
            errorReason = "runtime_worker_busy",
        )
        networkDiscoverySnapshot.set(failed)
        after?.let { callback -> try { callback(failed) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) } }
        notifyStateChanged()
    }
}

internal fun AppRuntime.cancelNetworkDiscoveryImpl() {
    if (networkDiscoveryRunning.get()) networkDiscoveryCancel.set(true)
}

internal fun AppRuntime.isNetworkDiscoveryRunningImpl(): Boolean = networkDiscoveryRunning.get()

internal fun AppRuntime.resetNetworkDiscoveryBaselineAsyncImpl(after: (Boolean) -> Unit) {
    if (!submitWorker("network-baseline-reset") {
        val ok = networkDiscoveryStore.reset()
        if (ok) {
            try { xdr.recordNetworkDiscoveryBaselineReset() } catch (error: Exception) { recordXdrFailure("network_discovery_reset", error) }
            networkDiscoverySnapshot.set(NetworkDiscoverySnapshot.idle())
            notifyStateChanged()
        }
        try { after(ok) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) }
    }) {
        try { after(false) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) }
    }
}

internal fun AppRuntime.portSentinelSnapshotImpl(): PortSentinelSnapshot = portSentinelStore.snapshot(portSentinelRuntime.get())

internal fun AppRuntime.onPortSentinelStateImpl(state: PortSentinelRuntimeState) {
    portSentinelRuntime.set(state)
    notifyStateChanged()
}

internal fun AppRuntime.onPortSentinelHitImpl(hit: PortSentinelHit) {
    submitWorker("port-sentinel-hit") {
        if (!portSentinelStore.recordHit(hit)) {
            if (!portSentinelStore.integrityOk()) {
                try { xdr.recordPortSentinelIntegrityFailure(portSentinelStore.integrityFailureReason()) } catch (error: Exception) { recordXdrFailure("port_sentinel_integrity", error) }
            }
            notifyStateChanged()
            return@submitWorker
        }
        try { xdr.recordPortSentinel(hit.copy(blockedSource = portSentinelStore.isBlocked(hit.sourceAddress))) } catch (error: Exception) { recordXdrFailure("port_sentinel_ingest", error) }
        notifyStateChanged()
    }
}

internal fun AppRuntime.setSentinelSourceBlockedAsyncImpl(address: String, blocked: Boolean, after: (Boolean) -> Unit) {
    if (!submitWorker("sentinel-blocklist") {
        val ok = portSentinelStore.setBlocked(address, blocked)
        if (ok) {
            try { xdr.recordSentinelBlocklistChange(address, blocked) } catch (error: Exception) { recordXdrFailure("port_sentinel_blocklist", error) }
            notifyStateChanged()
        }
        try { after(ok) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) }
    }) {
        try { after(false) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) }
    }
}

internal fun AppRuntime.resetSentinelHistoryAsyncImpl(after: (Boolean) -> Unit) {
    if (!submitWorker("sentinel-history-reset") {
        val ok = portSentinelStore.resetHistory()
        if (ok) notifyStateChanged()
        try { after(ok) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) }
    }) {
        try { after(false) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) }
    }
}

internal fun AppRuntime.resetSentinelStoreAsyncImpl(after: (Boolean) -> Unit) {
    if (!submitWorker("sentinel-store-reset") {
        val ok = portSentinelStore.resetAll()
        if (ok) {
            try { xdr.recordPortSentinelStoreReset() } catch (error: Exception) { recordXdrFailure("port_sentinel_reset", error) }
            notifyStateChanged()
        }
        try { after(ok) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) }
    }) {
        try { after(false) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("app-runtime", error) }
    }
}
