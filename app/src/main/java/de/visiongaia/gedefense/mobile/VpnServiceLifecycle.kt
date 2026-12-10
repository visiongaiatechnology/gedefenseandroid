package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.ThreatIndex
import java.util.concurrent.RejectedExecutionException

/** VPN start/stop lifecycle, control-lane submission and readiness rejection paths. */

internal fun GeDefenseVpnService.ensureRuntimeReadyImpl(): Boolean {
    if (runtimeReady.get()) return true
    val initialized = AppRuntime.awaitInitialized(this, GeDefenseVpnService.RUNTIME_INITIALIZATION_TIMEOUT_MS) ?: return false
    if (serviceDestroyed.get()) return false
    runtime = initialized
    owners = ConnectionOwnerResolver(this)
    registerPowerStateObserver()
    updateTransportPowerState(force = true)
    portSentinel = PortSentinel(
        this,
        isBlockedSource = { address -> runtime.portSentinelStore.isBlocked(address) },
        onHit = runtime::onPortSentinelHit,
        onState = runtime::onPortSentinelState,
    )
    registerPhysicalNetworkObserver()
    runtimeReady.set(true)
    return true
}

internal fun GeDefenseVpnService.handleReadyCommandImpl(action: String?, startId: Int): Int = try {
    recordPlatformVpnPolicy()
    when (action) {
        GeDefenseVpnService.ACTION_STOP -> {
            cancelPendingStart()
            stopProtection("OFF", "operator_stop")
            android.app.Service.START_NOT_STICKY
        }
        GeDefenseVpnService.ACTION_RESILIENCE_PROBE -> {
            runtime.notifyStateChanged()
            if (running.get() || startupPending.get()) android.app.Service.START_STICKY else android.app.Service.START_NOT_STICKY
        }
        GeDefenseVpnService.ACTION_RECOVERY_SELF_TEST -> {
            runRecoverySelfTest()
            if (running.get()) android.app.Service.START_STICKY else android.app.Service.START_NOT_STICKY
        }
        GeDefenseVpnService.ACTION_REFRESH -> {
            if (running.get()) refreshTunnel() else stopSelf(startId)
            if (running.get()) android.app.Service.START_STICKY else android.app.Service.START_NOT_STICKY
        }
        GeDefenseVpnService.ACTION_REEVALUATE -> {
            reevaluateEvidenceAsync(startId)
            if (running.get()) android.app.Service.START_STICKY else android.app.Service.START_NOT_STICKY
        }
        GeDefenseVpnService.ACTION_INTEGRITY_FAILURE -> {
            cancelPendingStart()
            stopProtection("DEGRADED_INTEGRITY", integrityFailureReason())
            android.app.Service.START_NOT_STICKY
        }
        else -> {
            if (!runtime.awaitVpnDisclosureBootstrap(GeDefenseVpnService.VPN_DISCLOSURE_BOOTSTRAP_TIMEOUT_MS)) {
                cancelPendingStart()
                runtime.state.setVpnActive(false)
                runtime.state.setVpnStatus("START_FAILED", "vpn_disclosure_bootstrap_timeout")
                runtime.notifyStateChanged()
                stopSelf(startId)
                android.app.Service.START_NOT_STICKY
            } else if (!runtime.vpnDisclosure.isAccepted()) {
                cancelPendingStart()
                runtime.state.setVpnActive(false)
                runtime.state.setVpnStatus("CONSENT_REQUIRED", "vpn_disclosure_not_accepted")
                runtime.notifyStateChanged()
                stopSelf(startId)
                android.app.Service.START_NOT_STICKY
            } else {
                // Android requires the foreground notification promptly, but all expensive
                // tunnel/policy/helper work is serialized off the app main thread.
                startForeground(GeDefenseVpnService.NOTIFICATION_ID, notification(getString(R.string.vpn_starting)))
                if (!running.get() && !startupPending.get()) beginProtectionStart()
                android.app.Service.START_STICKY
            }
        }
    }
} catch (t: RuntimeException) {
    val reason = "service_${t.javaClass.simpleName.ifBlank { "runtime_failure" }.lowercase()}"
    submitControl { failClosedFromStartup(reason) }
    android.app.Service.START_NOT_STICKY
}

internal fun GeDefenseVpnService.submitControlImpl(block: () -> Unit): Boolean {
    if (serviceDestroyed.get()) return false
    return control.execute {
        if (!serviceDestroyed.get()) block()
    }
}

internal fun GeDefenseVpnService.scheduleControlImpl(delayMillis: Long, block: () -> Unit): Boolean {
    if (serviceDestroyed.get()) return false
    return control.schedule(delayMillis.coerceAtLeast(0L)) {
        if (!serviceDestroyed.get()) block()
    }
}

internal fun GeDefenseVpnService.submitReaderImpl(block: () -> Unit): Boolean = try {
    reader.execute(block)
    true
} catch (_: RejectedExecutionException) {
    false
}

internal fun GeDefenseVpnService.beginProtectionStartImpl() {
    if (running.get() || !startupPending.compareAndSet(false, true)) return
    val generation = startupGeneration.incrementAndGet()
    if (!runtime.state.beginProtectionStartTransition(GeDefenseVpnService.PROTECTION_CONFIGURATION_FREEZE_TIMEOUT_MS)) {
        startupPending.set(false)
        failClosedFromStartup("protection_configuration_busy")
        return
    }
    runtime.notifyStateChanged()
    if (runtime.securityBootstrapComplete()) {
        startupPending.set(false)
        startProtection()
        return
    }
    if (!runtime.executeBackground("vpn-bootstrap-wait") {
        val ready = runtime.awaitSecurityBootstrap(GeDefenseVpnService.SECURITY_BOOTSTRAP_TIMEOUT_MS)
        submitControl {
            if (generation != startupGeneration.get() || !startupPending.compareAndSet(true, false) || running.get()) return@submitControl
            if (!ready) failClosedFromStartup("security_bootstrap_timeout") else startProtection()
        }
    }) {
        if (startupPending.compareAndSet(true, false)) {
            failClosedFromStartup("runtime_worker_busy")
        }
    }
}

internal fun GeDefenseVpnService.cancelPendingStartImpl() {
    startupGeneration.incrementAndGet()
    startupPending.set(false)
}

internal fun GeDefenseVpnService.startProtectionImpl() {
    invalidateRecovery(resetAttempts = true)
    if (!runtime.state.awaitDurableState(GeDefenseVpnService.MODE_STORE_BOOTSTRAP_TIMEOUT_MS)) {
        refuseStart("STATE_UNAVAILABLE", "runtime_state_persistence_unhealthy")
        return
    }
    val index = runtime.threatIndex.get()
    var mode = runtime.state.protectionMode()
    if (platformLockdownEnabled() && mode == ProtectionMode.SELECTIVE) {
        mode = ProtectionMode.FULL_FLOW_BETA
        runtime.state.setProtectionModeForVpnStart(mode)
        appendEvidence("vpn.policy", "info", "local", "android lockdown forced full-flow mode")
    }
    if (!runtime.awaitProtectionStoreBootstrap(mode, GeDefenseVpnService.MODE_STORE_BOOTSTRAP_TIMEOUT_MS)) {
        refuseStart("STORE_BOOTSTRAP_TIMEOUT", "protection_store_bootstrap_timeout")
        return
    }
    if (mode == ProtectionMode.FULL_FLOW_BETA && runtime.state.wireGuardEgressMode() != WireGuardEgressMode.DIRECT &&
        !runtime.awaitWireGuardBootstrap(GeDefenseVpnService.MODE_STORE_BOOTSTRAP_TIMEOUT_MS)) {
        refuseStart("STORE_BOOTSTRAP_TIMEOUT", "wireguard_profile_bootstrap_timeout")
        return
    }
    if (mode == ProtectionMode.LOCKDOWN && !runtime.firewallPolicy.integrityOk()) {
        refuseStart("POLICY_UNAVAILABLE", "firewall_policy_integrity_unhealthy")
        return
    }
    if (mode == ProtectionMode.SELECTIVE && !runtime.portSentinelStore.integrityOk()) {
        refuseStart("POLICY_UNAVAILABLE", "port_sentinel_integrity_unhealthy")
        return
    }
    val readiness = readinessFailure(index, mode)
    if (readiness != null) { refuseStart(readiness.first, readiness.second); return }

    flows.clear(); owners.clear(); runtime.metrics.reset(); runtime.fullFlowAnalytics.reset(); runtime.behavior.beginSession()
    running.set(true)
    val installed = when (mode) {
        ProtectionMode.FULL_FLOW_BETA -> installFullFlow(index)
        ProtectionMode.LOCKDOWN -> installLockdown()
        ProtectionMode.SELECTIVE -> installSelective(index)
    }
    if (!installed) {
        val reason = when (mode) {
            ProtectionMode.FULL_FLOW_BETA -> fullFlowStartFailure
            ProtectionMode.LOCKDOWN -> "lockdown_start_failed"
            ProtectionMode.SELECTIVE -> selectiveStartFailure
        }
        if (mode == ProtectionMode.FULL_FLOW_BETA && runtime.state.wireGuardEgressMode() != WireGuardEgressMode.DIRECT &&
            hasFullFlowContinuity()) {
            // The VPN/TUN is already fail-closed even though the WireGuard helper/underlay is
            // not usable yet. Keep the foreground service alive and recover in place rather
            // than tearing down the last routing anchor and exposing normal app routing.
            runtime.state.setVpnActive(true)
            handleFullFlowFailure(reason)
            return
        }
        running.set(false); runtime.fullFlowAnalytics.stop()
        refuseStart("ESTABLISH_FAILED", reason)
        return
    }

    runtime.state.setVpnActive(true)
    val activeStatus = when (mode) {
        ProtectionMode.FULL_FLOW_BETA -> "FULL_GUARDED"
        ProtectionMode.LOCKDOWN -> "LOCKDOWN_GUARDED"
        ProtectionMode.SELECTIVE -> "GUARDED"
    }
    runtime.state.setVpnStatus(activeStatus, null)
    // An update notice is acknowledged only after Threat Intelligence sync completed and
    // the requested protection transition reached a real guarded state.
    runtime.setup.completePendingUpdateAfterProtection()
    runtime.maybeAutoSyncThreatFeeds()
    armStrictInvariantWatchdog()
    if (mode == ProtectionMode.FULL_FLOW_BETA) {
        behaviorCheckpointGeneration.incrementAndGet()
        armBehaviorCheckpoint()
    }
    runtime.notifyStateChanged(); updateNotification()
    if (!appendEvidence(
            "vpn.state", "info", "local",
            when (mode) {
                ProtectionMode.FULL_FLOW_BETA -> "full-flow beta active threat-prefixes=${index.count} fullPolicy=${index.fullPolicySha256} native_api=2 process_isolated=true egress=${runtime.state.wireGuardEgressMode().name.lowercase()}"
                ProtectionMode.LOCKDOWN -> "default-deny lockdown active allowed_apps=${runtime.firewallPolicy.allowedPackages().size}"
                ProtectionMode.SELECTIVE -> "guarded selective-route protection active routes=${index.routePrefixes.size} candidates=${index.routeCandidateCount} policy=${index.routePolicySha256}"
            },
        )
    ) {
        degradeEvidenceAndStop(lastEvidenceWriteFailure.get())
    }
}

internal fun GeDefenseVpnService.readinessFailureImpl(index: ThreatIndex, mode: ProtectionMode): Pair<String, String>? {
    if (!runtime.evidenceHealth.ok) {
        val reason = runtime.evidenceHealth.reason?.trim()?.lowercase()
            ?.replace(Regex("[^a-z0-9_]+"), "_")?.trim('_')?.take(96)
            ?.ifBlank { null } ?: "evidence_integrity_unhealthy"
        return "DEGRADED_EVIDENCE" to reason
    }
    if (!runtime.integritySnapshot.get().ok) return "DEGRADED_INTEGRITY" to integrityFailureReason()
    if (mode == ProtectionMode.LOCKDOWN) return null
    if (index.count <= 0) return "NO_THREAT_INDEX" to "no_fresh_threat_intelligence"
    if (mode == ProtectionMode.FULL_FLOW_BETA) {
        if (!NativeGaiaNet.available) return "NETSTACK_UNAVAILABLE" to "native_gaianet_missing"
        val egress = runtime.state.wireGuardEgressMode()
        if (egress != WireGuardEgressMode.DIRECT) {
            val wireGuard = runtime.wireGuard.status()
            if (!wireGuard.initialized) return "WIREGUARD_UNAVAILABLE" to "wireguard_profile_initializing"
            if (!wireGuard.integrityOk) return "WIREGUARD_UNAVAILABLE" to (wireGuard.failureReason ?: "wireguard_profile_integrity_failed")
            if (!wireGuard.configured) return "WIREGUARD_UNAVAILABLE" to "wireguard_profile_missing"
            if (egress == WireGuardEgressMode.WIREGUARD_STRICT) {
                if (!platformLockdownEnabled()) return "KILL_SWITCH_REQUIRED" to "wireguard_strict_requires_android_lockdown"
            }
        }
        return null
    }
    if (index.routeOverflow) return "ROUTE_OVERFLOW" to "selective_route_policy_overflow"
    if (index.routePrefixes.size > GeDefenseVpnService.SELECTIVE_PLATFORM_ROUTE_BUDGET) {
        return "ROUTE_OVERFLOW" to "selective_platform_route_budget_exceeded"
    }
    if (index.routePrefixes.isEmpty()) return "NO_THREAT_ROUTES" to "no_fresh_high_confidence_routes"
    return null
}

internal fun GeDefenseVpnService.refuseStartImpl(status: String, reason: String) {
    runtime.state.setVpnActive(false); runtime.state.setVpnStatus(status, reason); runtime.notifyStateChanged()
    stopForeground(android.app.Service.STOP_FOREGROUND_REMOVE); stopSelf()
}

internal fun GeDefenseVpnService.integrityFailureReasonImpl(): String {
    val snapshot = runtime.integritySnapshot.get()
    return snapshot.issues.firstOrNull { it.severity == IntegritySeverity.CRITICAL }?.code
        ?: snapshot.issues.firstOrNull()?.code
        ?: if (snapshot.state == "PENDING") "integrity_scan_pending" else "application_integrity_unhealthy"
}

internal fun GeDefenseVpnService.failClosedFromStartupImpl(reason: String) {
    cancelPendingStart()
    running.set(false)
    try { closeTransports() } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
    try { runtime.metrics.setActiveFlows(0) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
    try { runtime.fullFlowAnalytics.stop() } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
    runtime.state.setVpnActive(false)
    runtime.state.setVpnStatus("START_FAILED", reason.take(160))
    appendEvidence("vpn.failure", "high", "local", "startup failure=$reason")
    runtime.notifyStateChanged()
    try { stopForeground(android.app.Service.STOP_FOREGROUND_REMOVE) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
    stopSelf()
}

internal fun GeDefenseVpnService.destroyCleanupImpl(commitBehavior: Boolean) {
    completeSelfTest(false)
    if (commitBehavior) commitBehaviorSession()
    closeTransports()
    runtime.fullFlowAnalytics.stop()
    try { connectivity.unregisterNetworkCallback(physicalNetworkCallback) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
    try { unregisterReceiver(powerStateReceiver) } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
    try { portSentinel.close() } catch (error: Exception) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
    try { runtime.portSentinelStore.flush() } catch (error: RuntimeException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
    runtime.state.setVpnActive(false)
    runtime.state.setTransportPowerConstrained(false)
    if (runtime.state.lastVpnStatus() in setOf("GUARDED", "FULL_GUARDED", "LOCKDOWN_GUARDED", "STARTING", "RECOVERING")) {
        runtime.state.setVpnStatus("OFF", null)
    }
}
