package de.visiongaia.gedefense.mobile

import android.os.SystemClock
import de.visiongaia.gedefense.mobile.core.EvidenceEvent

/** Bounded Full-Flow recovery, strict kill-switch watchdog, stop paths and evidence writes. */

internal fun GeDefenseVpnService.runRecoverySelfTestImpl() {
    if (!running.get() || !platformLockdownEnabled() || runtime.state.protectionMode() != ProtectionMode.FULL_FLOW_BETA || recoveryPending.get()) {
        appendEvidence("vpn.resilience_test", "warning", "local", "self-test rejected status=${runtime.state.lastVpnStatus()}")
        return
    }
    val session = nativeSession ?: run {
        handleFullFlowFailure("self_test_missing_session")
        return
    }
    if (!selfTestPending.compareAndSet(false, true)) return
    selfTestStartedElapsed.set(SystemClock.elapsedRealtime())
    runtime.state.recordResilienceSelfTestStarted()
    runtime.notifyStateChanged()
    appendEvidence("vpn.resilience_test", "info", "local", "controlled GaiaNet transport recycle requested")
    // Kill only the helper process. The Session-owned TUN liveness anchor intentionally remains
    // open; the telemetry reader observes the resulting EOF and therefore exercises the exact
    // production recovery path without weakening routing while the self-test is in flight.
    if (!session.terminateHelperForRecoveryTest()) {
        completeSelfTest(false)
        handleFullFlowFailure("self_test_helper_termination_failed")
    }
}

internal fun GeDefenseVpnService.handleFullFlowFailureImpl(reason: String) {
    if (!running.get() || runtime.state.protectionMode() != ProtectionMode.FULL_FLOW_BETA) return
    if (!recoveryPending.compareAndSet(false, true)) return
    handoverGeneration.incrementAndGet()
    val generation = recoveryGeneration.get()

    val egressMode = runtime.state.wireGuardEgressMode()
    if (egressMode == WireGuardEgressMode.WIREGUARD_STRICT && !platformLockdownEnabled()) {
        recoveryPending.set(false)
        completeSelfTest(false)
        ensureWireGuardFailClosedAnchor("wireguard_strict_android_lockdown_lost")
        runtime.state.setVpnStatus("RECOVERING", "wireguard_strict_android_lockdown_lost")
        runtime.notifyStateChanged()
        updateNotification()
        appendEvidence("vpn.kill_switch", "high", "local", "strict WireGuard waiting for Android lockdown restoration")
        armStrictInvariantWatchdog()
        return
    }
    if (egressMode != WireGuardEgressMode.DIRECT && preferredPhysicalNetwork() == null) {
        recoveryPending.set(false)
        completeSelfTest(false)
        ensureWireGuardFailClosedAnchor("wireguard_underlay_unavailable")
        runtime.state.setVpnStatus("RECOVERING", "wireguard_underlay_unavailable")
        runtime.notifyStateChanged()
        updateNotification()
        appendEvidence("vpn.recovery", "warning", "local", "wireguard recovery paused until physical underlay returns")
        return
    }

    val attempt = recoveryAttempts.incrementAndGet()
    if (attempt > GeDefenseVpnService.MAX_FULL_FLOW_RECOVERY_ATTEMPTS) {
        recoveryPending.set(false)
        completeSelfTest(false)
        appendEvidence("vpn.recovery", "high", "local", "full-flow recovery exhausted reason=${reason.take(96)}")
        stopProtection("FULL_FLOW_FAILED", reason.take(160))
        return
    }
    runtime.state.setVpnStatus("RECOVERING", reason.take(160))
    runtime.notifyStateChanged()
    appendEvidence("vpn.recovery", "warning", "local", "full-flow recovery attempt=$attempt reason=${reason.take(96)}")
    val delay = GeDefenseVpnService.FULL_FLOW_RECOVERY_DELAYS_MS[(attempt - 1).coerceIn(0, GeDefenseVpnService.FULL_FLOW_RECOVERY_DELAYS_MS.lastIndex)]
    val scheduled = scheduleControl(delay) {
        if (generation != recoveryGeneration.get() || !running.get() || runtime.state.protectionMode() != ProtectionMode.FULL_FLOW_BETA) {
            recoveryPending.set(false)
            return@scheduleControl
        }
        recoveryPending.set(false)
        val index = runtime.threatIndex.get()
        val readiness = readinessFailure(index, ProtectionMode.FULL_FLOW_BETA)
        if (readiness != null) {
            if (!retainStrictFailClosedOnLockdownLoss(readiness.second)) {
                stopProtection(readiness.first, readiness.second)
            }
            return@scheduleControl
        }
        if (installFullFlow(index)) {
            invalidateRecovery(resetAttempts = true)
            runtime.state.recordVpnRecovery("full_flow:$attempt")
            runtime.state.setVpnStatus("FULL_GUARDED", null)
            armStrictInvariantWatchdog()
            completeSelfTest(true)
            updateNotification()
            runtime.notifyStateChanged()
            appendEvidence("vpn.recovery", "info", "local", "full-flow transport recovered attempt=$attempt")
        } else {
            handleFullFlowFailure("recovery_establish_failed")
        }
    }
    if (!scheduled) {
        recoveryPending.set(false)
        completeSelfTest(false)
        appendEvidence("vpn.recovery", "high", "local", "full-flow recovery scheduler saturated")
        if (egressMode == WireGuardEgressMode.WIREGUARD_STRICT) {
            ensureWireGuardFailClosedAnchor("recovery_scheduler_busy")
            runtime.state.setVpnStatus("RECOVERING", "recovery_scheduler_busy")
            runtime.notifyStateChanged()
            updateNotification()
            armStrictInvariantWatchdog()
        } else {
            stopProtection("FULL_FLOW_FAILED", "recovery_scheduler_busy")
        }
    }
}

internal fun GeDefenseVpnService.completeSelfTestImpl(success: Boolean) {
    if (!selfTestPending.compareAndSet(true, false)) return
    val started = selfTestStartedElapsed.getAndSet(0L)
    val duration = if (started > 0L) (SystemClock.elapsedRealtime() - started).coerceAtLeast(0L) else 0L
    runtime.state.recordResilienceSelfTestResult(success, duration)
}

internal fun GeDefenseVpnService.invalidateRecoveryImpl(resetAttempts: Boolean) {
    recoveryGeneration.incrementAndGet()
    recoveryPending.set(false)
    if (resetAttempts) recoveryAttempts.set(0)
}

internal fun GeDefenseVpnService.armStrictInvariantWatchdogImpl() {
    if (!running.get() || runtime.state.protectionMode() != ProtectionMode.FULL_FLOW_BETA ||
        runtime.state.wireGuardEgressMode() != WireGuardEgressMode.WIREGUARD_STRICT) return
    if (!strictWatchdogScheduled.compareAndSet(false, true)) return
    scheduleStrictInvariantCheck(strictInvariantGeneration.get())
}

internal fun GeDefenseVpnService.scheduleStrictInvariantCheckImpl(generation: Long) {
    if (!scheduleControl(GeDefenseVpnService.STRICT_KILL_SWITCH_WATCHDOG_MS) {
        if (generation != strictInvariantGeneration.get()) return@scheduleControl
        strictWatchdogScheduled.set(false)
        if (!running.get() ||
            runtime.state.protectionMode() != ProtectionMode.FULL_FLOW_BETA ||
            runtime.state.wireGuardEgressMode() != WireGuardEgressMode.WIREGUARD_STRICT) return@scheduleControl

        if (!platformLockdownEnabled()) {
            val firstObservation = runtime.state.lastVpnReason() != "wireguard_strict_android_lockdown_lost"
            runtime.state.setVpnStatus("RECOVERING", "wireguard_strict_android_lockdown_lost")
            runtime.notifyStateChanged()
            updateNotification()
            if (firstObservation) {
                appendEvidence("vpn.kill_switch", "high", "local", "Android lockdown disabled while strict WireGuard is active; retaining VPN anchor")
            }
        } else {
            when (runtime.state.lastVpnReason()) {
                "wireguard_strict_android_lockdown_lost" -> {
                    val sessionAlive = nativeSession?.isProcessAlive() == true
                    if (sessionAlive) {
                        runtime.state.setVpnStatus("FULL_GUARDED", null)
                        runtime.notifyStateChanged()
                        updateNotification()
                        appendEvidence("vpn.kill_switch", "info", "local", "Android lockdown restored; strict WireGuard invariant healthy")
                    } else {
                        refreshTunnel()
                        return@scheduleControl
                    }
                }
                "recovery_scheduler_busy" -> {
                    // The bounded control queue has drained enough for this watchdog to execute.
                    // Retry the retained fail-closed transport rather than waiting indefinitely.
                    refreshTunnel()
                    return@scheduleControl
                }
                "wireguard_underlay_unavailable" -> {
                    if (preferredPhysicalNetwork() != null) {
                        refreshTunnel()
                        return@scheduleControl
                    }
                }
            }
        }
        armStrictInvariantWatchdog()
    }) {
        if (generation != strictInvariantGeneration.get()) return
        strictWatchdogScheduled.set(false)
        if (serviceDestroyed.get() || !running.get() ||
            runtime.state.protectionMode() != ProtectionMode.FULL_FLOW_BETA ||
            runtime.state.wireGuardEgressMode() != WireGuardEgressMode.WIREGUARD_STRICT) return
        completeSelfTest(false)
        appendEvidence("vpn.kill_switch", "high", "local", "strict invariant watchdog could not be scheduled")
        if (platformLockdownEnabled()) {
            // With Android lockdown still active, hand fail-closed ownership back to the OS. A
            // wedged internal scheduler must never leave a Strict session falsely reported healthy.
            stopProtection("FULL_FLOW_FAILED", "strict_watchdog_scheduler_busy")
        } else {
            // If lockdown disappeared at the same time, closing our last TUN would be the unsafe
            // action. Keep the anchor and surface the already-known kill-switch loss instead.
            ensureWireGuardFailClosedAnchor("wireguard_strict_android_lockdown_lost")
            runtime.state.setVpnStatus("RECOVERING", "wireguard_strict_android_lockdown_lost")
            runtime.notifyStateChanged()
            updateNotification()
        }
    }
}

internal fun GeDefenseVpnService.retainStrictFailClosedOnLockdownLossImpl(reason: String): Boolean {
    if (!running.get() || runtime.state.protectionMode() != ProtectionMode.FULL_FLOW_BETA ||
        runtime.state.wireGuardEgressMode() != WireGuardEgressMode.WIREGUARD_STRICT ||
        reason != "wireguard_strict_requires_android_lockdown" || !hasFullFlowContinuity()) return false
    recoveryPending.set(false)
    runtime.state.setVpnStatus("RECOVERING", "wireguard_strict_android_lockdown_lost")
    runtime.notifyStateChanged()
    updateNotification()
    appendEvidence("vpn.kill_switch", "high", "local", "strict WireGuard remains fail-closed while Android lockdown is unavailable")
    armStrictInvariantWatchdog()
    return true
}

internal fun GeDefenseVpnService.refreshTunnelImpl() {
    val index = runtime.threatIndex.get(); val mode = runtime.state.protectionMode()
    if (mode == ProtectionMode.FULL_FLOW_BETA) invalidateRecovery(resetAttempts = true)
    readinessFailure(index, mode)?.let {
        if (mode == ProtectionMode.FULL_FLOW_BETA && retainStrictFailClosedOnLockdownLoss(it.second)) return
        stopProtection(it.first, it.second)
        return
    }
    val ok = when (mode) {
        ProtectionMode.FULL_FLOW_BETA -> installFullFlow(index)
        ProtectionMode.LOCKDOWN -> installLockdown()
        ProtectionMode.SELECTIVE -> installSelective(index)
    }
    if (!ok) {
        if (mode == ProtectionMode.FULL_FLOW_BETA && hasFullFlowContinuity()) {
            handleFullFlowFailure("refresh_${fullFlowStartFailure.take(120)}")
        } else {
            stopProtection("ESTABLISH_FAILED", "policy_refresh_failed")
        }
        return
    }
    val activeStatus = when (mode) {
        ProtectionMode.FULL_FLOW_BETA -> "FULL_GUARDED"
        ProtectionMode.LOCKDOWN -> "LOCKDOWN_GUARDED"
        ProtectionMode.SELECTIVE -> "GUARDED"
    }
    runtime.state.setVpnStatus(activeStatus, null)
    armStrictInvariantWatchdog()
    updateNotification(); runtime.notifyStateChanged()
    val fingerprint = when (mode) {
        ProtectionMode.FULL_FLOW_BETA -> index.fullPolicySha256
        ProtectionMode.LOCKDOWN -> "allowlist:${runtime.firewallPolicy.allowedPackages().size}"
        ProtectionMode.SELECTIVE -> index.routePolicySha256
    }
    if (!appendEvidence("vpn.routes", "info", "local", "policy refreshed mode=${mode.name} routes=${index.routePrefixes.size} prefixes=${index.count} policy=$fingerprint")) {
        degradeEvidenceAndStop(lastEvidenceWriteFailure.get())
    }
}

internal fun GeDefenseVpnService.reevaluateEvidenceAsyncImpl(startId: Int) {
    runtime.verifyEvidenceAsync { health ->
        submitControl {
            if (!health.ok && running.get()) degradeEvidenceAndStop("evidence_integrity_unhealthy")
            else if (running.get()) {
                // A read-only verify must not rewrite a RECOVERING/STARTING transport state or
                // clear its failure reason. The transport state machine owns that transition.
                updateNotification(); runtime.notifyStateChanged()
            } else {
                runtime.state.setVpnActive(false)
                val recoverable = health.ok && runtime.state.evidenceWriteHealthy()
                val reason = when {
                    recoverable -> null
                    health.ok -> "evidence_write_unhealthy"
                    else -> "evidence_integrity_unhealthy"
                }
                runtime.state.setVpnStatus(if (recoverable) "OFF" else "DEGRADED_EVIDENCE", reason)
                runtime.notifyStateChanged()
                stopSelf(startId)
            }
        }
    }
}

internal fun GeDefenseVpnService.requestEvidenceDegradeImpl(reason: String) {
    submitControl {
        if (running.get()) degradeEvidenceAndStop(reason)
    }
}

internal fun GeDefenseVpnService.handleTunFailureImpl(status: String, reason: String) {
    if (!running.get()) return
    appendEvidence("vpn.failure", "high", "local", reason)
    stopProtection(status, reason)
}

internal fun GeDefenseVpnService.degradeEvidenceAndStopImpl(reason: String) {
    cancelPendingStart()
    completeSelfTest(false)
    invalidateBehaviorCheckpoint()
    invalidateRecovery(resetAttempts = true)
    handoverGeneration.incrementAndGet()
    strictInvariantGeneration.incrementAndGet()
    strictWatchdogScheduled.set(false)
    commitBehaviorSession()
    running.set(false); closeTransports(); runtime.metrics.setActiveFlows(0); runtime.fullFlowAnalytics.stop()
    runtime.state.setVpnActive(false); runtime.state.setVpnStatus("DEGRADED_EVIDENCE", reason)
    if (!runtime.state.awaitDurableState(GeDefenseVpnService.EVIDENCE_DEGRADE_DURABILITY_TIMEOUT_MS)) {
        RuntimeFailureLog.nonCritical(
            "evidence-degrade-durability",
            IllegalStateException("degraded_state_not_durable"),
        )
    }
    runtime.verifyEvidenceAsync(); runtime.notifyStateChanged(); stopForeground(android.app.Service.STOP_FOREGROUND_REMOVE); stopSelf()
}

internal fun GeDefenseVpnService.stopProtectionImpl(finalStatus: String, reason: String) {
    cancelPendingStart()
    completeSelfTest(false)
    invalidateBehaviorCheckpoint()
    invalidateRecovery(resetAttempts = true)
    handoverGeneration.incrementAndGet()
    strictInvariantGeneration.incrementAndGet()
    strictWatchdogScheduled.set(false)
    if (running.getAndSet(false)) appendEvidence("vpn.state", "info", "local", "stopped reason=$reason")
    commitBehaviorSession()
    closeTransports(); runtime.metrics.setActiveFlows(0); runtime.fullFlowAnalytics.stop()
    runtime.state.setVpnActive(false); runtime.state.setVpnStatus(finalStatus, if (finalStatus == "OFF") null else reason)
    runtime.notifyStateChanged(); stopForeground(android.app.Service.STOP_FOREGROUND_REMOVE); stopSelf()
}

internal fun GeDefenseVpnService.appendEvidenceImpl(type: String, severity: String, subject: String, detail: String): Boolean = try {
    runtime.evidence.append(EvidenceEvent(type, severity, subject, detail))
    runtime.noteEvidenceWriteSuccess()
    lastEvidenceWriteFailure.set("evidence_write_failure")
    true
} catch (error: Throwable) {
    val code = EvidenceWriteFailureClassifier.code(error)
    try {
        runtime.state.setEvidenceWriteHealthy(false)
        runtime.state.recordEvidencePersistenceFailure(code)
        // Publish the current capacity/health flag after every denied append. A capacity stop
        // must not stay hidden behind a pre-rollover "ok=true, capacity=false" snapshot.
        runtime.refreshEvidenceHealth()
    } catch (stateError: Throwable) {
        RuntimeFailureLog.nonCritical("evidence-write-health-refresh", stateError)
    }
    lastEvidenceWriteFailure.set(code)
    false
}
