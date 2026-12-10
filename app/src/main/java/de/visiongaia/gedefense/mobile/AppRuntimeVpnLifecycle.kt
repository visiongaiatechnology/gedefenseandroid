package de.visiongaia.gedefense.mobile

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Protection bootstrap readiness latches consumed by the VPN service lifecycle. */

internal fun AppRuntime.securityBootstrapCompleteImpl(): Boolean = bootstrapComplete.count == 0L

internal fun AppRuntime.awaitSecurityBootstrapImpl(timeoutMillis: Long): Boolean {
    if (timeoutMillis <= 0L) return securityBootstrapComplete()
    return awaitLatch(bootstrapComplete, timeoutMillis)
}

internal fun AppRuntime.awaitVpnDisclosureBootstrapImpl(timeoutMillis: Long): Boolean = awaitLatch(vpnDisclosureBootstrap, timeoutMillis)

internal fun AppRuntime.awaitProtectionStoreBootstrapImpl(mode: ProtectionMode, timeoutMillis: Long): Boolean = when (mode) {
    ProtectionMode.LOCKDOWN -> awaitLatch(firewallPolicyBootstrap, timeoutMillis)
    ProtectionMode.SELECTIVE -> awaitLatch(portSentinelBootstrap, timeoutMillis)
    ProtectionMode.FULL_FLOW_BETA -> awaitLatch(nativeGaiaNetBootstrap, timeoutMillis)
}

internal fun AppRuntime.awaitWireGuardBootstrapImpl(timeoutMillis: Long): Boolean = awaitLatch(wireGuardBootstrap, timeoutMillis)

internal fun AppRuntime.awaitXdrTrustBootstrapImpl(timeoutMillis: Long): Boolean = awaitLatch(xdrTrustBootstrap, timeoutMillis)

internal fun AppRuntime.awaitBehaviorBootstrapImpl(timeoutMillis: Long): Boolean = awaitLatch(behaviorBootstrap, timeoutMillis)

internal fun AppRuntime.awaitMalwareAnalysisBootstrapImpl(timeoutMillis: Long): Boolean = awaitLatch(malwareAnalysisBootstrap, timeoutMillis)

internal fun AppRuntime.awaitLatchImpl(latch: CountDownLatch, timeoutMillis: Long): Boolean {
    if (latch.count == 0L) return true
    if (timeoutMillis <= 0L) return false
    return try {
        latch.await(timeoutMillis, TimeUnit.MILLISECONDS)
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
        false
    }
}
