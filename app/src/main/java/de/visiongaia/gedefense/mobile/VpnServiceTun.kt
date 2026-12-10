package de.visiongaia.gedefense.mobile

import android.net.VpnService
import android.os.ParcelFileDescriptor
import de.visiongaia.gedefense.mobile.core.PacketParser
import de.visiongaia.gedefense.mobile.core.PolicyEngine
import de.visiongaia.gedefense.mobile.core.ThreatIndex
import de.visiongaia.gedefense.mobile.core.ThreatVerdict
import java.io.FileInputStream
import java.io.IOException

/** TUN establishment, route installation, fail-closed anchors and packet read loops. */

internal fun GeDefenseVpnService.configureSelfBypassImpl(builder: VpnService.Builder): Boolean = try {
    // Native Go upstream sockets share GeDefense's UID and therefore bypass the VPN without a
    // privileged raw-socket path. This prevents recursive full-tunnel capture.
    builder.addDisallowedApplication(packageName); true
} catch (_: Exception) { false }

internal fun GeDefenseVpnService.configureLockdownBypassImpl(builder: VpnService.Builder): Boolean {
    if (!configureSelfBypass(builder)) return false
    runtime.firewallPolicy.pruneMissingPackages()
    for (allowedPackage in runtime.firewallPolicy.allowedPackages().sorted()) {
        if (allowedPackage == packageName) continue
        try {
            builder.addDisallowedApplication(allowedPackage)
        } catch (_: android.content.pm.PackageManager.NameNotFoundException) {
            // Stale package state is pruned at the next policy read; never fail open globally.
        } catch (_: Exception) {
            return false
        }
    }
    return true
}

internal fun GeDefenseVpnService.installLockdownImpl(): Boolean {
    tearDownFullFlow()
    val builder = baseBuilder(GeDefenseVpnService.FULL_FLOW_MTU)
    if (!configureLockdownBypass(builder)) return false
    try {
        builder.addRoute("0.0.0.0", 0)
        builder.addRoute("::", 0)
    } catch (_: IllegalArgumentException) { return false }
    val descriptor = try { builder.establish() } catch (_: Exception) { null } ?: return false
    val old = tunnel.getAndSet(descriptor)
    try { old?.close() } catch (error: IOException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
    if (!submitReader { readLockdownLoop(descriptor) }) {
        tunnel.compareAndSet(descriptor, null)
        try { descriptor.close() } catch (error: IOException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
        return false
    }
    return true
}

internal fun GeDefenseVpnService.installSelectiveImpl(index: ThreatIndex): Boolean {
    selectiveStartFailure = "selective_start_failed"
    if (index.routeOverflow) {
        selectiveStartFailure = "selective_route_policy_overflow"
        return false
    }
    if (index.routePrefixes.isEmpty()) {
        selectiveStartFailure = "selective_no_routes"
        return false
    }
    if (!runtime.portSentinelStore.integrityOk()) {
        selectiveStartFailure = "selective_sentinel_integrity_unhealthy"
        return false
    }
    val blockedLan = runtime.portSentinelStore.blockedSources().sorted()
    val exactRouteCount = index.routePrefixes.size + blockedLan.size
    if (exactRouteCount > GeDefenseVpnService.SELECTIVE_PLATFORM_ROUTE_BUDGET) {
        selectiveStartFailure = "selective_platform_route_budget_exceeded"
        return false
    }
    val builder = baseBuilder(GeDefenseVpnService.SELECTIVE_MTU)
    if (!configureSelfBypass(builder)) {
        selectiveStartFailure = "selective_self_bypass_failed"
        return false
    }
    var installedRoutes = 0
    for (address in blockedLan) {
        val prefix = de.visiongaia.gedefense.mobile.core.IpPrefix.parse(address) ?: run {
            selectiveStartFailure = "selective_blocked_source_invalid"
            return false
        }
        val hostPrefix = if (prefix.family == 4) 32 else 128
        try {
            builder.addRoute(prefix.toInetAddress(), hostPrefix)
            installedRoutes++
        } catch (_: IllegalArgumentException) {
            selectiveStartFailure = "selective_route_config_failed"
            return false
        }
    }
    for (prefix in index.routePrefixes) {
        try {
            builder.addRoute(prefix.toInetAddress(), prefix.prefixLength)
            installedRoutes++
        } catch (_: IllegalArgumentException) {
            selectiveStartFailure = "selective_route_config_failed"
            return false
        }
    }
    if (installedRoutes != exactRouteCount || installedRoutes == 0 || installedRoutes > GeDefenseVpnService.SELECTIVE_PLATFORM_ROUTE_BUDGET) {
        selectiveStartFailure = "selective_route_count_invariant_failed"
        return false
    }
    val descriptor = try {
        builder.establish()
    } catch (_: Exception) {
        null
    } ?: run {
        selectiveStartFailure = "selective_vpn_establish_failed"
        return false
    }
    val old = tunnel.getAndSet(descriptor)
    try { old?.close() } catch (error: IOException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
    if (!submitReader { readSelectiveLoop(descriptor, index) }) {
        tunnel.compareAndSet(descriptor, null)
        try { descriptor.close() } catch (error: IOException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
        selectiveStartFailure = "selective_reader_busy"
        return false
    }
    return true
}

internal fun GeDefenseVpnService.installFullFlowImpl(index: ThreatIndex): Boolean {
    fullFlowStartFailure = "full_flow_start_failed"
    val egressMode = runtime.state.wireGuardEgressMode()
    // Capture the network-event generation together with the selected underlay. If a newer
    // callback arrives while this potentially slow build is in flight, the completed session
    // remains tagged with the older generation and the newer handover is still allowed to run.
    val selectedUnderlayGeneration = handoverGeneration.get()
    val selectedUnderlay = if (egressMode == WireGuardEgressMode.DIRECT) null else preferredPhysicalNetwork()
    var profile: WireGuardProfile? = null
    var wireGuardConfig: ByteArray? = null
    fun clearWireGuardMaterial() {
        wireGuardConfig?.fill(0)
        wireGuardConfig = null
        profile?.destroySecrets()
        profile = null
    }
    val builder = if (egressMode == WireGuardEgressMode.DIRECT) {
        baseBuilder(GeDefenseVpnService.FULL_FLOW_MTU)
    } else {
        val underlay = selectedUnderlay ?: run {
            fullFlowStartFailure = "wireguard_underlay_unavailable"
            ensureWireGuardFailClosedAnchor("wireguard_underlay_unavailable")
            return false
        }
        profile = runtime.wireGuard.snapshot() ?: run {
            fullFlowStartFailure = "wireguard_profile_missing"
            return false
        }
        val current = profile ?: return false
        val endpoint = runtime.wireGuard.resolveEndpoint(current, underlay) ?: run {
            current.destroySecrets()
            fullFlowStartFailure = "wireguard_endpoint_resolution_failed"
            return false
        }
        wireGuardConfig = try { runtime.wireGuard.buildUapi(current, endpoint) } catch (_: RuntimeException) {
            current.destroySecrets()
            fullFlowStartFailure = "wireguard_config_build_failed"
            return false
        }
        try {
            baseBuilder(current.mtu, current.interfaceAddresses, underlay).also { configured ->
                current.dnsServers.forEach { configured.addDnsServer(it) }
            }
        } catch (_: Exception) {
            clearWireGuardMaterial()
            fullFlowStartFailure = "wireguard_interface_config_failed"
            return false
        }
    }
    if (egressMode == WireGuardEgressMode.DIRECT && !configureSelfBypass(builder)) {
        clearWireGuardMaterial()
        fullFlowStartFailure = "full_flow_self_bypass_failed"
        return false
    }
    try {
        builder.addRoute("0.0.0.0", 0)
        builder.addRoute("::", 0)
    } catch (_: IllegalArgumentException) {
        clearWireGuardMaterial()
        fullFlowStartFailure = "full_flow_route_config_failed"
        return false
    }
    val descriptor = try { builder.establish() } catch (_: Exception) { null } ?: run {
        clearWireGuardMaterial()
        fullFlowStartFailure = "full_flow_vpn_establish_failed"
        return false
    }

    // A replacement VPN interface is established BEFORE the previous helper/session anchor is
    // closed. This converts handover/recovery from "tear down, then hope rebuild is fast" into a
    // fail-closed swap. Any previous emergency anchor is likewise closed only after this new TUN
    // exists, so there is no intentional direct-routing window between generations.
    val previousAnchor = tunnel.getAndSet(null)
    try { previousAnchor?.close() } catch (error: IOException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
    tearDownFullFlow()

    val constrained = isTransportPowerConstrained()
    val session = try {
        NativeGaiaNet.start(
            context = this,
            tunnel = descriptor,
            index = index,
            privacyRegistry = runtime.privacyIntelligence.registry(),
            privacyProfile = runtime.state.privacyProfile(),
            cacheDir = cacheDir,
            powerConstrained = constrained,
            telemetryDetailed = runtime.hasStateListeners(),
            egressMode = egressMode,
            tunnelMtu = profile?.mtu ?: GeDefenseVpnService.FULL_FLOW_MTU,
            wireGuardConfig = wireGuardConfig,
            socketProtector = selectedUnderlay?.let { underlay ->
                { socket -> protectWireGuardSocket(socket, underlay) }
            },
            quarantinedPackages = runtime.firewallPolicy.quarantinedPackages(),
        )
    } finally {
        clearWireGuardMaterial()
    } ?: run {
        fullFlowStartFailure = "full_flow_${NativeGaiaNet.lastStartFailure ?: "gaianet_start_failed"}"
        if (egressMode != WireGuardEgressMode.DIRECT) {
            // NativeGaiaNet leaves the caller-owned TUN open on startup failure. Retain it as a
            // bounded fail-closed anchor while recovery retries the helper/underlay. No reader is
            // attached intentionally: kernel TUN backpressure drops/blocks traffic instead of
            // permitting a direct fallback.
            val replaced = tunnel.getAndSet(descriptor)
            try { replaced?.close() } catch (error: IOException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
        } else {
            try { descriptor.close() } catch (error: IOException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
        }
        return false
    }
    val sessionGeneration = fullFlowSessionGeneration.incrementAndGet()
    val telemetry = FullFlowTelemetryReader(
        context = this,
        runtime = runtime,
        descriptor = session.telemetryRead,
        onBlockObserved = { maybePulseNotification() },
        onFlowsChanged = { active -> maybePulseNotification(active) },
    ) { reason ->
        // Fatal telemetry delivery crosses reader -> main -> control threads. A callback from a
        // session that was replaced in between must never recycle its healthy successor. Check
        // the transport generation on both sides of the control-queue handoff.
        if (running.get() && sessionGeneration == fullFlowSessionGeneration.get()) {
            submitControl {
                if (running.get() && sessionGeneration == fullFlowSessionGeneration.get()) {
                    handleFullFlowFailure(reason)
                }
            }
        }
    }
    nativeSession = session; fullFlowReader = telemetry
    // Reconcile the listener state after the session is published. A listener added/removed
    // while NativeGaiaNet.start() was in flight cannot rely on the pre-start snapshot alone.
    try {
        session.setTelemetryDetailed(runtime.hasStateListeners())
    } catch (error: RuntimeException) {
        RuntimeFailureLog.nonCritical("full-flow-telemetry-detailed", error)
    }
    activeWireGuardUnderlay.set(selectedUnderlay)
    activeWireGuardUnderlayGeneration.set(
        if (egressMode == WireGuardEgressMode.DIRECT) -1L else selectedUnderlayGeneration,
    )
    lastPowerConstrained = constrained
    return true
}

internal fun GeDefenseVpnService.ensureWireGuardFailClosedAnchorImpl(reason: String): Boolean {
    if (tunnel.get() != null || nativeSession != null) return true
    val builder = try {
        baseBuilder(GeDefenseVpnService.FULL_FLOW_MTU).also {
            it.addRoute("0.0.0.0", 0)
            it.addRoute("::", 0)
        }
    } catch (_: Exception) {
        return false
    }
    val descriptor = try { builder.establish() } catch (_: Exception) { null } ?: return false
    val previous = tunnel.getAndSet(descriptor)
    try { previous?.close() } catch (error: IOException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
    appendEvidence("vpn.fail_closed", "warning", "local", "wireguard fail-closed anchor active reason=${reason.take(96)}")
    return true
}

internal fun GeDefenseVpnService.hasFullFlowContinuityImpl(): Boolean = tunnel.get() != null || nativeSession != null

internal fun GeDefenseVpnService.readLockdownLoopImpl(descriptor: ParcelFileDescriptor) {
    val input = FileInputStream(descriptor.fileDescriptor)
    val buffer = ByteArray(GeDefenseVpnService.MAX_PACKET_BYTES)
    var unexpectedFailure: String? = null
    try {
        while (running.get() && tunnel.get() === descriptor) {
            val read = input.read(buffer)
            if (read < 0) { if (running.get() && tunnel.get() === descriptor) unexpectedFailure = "tun_eof"; break }
            val packet = PacketParser.parse(buffer, read) ?: continue
            // Intentionally do not forward. Apps not excluded by the allowlist are fully denied.
            flows.observe(packet); runtime.metrics.setActiveFlows(flows.size())
            val owner = owners.resolve(packet) ?: "uid-unresolved"
            runtime.metrics.recordBlocked(packet, owner)
            if (dedupe.shouldEmit("lockdown|${packet.destination}|${packet.protocol}|$owner")) {
                if (!appendEvidence(
                        "firewall.block", "info", packet.destination.toString(),
                        "app=$owner protocol=${packet.protocol} dport=${packet.destinationPort ?: 0} mode=lockdown",
                    )
                ) {
                    requestEvidenceDegrade(lastEvidenceWriteFailure.get()); break
                }
                runtime.notifyStateChanged()
                maybePulseNotification(flows.size())
            }
        }
    } catch (_: IOException) {
        if (running.get() && tunnel.get() === descriptor) unexpectedFailure = "tun_io_failure"
    } catch (_: RuntimeException) {
        if (running.get() && tunnel.get() === descriptor) unexpectedFailure = "tun_runtime_failure"
    } finally { try { input.close() } catch (error: IOException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) } }

    if (unexpectedFailure != null && running.get() && tunnel.compareAndSet(descriptor, null)) {
        try { descriptor.close() } catch (error: IOException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
        val failure = unexpectedFailure
        submitControl { handleTunFailure("TUN_FAILED", failure) }
    }
}

internal fun GeDefenseVpnService.readSelectiveLoopImpl(descriptor: ParcelFileDescriptor, policyIndex: ThreatIndex) {
    val input = FileInputStream(descriptor.fileDescriptor)
    val buffer = ByteArray(GeDefenseVpnService.MAX_PACKET_BYTES)
    val policy = PolicyEngine(policyIndex)
    var unexpectedFailure: String? = null
    try {
        while (running.get() && tunnel.get() === descriptor) {
            val read = input.read(buffer)
            if (read < 0) { if (running.get() && tunnel.get() === descriptor) unexpectedFailure = "tun_eof"; break }
            val packet = PacketParser.parse(buffer, read) ?: continue
            // Private /32 routes are installed only for the authenticated Sentinel denylist.
            // Other local kernel-control traffic is ignored and never treated as public threat intelligence.
            if (!packet.destination.isPublic()) {
                val destination = packet.destination.toString()
                if (runtime.portSentinelStore.isBlocked(destination)) {
                    flows.observe(packet); runtime.metrics.setActiveFlows(flows.size())
                    val owner = owners.resolve(packet) ?: "uid-unresolved"
                    runtime.metrics.recordBlocked(packet, owner)
                    if (dedupe.shouldEmit("sentinel-deny|$destination|${packet.protocol}|$owner")) {
                        if (!appendEvidence("sentinel.block", "high", destination, "app=$owner protocol=${packet.protocol} dport=${packet.destinationPort ?: 0} mode=selective")) {
                            requestEvidenceDegrade(lastEvidenceWriteFailure.get()); break
                        }
                        runtime.notifyStateChanged()
                        maybePulseNotification(flows.size())
                    }
                }
                continue
            }
            flows.observe(packet); runtime.metrics.setActiveFlows(flows.size())
            val decision = policy.evaluate(packet.destination)
            if (decision.verdict != ThreatVerdict.BLOCK) { unexpectedFailure = "policy_invariant_failure"; break }
            val owner = owners.resolve(packet) ?: "uid-unresolved"
            runtime.metrics.recordBlocked(packet, owner)
            val feeds = decision.blockingFeeds.joinToString(",") { it.id }
            if (dedupe.shouldEmit("${packet.destination}|${packet.protocol}|$owner")) {
                if (!appendEvidence("threat.block", "high", packet.destination.toString(), "app=$owner protocol=${packet.protocol} dport=${packet.destinationPort ?: 0} feeds=$feeds mode=selective")) {
                    requestEvidenceDegrade(lastEvidenceWriteFailure.get()); break
                }
                try { runtime.xdr.recordThreatBlock(owner, packet.destination.toString(), packet.protocol, packet.destinationPort ?: 0) } catch (error: Throwable) { runtime.recordXdrFailure("threat_block", error) }
                runtime.notifyStateChanged()
                maybePulseNotification(flows.size())
            }
        }
    } catch (_: IOException) {
        if (running.get() && tunnel.get() === descriptor) unexpectedFailure = "tun_io_failure"
    } catch (_: RuntimeException) {
        if (running.get() && tunnel.get() === descriptor) unexpectedFailure = "tun_runtime_failure"
    } finally { try { input.close() } catch (error: IOException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) } }

    if (unexpectedFailure != null && running.get() && tunnel.compareAndSet(descriptor, null)) {
        try { descriptor.close() } catch (error: IOException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
        val failure = unexpectedFailure
        val status = if (failure == "policy_invariant_failure") "POLICY_INVARIANT_FAILED" else "TUN_FAILED"
        submitControl { handleTunFailure(status, failure) }
    }
}

internal fun GeDefenseVpnService.closeTransportsImpl() {
    try { tunnel.getAndSet(null)?.close() } catch (error: IOException) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
    tearDownFullFlow()
}

internal fun GeDefenseVpnService.tearDownFullFlowImpl() {
    // Invalidate any fatal callback already posted by the old telemetry reader before closing
    // its descriptors. This is independent from handover/recovery generations because it owns
    // one concrete helper/TUN transport instance.
    fullFlowSessionGeneration.incrementAndGet()
    activeWireGuardUnderlay.set(null)
    activeWireGuardUnderlayGeneration.set(-1L)
    val telemetry = fullFlowReader; fullFlowReader = null
    try { telemetry?.close() } catch (error: Throwable) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
    val session = nativeSession; nativeSession = null
    try { session?.close() } catch (error: Throwable) { RuntimeFailureLog.nonCritical("ge-defense-vpn-service", error) }
    NativeGaiaNet.stop()
}
