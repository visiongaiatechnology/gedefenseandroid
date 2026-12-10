package de.visiongaia.gedefense.mobile

/** LAN discovery and Port Sentinel ingest: device behaviour, exposures and trust recovery. */

internal fun XdrEngine.ingestNetworkDiscoveryImpl(snapshot: NetworkDiscoverySnapshot) {
    if (!snapshot.baselineIntegrityOk || !networkDiscoveryStore.integrityOk()) {
        recordNetworkDiscoveryIntegrityFailure(snapshot.baselineFailureReason ?: networkDiscoveryStore.integrityFailureReason())
        return
    }
    snapshot.networkBehaviorSignals.sorted().forEach { signal ->
        val severity = if (signal == "risk_surge") XdrSeverity.HIGH else XdrSeverity.MEDIUM
        val points = if (signal == "risk_surge") 38 else 24
        val title = if (signal == "risk_surge") "Local-network risk surge observed" else "Local-network device surge observed"
        emit(
            category = XdrCategory.NETWORK,
            severity = severity,
            source = "lan-behavior",
            subject = snapshot.localAddress,
            title = title,
            detail = "signal=$signal; devices=${snapshot.devices.size}; historical_devices=${snapshot.historicalDeviceCount}; elevated=${snapshot.elevatedDevices}; historical_elevated=${snapshot.historicalElevatedCount}; observations=${snapshot.networkBaselineObservations}",
            riskPoints = points,
            incidentKey = "lan:${snapshot.networkId}",
            dedupeKey = "lan-behavior:${snapshot.networkId}:$signal:${snapshot.devices.size}:${snapshot.elevatedDevices}",
            dedupeMs = 12L * 60L * 60L * 1000L,
        )
    }
    snapshot.devices.asSequence().take(512).forEach { device ->
        device.behaviorSignals.sorted().forEach { signal ->
            val severity = when (signal) {
                "exposure_risk_spike" -> XdrSeverity.HIGH
                "service_burst", "return_with_surface_drift" -> XdrSeverity.MEDIUM
                else -> XdrSeverity.LOW
            }
            val points = when (severity) {
                XdrSeverity.HIGH -> 40
                XdrSeverity.MEDIUM -> 24
                XdrSeverity.CRITICAL -> 60
                XdrSeverity.LOW, XdrSeverity.INFO -> 8
            }
            val title = when (signal) {
                "exposure_risk_spike" -> "Local device exposure risk spiked"
                "service_burst" -> "Local device service burst observed"
                "return_with_surface_drift" -> "Returning device changed its exposed surface"
                else -> "Local device behavior changed"
            }
            emit(
                category = XdrCategory.NETWORK,
                severity = severity,
                source = "lan-behavior",
                subject = device.ipAddress,
                title = title,
                detail = "signal=$signal; role=${device.role}; risk=${device.riskScore}; historical_risk=${device.historicalRiskScore}; observations=${device.baselineObservations}; host=${device.hostname ?: "unavailable"}",
                riskPoints = points,
                incidentKey = "lan:${snapshot.networkId}:${device.stableId}",
                dedupeKey = "lan-device-behavior:${snapshot.networkId}:${device.stableId}:$signal:${device.riskScore}",
                dedupeMs = 12L * 60L * 60L * 1000L,
            )
        }
        if (device.newToBaseline) {
            emit(
                category = XdrCategory.NETWORK, severity = XdrSeverity.LOW, source = "lan-discovery",
                subject = device.ipAddress, title = "New device observed on local network",
                detail = "role=${device.role}; identity=${device.identitySource}; host=${device.hostname ?: "unavailable"}; mac=${device.macAddress ?: "unavailable"}; active=${device.openServices.joinToString(",") { "${it.name}:${it.port}" }.take(300)}; advertised=${device.advertisedServices.joinToString(",") { it.serviceType }.take(300)}",
                riskPoints = 10, incidentKey = "lan:${snapshot.networkId}:${device.stableId}",
                dedupeKey = "lan-new:${snapshot.networkId}:${device.stableId}", dedupeMs = 24L * 60L * 60L * 1000L,
            )
        }
        if (device.changedBaselineAttributes.isNotEmpty()) {
            emit(
                category = XdrCategory.NETWORK, severity = XdrSeverity.MEDIUM, source = "lan-baseline",
                subject = device.ipAddress, title = "Local device identity drift observed",
                detail = "changed=${device.changedBaselineAttributes.sorted().joinToString(",")}; identity=${device.identitySource}; host=${device.hostname ?: "unavailable"}; role=${device.role}",
                riskPoints = 18, incidentKey = "lan:${snapshot.networkId}:${device.stableId}",
                dedupeKey = "lan-identity:${snapshot.networkId}:${device.stableId}:${device.changedBaselineAttributes.sorted().joinToString("-")}",
                dedupeMs = 24L * 60L * 60L * 1000L,
            )
        }
        val portsToReport = linkedSetOf<Int>().apply {
            addAll(device.newlyExposedPorts)
            device.openServices.asSequence().map { it.port }.filter { it in HIGH_RISK_LAN_PORTS }.forEach(::add)
        }
        portsToReport.sorted().forEach { port ->
            val severity = when (port) {
                5555 -> XdrSeverity.CRITICAL
                23, 3389, 5900 -> XdrSeverity.HIGH
                21, 139, 445 -> XdrSeverity.MEDIUM
                else -> XdrSeverity.LOW
            }
            val points = when (severity) {
                XdrSeverity.CRITICAL -> 74
                XdrSeverity.HIGH -> 46
                XdrSeverity.MEDIUM -> 28
                else -> 10
            }
            emit(
                category = XdrCategory.NETWORK, severity = severity, source = "lan-discovery",
                subject = device.ipAddress, title = "New local service exposure detected",
                detail = "port=$port; role=${device.role}; mac=${device.macAddress ?: "unavailable"}; network=${snapshot.networkId.take(16)}",
                riskPoints = points, incidentKey = "lan:${snapshot.networkId}:${device.stableId}",
                dedupeKey = "lan-port:${snapshot.networkId}:${device.stableId}:$port", dedupeMs = 24L * 60L * 60L * 1000L,
            )
        }
        val advertisedToReport = linkedSetOf<String>().apply {
            addAll(device.newlyAdvertisedServiceTypes)
            device.advertisedServices.asSequence().map { it.serviceType }.filter { it in HIGH_RISK_DNS_SD_SERVICES }.forEach(::add)
        }
        advertisedToReport.sorted().forEach { serviceType ->
            val severity = when (serviceType) {
                "_adb-tls-connect._tcp.local", "_adb-tls-pairing._tcp.local", "_telnet._tcp.local" -> XdrSeverity.HIGH
                "_rdp._tcp.local", "_rfb._tcp.local" -> XdrSeverity.MEDIUM
                "_smb._tcp.local", "_afpovertcp._tcp.local", "_ssh._tcp.local" -> XdrSeverity.LOW
                else -> XdrSeverity.LOW
            }
            val points = when (severity) {
                XdrSeverity.CRITICAL -> 70
                XdrSeverity.HIGH -> 44
                XdrSeverity.MEDIUM -> 24
                XdrSeverity.LOW, XdrSeverity.INFO -> 8
            }
            val service = device.advertisedServices.firstOrNull { it.serviceType == serviceType }
            emit(
                category = XdrCategory.NETWORK, severity = severity, source = "lan-mdns",
                subject = device.ipAddress, title = "New local service advertisement detected",
                detail = "service=$serviceType; port=${service?.port ?: 0}; host=${device.hostname ?: "unavailable"}; identity=${device.identitySource}; role=${device.role}",
                riskPoints = points, incidentKey = "lan:${snapshot.networkId}:${device.stableId}",
                dedupeKey = "lan-mdns:${snapshot.networkId}:${device.stableId}:$serviceType", dedupeMs = 24L * 60L * 60L * 1000L,
            )
        }
    }
}

internal fun XdrEngine.recordPortSentinelImpl(hit: PortSentinelHit) {
    val title = when (hit.eventCode) {
        "LAN_PORT_SCAN_DETECTED" -> "LAN port scan detected"
        "LAN_ADB_PROBE_DETECTED" -> "Wireless ADB probe detected"
        "LAN_TELNET_PROBE_DETECTED" -> "Telnet probe detected"
        "LAN_SOCKS_PROBE_DETECTED" -> "SOCKS proxy probe detected"
        "LAN_SSH_ALT_PROBE_DETECTED" -> "Alternate SSH probe detected"
        "LAN_WEB_PROXY_PROBE_DETECTED" -> "Web proxy probe detected"
        else -> "Network exposure connection attempt"
    }
    emit(
        category = XdrCategory.NETWORK, severity = hit.severity, source = "port-sentinel",
        subject = hit.sourceAddress, title = title,
        detail = "code=${hit.eventCode}; source=${hit.sourceAddress}:${hit.sourcePort}; target_port=${hit.targetPort}; protocol=${hit.protocol}; zone=${hit.sourceZone}; blocked=${hit.blockedSource}",
        riskPoints = hit.riskPoints, incidentKey = "network-sentinel:${hit.sourceAddress}",
        dedupeKey = "sentinel:${hit.sourceAddress}:${hit.eventCode}:${hit.targetPort}:${hit.protocol}",
        dedupeMs = if (hit.eventCode == "LAN_PORT_SCAN_DETECTED") 30_000L else 10_000L,
    )
}

internal fun XdrEngine.recordPortSentinelIntegrityFailureImpl(reason: String?) {
    recordTrustStoreFailure("port-sentinel", reason)
}

internal fun XdrEngine.recordSentinelBlocklistChangeImpl(address: String, blocked: Boolean) {
    emit(
        category = XdrCategory.RESPONSE, severity = if (blocked) XdrSeverity.HIGH else XdrSeverity.INFO,
        source = "port-sentinel", subject = address,
        title = if (blocked) "Network source added to Sentinel denylist" else "Network source removed from Sentinel denylist",
        detail = "source=$address; denied=$blocked; scope=sentinel-network; system_kernel_firewall=false",
        riskPoints = if (blocked) 12 else 0, incidentKey = "network-sentinel:$address",
        dedupeKey = "sentinel-deny:$address:$blocked", dedupeMs = 2_000L,
    )
}

internal fun XdrEngine.recordPortSentinelStoreResetImpl() {
    emit(
        category = XdrCategory.RESPONSE, severity = XdrSeverity.HIGH, source = "trust-recovery",
        subject = "Port Sentinel state", title = "Port Sentinel state reset",
        detail = "Authenticated Sentinel history and local source denylist were explicitly reinitialized.",
        riskPoints = 8, incidentKey = "integrity:port-sentinel", dedupeKey = "port-sentinel-reset", dedupeMs = 5_000L,
    )
}

internal fun XdrEngine.recordNetworkDiscoveryIntegrityFailureImpl(reason: String?) {
    recordTrustStoreFailure("network-discovery", reason)
}

internal fun XdrEngine.recordNetworkDiscoveryBaselineResetImpl() {
    emit(
        category = XdrCategory.RESPONSE, severity = XdrSeverity.MEDIUM, source = "trust-recovery",
        subject = "Network discovery baseline", title = "Network discovery baseline reset",
        detail = "The authenticated local-network device baseline was explicitly reinitialized.",
        riskPoints = 4, incidentKey = "integrity:network-discovery",
        dedupeKey = "network-discovery-reset", dedupeMs = 5_000L,
    )
}
