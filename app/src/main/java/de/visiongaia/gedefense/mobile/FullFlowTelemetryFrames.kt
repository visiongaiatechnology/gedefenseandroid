package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.EvidenceEvent
import de.visiongaia.gedefense.mobile.core.IpPrefix
import de.visiongaia.gedefense.mobile.core.ThreatFeedCatalog

/** Native Full-Flow frame validation and routing; every field is checked before state is touched. */
internal fun FullFlowTelemetryReader.handleFrame(line: String): Boolean {
    val p = line.split('\t', limit = 12)
    return when (p.firstOrNull()) {
        "O" -> handleOpen(p)
        "U" -> handleUpdate(p)
        "C" -> handleClose(p)
        "B" -> handleBlocked(p)
        "D" -> handleDns(p)
        "H" -> handleClientHello(p)
        "P" -> handlePrivacy(p)
        "Y" -> handleEncryptedDns(p)
        "Q" -> handlePackageQuarantine(p)
        "E" -> { runtime.fullFlowAnalytics.transportError(); notifyUi(force = true); true }
        else -> false
    }
}

internal fun FullFlowTelemetryReader.handleOpen(p: List<String>): Boolean {
    if (p.size != 10) return false
    val id = p[1].toLongOrNull() ?: return false
    val proto = p[2].toIntOrNull() ?: return false
    val src = IpPrefix.parseAddress(p[4]) ?: return false
    val sport = p[5].toIntOrNull()?.takeIf { it in 1..65535 } ?: return false
    val dst = IpPrefix.parseAddress(p[6]) ?: return false
    val dport = p[7].toIntOrNull()?.takeIf { it in 1..65535 } ?: return false
    val action = p[8].toIntOrNull()?.takeIf { it in 0..3 } ?: return false
    p[9].toULongOrNull() ?: return false
    val owner = owners.resolveTuple(proto, src, sport, dst, dport) ?: "uid-unresolved"
    val resolvedCountry = runtime.geoCountry.lookup(dst)
    if (resolvedCountry == null && !runtime.geoCountry.snapshot().ready) {
        runtime.ensureGeoCountryReadyAsync()
    }
    runtime.fullFlowAnalytics.open(id, owner, labelFor(owner), resolvedCountry ?: "ZZ", action, dst.toString(), dst)
    emitAsnEvidence(owner, dst)
    val active = runtime.fullFlowAnalytics.activeFlowCount()
    runtime.metrics.setActiveFlows(active)
    onFlowsChanged?.invoke(active)
    notifyUi()
    return true
}

internal fun FullFlowTelemetryReader.handleUpdate(p: List<String>): Boolean {
    if (p.size != 4) return false
    val id = p[1].toLongOrNull() ?: return false
    val tx = p[2].toLongOrNull() ?: return false
    val rx = p[3].toLongOrNull() ?: return false
    runtime.fullFlowAnalytics.update(id, tx, rx)
    maybeEvaluateBehavior()
    notifyUi()
    return true
}

internal fun FullFlowTelemetryReader.handleClose(p: List<String>): Boolean {
    if (p.size != 5) return false
    val id = p[1].toLongOrNull() ?: return false
    val tx = p[2].toLongOrNull() ?: return false
    val rx = p[3].toLongOrNull() ?: return false
    runtime.fullFlowAnalytics.close(id, tx, rx)
    maybeEvaluateBehavior()
    val active = runtime.fullFlowAnalytics.activeFlowCount()
    runtime.metrics.setActiveFlows(active)
    onFlowsChanged?.invoke(active)
    notifyUi()
    return true
}

internal fun FullFlowTelemetryReader.handleDns(p: List<String>): Boolean {
    if (p.size != 3 && p.size != 4) return false
    val id = p[1].toLongOrNull() ?: return false
    val qtype = if (p.size == 4) p[2].toIntOrNull()?.takeIf { it in 0..65535 } ?: return false else 0
    val domain = p.last()
    if (domain.length !in 1..253) return false
    runtime.fullFlowAnalytics.dnsQuery(id, domain)
    val owner = runtime.fullFlowAnalytics.flowOwner(id)
    if (owner != null) {
        runtime.dnsTunnelDetector.observe(owner, domain, qtype, System.currentTimeMillis())
            ?.let {
                runtime.xdr.recordDnsTunnel(it)
                runtime.sbcFusion.ingest(
                    de.visiongaia.gedefense.mobile.core.SbcSignal(
                        family = de.visiongaia.gedefense.mobile.core.SbcFamily.C2,
                        entity = owner,
                        confidence = 70,
                        atMillis = it.observedAtMillis,
                        detail = it.domain,
                    ),
                )
            }
    }
    maybeEvaluateBehavior()
    notifyUi()
    return true
}

internal fun FullFlowTelemetryReader.handleClientHello(p: List<String>): Boolean {
    if (p.size != 8) return false
    val id = p[1].toLongOrNull() ?: return false
    val transport = p[2].takeIf { it == "tls" || it == "quic" } ?: return false
    val sni = p[3].takeIf { it == "-" || it.length in 1..253 } ?: return false
    val alpn = p[4].takeIf { it == "-" || it.length in 1..32 } ?: return false
    val ja4 = p[5].takeIf { it.length in 1..64 } ?: return false
    val ja3 = p[6].takeIf { it.length in 1..64 } ?: return false
    val ech = p[7] == "1"
    val owner = runtime.fullFlowAnalytics.clientHello(
        id, transport, sni.takeIf { it != "-" }, alpn.takeIf { it != "-" }, ja4, ja3, ech,
    )
    if (owner != null && ech) {
        runtime.xdr.recordClientHelloEch(owner, transport, alpn.takeIf { it != "-" }, ja4, ja3)
    }
    maybeEvaluateBehavior()
    notifyUi()
    return true
}

internal fun FullFlowTelemetryReader.handleBlocked(p: List<String>): Boolean {
    if (p.size != 10) return false
    val proto = p[1].toIntOrNull() ?: return false
    val src = IpPrefix.parseAddress(p[3]) ?: return false
    val sport = p[4].toIntOrNull()?.takeIf { it in 1..65535 } ?: return false
    val dst = IpPrefix.parseAddress(p[5]) ?: return false
    val dport = p[6].toIntOrNull()?.takeIf { it in 1..65535 } ?: return false
    val action = p[7].toIntOrNull() ?: return false
    val bits = p[8].toULongOrNull() ?: return false
    val bytes = p[9].toLongOrNull()?.coerceIn(0L, 65_535L) ?: return false
    if (action != FullFlowAnalytics.ACTION_BLOCK) return false
    val owner = owners.resolveTuple(proto, src, sport, dst, dport) ?: "uid-unresolved"
    val country = runtime.geoCountry.lookup(dst) ?: "ZZ"
    runtime.fullFlowAnalytics.blocked(owner, labelFor(owner), country, bytes, dst.toString())
    runtime.metrics.recordBlockedFlow(dst.toString(), bytes, owner)
    onBlockObserved?.invoke()
    val key = "$dst|$proto|$owner"
    if (dedupe.shouldEmit(key)) {
        val feeds = feedNames(bits.toLong())
        try {
            runtime.evidence.append(
                EvidenceEvent(
                    "threat.block",
                    "high",
                    dst.toString(),
                    "app=$owner protocol=$proto dport=$dport feeds=$feeds mode=full-flow",
                ),
            )
        } catch (error: Exception) {
            val code = EvidenceWriteFailureClassifier.code(error)
            runtime.state.recordEvidencePersistenceFailure(code)
            main.post { onFatal(code) }
            return true
        }
        try {
            runtime.xdr.recordThreatBlock(owner, dst.toString(), proto, dport)
        } catch (_: Exception) {
            // XDR enrichment is secondary to the already enforced packet block and durable
            // Evidence journal. Keep the tunnel enforcing, degrade XDR telemetry separately.
            runtime.state.recordXdrPersistenceFailure("write_failed")
        }
    }
    notifyUi(force = true)
    return true
}

internal fun FullFlowTelemetryReader.emitAsnEvidence(owner: String, destination: de.visiongaia.gedefense.mobile.core.IpAddress) {
    val asn = runtime.asnEvidence.lookup(destination) ?: return
    val snapshot = runtime.asnEvidence.snapshot()
    if (!snapshot.ready) return
    val key = "asn:$owner:${asn.asn}:${destination.family}:${snapshot.fetchedAtMillis}"
    if (!asnDedupe.shouldEmit(key)) return
    val sourceHash = if (destination.family == 4) snapshot.v4SourceSha256 else snapshot.v6SourceSha256
    val indexHash = if (destination.family == 4) snapshot.v4IndexSha256 else snapshot.v6IndexSha256
    val organization = asn.organization.replace(';', ',').replace('=', ':').take(192)
    try {
        runtime.evidence.append(
            EvidenceEvent(
                type = "network.asn",
                severity = "info",
                subject = "AS${asn.asn}",
                detail = "app=$owner family=IPv${destination.family} organization=$organization upstream=${snapshot.upstreamId} source=${snapshot.sourceId} license=${snapshot.licenseId} source_sha256=$sourceHash index_sha256=$indexHash snapshot_at=${snapshot.fetchedAtMillis} evidence_only=true",
            ),
        )
    } catch (error: Exception) { RuntimeFailureLog.nonCritical("full-flow-analytics", error) }
    // Intentionally no runtime.xdr call: ASN is context/evidence, never a risk signal.
}

private fun feedNames(bits: Long): String = ThreatFeedCatalog.all.mapIndexedNotNull { index, feed ->
    if (bits and (1L shl index) != 0L) feed.id else null
}.joinToString(",").take(320)
