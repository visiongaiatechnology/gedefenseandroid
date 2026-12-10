package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.EvidenceEvent
import de.visiongaia.gedefense.mobile.core.EvidencePriority
import de.visiongaia.gedefense.mobile.core.GiefCoverage
import de.visiongaia.gedefense.mobile.core.GiefEnvelope
import de.visiongaia.gedefense.mobile.core.GiefSource
import de.visiongaia.gedefense.mobile.core.IpPrefix
import de.visiongaia.gedefense.mobile.core.PriorityRing
import de.visiongaia.gedefense.mobile.core.ThreatIndex
import de.visiongaia.gedefense.mobile.core.TufDecision
import de.visiongaia.gedefense.mobile.core.TufFeedGuard
import de.visiongaia.gedefense.mobile.core.TufFeedSnapshot
import java.io.BufferedReader
import java.io.FileNotFoundException
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets

/*
 * Runtime wiring for the pre-existing security building blocks that previously lived only in :core:
 *
 *  - S09 TufFeedGuard  -> feed-policy publication gate (feed sync / health publish / policy refresh)
 *  - ThreatIocIndex    -> optional app-internal `threat_iocs_v1.tsv` asset loaded at bootstrap
 *  - GIEF              -> gief/v1.0 coverage envelope exported with the diagnostic snapshot
 *  - S12 PriorityRing  -> bounded, quota-based diagnostic event selection
 *
 * Every block stays fail-closed and honest: a blocked or partially blind source is reported as such,
 * never upgraded to FULL, and rejected feed policy is retained (the previous in-memory index stays
 * authoritative) while the rejection is recorded in Evidence/XDR.
 */

// ---------------------------------------------------------------------------------------------
// S09 TUF-style feed-policy publication gate
// ---------------------------------------------------------------------------------------------

/**
 * One policy generation: the published [ThreatIndex] plus the derived TUF epoch.
 *
 * Rule set mapping: [ThreatIndex.routePrefixes] is the only bounded, enforcement-relevant rule set the
 * index API exposes. It is the compacted ROUTE_BLOCK policy that the native data plane consumes and is
 * capped at [ThreatIndex.MAX_ROUTE_PREFIXES] == [TufFeedGuard.MAX_RULES]. Correlate/annotate-only
 * records never feed the enforcement rule set; they are covered by the authenticated per-feed shrink
 * refusal in ThreatCacheStore and by the [ThreatIndex.fullPolicySha256] identity check.
 *
 * Epoch mapping: the HTTPS feed formats carry no TUF metadata epoch. The epoch is therefore derived
 * from the newest authenticated generation timestamp across the feed catalog
 * (`max(fetchedAtMillis)` from [FeedHealthStatus]). It increases on every successful authenticated
 * commit and is 0 before the first sync. A backwards clock adjustment yields a non-monotone epoch and
 * is rejected fail-closed.
 */
internal data class FeedPolicyState(
    val index: ThreatIndex,
    val epoch: Long,
)

/**
 * Honest outcome of one feed-policy publication attempt. Exposed because [AppRuntime.refreshFeedHealth]
 * returns it to every sync caller (job service, initial/auto sync, manual sync); it contains decision
 * codes and counts only and never raw rules or indicator content.
 */
data class FeedPolicyAudit(
    val accepted: Boolean,
    val decision: TufDecision,
    val previousEpoch: Long,
    val nextEpoch: Long,
    val previousRules: Int,
    val nextRules: Int,
    val deletedRules: Int,
    val identityReplay: Boolean = false,
) {
    /** True when the guard refused the candidate generation and the previous policy stays active. */
    val retainedPreviousPolicy: Boolean get() = !accepted
}

/**
 * Result of one publication attempt. [publishedIndex] is the enforcement policy that must stay/be
 * authoritative; [revertRequired] tells the runtime to restore the previous index reference because a
 * concurrent repository swap already made the rejected generation visible.
 */
internal data class FeedPolicyPublication(
    val audit: FeedPolicyAudit,
    val publishedIndex: ThreatIndex,
    val revertRequired: Boolean,
)

internal object FeedPolicyGate {
    /**
     * Evaluates [next] against [previous].
     *
     * REJECT_* always resolves to [FeedPolicyPublication.publishedIndex] == `previous.index`, so a
     * rejected update can never reach a policy consumer. An identical full-policy fingerprint is a
     * replay, not an update: it is accepted without demanding a new epoch and without a deletion
     * false positive. With no previous generation there is nothing to protect yet, so the first
     * observation becomes the baseline.
     */
    fun evaluate(previous: FeedPolicyState?, next: FeedPolicyState): FeedPolicyPublication {
        val nextRules = next.index.tufRuleSet()
        if (previous == null) {
            return FeedPolicyPublication(
                audit = FeedPolicyAudit(
                    accepted = true,
                    decision = TufDecision.ACCEPT,
                    previousEpoch = 0L,
                    nextEpoch = next.epoch,
                    previousRules = 0,
                    nextRules = nextRules.size,
                    deletedRules = 0,
                ),
                publishedIndex = next.index,
                revertRequired = false,
            )
        }
        val previousRules = previous.index.tufRuleSet()
        val deletedRules = if (previousRules.isEmpty()) 0 else previousRules.count { it !in nextRules }
        val audit = FeedPolicyAudit(
            accepted = true,
            decision = TufDecision.ACCEPT,
            previousEpoch = previous.epoch,
            nextEpoch = next.epoch,
            previousRules = previousRules.size,
            nextRules = nextRules.size,
            deletedRules = deletedRules,
        )
        if (previous.index.fullPolicySha256 == next.index.fullPolicySha256) {
            // Identical publication: no rule changed, the epoch monotonicity rule does not apply.
            return FeedPolicyPublication(audit.copy(identityReplay = true), next.index, false)
        }
        if (next.index.routeOverflow) {
            // The bounded enforcement rule set cannot be represented. Fail closed like a size cap.
            return FeedPolicyPublication(audit.copy(accepted = false, decision = TufDecision.REJECT_SIZE), previous.index, true)
        }
        if (previousRules.isEmpty() && nextRules.isEmpty()) {
            // Neither generation has an enforcement rule set, so there is nothing TUF could bound.
            return FeedPolicyPublication(audit, next.index, false)
        }
        val decision = TufFeedGuard.evaluate(
            previous = TufFeedSnapshot(epoch = previous.epoch, rules = previousRules),
            next = TufFeedSnapshot(epoch = next.epoch, rules = nextRules),
        )
        return if (decision == TufDecision.ACCEPT) {
            FeedPolicyPublication(audit, next.index, false)
        } else {
            FeedPolicyPublication(audit.copy(accepted = false, decision = decision), previous.index, true)
        }
    }
}

/** Deterministic, family/prefix/address key for one enforcement prefix (contains no user data). */
internal fun IpPrefix.policyRuleKey(): String = when (family) {
    4 -> "4/$prefixLength/$v4"
    else -> "6/$prefixLength/$v6Hi/$v6Lo"
}

/** Bounded enforcement rule set (<= ThreatIndex.MAX_ROUTE_PREFIXES records). */
internal fun ThreatIndex.tufRuleSet(): Set<String> {
    if (routePrefixes.isEmpty()) return emptySet()
    val rules = LinkedHashSet<String>(routePrefixes.size.coerceAtMost(ThreatIndex.MAX_ROUTE_PREFIXES))
    routePrefixes.forEach { rules += it.policyRuleKey() }
    return rules
}

/** Epoch derived from the newest authenticated generation across the catalog feeds. */
internal fun feedPolicyEpoch(health: List<FeedHealthStatus>): Long =
    health.fold(0L) { epoch, status -> maxOf(epoch, status.fetchedAtMillis.coerceAtLeast(0L)) }

/** Establishes the first policy baseline after the bootstrap cache load (no reject event). */
internal fun AppRuntime.adoptFeedPolicyBaseline() {
    val baseline = FeedPolicyState(threatIndex.get(), feedPolicyEpoch(feedHealth.get()))
    lastAcceptedFeedPolicy.set(baseline)
}

/**
 * Publishes the freshly observed index against the last accepted policy generation.
 *
 * Must run before the runtime exposes the policy to any consumer (feed-health publish, feed-sync
 * timestamp, VPN policy refresh, diagnostics). On REJECT_* the previous index reference is restored
 * with a compare-and-set so a concurrent publication is never rolled back blindly, and the rejection
 * is recorded as an Evidence + XDR `feed.tuf_reject` event without any raw rule/prefix content.
 */
internal fun AppRuntime.auditFeedPolicyPublication(health: List<FeedHealthStatus>): FeedPolicyAudit =
    synchronized(feedPolicyLock) {
        val observed = FeedPolicyState(threatIndex.get(), feedPolicyEpoch(health))
        val previous = lastAcceptedFeedPolicy.get()
        val publication = FeedPolicyGate.evaluate(previous, observed)
        val audit = publication.audit
        lastFeedPolicyAudit.set(audit)
        if (publication.revertRequired) {
            val restored = threatIndex.compareAndSet(observed.index, publication.publishedIndex)
            if (!restored) {
                // A concurrent publication replaced the candidate after it was read; the guard must not
                // roll back a generation it did not evaluate. Make the uncertainty observable.
                RuntimeFailureLog.nonCritical(
                    "feed-tuf-retain-race",
                    IllegalStateException("policy_generation_changed_during_audit"),
                )
            }
            recordFeedPolicyRejection(audit, retained = restored)
        } else {
            lastAcceptedFeedPolicy.set(observed)
        }
        audit
    }

private fun AppRuntime.recordFeedPolicyRejection(audit: FeedPolicyAudit, retained: Boolean) {
    val detail = buildString {
        append("decision=").append(audit.decision.name)
        append("; epoch_prev=").append(audit.previousEpoch)
        append("; epoch_next=").append(audit.nextEpoch)
        append("; rules_prev=").append(audit.previousRules)
        append("; rules_next=").append(audit.nextRules)
        append("; deleted=").append(audit.deletedRules)
        append("; retained_previous=").append(retained)
    }.take(1200)
    try {
        evidence.append(EvidenceEvent(type = FEED_TUF_REJECT_EVIDENCE, severity = "warning", subject = "threat-feed-policy", detail = detail))
        noteEvidenceWriteSuccess()
        refreshEvidenceHealth()
    } catch (error: Throwable) {
        recordEvidenceFailure("feed_tuf_reject", error)
        RuntimeFailureLog.nonCritical("feed-tuf-reject-evidence", error)
    }
    try {
        xdr.emit(
            category = XdrCategory.INTEGRITY,
            severity = XdrSeverity.HIGH,
            source = "feed-tuf-guard",
            subject = "threat-feed-policy",
            title = "Feed policy update rejected",
            detail = detail,
            riskPoints = 24,
            incidentKey = "feeds:tuf-policy",
            dedupeKey = "feed-tuf:${audit.decision.name}:${audit.previousEpoch}:${audit.nextEpoch}",
            dedupeMs = FEED_TUF_REJECT_DEDUPE_MS,
        )
    } catch (error: Throwable) {
        RuntimeFailureLog.nonCritical("feed-tuf-reject-xdr", error)
    }
}

/** Evidence type written for a refused feed-policy generation (raw rules are never included). */
internal const val FEED_TUF_REJECT_EVIDENCE = "feed.tuf_reject"
private const val FEED_TUF_REJECT_DEDUPE_MS = 10L * 60L * 1000L

// ---------------------------------------------------------------------------------------------
// Optional app-internal ThreatIocIndex asset
// ---------------------------------------------------------------------------------------------

/**
 * Diagnostic status of the optional `threat_iocs_v1.tsv` asset.
 *
 * ABSENT is the shipped state while no license-clear IOC data is bundled: the loader stays wired and
 * the index simply stays empty (empty means empty, never a fake feed). EMPTY means the asset exists
 * but contained no usable indicator. FAILED means a real read/parse failure and is also reported via
 * [RuntimeFailureLog.nonCritical].
 */
internal data class ThreatIocIndexStatus(
    val state: String,
    val domains: Int = 0,
    val sha256: Int = 0,
    val truncated: Boolean = false,
    val rejectedLines: Int = 0,
    val failureCode: String? = null,
) {
    companion object {
        const val ABSENT = "ABSENT"
        const val EMPTY = "EMPTY"
        const val LOADED = "LOADED"
        const val FAILED = "FAILED"

        fun absent(): ThreatIocIndexStatus = ThreatIocIndexStatus(ABSENT)
        fun failed(code: String): ThreatIocIndexStatus =
            ThreatIocIndexStatus(FAILED, failureCode = code.take(64))
    }
}

internal data class ThreatIocLoadResult(
    val index: ThreatIocIndex,
    val status: ThreatIocIndexStatus,
)

/**
 * Bounded loader/parser for the optional app-internal IOC asset.
 *
 * Format (UTF-8, one record per line, `#` starts a comment):
 * `domain<TAB>source` or `sha256<TAB>source`. The second column is provenance only and never affects
 * matching. Hard bounds: 16 384 lines, 2 MiB, 512 chars/line and [ThreatIocIndex.MAX_ENTRIES] (8192)
 * indexed indicators. No network, no package manager, no observed-traffic writes.
 */
internal object ThreatIocAsset {
    const val ASSET_NAME = "threat_iocs_v1.tsv"
    const val MAX_LINES = 16_384
    const val MAX_CHARS = 2 * 1024 * 1024
    const val MAX_LINE_CHARS = 512
    private const val MAX_SOURCE_CHARS = 64
    private const val SHA256_CHARS = 64

    fun parse(lines: Sequence<String>): ThreatIocLoadResult {
        val builder = ThreatIocIndex.Builder()
        var lineCount = 0
        var totalChars = 0
        var rejected = 0
        var truncated = false
        for (raw in lines) {
            if (lineCount >= MAX_LINES) {
                truncated = true
                break
            }
            lineCount++
            if (raw.length > MAX_LINE_CHARS) {
                rejected++
                continue
            }
            totalChars += raw.length + 1
            if (totalChars > MAX_CHARS) {
                truncated = true
                break
            }
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith('#')) continue
            val tab = line.indexOf('\t')
            if (tab <= 0 || tab >= line.length - 1) {
                rejected++
                continue
            }
            val indicator = line.substring(0, tab).trim()
            val source = line.substring(tab + 1).trim()
            if (source.isEmpty() || source.length > MAX_SOURCE_CHARS || '\t' in source) {
                rejected++
                continue
            }
            when (addIndicator(builder, indicator)) {
                AddOutcome.REJECTED -> rejected++
                AddOutcome.DUPLICATE, AddOutcome.ADDED -> Unit
            }
            if (builder.entryCount >= ThreatIocIndex.MAX_ENTRIES) {
                truncated = true
                break
            }
        }
        val index = builder.build()
        val status = if (index.isEmpty) {
            ThreatIocIndexStatus(ThreatIocIndexStatus.EMPTY, rejectedLines = rejected)
        } else {
            ThreatIocIndexStatus(
                state = ThreatIocIndexStatus.LOADED,
                domains = index.domainCount,
                sha256 = index.sha256Count,
                truncated = index.truncated || truncated,
                rejectedLines = rejected,
            )
        }
        return ThreatIocLoadResult(index, status)
    }

    fun load(context: android.content.Context): ThreatIocLoadResult = try {
        context.assets.open(ASSET_NAME).use { input ->
            BufferedReader(InputStreamReader(input, StandardCharsets.UTF_8), 16 * 1024).use { reader ->
                parse(reader.lineSequence())
            }
        }
    } catch (_: FileNotFoundException) {
        // Optional asset not shipped: the loader stays wired, the index stays empty.
        ThreatIocLoadResult(ThreatIocIndex.empty(), ThreatIocIndexStatus.absent())
    } catch (error: Exception) {
        RuntimeFailureLog.nonCritical("threat-ioc-asset", error)
        ThreatIocLoadResult(ThreatIocIndex.empty(), ThreatIocIndexStatus.failed("threat_ioc_asset_invalid"))
    }

    private enum class AddOutcome { ADDED, DUPLICATE, REJECTED }

    private fun addIndicator(builder: ThreatIocIndex.Builder, indicator: String): AddOutcome {
        if (indicator.isEmpty()) return AddOutcome.REJECTED
        val looksLikeSha256 = indicator.length == SHA256_CHARS && indicator.all(::isHex)
        val probe = ThreatIocIndex.Builder()
        val valid = if (looksLikeSha256) {
            probe.addSha256(indicator)
            probe.sha256Count == 1
        } else {
            probe.addDomain(indicator)
            probe.domainCount == 1
        }
        if (!valid) return AddOutcome.REJECTED
        val before = builder.entryCount
        if (looksLikeSha256) builder.addSha256(indicator) else builder.addDomain(indicator)
        return if (builder.entryCount > before) AddOutcome.ADDED else AddOutcome.DUPLICATE
    }

    private fun isHex(character: Char): Boolean =
        character in '0'..'9' || character in 'a'..'f' || character in 'A'..'F'
}

/** Bootstrap enrichment: load the optional asset and swap the storage scanner's IOC index. */
internal fun AppRuntime.loadThreatIocIndex() {
    val result = ThreatIocAsset.load(application)
    threatIocIndex.set(result.index)
    threatIocIndexStatus.set(result.status)
    try {
        storageMalwareScanner.updateIocIndex(result.index)
    } catch (error: Throwable) {
        // The scanner keeps its previous (empty) index; the load itself already has a status.
        RuntimeFailureLog.nonCritical("threat-ioc-scanner-swap", error)
    }
    notifyStateChanged()
}

// ---------------------------------------------------------------------------------------------
// GIEF coverage envelope (gief/v1.0)
// ---------------------------------------------------------------------------------------------

/** Live GIEF inputs. Pure data so the honesty mapping is unit-testable without an Android runtime. */
internal data class GiefPosture(
    val feedTotal: Int,
    val feedAvailable: Int,
    val feedFresh: Int,
    val routePolicyPresent: Boolean,
    val routeOverflow: Boolean,
    val deviceOwner: Boolean,
    val adminActive: Boolean,
    val titanPolicyStoreIntegrityOk: Boolean,
    val titanPlatformQueryOk: Boolean,
    val evidenceOk: Boolean,
    val evidenceRecords: Long,
    val privacyRuleCount: Int,
    val privacyFailureReason: String?,
    val geoReady: Boolean,
    val asnReady: Boolean,
    val iocIndexState: String,
    val feedPolicyAccepted: Boolean?,
)

/**
 * Maps [GiefPosture] onto `gief/v1.0` sources and blindspots.
 *
 * FULL is only produced when every source is FULL and no blindspot exists; the envelope builder in
 * :core enforces that again, so this mapping cannot silently upgrade coverage. Device-policy coverage
 * is intentionally strict: a consumer device without Device Owner is a capability blindspot, not a
 * healthy source.
 */
internal fun buildGiefEnvelopeFromPosture(posture: GiefPosture, now: Long = System.currentTimeMillis()): GiefEnvelope {
    val blindspots = LinkedHashSet<String>()
    val sources = ArrayList<GiefSource>(5)

    val feedCoverage = when {
        posture.feedTotal <= 0 -> GiefCoverage.UNAVAILABLE
        posture.feedFresh >= posture.feedTotal -> GiefCoverage.FULL
        posture.feedFresh > 0 || posture.feedAvailable > 0 -> GiefCoverage.PARTIAL
        else -> GiefCoverage.UNAVAILABLE
    }
    if (feedCoverage != GiefCoverage.FULL) blindspots += "threat_feed_stale_or_missing"
    if (posture.routeOverflow) blindspots += "route_policy_overflow"
    if (!posture.routePolicyPresent) blindspots += "route_policy_absent"
    if (posture.feedPolicyAccepted == false) blindspots += "feed_policy_rejection_retained"
    sources += GiefSource(
        id = "threat-feeds",
        coverage = feedCoverage,
        detail = "fresh=${posture.feedFresh}/${posture.feedTotal}; available=${posture.feedAvailable}; " +
            "route_rules=${if (posture.routePolicyPresent) "present" else "absent"}; overflow=${posture.routeOverflow}",
    )

    val titanCoverage = when {
        !posture.titanPlatformQueryOk && !posture.deviceOwner && !posture.adminActive -> GiefCoverage.UNAVAILABLE
        posture.deviceOwner && posture.adminActive && posture.titanPolicyStoreIntegrityOk -> GiefCoverage.FULL
        posture.deviceOwner || posture.adminActive -> GiefCoverage.PARTIAL
        else -> GiefCoverage.MINIMAL
    }
    if (!posture.deviceOwner) blindspots += "device_owner_absent"
    if (!posture.adminActive) blindspots += "device_admin_absent"
    if (!posture.titanPolicyStoreIntegrityOk) blindspots += "titan_policy_store_degraded"
    if (!posture.titanPlatformQueryOk) blindspots += "titan_platform_query_failed"
    sources += GiefSource(
        id = "titan-device-policy",
        coverage = titanCoverage,
        detail = "device_owner=${posture.deviceOwner}; device_admin=${posture.adminActive}; " +
            "policy_store_ok=${posture.titanPolicyStoreIntegrityOk}; platform_query_ok=${posture.titanPlatformQueryOk}",
    )

    val evidenceCoverage = when {
        posture.evidenceOk && posture.evidenceRecords > 0L -> GiefCoverage.FULL
        posture.evidenceOk -> GiefCoverage.PARTIAL
        else -> GiefCoverage.UNAVAILABLE
    }
    if (!posture.evidenceOk) {
        blindspots += "evidence_unavailable"
    } else if (posture.evidenceRecords <= 0L) {
        blindspots += "evidence_empty"
    }
    sources += GiefSource(
        id = "evidence-ledger",
        coverage = evidenceCoverage,
        detail = "ok=${posture.evidenceOk}; records=${posture.evidenceRecords}",
    )

    val privacyCoverage = when {
        posture.privacyFailureReason != null -> GiefCoverage.UNAVAILABLE
        posture.privacyRuleCount > 0 -> GiefCoverage.FULL
        else -> GiefCoverage.MINIMAL
    }
    if (privacyCoverage != GiefCoverage.FULL) {
        blindspots += if (posture.privacyFailureReason != null) "privacy_rules_invalid" else "privacy_rules_empty"
    }
    sources += GiefSource(
        id = "privacy-rules",
        coverage = privacyCoverage,
        detail = "rules=${posture.privacyRuleCount}; failure=${posture.privacyFailureReason ?: "none"}",
    )

    val geoAsnCoverage = when {
        posture.geoReady && posture.asnReady -> GiefCoverage.FULL
        posture.geoReady || posture.asnReady -> GiefCoverage.PARTIAL
        else -> GiefCoverage.UNAVAILABLE
    }
    if (!posture.geoReady) blindspots += "geo_dataset_not_ready"
    if (!posture.asnReady) blindspots += "asn_dataset_not_ready"
    sources += GiefSource(
        id = "geo-asn-context",
        coverage = geoAsnCoverage,
        detail = "geo_ready=${posture.geoReady}; asn_ready=${posture.asnReady}",
    )

    // A failed optional IOC asset is a runtime load failure, not a shipped absence: report it as a
    // blindspot so a load error can never hide behind a FULL envelope. A legitimately absent asset is
    // exported separately in the diagnostic summary and is not counted as a per-snapshot blindspot.
    if (posture.iocIndexState == ThreatIocIndexStatus.FAILED) blindspots += "threat_ioc_index_load_failed"

    return GiefEnvelope.build(sources = sources, blindspots = blindspots, now = now)
}

/** Collects the GIEF inputs from live runtime sources (no network, cached platform snapshots only). */
internal fun AppRuntime.collectGiefPosture(): GiefPosture {
    val health = feedHealth.get()
    val index = threatIndex.get()
    val titanSnapshot = titan.snapshot()
    // registry() may perform the one-time signed-asset read; read the failure state after it so a
    // failed lazy load is reported instead of the pre-load "uninitialized" value.
    val privacyRules = try {
        privacyIntelligence.registry().count
    } catch (error: Throwable) {
        RuntimeFailureLog.nonCritical("gief-privacy-rules", error)
        0
    }
    val privacyFailure = privacyIntelligence.failureReason()
    return GiefPosture(
        feedTotal = health.size,
        feedAvailable = health.count { it.available },
        feedFresh = health.count { it.available && it.fresh },
        routePolicyPresent = index.routePrefixes.isNotEmpty(),
        routeOverflow = index.routeOverflow,
        deviceOwner = titanSnapshot.isDeviceOwner,
        adminActive = titanSnapshot.adminActive,
        titanPolicyStoreIntegrityOk = titanSnapshot.policyStoreIntegrityOk,
        titanPlatformQueryOk = titanSnapshot.platformQueryOk,
        evidenceOk = evidenceHealth.ok,
        evidenceRecords = evidenceHealth.records,
        privacyRuleCount = privacyRules,
        privacyFailureReason = privacyFailure,
        geoReady = geoCountry.snapshot().ready,
        asnReady = asnEvidence.snapshot().ready,
        iocIndexState = threatIocIndexStatus.get().state,
        feedPolicyAccepted = lastFeedPolicyAudit.get()?.accepted,
    )
}

/** Builds the gief/v1.0 envelope published in the runtime/diagnostic snapshot. */
internal fun AppRuntime.buildGiefEnvelope(now: Long = System.currentTimeMillis()): GiefEnvelope =
    buildGiefEnvelopeFromPosture(collectGiefPosture(), now)

// ---------------------------------------------------------------------------------------------
// S12 PriorityRing: bounded diagnostic/evidence selection
// ---------------------------------------------------------------------------------------------

/**
 * Diagnostic selection quota. The XDR snapshot already bounds its window, but the exported diagnostic
 * selection is additionally bounded by a priority ring so a flood of low-value events can never push
 * critical ones out of the report:
 *
 *   capacity 96: CRITICAL 32 | HIGH 24 | NORMAL 24 | LOW 16
 *
 * Callers pass events newest-first (the XdrEventStore order), so the ring keeps the *newest* entries
 * of each class and rejects older ones once a class quota is exhausted. The ring prefers evicting
 * LOW -> NORMAL -> HIGH before CRITICAL, mirroring [PriorityRing]'s documented contract.
 */
private const val DIAGNOSTIC_PRIORITY_CAPACITY = 96
private val DIAGNOSTIC_PRIORITY_QUOTAS: Map<EvidencePriority, Int> = mapOf(
    EvidencePriority.CRITICAL to 32,
    EvidencePriority.HIGH to 24,
    EvidencePriority.NORMAL to 24,
    EvidencePriority.LOW to 16,
)

internal data class DiagnosticPrioritySelection(
    val capacity: Int,
    val quotas: Map<EvidencePriority, Int>,
    val sourceEvents: Int,
    val selected: List<XdrEvent>,
    val acceptedCounts: Map<EvidencePriority, Int>,
    val rejectedCounts: Map<EvidencePriority, Int>,
) {
    val selectedTotal: Int get() = selected.size
}

internal fun diagnosticPriority(severity: XdrSeverity): EvidencePriority = when (severity) {
    XdrSeverity.CRITICAL -> EvidencePriority.CRITICAL
    XdrSeverity.HIGH -> EvidencePriority.HIGH
    XdrSeverity.MEDIUM -> EvidencePriority.NORMAL
    XdrSeverity.LOW, XdrSeverity.INFO -> EvidencePriority.LOW
}

/** Bounded, quota-based diagnostic event selection over the supplied (newest-first) events. */
internal fun selectPrioritizedDiagnostics(
    events: List<XdrEvent>,
    capacity: Int = DIAGNOSTIC_PRIORITY_CAPACITY,
    quotas: Map<EvidencePriority, Int> = DIAGNOSTIC_PRIORITY_QUOTAS,
): DiagnosticPrioritySelection {
    val ring = PriorityRing<XdrEvent>(capacity = capacity, quotas = quotas)
    val rejected = LinkedHashMap<EvidencePriority, Int>()
    for (event in events) {
        val priority = diagnosticPriority(event.severity)
        if (!ring.offer(priority = priority, value = event, atMillis = event.atMillis)) {
            rejected[priority] = (rejected[priority] ?: 0) + 1
        }
    }
    val selected = ring.drain()
    val accepted = LinkedHashMap<EvidencePriority, Int>()
    selected.forEach { event ->
        val priority = diagnosticPriority(event.severity)
        accepted[priority] = (accepted[priority] ?: 0) + 1
    }
    return DiagnosticPrioritySelection(
        capacity = capacity,
        quotas = quotas,
        sourceEvents = events.size,
        selected = selected,
        acceptedCounts = accepted,
        rejectedCounts = rejected,
    )
}
