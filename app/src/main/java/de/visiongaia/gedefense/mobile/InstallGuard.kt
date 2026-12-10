package de.visiongaia.gedefense.mobile

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import de.visiongaia.gedefense.mobile.core.PermitBroker
import de.visiongaia.gedefense.mobile.core.SbcFamily
import de.visiongaia.gedefense.mobile.core.SbcFusionEngine
import de.visiongaia.gedefense.mobile.core.SbcFusionResult
import de.visiongaia.gedefense.mobile.core.SbcSignal
import de.visiongaia.gedefense.mobile.core.ThreatIndex
import java.util.concurrent.ConcurrentHashMap

enum class InstallGuardStage { FAST_VERDICT, DEEP_SCAN }

data class InstallGuardActiveState(
    val packageName: String,
    val stage: InstallGuardStage,
    val elapsedMs: Long,
)

// STATUS: PLATIN
/**
 * Local-first install/update protection.
 *
 * Every newly installed or updated user application receives a bounded priority scan. On fully
 * managed Device Owner devices, an explicitly enabled TITAN auto-suspend policy provides a real
 * package hold while the scan is running. Ordinary Android applications do not have a public API
 * that can guarantee package-specific pre-first-packet network denial, so Standard/TITAN Light
 * mode never claims such containment. No cloud verdict or external API is required.
 *
 * Provenance assessments are stored as advisory review context. They never widen containment on
 * their own: automatic quarantine requires corroborated multi-family SBC evidence, and releasing
 * such a quarantine requires an explicit, valid PermitV1 through [releaseQuarantinedPackage].
 */
class InstallGuard(
    context: Context,
    private val scanner: AppRiskScanner,
    private val xdr: XdrEngine,
    private val permits: PermitBroker? = null,
    private val sbc: SbcFusionEngine? = null,
) {
    private val appContext = context.applicationContext
    private val pm = appContext.packageManager
    private val active = ConcurrentHashMap<String, ActiveScan>()
    private val telemetrySignals = ConcurrentHashMap<String, Long>()
    private val provenance = ConcurrentHashMap<String, ProvenanceState>()
    // Last observed declared permissions per package, used to derive *critical additions*. It is a
    // process-lifetime baseline only: after a restart the first observation explicitly reports
    // "without baseline" instead of inventing a permission delta.
    private val declaredPermissions = ConcurrentHashMap<String, Set<String>>()
    // SHA-256 of the APK set that the bounded deep scan actually inspected. PermitV1 binary binding
    // is validated against this value; it is never inferred from the permit itself.
    private val binaryDigests = ConcurrentHashMap<String, String>()
    private val provenanceReader by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        PackageInstallProvenanceReader(appContext)
    }
    private val appRiskCache by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        AppRiskCacheStore(appContext)
    }

    fun handlePackageEvent(packageName: String, action: String, replacing: Boolean, index: ThreatIndex) {
        if (!PACKAGE_PATTERN.matches(packageName) || packageName == appContext.packageName) return
        xdr.handlePackageEvent(packageName, action, replacing)
        sbc?.ingest(
            SbcSignal(
                family = SbcFamily.PROV,
                entity = packageName,
                confidence = 55,
                atMillis = System.currentTimeMillis(),
                detail = action.take(96),
            ),
        )
        if (action.endsWith("PACKAGE_REMOVED")) {
            if (!replacing) xdr.setQuarantined(packageName, false)
            provenance.remove(packageName)
            declaredPermissions.remove(packageName)
            binaryDigests.remove(packageName)
            active.remove(packageName)
            telemetrySignals.remove(packageName)
            return
        }
        if (!action.endsWith("PACKAGE_ADDED") && !action.endsWith("PACKAGE_REPLACED")) return
        // Android emits PACKAGE_ADDED with EXTRA_REPLACING during an update and follows it with
        // PACKAGE_REPLACED. Scan the latter only so one update cannot trigger two sequential holds.
        if (action.endsWith("PACKAGE_ADDED") && replacing) return

        // Bounded provenance capture must happen before the scan so its assessment can join the
        // quarantine review context. It is advisory only and never widens containment by itself.
        captureInstallProvenance(packageName, update = action.endsWith("PACKAGE_REPLACED"))

        val userPackage = shouldContainDuringScan(packageName)
        if (active.size >= MAX_ACTIVE_PACKAGES && !active.containsKey(packageName)) {
            val held = userPackage && xdr.setQuarantined(packageName, true)
            val suspended = held && resultPackageSuspended(packageName)
            val networkHeld = held && NativeGaiaNet.packageEgressGateActive()
            xdr.ingestInstallGuard(
                packageName = packageName,
                verdict = "INCOMPLETE",
                riskScore = 0,
                reasonCodes = listOf("install_guard_capacity") + containmentReason(userPackage, suspended, networkHeld),
                suspended = suspended,
                networkQuarantined = networkHeld,
                elapsedMs = 0L,
            )
            return
        }
        if (active.putIfAbsent(packageName, ActiveScan(System.currentTimeMillis(), InstallGuardStage.FAST_VERDICT)) != null) return

        var holdStaged = false
        try {
            if (userPackage) holdStaged = xdr.setQuarantined(packageName, true)
            var suspendedDuringScan = holdStaged && resultPackageSuspended(packageName)
            var networkQuarantinedDuringScan = holdStaged && NativeGaiaNet.packageEgressGateActive()

            val fast = try {
                BoundedInstallScanCall.fast { scanner.fastScanPackage(packageName, index) }
            } catch (error: InstallScanUnavailableException) {
                xdr.ingestInstallGuard(
                    packageName = packageName,
                    verdict = "INCOMPLETE",
                    riskScore = 0,
                    reasonCodes = listOf(error.reasonCode, "fast_verdict_unavailable") +
                        containmentReason(userPackage, suspendedDuringScan, networkQuarantinedDuringScan),
                    suspended = suspendedDuringScan,
                    networkQuarantined = networkQuarantinedDuringScan,
                    elapsedMs = elapsedSinceStart(packageName),
                )
                return
            }
            val fastDecision = fastVerdictFor(fast)
            if (fastDecision == InstallFastVerdict.RELEASE_PENDING_DEEP && holdStaged &&
                !hasRecentMaliciousTelemetry(packageName)) {
                // Release low-risk metadata-only installs quickly, but do not call them clean yet.
                // The same background worker immediately continues into bounded deep inspection.
                val released = xdr.setQuarantined(packageName, false)
                if (released) {
                    holdStaged = false
                    suspendedDuringScan = false
                    networkQuarantinedDuringScan = false
                    xdr.ingestInstallGuard(
                        packageName = packageName,
                        verdict = "FAST_PASS_DEEP_PENDING",
                        riskScore = fast.result?.riskScore ?: 0,
                        reasonCodes = listOf(
                            if (fast.deepEvidenceReusable) "authenticated_deep_evidence_reused" else "metadata_fast_pass",
                            "deep_scan_pending",
                        ),
                        suspended = false,
                        networkQuarantined = false,
                        elapsedMs = fast.elapsedMs,
                    )
                } else {
                    xdr.ingestInstallGuard(
                        packageName = packageName,
                        verdict = "INCOMPLETE",
                        riskScore = fast.result?.riskScore ?: 0,
                        reasonCodes = listOf("fast_release_failed", "deep_scan_required"),
                        suspended = suspendedDuringScan,
                        networkQuarantined = networkQuarantinedDuringScan,
                        elapsedMs = fast.elapsedMs,
                    )
                }
            }

            active.computeIfPresent(packageName) { _, current -> current.copy(stage = InstallGuardStage.DEEP_SCAN) }
            val scan = try {
                BoundedInstallScanCall.deep {
                    scanner.scanPackage(packageName, index) { Thread.currentThread().isInterrupted }
                }
            } catch (error: InstallScanUnavailableException) {
                // A previously known/signer-continuous update may have been released after the
                // fast verdict. If deep inspection itself becomes unavailable, reinstate the hold
                // before publishing INCOMPLETE so an unverified update cannot remain open-ended.
                if (!holdStaged && userPackage) holdStaged = xdr.setQuarantined(packageName, true)
                val suspendedAfterFailure = holdStaged && resultPackageSuspended(packageName)
                val networkHeldAfterFailure = holdStaged && NativeGaiaNet.packageEgressGateActive()
                xdr.ingestInstallGuard(
                    packageName = packageName,
                    verdict = "INCOMPLETE",
                    riskScore = fast.result?.riskScore ?: 0,
                    reasonCodes = listOf(error.reasonCode, "deep_scan_required") +
                        containmentReason(userPackage, suspendedAfterFailure, networkHeldAfterFailure),
                    suspended = suspendedAfterFailure,
                    networkQuarantined = networkHeldAfterFailure,
                    elapsedMs = elapsedSinceStart(packageName),
                )
                return
            } catch (_: RuntimeException) {
                if (!holdStaged && userPackage) holdStaged = xdr.setQuarantined(packageName, true)
                val suspendedAfterFailure = holdStaged && resultPackageSuspended(packageName)
                val networkHeldAfterFailure = holdStaged && NativeGaiaNet.packageEgressGateActive()
                xdr.ingestInstallGuard(
                    packageName = packageName,
                    verdict = "INCOMPLETE",
                    riskScore = fast.result?.riskScore ?: 0,
                    reasonCodes = listOf("install_scan_runtime_failure", "deep_scan_required") +
                        containmentReason(userPackage, suspendedAfterFailure, networkHeldAfterFailure),
                    suspended = suspendedAfterFailure,
                    networkQuarantined = networkHeldAfterFailure,
                    elapsedMs = elapsedSinceStart(packageName),
                )
                return
            }
            val result = scan.result
            rememberBinaryDigest(packageName, result?.apkSha256)
            // Executable/payload-content static evidence feeds the SBC-EXEC family. This is the only
            // place that family is ingested, and it fails closed: metadata capability findings alone
            // never produce an EXEC signal (see InstallExecSignalPolicy).
            InstallExecSignalPolicy.signal(
                packageName = packageName,
                input = InstallExecSignalInput(
                    analysisMode = result?.analysisMode.orEmpty(),
                    threatMatches = result?.threatMatches.orEmpty(),
                    findingCodes = result?.findings?.map { it.code }.orEmpty(),
                ),
                atMillis = System.currentTimeMillis(),
            )?.let { signal -> sbc?.ingest(signal) }
            val verdict = verdictFor(result, scan)
            val reasons = buildList {
                if (result == null) add("scan_result_unavailable")
                result?.findings?.asSequence()?.sortedByDescending { it.weight }?.take(8)?.forEach { add(it.code) }
                if (result?.threatMatches?.any { it.endsWith(":BLOCK") } == true) add("threat_block_match")
                if (result?.threatMatches?.any { it.endsWith(":CORRELATE") } == true) add("threat_correlate_match")
                if (scan.budgetLimited) add("scan_budget_limited")
                if (result != null && !scan.deepInspected && result.analysisMode == "DEEP") add("deep_scan_incomplete")
                addAll(containmentReason(userPackage, suspendedDuringScan, networkQuarantinedDuringScan))
            }.distinct().take(12)

            if (verdict == InstallGuardVerdict.PASS && holdStaged) {
                xdr.setQuarantined(packageName, false)
                holdStaged = false
            } else if (verdict != InstallGuardVerdict.PASS && userPackage && !holdStaged) {
                // A low-risk app may have been released after the fast verdict. Any later deep-scan
                // concern immediately reinstates authenticated containment before publishing XDR.
                holdStaged = xdr.setQuarantined(packageName, true)
            }
            val suspendedAfterVerdict = verdict != InstallGuardVerdict.PASS && holdStaged && resultPackageSuspended(packageName)
            val networkQuarantinedAfterVerdict = verdict != InstallGuardVerdict.PASS && holdStaged && NativeGaiaNet.packageEgressGateActive()
            xdr.ingestInstallGuard(
                packageName = packageName,
                verdict = verdict.name,
                riskScore = result?.riskScore ?: 0,
                reasonCodes = reasons,
                suspended = suspendedAfterVerdict,
                networkQuarantined = networkQuarantinedAfterVerdict,
                elapsedMs = scan.elapsedMs,
            )
        } finally {
            active.remove(packageName)
        }
    }

    /**
     * Privacy-Shield bridge: a recent MALICIOUS_TELEMETRY block prevents the fast-release path for
     * the next install/update and forces the bounded deep scan. It does not quarantine by itself.
     */
    fun ingestMaliciousTelemetry(
        packageName: String,
        domain: String,
        ruleId: String,
        now: Long = System.currentTimeMillis(),
    ) {
        if (!PACKAGE_PATTERN.matches(packageName) || packageName == appContext.packageName) return
        if (domain.isBlank() && ruleId.isBlank()) return
        telemetrySignals[packageName] = now
        while (telemetrySignals.size > MAX_TELEMETRY_SIGNALS) {
            val oldest = telemetrySignals.entries.minByOrNull { it.value } ?: break
            telemetrySignals.remove(oldest.key, oldest.value)
        }
    }

    private fun hasRecentMaliciousTelemetry(packageName: String): Boolean {
        val at = telemetrySignals[packageName] ?: return false
        return System.currentTimeMillis() - at < TELEMETRY_SIGNAL_TTL_MS
    }

    /**
     * Ingests the bounded provenance view of the latest install/update for a package.
     *
     * The assessment is normalized again here (duplicate-free, at most
     * [ProvenanceAssessment.MAX_FINDINGS] findings, riskScore 0..100, review flag only raised) so a
     * caller-constructed assessment cannot grow the state or downgrade a review requirement. The
     * stored assessment is advisory and never authorizes quarantine on its own.
     */
    fun ingestProvenance(
        packageName: String,
        assessment: ProvenanceAssessment,
        now: Long = System.currentTimeMillis(),
    ): Boolean {
        val safePackage = InstallPackageNames.normalize(packageName) ?: return false
        if (safePackage == appContext.packageName) return false
        val at = now.coerceAtLeast(0L)
        provenance[safePackage] = ProvenanceState(assessment.bounded(), at)
        pruneProvenance(at)
        return true
    }

    /** Returns the unexpired provenance assessment for [packageName], or null when none is known. */
    fun provenanceAssessment(
        packageName: String,
        now: Long = System.currentTimeMillis(),
    ): ProvenanceAssessment? {
        val safePackage = InstallPackageNames.normalize(packageName) ?: return null
        val state = provenance[safePackage] ?: return null
        if (now.coerceAtLeast(0L) - state.atMillis > PROVENANCE_TTL_MS) {
            provenance.remove(safePackage, state)
            return null
        }
        return state.assessment
    }

    /** SHA-256 of the APK set the bounded deep scan last inspected for [packageName], or null. */
    fun currentBinaryDigest(packageName: String): String? {
        val safePackage = InstallPackageNames.normalize(packageName) ?: return null
        return binaryDigests[safePackage]
    }

    /**
     * Reads bounded install-source facts from PackageManager, maps them to [InstallProvenanceInput]
     * through the pure [InstallProvenanceCollector] and ingests the advisory assessment.
     *
     * Only the package-change worker calls this (the broadcast receiver hands off through
     * `AppRuntime.executeBackground`); it is never executed on the main thread. Every failure is
     * surfaced as a bounded XDR event and the scan continues independently.
     */
    private fun captureInstallProvenance(
        packageName: String,
        update: Boolean,
        now: Long = System.currentTimeMillis(),
    ): Boolean {
        val safePackage = InstallPackageNames.normalize(packageName) ?: return false
        if (safePackage == appContext.packageName) return false
        val read = try {
            provenanceReader.read(safePackage, update)
        } catch (error: RuntimeException) {
            RuntimeFailureLog.nonCritical("install-provenance-read", error)
            emitProvenanceFailure(safePackage, "provenance_read_runtime_failure")
            return false
        }
        val facts = read.facts
        if (facts == null) {
            emitProvenanceFailure(safePackage, read.failureCode ?: "provenance_unavailable")
            return false
        }
        val baseline = persistedProvenanceBaseline(safePackage)
        val input = InstallProvenanceCollector.input(
            facts = facts,
            baseline = InstallProvenanceBaseline(
                installerPackage = baseline.installer,
                signerSha256 = baseline.signer,
                declaredPermissions = declaredPermissions[safePackage].orEmpty(),
            ),
            criticalPermissions = SENSITIVE_PERMISSIONS,
        )
        rememberDeclaredPermissions(safePackage, facts.declaredPermissions, now)
        val ingested = ingestProvenance(safePackage, InstallProvenancePolicy.assess(input), now)
        if (!ingested) emitProvenanceFailure(safePackage, "provenance_ingest_rejected")
        return ingested
    }

    private data class PersistedProvenanceBaseline(val installer: String?, val signer: String?)

    /**
     * Previous installer/signer come from the authenticated scanner package cache, i.e. from the
     * facts of the last completed inspection of this package. An unreadable cache degrades to "no
     * baseline"; it never fabricates continuity.
     */
    private fun persistedProvenanceBaseline(packageName: String): PersistedProvenanceBaseline {
        val cached = try {
            appRiskCache.load()[packageName]
        } catch (error: RuntimeException) {
            RuntimeFailureLog.nonCritical("install-provenance-cache", error)
            null
        }
        return PersistedProvenanceBaseline(installer = cached?.installer, signer = cached?.signerSha256)
    }

    private fun rememberDeclaredPermissions(packageName: String, declared: Set<String>, now: Long) {
        val bounded = declared.asSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
            .take(MAX_DECLARED_PERMISSIONS)
            .toCollection(LinkedHashSet())
        declaredPermissions[packageName] = bounded
        while (declaredPermissions.size > MAX_PROVENANCE_STATES) {
            val eldest = declaredPermissions.keys.firstOrNull { it != packageName } ?: break
            declaredPermissions.remove(eldest)
        }
        pruneProvenance(now.coerceAtLeast(0L))
    }

    private fun rememberBinaryDigest(packageName: String, digest: String?) {
        val safePackage = InstallPackageNames.normalize(packageName) ?: return
        val bounded = InstallQuarantineOperatorPolicy.normalizeBinaryDigest(digest) ?: return
        binaryDigests[safePackage] = bounded
        while (binaryDigests.size > MAX_PROVENANCE_STATES) {
            val eldest = binaryDigests.keys.firstOrNull { it != safePackage } ?: break
            binaryDigests.remove(eldest)
        }
    }

    private fun emitProvenanceFailure(packageName: String, code: String) {
        try {
            xdr.emit(
                category = XdrCategory.INTEGRITY,
                severity = XdrSeverity.LOW,
                source = "install-provenance",
                subject = packageName,
                title = "Install provenance unavailable",
                detail = "package=$packageName; code=${code.trim().take(64)}",
                riskPoints = PROVENANCE_FAILURE_RISK_POINTS,
                incidentKey = "install:$packageName",
                packageName = packageName,
                dedupeKey = "provenance:$packageName:${code.trim().take(64)}",
                dedupeMs = PROVENANCE_FAILURE_DEDUPE_MS,
            )
        } catch (error: RuntimeException) {
            RuntimeFailureLog.nonCritical("install-provenance-xdr", error)
        }
    }

    /**
     * Multi-family SBC corroboration is the only automatic quarantine authority.
     *
     * Returns true only for a valid, non-self package whose [sbc] result is corroborated by at
     * least [de.visiongaia.gedefense.mobile.core.SbcFusionEngine.MIN_CORROBORATING_FAMILIES]
     * distinct families and whose entity equals the package. A single family, a declared count
     * without matching families, an entity mismatch and a missing result all return false.
     */
    fun quarantineRecommendation(packageName: String, sbc: SbcFusionResult): Boolean =
        quarantineRecommendationDetail(packageName, sbc).recommended

    /**
     * Audit-capable variant of [quarantineRecommendation]. Provenance findings are attached as
     * review context; they never change [InstallGuardQuarantineRecommendation.recommended].
     */
    fun quarantineRecommendationDetail(
        packageName: String,
        sbc: SbcFusionResult,
    ): InstallGuardQuarantineRecommendation {
        val recommendation = InstallGuardQuarantinePolicy.evaluate(packageName, sbc, appContext.packageName)
        val assessment = provenanceAssessment(recommendation.packageName) ?: return recommendation
        val provenanceReasons = assessment.findings.asSequence().take(MAX_PROVENANCE_REASONS).map { it.code }.toList()
        return recommendation.copy(
            reasonCodes = (recommendation.reasonCodes + provenanceReasons)
                .distinct()
                .take(InstallGuardQuarantinePolicy.MAX_REASONS),
            provenanceRiskScore = assessment.riskScore,
            provenanceReview = assessment.requiresReview,
        )
    }

    /**
     * Bounded operator projection of the current quarantine for the Titan "Quarantine / Permit"
     * surface: package, SBC families/score, provenance reasons, active XDR rule ids, the inspected
     * binary digest and whether a PermitV1 is required (or cannot help at all).
     *
     * Read-only; it never releases, stages or widens a quarantine. At most
     * [InstallQuarantineOperatorSnapshot.MAX_ENTRIES] packages are returned.
     */
    fun quarantineOperatorSnapshot(
        now: Long = System.currentTimeMillis(),
    ): InstallQuarantineOperatorSnapshot {
        val at = now.coerceAtLeast(0L)
        val brokerAvailable = permits != null
        val snapshot = try {
            xdr.snapshot()
        } catch (error: RuntimeException) {
            RuntimeFailureLog.nonCritical("install-operator-snapshot", error)
            return InstallQuarantineOperatorSnapshot(emptyList(), false, brokerAvailable, at)
        }
        val quarantined = snapshot.quarantinedPackages.asSequence()
            .mapNotNull(InstallPackageNames::normalize)
            .distinct()
            .sorted()
            .take(InstallQuarantineOperatorSnapshot.MAX_ENTRIES)
            .toList()
        if (quarantined.isEmpty()) {
            return InstallQuarantineOperatorSnapshot(emptyList(), false, brokerAvailable, at)
        }
        val entries = quarantined.map { safePackage ->
            val sbcResult = sbc?.snapshot(safePackage)
            val recommendation = if (sbcResult != null) {
                quarantineRecommendationDetail(safePackage, sbcResult)
            } else {
                InstallGuardQuarantinePolicy.evaluate(safePackage, null, appContext.packageName)
            }
            InstallQuarantineOperatorPolicy.entry(
                recommendation = recommendation,
                sbc = sbcResult,
                activeRuleIds = activeRuleIdsFor(safePackage, snapshot.events),
                currentBinaryDigest = binaryDigests[safePackage],
            )
        }
        return InstallQuarantineOperatorPolicy.snapshot(
            entries = entries,
            truncated = snapshot.quarantinedPackages.size > entries.size,
            permitBrokerAvailable = brokerAvailable,
            generatedAtMillis = at,
        )
    }

    /**
     * Active rule ids for one package from the bounded XDR event window. Only the closed rule-carrying
     * fact keys and recorded forensic reason codes are taken; values are sanitized before they can
     * reach the PermitV1 non-suppressible check.
     */
    private fun activeRuleIdsFor(packageName: String, events: List<XdrEvent>): List<String> {
        val rules = LinkedHashSet<String>()
        for (event in events) {
            if (rules.size >= InstallQuarantineOperatorPolicy.MAX_RULES) break
            if (event.packageName != packageName) continue
            for (fact in event.forensicFacts) {
                if (fact.key == "xdr_rule" || fact.key == "privacy_rule" || fact.key == "sbc_family") {
                    rules += fact.value
                }
            }
            event.forensicReasons.forEach { rules += it.code }
        }
        return InstallQuarantineOperatorPolicy.sanitizeRuleIds(rules)
    }

    /**
     * RESPONSE-only audit projection for operator permit decisions. It never changes any policy or
     * quarantine state; it only makes the raw decision code visible in the authenticated event store.
     */
    fun auditPermitAction(
        packageName: String,
        permitId: String?,
        decision: String?,
        issued: Boolean,
        code: String,
        detail: String = "",
    ) {
        val safePackage = InstallPackageNames.normalize(packageName) ?: return
        try {
            xdr.emit(
                category = XdrCategory.RESPONSE,
                severity = if (issued) XdrSeverity.MEDIUM else XdrSeverity.HIGH,
                source = "install-permit",
                subject = safePackage,
                title = if (issued) "Install permit issued" else "Quarantine release denied",
                detail = "package=$safePackage; permit=${permitId?.take(96) ?: "none"}; " +
                    "decision=${decision?.take(24) ?: "none"}; code=${code.trim().take(64)}; detail=${detail.take(200)}",
                riskPoints = if (issued) 2 else 12,
                incidentKey = "app:$safePackage",
                packageName = safePackage,
                dedupeKey = "install-permit:$safePackage:${code.trim().take(48)}:$issued",
                dedupeMs = PERMIT_AUDIT_DEDUPE_MS,
            )
        } catch (error: RuntimeException) {
            RuntimeFailureLog.nonCritical("install-permit-xdr", error)
        }
    }

    /**
     * Explicit PermitV1 review path. Does not release anything; returns the fail-closed decision.
     *
     * A valid permit alone is never sufficient: the package must be quarantined, must not carry a
     * `MALWARE.*` or `XDR.SELF_TAMPER` signal, and must have multi-family SBC corroboration.
     */
    fun reviewQuarantineRelease(
        packageName: String,
        permitId: String?,
        sbc: SbcFusionResult?,
        activeRuleIds: Collection<String>,
        currentBinaryDigest: String? = null,
    ): InstallGuardReleaseReview = InstallGuardReleasePolicy.review(
        packageName = packageName,
        quarantined = xdr.isQuarantined(packageName),
        permits = permits,
        permitId = permitId,
        currentBinaryDigest = currentBinaryDigest,
        sbc = sbc,
        activeRuleIds = activeRuleIds,
    )

    /**
     * Explicit release path. The quarantine is removed only when [reviewQuarantineRelease] allows
     * it; every other outcome leaves the quarantine untouched. The removal itself is audited by
     * [XdrEngine.setQuarantined]; a denied review is audited as a bounded RESPONSE event. There is no
     * automatic or timer-based release.
     *
     * When [currentBinaryDigest] is omitted, the digest of the APK set the bounded deep scan actually
     * inspected for this package is used. It is never derived from the permit.
     */
    fun releaseQuarantinedPackage(
        packageName: String,
        permitId: String?,
        sbc: SbcFusionResult?,
        activeRuleIds: Collection<String>,
        currentBinaryDigest: String? = null,
    ): InstallGuardReleaseReview {
        val digest = currentBinaryDigest ?: this.currentBinaryDigest(packageName)
        val review = reviewQuarantineRelease(packageName, permitId, sbc, activeRuleIds, digest)
        if (!review.allowed) {
            auditPermitAction(
                packageName = packageName,
                permitId = permitId,
                decision = null,
                issued = false,
                code = review.reasonCodes.firstOrNull() ?: "quarantine_release_denied",
                detail = review.reasonCodes.joinToString(","),
            )
            return review
        }
        val released = try {
            xdr.setQuarantined(packageName, false)
        } catch (_: RuntimeException) {
            false
        }
        return if (released) {
            review
        } else {
            val failed = review.copy(
                allowed = false,
                reasonCodes = (review.reasonCodes + "quarantine_release_failed")
                    .distinct()
                    .take(InstallGuardReleaseReview.MAX_REASONS),
            )
            auditPermitAction(
                packageName = packageName,
                permitId = permitId,
                decision = null,
                issued = false,
                code = "quarantine_release_failed",
                detail = failed.reasonCodes.joinToString(","),
            )
            failed
        }
    }

    private fun pruneProvenance(now: Long) {
        provenance.entries.removeIf { (_, state) -> now - state.atMillis > PROVENANCE_TTL_MS }
        while (provenance.size > MAX_PROVENANCE_STATES) {
            val oldest = provenance.entries.minByOrNull { it.value.atMillis } ?: break
            provenance.remove(oldest.key, oldest.value)
        }
        while (declaredPermissions.size > MAX_PROVENANCE_STATES) {
            val eldest = declaredPermissions.keys.firstOrNull() ?: break
            declaredPermissions.remove(eldest)
        }
        while (binaryDigests.size > MAX_PROVENANCE_STATES) {
            val eldest = binaryDigests.keys.firstOrNull() ?: break
            binaryDigests.remove(eldest)
        }
    }

    fun activePackages(): Set<String> = active.keys.asSequence().take(MAX_ACTIVE_PACKAGES).toSet()

    fun activeStates(): List<InstallGuardActiveState> {
        val now = System.currentTimeMillis()
        return active.entries.asSequence()
            .map { (packageName, state) ->
                InstallGuardActiveState(
                    packageName = packageName,
                    stage = state.stage,
                    elapsedMs = (now - state.startedAtMillis).coerceAtLeast(0L),
                )
            }
            .sortedBy { it.packageName }
            .take(MAX_ACTIVE_PACKAGES)
            .toList()
    }

    private fun fastVerdictFor(scan: AppFastScanResult): InstallFastVerdict {
        val result = scan.result
        val risk = when (result?.riskLevel) {
            AppRiskLevel.SEVERE -> InstallFastRisk.SEVERE
            AppRiskLevel.HIGH -> InstallFastRisk.HIGH
            AppRiskLevel.REVIEW -> InstallFastRisk.REVIEW
            else -> InstallFastRisk.LOW
        }
        return InstallGuardPolicy.fastVerdict(
            InstallFastPolicyInput(
                resultAvailable = result != null,
                blockThreat = result?.threatMatches?.any { it.endsWith(":BLOCK") } == true,
                correlateThreat = result?.threatMatches?.any { it.endsWith(":CORRELATE") } == true,
                signerAvailable = result?.signerSha256 != null,
                signerContinuity = scan.signerContinuity,
                approvalStale = result?.approvalState == AppApprovalState.STALE,
                risk = risk,
            ),
        )
    }

    private fun verdictFor(result: AppRiskResult?, scan: AppPackageScanResult): InstallGuardVerdict {
        if (result == null) return InstallGuardVerdict.INCOMPLETE
        if (result.threatMatches.any { it.endsWith(":BLOCK") } || result.riskLevel == AppRiskLevel.SEVERE) {
            return InstallGuardVerdict.BLOCK
        }
        if (scan.budgetLimited || (result.analysisMode == "DEEP" && !scan.deepInspected)) return InstallGuardVerdict.INCOMPLETE
        if (result.threatMatches.any { it.endsWith(":CORRELATE") } || result.riskLevel == AppRiskLevel.HIGH || result.approvalState == AppApprovalState.STALE) {
            return InstallGuardVerdict.REVIEW
        }
        return InstallGuardVerdict.PASS
    }

    private fun shouldContainDuringScan(packageName: String): Boolean {
        val app = try {
            if (android.os.Build.VERSION.SDK_INT >= 33) {
                pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getApplicationInfo(packageName, 0)
            }
        } catch (_: PackageManager.NameNotFoundException) {
            return false
        } catch (_: RuntimeException) {
            return false
        }
        // Never auto-hold platform/system packages during an OTA or OEM component update. They are
        // still scanned and surfaced to XDR, but automatic suspension could destabilize boot.
        return app.flags and ApplicationInfo.FLAG_SYSTEM == 0
    }

    private fun containmentReason(
        userPackage: Boolean,
        actuallySuspended: Boolean,
        networkQuarantined: Boolean,
    ): List<String> = when {
        !userPackage -> emptyList()
        actuallySuspended && networkQuarantined -> listOf("device_owner_scan_hold", "full_flow_package_egress_gate")
        actuallySuspended -> listOf("device_owner_scan_hold")
        networkQuarantined -> listOf("full_flow_package_egress_gate")
        else -> listOf("package_specific_pre_egress_hold_unavailable")
    }

    private fun elapsedSinceStart(packageName: String): Long {
        val started = active[packageName]?.startedAtMillis ?: return 0L
        return (System.currentTimeMillis() - started).coerceAtLeast(0L)
    }

    private fun resultPackageSuspended(packageName: String): Boolean = try {
        AppRuntime.peek()?.titan?.isPackageSuspended(packageName) == true
    } catch (_: RuntimeException) {
        false
    }

    private data class ActiveScan(val startedAtMillis: Long, val stage: InstallGuardStage)

    private data class ProvenanceState(val assessment: ProvenanceAssessment, val atMillis: Long)

    private enum class InstallGuardVerdict { PASS, REVIEW, BLOCK, INCOMPLETE }

    companion object {
        private const val MAX_ACTIVE_PACKAGES = 32
        private const val MAX_TELEMETRY_SIGNALS = 256
        private const val TELEMETRY_SIGNAL_TTL_MS = 15L * 60L * 1000L
        private const val MAX_PROVENANCE_STATES = 128
        private const val MAX_PROVENANCE_REASONS = 4
        private const val MAX_DECLARED_PERMISSIONS = InstallProvenanceCollector.MAX_DECLARED_PERMISSIONS
        private const val PROVENANCE_FAILURE_RISK_POINTS = 4
        private const val PROVENANCE_FAILURE_DEDUPE_MS = 6L * 60L * 60L * 1000L
        private const val PERMIT_AUDIT_DEDUPE_MS = 2_000L
        private const val PROVENANCE_TTL_MS = 7L * 24L * 60L * 60L * 1000L
        private val PACKAGE_PATTERN = Regex("[A-Za-z0-9_]+(?:\\.[A-Za-z0-9_]+)+")
    }
}

/**
 * Bounded, read-only PackageManager adapter for install/update provenance.
 *
 * It reads exactly what the pure [InstallProvenancePolicy] needs and nothing else: install-source
 * identities (API 30+ `getInstallSourceInfo`, API 29 `getInstallerPackageName`), the APK signer
 * digest, declared permissions, debuggable/test-only flags, target SDK and whether the observation
 * is a first install or an update.
 *
 * The class performs no enforcement and no persistence. [InstallGuard] creates it lazily and only
 * calls it from the background package-change worker, never from the main thread or a broadcast
 * `onReceive` frame.
 */
internal class PackageInstallProvenanceReader(context: Context) {
    data class ReadResult(val facts: InstallProvenanceFacts?, val failureCode: String? = null)

    private val appContext = context.applicationContext
    private val pm = appContext.packageManager
    // Reuses the scanner's signer aggregation so the observed digest is byte-compatible with the
    // persisted AppPackageCacheRecord.signerSha256 baseline used for continuity.
    private val metadata = AppRiskMetadataAnalyzer(appContext)

    fun read(packageName: String, update: Boolean): ReadResult {
        val pkg = metadata.detailedPackageInfo(packageName)
            ?: return ReadResult(null, "provenance_package_unavailable")
        val app = pkg.applicationInfo
            ?: return ReadResult(null, "provenance_application_info_unavailable")
        val source = installSourceFacts(packageName)
            ?: return ReadResult(null, "provenance_install_source_unavailable")
        return ReadResult(
            facts = InstallProvenanceFacts(
                update = update,
                installerPackage = source.installer,
                sessionInstallerPackage = source.sessionInstaller,
                firstInstallerPackage = source.firstInstaller,
                signerSha256 = metadata.signerDigest(pkg),
                declaredPermissions = boundedPermissions(pkg.requestedPermissions),
                debuggable = app.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
                testOnly = app.flags and ApplicationInfo.FLAG_TEST_ONLY != 0,
                targetSdk = app.targetSdkVersion.takeIf { it > 0 },
            ),
        )
    }

    private data class InstallSourceFacts(
        val installer: String?,
        val sessionInstaller: String?,
        val firstInstaller: String?,
    )

    private fun installSourceFacts(packageName: String): InstallSourceFacts? = try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val info = pm.getInstallSourceInfo(packageName)
            InstallSourceFacts(
                installer = info.installingPackageName,
                sessionInstaller = info.initiatingPackageName,
                firstInstaller = info.originatingPackageName,
            )
        } else {
            @Suppress("DEPRECATION")
            val installer = pm.getInstallerPackageName(packageName)
            InstallSourceFacts(installer = installer, sessionInstaller = null, firstInstaller = null)
        }
    } catch (_: PackageManager.NameNotFoundException) {
        null
    } catch (error: RuntimeException) {
        RuntimeFailureLog.nonCritical("install-provenance-source", error)
        null
    }

    private fun boundedPermissions(permissions: Array<String>?): Set<String> = permissions.orEmpty().asSequence()
        .map { it.trim() }
        .filter { it.isNotEmpty() }
        .distinct()
        .take(MAX_PERMISSIONS)
        .toCollection(LinkedHashSet())

    companion object {
        private const val MAX_PERMISSIONS = InstallProvenanceCollector.MAX_DECLARED_PERMISSIONS
    }
}
