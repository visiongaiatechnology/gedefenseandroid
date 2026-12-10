package de.visiongaia.gedefense.mobile

/** Package baseline reconciliation: install/update/signer/permission drift becomes XDR evidence. */

internal fun XdrEngine.ingestPackageChange(change: PackageBaselineStore.Change) {
    val pkg = change.packageName
    when {
        change.old == null && change.current != null -> emit(
            XdrCategory.PACKAGE, XdrSeverity.LOW, "package-monitor", pkg,
            "New application installed", "version=${change.current.versionCode}", 8,
            "app:$pkg", pkg, "install:$pkg:${change.current.versionCode}", 60_000L,
        )
        change.old != null && change.current == null -> emit(
            XdrCategory.PACKAGE, XdrSeverity.INFO, "package-monitor", pkg,
            "Application removed", "last_version=${change.old.versionCode}", 0,
            "app:$pkg", pkg, "remove:$pkg:${change.old.versionCode}", 60_000L,
        )
        change.old != null && change.current != null -> emit(
            XdrCategory.PACKAGE, XdrSeverity.INFO, "package-monitor", pkg,
            "Application changed", "version=${change.old.versionCode}->${change.current.versionCode}", 2,
            "app:$pkg", pkg, "update:$pkg:${change.current.versionCode}", 60_000L,
        )
    }
    if (change.signerChanged) {
        // Replace any stale signer-only event before recording the new disposition. Legitimate
        // APK Signature Scheme v3 proof-of-rotation must not remain as a historic 100/100 alert.
        store.removeEvents("signer:$pkg:", "package-monitor")
        when {
            change.signerRotationTrusted -> emit(
                XdrCategory.SIGNER, XdrSeverity.INFO, "package-monitor", pkg,
                "Signing certificate rotation verified",
                "Android reports a verified signing-certificate lineage containing the previous signer.", 0,
                "app:$pkg", pkg, "signer:$pkg:${change.current?.signerSha256}:verified-rotation", 24L * 60L * 60L * 1000L,
            )
            change.signerChangeReviewOnly -> emit(
                XdrCategory.SIGNER, XdrSeverity.MEDIUM, "package-monitor", pkg,
                "System package signer transition",
                "A system or updated-system package changed signer outside the legacy baseline. Treat as context and rely on package verification plus device integrity signals for escalation.", 14,
                "app:$pkg", pkg, "signer:$pkg:${change.current?.signerSha256}:system-review", 24L * 60L * 60L * 1000L,
            )
            else -> emit(
                XdrCategory.SIGNER, XdrSeverity.CRITICAL, "package-monitor", pkg,
                "Signing certificate changed", "The package signer differs from the previous baseline without a verified rotation lineage.", 88,
                "app:$pkg", pkg, "signer:$pkg:${change.current?.signerSha256}", 24L * 60L * 60L * 1000L,
            )
        }
    }
    val sensitiveRequested = change.newlyRequested.filterTo(linkedSetOf()) { it in SENSITIVE_PERMISSIONS }
    if (sensitiveRequested.isNotEmpty()) {
        val score = (18 + sensitiveRequested.size * 5).coerceAtMost(45)
        emit(
            XdrCategory.PERMISSION, if (score >= 35) XdrSeverity.HIGH else XdrSeverity.MEDIUM, "package-monitor", pkg,
            "Sensitive permission drift", "new_requested=${sensitiveRequested.joinToString(",").take(700)}", score,
            "app:$pkg", pkg, "permreq:$pkg:${sensitiveRequested.sorted().joinToString(",")}", 60L * 60L * 1000L,
        )
    }
    val sensitiveGranted = change.newlyGranted.filterTo(linkedSetOf()) { it in SENSITIVE_PERMISSIONS }
    if (sensitiveGranted.isNotEmpty()) {
        val score = (22 + sensitiveGranted.size * 6).coerceAtMost(50)
        emit(
            XdrCategory.PERMISSION, if (score >= 35) XdrSeverity.HIGH else XdrSeverity.MEDIUM, "package-monitor", pkg,
            "Sensitive permission granted", "new_granted=${sensitiveGranted.joinToString(",").take(700)}", score,
            "app:$pkg", pkg, "permgrant:$pkg:${sensitiveGranted.sorted().joinToString(",")}", 60L * 60L * 1000L,
        )
    }
    if (change.newCapabilities.isNotEmpty()) {
        val critical = change.newCapabilities.any { it in HIGH_RISK_CAPABILITIES }
        emit(
            XdrCategory.PERMISSION, if (critical) XdrSeverity.HIGH else XdrSeverity.MEDIUM, "package-monitor", pkg,
            "New privileged capability", "new_capabilities=${change.newCapabilities.sorted().joinToString(",")}",
            if (critical) 38 else 24, "app:$pkg", pkg,
            "cap:$pkg:${change.newCapabilities.sorted().joinToString(",")}", 60L * 60L * 1000L,
        )
    }
}

internal fun XdrEngine.pruneTrustedSignerEvents() {
    if (!store.integrityOk() || !baselines.integrityOk()) return
    val packages = store.snapshot(512).events.asSequence()
        .filter { it.source == "package-monitor" && it.category == XdrCategory.SIGNER }
        .mapNotNull { it.packageName }
        .distinct()
        .take(64)
        .toList()
    packages.forEach { pkg ->
        val context = baselines.currentSignerContext(pkg) ?: return@forEach
        if (context.verifiedRotationLineage || context.systemPackage) {
            store.removeEvents("signer:$pkg:", "package-monitor")
        }
    }
}
