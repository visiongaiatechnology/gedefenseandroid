package de.visiongaia.gedefense.mobile

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.view.Gravity
import android.view.View
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import java.io.File
import java.io.FileInputStream
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.ZipFile

// STATUS: PLATIN
/**
 * Read-only pre-install APK inspector for `ACTION_VIEW` (content:// APK) and the system document
 * picker. It reports package metadata, signer SHA-256 and [PreInstallInspectorPolicy] findings and
 * never installs, deletes or modifies anything and performs no network action.
 *
 * Boundaries: [PreInstallUriPolicy] rejects non-content schemes and traversal before any read; the
 * candidate is copied into app-private cache through a bounded stream (max 256 MiB), verified with
 * APK magic + ZIP layout, parsed from that copy only and deleted afterwards; the window is secured
 * with FLAG_SECURE and API 31+ overlay hiding via [VgtWindowInsets.configureSystemBars].
 */
class PreInstallInspectorActivity : Activity() {

    private lateinit var rootLayout: LinearLayout
    private lateinit var contentHost: LinearLayout
    private var stageText: TextView? = null
    private var lastUri: String? = null
    private var lastDeliveredBy: String? = null
    private var executor: ThreadPoolExecutor? = null
    private val generation = AtomicInteger(0)

    @Volatile private var worker: Thread? = null
    @Volatile private var stagedFile: File? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        VgtWindowInsets.configureSystemBars(window)
        setContentView(buildUi())
        val restored = savedInstanceState?.getString(STATE_URI)
        if (restored != null) startInspection(restored, savedInstanceState.getString(STATE_DELIVERED_BY))
        else handleIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        stopWorker()
        handleIntent(intent)
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString(STATE_URI, lastUri)
        outState.putString(STATE_DELIVERED_BY, lastDeliveredBy)
    }

    override fun onDestroy() {
        stopWorker()
        executor?.shutdownNow()
        executor = null
        super.onDestroy()
    }

    private fun buildUi(): View {
        val root = FrameLayout(this).apply { setBackgroundColor(GeDefenseUi.bg) }
        root.addView(CyberBackgroundView(this), FrameLayout.LayoutParams(-1, -1))
        val scroll = ScrollView(this).apply { clipToPadding = false; overScrollMode = View.OVER_SCROLL_NEVER }
        VgtUiPerformance.bindScroll(scroll)
        val header = VgtUiComponents.screenHeader(this, getString(R.string.preinstall_title), getString(R.string.preinstall_subtitle))
        rootLayout = column {
            setPadding(dp(24), dp(18), dp(24), dp(40))
            addView(header)
        }
        GeDefenseUi.addVerticalGap(rootLayout, this, 16)
        contentHost = column {}
        rootLayout.addView(contentHost)
        scroll.addView(rootLayout, FrameLayout.LayoutParams(-1, -2))
        root.addView(scroll, FrameLayout.LayoutParams(-1, -1))
        root.setOnApplyWindowInsetsListener { _, insets ->
            val safe = VgtWindowInsets.safeArea(insets)
            rootLayout.setPadding(dp(24) + safe.left, dp(18) + safe.top, dp(24) + safe.right, dp(40) + safe.bottom)
            insets
        }
        root.post { root.requestApplyInsets() }
        return root
    }

    private fun handleIntent(intent: Intent?) {
        val data = intent?.dataString
        if (intent?.action != Intent.ACTION_VIEW || data.isNullOrBlank()) {
            renderIdle(getString(R.string.preinstall_idle_body))
            return
        }
        startInspection(data, deliveredByPackage())
    }

    private fun startInspection(rawUri: String, deliveredBy: String?) {
        val gate = PreInstallUriPolicy.validateContentUri(rawUri)
        lastUri = rawUri
        lastDeliveredBy = deliveredBy
        if (gate is PreInstallUriPolicy.UriGate.Rejected) {
            renderError(uriErrorMessage(gate.reason), gate.reason.name)
            return
        }
        stopWorker()
        renderWorking(getString(R.string.preinstall_stage_read))
        val run = generation.get()
        try {
            executor().execute { inspect(rawUri, deliveredBy, run) }
        } catch (_: RejectedExecutionException) {
            renderError(getString(R.string.preinstall_error_busy), "INSPECTION_BUSY")
        }
    }

    private fun executor(): ThreadPoolExecutor = executor ?: BoundedExecutors.direct("gedefense-preinstall").also { executor = it }

    private fun stopWorker() {
        generation.incrementAndGet()
        worker?.interrupt()
        worker = null
        stagedFile?.let { file -> try { file.delete() } catch (error: SecurityException) { RuntimeFailureLog.nonCritical("preinstall-cleanup", error) } }
        stagedFile = null
    }

    private fun inspect(rawUri: String, deliveredBy: String?, run: Int) {
        worker = Thread.currentThread()
        var staged: File? = null
        try {
            val uri = Uri.parse(rawUri)
            if (uri.scheme != "content") throw fail(R.string.preinstall_error_scheme, "URI_SCHEME")
            val authority = uri.authority ?: throw fail(R.string.preinstall_error_authority, "URI_AUTHORITY")
            val mimeType = try { contentResolver.getType(uri) } catch (_: RuntimeException) { null }
            if (PreInstallUriPolicy.mimeGate(mimeType) == PreInstallUriPolicy.MimeGate.FORBIDDEN) {
                throw InspectionFailure(getString(R.string.preinstall_error_mime, mimeType ?: "-"), "MIME_TYPE")
            }
            if (!PreInstallUriPolicy.isDeclaredSizeAllowed(queryDeclaredSize(uri))) throw fail(R.string.preinstall_error_size, "DECLARED_SIZE")
            val directory = File(cacheDir, INSPECT_DIRECTORY)
            if (!directory.isDirectory && !directory.mkdirs()) throw fail(R.string.preinstall_error_io, "CACHE_UNAVAILABLE")
            staged = File.createTempFile("apk-", ".tmp", directory)
            stagedFile = staged
            val copy = copyBounded(uri, staged, run)
            if (copy.bytes <= 0L) throw fail(R.string.preinstall_error_empty, "FILE_EMPTY")
            postStage(run, getString(R.string.preinstall_stage_metadata))
            if (!PreInstallUriPolicy.hasApkMagic(readHeader(staged))) throw fail(R.string.preinstall_error_not_apk, "APK_MAGIC")
            val directoryGate = zipDirectoryGate(staged, run)
            if (directoryGate is PreInstallUriPolicy.ZipDirectoryGate.Rejected) {
                throw fail(R.string.preinstall_error_archive_limits, "ARCHIVE_DIRECTORY_${directoryGate.reason.name}")
            }
            if (!PreInstallUriPolicy.isApkArchiveLayout(listArchiveEntries(staged, run))) throw fail(R.string.preinstall_error_not_apk, "APK_LAYOUT")
            var archive = archiveInfo(staged.absolutePath, ARCHIVE_FLAGS) ?: throw fail(R.string.preinstall_error_metadata, "ARCHIVE_METADATA")
            var signers = signerDigests(archive)
            if (signers.isEmpty()) {
                archiveInfo(staged.absolutePath, LEGACY_SIGNATURE_FLAGS)?.let { legacy -> archive = legacy; signers = signerDigests(legacy) }
            }
            postStage(run, getString(R.string.preinstall_stage_policy))
            postResult(run, buildOutcome(uri, authority, rawUri, deliveredBy, archive, signers, copy))
        } catch (_: InspectionCancelled) {
            // Generation already advanced; no stale state is posted.
        } catch (failure: InspectionFailure) {
            postFailure(run, failure.userMessage, failure.code)
        } catch (_: SecurityException) {
            postFailure(run, getString(R.string.preinstall_error_access), "ACCESS_DENIED")
        } catch (_: FileNotFoundException) {
            postFailure(run, getString(R.string.preinstall_error_io), "FILE_NOT_FOUND")
        } catch (_: IOException) {
            postFailure(run, getString(R.string.preinstall_error_io), "IO_FAILURE")
        } catch (error: Throwable) {
            RuntimeFailureLog.nonCritical("preinstall-inspector", error)
            postFailure(run, getString(R.string.preinstall_error_unexpected), "INSPECTION_FAILED")
        } finally {
            worker = null
            stagedFile = null
            if (staged != null && !staged.delete() && staged.exists()) {
                RuntimeFailureLog.nonCritical("preinstall-cleanup", IOException("staged_apk_delete_failed"))
            }
        }
    }

    private fun buildOutcome(
        uri: Uri,
        authority: String,
        rawUri: String,
        deliveredBy: String?,
        archive: PackageInfo,
        candidateSigners: List<String>,
        copy: CopyResult,
    ): InspectionOutcome {
        val packageName = archive.packageName.orEmpty()
        val app = archive.applicationInfo
        val installed = installedPackage(packageName)
        val facts = PreInstallFacts(
            packageName = packageName,
            candidateSigners = candidateSigners,
            installedSigners = installed?.let(::signerDigests).orEmpty(),
            installedPackageName = installed?.packageName,
            installerPackage = installerFact(installed?.packageName, deliveredBy),
            declaredPermissions = archive.requestedPermissions?.asSequence()?.filterNotNull()?.filter { it.isNotBlank() }?.toSet().orEmpty(),
            debuggable = app != null && (app.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0,
            targetSdk = app?.targetSdkVersion ?: 0,
        )
        return InspectionOutcome(
            rawUri = rawUri,
            displayName = PreInstallUriPolicy.sanitizeDisplayName(queryDisplayName(uri)) ?: getString(R.string.preinstall_unknown_apk),
            authority = authority,
            sizeBytes = copy.bytes,
            fileSha256 = copy.sha256,
            facts = facts,
            inspection = PreInstallInspectorPolicy.inspect(facts),
            installedVersion = installed?.versionName,
            deliveredBy = deliveredBy,
        )
    }

    private fun copyBounded(uri: Uri, target: File, run: Int): CopyResult {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(PreInstallUriPolicy.COPY_CHUNK_BYTES)
        var total = 0L
        val source = contentResolver.openInputStream(uri) ?: throw fail(R.string.preinstall_error_io, "STREAM_UNAVAILABLE")
        source.use { input ->
            FileOutputStream(target).use { sink ->
                while (true) {
                    if (run != generation.get() || Thread.currentThread().isInterrupted) throw InspectionCancelled()
                    val read = input.read(buffer)
                    if (read < 0) break
                    if (read == 0) continue
                    total += read
                    if (!PreInstallUriPolicy.isCopiedSizeAllowed(total)) throw fail(R.string.preinstall_error_size, "COPY_SIZE")
                    digest.update(buffer, 0, read)
                    sink.write(buffer, 0, read)
                }
                sink.flush()
            }
        }
        return CopyResult(total, hex(digest.digest()))
    }

    private fun queryDeclaredSize(uri: Uri): Long? = try {
        contentResolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)?.use { cursor ->
            if (!cursor.moveToFirst()) {
                null
            } else {
                val index = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (index < 0 || cursor.isNull(index)) null else cursor.getLong(index)
            }
        }
    } catch (_: RuntimeException) {
        null
    }

    private fun queryDisplayName(uri: Uri): String? = try {
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            if (!cursor.moveToFirst()) {
                null
            } else {
                val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (index < 0 || cursor.isNull(index)) null else cursor.getString(index)
            }
        }
    } catch (_: RuntimeException) {
        null
    }

    private fun readHeader(file: File): ByteArray {
        val header = ByteArray(4)
        FileInputStream(file).use { input ->
            var read = 0
            while (read < header.size) {
                val count = input.read(header, read, header.size - read)
                if (count < 0) break
                read += count
            }
            if (read < header.size) return ByteArray(0)
        }
        return header
    }

    private fun zipDirectoryGate(file: File, run: Int): PreInstallUriPolicy.ZipDirectoryGate {
        val length = file.length()
        val tailSize = minOf(length, PreInstallUriPolicy.EOCD_TAIL_BYTES.toLong()).toInt()
        if (tailSize < 22) return PreInstallUriPolicy.ZipDirectoryGate.Rejected(PreInstallUriPolicy.ZipDirectoryRejection.TRUNCATED)
        val tail = ByteArray(tailSize)
        try {
            RandomAccessFile(file, "r").use { input ->
                if (run != generation.get()) throw InspectionCancelled()
                input.seek(length - tailSize)
                input.readFully(tail)
            }
        } catch (cancelled: InspectionCancelled) {
            throw cancelled
        } catch (_: IOException) {
            return PreInstallUriPolicy.ZipDirectoryGate.Rejected(PreInstallUriPolicy.ZipDirectoryRejection.TRUNCATED)
        }
        return PreInstallUriPolicy.checkCentralDirectory(tail, length)
    }

    private fun listArchiveEntries(file: File, run: Int): List<String> {
        val names = ArrayList<String>(64)
        try {
            ZipFile(file).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    if (run != generation.get()) throw InspectionCancelled()
                    names += entries.nextElement().name
                    if (names.size > PreInstallUriPolicy.MAX_ARCHIVE_ENTRIES) throw fail(R.string.preinstall_error_archive, "ARCHIVE_ENTRIES")
                }
            }
        } catch (cancelled: InspectionCancelled) {
            throw cancelled
        } catch (_: java.util.zip.ZipException) {
            throw fail(R.string.preinstall_error_archive, "ARCHIVE_INVALID")
        } catch (_: IOException) {
            throw fail(R.string.preinstall_error_archive, "ARCHIVE_INVALID")
        }
        return names
    }

    private fun archiveInfo(path: String, flags: Int): PackageInfo? = try {
        if (Build.VERSION.SDK_INT >= 33) {
            packageManager.getPackageArchiveInfo(path, PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            @Suppress("DEPRECATION")
            packageManager.getPackageArchiveInfo(path, flags)
        }
    } catch (_: RuntimeException) { null }

    private fun installedInfo(packageName: String): PackageInfo? = try {
        if (Build.VERSION.SDK_INT >= 33) {
            packageManager.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(INSTALLED_FLAGS.toLong()))
        } else {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(packageName, INSTALLED_FLAGS)
        }
    } catch (_: Exception) { null }

    private fun installedPackage(packageName: String): PackageInfo? {
        if (packageName.isBlank()) return null
        installedInfo(packageName)?.let { return it }
        // Case-variant spoofing: the policy checks for an installed twin that differs only by case.
        val twin = try {
            installedPackagesLight().firstOrNull { it.packageName.equals(packageName, ignoreCase = true) }?.packageName
        } catch (_: RuntimeException) { null }
        return twin?.let(::installedInfo)
    }

    private fun installedPackagesLight(): List<PackageInfo> = if (Build.VERSION.SDK_INT >= 33) {
        packageManager.getInstalledPackages(PackageManager.PackageInfoFlags.of(0L))
    } else {
        @Suppress("DEPRECATION")
        packageManager.getInstalledPackages(0)
    }

    private fun installerFact(installedPackageName: String?, deliveredBy: String?): String? {
        if (deliveredBy != null) {
            val origin = OfflineForensicsParser.classifyInstaller(deliveredBy)
            if (origin == OfflineForensicsParser.InstallerOrigin.STORE || origin == OfflineForensicsParser.InstallerOrigin.SYSTEM_INSTALLER) {
                return deliveredBy
            }
        }
        // Arbitrary delivery apps are shown separately instead of being misreported as the installer.
        return installedPackageName?.let(::installSource)
    }

    private fun installSource(packageName: String): String? = try {
        if (Build.VERSION.SDK_INT >= 30) {
            packageManager.getInstallSourceInfo(packageName).installingPackageName
        } else {
            @Suppress("DEPRECATION")
            packageManager.getInstallerPackageName(packageName)
        }
    } catch (_: RuntimeException) { null }

    private fun deliveredByPackage(): String? {
        val referrer = try { getReferrer() } catch (_: RuntimeException) { null } ?: return null
        if (referrer.scheme != "android-app") return null
        val candidate = referrer.host ?: return null
        if (candidate == packageName) return null
        return try {
            packageManager.getApplicationInfo(candidate, 0)
            candidate
        } catch (_: Exception) { null }
    }

    @Suppress("DEPRECATION")
    private fun signerDigests(pkg: PackageInfo): List<String> {
        val info = pkg.signingInfo
        val certificates = info?.apkContentsSigners?.takeIf { it.isNotEmpty() }
            ?: info?.signingCertificateHistory?.takeIf { it.isNotEmpty() }
            ?: pkg.signatures
        if (certificates.isNullOrEmpty()) return emptyList()
        return certificates.mapNotNull { certificate -> digest(certificate.toByteArray()) }.distinct().sorted()
    }

    private fun digest(bytes: ByteArray): String? = try {
        hex(MessageDigest.getInstance("SHA-256").digest(bytes))
    } catch (_: Exception) { null }

    private fun hex(bytes: ByteArray): String {
        val out = CharArray(bytes.size * 2)
        var cursor = 0
        for (byte in bytes) {
            val value = byte.toInt() and 0xff
            out[cursor++] = HEX[value ushr 4]
            out[cursor++] = HEX[value and 0x0f]
        }
        return String(out)
    }

    private fun renderIdle(body: String) {
        contentHost.removeAllViews()
        contentHost.addView(heroCard(getString(R.string.preinstall_idle_title), body, GeDefenseUi.gold, VgtIcon.POLICY))
        gap(16)
        contentHost.addView(GeDefenseUi.actionButton(this, getString(R.string.preinstall_pick), goldStyle = true) { openApkPicker() })
        gap(16)
        contentHost.addView(noteCard())
    }

    private fun renderWorking(stage: String) {
        stageText = null
        contentHost.removeAllViews()
        contentHost.addView(column {
            background = GeDefenseUi.glassPanelBackground(this@PreInstallInspectorActivity, accent = GeDefenseUi.cyan, radius = 20)
            setPadding(dp(20), dp(22), dp(20), dp(22))
            addView(ProgressBar(this@PreInstallInspectorActivity).apply { indeterminateTintList = ColorStateList.valueOf(GeDefenseUi.cyan) }, llp(dp(42), dp(42)))
            addView(text(getString(R.string.preinstall_scanning), 17f, bold = true).apply { setPadding(0, dp(14), 0, 0) })
            val stageView = text(stage, 10f, GeDefenseUi.textMuted).apply { setPadding(0, dp(6), 0, 0) }
            stageText = stageView
            addView(stageView)
        })
        gap(14)
        contentHost.addView(GeDefenseUi.actionButton(this, getString(R.string.preinstall_cancel), destructive = true) { cancelInspection() })
    }

    private fun renderResult(outcome: InspectionOutcome) {
        stageText = null
        contentHost.removeAllViews()
        contentHost.addView(verdictCard(outcome))
        gap(16)
        val findings = outcome.inspection.findings
        if (findings.isEmpty()) {
            contentHost.addView(noteCard(R.string.preinstall_clean_title, GeDefenseUi.green, R.string.preinstall_clean_body))
        } else {
            contentHost.addView(GeDefenseUi.sectionTitle(this, getString(R.string.preinstall_findings_title, findings.size)))
            gap(10)
            findings.forEachIndexed { index, finding ->
                if (index > 0) gap(8)
                contentHost.addView(findingCard(finding))
            }
        }
        gap(16)
        contentHost.addView(factsCard(outcome))
        gap(16)
        contentHost.addView(permissionsCard(outcome.facts.declaredPermissions))
        gap(16)
        contentHost.addView(noteCard())
        gap(16)
        val actions = row {
            addView(GeDefenseUi.actionButton(this@PreInstallInspectorActivity, getString(R.string.preinstall_retry)) { startInspection(outcome.rawUri, outcome.deliveredBy) }, llp(0, -2, 1f))
            addView(GeDefenseUi.actionButton(this@PreInstallInspectorActivity, getString(R.string.preinstall_pick_other)) { openApkPicker() }, llp(0, -2, 1f, dp(10)))
        }
        contentHost.addView(actions)
    }

    private fun renderError(message: String, code: String) {
        stageText = null
        contentHost.removeAllViews()
        contentHost.addView(heroCard(getString(R.string.preinstall_error_title), message, GeDefenseUi.red, VgtIcon.ALERT))
        gap(8)
        contentHost.addView(GeDefenseUi.monoTextView(this, code, 8.8f, GeDefenseUi.textDim))
        val retryUri = lastUri
        if (retryUri != null) {
            gap(16)
            contentHost.addView(GeDefenseUi.actionButton(this, getString(R.string.preinstall_retry), goldStyle = true) { startInspection(retryUri, lastDeliveredBy) })
        }
        gap(10)
        contentHost.addView(GeDefenseUi.actionButton(this, getString(R.string.preinstall_pick_other)) { openApkPicker() })
        gap(16)
        contentHost.addView(noteCard())
    }

    private fun verdictCard(outcome: InspectionOutcome): View {
        val accent = severityColor(outcome.inspection.highestSeverity)
        return column {
            background = GeDefenseUi.glassPanelBackground(this@PreInstallInspectorActivity, accent = accent, radius = 20)
            setPadding(dp(20), dp(20), dp(20), dp(20))
            addView(row {
                addView(VgtUiComponents.iconWell(this@PreInstallInspectorActivity, VgtIcon.POLICY, accent, 40))
                addView(column {
                    setPadding(dp(12), 0, 0, 0)
                    addView(GeDefenseUi.pill(this@PreInstallInspectorActivity, getString(R.string.preinstall_verdict_count, outcome.inspection.findings.size), accent))
                    addView(text(verdictTitle(outcome.inspection.highestSeverity), 16f, bold = true).apply { setPadding(0, dp(8), 0, 0) })
                }, llp(0, -2, 1f))
            })
            addView(text(outcome.displayName, 13f, bold = true).apply { setPadding(0, dp(14), 0, 0); maxLines = 2 })
            addView(GeDefenseUi.monoTextView(this@PreInstallInspectorActivity, getString(R.string.preinstall_hero_meta, GeDefenseUi.formatBytes(outcome.sizeBytes), outcome.facts.packageName.ifBlank { getString(R.string.preinstall_value_unknown) }), 9.2f, GeDefenseUi.textDim).apply { setPadding(0, dp(4), 0, 0); maxLines = 2 })
        }
    }

    private fun findingCard(finding: PreInstallInspectorPolicy.Finding): View {
        val accent = severityColor(finding.severity)
        return column {
            background = GeDefenseUi.softPanelBackground(this@PreInstallInspectorActivity, 14, accent)
            setPadding(dp(16), dp(13), dp(16), dp(13))
            addView(row {
                addView(GeDefenseUi.pill(this@PreInstallInspectorActivity, severityLabel(finding.severity), accent))
                addView(GeDefenseUi.monoTextView(this@PreInstallInspectorActivity, finding.code, 8.6f, GeDefenseUi.textDim), llp(0, -2, 1f, dp(10)))
            })
            addView(text(findingReason(finding), 10.2f).apply { setPadding(0, dp(8), 0, 0) })
        }
    }

    private fun factsCard(outcome: InspectionOutcome): View {
        val facts = outcome.facts
        val rows = ArrayList<View>(12)
        rows += factRow(getString(R.string.preinstall_meta_package), facts.packageName.ifBlank { getString(R.string.preinstall_value_unknown) }, mono = true)
        rows += factRow(getString(R.string.preinstall_meta_size), GeDefenseUi.formatBytes(outcome.sizeBytes))
        rows += factRow(getString(R.string.preinstall_meta_target_sdk), if (facts.targetSdk > 0) facts.targetSdk.toString() else getString(R.string.preinstall_value_unknown))
        rows += factRow(getString(R.string.preinstall_meta_debuggable), getString(if (facts.debuggable) R.string.preinstall_value_yes else R.string.preinstall_value_no))
        rows += factRow(getString(R.string.preinstall_meta_installed), when {
            facts.installedPackageName == null -> getString(R.string.preinstall_not_installed)
            outcome.installedVersion != null -> getString(R.string.preinstall_installed_version, outcome.installedVersion)
            else -> getString(R.string.preinstall_value_yes)
        })
        if (facts.candidateSigners.isEmpty()) {
            rows += factRow(getString(R.string.preinstall_meta_signer), getString(R.string.preinstall_value_unknown))
        } else {
            for (signer in facts.candidateSigners) {
                rows += factRow(getString(R.string.preinstall_meta_signer), PreInstallUriPolicy.formatSha256Display(signer) ?: signer, mono = true)
            }
        }
        rows += factRow(getString(R.string.preinstall_meta_file_hash), outcome.fileSha256, mono = true)
        rows += factRow(getString(R.string.preinstall_meta_install_source), facts.installerPackage ?: getString(R.string.preinstall_value_unknown), mono = true)
        if (outcome.deliveredBy != null) rows += factRow(getString(R.string.preinstall_meta_delivered_by), outcome.deliveredBy, mono = true)
        rows += factRow(getString(R.string.preinstall_meta_uri_source), outcome.authority, mono = true)
        return sectionCard(getString(R.string.preinstall_facts_title), VgtIcon.EVIDENCE, GeDefenseUi.cyan, *rows.toTypedArray())
    }

    private fun permissionsCard(permissions: Set<String>): View {
        val sorted = permissions.sorted()
        val shown = sorted.take(MAX_PERMISSIONS_SHOWN)
        val body = if (sorted.isEmpty()) getString(R.string.preinstall_permissions_none) else buildString {
            shown.forEachIndexed { index, permission -> if (index > 0) append('\n'); append(permission) }
            if (sorted.size > shown.size) append('\n').append(getString(R.string.preinstall_permissions_more, sorted.size - shown.size))
        }
        return sectionCard(
            getString(R.string.preinstall_permissions_title, sorted.size),
            VgtIcon.POLICY,
            GeDefenseUi.gold,
            GeDefenseUi.monoTextView(this, body, 8.8f, GeDefenseUi.textMuted),
        )
    }

    private fun noteCard(): View = noteCard(R.string.preinstall_notes_title, GeDefenseUi.gold, R.string.preinstall_note_no_install, R.string.preinstall_note_static, R.string.preinstall_note_cache)

    private fun noteCard(title: Int, accent: Int, vararg bodies: Int): View = sectionCard(
        getString(title),
        VgtIcon.SHIELD,
        accent,
        *bodies.map { body -> text(getString(body), 9.4f, GeDefenseUi.textMuted) }.toTypedArray(),
    )

    private fun heroCard(title: String, body: String, accent: Int, icon: VgtIcon): View = column {
        background = GeDefenseUi.glassPanelBackground(this@PreInstallInspectorActivity, accent = accent, radius = 20)
        setPadding(dp(20), dp(20), dp(20), dp(20))
        addView(VgtUiComponents.iconWell(this@PreInstallInspectorActivity, icon, accent, 40))
        addView(text(title, 17f, bold = true).apply { setPadding(0, dp(12), 0, 0) })
        addView(text(body, 10f, GeDefenseUi.textMuted).apply { setPadding(0, dp(6), 0, 0) })
    }

    private fun sectionCard(title: String, icon: VgtIcon, accent: Int, vararg views: View): View = column {
        background = GeDefenseUi.softPanelBackground(this@PreInstallInspectorActivity, 16, accent)
        setPadding(dp(18), dp(15), dp(18), dp(15))
        addView(row {
            addView(VgtUiComponents.iconWell(this@PreInstallInspectorActivity, icon, accent, 26), llp(dp(26), dp(26)))
            addView(text(title, 10.5f, bold = true), llp(0, -2, 1f, dp(10)))
        })
        views.forEachIndexed { index, view -> addView(view, LinearLayout.LayoutParams(-1, -2).apply { topMargin = if (index == 0) dp(10) else dp(8) }) }
    }

    private fun factRow(label: String, value: String, mono: Boolean = false): View = column {
        addView(text(label, 8.8f, GeDefenseUi.textDim))
        addView(if (mono) GeDefenseUi.monoTextView(this@PreInstallInspectorActivity, value, 9.4f, GeDefenseUi.text) else text(value, 10.2f))
    }

    @Suppress("DEPRECATION")
    private fun openApkPicker() {
        val picker = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = PreInstallUriPolicy.APK_MIME_TYPE
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        try {
            startActivityForResult(picker, REQUEST_OPEN_APK)
        } catch (_: ActivityNotFoundException) {
            renderError(getString(R.string.preinstall_error_picker), "PICKER_UNAVAILABLE")
        } catch (_: SecurityException) {
            renderError(getString(R.string.preinstall_error_picker), "PICKER_DENIED")
        }
    }

    @Suppress("DEPRECATION")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQUEST_OPEN_APK) return
        if (resultCode != RESULT_OK) {
            renderIdle(getString(R.string.preinstall_cancelled))
            return
        }
        val rawUri = data?.dataString
        if (rawUri.isNullOrBlank()) renderError(getString(R.string.preinstall_error_uri), "PICKER_EMPTY") else startInspection(rawUri, null)
    }

    private fun postStage(run: Int, text: String) = runOnUiThread { if (isCurrent(run)) stageText?.text = text }
    private fun postResult(run: Int, outcome: InspectionOutcome) = runOnUiThread { if (isCurrent(run)) renderResult(outcome) }
    private fun postFailure(run: Int, message: String, code: String) = runOnUiThread { if (isCurrent(run)) renderError(message, code) }
    private fun isCurrent(run: Int): Boolean = run == generation.get() && !isFinishing && !isDestroyed

    private fun uriErrorMessage(reason: PreInstallUriPolicy.UriRejection): String = getString(
        when (reason) {
            PreInstallUriPolicy.UriRejection.SCHEME_MISSING,
            PreInstallUriPolicy.UriRejection.SCHEME_FORBIDDEN,
            -> R.string.preinstall_error_scheme
            PreInstallUriPolicy.UriRejection.PATH_TRAVERSAL -> R.string.preinstall_error_traversal
            PreInstallUriPolicy.UriRejection.AUTHORITY_MISSING,
            PreInstallUriPolicy.UriRejection.AUTHORITY_INVALID,
            -> R.string.preinstall_error_authority
            else -> R.string.preinstall_error_malformed
        },
    )

    private fun severityColor(severity: PreInstallSeverity?): Int = when (severity) {
        PreInstallSeverity.CRITICAL -> GeDefenseUi.red
        PreInstallSeverity.HIGH -> GeDefenseUi.orange
        PreInstallSeverity.REVIEW -> GeDefenseUi.gold
        PreInstallSeverity.INFO -> GeDefenseUi.cyan
        null -> GeDefenseUi.green
    }

    private fun severityLabel(severity: PreInstallSeverity): String = getString(when (severity) {
        PreInstallSeverity.CRITICAL -> R.string.preinstall_sev_critical
        PreInstallSeverity.HIGH -> R.string.preinstall_sev_high
        PreInstallSeverity.REVIEW -> R.string.preinstall_sev_review
        PreInstallSeverity.INFO -> R.string.preinstall_sev_info
    })

    private fun verdictTitle(severity: PreInstallSeverity?): String = getString(when (severity) {
        PreInstallSeverity.CRITICAL -> R.string.preinstall_verdict_critical
        PreInstallSeverity.HIGH -> R.string.preinstall_verdict_high
        PreInstallSeverity.REVIEW -> R.string.preinstall_verdict_review
        null -> R.string.preinstall_verdict_clear
        else -> R.string.preinstall_verdict_info
    })

    private fun findingReason(finding: PreInstallInspectorPolicy.Finding): String = when (finding.code) {
        "apk_package_name_invalid" -> getString(R.string.preinstall_finding_apk_package_name_invalid)
        "apk_package_name_case_collision" -> getString(R.string.preinstall_finding_apk_package_name_case_collision)
        "apk_package_name_collision" -> getString(R.string.preinstall_finding_apk_package_name_collision)
        "apk_signer_missing" -> getString(R.string.preinstall_finding_apk_signer_missing)
        "apk_signer_changed" -> getString(R.string.preinstall_finding_apk_signer_changed)
        "apk_signer_baseline_missing" -> getString(R.string.preinstall_finding_apk_signer_baseline_missing)
        "apk_installer_unknown" -> getString(R.string.preinstall_finding_apk_installer_unknown)
        "apk_installer_third_party" -> getString(R.string.preinstall_finding_apk_installer_third_party)
        "apk_installer_sideload" -> getString(R.string.preinstall_finding_apk_installer_sideload)
        "apk_accessibility_overlay" -> getString(R.string.preinstall_finding_apk_accessibility_overlay)
        "apk_accessibility_sms" -> getString(R.string.preinstall_finding_apk_accessibility_sms)
        "apk_device_admin_ui_control" -> getString(R.string.preinstall_finding_apk_device_admin_ui_control)
        "apk_accessibility_install" -> getString(R.string.preinstall_finding_apk_accessibility_install)
        "apk_overlay_install" -> getString(R.string.preinstall_finding_apk_overlay_install)
        "apk_sms_network" -> getString(R.string.preinstall_finding_apk_sms_network)
        "apk_surveillance_stack" -> getString(R.string.preinstall_finding_apk_surveillance_stack)
        "apk_debuggable" -> getString(R.string.preinstall_finding_apk_debuggable)
        "apk_target_sdk_unknown" -> getString(R.string.preinstall_finding_apk_target_sdk_unknown)
        "apk_target_sdk_old" -> getString(R.string.preinstall_finding_apk_target_sdk_old, PreInstallInspectorPolicy.MIN_TARGET_SDK)
        else -> getString(R.string.preinstall_finding_unmapped, finding.code, finding.reason)
    }

    private fun fail(messageRes: Int, code: String): InspectionFailure = InspectionFailure(getString(messageRes), code)

    private fun text(value: String, size: Float, color: Int = GeDefenseUi.text, bold: Boolean = false): TextView =
        GeDefenseUi.textView(this, value, size, color, bold)

    private fun column(block: LinearLayout.() -> Unit): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        block()
    }

    private fun row(block: LinearLayout.() -> Unit): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        block()
    }

    private fun llp(width: Int, height: Int, weight: Float = 0f, marginStartPx: Int = 0): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(width, height).apply {
            this.weight = weight
            marginStart = marginStartPx
        }

    private fun gap(value: Int) = GeDefenseUi.addVerticalGap(contentHost, this, value)

    private fun dp(value: Int): Int = GeDefenseUi.dp(this, value)

    private fun cancelInspection() {
        stopWorker()
        renderIdle(getString(R.string.preinstall_cancelled))
    }

    private data class CopyResult(val bytes: Long, val sha256: String)

    private data class InspectionOutcome(
        val rawUri: String,
        val displayName: String,
        val authority: String,
        val sizeBytes: Long,
        val fileSha256: String,
        val facts: PreInstallFacts,
        val inspection: PreInstallInspectorPolicy.Inspection,
        val installedVersion: String?,
        val deliveredBy: String?,
    )

    private class InspectionFailure(val userMessage: String, val code: String) : RuntimeException(code)

    private class InspectionCancelled : RuntimeException()

    companion object {
        private const val STATE_URI = "preinstall.state.uri"
        private const val STATE_DELIVERED_BY = "preinstall.state.delivered_by"
        private const val REQUEST_OPEN_APK = 0x5049
        private const val INSPECT_DIRECTORY = "preinstall-inspect"
        private const val MAX_PERMISSIONS_SHOWN = 24
        private const val HEX = "0123456789abcdef"

        // GET_SIGNING_CERTIFICATES is the required signer source. GET_SIGNATURES is only a legacy
        // fallback for v1-only archives whose SigningInfo is empty on older platform versions.
        private val ARCHIVE_FLAGS = PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES

        @Suppress("DEPRECATION")
        private val LEGACY_SIGNATURE_FLAGS = PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNATURES

        private val INSTALLED_FLAGS = PackageManager.GET_SIGNING_CERTIFICATES
    }
}
