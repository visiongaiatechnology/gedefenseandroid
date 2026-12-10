package de.visiongaia.gedefense.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * JVM-only tests for the pure pre-install inspector gate.
 *
 * Covers the URI allowlist, MIME/size gates, APK magic/layout cross-check and signer/display
 * formatting. The Android [PreInstallInspectorActivity] itself is NOT_TESTED here (no Robolectric,
 * no instrumentation).
 */
class PreInstallUriPolicyTest {

    // ------------------------------------------------------------------ URI allowlist

    @Test
    fun acceptsMediaStoreContentUri() {
        val gate = PreInstallUriPolicy.validateContentUri("content://media/external/file/12345")
        assertTrue(gate is PreInstallUriPolicy.UriGate.Accepted)
        assertEquals("media", (gate as PreInstallUriPolicy.UriGate.Accepted).authority)
    }

    @Test
    fun acceptsDownloadProviderContentUri() {
        val gate = PreInstallUriPolicy.validateContentUri("content://com.android.providers.downloads.documents/document/msf%3A1000000060")
        assertTrue(gate is PreInstallUriPolicy.UriGate.Accepted)
    }

    @Test
    fun acceptsSafDocumentContentUri() {
        val gate = PreInstallUriPolicy.validateContentUri(
            "content://com.android.externalstorage.documents/document/primary%3ADownload%2Fapp.apk",
        )
        assertTrue(gate is PreInstallUriPolicy.UriGate.Accepted)
    }

    @Test
    fun acceptsQueryParameters() {
        val gate = PreInstallUriPolicy.validateContentUri("content://media/external/file/1?open=true")
        assertTrue(gate is PreInstallUriPolicy.UriGate.Accepted)
    }

    @Test
    fun rejectsNullAndEmpty() {
        assertEquals(PreInstallUriPolicy.UriRejection.EMPTY, rejectionOf(null))
        assertEquals(PreInstallUriPolicy.UriRejection.EMPTY, rejectionOf(""))
    }

    @Test
    fun rejectsFileScheme() {
        assertEquals(PreInstallUriPolicy.UriRejection.SCHEME_FORBIDDEN, rejectionOf("file:///sdcard/Download/app.apk"))
    }

    @Test
    fun rejectsNetworkSchemes() {
        assertEquals(PreInstallUriPolicy.UriRejection.SCHEME_FORBIDDEN, rejectionOf("https://example.com/app.apk"))
        assertEquals(PreInstallUriPolicy.UriRejection.SCHEME_FORBIDDEN, rejectionOf("http://example.com/app.apk"))
    }

    @Test
    fun rejectsUppercaseContentScheme() {
        assertEquals(PreInstallUriPolicy.UriRejection.SCHEME_FORBIDDEN, rejectionOf("CONTENT://media/external/file/1"))
    }

    @Test
    fun rejectsSchemeWithoutSeparator() {
        assertEquals(PreInstallUriPolicy.UriRejection.SCHEME_MISSING, rejectionOf("content:/media/external/file/1"))
        assertEquals(PreInstallUriPolicy.UriRejection.SCHEME_MISSING, rejectionOf("app.apk"))
    }

    @Test
    fun rejectsOverlongUri() {
        val overlong = "content://media/" + "a".repeat(PreInstallUriPolicy.MAX_URI_CHARS)
        assertEquals(PreInstallUriPolicy.UriRejection.TOO_LONG, rejectionOf(overlong))
    }

    @Test
    fun rejectsWhitespaceAndControlCharacters() {
        assertEquals(PreInstallUriPolicy.UriRejection.INVALID_CHARACTER, rejectionOf("content://media/file/1 2"))
        assertEquals(PreInstallUriPolicy.UriRejection.INVALID_CHARACTER, rejectionOf("content://media/file/1\n2"))
        assertEquals(PreInstallUriPolicy.UriRejection.INVALID_CHARACTER, rejectionOf("content://media/file/1\u00072"))
    }

    @Test
    fun rejectsMissingOrInvalidAuthority() {
        assertEquals(PreInstallUriPolicy.UriRejection.AUTHORITY_MISSING, rejectionOf("content:///etc/apk"))
        assertEquals(PreInstallUriPolicy.UriRejection.AUTHORITY_MISSING, rejectionOf("content://"))
        assertEquals(PreInstallUriPolicy.UriRejection.AUTHORITY_INVALID, rejectionOf("content://user@evil.example/x"))
        assertEquals(PreInstallUriPolicy.UriRejection.AUTHORITY_INVALID, rejectionOf("content://evil!example/x"))
        assertEquals(PreInstallUriPolicy.UriRejection.INVALID_CHARACTER, rejectionOf("content://evil example/x"))
    }

    @Test
    fun rejectsFragment() {
        assertEquals(PreInstallUriPolicy.UriRejection.FRAGMENT_PRESENT, rejectionOf("content://media/file/1#fragment"))
    }

    @Test
    fun rejectsRawTraversal() {
        assertEquals(PreInstallUriPolicy.UriRejection.PATH_TRAVERSAL, rejectionOf("content://media/../../etc/passwd"))
        assertEquals(PreInstallUriPolicy.UriRejection.PATH_TRAVERSAL, rejectionOf("content://media/..\\..\\windows"))
    }

    @Test
    fun rejectsEncodedTraversal() {
        assertEquals(PreInstallUriPolicy.UriRejection.PATH_TRAVERSAL, rejectionOf("content://media/%2e%2e/secret"))
        assertEquals(PreInstallUriPolicy.UriRejection.PATH_TRAVERSAL, rejectionOf("content://media/%2E%2E%2Fsecret"))
        assertEquals(PreInstallUriPolicy.UriRejection.PATH_TRAVERSAL, rejectionOf("content://media/a%2F..%2Fb"))
    }

    @Test
    fun rejectsDoubleEncodedTraversal() {
        assertEquals(PreInstallUriPolicy.UriRejection.PATH_TRAVERSAL, rejectionOf("content://media/%252e%252e/secret"))
    }

    @Test
    fun rejectsEncodedNullByte() {
        assertEquals(PreInstallUriPolicy.UriRejection.INVALID_CHARACTER, rejectionOf("content://media/file%00.apk"))
    }

    @Test
    fun rejectsMalformedPercentEscape() {
        assertEquals(PreInstallUriPolicy.UriRejection.MALFORMED_ESCAPE, rejectionOf("content://media/%zz.apk"))
        assertEquals(PreInstallUriPolicy.UriRejection.MALFORMED_ESCAPE, rejectionOf("content://media/%2"))
    }

    // ------------------------------------------------------------------ MIME gate

    @Test
    fun mimeGateAcceptsApkAndGenericContainers() {
        assertEquals(PreInstallUriPolicy.MimeGate.APK, PreInstallUriPolicy.mimeGate("application/vnd.android.package-archive"))
        assertEquals(
            PreInstallUriPolicy.MimeGate.APK,
            PreInstallUriPolicy.mimeGate("application/vnd.android.package-archive; charset=binary"),
        )
        assertEquals(PreInstallUriPolicy.MimeGate.GENERIC_CONTAINER, PreInstallUriPolicy.mimeGate("application/octet-stream"))
        assertEquals(PreInstallUriPolicy.MimeGate.GENERIC_CONTAINER, PreInstallUriPolicy.mimeGate("application/zip"))
        assertEquals(PreInstallUriPolicy.MimeGate.GENERIC_CONTAINER, PreInstallUriPolicy.mimeGate("application/x-zip-compressed"))
    }

    @Test
    fun mimeGateTreatsMissingTypeAsUnknown() {
        assertEquals(PreInstallUriPolicy.MimeGate.UNKNOWN, PreInstallUriPolicy.mimeGate(null))
        assertEquals(PreInstallUriPolicy.MimeGate.UNKNOWN, PreInstallUriPolicy.mimeGate(""))
        assertEquals(PreInstallUriPolicy.MimeGate.UNKNOWN, PreInstallUriPolicy.mimeGate("   "))
    }

    @Test
    fun mimeGateRejectsNonContainerTypes() {
        assertEquals(PreInstallUriPolicy.MimeGate.FORBIDDEN, PreInstallUriPolicy.mimeGate("image/png"))
        assertEquals(PreInstallUriPolicy.MimeGate.FORBIDDEN, PreInstallUriPolicy.mimeGate("video/mp4"))
        assertEquals(PreInstallUriPolicy.MimeGate.FORBIDDEN, PreInstallUriPolicy.mimeGate("text/plain"))
        assertEquals(PreInstallUriPolicy.MimeGate.FORBIDDEN, PreInstallUriPolicy.mimeGate("application/pdf"))
        assertEquals(PreInstallUriPolicy.MimeGate.FORBIDDEN, PreInstallUriPolicy.mimeGate("application/x-apk"))
    }

    // ------------------------------------------------------------------ size gate

    @Test
    fun declaredSizeGateAllowsUnknownAndCeiling() {
        assertTrue(PreInstallUriPolicy.isDeclaredSizeAllowed(null))
        assertTrue(PreInstallUriPolicy.isDeclaredSizeAllowed(0L))
        assertTrue(PreInstallUriPolicy.isDeclaredSizeAllowed(-1L))
        assertTrue(PreInstallUriPolicy.isDeclaredSizeAllowed(1L))
        assertTrue(PreInstallUriPolicy.isDeclaredSizeAllowed(PreInstallUriPolicy.MAX_APK_BYTES))
        assertFalse(PreInstallUriPolicy.isDeclaredSizeAllowed(PreInstallUriPolicy.MAX_APK_BYTES + 1L))
    }

    @Test
    fun copiedSizeGateEnforcesCeilingOnActualBytes() {
        assertFalse(PreInstallUriPolicy.isCopiedSizeAllowed(0L))
        assertFalse(PreInstallUriPolicy.isCopiedSizeAllowed(-1L))
        assertTrue(PreInstallUriPolicy.isCopiedSizeAllowed(1L))
        assertTrue(PreInstallUriPolicy.isCopiedSizeAllowed(PreInstallUriPolicy.MAX_APK_BYTES))
        assertFalse(PreInstallUriPolicy.isCopiedSizeAllowed(PreInstallUriPolicy.MAX_APK_BYTES + 1L))
    }

    @Test
    fun sizeLimitIs256MiB() {
        assertEquals(256L * 1024L * 1024L, PreInstallUriPolicy.MAX_APK_BYTES)
    }

    // ------------------------------------------------------------------ APK magic / layout

    @Test
    fun apkMagicRequiresZipLocalHeader() {
        assertTrue(PreInstallUriPolicy.hasApkMagic(byteArrayOf(0x50, 0x4B, 0x03, 0x04)))
        assertFalse(PreInstallUriPolicy.hasApkMagic(byteArrayOf(0x50, 0x4B, 0x05, 0x06)))
        assertFalse(PreInstallUriPolicy.hasApkMagic(byteArrayOf(0x50, 0x4B, 0x03)))
        assertFalse(PreInstallUriPolicy.hasApkMagic(byteArrayOf(0x50, 0x4B, 0x07, 0x08)))
        assertFalse(PreInstallUriPolicy.hasApkMagic("PK".toByteArray()))
        assertFalse(PreInstallUriPolicy.hasApkMagic(ByteArray(0)))
    }

    @Test
    fun apkLayoutRequiresSingleRootManifest() {
        assertTrue(PreInstallUriPolicy.isApkArchiveLayout(listOf("AndroidManifest.xml", "classes.dex", "resources.arsc")))
        assertTrue(PreInstallUriPolicy.isApkArchiveLayout(listOf("AndroidManifest.xml")))
        assertFalse(PreInstallUriPolicy.isApkArchiveLayout(listOf("classes.dex")))
        assertFalse(PreInstallUriPolicy.isApkArchiveLayout(listOf("assets/AndroidManifest.xml", "classes.dex")))
        assertFalse(PreInstallUriPolicy.isApkArchiveLayout(listOf("AndroidManifest.xml", "AndroidManifest.xml")))
        assertFalse(PreInstallUriPolicy.isApkArchiveLayout(emptyList()))
    }

    @Test
    fun apkLayoutRejectsOversizedEntryDirectory() {
        val entries = ArrayList<String>(PreInstallUriPolicy.MAX_ARCHIVE_ENTRIES + 1)
        entries += "AndroidManifest.xml"
        repeat(PreInstallUriPolicy.MAX_ARCHIVE_ENTRIES) { entries += "assets/f$it" }
        assertFalse(PreInstallUriPolicy.isApkArchiveLayout(entries))
    }

    // ------------------------------------------------------------------ signer format

    @Test
    fun signerFingerprintIsCanonicalizedToLowercaseHex() {
        assertEquals("a".repeat(64), PreInstallUriPolicy.normalizeSha256("A".repeat(64)))
        assertEquals("0123456789abcdef".repeat(4), PreInstallUriPolicy.normalizeSha256("0123456789ABCDEF".repeat(4)))
        assertNull(PreInstallUriPolicy.normalizeSha256("a".repeat(63)))
        assertNull(PreInstallUriPolicy.normalizeSha256("a".repeat(65)))
        assertNull(PreInstallUriPolicy.normalizeSha256("g".repeat(64)))
        assertNull(PreInstallUriPolicy.normalizeSha256(null))
        assertNull(PreInstallUriPolicy.normalizeSha256(""))
    }

    @Test
    fun signerDisplayFormatIsUppercaseColonGrouped() {
        val fingerprint = "ab".repeat(32)
        val display = PreInstallUriPolicy.formatSha256Display(fingerprint)
        assertEquals(95, display!!.length)
        assertTrue(display.startsWith("AB:AB:AB:"))
        assertEquals("AB:CD:EF", PreInstallUriPolicy.formatSha256Display("abcdef" + "0".repeat(58))!!.take(8))
        assertNull(PreInstallUriPolicy.formatSha256Display("not-a-fingerprint"))
    }

    // ------------------------------------------------------------------ display name

    @Test
    fun displayNameKeepsPlainFileName() {
        assertEquals("app-release.apk", PreInstallUriPolicy.sanitizeDisplayName("app-release.apk"))
    }

    @Test
    fun displayNameDropsPathSegments() {
        assertEquals("passwd", PreInstallUriPolicy.sanitizeDisplayName("../../etc/passwd"))
        assertEquals("evil.apk", PreInstallUriPolicy.sanitizeDisplayName("..\\..\\evil.apk"))
        assertEquals("app.apk", PreInstallUriPolicy.sanitizeDisplayName("Download/app.apk"))
    }

    @Test
    fun displayNameRejectsDotOnlyNamesAndBlanks() {
        assertNull(PreInstallUriPolicy.sanitizeDisplayName(null))
        assertNull(PreInstallUriPolicy.sanitizeDisplayName(""))
        assertNull(PreInstallUriPolicy.sanitizeDisplayName("   "))
        assertNull(PreInstallUriPolicy.sanitizeDisplayName("."))
        assertNull(PreInstallUriPolicy.sanitizeDisplayName(".."))
    }

    @Test
    fun displayNameStripsControlAndBidiCharacters() {
        assertEquals("bad.apk", PreInstallUriPolicy.sanitizeDisplayName("\u0000bad\u0007.apk"))
        assertEquals("gnp.apk", PreInstallUriPolicy.sanitizeDisplayName("\u202egnp.apk"))
        assertEquals("app.apk", PreInstallUriPolicy.sanitizeDisplayName("app\u200e.apk"))
    }

    @Test
    fun displayNameIsLengthCapped() {
        val cleaned = PreInstallUriPolicy.sanitizeDisplayName("a".repeat(500))
        assertEquals(PreInstallUriPolicy.MAX_DISPLAY_NAME_CHARS, cleaned!!.length)
    }

    // ------------------------------------------------------------------ ZIP central directory gate

    @Test
    fun centralDirectoryGateAcceptsBoundedArchive() {
        val tail = eocd(entries = 3, cdSize = 150, cdOffset = 100)
        val gate = PreInstallUriPolicy.checkCentralDirectory(tail, fileSize = (100 + 150 + tail.size).toLong())
        assertTrue(gate is PreInstallUriPolicy.ZipDirectoryGate.Accepted)
        assertEquals(3, (gate as PreInstallUriPolicy.ZipDirectoryGate.Accepted).entryCount)
    }

    @Test
    fun centralDirectoryGateAcceptsRecordBeforeComment() {
        val comment = ByteArray(7) { 'c'.code.toByte() }
        val tail = eocd(entries = 2, cdSize = 100, cdOffset = 50, comment = comment)
        val gate = PreInstallUriPolicy.checkCentralDirectory(tail, fileSize = (50 + 100 + tail.size).toLong())
        assertTrue(gate is PreInstallUriPolicy.ZipDirectoryGate.Accepted)
    }

    @Test
    fun centralDirectoryGateRejectsMissingRecord() {
        val gate = PreInstallUriPolicy.checkCentralDirectory(ByteArray(22), fileSize = 64L)
        assertEquals(PreInstallUriPolicy.ZipDirectoryRejection.MISSING_EOCD, (gate as PreInstallUriPolicy.ZipDirectoryGate.Rejected).reason)
    }

    @Test
    fun centralDirectoryGateRejectsTruncatedTail() {
        val gate = PreInstallUriPolicy.checkCentralDirectory(ByteArray(10), fileSize = 100L)
        assertEquals(PreInstallUriPolicy.ZipDirectoryRejection.TRUNCATED, (gate as PreInstallUriPolicy.ZipDirectoryGate.Rejected).reason)
    }

    @Test
    fun centralDirectoryGateRejectsEntryLimit() {
        val tail = eocd(entries = PreInstallUriPolicy.MAX_ARCHIVE_ENTRIES + 1, cdSize = 100, cdOffset = 10)
        val gate = PreInstallUriPolicy.checkCentralDirectory(tail, fileSize = (110 + tail.size).toLong())
        assertEquals(PreInstallUriPolicy.ZipDirectoryRejection.ENTRY_LIMIT, (gate as PreInstallUriPolicy.ZipDirectoryGate.Rejected).reason)
    }

    @Test
    fun centralDirectoryGateRejectsOversizedCentralDirectory() {
        val tail = eocd(entries = 3, cdSize = PreInstallUriPolicy.MAX_CENTRAL_DIRECTORY_BYTES + 1, cdOffset = 0)
        val gate = PreInstallUriPolicy.checkCentralDirectory(tail, fileSize = PreInstallUriPolicy.MAX_CENTRAL_DIRECTORY_BYTES + 1 + tail.size)
        assertEquals(PreInstallUriPolicy.ZipDirectoryRejection.DIRECTORY_SIZE_LIMIT, (gate as PreInstallUriPolicy.ZipDirectoryGate.Rejected).reason)
    }

    @Test
    fun centralDirectoryGateRejectsZip64AndMultiDisk() {
        val zip64 = eocd(entries = 0xffff, cdSize = 100, cdOffset = 0)
        assertEquals(
            PreInstallUriPolicy.ZipDirectoryRejection.UNSUPPORTED_ZIP64,
            (PreInstallUriPolicy.checkCentralDirectory(zip64, 500L) as PreInstallUriPolicy.ZipDirectoryGate.Rejected).reason,
        )
        val multiDisk = eocd(entries = 2, cdSize = 100, cdOffset = 0, disk = 1)
        assertEquals(
            PreInstallUriPolicy.ZipDirectoryRejection.MULTI_DISK,
            (PreInstallUriPolicy.checkCentralDirectory(multiDisk, 500L) as PreInstallUriPolicy.ZipDirectoryGate.Rejected).reason,
        )
    }

    @Test
    fun centralDirectoryGateRejectsOffsetOutsideFile() {
        val tail = eocd(entries = 2, cdSize = 100, cdOffset = 4_000_000)
        val gate = PreInstallUriPolicy.checkCentralDirectory(tail, fileSize = 400L)
        assertEquals(PreInstallUriPolicy.ZipDirectoryRejection.OFFSET_INVALID, (gate as PreInstallUriPolicy.ZipDirectoryGate.Rejected).reason)
    }

    @Test
    fun centralDirectoryTailWindowCoversMaxComment() {
        // EOCD (22 bytes) plus maximum ZIP comment must still fit the bounded tail window.
        assertEquals(22 + 65_535, PreInstallUriPolicy.EOCD_TAIL_BYTES)
    }

    private fun eocd(
        entries: Int,
        cdSize: Long,
        cdOffset: Long,
        comment: ByteArray = ByteArray(0),
        disk: Int = 0,
        cdDisk: Int = 0,
        entriesOnDisk: Int = entries,
    ): ByteArray {
        val out = ByteArray(22 + comment.size)
        putInt(out, 0, 0x06054b50)
        putShort(out, 4, disk)
        putShort(out, 6, cdDisk)
        putShort(out, 8, entriesOnDisk)
        putShort(out, 10, entries)
        putInt(out, 12, cdSize.toInt())
        putInt(out, 16, cdOffset.toInt())
        putShort(out, 20, comment.size)
        comment.copyInto(out, 22)
        return out
    }

    private fun putShort(out: ByteArray, offset: Int, value: Int) {
        out[offset] = (value and 0xff).toByte()
        out[offset + 1] = ((value ushr 8) and 0xff).toByte()
    }

    private fun putInt(out: ByteArray, offset: Int, value: Int) {
        putShort(out, offset, value and 0xffff)
        putShort(out, offset + 2, (value ushr 16) and 0xffff)
    }

    private fun rejectionOf(raw: String?): PreInstallUriPolicy.UriRejection? {
        val gate = PreInstallUriPolicy.validateContentUri(raw)
        return (gate as? PreInstallUriPolicy.UriGate.Rejected)?.reason
    }
}
