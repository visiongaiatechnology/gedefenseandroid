package de.visiongaia.gedefense.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DexApiTriageTest {
    @Test
    fun rejectsNonDex() {
        assertEquals(emptyList<DexApiTriage.ApiSignal>(), DexApiTriage.scan("not a dex".toByteArray()))
    }

    @Test
    fun detectsRuntimeExecAndDexClassLoader() {
        val dex = dexHeader() + "Ljava/lang/Runtime;->exec".toByteArray() + "Ldalvik/system/DexClassLoader;".toByteArray()
        val signals = DexApiTriage.scan(dex)
        assertTrue(signals.any { it.api == "Runtime.exec" })
        assertTrue(signals.any { it.api == "DexClassLoader" })
    }

    @Test
    fun detectsAccessibilityAndJni() {
        val dex = dexHeader() +
            "Landroid/accessibilityservice/AccessibilityService;".toByteArray() +
            "Ljava/lang/System;->loadLibrary".toByteArray()
        val signals = DexApiTriage.scan(dex)
        assertTrue(signals.any { it.api == "AccessibilityService" })
        assertTrue(signals.any { it.api == "JNI.loadLibrary" })
    }

    @Test
    fun supportsDexVersion039() {
        val dex = byteArrayOf('d'.code.toByte(), 'e'.code.toByte(), 'x'.code.toByte(), '\n'.code.toByte()) +
            "039".toByteArray() + byteArrayOf(0) + "Ljava/lang/ProcessBuilder;".toByteArray()
        val signals = DexApiTriage.scan(dex)
        assertTrue(signals.any { it.api == "ProcessBuilder" })
    }

    private fun dexHeader(): ByteArray =
        byteArrayOf('d'.code.toByte(), 'e'.code.toByte(), 'x'.code.toByte(), '\n'.code.toByte()) +
            "035".toByteArray() + byteArrayOf(0)
}
