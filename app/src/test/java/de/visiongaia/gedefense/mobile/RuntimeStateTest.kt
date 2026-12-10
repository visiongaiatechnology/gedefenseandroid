package de.visiongaia.gedefense.mobile

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RuntimeStateTest {
    private class MemoryPreferences : SharedPreferences {
        private val values = HashMap<String, Any?>()

        @Synchronized
        override fun getAll(): MutableMap<String, *> = HashMap(values)

        @Synchronized
        override fun getString(key: String, defValue: String?): String? =
            (values[key] as? String) ?: defValue

        @Synchronized
        override fun getStringSet(key: String, defValues: MutableSet<String>?): MutableSet<String>? =
            (values[key] as? MutableSet<String>) ?: defValues

        @Synchronized
        override fun getInt(key: String, defValue: Int): Int = (values[key] as? Int) ?: defValue

        @Synchronized
        override fun getLong(key: String, defValue: Long): Long = (values[key] as? Long) ?: defValue

        @Synchronized
        override fun getFloat(key: String, defValue: Float): Float = (values[key] as? Float) ?: defValue

        @Synchronized
        override fun getBoolean(key: String, defValue: Boolean): Boolean =
            (values[key] as? Boolean) ?: defValue

        @Synchronized
        override fun contains(key: String): Boolean = values.containsKey(key)

        override fun edit(): SharedPreferences.Editor = Editor()

        override fun registerOnSharedPreferenceChangeListener(
            listener: SharedPreferences.OnSharedPreferenceChangeListener?,
        ) = Unit

        override fun unregisterOnSharedPreferenceChangeListener(
            listener: SharedPreferences.OnSharedPreferenceChangeListener?,
        ) = Unit

        private inner class Editor : SharedPreferences.Editor {
            private val pending = HashMap<String, Any?>()
            private var clearFirst = false

            override fun putString(key: String, value: String?): SharedPreferences.Editor = apply {
                pending[key] = value
            }

            override fun putStringSet(key: String, values: MutableSet<String>?): SharedPreferences.Editor = apply {
                pending[key] = values
            }

            override fun putInt(key: String, value: Int): SharedPreferences.Editor = apply {
                pending[key] = value
            }

            override fun putLong(key: String, value: Long): SharedPreferences.Editor = apply {
                pending[key] = value
            }

            override fun putFloat(key: String, value: Float): SharedPreferences.Editor = apply {
                pending[key] = value
            }

            override fun putBoolean(key: String, value: Boolean): SharedPreferences.Editor = apply {
                pending[key] = value
            }

            override fun remove(key: String): SharedPreferences.Editor = apply {
                pending.remove(key)
                values.remove(key)
            }

            override fun clear(): SharedPreferences.Editor = apply { clearFirst = true }

            override fun commit(): Boolean {
                synchronized(this@MemoryPreferences) {
                    if (clearFirst) values.clear()
                    values.putAll(pending)
                }
                return true
            }

            override fun apply() {
                commit()
            }
        }
    }

    private class FakeContext(private val preferences: SharedPreferences) : ContextWrapper(null) {
        private val root = File(System.getProperty("java.io.tmpdir"), "gedefense-runtime-state-test")

        override fun getApplicationContext(): Context = this
        override fun getSharedPreferences(name: String, mode: Int): SharedPreferences = preferences
        override fun getFilesDir(): File = root
        override fun getNoBackupFilesDir(): File = root
        override fun getPackageName(): String = "de.visiongaia.gedefense.mobile.test"
    }

    @Test
    fun defaultsAndDurableMutationsRemainBounded() {
        val state = RuntimeState(FakeContext(MemoryPreferences()))
        assertTrue(state.awaitPersistenceReady(2_000L))
        assertEquals(ProtectionMode.FULL_FLOW_BETA, state.protectionMode())
        assertEquals("OFF", state.lastVpnStatus())

        state.setVpnStatus("  FULL_GUARDED  ", "  reason  ")
        assertEquals("FULL_GUARDED", state.lastVpnStatus())
        assertEquals("reason", state.lastVpnReason())

        state.recordXdrPersistenceFailure("write_failed")
        assertEquals(1L, state.xdrPersistenceFailureCount())
        assertEquals("write_failed", state.lastXdrPersistenceFailure())
    }

    @Test
    fun idleDegradedEvidenceCanBeClearedButNotWhileVpnIsActive() {
        val state = RuntimeState(FakeContext(MemoryPreferences()))
        assertTrue(state.awaitPersistenceReady(2_000L))
        state.setVpnStatus("DEGRADED_EVIDENCE", "evidence_io_failure")
        state.setVpnActive(true)
        assertEquals(false, state.clearEvidenceDegradeIfIdle())
        state.setVpnActive(false)
        assertEquals(true, state.clearEvidenceDegradeIfIdle())
        assertEquals("OFF", state.lastVpnStatus())
    }
}
