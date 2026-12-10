package de.visiongaia.gedefense.mobile.titan.privilege

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.content.pm.ProviderInfo
import android.database.Cursor
import android.net.Uri
import android.os.Build
import android.os.Bundle
import moe.shizuku.api.BinderContainer

/**
 * Receives the Shizuku service binder over ContentProvider IPC. The provider is guarded by the
 * platform `INTERACT_ACROSS_USERS_FULL` permission and never stores credentials.
 */
class TitanShizukuProvider : ContentProvider() {
    override fun attachInfo(context: Context, info: ProviderInfo) {
        super.attachInfo(context, info)
        check(!info.multiprocess) { "android:multiprocess must be false" }
        check(info.exported) { "android:exported must be true" }
    }

    override fun onCreate(): Boolean = true

    override fun call(method: String, arg: String?, extras: Bundle?): Bundle? {
        return when (method) {
            METHOD_SEND_BINDER -> {
                if (extras == null) return null
                extras.classLoader = BinderContainer::class.java.classLoader
                val container = extractContainer(extras)
                val binder = container?.binder
                val context = context
                if (binder != null && context != null) {
                    TitanShizukuClient.onBinderReceived(binder, context.packageName)
                }
                Bundle()
            }

            METHOD_GET_BINDER -> {
                val binder = TitanShizukuClient.currentBinder() ?: return null
                Bundle().apply { putParcelable(EXTRA_BINDER, BinderContainer(binder)) }
            }

            else -> null
        }
    }

    @Suppress("DEPRECATION")
    private fun extractContainer(extras: Bundle): BinderContainer? = try {
        if (Build.VERSION.SDK_INT >= 33) {
            extras.getParcelable(EXTRA_BINDER, BinderContainer::class.java)
        } else {
            extras.getParcelable(EXTRA_BINDER)
        }
    } catch (_: Throwable) {
        null
    }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor? = null

    override fun getType(uri: Uri): String? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0
    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?,
    ): Int = 0

    companion object {
        const val METHOD_SEND_BINDER = "sendBinder"
        const val METHOD_GET_BINDER = "getBinder"
        const val EXTRA_BINDER = "moe.shizuku.privileged.api.intent.extra.BINDER"
    }
}
