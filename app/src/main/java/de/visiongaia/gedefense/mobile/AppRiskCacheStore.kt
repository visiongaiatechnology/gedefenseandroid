package de.visiongaia.gedefense.mobile

import android.content.Context

internal class AppRiskCacheStore(context: Context) {
    private val cache = ScannerStateCache(context)

    fun load(): Map<String, AppPackageCacheRecord> = cache.loadAppPackages()

    fun save(records: Collection<AppPackageCacheRecord>) = cache.saveAppPackages(records)
}
