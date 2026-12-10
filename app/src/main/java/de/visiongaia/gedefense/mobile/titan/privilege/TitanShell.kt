package de.visiongaia.gedefense.mobile.titan.privilege

import android.content.Context

/**
 * Level-2 privileged shell boundary. There is deliberately no `sh`/`su` and no arbitrary command
 * string: callers pass an allowlisted program plus argv, and failure degrades to Level 1 (`partial`).
 */
class TitanShell(private val context: Context) {
    fun capabilityLevel(): String =
        if (TitanShizukuClient.capabilityLevel() == TitanShizukuClient.CAPABILITY_FULL) {
            TitanShizukuClient.CAPABILITY_FULL
        } else {
            TitanShizukuClient.CAPABILITY_PARTIAL
        }

    fun hasBinder(): Boolean = TitanShizukuClient.hasBinder()

    fun isAuthorized(): Boolean = TitanShizukuClient.hasPermissionCached()

    fun requestPermission(): TitanShizukuClient.PermissionState =
        TitanShizukuClient.requestPermission(context)

    fun probe(): TitanShizukuResult = execute("pm", listOf("list", "packages", "-f"))

    fun probeBackgroundAppOps(): TitanShizukuResult = TitanShizukuClient.execute(
        context = context,
        program = "dumpsys",
        args = listOf("appops"),
        requestPermissionOnDemand = true,
    )

    fun execute(
        program: String,
        args: List<String>,
        timeoutMillis: Long = 8_000L,
        maxBytes: Int = 256 * 1024,
        requestPermissionOnDemand: Boolean = false,
    ): TitanShizukuResult = TitanShizukuClient.execute(
        context = context,
        program = program,
        args = args,
        timeoutMillis = timeoutMillis,
        maxBytes = maxBytes,
        requestPermissionOnDemand = requestPermissionOnDemand,
    )

    fun addDeathListener(listener: () -> Unit) = TitanShizukuClient.addDeathListener(listener)
    fun removeDeathListener(listener: () -> Unit) = TitanShizukuClient.removeDeathListener(listener)
}
