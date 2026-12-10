# GeDefense Mobile intentionally has no reflection-based application framework.
# Keep rules are added only when a concrete verified need exists.
-keep class androidx.core.content.ContextCompat { *; }
-keep class androidx.core.app.ActivityCompat { *; }

# Shizuku IPC & UserService reflection/AIDL/Parcelable boundary:
# Shizuku loads TitanShizukuUserService via Class.forName inside app_process and unmarshals
# moe.shizuku.api.BinderContainer by exact binary class name across Binder IPC.
-keep class de.visiongaia.gedefense.mobile.titan.privilege.TitanShizukuUserService { <init>(...); *; }
-keep class de.visiongaia.gedefense.mobile.titan.privilege.TitanShizukuProvider { *; }
-keep class de.visiongaia.gedefense.mobile.titan.privilege.ITitanShizukuBridge { *; }
-keep class de.visiongaia.gedefense.mobile.titan.privilege.ITitanShizukuBridge$Stub { *; }
-keep class de.visiongaia.gedefense.mobile.titan.privilege.ITitanShizukuBridge$Stub$Proxy { *; }
-keep class moe.shizuku.api.BinderContainer { *; }
-keep class moe.shizuku.server.** { *; }


