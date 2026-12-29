# Keep JNI bridge and Android VpnService intact when R8 minifies release builds
-keep class org.gpclientopen.desktop.VpnBridge { *; }
-keep class org.gpclientopen.desktop.SecurityBridge { *; }
-keep class org.gpclientopen.desktop.SmsConsentBridge { *; }
-keep class org.gpclientopen.desktop.GpVpnService { *; }
-keep class org.gpclientopen.desktop.GpQuickSettingsTileService { *; }
-keep class org.gpclientopen.desktop.MainActivity { *; }
-keep class org.gpclientopen.desktop.SamlAuthActivity { *; }
