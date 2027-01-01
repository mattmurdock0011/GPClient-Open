package org.gpclientopen.desktop

import android.content.Intent
import android.content.res.Configuration
import android.graphics.Color
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat

class MainActivity : TauriActivity() {

  private fun applySystemBarTheme() {
    val isNight = (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) ==
      Configuration.UI_MODE_NIGHT_YES
    val barBg = if (isNight) Color.parseColor("#181818") else Color.parseColor("#F1F2F5")
    enableEdgeToEdge(
      statusBarStyle = if (isNight) {
        SystemBarStyle.dark(barBg)
      } else {
        SystemBarStyle.light(barBg, Color.parseColor("#181818"))
      },
      navigationBarStyle = if (isNight) {
        SystemBarStyle.dark(barBg)
      } else {
        SystemBarStyle.light(barBg, Color.parseColor("#181818"))
      }
    )
    window.decorView.setBackgroundColor(barBg)
    WindowInsetsControllerCompat(window, window.decorView).apply {
      isAppearanceLightStatusBars = !isNight
      isAppearanceLightNavigationBars = !isNight
    }
  }

  override fun onCreate(savedInstanceState: Bundle?) {
    applySystemBarTheme()
    super.onCreate(savedInstanceState)

    // Prevent screenshots, screen-recording malware, and Android Recents thumbnails
    // from leaking corporate passwords, live TOTP codes, or QR transfer PINs.
    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    applySystemBarTheme()

    // Apply exact Android system bar, display cutout, and IME keyboard insets
    // so WebView content never collides with the status bar clock or gesture pill.
    val contentView = findViewById<View>(android.R.id.content)
    ViewCompat.setOnApplyWindowInsetsListener(contentView) { view, insets ->
      val safe = insets.getInsets(
        WindowInsetsCompat.Type.systemBars() or
          WindowInsetsCompat.Type.displayCutout() or
          WindowInsetsCompat.Type.ime()
      )
      view.setPadding(safe.left, safe.top, safe.right, safe.bottom)
      WindowInsetsCompat.CONSUMED
    }
    ViewCompat.requestApplyInsets(contentView)

    VpnBridge.attachActivity(this)
    SmsConsentBridge.attachActivity(this)
    SecurityBridge.attachActivity(this)
    VpnBridge.cleanupApkUpdatesCache(this, savedInstanceState != null)
    maybeHandleQuickSettingsConnect(intent)
  }

  override fun onConfigurationChanged(newConfig: Configuration) {
    super.onConfigurationChanged(newConfig)
    applySystemBarTheme()
  }

  override fun onNewIntent(intent: Intent) {
    super.onNewIntent(intent)
    setIntent(intent)
    maybeHandleQuickSettingsConnect(intent)
  }

  private fun maybeHandleQuickSettingsConnect(intent: Intent?) {
    if (intent?.getBooleanExtra(GpQuickSettingsTileService.EXTRA_QS_CONNECT, false) == true) {
      intent.removeExtra(GpQuickSettingsTileService.EXTRA_QS_CONNECT)
      if (VpnBridge.consumeQuickConnectFromTile()) {
        window.decorView.postDelayed({
          VpnBridge.requestQuickConnectFromTile()
        }, 650L)
      }
    }
  }

  override fun onResume() {
    super.onResume()
    VpnBridge.attachActivity(this)
    SmsConsentBridge.attachActivity(this)
    SecurityBridge.attachActivity(this)
    VpnBridge.resumePendingApkInstall(this)
  }

  override fun onWindowFocusChanged(hasFocus: Boolean) {
    super.onWindowFocusChanged(hasFocus)
    if (hasFocus) {
      VpnBridge.onWindowFocusGained(this)
    }
  }

  override fun onDestroy() {
    // Always release any pending biometric prompt/latch tied to this Activity instance
    // (including unhandled configuration changes) so biometricLock is never orphaned.
    SecurityBridge.onActivityDestroyed(this)
    if (!isChangingConfigurations) {
      VpnBridge.onActivityDestroyed(this)
      SmsConsentBridge.onActivityDestroyed(this)
    }
    super.onDestroy()
  }

  @Deprecated("Deprecated in Java")
  override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
    VpnBridge.onActivityResult(this, requestCode, resultCode)
    SmsConsentBridge.onActivityResult(requestCode, resultCode, data)
    @Suppress("DEPRECATION")
    super.onActivityResult(requestCode, resultCode, data)
  }
}
