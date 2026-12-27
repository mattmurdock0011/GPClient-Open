package org.gpclientopen.desktop

import android.content.Intent
import android.os.Bundle
import androidx.activity.enableEdgeToEdge

class MainActivity : TauriActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    super.onCreate(savedInstanceState)
    VpnBridge.attachActivity(this)
  }

  override fun onResume() {
    super.onResume()
    VpnBridge.attachActivity(this)
  }

  @Deprecated("Deprecated in Java")
  override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
    VpnBridge.onActivityResult(requestCode, resultCode)
    @Suppress("DEPRECATION")
    super.onActivityResult(requestCode, resultCode, data)
  }
}
