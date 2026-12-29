package org.gpclientopen.desktop

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import java.util.Locale

/**
 * Android Quick Settings Tile for one-tap VPN control from the system shade.
 * - When connected/connecting: disconnects cleanly without opening the app.
 * - When disconnected: launches GPClient Open and triggers active profile connect.
 */
class GpQuickSettingsTileService : TileService() {
    companion object {
        const val EXTRA_QS_CONNECT = "org.gpclientopen.desktop.EXTRA_QS_CONNECT"
    }

    override fun onStartListening() {
        super.onStartListening()
        syncTileUi()
    }

    override fun onClick() {
        super.onClick()
        val action = Runnable {
            val state = VpnBridge.getTileState()
            if (state == VpnBridge.TILE_CONNECTED || state == VpnBridge.TILE_CONNECTING) {
                VpnBridge.requestDisconnectFromNativeUi()
                VpnBridge.updateTileState(this, VpnBridge.TILE_DISCONNECTED, "")
                syncTileUi()
                return@Runnable
            }

            VpnBridge.armQuickConnectFromTile()
            val launchIntent = Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
                putExtra(EXTRA_QS_CONNECT, true)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pi = PendingIntent.getActivity(
                    this,
                    4109,
                    launchIntent,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(launchIntent)
            }
        }
        // Prevent terminating corporate VPN / Kill Switch or launching connect from a locked screen.
        if (isLocked) {
            unlockAndRun(action)
        } else {
            action.run()
        }
    }

    private fun syncTileUi() {
        val tile = qsTile ?: return
        val isTr = Locale.getDefault().language.equals("tr", ignoreCase = true)
        val state = VpnBridge.getTileState()
        val sub = if (isLocked) "" else VpnBridge.getTileSubtitle()

        tile.label = "GPClient Open"
        when (state) {
            VpnBridge.TILE_CONNECTED -> {
                tile.state = Tile.STATE_ACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = sub.ifBlank { if (isTr) "Bağlı" else "Connected" }
                }
            }
            VpnBridge.TILE_CONNECTING -> {
                tile.state = Tile.STATE_ACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = sub.ifBlank { if (isTr) "Bağlanıyor..." else "Connecting..." }
                }
            }
            else -> {
                tile.state = Tile.STATE_INACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = if (isTr) "Bağlı Değil" else "Disconnected"
                }
            }
        }
        tile.updateTile()
    }
}
