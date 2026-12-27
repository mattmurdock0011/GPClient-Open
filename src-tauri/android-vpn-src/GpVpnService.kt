package org.gpclientopen.desktop

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import java.net.InetAddress

class GpVpnService : VpnService() {
    companion object {
        const val ACTION_START = "org.gpclientopen.desktop.VPN_START"
        const val ACTION_STOP = "org.gpclientopen.desktop.VPN_STOP"
        const val EXTRA_IP = "ip"
        const val EXTRA_MTU = "mtu"
        const val EXTRA_DNS = "dns"
        const val EXTRA_INCLUDE_ROUTES = "include_routes"
        const val EXTRA_EXCLUDE_ROUTES = "exclude_routes"
        const val EXTRA_SERVER = "server"

        private const val CHANNEL_ID = "gpclient_vpn_channel"
        private const val NOTIF_ID = 4101
        private const val TAG = "GpVpnService"
    }

    private var activeInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent == null || intent.action == ACTION_STOP) {
            stopVpnForeground()
            return START_NOT_STICKY
        }

        if (intent.action == ACTION_START) {
            val ip = intent.getStringExtra(EXTRA_IP).orEmpty()
            val mtu = intent.getIntExtra(EXTRA_MTU, 1326).coerceIn(576, 1500)
            val dnsCsv = intent.getStringExtra(EXTRA_DNS).orEmpty()
            val includeCsv = intent.getStringExtra(EXTRA_INCLUDE_ROUTES).orEmpty()
            val excludeCsv = intent.getStringExtra(EXTRA_EXCLUDE_ROUTES).orEmpty()
            val server = intent.getStringExtra(EXTRA_SERVER).orEmpty()

            ensureNotificationChannel()
            val notif = buildNotification(server, ip)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NOTIF_ID, notif)
            }

            try {
                activeInterface?.close()
                activeInterface = null

                val builder = Builder()
                    .setSession("GPClient Open")
                    .setMtu(mtu)
                    .addAddress(ip, 32)

                // Exclude our own app so the GPST HTTPS tunnel socket never loops into the TUN
                try {
                    builder.addDisallowedApplication(packageName)
                } catch (e: Exception) {
                    Log.w(TAG, "addDisallowedApplication warning: ${e.message}")
                }

                dnsCsv.split(",")
                    .map { it.trim() }
                    .filter { it.isNotEmpty() && !it.contains(":") }
                    .forEach { dns ->
                        try {
                            builder.addDnsServer(dns)
                        } catch (e: Exception) {
                            Log.w(TAG, "Skipped DNS $dns: ${e.message}")
                        }
                    }

                val includes = includeCsv.split(",")
                    .map { it.trim() }
                    .filter { it.isNotEmpty() && !it.contains(":") }
                if (includes.isEmpty()) {
                    builder.addRoute("0.0.0.0", 0)
                } else {
                    for (cidr in includes) {
                        parseCidr(cidr)?.let { (addr, prefix) ->
                            try {
                                builder.addRoute(addr, prefix)
                            } catch (e: Exception) {
                                Log.w(TAG, "Skipped include route $cidr: ${e.message}")
                            }
                        }
                    }
                }

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    excludeCsv.split(",")
                        .map { it.trim() }
                        .filter { it.isNotEmpty() && !it.contains(":") }
                        .forEach { cidr ->
                            parseCidr(cidr)?.let { (addr, prefix) ->
                                try {
                                    builder.excludeRoute(IpPrefix(InetAddress.getByName(addr), prefix))
                                } catch (e: Exception) {
                                    Log.w(TAG, "Skipped exclude route $cidr: ${e.message}")
                                }
                            }
                        }
                }

                val pfd = builder.establish()
                if (pfd != null) {
                    val detachedFd = pfd.detachFd()
                    VpnBridge.deliverTunnelFd(detachedFd)
                } else {
                    Log.e(TAG, "VpnService.Builder.establish() returned null")
                    VpnBridge.deliverTunnelFd(-1)
                    stopVpnForeground()
                }
            } catch (e: Exception) {
                Log.e(TAG, "Failed to establish Android VPN tunnel", e)
                VpnBridge.deliverTunnelFd(-1)
                stopVpnForeground()
            }
        }

        return START_NOT_STICKY
    }

    override fun onRevoke() {
        stopVpnForeground()
        super.onRevoke()
    }

    override fun onDestroy() {
        try {
            activeInterface?.close()
        } catch (_: Exception) {
        }
        activeInterface = null
        super.onDestroy()
    }

    private fun stopVpnForeground() {
        try {
            activeInterface?.close()
        } catch (_: Exception) {
        }
        activeInterface = null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
        stopSelf()
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            if (nm?.getNotificationChannel(CHANNEL_ID) == null) {
                val channel = NotificationChannel(
                    CHANNEL_ID,
                    "GPClient Open VPN",
                    NotificationManager.IMPORTANCE_LOW
                ).apply {
                    description = "Active VPN tunnel status"
                }
                nm?.createNotificationChannel(channel)
            }
        }
    }

    private fun buildNotification(server: String, ip: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val piFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val pendingOpen = PendingIntent.getActivity(this, 0, openIntent, piFlags)

        val text = if (ip.isNotEmpty()) "$server ($ip)" else server
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("GPClient Open")
            .setContentText(text)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setOngoing(true)
            .setContentIntent(pendingOpen)
            .build()
    }

    private fun parseCidr(cidr: String): Pair<String, Int>? {
        val parts = cidr.split("/")
        val addr = parts[0].trim()
        if (addr.isEmpty()) return null
        val prefix = if (parts.size > 1) parts[1].trim().toIntOrNull() ?: 32 else 32
        return Pair(addr, prefix.coerceIn(0, 32))
    }
}
