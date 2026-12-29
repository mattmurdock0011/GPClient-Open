package org.gpclientopen.desktop

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import java.net.InetAddress
import java.util.Locale

class GpVpnService : VpnService() {
    companion object {
        const val ACTION_START = "org.gpclientopen.desktop.VPN_START"
        const val ACTION_STOP = "org.gpclientopen.desktop.VPN_STOP"
        const val ACTION_USER_DISCONNECT = "org.gpclientopen.desktop.VPN_USER_DISCONNECT"
        const val EXTRA_IP = "ip"
        const val EXTRA_MTU = "mtu"
        const val EXTRA_DNS = "dns"
        const val EXTRA_INCLUDE_ROUTES = "include_routes"
        const val EXTRA_EXCLUDE_ROUTES = "exclude_routes"
        const val EXTRA_SERVER = "server"
        const val EXTRA_SPLIT_MODE = "split_mode"
        const val EXTRA_SPLIT_APPS = "split_apps"
        const val EXTRA_KILL_SWITCH = "kill_switch"

        private const val CHANNEL_ID = "gpclient_vpn_channel"
        private const val NOTIF_ID = 4101
        private const val TAG = "GpVpnService"
    }

    private var activeInterface: ParcelFileDescriptor? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    @Volatile
    private var lastNetworkHandle: Long = 0L

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent == null || intent.action == SERVICE_INTERFACE) {
            // Triggered by Android Always-On VPN system service
            VpnBridge.requestQuickConnectFromTile()
            return START_STICKY
        }

        if (intent.action == ACTION_STOP) {
            stopVpnForeground()
            return START_NOT_STICKY
        }

        if (intent.action == ACTION_USER_DISCONNECT) {
            VpnBridge.requestDisconnectFromNativeUi()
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
            val splitMode = intent.getStringExtra(EXTRA_SPLIT_MODE).orEmpty().ifBlank { "all" }
            val splitAppsCsv = intent.getStringExtra(EXTRA_SPLIT_APPS).orEmpty()
            val killSwitch = intent.getBooleanExtra(EXTRA_KILL_SWITCH, false)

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
                    .setBlocking(false)

                // Per-App Split Tunneling (always keeps our own tunnel app outside TUN).
                // When Kill Switch is enabled, block split-app bypass and sink IPv6 traffic (`::/0`).
                val splitApps = splitAppsCsv.split(",")
                    .map { it.trim() }
                    .filter { it.isNotEmpty() && it != packageName }

                var usedIncludeAllowList = false
                if (!killSwitch && splitMode == "include" && splitApps.isNotEmpty()) {
                    var addedAllowed = 0
                    for (pkg in splitApps) {
                        try {
                            builder.addAllowedApplication(pkg)
                            addedAllowed++
                        } catch (e: Exception) {
                            Log.w(TAG, "Skipped allowed app $pkg: ${e.message}")
                        }
                    }
                    usedIncludeAllowList = addedAllowed > 0
                }
                if (!usedIncludeAllowList) {
                    try {
                        builder.addDisallowedApplication(packageName)
                    } catch (e: Exception) {
                        Log.w(TAG, "addDisallowedApplication warning: ${e.message}")
                    }
                    if (!killSwitch && splitMode == "exclude") {
                        for (pkg in splitApps) {
                            try {
                                builder.addDisallowedApplication(pkg)
                            } catch (e: Exception) {
                                Log.w(TAG, "Skipped excluded app $pkg: ${e.message}")
                            }
                        }
                    }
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
                val isFullIpv4Tunnel = killSwitch ||
                    includes.isEmpty() ||
                    includes.any { it == "0.0.0.0/0" }

                if (killSwitch) {
                    // Strict leak protection: route all IPv4 and sink all IPv6 inside TUN (no bypass/excludes)
                    builder.addRoute("0.0.0.0", 0)
                } else {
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
                }

                // Prevent IPv6 traffic & IPv6 DNS leaks on dual-stack cellular/Wi-Fi networks
                // whenever all IPv4 traffic is tunneled (or Kill Switch is enabled).
                if (isFullIpv4Tunnel) {
                    try {
                        builder.addAddress("fd00:4750::2", 128)
                        builder.addRoute("::", 0)
                    } catch (e: Exception) {
                        Log.w(TAG, "IPv6 leak-block route warning: ${e.message}")
                    }
                }

                val pfd = builder.establish()
                if (pfd != null) {
                    registerNetworkMonitor()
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
        VpnBridge.requestDisconnectFromNativeUi()
        stopVpnForeground()
        super.onRevoke()
    }

    override fun onDestroy() {
        unregisterNetworkMonitor()
        try {
            activeInterface?.close()
        } catch (_: Exception) {
        }
        activeInterface = null
        super.onDestroy()
    }

    private fun registerNetworkMonitor() {
        unregisterNetworkMonitor()
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
            lastNetworkHandle = cm.activeNetwork?.networkHandle ?: 0L

            val req = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()

            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    val handle = network.networkHandle
                    val prev = lastNetworkHandle
                    lastNetworkHandle = handle
                    if (prev != 0L && prev != handle) {
                        val caps = cm.getNetworkCapabilities(network)
                        val transport = when {
                            caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> "Wi-Fi"
                            caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> "Mobil"
                            caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> "Ethernet"
                            else -> "Network"
                        }
                        VpnBridge.notifyNetworkChanged(true, transport)
                    }
                }

                override fun onLost(network: Network) {
                    if (network.networkHandle == lastNetworkHandle) {
                        VpnBridge.notifyNetworkChanged(false, "none")
                    }
                }
            }
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        } catch (e: Throwable) {
            Log.w(TAG, "registerNetworkMonitor warning: ${e.message}")
        }
    }

    private fun unregisterNetworkMonitor() {
        val cb = networkCallback ?: return
        networkCallback = null
        lastNetworkHandle = 0L
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            cm?.unregisterNetworkCallback(cb)
        } catch (_: Throwable) {
        }
    }

    private fun stopVpnForeground() {
        unregisterNetworkMonitor()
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

        val disconnectIntent = Intent(this, GpVpnService::class.java).apply {
            action = ACTION_USER_DISCONNECT
        }
        val pendingDisconnect = PendingIntent.getService(this, 1, disconnectIntent, piFlags)
        val isTr = Locale.getDefault().language.equals("tr", ignoreCase = true)
        val disconnectLabel = if (isTr) "Bağlantıyı Kes" else "Disconnect"

        val text = if (ip.isNotEmpty()) "$server ($ip)" else server
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("GPClient Open")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_qs_vpn)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(pendingOpen)
            .addAction(0, disconnectLabel, pendingDisconnect)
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
