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
import android.net.VpnService
import android.os.Build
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

    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    @Volatile
    private var lastNetworkHandle: Long = 0L

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent == null || intent.action == SERVICE_INTERFACE) {
            // Headless Always-On boot starts are disabled (SUPPORTS_ALWAYS_ON=false); stop cleanly.
            Log.i(TAG, "Ignoring headless VpnService start intent")
            stopSelf(startId)
            return START_NOT_STICKY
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

            try {
                ensureNotificationChannel()
                val notif = buildNotification(server, ip)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
                } else {
                    startForeground(NOTIF_ID, notif)
                }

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

                val includes = includeCsv.split(",")
                    .map { it.trim() }
                    .filter { it.isNotEmpty() && !it.contains(":") }
                val baseIncludes = if (includes.isEmpty()) listOf("0.0.0.0/0") else includes
                // Detect full IPv4 tunnel coverage across normalized ranges (including 0.0.0.0/1 + 128.0.0.0/1).
                val isFullIpv4Tunnel = killSwitch ||
                    subtractIpv4Cidrs(listOf("0.0.0.0/0"), baseIncludes).isEmpty()

                val dnsList = dnsCsv.split(",")
                    .map { it.trim() }
                    .filter { it.isNotEmpty() && !it.contains(":") }
                val addedDnsServers = ArrayList<String>(dnsList.size)
                for (dns in dnsList) {
                    try {
                        builder.addDnsServer(dns)
                        addedDnsServers.add(dns)
                    } catch (e: Exception) {
                        Log.w(TAG, "Skipped DNS $dns: ${e.message}")
                    }
                }
                // On full-tunnel or Kill Switch sessions with no usable VPN DNS, bind a sink DNS
                // inside the tunnel so Android does not leak queries to the physical ISP DNS.
                if ((killSwitch || isFullIpv4Tunnel) && addedDnsServers.isEmpty() && ip.isNotEmpty()) {
                    try {
                        builder.addDnsServer(ip)
                        addedDnsServers.add(ip)
                    } catch (_: Exception) {
                    }
                }

                if (killSwitch) {
                    // Strict leak protection: route all IPv4 and sink all IPv6 inside TUN (no bypass/excludes)
                    builder.addRoute("0.0.0.0", 0)
                } else {
                    val excludes = excludeCsv.split(",")
                        .map { it.trim() }
                        .filter { it.isNotEmpty() && !it.contains(":") }
                    val dnsHostCidrs = addedDnsServers.map { "$it/32" }

                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        // Always pin VPN DNS /32 host routes (even on full tunnel) so RFC1918 corporate
                        // DNS servers (e.g. 192.168.x.x / 172.16.x.x) stay inside TUN when Allow LAN is on.
                        val effectiveIncludes = (baseIncludes + dnsHostCidrs).distinct()
                        if (subtractIpv4Cidrs(baseIncludes, excludes).isEmpty() && dnsHostCidrs.isEmpty()) {
                            throw IllegalStateException(
                                "Exclude routes cover all include routes; refusing to create a zero-route bypass TUN."
                            )
                        }
                        var addedRoutes = 0
                        for (cidr in effectiveIncludes) {
                            parseCidr(cidr)?.let { (addr, prefix) ->
                                try {
                                    builder.addRoute(addr, prefix)
                                    addedRoutes++
                                } catch (e: Exception) {
                                    Log.w(TAG, "Skipped include route $cidr: ${e.message}")
                                }
                            }
                        }
                        if (addedRoutes == 0) {
                            throw IllegalStateException(
                                "No valid include routes configured; refusing to create a zero-route bypass TUN."
                            )
                        }
                        for (cidr in excludes) {
                            parseCidr(cidr)?.let { (addr, prefix) ->
                                try {
                                    builder.excludeRoute(IpPrefix(InetAddress.getByName(addr), prefix))
                                } catch (e: Exception) {
                                    Log.w(TAG, "Skipped exclude route $cidr: ${e.message}")
                                }
                            }
                        }
                    } else {
                        // Android 8-12 (API 26-32) lacks VpnService.Builder.excludeRoute:
                        // subtract excludes from base includes, then re-pin VPN DNS /32 host routes
                        // so Allow LAN excludes never route corporate RFC1918 DNS outside TUN.
                        val subtracted = subtractIpv4Cidrs(baseIncludes, excludes)
                        if (subtracted.isEmpty()) {
                            throw IllegalStateException(
                                "Exclude routes cover all include routes; refusing to create a zero-route bypass TUN."
                            )
                        }
                        val effectiveRoutes = LinkedHashSet<Pair<String, Int>>(subtracted.size + addedDnsServers.size)
                        effectiveRoutes.addAll(subtracted)
                        for (dns in addedDnsServers) {
                            parseCidr("$dns/32")?.let { effectiveRoutes.add(it) }
                        }
                        for ((addr, prefix) in effectiveRoutes) {
                            try {
                                builder.addRoute(addr, prefix)
                            } catch (e: Exception) {
                                Log.w(TAG, "Skipped subtracted route $addr/$prefix: ${e.message}")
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

                registerNetworkMonitor()
                val pfd = builder.establish()
                if (pfd != null) {
                    VpnBridge.setActiveVpnDns(addedDnsServers.joinToString(","))
                    VpnBridge.deliverTunnelPfd(pfd)
                } else {
                    Log.e(TAG, "VpnService.Builder.establish() returned null")
                    unregisterNetworkMonitor()
                    VpnBridge.setActiveVpnDns("")
                    VpnBridge.deliverTunnelPfd(null)
                    stopVpnForeground()
                }
            } catch (e: Throwable) {
                Log.e(TAG, "Failed to establish Android VPN tunnel", e)
                VpnBridge.setActiveVpnDns("")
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
        super.onDestroy()
    }

    private fun registerNetworkMonitor() {
        unregisterNetworkMonitor()
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
            var initialReported = false
            var currentlyOffline = false
            val lock = Any()

            // Track ONLY the system default network (API 26+) so dual-radio devices with both
            // Wi-Fi and Cellular active do not trigger a false roam storm right after connect.
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    val caps = cm.getNetworkCapabilities(network)
                    if (caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == false) {
                        return
                    }
                    val handle = network.networkHandle
                    val shouldRoam = synchronized(lock) {
                        val wasOffline = currentlyOffline
                        currentlyOffline = false
                        if (!initialReported) {
                            initialReported = true
                            lastNetworkHandle = handle
                            false
                        } else {
                            val changed = wasOffline || (lastNetworkHandle != 0L && lastNetworkHandle != handle)
                            lastNetworkHandle = handle
                            changed
                        }
                    }
                    if (shouldRoam) {
                        val transport = when {
                            caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> "Wi-Fi"
                            caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> "Cellular"
                            caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> "Ethernet"
                            else -> "Network"
                        }
                        VpnBridge.notifyNetworkChanged(true, transport)
                    }
                }

                override fun onLost(network: Network) {
                    val nowOffline = synchronized(lock) {
                        if (network.networkHandle == lastNetworkHandle) {
                            lastNetworkHandle = 0L
                            currentlyOffline = true
                            true
                        } else {
                            false
                        }
                    }
                    if (nowOffline) {
                        VpnBridge.notifyNetworkChanged(false, "none")
                    }
                }
            }
            cm.registerDefaultNetworkCallback(cb)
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
        VpnBridge.setActiveVpnDns("")
        unregisterNetworkMonitor()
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
        val statusPublic = if (isTr) "VPN Bağlı" else "VPN Active"
        val publicNotification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("GPClient Open")
            .setContentText(statusPublic)
            .setSmallIcon(R.drawable.ic_qs_vpn)
            .setOngoing(true)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .build()

        val disconnectAction = NotificationCompat.Action.Builder(
            0,
            disconnectLabel,
            pendingDisconnect
        )
            .setAuthenticationRequired(true)
            .build()

        val text = if (ip.isNotEmpty()) "$server ($ip)" else server
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("GPClient Open")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_qs_vpn)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(publicNotification)
            .setContentIntent(pendingOpen)
            .addAction(disconnectAction)
            .build()
    }

    private fun subtractIpv4Cidrs(includes: List<String>, excludes: List<String>): List<Pair<String, Int>> {
        val rawRanges = includes.mapNotNull { cidrToRange(it) }.sortedBy { it.first }
        var ranges = ArrayList<Pair<Long, Long>>(rawRanges.size)
        for ((s, e) in rawRanges) {
            if (ranges.isEmpty() || s > ranges.last().second + 1L) {
                ranges.add(Pair(s, e))
            } else {
                val prev = ranges[ranges.lastIndex]
                ranges[ranges.lastIndex] = Pair(prev.first, maxOf(prev.second, e))
            }
        }
        val exclRanges = excludes.mapNotNull { cidrToRange(it) }
        for ((exStart, exEnd) in exclRanges) {
            val next = ArrayList<Pair<Long, Long>>(ranges.size)
            for ((s, e) in ranges) {
                if (exEnd < s || exStart > e) {
                    next.add(Pair(s, e))
                } else {
                    if (s < exStart) next.add(Pair(s, exStart - 1L))
                    if (exEnd < e) next.add(Pair(exEnd + 1L, e))
                }
            }
            ranges = next
        }
        val out = ArrayList<Pair<String, Int>>()
        for ((start, end) in ranges) {
            var cur = start
            while (cur <= end) {
                val maxSizeByAlign = if (cur == 0L) (1L shl 32) else (cur and -cur)
                val remaining = end - cur + 1L
                var size = 1L
                while ((size shl 1) <= maxSizeByAlign && (size shl 1) <= remaining) {
                    size = size shl 1
                }
                val prefix = 32 - java.lang.Long.numberOfTrailingZeros(size)
                out.add(Pair(longToIpv4(cur), prefix))
                cur += size
            }
        }
        return out
    }

    private fun cidrToRange(cidr: String): Pair<Long, Long>? {
        val (addr, prefix) = parseCidr(cidr) ?: return null
        val ipLong = ipv4ToLong(addr) ?: return null
        val mask = if (prefix == 0) 0L else ((0xFFFF_FFFFL shl (32 - prefix)) and 0xFFFF_FFFFL)
        val start = ipLong and mask
        val size = 1L shl (32 - prefix)
        return Pair(start, (start + size - 1L).coerceAtMost(0xFFFF_FFFFL))
    }

    private fun ipv4ToLong(ip: String): Long? {
        val parts = ip.split(".")
        if (parts.size != 4) return null
        var acc = 0L
        for (p in parts) {
            val n = p.toIntOrNull() ?: return null
            if (n !in 0..255) return null
            acc = (acc shl 8) or n.toLong()
        }
        return acc
    }

    private fun longToIpv4(v: Long): String {
        return "${(v shr 24) and 0xFF}.${(v shr 16) and 0xFF}.${(v shr 8) and 0xFF}.${v and 0xFF}"
    }

    private fun parseCidr(cidr: String): Pair<String, Int>? {
        val parts = cidr.split("/")
        if (parts.size > 2) return null
        val addr = parts[0].trim()
        if (addr.isEmpty()) return null
        val ipLong = ipv4ToLong(addr) ?: return null
        val prefix = if (parts.size == 2) {
            parts[1].trim().toIntOrNull() ?: return null
        } else {
            32
        }
        if (prefix !in 0..32) return null
        val mask = if (prefix == 0) 0L else ((0xFFFF_FFFFL shl (32 - prefix)) and 0xFFFF_FFFFL)
        return Pair(longToIpv4(ipLong and mask), prefix)
    }
}
