package org.gpclientopen.desktop

import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.service.quicksettings.TileService
import android.util.Log
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject
import java.lang.ref.WeakReference
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

object VpnBridge {
    const val REQ_VPN_PERMISSION = 4102
    const val TILE_DISCONNECTED = 0
    const val TILE_CONNECTING = 1
    const val TILE_CONNECTED = 2
    private const val TAG = "VpnBridge"

    @Volatile
    private var activityRef: WeakReference<Activity>? = null

    @Volatile
    private var consentLatch: CountDownLatch? = null
    private val consentGranted = AtomicBoolean(false)

    @Volatile
    private var fdLatch: CountDownLatch? = null
    private val deliveredFd = AtomicInteger(-1)

    @Volatile
    private var tileState: Int = TILE_DISCONNECTED

    @Volatile
    private var tileSubtitle: String = ""

    // Single-use in-process flag armed strictly by GpQuickSettingsTileService so external
    // third-party apps cannot forge an exported MainActivity Intent to trigger VPN connect.
    private val pendingTileConnect = AtomicBoolean(false)

    fun armQuickConnectFromTile() {
        pendingTileConnect.set(true)
    }

    fun consumeQuickConnectFromTile(): Boolean = pendingTileConnect.getAndSet(false)

    @JvmStatic
    external fun nativeRequestDisconnect()

    @JvmStatic
    external fun nativeRequestQuickConnect()

    @JvmStatic
    external fun nativeOnNetworkChanged(isAvailable: Boolean, transport: String)

    @JvmStatic
    external fun nativeOnSamlCallback(payload: String, username: String)

    @JvmStatic
    external fun nativeOnSamlCancelled()

    fun attachActivity(activity: Activity) {
        activityRef = WeakReference(activity)
    }

    fun getTileState(): Int = tileState
    fun getTileSubtitle(): String = tileSubtitle

    @JvmStatic
    fun updateTileState(context: Context, state: Int, subtitle: String) {
        tileState = state
        tileSubtitle = subtitle
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            try {
                TileService.requestListeningState(
                    context.applicationContext,
                    ComponentName(context.applicationContext, GpQuickSettingsTileService::class.java)
                )
            } catch (e: Throwable) {
                Log.w(TAG, "TileService update skipped: ${e.message}")
            }
        }
    }

    fun requestDisconnectFromNativeUi() {
        Thread {
            try {
                nativeRequestDisconnect()
            } catch (e: Throwable) {
                Log.w(TAG, "nativeRequestDisconnect warning: ${e.message}")
            }
        }.start()
    }

    fun requestQuickConnectFromTile() {
        Thread {
            try {
                nativeRequestQuickConnect()
            } catch (e: Throwable) {
                Log.w(TAG, "nativeRequestQuickConnect warning: ${e.message}")
            }
        }.start()
    }

    fun notifyNetworkChanged(isAvailable: Boolean, transport: String) {
        Thread {
            try {
                nativeOnNetworkChanged(isAvailable, transport)
            } catch (e: Throwable) {
                Log.w(TAG, "nativeOnNetworkChanged warning: ${e.message}")
            }
        }.start()
    }

    fun deliverSamlCallback(payload: String, username: String) {
        Thread {
            try {
                nativeOnSamlCallback(payload, username)
            } catch (e: Throwable) {
                Log.w(TAG, "nativeOnSamlCallback warning: ${e.message}")
            }
        }.start()
    }

    fun notifySamlCancelled() {
        Thread {
            try {
                nativeOnSamlCancelled()
            } catch (e: Throwable) {
                Log.w(TAG, "nativeOnSamlCancelled warning: ${e.message}")
            }
        }.start()
    }

    @JvmStatic
    fun launchSamlAuth(context: Context, loginUrl: String, expectedHost: String = ""): Boolean {
        val trimmed = loginUrl.trim()
        if (!trimmed.lowercase().startsWith("https://")) {
            return false
        }
        return try {
            val intent = Intent(context.applicationContext, SamlAuthActivity::class.java).apply {
                putExtra(SamlAuthActivity.EXTRA_LOGIN_URL, trimmed)
                putExtra(SamlAuthActivity.EXTRA_EXPECTED_HOST, expectedHost.trim())
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.applicationContext.startActivity(intent)
            true
        } catch (e: Throwable) {
            Log.w(TAG, "launchSamlAuth failed: ${e.message}")
            false
        }
    }

    fun onActivityResult(requestCode: Int, resultCode: Int) {
        if (requestCode == REQ_VPN_PERMISSION) {
            consentGranted.set(resultCode == Activity.RESULT_OK)
            consentLatch?.countDown()
        }
    }

    private val tunnelLock = Any()
    private val pfdLock = Any()

    fun deliverTunnelPfd(pfd: android.os.ParcelFileDescriptor?) {
        var toClosePfd: android.os.ParcelFileDescriptor? = null
        var toCloseFd = -1
        val latchToRelease: CountDownLatch? = synchronized(pfdLock) {
            val latch = fdLatch
            if (latch == null || latch.count == 0L) {
                // Timed-out or abandoned establish(): close PFD immediately to prevent a zombie TUN.
                toClosePfd = pfd
                null
            } else if (pfd == null) {
                deliveredFd.set(-1)
                latch
            } else {
                val fd = try {
                    pfd.detachFd()
                } catch (_: Throwable) {
                    -1
                }
                toCloseFd = deliveredFd.getAndSet(fd)
                latch
            }
        }
        try {
            toClosePfd?.close()
        } catch (_: Throwable) {
        }
        if (toCloseFd >= 0) {
            try {
                android.os.ParcelFileDescriptor.adoptFd(toCloseFd).close()
            } catch (_: Throwable) {
            }
        }
        latchToRelease?.countDown()
    }

    fun deliverTunnelFd(fd: Int) {
        var toCloseFd = -1
        val latchToRelease: CountDownLatch? = synchronized(pfdLock) {
            val latch = fdLatch
            if (latch == null || latch.count == 0L) {
                toCloseFd = fd
                null
            } else {
                toCloseFd = deliveredFd.getAndSet(fd)
                latch
            }
        }
        if (toCloseFd >= 0) {
            try {
                android.os.ParcelFileDescriptor.adoptFd(toCloseFd).close()
            } catch (_: Throwable) {
            }
        }
        latchToRelease?.countDown()
    }

    @JvmStatic
    fun listInstalledApps(context: Context): String {
        return try {
            val pm = context.packageManager
            val launcherIntent = Intent(Intent.ACTION_MAIN, null).apply {
                addCategory(Intent.CATEGORY_LAUNCHER)
            }
            val resolved = pm.queryIntentActivities(launcherIntent, 0)
            val seen = HashMap<String, String>()
            val ownPkg = context.packageName
            for (info in resolved) {
                val pkg = info.activityInfo?.packageName ?: continue
                if (pkg == ownPkg || seen.containsKey(pkg)) continue
                val label = info.loadLabel(pm)?.toString()?.trim().orEmpty().ifEmpty { pkg }
                seen[pkg] = label
            }
            val sorted = seen.entries.sortedBy { it.value.lowercase() }
            val arr = JSONArray()
            for ((pkg, label) in sorted) {
                arr.put(JSONObject().put("packageName", pkg).put("label", label))
            }
            arr.toString()
        } catch (e: Throwable) {
            Log.w(TAG, "listInstalledApps failed: ${e.message}")
            "[]"
        }
    }

    @JvmStatic
    fun getCurrentWifiSsid(context: Context): String {
        return try {
            val appCtx = context.applicationContext
            val cm = appCtx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val active = cm?.activeNetwork
            val caps = if (active != null) cm.getNetworkCapabilities(active) else null
            if (caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                return ""
            }
            val rawSsid: String? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                (caps.transportInfo as? WifiInfo)?.ssid
            } else {
                @Suppress("DEPRECATION")
                (appCtx.getSystemService(Context.WIFI_SERVICE) as? WifiManager)?.connectionInfo?.ssid
            }
            val cleaned = rawSsid?.trim()?.trim('"').orEmpty()
            if (cleaned.isEmpty() || cleaned.equals("<unknown ssid>", ignoreCase = true)) {
                ""
            } else {
                cleaned
            }
        } catch (_: Throwable) {
            ""
        }
    }

    @JvmStatic
    fun getSystemLanguage(): String {
        return try {
            when (java.util.Locale.getDefault().language.orEmpty().lowercase()) {
                "tr" -> "tr"
                "de" -> "de"
                "es" -> "es"
                "fr" -> "fr"
                else -> "en"
            }
        } catch (_: Throwable) {
            "en"
        }
    }

    @JvmStatic
    fun getActiveDnsServers(context: Context): String {
        return try {
            val cm = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val active = cm?.activeNetwork ?: return ""
            val lp = cm.getLinkProperties(active) ?: return ""
            lp.dnsServers.mapNotNull { it.hostAddress?.trim() }.distinct().joinToString(",")
        } catch (_: Throwable) {
            ""
        }
    }

    @JvmStatic
    fun openSystemVpnSettings(context: Context) {
        try {
            val intent = Intent(android.provider.Settings.ACTION_VPN_SETTINGS).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(intent)
        } catch (e: Throwable) {
            Log.w(TAG, "openSystemVpnSettings failed: ${e.message}")
        }
    }

    @JvmStatic
    fun establishTunnel(
        context: Context,
        ip: String,
        mtu: Int,
        dnsCsv: String,
        includeRoutesCsv: String,
        excludeRoutesCsv: String,
        serverName: String,
        splitMode: String,
        splitAppsCsv: String,
        killSwitch: Boolean
    ): Int {
        return synchronized(tunnelLock) {
            try {
                val prepareIntent = VpnService.prepare(context)
                if (prepareIntent != null) {
                    val act = activityRef?.get()
                    if (act == null) {
                        Log.e(TAG, "No foreground Activity available to request VPN permission")
                        return@synchronized -1
                    }
                    val latch = CountDownLatch(1)
                    consentGranted.set(false)
                    consentLatch = latch
                    act.runOnUiThread {
                        @Suppress("DEPRECATION")
                        act.startActivityForResult(prepareIntent, REQ_VPN_PERMISSION)
                    }
                    val completed = latch.await(60, TimeUnit.SECONDS)
                    consentLatch = null
                    if (!completed || !consentGranted.get()) {
                        Log.w(TAG, "User denied or timed out Android VPN permission")
                        return@synchronized -1
                    }
                }

                val latch = CountDownLatch(1)
                val staleFd = synchronized(pfdLock) {
                    val prev = deliveredFd.getAndSet(-1)
                    fdLatch = latch
                    prev
                }
                if (staleFd >= 0) {
                    try {
                        android.os.ParcelFileDescriptor.adoptFd(staleFd).close()
                    } catch (_: Throwable) {
                    }
                }

                val svcIntent = Intent(context, GpVpnService::class.java).apply {
                    action = GpVpnService.ACTION_START
                    putExtra(GpVpnService.EXTRA_IP, ip)
                    putExtra(GpVpnService.EXTRA_MTU, mtu)
                    putExtra(GpVpnService.EXTRA_DNS, dnsCsv)
                    putExtra(GpVpnService.EXTRA_INCLUDE_ROUTES, includeRoutesCsv)
                    putExtra(GpVpnService.EXTRA_EXCLUDE_ROUTES, excludeRoutesCsv)
                    putExtra(GpVpnService.EXTRA_SERVER, serverName)
                    putExtra(GpVpnService.EXTRA_SPLIT_MODE, splitMode)
                    putExtra(GpVpnService.EXTRA_SPLIT_APPS, splitAppsCsv)
                    putExtra(GpVpnService.EXTRA_KILL_SWITCH, killSwitch)
                }
                ContextCompat.startForegroundService(context, svcIntent)

                val ok = latch.await(15, TimeUnit.SECONDS)
                val resultFd = synchronized(pfdLock) {
                    fdLatch = null
                    deliveredFd.getAndSet(-1)
                }
                if (!ok) {
                    if (resultFd >= 0) {
                        try {
                            android.os.ParcelFileDescriptor.adoptFd(resultFd).close()
                        } catch (_: Throwable) {
                        }
                    }
                    stopTunnel(context)
                    Log.e(TAG, "Timed out waiting for GpVpnService TUN fd")
                    return@synchronized -1
                }
                resultFd
            } catch (e: Exception) {
                val leakedFd = synchronized(pfdLock) {
                    fdLatch = null
                    deliveredFd.getAndSet(-1)
                }
                if (leakedFd >= 0) {
                    try {
                        android.os.ParcelFileDescriptor.adoptFd(leakedFd).close()
                    } catch (_: Throwable) {
                    }
                }
                Log.e(TAG, "establishTunnel failed", e)
                -1
            }
        }
    }

    @JvmStatic
    fun stopTunnel(context: Context) {
        try {
            val svcIntent = Intent(context, GpVpnService::class.java).apply {
                action = GpVpnService.ACTION_STOP
            }
            context.startService(svcIntent)
        } catch (e: Exception) {
            Log.w(TAG, "stopTunnel startService warning: ${e.message}")
            try {
                context.stopService(Intent(context, GpVpnService::class.java))
            } catch (e2: Exception) {
                Log.w(TAG, "stopTunnel stopService fallback warning: ${e2.message}")
            }
        }
    }
}
