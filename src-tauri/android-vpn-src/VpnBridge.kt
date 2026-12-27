package org.gpclientopen.desktop

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Log
import androidx.core.content.ContextCompat
import java.lang.ref.WeakReference
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

object VpnBridge {
    const val REQ_VPN_PERMISSION = 4102
    private const val TAG = "VpnBridge"

    @Volatile
    private var activityRef: WeakReference<Activity>? = null

    @Volatile
    private var consentLatch: CountDownLatch? = null
    private val consentGranted = AtomicBoolean(false)

    @Volatile
    private var fdLatch: CountDownLatch? = null
    private val deliveredFd = AtomicInteger(-1)

    fun attachActivity(activity: Activity) {
        activityRef = WeakReference(activity)
    }

    fun onActivityResult(requestCode: Int, resultCode: Int) {
        if (requestCode == REQ_VPN_PERMISSION) {
            consentGranted.set(resultCode == Activity.RESULT_OK)
            consentLatch?.countDown()
        }
    }

    fun deliverTunnelFd(fd: Int) {
        deliveredFd.set(fd)
        fdLatch?.countDown()
    }

    @JvmStatic
    fun establishTunnel(
        context: Context,
        ip: String,
        mtu: Int,
        dnsCsv: String,
        includeRoutesCsv: String,
        excludeRoutesCsv: String,
        serverName: String
    ): Int {
        return try {
            val prepareIntent = VpnService.prepare(context)
            if (prepareIntent != null) {
                val act = activityRef?.get()
                if (act == null) {
                    Log.e(TAG, "No foreground Activity available to request VPN permission")
                    return -1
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
                    return -1
                }
            }

            val latch = CountDownLatch(1)
            deliveredFd.set(-1)
            fdLatch = latch

            val svcIntent = Intent(context, GpVpnService::class.java).apply {
                action = GpVpnService.ACTION_START
                putExtra(GpVpnService.EXTRA_IP, ip)
                putExtra(GpVpnService.EXTRA_MTU, mtu)
                putExtra(GpVpnService.EXTRA_DNS, dnsCsv)
                putExtra(GpVpnService.EXTRA_INCLUDE_ROUTES, includeRoutesCsv)
                putExtra(GpVpnService.EXTRA_EXCLUDE_ROUTES, excludeRoutesCsv)
                putExtra(GpVpnService.EXTRA_SERVER, serverName)
            }
            ContextCompat.startForegroundService(context, svcIntent)

            val ok = latch.await(15, TimeUnit.SECONDS)
            fdLatch = null
            if (!ok) {
                Log.e(TAG, "Timed out waiting for GpVpnService TUN fd")
                return -1
            }
            deliveredFd.get()
        } catch (e: Exception) {
            Log.e(TAG, "establishTunnel failed", e)
            -1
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
            Log.w(TAG, "stopTunnel warning: ${e.message}")
        }
    }
}
