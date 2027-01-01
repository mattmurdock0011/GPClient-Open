package org.gpclientopen.desktop

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.util.Log
import com.google.android.gms.auth.api.phone.SmsRetriever
import com.google.android.gms.common.api.CommonStatusCodes
import com.google.android.gms.common.api.Status
import java.lang.ref.WeakReference

/**
 * Play-Store-compliant SMS OTP auto-fill bridge backed by Google Play Services
 * SMS User Consent API. Requires zero SMS runtime permissions and works with
 * any corporate VPN SMS gateway without changing server-side message formats.
 */
object SmsConsentBridge {
    const val REQ_SMS_USER_CONSENT = 4103
    private const val TAG = "SmsConsentBridge"

    private val lock = Any()

    @Volatile
    private var activityRef: WeakReference<Activity>? = null

    private var registeredReceiver: BroadcastReceiver? = null
    private var registeredAppContext: Context? = null

    @JvmStatic
    external fun nativeOnSmsMessageReceived(message: String)

    fun attachActivity(activity: Activity) {
        activityRef = WeakReference(activity)
    }

    fun onActivityDestroyed(activity: Activity) {
        if (activityRef?.get() === activity) {
            activityRef = null
            stopListening(activity)
        }
    }

    @JvmStatic
    fun startListening(context: Context): Boolean {
        return try {
            val appCtx = context.applicationContext
            stopListening(appCtx)

            val receiver = object : BroadcastReceiver() {
                override fun onReceive(ctx: Context, intent: Intent) {
                    if (SmsRetriever.SMS_RETRIEVED_ACTION != intent.action) return
                    val extras = intent.extras ?: return
                    val status: Status? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        extras.getParcelable(SmsRetriever.EXTRA_STATUS, Status::class.java)
                    } else {
                        @Suppress("DEPRECATION")
                        extras.getParcelable(SmsRetriever.EXTRA_STATUS)
                    }
                    when (status?.statusCode) {
                        CommonStatusCodes.SUCCESS -> {
                            stopListeningIfMatch(appCtx, this)
                            val consentIntent: Intent? =
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                    extras.getParcelable(
                                        SmsRetriever.EXTRA_CONSENT_INTENT,
                                        Intent::class.java
                                    )
                                } else {
                                    @Suppress("DEPRECATION")
                                    extras.getParcelable(SmsRetriever.EXTRA_CONSENT_INTENT)
                                }
                            val act = activityRef?.get()
                            if (consentIntent != null && act != null && !act.isFinishing && !act.isDestroyed) {
                                // Validate target component belongs strictly to Google Play Services
                                // and carries no URI permission grant flags before forwarding.
                                val resolved = consentIntent.resolveActivity(appCtx.packageManager)
                                val hasDangerousFlags = (consentIntent.flags and (
                                    Intent.FLAG_GRANT_READ_URI_PERMISSION or
                                        Intent.FLAG_GRANT_WRITE_URI_PERMISSION or
                                        Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION or
                                        Intent.FLAG_GRANT_PREFIX_URI_PERMISSION
                                )) != 0
                                if (resolved?.packageName != "com.google.android.gms"
                                    || hasDangerousFlags
                                    || consentIntent.selector != null
                                ) {
                                    Log.w(TAG, "Rejected untrusted SMS consent intent target: ${resolved?.packageName}")
                                    return
                                }
                                consentIntent.component = resolved
                                act.runOnUiThread {
                                    try {
                                        @Suppress("DEPRECATION")
                                        act.startActivityForResult(consentIntent, REQ_SMS_USER_CONSENT)
                                    } catch (e: ActivityNotFoundException) {
                                        Log.w(TAG, "SMS consent sheet unavailable: ${e.message}")
                                    } catch (e: Exception) {
                                        Log.w(TAG, "Failed to open SMS consent sheet: ${e.message}")
                                    }
                                }
                            }
                        }
                        CommonStatusCodes.TIMEOUT -> {
                            Log.d(TAG, "SMS User Consent timed out waiting for message")
                            stopListeningIfMatch(appCtx, this)
                        }
                    }
                }
            }

            val filter = IntentFilter(SmsRetriever.SMS_RETRIEVED_ACTION)
            synchronized(lock) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    appCtx.registerReceiver(
                        receiver,
                        filter,
                        SmsRetriever.SEND_PERMISSION,
                        null,
                        Context.RECEIVER_EXPORTED
                    )
                } else {
                    @Suppress("UnspecifiedRegisterReceiverFlag")
                    appCtx.registerReceiver(
                        receiver,
                        filter,
                        SmsRetriever.SEND_PERMISSION,
                        null
                    )
                }
                registeredReceiver = receiver
                registeredAppContext = appCtx
            }

            SmsRetriever.getClient(appCtx)
                .startSmsUserConsent(null)
                .addOnSuccessListener {
                    Log.d(TAG, "SMS User Consent listener started")
                }
                .addOnFailureListener { err ->
                    Log.w(TAG, "SMS User Consent unavailable on this device: ${err.message}")
                    stopListeningIfMatch(appCtx, receiver)
                }
            true
        } catch (e: Throwable) {
            Log.w(TAG, "startListening failed: ${e.message}")
            false
        }
    }

    private fun stopListeningIfMatch(context: Context?, expected: BroadcastReceiver) {
        synchronized(lock) {
            if (registeredReceiver !== expected) return
            val ctx = registeredAppContext ?: context?.applicationContext
            registeredReceiver = null
            registeredAppContext = null
            if (ctx != null) {
                try {
                    ctx.unregisterReceiver(expected)
                } catch (_: Throwable) {
                }
            }
        }
    }

    @JvmStatic
    fun stopListening(context: Context?) {
        synchronized(lock) {
            val rec = registeredReceiver
            val ctx = registeredAppContext ?: context?.applicationContext
            registeredReceiver = null
            registeredAppContext = null
            if (rec != null && ctx != null) {
                try {
                    ctx.unregisterReceiver(rec)
                } catch (_: IllegalArgumentException) {
                    // Already unregistered
                } catch (e: Throwable) {
                    Log.w(TAG, "unregisterReceiver warning: ${e.message}")
                }
            }
        }
    }

    fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode != REQ_SMS_USER_CONSENT) return
        stopListening(null)
        if (resultCode != Activity.RESULT_OK || data == null) return
        val message = data.getStringExtra(SmsRetriever.EXTRA_SMS_MESSAGE) ?: return
        if (message.isBlank()) return
        Thread {
            try {
                nativeOnSmsMessageReceived(message)
            } catch (e: Throwable) {
                Log.e(TAG, "Failed to deliver SMS OTP to native Rust bridge", e)
            }
        }.start()
    }
}
