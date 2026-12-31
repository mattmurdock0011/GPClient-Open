package org.gpclientopen.desktop

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.lang.ref.WeakReference
import java.security.KeyStore
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-backed AndroidKeyStore AES-256-GCM vault encryption and native BiometricPrompt bridge.
 */
object SecurityBridge {
    private const val TAG = "SecurityBridge"
    private const val KEY_ALIAS = "gpclient_open_vault_key_v1"
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val PREFIX_AKS1 = "AKS1:"
    private const val PREFIX_AKS2 = "AKS2:"
    private val VAULT_AAD_V2 = "gpclient-open-vault-v2".toByteArray(Charsets.UTF_8)

    @Volatile
    private var activityRef: WeakReference<Activity>? = null

    private val biometricLock = ReentrantLock()
    private val activeLatchRef = AtomicReference<CountDownLatch?>(null)
    private val activePromptRef = AtomicReference<BiometricPrompt?>(null)

    fun attachActivity(activity: Activity) {
        activityRef = WeakReference(activity)
    }

    fun onActivityDestroyed(activity: Activity) {
        if (activityRef?.get() === activity) {
            activityRef = null
            try {
                activePromptRef.getAndSet(null)?.cancelAuthentication()
            } catch (_: Throwable) {
            }
            activeLatchRef.getAndSet(null)?.countDown()
        }
    }

    @Synchronized
    private fun getOrCreateHardwareKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = ks.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry
        if (existing != null) return existing.secretKey

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setUnlockedDeviceRequired(true)
        }
        keyGen.init(builder.build())
        return keyGen.generateKey()
    }

    @JvmStatic
    fun encryptVault(plaintext: String): String {
        val plainBytes = plaintext.toByteArray(Charsets.UTF_8)
        return try {
            val key = getOrCreateHardwareKey()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            cipher.updateAAD(VAULT_AAD_V2)
            val iv = cipher.iv
            val ct = cipher.doFinal(plainBytes)
            val combined = ByteArray(iv.size + ct.size)
            System.arraycopy(iv, 0, combined, 0, iv.size)
            System.arraycopy(ct, 0, combined, iv.size, ct.size)
            PREFIX_AKS2 + Base64.encodeToString(combined, Base64.NO_WRAP)
        } catch (e: Throwable) {
            Log.e(TAG, "AndroidKeyStore encryptVault failed", e)
            ""
        } finally {
            plainBytes.fill(0)
        }
    }

    @JvmStatic
    fun decryptVault(stored: String): String {
        val isV2 = stored.startsWith(PREFIX_AKS2)
        val isV1 = stored.startsWith(PREFIX_AKS1)
        if (!isV2 && !isV1) {
            // Backward-compatible transparent migration from pre-v1.1.0 plaintext FBE vault
            return stored
        }
        var plainBytes: ByteArray? = null
        return try {
            val prefix = if (isV2) PREFIX_AKS2 else PREFIX_AKS1
            val raw = Base64.decode(stored.removePrefix(prefix), Base64.NO_WRAP)
            if (raw.size <= 12) return ""
            val iv = raw.copyOfRange(0, 12)
            val ct = raw.copyOfRange(12, raw.size)
            val key = getOrCreateHardwareKey()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            if (isV2) {
                cipher.updateAAD(VAULT_AAD_V2)
            }
            plainBytes = cipher.doFinal(ct)
            String(plainBytes, Charsets.UTF_8)
        } catch (e: Throwable) {
            Log.e(TAG, "AndroidKeyStore decryptVault failed", e)
            ""
        } finally {
            plainBytes?.fill(0)
        }
    }

    private fun strongAuthenticators(): Int =
        BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL

    @JvmStatic
    fun isBiometricAvailable(context: Context): Boolean {
        return try {
            val bm = BiometricManager.from(context)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                bm.canAuthenticate(strongAuthenticators()) == BiometricManager.BIOMETRIC_SUCCESS
            } else {
                // On API 26-29, BIOMETRIC_STRONG | DEVICE_CREDENTIAL returns BIOMETRIC_ERROR_UNSUPPORTED.
                // Check BIOMETRIC_STRONG and fall back to KeyguardManager.isDeviceSecure to match authenticateBiometric().
                val bioOk = bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
                    BiometricManager.BIOMETRIC_SUCCESS
                if (bioOk) {
                    true
                } else {
                    val km = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
                    km?.isDeviceSecure == true
                }
            }
        } catch (e: Throwable) {
            Log.w(TAG, "isBiometricAvailable warning: ${e.message}")
            false
        }
    }

    @JvmStatic
    fun authenticateBiometric(title: String, subtitle: String): Boolean {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            Log.e(TAG, "Refusing to block main UI thread in authenticateBiometric")
            return false
        }
        if (!biometricLock.tryLock()) {
            Log.w(TAG, "Rejected overlapping BiometricPrompt request")
            return false
        }
        try {
            val act = activityRef?.get() as? FragmentActivity ?: return false
            if (act.isFinishing || act.isDestroyed) return false

            val latch = CountDownLatch(1)
            val granted = AtomicBoolean(false)
            activeLatchRef.set(latch)
            activePromptRef.set(null)

            try {
                act.runOnUiThread {
                    if (act.isFinishing || act.isDestroyed) {
                        latch.countDown()
                        return@runOnUiThread
                    }
                    try {
                        val executor = ContextCompat.getMainExecutor(act)
                        val callback = object : BiometricPrompt.AuthenticationCallback() {
                            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                                granted.set(true)
                                latch.countDown()
                            }

                            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                                granted.set(false)
                                latch.countDown()
                            }
                        }
                        val prompt = BiometricPrompt(act, executor, callback)
                        activePromptRef.set(prompt)
                        val infoBuilder = BiometricPrompt.PromptInfo.Builder()
                            .setTitle(title.ifBlank { "GPClient Open" })
                            .setSubtitle(subtitle)
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                            infoBuilder.setAllowedAuthenticators(strongAuthenticators())
                        } else {
                            @Suppress("DEPRECATION")
                            infoBuilder.setDeviceCredentialAllowed(true)
                        }
                        prompt.authenticate(infoBuilder.build())
                    } catch (e: Throwable) {
                        Log.e(TAG, "BiometricPrompt failed", e)
                        granted.set(false)
                        latch.countDown()
                    }
                }

                val completed = latch.await(60, TimeUnit.SECONDS)
                if (!completed) {
                    act.runOnUiThread {
                        try {
                            activePromptRef.get()?.cancelAuthentication()
                        } catch (_: Throwable) {
                        }
                    }
                    return false
                }
                return granted.get()
            } finally {
                activePromptRef.set(null)
                activeLatchRef.compareAndSet(latch, null)
            }
        } finally {
            biometricLock.unlock()
        }
    }
}
