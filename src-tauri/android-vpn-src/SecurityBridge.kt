package org.gpclientopen.desktop

import android.app.Activity
import android.content.Context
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

    @Volatile
    private var activityRef: WeakReference<Activity>? = null

    fun attachActivity(activity: Activity) {
        activityRef = WeakReference(activity)
    }

    private fun getOrCreateHardwareKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = ks.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry
        if (existing != null) return existing.secretKey

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    @JvmStatic
    fun encryptVault(plaintext: String): String {
        val plainBytes = plaintext.toByteArray(Charsets.UTF_8)
        return try {
            val key = getOrCreateHardwareKey()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val iv = cipher.iv
            val ct = cipher.doFinal(plainBytes)
            val combined = ByteArray(iv.size + ct.size)
            System.arraycopy(iv, 0, combined, 0, iv.size)
            System.arraycopy(ct, 0, combined, iv.size, ct.size)
            PREFIX_AKS1 + Base64.encodeToString(combined, Base64.NO_WRAP)
        } catch (e: Throwable) {
            Log.e(TAG, "AndroidKeyStore encryptVault failed", e)
            ""
        } finally {
            plainBytes.fill(0)
        }
    }

    @JvmStatic
    fun decryptVault(stored: String): String {
        if (!stored.startsWith(PREFIX_AKS1)) {
            // Backward-compatible transparent migration from pre-v1.1.0 plaintext FBE vault
            return stored
        }
        var plainBytes: ByteArray? = null
        return try {
            val raw = Base64.decode(stored.removePrefix(PREFIX_AKS1), Base64.NO_WRAP)
            if (raw.size <= 12) return ""
            val iv = raw.copyOfRange(0, 12)
            val ct = raw.copyOfRange(12, raw.size)
            val key = getOrCreateHardwareKey()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            plainBytes = cipher.doFinal(ct)
            String(plainBytes, Charsets.UTF_8)
        } catch (e: Throwable) {
            Log.e(TAG, "AndroidKeyStore decryptVault failed", e)
            ""
        } finally {
            plainBytes?.fill(0)
        }
    }

    @JvmStatic
    fun isBiometricAvailable(context: Context): Boolean {
        return try {
            val authenticators =
                BiometricManager.Authenticators.BIOMETRIC_STRONG or
                    BiometricManager.Authenticators.BIOMETRIC_WEAK or
                    BiometricManager.Authenticators.DEVICE_CREDENTIAL
            BiometricManager.from(context).canAuthenticate(authenticators) ==
                BiometricManager.BIOMETRIC_SUCCESS
        } catch (e: Throwable) {
            Log.w(TAG, "isBiometricAvailable warning: ${e.message}")
            false
        }
    }

    @JvmStatic
    fun authenticateBiometric(title: String, subtitle: String): Boolean {
        val act = activityRef?.get() as? FragmentActivity ?: return false
        if (act.isFinishing || act.isDestroyed) return false

        val latch = CountDownLatch(1)
        val granted = AtomicBoolean(false)

        act.runOnUiThread {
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
                val info = BiometricPrompt.PromptInfo.Builder()
                    .setTitle(title.ifBlank { "GPClient Open" })
                    .setSubtitle(subtitle)
                    .setAllowedAuthenticators(
                        BiometricManager.Authenticators.BIOMETRIC_STRONG or
                            BiometricManager.Authenticators.BIOMETRIC_WEAK or
                            BiometricManager.Authenticators.DEVICE_CREDENTIAL
                    )
                    .build()
                prompt.authenticate(info)
            } catch (e: Throwable) {
                Log.e(TAG, "BiometricPrompt failed", e)
                granted.set(false)
                latch.countDown()
            }
        }

        latch.await(60, TimeUnit.SECONDS)
        return granted.get()
    }
}
