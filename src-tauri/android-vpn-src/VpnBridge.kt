package org.gpclientopen.desktop

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.net.VpnService
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.provider.Settings
import android.service.quicksettings.TileService
import android.util.Log
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.content.pm.PackageInfoCompat
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.lang.ref.WeakReference
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

object VpnBridge {
    const val REQ_VPN_PERMISSION = 4102
    const val REQ_UNKNOWN_APP_SOURCES = 4104
    const val REQ_POST_NOTIFICATIONS = 4105
    const val TILE_DISCONNECTED = 0
    const val TILE_CONNECTING = 1
    const val TILE_CONNECTED = 2
    private const val TAG = "VpnBridge"
    private const val UPDATE_PREFS_NAME = "gpclient_update_prefs"
    private const val PREF_PENDING_APK_PATH = "pending_apk_path"
    private const val PREF_PENDING_APK_TS = "pending_apk_ts"
    private const val PENDING_APK_MAX_AGE_MS = 15L * 60L * 1000L
    private const val EXPORT_MAX_AGE_MS = 15L * 60L * 1000L
    private const val CLIP_NONCE_KEY = "org.gpclientopen.secret_nonce"
    private const val EXTRA_IS_SENSITIVE_COMPAT = "android.content.extra.IS_SENSITIVE"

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

    @Volatile
    private var activeVpnDnsCsv: String = ""

    // Process-wide flag tracking whether WebView ProxyController has an active SAML proxy override.
    val samlProxyOverrideApplied = AtomicBoolean(false)

    private val pendingApkResuming = AtomicBoolean(false)
    private val notifPermissionRequested = AtomicBoolean(false)
    private val mainHandler = Handler(Looper.getMainLooper())
    private val secureRandom = SecureRandom()

    private val clipboardScheduler = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "gpclient-clipboard-clear").apply { isDaemon = true }
    }
    private val clipboardLock = Any()
    private var clipboardClearTask: ScheduledFuture<*>? = null
    private var activeClipboardNonce: String? = null
    private var pendingClearNonce: String? = null

    fun setActiveVpnDns(csv: String) {
        activeVpnDnsCsv = csv
    }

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

    @JvmStatic
    external fun nativeOnUpdateProgress(stage: String, errorMessage: String)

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

    // Single-threaded FIFO executor guarantees strict ordering of native JNI callbacks
    // (prevents rapid offline/online network events from inverting in Rust).
    private val jniEventExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "gpclient-jni-events").apply { isDaemon = true }
    }

    private val samlGenCounter = AtomicLong(0L)
    private val activeSamlGen = AtomicLong(0L)

    fun isCurrentSamlGen(gen: Long): Boolean = activeSamlGen.get() == gen
    fun clearSamlGen(gen: Long) {
        activeSamlGen.compareAndSet(gen, 0L)
    }

    fun onActivityDestroyed(activity: Activity) {
        if (activityRef?.get() === activity) {
            activityRef = null
            consentGranted.set(false)
            consentLatch?.countDown()
        }
    }

    fun requestDisconnectFromNativeUi() {
        jniEventExecutor.execute {
            try {
                nativeRequestDisconnect()
            } catch (e: Throwable) {
                Log.w(TAG, "nativeRequestDisconnect warning: ${e.message}")
            }
        }
    }

    fun requestQuickConnectFromTile() {
        jniEventExecutor.execute {
            try {
                nativeRequestQuickConnect()
            } catch (e: Throwable) {
                Log.w(TAG, "nativeRequestQuickConnect warning: ${e.message}")
            }
        }
    }

    fun notifyNetworkChanged(isAvailable: Boolean, transport: String) {
        jniEventExecutor.execute {
            try {
                nativeOnNetworkChanged(isAvailable, transport)
            } catch (e: Throwable) {
                Log.w(TAG, "nativeOnNetworkChanged warning: ${e.message}")
            }
        }
    }

    fun deliverSamlCallback(payload: String, username: String) {
        jniEventExecutor.execute {
            try {
                nativeOnSamlCallback(payload, username)
            } catch (e: Throwable) {
                Log.w(TAG, "nativeOnSamlCallback warning: ${e.message}")
            }
        }
    }

    fun notifySamlCancelled() {
        jniEventExecutor.execute {
            try {
                nativeOnSamlCancelled()
            } catch (e: Throwable) {
                Log.w(TAG, "nativeOnSamlCancelled warning: ${e.message}")
            }
        }
    }

    @JvmStatic
    fun launchSamlAuth(
        context: Context,
        loginUrl: String,
        expectedHost: String = "",
        proxyUrl: String = ""
    ): Boolean {
        val trimmed = loginUrl.trim()
        if (!trimmed.lowercase().startsWith("https://")) {
            return false
        }
        val gen = samlGenCounter.incrementAndGet()
        activeSamlGen.set(gen)
        return try {
            val intent = Intent(context.applicationContext, SamlAuthActivity::class.java).apply {
                putExtra(SamlAuthActivity.EXTRA_LOGIN_URL, trimmed)
                putExtra(SamlAuthActivity.EXTRA_EXPECTED_HOST, expectedHost.trim())
                putExtra(SamlAuthActivity.EXTRA_PROXY_URL, proxyUrl.trim())
                putExtra(SamlAuthActivity.EXTRA_SAML_GEN, gen)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.applicationContext.startActivity(intent)
            true
        } catch (e: Throwable) {
            activeSamlGen.compareAndSet(gen, 0L)
            Log.w(TAG, "launchSamlAuth failed: ${e.message}")
            false
        }
    }

    fun notifyUpdateProgress(stage: String, errorMessage: String = "") {
        jniEventExecutor.execute {
            try {
                nativeOnUpdateProgress(stage, errorMessage)
            } catch (e: Throwable) {
                Log.w(TAG, "nativeOnUpdateProgress warning: ${e.message}")
            }
        }
    }

    private fun savePendingApkPath(appCtx: Context, path: String) {
        try {
            appCtx.getSharedPreferences(UPDATE_PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(PREF_PENDING_APK_PATH, path)
                .putLong(PREF_PENDING_APK_TS, System.currentTimeMillis())
                .apply()
        } catch (_: Throwable) {
        }
    }

    private fun clearPendingApkPath(appCtx: Context) {
        try {
            appCtx.getSharedPreferences(UPDATE_PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .remove(PREF_PENDING_APK_PATH)
                .remove(PREF_PENDING_APK_TS)
                .apply()
        } catch (_: Throwable) {
        }
    }

    private fun loadPendingApkPath(appCtx: Context): String? {
        return try {
            val prefs = appCtx.getSharedPreferences(UPDATE_PREFS_NAME, Context.MODE_PRIVATE)
            val path = prefs.getString(PREF_PENDING_APK_PATH, null)?.trim().orEmpty()
            val ts = prefs.getLong(PREF_PENDING_APK_TS, 0L)
            if (path.isEmpty()) return null
            val expired = ts <= 0L || (System.currentTimeMillis() - ts) > PENDING_APK_MAX_AGE_MS
            val file = File(path)
            if (expired || !file.isFile) {
                clearPendingApkPath(appCtx)
                null
            } else {
                path
            }
        } catch (_: Throwable) {
            null
        }
    }

    fun onActivityResult(context: Context, requestCode: Int, resultCode: Int) {
        if (requestCode == REQ_VPN_PERMISSION) {
            consentGranted.set(resultCode == Activity.RESULT_OK)
            consentLatch?.countDown()
        } else if (requestCode == REQ_UNKNOWN_APP_SOURCES) {
            val appCtx = context.applicationContext
            val pending = loadPendingApkPath(appCtx)
            if (pending != null) {
                if (appCtx.packageManager.canRequestPackageInstalls()) {
                    resumePendingApkInstall(context)
                } else {
                    // User returned without granting permission; clear banner so UI doesn't stay stuck.
                    clearPendingApkPath(appCtx)
                    notifyUpdateProgress("idle")
                }
            }
        }
    }

    fun resumePendingApkInstall(context: Context) {
        val appCtx = context.applicationContext
        val pending = loadPendingApkPath(appCtx) ?: return
        if (!appCtx.packageManager.canRequestPackageInstalls()) return
        if (!pendingApkResuming.compareAndSet(false, true)) return
        jniEventExecutor.execute {
            try {
                clearPendingApkPath(appCtx)
                val outcome = installDownloadedApk(appCtx, pending)
                Log.i(TAG, "Resumed APK install: $outcome")
                when {
                    outcome == "launched" -> notifyUpdateProgress("done")
                    outcome == "permission_required" -> notifyUpdateProgress("permission_required")
                    outcome.startsWith("error:") -> notifyUpdateProgress("error", outcome.removePrefix("error:"))
                }
            } finally {
                pendingApkResuming.set(false)
            }
        }
    }

    @JvmStatic
    fun isSelfUpdateSupported(context: Context): Boolean {
        if (!BuildConfig.SELF_UPDATE_ENABLED) {
            return false
        }
        return try {
            val installer = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                context.packageManager.getInstallSourceInfo(context.packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getInstallerPackageName(context.packageName)
            }
            installer != "com.android.vending"
        } catch (_: Throwable) {
            BuildConfig.SELF_UPDATE_ENABLED
        }
    }

    @JvmStatic
    fun cleanupApkUpdatesCache(context: Context, isRecreation: Boolean = false) {
        if (isRecreation) return
        val appCtx = context.applicationContext
        jniEventExecutor.execute {
            val activePending = try {
                loadPendingApkPath(appCtx)?.let { File(it).canonicalPath }
            } catch (_: Throwable) {
                null
            }
            try {
                val apkDir = File(appCtx.cacheDir, "apk_updates")
                if (apkDir.exists()) {
                    apkDir.listFiles()?.forEach { child ->
                        val childCanonical = try {
                            child.canonicalPath
                        } catch (_: Throwable) {
                            child.absolutePath
                        }
                        val keep = activePending != null &&
                            (activePending == childCanonical ||
                                activePending.startsWith(childCanonical + File.separator))
                        if (!keep) {
                            child.deleteRecursively()
                        }
                    }
                }
            } catch (_: Throwable) {
            }
            try {
                val expDir = File(appCtx.cacheDir, "exports")
                val cutoff = System.currentTimeMillis() - EXPORT_MAX_AGE_MS
                if (expDir.exists()) {
                    expDir.listFiles()?.forEach { child ->
                        if (child.lastModified() < cutoff) {
                            child.deleteRecursively()
                        }
                    }
                }
            } catch (_: Throwable) {
            }
        }
    }

    private fun extractCertDigests(pkgInfo: PackageInfo): Set<String> {
        val md = MessageDigest.getInstance("SHA-256")
        val rawSigs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val fromSigningInfo = pkgInfo.signingInfo?.let { si ->
                if (si.hasMultipleSigners()) {
                    si.apkContentsSigners
                } else {
                    si.signingCertificateHistory?.takeIf { it.isNotEmpty() }
                        ?: si.apkContentsSigners
                }
            }
            if (fromSigningInfo != null && fromSigningInfo.isNotEmpty()) {
                fromSigningInfo
            } else {
                @Suppress("DEPRECATION")
                pkgInfo.signatures
            }
        } else {
            @Suppress("DEPRECATION")
            pkgInfo.signatures
        }
        if (rawSigs == null || rawSigs.isEmpty()) return emptySet()
        val out = HashSet<String>(rawSigs.size)
        for (sig in rawSigs) {
            val digest = md.digest(sig.toByteArray())
            out.add(digest.joinToString("") { "%02x".format(it) })
        }
        return out
    }

    @Suppress("DEPRECATION")
    private fun queryArchivePackageInfo(pm: PackageManager, apkPath: String): PackageInfo? {
        val combinedFlags = PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.GET_SIGNATURES
        val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageArchiveInfo(apkPath, PackageManager.PackageInfoFlags.of(combinedFlags.toLong()))
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pm.getPackageArchiveInfo(apkPath, combinedFlags)
        } else {
            pm.getPackageArchiveInfo(apkPath, PackageManager.GET_SIGNATURES)
        }
        if (info != null && extractCertDigests(info).isNotEmpty()) {
            return info
        }
        // Fallback for Android 9-13 OEM PackageParser builds that return null signingInfo on archives.
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageArchiveInfo(
                apkPath,
                PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNATURES.toLong())
            )
        } else {
            pm.getPackageArchiveInfo(apkPath, PackageManager.GET_SIGNATURES)
        } ?: info
    }

    @Suppress("DEPRECATION")
    private fun queryInstalledPackageInfo(pm: PackageManager, pkgName: String): PackageInfo {
        val combinedFlags = PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.GET_SIGNATURES
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(pkgName, PackageManager.PackageInfoFlags.of(combinedFlags.toLong()))
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pm.getPackageInfo(pkgName, combinedFlags)
        } else {
            pm.getPackageInfo(pkgName, PackageManager.GET_SIGNATURES)
        }
    }

    @JvmStatic
    fun installDownloadedApk(context: Context, apkPath: String): String {
        val appCtx = context.applicationContext
        if (!isSelfUpdateSupported(appCtx)) {
            return "error:In-app APK updates are disabled for this distribution channel."
        }
        return try {
            val updatesRoot = File(appCtx.cacheDir, "apk_updates").canonicalFile
            val apkFile = File(apkPath).canonicalFile
            val rootPrefix = updatesRoot.path + File.separator
            if (!apkFile.path.startsWith(rootPrefix)
                || !apkFile.isFile
                || !apkFile.name.lowercase().endsWith(".apk")
            ) {
                return "error:Invalid update APK path."
            }

            val pm = appCtx.packageManager
            val archiveInfo = queryArchivePackageInfo(pm, apkFile.path)
            if (archiveInfo == null || archiveInfo.packageName != appCtx.packageName) {
                apkFile.delete()
                return "error:Downloaded APK package ID does not match GPClient Open."
            }

            val installedInfo = queryInstalledPackageInfo(pm, appCtx.packageName)

            if (PackageInfoCompat.getLongVersionCode(archiveInfo) <= PackageInfoCompat.getLongVersionCode(installedInfo)) {
                apkFile.delete()
                return "error:Downloaded APK versionCode is not newer than the installed version."
            }

            val archiveDigests = extractCertDigests(archiveInfo)
            val installedDigests = extractCertDigests(installedInfo)
            if (archiveDigests.isEmpty() || installedDigests.isEmpty() || archiveDigests != installedDigests) {
                apkFile.delete()
                return "error:Downloaded APK signing certificate does not match the installed app."
            }

            if (!pm.canRequestPackageInstalls()) {
                savePendingApkPath(appCtx, apkFile.path)
                val permIntent = Intent(
                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:${appCtx.packageName}")
                )
                val act = activityRef?.get()
                if (act != null && !act.isFinishing && !act.isDestroyed) {
                    act.runOnUiThread {
                        try {
                            @Suppress("DEPRECATION")
                            act.startActivityForResult(permIntent, REQ_UNKNOWN_APP_SOURCES)
                        } catch (_: Throwable) {
                            permIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            appCtx.startActivity(permIntent)
                        }
                    }
                } else {
                    permIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    appCtx.startActivity(permIntent)
                }
                return "permission_required"
            }

            val act = activityRef?.get()
            if (act == null || act.isFinishing || act.isDestroyed) {
                // Defer installer launch until Activity returns to foreground so Android 10-15 BAL
                // never silently drops the package installer Intent.
                savePendingApkPath(appCtx, apkFile.path)
                return "permission_required"
            }

            clearPendingApkPath(appCtx)
            val apkUri = FileProvider.getUriForFile(
                appCtx,
                "${appCtx.packageName}.fileprovider",
                apkFile
            )
            val installIntent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(apkUri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            val launched = AtomicBoolean(false)
            val launchLatch = CountDownLatch(1)
            act.runOnUiThread {
                try {
                    if (!act.isFinishing && !act.isDestroyed) {
                        act.startActivity(installIntent)
                        launched.set(true)
                    }
                } catch (e: Throwable) {
                    Log.e(TAG, "Foreground APK installer launch failed", e)
                } finally {
                    launchLatch.countDown()
                }
            }
            launchLatch.await(3, TimeUnit.SECONDS)
            if (launched.get()) {
                "launched"
            } else {
                savePendingApkPath(appCtx, apkFile.path)
                "permission_required"
            }
        } catch (e: Throwable) {
            Log.e(TAG, "installDownloadedApk failed", e)
            "error:${e.message ?: "Failed to launch Android package installer."}"
        }
    }

    @JvmStatic
    fun shareExportedFile(context: Context, filePath: String, mimeType: String): Boolean {
        val appCtx = context.applicationContext
        return try {
            val exportsRoot = File(appCtx.cacheDir, "exports").canonicalFile
            val target = File(filePath).canonicalFile
            if (!target.path.startsWith(exportsRoot.path + File.separator) || !target.isFile) {
                return false
            }
            val uri = FileProvider.getUriForFile(appCtx, "${appCtx.packageName}.fileprovider", target)
            val send = Intent(Intent.ACTION_SEND).apply {
                type = mimeType.ifBlank { "application/octet-stream" }
                putExtra(Intent.EXTRA_STREAM, uri)
                putExtra(Intent.EXTRA_TITLE, target.name)
                clipData = ClipData.newRawUri(target.name, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            val chooser = Intent.createChooser(send, target.name).apply {
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            val act = activityRef?.get()
            if (act != null && !act.isFinishing && !act.isDestroyed) {
                val ok = AtomicBoolean(false)
                val latch = CountDownLatch(1)
                act.runOnUiThread {
                    try {
                        act.startActivity(chooser)
                        ok.set(true)
                    } catch (e: Throwable) {
                        Log.w(TAG, "Foreground share chooser failed: ${e.message}")
                    } finally {
                        latch.countDown()
                    }
                }
                latch.await(3, TimeUnit.SECONDS)
                if (!ok.get()) return false
            } else {
                chooser.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                appCtx.startActivity(chooser)
            }
            clipboardScheduler.schedule({
                try {
                    if (target.exists()) target.delete()
                } catch (_: Throwable) {
                }
            }, 15, TimeUnit.MINUTES)
            true
        } catch (e: Throwable) {
            Log.w(TAG, "shareExportedFile failed: ${e.message}")
            false
        }
    }

    private fun generateClipboardNonce(): String {
        val bytes = ByteArray(16)
        secureRandom.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    @JvmStatic
    fun copySecretToClipboard(context: Context, secret: String, ttlSeconds: Int): Boolean {
        val appCtx = context.applicationContext
        val nonce = generateClipboardNonce()
        val clip = ClipData.newPlainText("GPClient Open", secret)
        clip.description.extras = PersistableBundle().apply {
            putBoolean(EXTRA_IS_SENSITIVE_COMPAT, true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
            putString(CLIP_NONCE_KEY, nonce)
        }
        val ok = AtomicBoolean(false)
        val writeAction = {
            try {
                val cm = appCtx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                if (cm != null) {
                    cm.setPrimaryClip(clip)
                    ok.set(true)
                }
            } catch (e: Throwable) {
                Log.w(TAG, "copySecretToClipboard failed: ${e.message}")
            }
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            writeAction()
        } else {
            val latch = CountDownLatch(1)
            mainHandler.post {
                try {
                    writeAction()
                } finally {
                    latch.countDown()
                }
            }
            latch.await(2, TimeUnit.SECONDS)
        }
        if (!ok.get()) return false

        val delaySecs = ttlSeconds.coerceIn(5, 300).toLong()
        synchronized(clipboardLock) {
            clipboardClearTask?.cancel(false)
            activeClipboardNonce = nonce
            pendingClearNonce = null
            clipboardClearTask = clipboardScheduler.schedule({
                clearSecretClipboardByNonce(appCtx, nonce)
            }, delaySecs, TimeUnit.SECONDS)
        }
        return true
    }

    @JvmStatic
    fun clearSecretClipboard(context: Context) {
        val appCtx = context.applicationContext
        val expected = synchronized(clipboardLock) {
            clipboardClearTask?.cancel(false)
            clipboardClearTask = null
            val prev = activeClipboardNonce ?: pendingClearNonce
            activeClipboardNonce = null
            pendingClearNonce = null
            prev
        }
        if (expected != null) {
            clearSecretClipboardByNonce(appCtx, expected)
        }
    }

    fun onWindowFocusGained(activity: Activity) {
        val appCtx = activity.applicationContext
        val pending = synchronized(clipboardLock) {
            val p = pendingClearNonce
            pendingClearNonce = null
            p
        } ?: return
        clearSecretClipboardByNonce(appCtx, pending)
    }

    private fun clearSecretClipboardByNonce(appCtx: Context, expectedNonce: String) {
        mainHandler.post {
            try {
                val cm = appCtx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                    ?: return@post
                // Inspect only ClipDescription extras (never reads primaryClip text -> zero Android 12+ toast).
                val desc = cm.primaryClipDescription
                if (desc != null) {
                    val curNonce = desc.extras?.getString(CLIP_NONCE_KEY)
                    if (curNonce != expectedNonce) {
                        synchronized(clipboardLock) {
                            if (activeClipboardNonce == expectedNonce) activeClipboardNonce = null
                            if (pendingClearNonce == expectedNonce) pendingClearNonce = null
                        }
                        return@post
                    }
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        cm.clearPrimaryClip()
                    } else {
                        cm.setPrimaryClip(ClipData.newPlainText("", ""))
                    }
                    synchronized(clipboardLock) {
                        if (activeClipboardNonce == expectedNonce) activeClipboardNonce = null
                        if (pendingClearNonce == expectedNonce) pendingClearNonce = null
                    }
                } else {
                    // Android 10+ may hide primaryClipDescription while app is backgrounded.
                    // Attempt clearPrimaryClip on API 28+ (OP_WRITE_CLIPBOARD); also defer retry on focus.
                    var cleared = false
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        try {
                            cm.clearPrimaryClip()
                            cleared = !cm.hasPrimaryClip()
                        } catch (_: Throwable) {
                        }
                    }
                    synchronized(clipboardLock) {
                        if (cleared) {
                            if (activeClipboardNonce == expectedNonce) activeClipboardNonce = null
                            if (pendingClearNonce == expectedNonce) pendingClearNonce = null
                        } else {
                            pendingClearNonce = expectedNonce
                        }
                    }
                }
            } catch (_: Throwable) {
                synchronized(clipboardLock) {
                    pendingClearNonce = expectedNonce
                }
            }
        }
    }

    private fun ensureNotificationPermission(act: Activity?) {
        if (act == null || act.isFinishing || act.isDestroyed) return
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        if (ContextCompat.checkSelfPermission(act, Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        if (!notifPermissionRequested.compareAndSet(false, true)) return
        act.runOnUiThread {
            try {
                if (!act.isFinishing && !act.isDestroyed) {
                    ActivityCompat.requestPermissions(
                        act,
                        arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                        REQ_POST_NOTIFICATIONS
                    )
                }
            } catch (_: Throwable) {
            }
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
            val rawSsid: String? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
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
            if (tileState == TILE_CONNECTED && activeVpnDnsCsv.isNotBlank()) {
                return activeVpnDnsCsv
            }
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
                    if (act == null || act.isFinishing || act.isDestroyed) {
                        Log.e(TAG, "No foreground Activity available to request VPN permission")
                        return@synchronized -1
                    }
                    val latch = CountDownLatch(1)
                    consentGranted.set(false)
                    consentLatch = latch
                    act.runOnUiThread {
                        try {
                            if (act.isFinishing || act.isDestroyed) {
                                latch.countDown()
                                return@runOnUiThread
                            }
                            @Suppress("DEPRECATION")
                            act.startActivityForResult(prepareIntent, REQ_VPN_PERMISSION)
                        } catch (e: Throwable) {
                            Log.e(TAG, "startActivityForResult(VpnService.prepare) failed", e)
                            consentGranted.set(false)
                            latch.countDown()
                        }
                    }
                    val completed = latch.await(60, TimeUnit.SECONDS)
                    consentLatch = null
                    if (!completed || !consentGranted.get()) {
                        Log.w(TAG, "User denied or timed out Android VPN permission")
                        return@synchronized -1
                    }
                }

                // Request POST_NOTIFICATIONS right before starting the foreground VPN service
                // (never in MainActivity.onCreate, where it would dismiss launch BiometricPrompt).
                ensureNotificationPermission(activityRef?.get())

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
