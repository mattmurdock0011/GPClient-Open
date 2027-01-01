package org.gpclientopen.desktop

import android.annotation.SuppressLint
import android.app.Activity
import android.graphics.Color
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.view.WindowManager
import android.webkit.CookieManager
import android.webkit.RenderProcessGoneDetail
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebStorage
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.webkit.ProxyConfig
import androidx.webkit.ProxyController
import androidx.webkit.WebViewFeature
import org.json.JSONTokener

/**
 * Isolated, FLAG_SECURE-protected embedded SAML / SSO WebView Activity for Android.
 *
 * Security controls:
 * - Rejects any initial or redirected URL that is not strictly `https://` (or `globalprotectcallback:`).
 * - Disables file/content access on the WebView.
 * - Captures `globalprotectcallback:` and inline `<prelogin-cookie>` responses directly without clipboard copy.
 * - Wipes all WebView cookies, cache, history, and WebStorage in `onDestroy()`.
 */
class SamlAuthActivity : Activity() {
    companion object {
        const val EXTRA_LOGIN_URL = "extra_saml_login_url"
        const val EXTRA_EXPECTED_HOST = "extra_saml_expected_host"
        const val EXTRA_PROXY_URL = "extra_saml_proxy_url"
        const val EXTRA_SAML_GEN = "extra_saml_gen"
    }

    private var webView: WebView? = null
    private var completed = false
    private var expectedHost: String = ""
    private var expectedPort: Int = 443
    private var samlGen: Long = 0L

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )

        val loginUrl = intent?.getStringExtra(EXTRA_LOGIN_URL)?.trim().orEmpty()
        if (!loginUrl.lowercase().startsWith("https://")) {
            finish()
            return
        }
        samlGen = intent?.getLongExtra(EXTRA_SAML_GEN, 0L) ?: 0L
        val expPair = normalizeHostPort(intent?.getStringExtra(EXTRA_EXPECTED_HOST).orEmpty())
        expectedHost = expPair.first
        expectedPort = expPair.second
        val rawProxyUrl = intent?.getStringExtra(EXTRA_PROXY_URL)?.trim().orEmpty()

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#11141B"))
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        }

        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(Color.parseColor("#191E2A"))
            setPadding(36, 20, 24, 20)
        }

        val title = TextView(this).apply {
            text = "Corporate SSO (SAML)"
            setTextColor(Color.WHITE)
            textSize = 16f
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }

        val closeBtn = Button(this).apply {
            text = "Cancel"
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.parseColor("#2A3244"))
            setOnClickListener { finish() }
        }

        topBar.addView(title)
        topBar.addView(closeBtn)

        val wv = WebView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            settings.cacheMode = WebSettings.LOAD_NO_CACHE
            settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            settings.setSupportMultipleWindows(false)
            settings.setGeolocationEnabled(false)
            webViewClient = object : WebViewClient() {
                override fun onRenderProcessGone(
                    view: WebView?,
                    detail: RenderProcessGoneDetail?
                ): Boolean {
                    // Safely detach and destroy the crashed WebView without terminating the host app.
                    try {
                        (view?.parent as? ViewGroup)?.removeView(view)
                        view?.destroy()
                    } catch (_: Throwable) {
                    }
                    webView = null
                    finish()
                    return true
                }

                override fun shouldOverrideUrlLoading(
                    view: WebView?,
                    request: WebResourceRequest?
                ): Boolean {
                    val target = request?.url?.toString().orEmpty()
                    val isMainFrame = request?.isForMainFrame ?: false
                    return handleUrl(target, isMainFrame)
                }

                override fun onPageFinished(view: WebView?, url: String?) {
                    super.onPageFinished(view, url)
                    if (completed || view == null) return
                    val pageUrl = url.orEmpty()
                    val (pageHost, pagePort) = normalizeHostPort(pageUrl)
                    // Fail closed: require HTTPS and an exact expected VPN portal/gateway host + port match.
                    if (expectedHost.isEmpty()
                        || !pageUrl.lowercase().startsWith("https://")
                        || !pageHost.equals(expectedHost, ignoreCase = true)
                        || pagePort != expectedPort
                    ) {
                        return
                    }
                    val js = """
                        (function() {
                          try {
                            var cookie = '';
                            var el = document.querySelector('prelogin-cookie');
                            if (el && el.textContent) cookie = el.textContent.trim();
                            if (!cookie) {
                              var inp = document.querySelector('input[name="prelogin-cookie"]');
                              if (inp && inp.value) cookie = inp.value.trim();
                            }
                            if (!cookie) return '';
                            var user = '';
                            var uel = document.querySelector('saml-username');
                            if (uel && uel.textContent) user = uel.textContent.trim();
                            if (!user) {
                              var uinp = document.querySelector('input[name="saml-username"]');
                              if (uinp && uinp.value) user = uinp.value.trim();
                            }
                            return JSON.stringify({ cookie: cookie, user: user });
                          } catch (e) {}
                          return '';
                        })();
                    """.trimIndent()
                    view.evaluateJavascript(js) { raw ->
                        val decoded = try {
                            if (raw.isNullOrBlank() || raw == "null") {
                                ""
                            } else {
                                (JSONTokener(raw).nextValue() as? String)?.trim().orEmpty()
                            }
                        } catch (_: Throwable) {
                            ""
                        }
                        if (decoded.isNotEmpty() && !completed) {
                            val parsed = try {
                                org.json.JSONObject(decoded)
                            } catch (_: Throwable) {
                                null
                            }
                            val cookieVal = parsed?.optString("cookie", "")?.trim().orEmpty()
                            val userVal = parsed?.optString("user", "")?.trim().orEmpty()
                            if (cookieVal.isNotEmpty()) {
                                completed = true
                                VpnBridge.deliverSamlCallback(cookieVal, userVal)
                                finish()
                            }
                        }
                    }
                }
            }
        }

        webView = wv
        root.addView(topBar)
        root.addView(wv)
        setContentView(root)
        ViewCompat.setOnApplyWindowInsetsListener(root) { view, insets ->
            val safe = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or
                    WindowInsetsCompat.Type.displayCutout() or
                    WindowInsetsCompat.Type.ime()
            )
            view.setPadding(safe.left, safe.top, safe.right, safe.bottom)
            WindowInsetsCompat.CONSUMED
        }
        ViewCompat.requestApplyInsets(root)
        // Purge any residual SSO cookies/storage from prior crashes before loading IdP login page.
        val loadAfterClean: () -> Unit = {
            if (!isFinishing && !isDestroyed && webView === wv) {
                wv.loadUrl(loginUrl)
            }
        }
        val startCookieCleanupAndLoad: () -> Unit = {
            try {
                val cm = CookieManager.getInstance()
                WebStorage.getInstance().deleteAllData()
                cm.removeAllCookies {
                    try {
                        cm.flush()
                    } catch (_: Throwable) {
                    }
                    loadAfterClean()
                }
            } catch (_: Throwable) {
                loadAfterClean()
            }
        }

        // Enforce configured corporate HTTP/HTTPS proxy on the SAML WebView (fail closed if unsupported
        // so corporate IdP traffic never silently bypasses proxy-only networks).
        if (rawProxyUrl.isNotEmpty()) {
            val parsedProxy = try {
                android.net.Uri.parse(rawProxyUrl)
            } catch (_: Throwable) {
                null
            }
            val scheme = parsedProxy?.scheme?.lowercase().orEmpty()
            val rawHost = parsedProxy?.host?.trim().orEmpty()
            val hasUserInfo = !parsedProxy?.userInfo.isNullOrEmpty()
            if (parsedProxy == null
                || (scheme != "http" && scheme != "https")
                || rawHost.isEmpty()
                || hasUserInfo
                || !WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)
            ) {
                finish()
                return
            }
            val port = if (parsedProxy.port > 0) {
                parsedProxy.port
            } else if (scheme == "https") {
                443
            } else {
                8080
            }
            val hostFmt = if (rawHost.contains(':') && !rawHost.startsWith("[")) {
                "[$rawHost]"
            } else {
                rawHost
            }
            val normalizedProxyRule = "$scheme://$hostFmt:$port"
            try {
                val proxyCfg = ProxyConfig.Builder()
                    .addProxyRule(normalizedProxyRule)
                    .addBypassRule("<local>")
                    .addBypassRule("tauri.localhost")
                    .build()
                VpnBridge.samlProxyOverrideApplied.set(true)
                ProxyController.getInstance().setProxyOverride(
                    proxyCfg,
                    { r -> runOnUiThread(r) },
                    {
                        if (isFinishing || isDestroyed) {
                            if (VpnBridge.samlProxyOverrideApplied.getAndSet(false)) {
                                try {
                                    ProxyController.getInstance().clearProxyOverride({ r -> r.run() }, {})
                                } catch (_: Throwable) {
                                }
                            }
                        } else {
                            startCookieCleanupAndLoad()
                        }
                    }
                )
            } catch (_: Throwable) {
                if (VpnBridge.samlProxyOverrideApplied.getAndSet(false)) {
                    try {
                        ProxyController.getInstance().clearProxyOverride({ r -> r.run() }, {})
                    } catch (_: Throwable) {
                    }
                }
                finish()
                return
            }
        } else {
            // Clear any stale process-wide ProxyController override left by an interrupted session.
            if (VpnBridge.samlProxyOverrideApplied.getAndSet(false)
                && WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)
            ) {
                try {
                    ProxyController.getInstance().clearProxyOverride(
                        { r -> runOnUiThread(r) },
                        { startCookieCleanupAndLoad() }
                    )
                } catch (_: Throwable) {
                    startCookieCleanupAndLoad()
                }
            } else {
                startCookieCleanupAndLoad()
            }
        }
    }

    private fun normalizeHostPort(raw: String): Pair<String, Int> {
        return try {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return "" to 443
            val candidate = when {
                trimmed.contains("://") -> trimmed
                trimmed.count { it == ':' } > 1 && !trimmed.startsWith("[") -> "https://[$trimmed]"
                else -> "https://$trimmed"
            }
            val parsed = android.net.Uri.parse(candidate)
            val host = parsed.host
                ?.trim()
                ?.removePrefix("[")
                ?.removeSuffix("]")
                ?.lowercase()
                .orEmpty()
            val port = if (parsed.port > 0) parsed.port else 443
            host to port
        } catch (_: Throwable) {
            "" to 443
        }
    }

    private fun handleUrl(url: String, isMainFrame: Boolean): Boolean {
        val low = url.lowercase()
        if (low.startsWith("globalprotectcallback:")) {
            if (!isMainFrame) {
                // Reject subframe callback hijacking
                return true
            }
            if (!completed) {
                completed = true
                VpnBridge.deliverSamlCallback(url, "")
            }
            finish()
            return true
        }
        // Strictly block all non-HTTPS schemes inside corporate SSO flow
        if (!low.startsWith("https://")) {
            return true
        }
        // Capture same-origin HTTPS query callbacks (e.g. https://<portal>/...?prelogin-cookie=...)
        val (navHost, navPort) = normalizeHostPort(url)
        if (isMainFrame
            && expectedHost.isNotEmpty()
            && navHost.equals(expectedHost, ignoreCase = true)
            && navPort == expectedPort
        ) {
            try {
                val uri = android.net.Uri.parse(url)
                val cookie = findQueryParamIgnoreCase(uri, "prelogin-cookie", "portal-userauthcookie")
                if (cookie.isNotEmpty()) {
                    val user = findQueryParamIgnoreCase(uri, "saml-username", "username", "user")
                    if (!completed) {
                        completed = true
                        VpnBridge.deliverSamlCallback(cookie, user)
                    }
                    finish()
                    return true
                }
            } catch (_: Throwable) {
            }
        }
        return false
    }

    private fun findQueryParamIgnoreCase(uri: android.net.Uri, vararg targetNames: String): String {
        val names = try {
            uri.queryParameterNames
        } catch (_: Throwable) {
            return ""
        }
        for (target in targetNames) {
            for (actual in names) {
                if (actual.equals(target, ignoreCase = true)) {
                    val value = uri.getQueryParameter(actual)?.trim().orEmpty()
                    if (value.isNotEmpty()) {
                        return value
                    }
                }
            }
        }
        return ""
    }

    override fun onDestroy() {
        val isLatestChallenge = samlGen == 0L || VpnBridge.isCurrentSamlGen(samlGen)
        if (!completed && !isChangingConfigurations && isLatestChallenge) {
            completed = true
            VpnBridge.notifySamlCancelled()
        }
        try {
            // Only purge shared CookieManager / WebStorage / ProxyController when no newer SAML
            // challenge is open AND this is not an Activity configuration-change recreation.
            if (isLatestChallenge && !isChangingConfigurations) {
                if (VpnBridge.samlProxyOverrideApplied.getAndSet(false)
                    && WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)
                ) {
                    try {
                        ProxyController.getInstance().clearProxyOverride({ r -> r.run() }, {})
                    } catch (_: Throwable) {
                    }
                }
                val cm = CookieManager.getInstance()
                cm.removeAllCookies {
                    try {
                        cm.flush()
                    } catch (_: Throwable) {
                    }
                }
                WebStorage.getInstance().deleteAllData()
                if (samlGen != 0L) {
                    VpnBridge.clearSamlGen(samlGen)
                }
            }
            webView?.apply {
                stopLoading()
                clearFormData()
                clearHistory()
                clearCache(true)
                destroy()
            }
        } catch (_: Throwable) {
        }
        webView = null
        super.onDestroy()
    }
}
