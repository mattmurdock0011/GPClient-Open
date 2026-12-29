package org.gpclientopen.desktop

import android.annotation.SuppressLint
import android.app.Activity
import android.graphics.Color
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.view.WindowManager
import android.webkit.CookieManager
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
    }

    private var webView: WebView? = null
    private var completed = false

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
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(
                    view: WebView?,
                    request: WebResourceRequest?
                ): Boolean {
                    val target = request?.url?.toString().orEmpty()
                    return handleUrl(target)
                }

                override fun onPageFinished(view: WebView?, url: String?) {
                    super.onPageFinished(view, url)
                    if (completed || view == null) return
                    val js = """
                        (function() {
                          try {
                            var h = document.documentElement ? document.documentElement.innerHTML : '';
                            var cookie = '';
                            var m = h.match(/<prelogin-cookie[^>]*>([^<]+)<\/prelogin-cookie>/i);
                            if (m && m[1]) cookie = m[1];
                            if (!cookie) {
                              var inp = document.querySelector('input[name="prelogin-cookie"]');
                              if (inp && inp.value) cookie = inp.value;
                            }
                            if (!cookie) return '';
                            var user = '';
                            var um = h.match(/<saml-username[^>]*>([^<]+)<\/saml-username>/i);
                            if (um && um[1]) user = um[1];
                            if (!user) {
                              var uinp = document.querySelector('input[name="saml-username"]');
                              if (uinp && uinp.value) user = uinp.value;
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
        wv.loadUrl(loginUrl)
    }

    private fun handleUrl(url: String): Boolean {
        val low = url.lowercase()
        if (low.startsWith("globalprotectcallback:")) {
            if (!completed) {
                completed = true
                VpnBridge.deliverSamlCallback(url, "")
            }
            finish()
            return true
        }
        // Strictly block all non-HTTPS schemes inside corporate SSO flow
        return !low.startsWith("https://")
    }

    override fun onDestroy() {
        if (!completed) {
            completed = true
            VpnBridge.notifySamlCancelled()
        }
        try {
            val cm = CookieManager.getInstance()
            cm.removeAllCookies(null)
            cm.flush()
            WebStorage.getInstance().deleteAllData()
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
