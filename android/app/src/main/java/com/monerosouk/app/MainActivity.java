package com.monerosouk.app;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.ClipData;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Insets;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.webkit.JavascriptInterface;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;
import androidx.webkit.ProxyConfig;
import androidx.webkit.ProxyController;
import androidx.webkit.WebViewAssetLoader;
import androidx.webkit.WebViewFeature;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.concurrent.Executor;

public class MainActivity extends Activity {
    private static final String APP_HOST = "appassets.androidplatform.net";
    private static final String START_URL = "https://" + APP_HOST + "/assets/www/index.html";
    private static final String PREFS = "monerosouk_prefs";
    private static final String KEY_TOR_PROXY = "tor_proxy_uri";
    private static final int REQ_PICK_FILE = 1001;
    private static final int REQ_SAVE_FILE = 1002;
    private static final int BG_COLOR = 0xFF0D1117;

    private WebView webView;
    private ValueCallback<Uri[]> fileUploadCallback;
    private String pendingSaveContent;
    private Object backInvokedCallback;
    private final Executor mainExecutor = this::runOnUiThread;

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        if (Build.VERSION.SDK_INT >= 30) {
            WindowInsetsController ic = getWindow().getInsetsController();
            if (ic != null) {
                ic.setSystemBarsAppearance(
                        0,
                        WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                                | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
                );
            }
        }

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(BG_COLOR);
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            if (Build.VERSION.SDK_INT >= 30) {
                Insets bars = insets.getInsets(
                        WindowInsets.Type.systemBars()
                                | WindowInsets.Type.displayCutout()
                                | WindowInsets.Type.ime()
                );
                v.setPadding(bars.left, bars.top, bars.right, bars.bottom);
                return WindowInsets.CONSUMED;
            }
            return applyLegacyInsets(v, insets);
        });

        webView = new WebView(this);
        webView.setBackgroundColor(BG_COLOR);
        root.addView(
                webView,
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.MATCH_PARENT
                )
        );
        setContentView(root);

        WebSettings s = webView.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(true);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        s.setMediaPlaybackRequiresUserGesture(true);
        s.setSafeBrowsingEnabled(false);

        final WebViewAssetLoader assetLoader = new WebViewAssetLoader.Builder()
                .setDomain(APP_HOST)
                .addPathHandler("/assets/", new WebViewAssetLoader.AssetsPathHandler(this))
                .build();

        applySavedProxy();
        webView.addJavascriptInterface(new AndroidBridge(), "MoneroSoukAndroid");

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                Uri uri = request.getUrl();
                if (!APP_HOST.equals(uri.getHost())) {
                    return super.shouldInterceptRequest(view, request);
                }
                WebResourceResponse resp = assetLoader.shouldInterceptRequest(uri);
                if (resp != null) {
                    String path = uri.getPath() == null ? "" : uri.getPath().toLowerCase(Locale.US);
                    if (path.endsWith(".mjs") || path.endsWith(".js")) {
                        resp.setMimeType("text/javascript");
                    } else if (path.endsWith(".wasm")) {
                        resp.setMimeType("application/wasm");
                    } else if (path.endsWith(".json") || path.endsWith(".webmanifest")) {
                        resp.setMimeType("application/json");
                    } else if (path.endsWith(".css")) {
                        resp.setMimeType("text/css");
                    } else if (path.endsWith(".svg")) {
                        resp.setMimeType("image/svg+xml");
                    }
                }
                return resp;
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri uri = request.getUrl();
                if (APP_HOST.equals(uri.getHost())) return false;
                String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.US);
                if ("https".equals(scheme) || "http".equals(scheme) || "nostrconnect".equals(scheme) || "nostrsigner".equals(scheme)) {
                    try {
                        startActivity(new Intent(Intent.ACTION_VIEW, uri));
                    } catch (Exception ignored) {
                    }
                    return true;
                }
                return true;
            }
        });

        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(
                    WebView view,
                    ValueCallback<Uri[]> filePathCallback,
                    FileChooserParams fileChooserParams
            ) {
                if (fileUploadCallback != null) {
                    fileUploadCallback.onReceiveValue(null);
                }
                fileUploadCallback = filePathCallback;
                Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                String[] accept = fileChooserParams != null ? fileChooserParams.getAcceptTypes() : null;
                intent.setType((accept != null && accept.length > 0 && !accept[0].isEmpty()) ? accept[0] : "*/*");
                try {
                    startActivityForResult(Intent.createChooser(intent, "Select file"), REQ_PICK_FILE);
                    return true;
                } catch (Exception e) {
                    fileUploadCallback = null;
                    return false;
                }
            }
        });

        if (Build.VERSION.SDK_INT >= 33) {
            OnBackInvokedCallback cb = this::handleBackNavigation;
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
                    OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                    cb
            );
            backInvokedCallback = cb;
        }

        if (savedInstanceState != null) {
            webView.restoreState(savedInstanceState);
        } else {
            webView.loadUrl(START_URL);
        }
    }

    @SuppressWarnings("deprecation")
    private static WindowInsets applyLegacyInsets(android.view.View v, WindowInsets insets) {
        v.setPadding(
                insets.getSystemWindowInsetLeft(),
                insets.getSystemWindowInsetTop(),
                insets.getSystemWindowInsetRight(),
                insets.getSystemWindowInsetBottom()
        );
        return insets.consumeSystemWindowInsets();
    }

    private void handleBackNavigation() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
        } else {
            finish();
        }
    }

    @SuppressWarnings("deprecation")
    @Override
    public void onBackPressed() {
        handleBackNavigation();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_PICK_FILE) {
            if (fileUploadCallback == null) return;
            Uri[] uris = null;
            if (resultCode == RESULT_OK && data != null) {
                if (data.getData() != null) {
                    uris = new Uri[]{data.getData()};
                } else if (data.getClipData() != null && data.getClipData().getItemCount() > 0) {
                    ClipData clip = data.getClipData();
                    int n = clip.getItemCount();
                    uris = new Uri[n];
                    for (int i = 0; i < n; i++) {
                        uris[i] = clip.getItemAt(i).getUri();
                    }
                }
            }
            fileUploadCallback.onReceiveValue(uris);
            fileUploadCallback = null;
        } else if (requestCode == REQ_SAVE_FILE) {
            String content = pendingSaveContent;
            pendingSaveContent = null;
            if (content == null || resultCode != RESULT_OK || data == null || data.getData() == null) return;
            try (OutputStream out = getContentResolver().openOutputStream(data.getData())) {
                if (out != null) {
                    out.write(content.getBytes(StandardCharsets.UTF_8));
                    out.flush();
                }
            } catch (Exception ignored) {
            }
        }
    }

    private void applySavedProxy() {
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) return;
        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        String proxyUri = prefs.getString(KEY_TOR_PROXY, "");
        if (proxyUri != null && !proxyUri.isEmpty()) {
            ProxyConfig cfg = new ProxyConfig.Builder()
                    .addProxyRule(proxyUri)
                    .addBypassRule(APP_HOST)
                    .build();
            ProxyController.getInstance().setProxyOverride(cfg, mainExecutor, () -> {});
        } else {
            ProxyController.getInstance().clearProxyOverride(mainExecutor, () -> {});
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        if (webView != null) {
            webView.saveState(outState);
        }
    }

    @Override
    protected void onDestroy() {
        if (Build.VERSION.SDK_INT >= 33 && backInvokedCallback != null) {
            getOnBackInvokedDispatcher().unregisterOnBackInvokedCallback(
                    (OnBackInvokedCallback) backInvokedCallback
            );
            backInvokedCallback = null;
        }
        if (fileUploadCallback != null) {
            fileUploadCallback.onReceiveValue(null);
            fileUploadCallback = null;
        }
        super.onDestroy();
    }

    final class AndroidBridge {
        @JavascriptInterface
        public boolean setTorProxy(String proxyUri) {
            String clean = proxyUri == null ? "" : proxyUri.trim();
            if (!clean.isEmpty()) {
                if (!clean.startsWith("socks5://") && !clean.startsWith("http://")) {
                    return false;
                }
                Uri parsed = Uri.parse(clean);
                String host = parsed.getHost() == null ? "" : parsed.getHost().toLowerCase(Locale.US);
                int port = parsed.getPort();
                boolean isLoopback = "127.0.0.1".equals(host) || "localhost".equals(host) || "[::1]".equals(host) || "::1".equals(host);
                if (!isLoopback || port < 1 || port > 65535) {
                    return false;
                }
                if (!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
                    getSharedPreferences(PREFS, MODE_PRIVATE).edit().remove(KEY_TOR_PROXY).apply();
                    return false;
                }
            }
            getSharedPreferences(PREFS, MODE_PRIVATE).edit().putString(KEY_TOR_PROXY, clean).apply();
            runOnUiThread(MainActivity.this::applySavedProxy);
            return true;
        }

        @JavascriptInterface
        public String getTorProxy() {
            if (!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
                return "";
            }
            return getSharedPreferences(PREFS, MODE_PRIVATE).getString(KEY_TOR_PROXY, "");
        }

        @JavascriptInterface
        public void saveBackupFile(String filename, String content) {
            if (content == null) return;
            pendingSaveContent = content;
            String safeName = (filename == null || filename.isEmpty()) ? "monerosouk-backup.json" : filename;
            Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("application/json");
            intent.putExtra(Intent.EXTRA_TITLE, safeName);
            runOnUiThread(() -> startActivityForResult(intent, REQ_SAVE_FILE));
        }
    }
}
