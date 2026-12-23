package com.monerosouk.app;

import android.annotation.SuppressLint;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.JavascriptInterface;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import androidx.activity.OnBackPressedCallback;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import androidx.webkit.ProxyConfig;
import androidx.webkit.ProxyController;
import androidx.webkit.WebViewAssetLoader;
import androidx.webkit.WebViewFeature;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

public class MainActivity extends AppCompatActivity {
    private static final String APP_HOST = "appassets.androidplatform.net";
    private static final String START_URL = "https://" + APP_HOST + "/assets/www/index.html";
    private static final String PREFS = "monerosouk_prefs";
    private static final String KEY_TOR_PROXY = "tor_proxy_uri";

    private WebView webView;
    private ValueCallback<Uri[]> fileUploadCallback;
    private String pendingSaveContent;

    private final ActivityResultLauncher<Intent> filePickerLauncher =
            registerForActivityResult(new ActivityResultContracts.StartActivityForResult(), result -> {
                if (fileUploadCallback == null) return;
                Uri[] uris = null;
                if (result.getResultCode() == RESULT_OK && result.getData() != null) {
                    Intent data = result.getData();
                    if (data.getData() != null) {
                        uris = new Uri[]{data.getData()};
                    } else if (data.getClipData() != null && data.getClipData().getItemCount() > 0) {
                        int n = data.getClipData().getItemCount();
                        uris = new Uri[n];
                        for (int i = 0; i < n; i++) {
                            uris[i] = data.getClipData().getItemAt(i).getUri();
                        }
                    }
                }
                fileUploadCallback.onReceiveValue(uris);
                fileUploadCallback = null;
            });

    private final ActivityResultLauncher<Intent> saveFileLauncher =
            registerForActivityResult(new ActivityResultContracts.StartActivityForResult(), result -> {
                String content = pendingSaveContent;
                pendingSaveContent = null;
                if (content == null || result.getResultCode() != RESULT_OK || result.getData() == null) return;
                Uri uri = result.getData().getData();
                if (uri == null) return;
                try (OutputStream out = getContentResolver().openOutputStream(uri)) {
                    if (out != null) {
                        out.write(content.getBytes(StandardCharsets.UTF_8));
                        out.flush();
                    }
                } catch (Exception ignored) {
                }
            });

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        webView = new WebView(this);
        setContentView(webView);

        WebSettings s = webView.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(true);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        s.setMediaPlaybackRequiresUserGesture(true);

        final WebViewAssetLoader assetLoader = new WebViewAssetLoader.Builder()
                .setDomain(APP_HOST)
                .addPathHandler("/assets/", new WebViewAssetLoader.AssetsPathHandler(this))
                .build();

        applySavedProxy();
        webView.addJavascriptInterface(new AndroidBridge(), "MoneroSoukAndroid");

        webView.setWebViewClient(new WebViewClient() {
            @Nullable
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
                    filePickerLauncher.launch(Intent.createChooser(intent, "Select file"));
                    return true;
                } catch (Exception e) {
                    fileUploadCallback = null;
                    return false;
                }
            }
        });

        getOnBackPressedDispatcher().addCallback(this, new OnBackPressedCallback(true) {
            @Override
            public void handleOnBackPressed() {
                if (webView.canGoBack()) {
                    webView.goBack();
                } else {
                    setEnabled(false);
                    getOnBackPressedDispatcher().onBackPressed();
                }
            }
        });

        if (savedInstanceState != null) {
            webView.restoreState(savedInstanceState);
        } else {
            webView.loadUrl(START_URL);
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
            ProxyController.getInstance().setProxyOverride(cfg, ContextCompat.getMainExecutor(this), () -> {});
        } else {
            ProxyController.getInstance().clearProxyOverride(ContextCompat.getMainExecutor(this), () -> {});
        }
    }

    @Override
    protected void onSaveInstanceState(@NonNull Bundle outState) {
        super.onSaveInstanceState(outState);
        webView.saveState(outState);
    }

    @Override
    protected void onDestroy() {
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
            if (!clean.isEmpty() && !clean.startsWith("socks5://") && !clean.startsWith("http://")) {
                return false;
            }
            getSharedPreferences(PREFS, MODE_PRIVATE).edit().putString(KEY_TOR_PROXY, clean).apply();
            runOnUiThread(MainActivity.this::applySavedProxy);
            return true;
        }

        @JavascriptInterface
        public String getTorProxy() {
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
            runOnUiThread(() -> saveFileLauncher.launch(intent));
        }
    }
}
