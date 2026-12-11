package com.caplogue.capsecurity;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.Insets;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.util.Log;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.webkit.PermissionRequest;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.widget.FrameLayout;
import android.webkit.WebViewClient;
import android.widget.TextView;
import androidx.webkit.WebViewCompat;
import androidx.webkit.WebViewFeature;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/**
 * CAP SECURITY for Android (v0.37): one screen that shows the web vault.
 *
 * The vault's code ships inside the app (assets/web, see Bundle.java): it is checked against its
 * build hashes at start-up and is never fetched from the server, so updating the vault's code means
 * installing a new app. The page is shown at the server's real address so the vault and its
 * passkeys work as they do on the web; API calls go to the server as usual. The screen cannot be
 * captured (no screenshots, a blank card in the recent apps), only the vault's own address is
 * ever shown, every other link opens in the browser, and the vault locks (the page is reloaded,
 * which wipes the keys from memory) when the screen turns off or the app goes to the background
 * (except behind Google Play's purchase sheet).
 */
public class MainActivity extends Activity {
    private static final String TAG = "cap-android";
    /** Debug builds started by the test (test/android.mjs) only: allow screenshots, open no browser. */
    private boolean test;
    private String origin;
    private com.caplogue.capsecurity.Bundle bundle;
    private WebView web;
    private BroadcastReceiver screenOff;
    private StoreBridge store;
    /** Locked since the app was last in front: the screen turning off and going to the background lock once. */
    private boolean locked;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        test = BuildConfig.DEBUG && getIntent().getBooleanExtra("cap.test", false);
        if (!test) getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);

        try {
            origin = com.caplogue.capsecurity.Bundle.originOf(new String(asset("origin.txt"), StandardCharsets.UTF_8).trim());
            if (origin == null) throw new com.caplogue.capsecurity.Bundle.Broken("this copy of the app does not say which server to use");
            bundle = com.caplogue.capsecurity.Bundle.load(this::assetOrNull);
        } catch (Exception e) {
            Log.e(TAG, "refusing to start: " + e.getMessage());
            showBroken();
            return;
        }
        Log.i(TAG, "ready " + origin + " build " + bundle.build);
        showVault();
    }

    private byte[] asset(String name) throws java.io.IOException {
        try (InputStream in = getAssets().open("web/" + name)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            for (int n; (n = in.read(buf)) > 0; ) out.write(buf, 0, n);
            return out.toByteArray();
        }
    }

    private byte[] assetOrNull(String name) {
        try {
            return asset(name);
        } catch (java.io.IOException e) {
            return null;
        }
    }

    /** The app will not show a vault page it cannot vouch for. */
    private void showBroken() {
        TextView t = new TextView(this);
        t.setText(R.string.broken);
        t.setTextSize(18);
        t.setPadding(48, 48, 48, 48);
        t.setTag("broken");
        setContentView(t);
        padForSystemBars(t);
    }

    @SuppressLint("SetJavaScriptEnabled")
    private void showVault() {
        if (BuildConfig.DEBUG) WebView.setWebContentsDebuggingEnabled(true);
        web = new WebView(this);
        web.setBackgroundColor(Color.WHITE);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        s.setGeolocationEnabled(false);
        s.setSupportMultipleWindows(false);
        s.setJavaScriptCanOpenWindowsAutomatically(false);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        s.setSafeBrowsingEnabled(true);
        s.setSaveFormData(false);
        // the vault page knows it is inside the app (apps/web: no service worker, a phone layout)
        s.setUserAgentString(s.getUserAgentString() + " CAPSecurityAndroid/" + BuildConfig.VERSION_NAME);

        web.setWebViewClient(new WebViewClient() {
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest req) {
                String url = req.getUrl().toString();
                // no service worker in the app: the vault's code is inside the app already
                if (origin.equals(com.caplogue.capsecurity.Bundle.originOf(url)) && "/sw.js".equals(req.getUrl().getPath())) {
                    return new WebResourceResponse("text/javascript", "utf-8", 404, "Not Found", new HashMap<>(com.caplogue.capsecurity.Bundle.HEADERS), new ByteArrayInputStream(new byte[0]));
                }
                String name = bundle.route(origin, url, req.getMethod(), req.isForMainFrame());
                if (name == null) return null; // API calls and the server's own pages go out as usual
                byte[] body = "HEAD".equalsIgnoreCase(req.getMethod()) ? new byte[0] : bundle.files.get(name);
                String type = com.caplogue.capsecurity.Bundle.typeOf(name);
                Map<String, String> h = new HashMap<>(com.caplogue.capsecurity.Bundle.HEADERS);
                return new WebResourceResponse(type, com.caplogue.capsecurity.Bundle.isText(type) ? "utf-8" : null, 200, "OK", h, new ByteArrayInputStream(body));
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest req) {
                Uri u = req.getUrl();
                // the screen only ever shows the vault's own address
                if (origin.equals(com.caplogue.capsecurity.Bundle.originOf(u.toString()))) return false;
                external(u);
                return true;
            }
        });
        web.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onPermissionRequest(PermissionRequest request) {
                // no camera, microphone or anything else
                request.deny();
            }
        });

        // a WebView ignores its own padding: the bars' room is kept by a frame around it
        FrameLayout frame = new FrameLayout(this);
        // the page's background (apps/web style.css --bg), light or dark, under the system bars
        boolean dark = (getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
        frame.setBackgroundColor(dark ? 0xFF0F1115 : 0xFFF4F5F7);
        if (Build.VERSION.SDK_INT >= 30 && getWindow().getInsetsController() != null) {
            // dark clock and icons on the light page, light ones on the dark page
            int bars = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
            getWindow().getInsetsController().setSystemBarsAppearance(dark ? 0 : bars, bars);
        }
        frame.addView(web, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        setContentView(frame);
        padForSystemBars(frame);
        // plans are bought through Google Play inside the app (its rules); the page asks through this bridge,
        // which exists only in the vault's origin and answers only its top frame (StoreBridge.onPostMessage)
        store = new StoreBridge(this, origin);
        if (WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
            WebViewCompat.addWebMessageListener(web, "CAPStore", Collections.singleton(origin), store);
        } else {
            Log.i(TAG, "this WebView has no message listener: no store in the app");
        }
        web.loadUrl(origin + "/");

        screenOff = new BroadcastReceiver() {
            @Override
            public void onReceive(Context c, Intent i) {
                lockNow("screen off");
            }
        };
        IntentFilter f = new IntentFilter(Intent.ACTION_SCREEN_OFF);
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(screenOff, f, Context.RECEIVER_NOT_EXPORTED);
        else registerReceiver(screenOff, f);
    }

    /** A reload drops everything the page holds in memory, keys included; the offline copy stays encrypted. */
    private void lockNow(String why) {
        if (web == null) return;
        if (locked) {
            Log.i(TAG, "lock " + why + " (already locked)");
            return;
        }
        locked = true;
        Log.i(TAG, "lock " + why);
        web.reload();
    }

    @Override
    protected void onResume() {
        super.onResume();
        locked = false;
    }

    /** Out of sight (home, another app, recent apps) = locked, as with the screen off. Google Play's purchase sheet is the exception. */
    @Override
    protected void onStop() {
        super.onStop();
        if (store != null && store.isBuying()) {
            Log.i(TAG, "stop behind the purchase sheet: not locking");
            return;
        }
        lockNow("background");
    }

    private void external(Uri u) {
        String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase();
        if (!scheme.equals("https") && !scheme.equals("mailto")) {
            Log.i(TAG, "blocked link " + u);
            return;
        }
        // the test must not open the tester's browser
        if (test) {
            Log.i(TAG, "external " + u);
            return;
        }
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, u).addCategory(Intent.CATEGORY_BROWSABLE));
        } catch (Exception e) {
            Log.w(TAG, "no app opens " + u);
        }
    }

    /** Android 15 draws apps under the status and navigation bars: keep the vault clear of them. */
    private void padForSystemBars(View v) {
        // Android 15 draws every app edge to edge (targetSdk 35); before it the system keeps the bars' room itself
        if (Build.VERSION.SDK_INT < 35) return;
        v.setOnApplyWindowInsetsListener((view, insets) -> {
            Insets b = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
            view.setPadding(b.left, b.top, b.right, b.bottom);
            return WindowInsets.CONSUMED;
        });
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if (web != null && web.canGoBack()) web.goBack();
        else super.onBackPressed();
    }

    @Override
    protected void onDestroy() {
        if (screenOff != null) unregisterReceiver(screenOff);
        if (store != null) store.close();
        if (web != null) {
            web.destroy();
            web = null;
        }
        super.onDestroy();
    }
}
