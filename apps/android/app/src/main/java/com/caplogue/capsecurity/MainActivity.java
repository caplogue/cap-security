package com.caplogue.capsecurity;

import android.annotation.SuppressLint;
import android.app.KeyguardManager;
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
import android.webkit.ConsoleMessage;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.widget.FrameLayout;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.FragmentActivity;
import androidx.webkit.WebViewCompat;
import androidx.webkit.WebViewFeature;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Consumer;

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
 *
 * Audit T-37 (#3259): the app opens, and comes back after locking, on the vault page's lock screen.
 * The phone's owner proves themselves (fingerprint, or the phone's PIN) before the master password
 * is used (the page asks through CAPGate); a security key or passkey opens the vault with its own
 * check. Only a WebView without message listeners keeps the older gate in front of the whole page.
 * Device keys live in the Android Keystore (DeviceKeyBridge), not in the page. A phone without a
 * screen lock cannot do either, so the app asks for one first.
 */
public class MainActivity extends FragmentActivity {
    private static final String TAG = "cap-android";
    /** Debug builds started by the test (test/android.mjs) only: allow screenshots, open no browser. */
    private boolean test;
    private String origin;
    /** The Turnstile check's own origin (turnstile.txt), the one frame the vault may show; "" = none. */
    private String turnstileOrigin = "";
    /** The server has World ID (worldid.txt): the vault's page may reach World's bridge (#2473). */
    private boolean worldId = false;
    private com.caplogue.capsecurity.Bundle bundle;
    private WebView web;
    private BroadcastReceiver screenOff;
    private StoreBridge store;
    /** #1659: a YubiKey over NFC or USB opens the vault (CTAP2 in the app, the page's PRF salts). */
    private YubiKeyBridge yubi;
    /** Locked since the app was last in front: the screen turning off and going to the background lock once. */
    private boolean locked;
    /** #3370 (点検書 F-3): the system's file picker is open for the page (importing, attaching): not a reason to lock. */
    private boolean choosing;
    private ValueCallback<Uri[]> chosen;
    /** #3646: Android 13+'s notification permission, asked when the owner turns on notifications in the vault. */
    private Consumer<Boolean> notifyAnswer;
    private final ActivityResultLauncher<String> notifyPermission = registerForActivityResult(new ActivityResultContracts.RequestPermission(), granted -> {
        choosing = false;
        Consumer<Boolean> cb = notifyAnswer;
        notifyAnswer = null;
        if (cb != null) cb.accept(granted);
    });

    private void askNotify(Consumer<Boolean> granted) {
        if (Push.allowed(this)) {
            granted.accept(true);
            return;
        }
        if (notifyAnswer != null) notifyAnswer.accept(false);
        notifyAnswer = granted;
        choosing = true; // the system's dialog is not a reason to lock
        notifyPermission.launch(android.Manifest.permission.POST_NOTIFICATIONS);
    }

    private final ActivityResultLauncher<Intent> picker = registerForActivityResult(new ActivityResultContracts.StartActivityForResult(), r -> {
        choosing = false;
        ValueCallback<Uri[]> cb = chosen;
        chosen = null;
        if (cb == null) return;
        Uri[] uris = null;
        Intent d = r.getData();
        if (r.getResultCode() == RESULT_OK && d != null) {
            if (d.getClipData() != null) {
                uris = new Uri[d.getClipData().getItemCount()];
                for (int i = 0; i < uris.length; i++) uris[i] = d.getClipData().getItemAt(i).getUri();
            } else if (d.getData() != null) uris = new Uri[] {d.getData()};
        }
        Log.i(TAG, "file picker: " + (uris == null ? "cancelled" : uris.length + " file(s)"));
        cb.onReceiveValue(uris);
    });
    /** The owner has to prove themselves before the vault is shown again (start, and after every lock). */
    private boolean gated = true;
    /** The fingerprint / PIN prompt is up (the PIN screen stops this activity: that is not leaving the app). */
    private boolean proving;
    /** One more ask after the system cancelled the prompt; cleared when the vault opens or the app leaves the screen. */
    private boolean gateRetried;
    private View gate;
    /** #3259: the page asks for the fingerprint itself (CAPGate), so no gate in front of the lock screen. */
    private boolean askPerUse;
    /** A lock reload is under way: the old page is not shown again before the new one has loaded. */
    private boolean reloading;
    private boolean reloadStarted;
    private TextView gateText;
    private Button gateButton;
    /** MASVS-RESILIENCE (#1519): root, a debugger, a hooking tool or another signature; shown on the gate, the vault still opens. */
    private TextView gateWarn;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        test = BuildConfig.DEBUG && getIntent().getBooleanExtra("cap.test", false);
        if (!test) getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
        // MASVS-PLATFORM-3: no other app may draw over the vault (Android 12+; HIDE_OVERLAY_WINDOWS in the manifest).
        // Older phones still drop taps that arrive through another app's window (filterTouchesWhenObscured, below).
        if (Build.VERSION.SDK_INT >= 31) getWindow().setHideOverlayWindows(true);

        try {
            origin = com.caplogue.capsecurity.Bundle.originOf(new String(asset("origin.txt"), StandardCharsets.UTF_8).trim());
            if (origin == null) throw new com.caplogue.capsecurity.Bundle.Broken("this copy of the app does not say which server to use");
            bundle = com.caplogue.capsecurity.Bundle.load(this::assetOrNull);
            byte[] ts = assetOrNull("turnstile.txt");
            turnstileOrigin = com.caplogue.capsecurity.Bundle.turnstileOriginOf(ts == null ? null : new String(ts, StandardCharsets.UTF_8), origin);
            byte[] wid = assetOrNull("worldid.txt");
            worldId = com.caplogue.capsecurity.Bundle.worldIdOf(wid == null ? null : new String(wid, StandardCharsets.UTF_8));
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
            public void onPageStarted(WebView view, String url, android.graphics.Bitmap favicon) {
                if (reloading) reloadStarted = true;
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                if (!reloading || !reloadStarted) return;
                reloading = false;
                // the new page is the locked one: a later lock reloads it again
                if (inFront()) locked = false;
                if (!gated) reveal();
            }

            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest req) {
                String url = req.getUrl().toString();
                // no service worker in the app: the vault's code is inside the app already
                if (origin.equals(com.caplogue.capsecurity.Bundle.originOf(url)) && "/sw.js".equals(req.getUrl().getPath())) {
                    return new WebResourceResponse("text/javascript", "utf-8", 404, "Not Found", new HashMap<>(com.caplogue.capsecurity.Bundle.headers(turnstileOrigin, worldId)), new ByteArrayInputStream(new byte[0]));
                }
                // MASVS-PLATFORM-2: the server's own pages (/verify-email, /turnstile…) never load in the vault's
                // origin inside the app, as a frame or otherwise; a tap on one opens the browser (shouldOverrideUrlLoading)
                if (com.caplogue.capsecurity.Bundle.isServerPage(origin, url)) {
                    Log.i(TAG, "refused a server page in the vault's origin");
                    return new WebResourceResponse("text/plain", "utf-8", 403, "Forbidden", new HashMap<>(com.caplogue.capsecurity.Bundle.headers(turnstileOrigin, worldId)), new ByteArrayInputStream(new byte[0]));
                }
                String name = bundle.route(origin, url, req.getMethod(), req.isForMainFrame());
                if (name == null) return null; // API calls go out as usual
                byte[] body = "HEAD".equalsIgnoreCase(req.getMethod()) ? new byte[0] : bundle.files.get(name);
                String type = com.caplogue.capsecurity.Bundle.typeOf(name);
                Map<String, String> h = new HashMap<>(com.caplogue.capsecurity.Bundle.headers(turnstileOrigin, worldId));
                return new WebResourceResponse(type, com.caplogue.capsecurity.Bundle.isText(type) ? "utf-8" : null, 200, "OK", h, new ByteArrayInputStream(body));
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest req) {
                Uri u = req.getUrl();
                // a frame is never sent to the browser: the pages' policies decide what may be framed (the
                // vault's frame-src names the Turnstile check's origin only, which frames Cloudflare's widget)
                if (!req.isForMainFrame()) return !"https".equalsIgnoreCase(u.getScheme());
                // a page only the server has (the e-mail confirmation link…) opens in the browser, apart from the vault (MASVS-PLATFORM-2)
                if (com.caplogue.capsecurity.Bundle.isServerPage(origin, u.toString())) {
                    external(u);
                    return true;
                }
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

            /** #3370 (点検書 F-3): <input type=file> (importing, attaching) opens the system's document picker. */
            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback, FileChooserParams params) {
                if (chosen != null) chosen.onReceiveValue(null);
                chosen = callback;
                Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*");
                String[] types = SaveName.mimeTypes(params.getAcceptTypes());
                if (types.length > 0) i.putExtra(Intent.EXTRA_MIME_TYPES, types);
                if (params.getMode() == FileChooserParams.MODE_OPEN_MULTIPLE) i.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
                try {
                    choosing = true;
                    picker.launch(i);
                    return true;
                } catch (Exception e) {
                    choosing = false;
                    chosen = null;
                    Log.w(TAG, "no file picker on this phone: " + e.getClass().getSimpleName());
                    return false;
                }
            }

            @Override
            public boolean onConsoleMessage(ConsoleMessage message) {
                // The WebView copies the page's console to logcat (tag chromium) with the page's address, and the
                // vault's addresses carry item ids (MASVS-STORAGE-2, #1720). The release build drops it; debug keeps it.
                return !BuildConfig.DEBUG;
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
        // MASVS-PLATFORM-3: a tap that comes through another app's window (tapjacking) reaches neither the gate nor the vault
        frame.setFilterTouchesWhenObscured(true);
        web.setFilterTouchesWhenObscured(true);
        frame.addView(web, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        gate = makeGate(dark);
        frame.addView(gate, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        // above the page as well as the gate: the lock screen is the page's own (#3259)
        frame.addView(makeWarning(dark), new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT, android.view.Gravity.BOTTOM));
        web.setVisibility(View.INVISIBLE);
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
        // device keys live in the Keystore, reached through this bridge only (audit T-37)
        if (WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
            WebViewCompat.addWebMessageListener(web, "CAPKeys", Collections.singleton(origin), new DeviceKeyBridge(this, origin, this::prove));
        }
        // #3259: the page asks for the owner before it uses the master password
        askPerUse = WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER);
        if (askPerUse) WebViewCompat.addWebMessageListener(web, "CAPGate", Collections.singleton(origin), this::onGateMessage);
        // copies of secrets: marked sensitive and cleared after 30 s even across the lock (MASVS-STORAGE-2, #1512)
        if (WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
            WebViewCompat.addWebMessageListener(web, "CAPClip", Collections.singleton(origin), new ClipBridge(this, origin));
        }
        // #3370 (点検書 F-2): files the page makes (recovery code, export, attachment) are saved into Downloads
        if (savesFiles() && WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
            WebViewCompat.addWebMessageListener(web, "CAPSave", Collections.singleton(origin), new SaveBridge(this, origin));
        }
        // #1659: a YubiKey opens the vault through the app (the WebView cannot get its PRF output reliably)
        if (WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
            FakeKey fake = test && getIntent().getBooleanExtra("cap.test.fakekey", false) ? new FakeKey() : null;
            int seconds = test ? getIntent().getIntExtra("cap.test.keySeconds", 0) : 0;
            yubi = new YubiKeyBridge(this, origin, this::keyLock, fake, seconds);
            WebViewCompat.addWebMessageListener(web, "CAPYubiKey", Collections.singleton(origin), yubi);
        }
        // #3646: notifications of a computer's approval request (FCM; the WebView has no Web Push)
        if (PushBridge.available(this) && WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
            WebViewCompat.addWebMessageListener(web, "CAPPush", Collections.singleton(origin), new PushBridge(this, origin, this::askNotify));
        }
        addBridges(web, origin);
        web.loadUrl(origin + startPath());

        screenOff = new BroadcastReceiver() {
            @Override
            public void onReceive(Context c, Intent i) {
                osLock("screen off");
            }
        };
        IntentFilter f = new IntentFilter(Intent.ACTION_SCREEN_OFF);
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(screenOff, f, Context.RECEIVER_NOT_EXPORTED);
        else registerReceiver(screenOff, f);
    }

    /** The vault page the WebView opens first ("/" = the vault; the autofill picker opens its own page). */
    protected String startPath() {
        return "/";
    }

    /** False on a screen that uses the name window.CAPSave for itself (AutofillSaveActivity): a WebView takes it once. */
    protected boolean savesFiles() {
        return true;
    }

    /** More bridges for the vault page (the autofill picker adds its own, AutofillPickActivity). */
    protected void addBridges(WebView web, String origin) {}

    /** False on the screens that close when they leave the screen (the autofill picker, the save screen, a passkey request). */
    protected boolean mayStayOpen() {
        return true;
    }

    /** Asks the page (true / false / null as text); "" when it has not answered within two seconds. */
    private void askPage(String js, Consumer<String> then) {
        final boolean[] done = {false};
        final WebView w = web;
        Runnable late = () -> {
            if (done[0]) return;
            done[0] = true;
            then.accept("");
        };
        w.postDelayed(late, 2000);
        w.evaluateJavascript(js, v -> {
            if (done[0]) return;
            done[0] = true;
            w.removeCallbacks(late);
            then.accept(v == null ? "" : v);
        });
    }

    /**
     * The screen went off or the app left the screen. The page decides (apps/web/src/ui/quick.ts, capKeepOpen):
     * while it keeps the session on this phone (no lock time, or a time that has not passed: the page's own
     * timer closes it then, also on the way back) nothing is closed. A key-only account keeps nothing and is
     * locked as before; so is a page that does not answer (its reload opens again only what the page kept).
     */
    private void osLock(String why) {
        if (web == null) return;
        if (!mayStayOpen() || locked) {
            lockNow(why);
            return;
        }
        askPage("globalThis.capKeepOpen===true", v -> {
            if (web == null) return;
            if ("true".equals(v)) Log.i(TAG, "lock " + why + " (the vault stays open)");
            else lockNow(why);
        });
    }

    /**
     * The security key was pulled out, or its NFC time limit passed: the page locks itself (capLock, the same as
     * its Lock button: four digits open it again when a passcode is set). A page that has nothing to lock or does
     * not answer is loaded again with ?caplock=1, which closes what it kept on this phone.
     */
    private void keyLock(String why) {
        if (web == null) return;
        if (!mayStayOpen()) {
            lockNow(why);
            return;
        }
        askPage("typeof globalThis.capLock==='function'&&globalThis.capLock()===true", v -> {
            if (web == null) return;
            if ("true".equals(v)) {
                if (yubi != null) yubi.disarm();
                Log.i(TAG, "lock " + why + " (by the page)");
            } else {
                reload(why, true);
            }
        });
    }

    /** A reload drops everything the page holds in memory, keys included; the offline copy stays encrypted. */
    protected void lockNow(String why) {
        reload(why, false);
    }

    /** forced: the page must not open again from what it kept (?caplock=1, read by quick.ts). */
    private void reload(String why, boolean forced) {
        if (web == null) return;
        if (yubi != null) yubi.disarm();
        if (locked) {
            Log.i(TAG, "lock " + why + " (already locked)");
            return;
        }
        locked = true;
        Log.i(TAG, "lock " + why);
        closeGate();
        reloading = true;
        reloadStarted = false;
        String at = forced ? web.getUrl() : null;
        if (at != null && origin.equals(com.caplogue.capsecurity.Bundle.originOf(at))) {
            web.loadUrl(Uri.parse(at).buildUpon().clearQuery().fragment(null).appendQueryParameter("caplock", "1").build().toString());
        } else if (forced) {
            web.loadUrl(origin + startPath() + "?caplock=1");
        } else {
            web.reload();
        }
        // locked while on screen (a security key's time limit): the lock screen follows once it has loaded
        if (askPerUse && inFront()) enter();
    }

    private boolean inFront() {
        return getLifecycle().getCurrentState().isAtLeast(androidx.lifecycle.Lifecycle.State.RESUMED);
    }

    @Override
    protected void onResume() {
        super.onResume();
        locked = false;
        if (web != null && gated && !proving) {
            if (askPerUse) enter();
            else openGate();
        }
    }

    // ---------- the gate: fingerprint or the phone's PIN before the vault is shown ----------

    private static int authenticators() {
        // a strong fingerprint or the PIN on Android 11+; before it androidx.biometric allows the PIN only with "weak"
        return (Build.VERSION.SDK_INT >= 30 ? BiometricManager.Authenticators.BIOMETRIC_STRONG : BiometricManager.Authenticators.BIOMETRIC_WEAK)
            | BiometricManager.Authenticators.DEVICE_CREDENTIAL;
    }

    private View makeGate(boolean dark) {
        LinearLayout g = new LinearLayout(this);
        g.setOrientation(LinearLayout.VERTICAL);
        g.setGravity(android.view.Gravity.CENTER);
        g.setPadding(64, 64, 64, 64);
        g.setBackgroundColor(dark ? 0xFF0F1115 : 0xFFF4F5F7);
        g.setContentDescription("cap-gate");
        // the gate catches every touch: nothing reaches the hidden vault below it
        g.setClickable(true);
        gateText = new TextView(this);
        gateText.setTextSize(18);
        gateText.setTextColor(dark ? 0xFFE6E8EB : 0xFF1B1F24);
        gateText.setGravity(android.view.Gravity.CENTER);
        gateText.setText(R.string.gate_locked);
        gateButton = new Button(this);
        gateButton.setText(R.string.gate_open);
        gateButton.setOnClickListener(v -> openGate());
        g.addView(gateText);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = 48;
        g.addView(gateButton, lp);
        return g;
    }

    private View makeWarning(boolean dark) {
        gateWarn = new TextView(this);
        gateWarn.setTextSize(15);
        gateWarn.setTextColor(dark ? 0xFFFF8A80 : 0xFFB3261E);
        gateWarn.setBackgroundColor(dark ? 0xFF0F1115 : 0xFFF4F5F7);
        gateWarn.setGravity(android.view.Gravity.CENTER);
        gateWarn.setPadding(32, 16, 32, 16);
        gateWarn.setContentDescription("cap-integrity");
        gateWarn.setVisibility(View.GONE);
        return gateWarn;
    }

    /**
     * MASVS-RESILIENCE-1/2/4 (#1519): look again each time the lock screen comes up (a debugger or a hook can be
     * attached later) and say what was seen. The vault still opens (仮決め): the owner decides.
     */
    private void showIntegrity() {
        if (gateWarn == null || test) return;
        java.util.List<String> found;
        try {
            found = Integrity.check(new AndroidProbe(), BuildConfig.CAP_CERTS);
        } catch (RuntimeException e) {
            Log.w(TAG, "integrity: " + e);
            return;
        }
        if (found.isEmpty()) {
            gateWarn.setVisibility(View.GONE);
            return;
        }
        Log.w(TAG, "integrity: " + found);
        if (found.contains(Integrity.RESIGNED)) {
            // the fingerprints are public (Play Console shows them): log them so a wrong CAP_CERTS can be read with adb (#4074)
            AndroidProbe pr = new AndroidProbe();
            Log.w(TAG, "integrity: signers " + pr.signingCerts() + " lineage " + pr.signingHistory() + " expected " + BuildConfig.CAP_CERTS);
        }
        StringBuilder t = new StringBuilder(getString(R.string.integrity_head));
        for (String f : found) {
            int id = Integrity.ROOT.equals(f) ? R.string.integrity_root
                    : Integrity.DEBUGGER.equals(f) ? R.string.integrity_debugger
                    : Integrity.HOOK.equals(f) ? R.string.integrity_hook
                    : R.string.integrity_resigned;
            t.append("\n・").append(getString(id));
        }
        gateWarn.setText(t);
        gateWarn.setVisibility(View.VISIBLE);
    }

    /** The real phone for Integrity.check. */
    private final class AndroidProbe implements Integrity.Probe {
        public boolean exists(String path) {
            return new java.io.File(path).exists();
        }

        public String buildTags() {
            return Build.TAGS;
        }

        public String buildType() {
            return Build.TYPE;
        }

        public boolean debuggerAttached() {
            return android.os.Debug.isDebuggerConnected() || android.os.Debug.waitingForDebugger();
        }

        public String procStatus() {
            return readSmall("/proc/self/status");
        }

        public String procMaps() {
            return readSmall("/proc/self/maps");
        }

        public java.util.List<String> signingCerts() {
            java.util.List<String> out = new java.util.ArrayList<>();
            try {
                android.content.pm.PackageInfo pi = getPackageManager().getPackageInfo(getPackageName(), android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES);
                if (pi.signingInfo == null) return out;
                for (android.content.pm.Signature sig : pi.signingInfo.getApkContentsSigners()) {
                    byte[] d = java.security.MessageDigest.getInstance("SHA-256").digest(sig.toByteArray());
                    StringBuilder h = new StringBuilder();
                    for (byte b : d) h.append(String.format("%02x", b));
                    out.add(h.toString());
                }
            } catch (Exception e) {
                Log.w(TAG, "integrity: no signature " + e);
            }
            return out;
        }

        public java.util.List<String> signingHistory() {
            java.util.List<String> out = new java.util.ArrayList<>();
            try {
                android.content.pm.PackageInfo pi = getPackageManager().getPackageInfo(getPackageName(), android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES);
                if (pi.signingInfo == null || pi.signingInfo.hasMultipleSigners()) return out;
                android.content.pm.Signature[] h = pi.signingInfo.getSigningCertificateHistory();
                if (h == null) return out;
                for (android.content.pm.Signature sig : h) {
                    byte[] d = java.security.MessageDigest.getInstance("SHA-256").digest(sig.toByteArray());
                    StringBuilder b = new StringBuilder();
                    for (byte x : d) b.append(String.format("%02x", x));
                    out.add(b.toString());
                }
            } catch (Exception e) {
                Log.w(TAG, "integrity: no lineage " + e);
            }
            return out;
        }

        private String readSmall(String path) {
            try (InputStream in = new java.io.FileInputStream(path)) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buf = new byte[16384];
                for (int n; (n = in.read(buf)) > 0 && out.size() < 4 * 1024 * 1024; ) out.write(buf, 0, n);
                return out.toString(StandardCharsets.UTF_8.name());
            } catch (Exception e) {
                return null;
            }
        }
    }

    /** Hide the vault until the owner proves themselves again. */
    private void closeGate() {
        gated = true;
        if (web != null) web.setVisibility(View.INVISIBLE);
        if (gate != null) gate.setVisibility(View.VISIBLE);
    }

    /** #3259: show the page (it is on its lock screen) without asking; a phone without a screen lock gets the gate. */
    private void enter() {
        closeGate();
        if (!secureOrExplain(this::enter)) return;
        showIntegrity();
        gated = false;
        Log.i(TAG, "shows the lock screen");
        if (!reloading) reveal();
    }

    /** Draw the page under the gate first, so the frame it had before the lock is never seen. */
    private void reveal() {
        web.setVisibility(View.VISIBLE);
        web.postVisualStateCallback(0, new WebView.VisualStateCallback() {
            @Override
            public void onComplete(long requestId) {
                if (gated) return;
                gate.setVisibility(View.GONE);
                web.requestFocus();
            }
        });
    }

    /** False (and the gate says so) on a phone without a screen lock. */
    private boolean secureOrExplain(Runnable again) {
        KeyguardManager km = (KeyguardManager) getSystemService(Context.KEYGUARD_SERVICE);
        if (km == null || !km.isDeviceSecure() || BiometricManager.from(this).canAuthenticate(authenticators()) != BiometricManager.BIOMETRIC_SUCCESS) {
            // without a screen lock nothing can prove the owner, and the Keystore cannot guard the device key
            Log.i(TAG, "gate: this phone has no screen lock");
            gateText.setText(R.string.gate_needs_lock);
            gateButton.setText(R.string.gate_settings);
            gateButton.setOnClickListener(v -> {
                try {
                    startActivity(new Intent(android.provider.Settings.ACTION_SECURITY_SETTINGS));
                } catch (Exception e) {
                    Log.w(TAG, "no security settings");
                }
            });
            return false;
        }
        gateText.setText(R.string.gate_locked);
        gateButton.setText(R.string.gate_open);
        gateButton.setOnClickListener(v -> again.run());
        return true;
    }

    /** {id, op: "prove"} from the vault page: ask for the fingerprint (or PIN) every time and answer {id, ok}. */
    private void onGateMessage(WebView view, androidx.webkit.WebMessageCompat message, Uri source, boolean isMainFrame, androidx.webkit.JavaScriptReplyProxy reply) {
        if (!isMainFrame || source == null || !origin.equals(com.caplogue.capsecurity.Bundle.originOf(source.toString()))) {
            Log.i(TAG, "gate: dropped a message from " + source + (isMainFrame ? "" : " (not the top frame)"));
            return;
        }
        String id;
        try {
            org.json.JSONObject m = new org.json.JSONObject(String.valueOf(message.getData()));
            id = m.getString("id");
            if (!"prove".equals(m.optString("op"))) return;
        } catch (org.json.JSONException e) {
            Log.w(TAG, "gate: bad request");
            return;
        }
        final String asked = id;
        Consumer<Boolean> answer = ok -> {
            try {
                reply.postMessage(new org.json.JSONObject().put("id", asked).put("ok", ok.booleanValue()).toString());
            } catch (org.json.JSONException e) {
                Log.w(TAG, "gate: no answer");
            }
        };
        Log.i(TAG, "gate: asking");
        prove(() -> {
            Log.i(TAG, "gate: open");
            answer.accept(true);
        }, why -> {
            Log.i(TAG, "gate: closed (" + why + ")");
            answer.accept(false);
        });
    }

    /** The gate in front of the whole page, for a WebView without message listeners: the vault is shown only when it passes. */
    private void openGate() {
        closeGate();
        if (!secureOrExplain(this::openGate)) return;
        showIntegrity();
        Log.i(TAG, "gate: asking");
        prove(() -> {
            gated = false;
            gateRetried = false;
            Log.i(TAG, "gate: open");
            gate.setVisibility(View.GONE);
            web.setVisibility(View.VISIBLE);
            web.requestFocus();
        }, why -> {
            Log.i(TAG, "gate: closed (" + why + ")");
            // the system cancels a prompt it shows while the window is still coming back (from home): ask once more
            if (why.startsWith(BiometricPrompt.ERROR_CANCELED + " ") && !gateRetried && getLifecycle().getCurrentState().isAtLeast(androidx.lifecycle.Lifecycle.State.RESUMED)) {
                gateRetried = true;
                gate.postDelayed(() -> {
                    if (gated && !proving && getLifecycle().getCurrentState().isAtLeast(androidx.lifecycle.Lifecycle.State.RESUMED)) openGate();
                }, 600);
            }
        });
    }

    /** The system's fingerprint / PIN prompt. Also asked by DeviceKeyBridge when the Keystore wants the owner again. */
    private void prove(Runnable ok, Consumer<String> fail) {
        if (proving) {
            fail.accept("already asking");
            return;
        }
        proving = true;
        BiometricPrompt p = new BiometricPrompt(this, ContextCompat.getMainExecutor(this), new BiometricPrompt.AuthenticationCallback() {
            @Override
            public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult r) {
                proving = false;
                ok.run();
            }

            @Override
            public void onAuthenticationError(int code, CharSequence msg) {
                proving = false;
                fail.accept(code + " " + msg);
            }

            @Override
            public void onAuthenticationFailed() {
                // a finger the phone does not know: the prompt stays up for another try
                Log.i(TAG, "gate: not recognized");
            }
        });
        p.authenticate(new BiometricPrompt.PromptInfo.Builder()
            .setTitle(getString(R.string.gate_prompt))
            .setAllowedAuthenticators(authenticators())
            .build());
    }

    /** Out of sight (home, another app, recent apps): locked unless the page keeps the session (osLock), as with the screen off. Google Play's purchase sheet is the exception. */
    @Override
    protected void onStop() {
        super.onStop();
        gateRetried = false;
        if (yubi != null) yubi.background();
        if (store != null && store.isBuying()) {
            Log.i(TAG, "stop behind the purchase sheet: not locking");
            return;
        }
        if (proving) {
            Log.i(TAG, "stop behind the PIN screen: not locking");
            return;
        }
        if (choosing) {
            Log.i(TAG, "stop behind the file picker: not locking");
            return;
        }
        osLock("background");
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
        if (yubi != null) yubi.close();
        if (web != null) {
            web.destroy();
            web = null;
        }
        super.onDestroy();
    }
}
