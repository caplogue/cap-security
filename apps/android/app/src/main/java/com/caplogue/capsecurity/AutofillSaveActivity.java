package com.caplogue.capsecurity;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.util.Log;
import android.webkit.WebView;
import androidx.webkit.JavaScriptReplyProxy;
import androidx.webkit.WebMessageCompat;
import androidx.webkit.WebViewCompat;
import androidx.webkit.WebViewFeature;
import java.util.Collections;
import org.json.JSONObject;

/**
 * #2187 (the extension's #2175): the vault, opened to save a login just sent in another app or a browser.
 *
 * Started by the system when the owner taps Save in Android's "Save to CAP SECURITY?" (CapAutofillService's
 * onSaveRequest answer). It is the same vault screen as MainActivity (the vault's code from inside the app,
 * the fingerprint or PIN before anything is shown, no screenshots) opened at /save, where the vault page asks
 * "Save this login?" or "Update the saved password?" (apps/web src/ui/appsave.ts) and saves only on a tap.
 * The page talks to this activity through window.CAPSave (a WebMessageListener for the vault's origin, top
 * frame only):
 *   {id, op: "target"}  answered {id, ok, web, scheme, app, label, username, password}
 *   {id, op: "saved", updated}  the vault has it: this screen closes
 *   {id, op: "cancel"}  closes without saving
 * The user name and password came in the Intent and stay in this activity's memory only (no file, no log);
 * they are dropped from the Intent at once and from memory when the screen closes. Leaving the screen
 * (home, screen off) closes it without saving.
 */
public class AutofillSaveActivity extends MainActivity {
    private static final String TAG = "cap-fill";
    private String web;
    private String scheme;
    private String app;
    private String label;
    private String username;
    private String password;
    private boolean done;

    @Override
    protected void onCreate(Bundle state) {
        Intent i = getIntent();
        web = i.getStringExtra(CapAutofillService.EXTRA_WEB);
        scheme = i.getStringExtra(CapAutofillService.EXTRA_SCHEME);
        app = i.getStringExtra(CapAutofillService.EXTRA_APP);
        label = i.getStringExtra(CapAutofillService.EXTRA_LABEL);
        username = i.getStringExtra(CapAutofillService.EXTRA_SAVE_USER);
        password = i.getStringExtra(CapAutofillService.EXTRA_SAVE_PASSWORD);
        // the values live on in this activity's fields only
        i.removeExtra(CapAutofillService.EXTRA_SAVE_PASSWORD);
        setIntent(i);
        super.onCreate(state);
        if (password == null || password.isEmpty() || ((web == null || web.isEmpty()) && (app == null || app.isEmpty()))) {
            Log.w(TAG, "save: started without a sign-in");
            close("nothing to save");
            return;
        }
        Log.i(TAG, "save: opened for " + (web != null ? "web " + web : "app " + app));
    }

    @Override
    protected String startPath() {
        return "/save";
    }

    /** window.CAPSave is this screen's own bridge here; it makes no files (#3260: registering both crashed). */
    @Override
    protected boolean savesFiles() {
        return false;
    }

    @Override
    protected void addBridges(WebView view, String origin) {
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) return;
        WebViewCompat.addWebMessageListener(view, "CAPSave", Collections.singleton(origin), (WebView v, WebMessageCompat message, Uri source, boolean isMainFrame, JavaScriptReplyProxy reply) -> {
            if (!isMainFrame || source == null || !origin.equals(com.caplogue.capsecurity.Bundle.originOf(source.toString()))) {
                Log.i(TAG, "save: dropped a message from " + source + (isMainFrame ? "" : " (not the top frame)"));
                return;
            }
            String id = "";
            try {
                JSONObject m = new JSONObject(String.valueOf(message.getData()));
                id = m.optString("id");
                switch (m.optString("op")) {
                    case "target": {
                        if (done || password == null) {
                            reply.postMessage(new JSONObject().put("id", id).put("ok", false).put("error", "closed").toString());
                            return;
                        }
                        JSONObject a = new JSONObject().put("id", id).put("ok", true)
                            .put("web", web == null ? "" : web).put("scheme", web == null ? "" : (scheme == null ? "https" : scheme))
                            .put("app", web == null && app != null ? app : "").put("label", label == null ? "" : label)
                            .put("username", username == null ? "" : username).put("password", password);
                        reply.postMessage(a.toString());
                        return;
                    }
                    case "saved":
                        reply.postMessage(new JSONObject().put("id", id).put("ok", true).toString());
                        Log.i(TAG, "save: " + (m.optBoolean("updated") ? "updated" : "saved") + " for " + (web != null ? web : app));
                        close(null);
                        return;
                    case "cancel":
                        reply.postMessage(new JSONObject().put("id", id).put("ok", true).toString());
                        Log.i(TAG, "save: cancelled");
                        close(null);
                        return;
                    default:
                        reply.postMessage(new JSONObject().put("id", id).put("ok", false).put("error", "unknown operation").toString());
                }
            } catch (Exception e) {
                Log.w(TAG, "save: bad request " + e);
                try {
                    reply.postMessage(new JSONObject().put("id", id).put("ok", false).put("error", "bad request").toString());
                } catch (Exception ignored) {
                }
            }
        });
    }

    /** Closes; the sent values and the page go with it. */
    private void close(String why) {
        if (done) return;
        done = true;
        username = null;
        password = null;
        if (why != null) Log.i(TAG, "save: closed (" + why + ")");
        finish();
    }

    @Override
    protected boolean mayStayOpen() {
        return false;
    }

    /** Out of sight or the screen off: the screen closes without saving (the vault is not kept open for later). */
    @Override
    protected void lockNow(String why) {
        close(why);
    }
}
