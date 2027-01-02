package com.caplogue.capsecurity;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Parcelable;
import android.service.autofill.Dataset;
import android.util.Log;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillManager;
import android.view.autofill.AutofillValue;
import android.webkit.WebView;
import android.widget.RemoteViews;
import androidx.webkit.JavaScriptReplyProxy;
import androidx.webkit.WebMessageCompat;
import androidx.webkit.WebViewCompat;
import androidx.webkit.WebViewFeature;
import java.util.Collections;
import org.json.JSONObject;

/**
 * The vault, opened to fill one sign-in form in another app or a browser (audit T-37).
 *
 * Started by the system when the owner chooses "Fill with CAP SECURITY" (CapAutofillService's
 * authentication intent). It is the same vault screen as MainActivity (the vault's code from inside the
 * app, the fingerprint or PIN before anything is shown, no screenshots) opened at /fill, where the vault
 * page lists only the logins saved for the form's site (apps/web src/cloud/appfill.ts). The page talks
 * to this activity through window.CAPFill (a WebMessageListener for the vault's origin, top frame only):
 *   {id, op: "target"}  answered {id, ok, web, app}: the form's web host, or its app's package
 *   {id, op: "fill", username, password, url, match, domain}  the chosen login; checked again (Match) and
 *                       handed to the system as the one dataset, then this screen closes
 *   {id, op: "cancel"}  closes without filling
 * The user name and password pass through as local values only: this activity keeps no list of items and
 * no secret in a field, and leaving the screen (home, screen off) closes it without filling.
 */
public class AutofillPickActivity extends MainActivity {
    private static final String TAG = "cap-fill";
    private AutofillId[] users = new AutofillId[0];
    private AutofillId[] passwords = new AutofillId[0];
    private String web;
    private String app;
    private boolean done;

    @Override
    protected void onCreate(Bundle state) {
        Intent i = getIntent();
        users = ids(i.getParcelableArrayExtra(CapAutofillService.EXTRA_USERS));
        passwords = ids(i.getParcelableArrayExtra(CapAutofillService.EXTRA_PASSWORDS));
        web = i.getStringExtra(CapAutofillService.EXTRA_WEB);
        app = i.getStringExtra(CapAutofillService.EXTRA_APP);
        super.onCreate(state);
        if (!PickIntent.accepted(i.getAction(), i.getPackage(), getPackageName())) {
            Log.w(TAG, "pick: not our autofill service's intent");
            close(null);
            return;
        }
        if (passwords.length == 0 || ((web == null || web.isEmpty()) && (app == null || app.isEmpty()))) {
            Log.w(TAG, "pick: started without a form");
            close(null);
            return;
        }
        Log.i(TAG, "pick: for " + (web != null ? "web " + web : "app " + app));
    }

    private static AutofillId[] ids(Parcelable[] p) {
        if (p == null) return new AutofillId[0];
        AutofillId[] out = new AutofillId[p.length];
        for (int k = 0; k < p.length; k++) out[k] = (AutofillId) p[k];
        return out;
    }

    @Override
    protected String startPath() {
        return "/fill";
    }

    @Override
    protected void addBridges(WebView view, String origin) {
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) return;
        WebViewCompat.addWebMessageListener(view, "CAPFill", Collections.singleton(origin), (WebView v, WebMessageCompat message, Uri source, boolean isMainFrame, JavaScriptReplyProxy reply) -> {
            if (!isMainFrame || source == null || !origin.equals(com.caplogue.capsecurity.Bundle.originOf(source.toString()))) {
                Log.i(TAG, "pick: dropped a message from " + source + (isMainFrame ? "" : " (not the top frame)"));
                return;
            }
            String id = "";
            try {
                JSONObject m = new JSONObject(String.valueOf(message.getData()));
                id = m.optString("id");
                switch (m.optString("op")) {
                    case "target": {
                        JSONObject a = new JSONObject().put("id", id).put("ok", true).put("web", web == null ? "" : web).put("app", web == null && app != null ? app : "");
                        reply.postMessage(a.toString());
                        return;
                    }
                    case "fill":
                        fill(reply, id, m);
                        return;
                    case "cancel":
                        reply.postMessage(new JSONObject().put("id", id).put("ok", true).toString());
                        Log.i(TAG, "pick: cancelled");
                        close(null);
                        return;
                    default:
                        reply.postMessage(new JSONObject().put("id", id).put("ok", false).put("error", "unknown operation").toString());
                }
            } catch (Exception e) {
                Log.w(TAG, "pick: bad request " + e);
                try {
                    reply.postMessage(new JSONObject().put("id", id).put("ok", false).put("error", "bad request").toString());
                } catch (Exception ignored) {
                }
            }
        });
    }

    private void fill(JavaScriptReplyProxy reply, String id, JSONObject m) throws Exception {
        if (done) return;
        String url = m.optString("url");
        boolean domainMode = "domain".equals(m.optString("match"));
        if (!Match.allowed(url, domainMode, m.optString("domain", null), web, web == null ? app : null)) {
            // the page should never offer such an item; if it does, nothing is filled
            Log.w(TAG, "pick: refused an item that is not for " + (web != null ? web : app));
            reply.postMessage(new JSONObject().put("id", id).put("ok", false).put("error", "This login is not saved for this site.").toString());
            return;
        }
        String username = m.optString("username");
        String password = m.optString("password");
        RemoteViews label = new RemoteViews(getPackageName(), android.R.layout.simple_list_item_1);
        label.setTextViewText(android.R.id.text1, getString(R.string.fill_with));
        @SuppressWarnings("deprecation")
        Dataset.Builder b = new Dataset.Builder(label);
        int n = 0;
        if (!username.isEmpty()) for (AutofillId a : users) {
            setValue(b, a, username);
            n++;
        }
        if (!password.isEmpty()) for (AutofillId a : passwords) {
            setValue(b, a, password);
            n++;
        }
        if (n == 0) {
            reply.postMessage(new JSONObject().put("id", id).put("ok", false).put("error", "This login has no user name or password to fill.").toString());
            return;
        }
        reply.postMessage(new JSONObject().put("id", id).put("ok", true).toString());
        Log.i(TAG, "pick: filled " + n + " field(s) for " + (web != null ? web : app));
        close(b.build());
    }

    @SuppressWarnings("deprecation")
    private static void setValue(Dataset.Builder b, AutofillId id, String text) {
        b.setValue(id, AutofillValue.forText(text));
    }

    /** Hands the dataset (null = nothing) to the system and closes; the page and everything it held go with the WebView. */
    private void close(Dataset dataset) {
        if (done) return;
        done = true;
        if (dataset != null) setResult(RESULT_OK, new Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset));
        else setResult(RESULT_CANCELED);
        finish();
    }

    @Override
    protected boolean mayStayOpen() {
        return false;
    }

    /** Out of sight or the screen off: the picker closes without filling (the vault is not kept open for later). */
    @Override
    protected void lockNow(String why) {
        Log.i(TAG, "pick: closed (" + why + ")");
        close(null);
    }
}
