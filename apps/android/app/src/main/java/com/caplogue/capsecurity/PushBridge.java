package com.caplogue.capsecurity;

import android.content.Context;
import android.net.Uri;
import android.util.Log;
import android.webkit.WebView;
import androidx.webkit.JavaScriptReplyProxy;
import androidx.webkit.WebMessageCompat;
import androidx.webkit.WebViewCompat;
import com.google.firebase.FirebaseApp;
import com.google.firebase.messaging.FirebaseMessaging;
import java.util.function.Consumer;
import org.json.JSONObject;

/**
 * #3646: the vault page's switch "Notify me on this device" in the app (apps/web/src/ui/approvalpush.ts).
 * window.CAPPush (the vault's origin, top frame only) answers {op:"state"|"on"|"off"} with
 * {on, sub:{token, keys:{p256dh, auth}}} or {error}. "unavailable" = this build has no Firebase project
 * (BuildConfig.CAP_FCM false), so the page hides the switch. The token and keys go to the server; no vault secret.
 */
final class PushBridge implements WebViewCompat.WebMessageListener {
    private static final String TAG = "cap-android";

    /** Android 13+'s notification permission, asked by MainActivity (it owns the activity result launcher). */
    interface Permission {
        void ask(Consumer<Boolean> granted);
    }

    private final Context app;
    private final String origin;
    private final Permission permission;

    PushBridge(Context context, String origin, Permission permission) {
        this.app = context.getApplicationContext();
        this.origin = origin;
        this.permission = permission;
    }

    static boolean available(Context c) {
        if (!BuildConfig.CAP_FCM) return false;
        try {
            return !FirebaseApp.getApps(c).isEmpty();
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public void onPostMessage(WebView view, WebMessageCompat message, Uri sourceOrigin, boolean isMainFrame, JavaScriptReplyProxy reply) {
        if (!isMainFrame || sourceOrigin == null || !origin.equals(Bundle.originOf(sourceOrigin.toString()))) {
            Log.i(TAG, "push: dropped a message (not the vault's top frame)");
            return;
        }
        String op;
        try {
            op = new JSONObject(String.valueOf(message.getData())).optString("op");
        } catch (Exception e) {
            op = "";
        }
        if (!available(app)) {
            answer(reply, error("unavailable"));
            return;
        }
        switch (op) {
            case "state":
                if (Push.on(app) && Push.allowed(app)) withToken(reply, true);
                else answer(reply, new JSONObject());
                break;
            case "on":
                permission.ask(granted -> {
                    if (!granted) answer(reply, error("denied"));
                    else withToken(reply, true);
                });
                break;
            case "off":
                FirebaseMessaging.getInstance().getToken().addOnCompleteListener(t -> {
                    JSONObject out = new JSONObject();
                    try {
                        if (t.isSuccessful() && t.getResult() != null) out.put("sub", new JSONObject().put("token", t.getResult()));
                    } catch (Exception ignored) {
                        // answered without the token: the server drops it when FCM says it is gone
                    }
                    Push.forget(app);
                    FirebaseMessaging.getInstance().deleteToken();
                    answer(reply, out);
                });
                break;
            default:
                answer(reply, error("unknown"));
        }
    }

    private void withToken(JavaScriptReplyProxy reply, boolean turnOn) {
        FirebaseMessaging.getInstance().getToken().addOnCompleteListener(t -> {
            if (!t.isSuccessful() || t.getResult() == null) {
                answer(reply, error("token"));
                return;
            }
            try {
                JSONObject sub = new JSONObject().put("token", t.getResult()).put("keys", Push.keys(app));
                if (turnOn) Push.setOn(app, true);
                answer(reply, new JSONObject().put("on", true).put("sub", sub));
            } catch (Exception e) {
                answer(reply, error("keys"));
            }
        });
    }

    private static JSONObject error(String what) {
        try {
            return new JSONObject().put("error", what);
        } catch (Exception e) {
            return new JSONObject();
        }
    }

    private static void answer(JavaScriptReplyProxy reply, JSONObject o) {
        try {
            reply.postMessage(o.toString());
        } catch (Exception ignored) {
            // the page went away (locked) before the answer
        }
    }
}
