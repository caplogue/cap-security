package com.caplogue.capsecurity;

import android.content.Intent;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.webkit.WebView;
import androidx.annotation.RequiresApi;
import androidx.credentials.CreatePublicKeyCredentialRequest;
import androidx.credentials.CreatePublicKeyCredentialResponse;
import androidx.credentials.CredentialOption;
import androidx.credentials.GetCredentialResponse;
import androidx.credentials.GetPublicKeyCredentialOption;
import androidx.credentials.PublicKeyCredential;
import androidx.credentials.exceptions.CreateCredentialCancellationException;
import androidx.credentials.exceptions.GetCredentialCancellationException;
import androidx.credentials.exceptions.domerrors.DomError;
import androidx.credentials.exceptions.domerrors.InvalidStateError;
import androidx.credentials.exceptions.domerrors.NotAllowedError;
import androidx.credentials.exceptions.domerrors.NotSupportedError;
import androidx.credentials.exceptions.domerrors.SecurityError;
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException;
import androidx.credentials.exceptions.publickeycredential.GetPublicKeyCredentialDomException;
import androidx.credentials.provider.CallingAppInfo;
import androidx.credentials.provider.PendingIntentHandler;
import androidx.credentials.provider.ProviderCreateCredentialRequest;
import androidx.credentials.provider.ProviderGetCredentialRequest;
import androidx.webkit.JavaScriptReplyProxy;
import androidx.webkit.WebMessageCompat;
import androidx.webkit.WebViewCompat;
import androidx.webkit.WebViewFeature;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Map;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * #1660: the vault, opened for one passkey request from another app or a browser (CapCredentialService).
 *
 * The same vault screen as MainActivity (the vault's code from inside the app, the fingerprint or PIN first,
 * then the vault's own unlock: master password, passkey or YubiKey; no screenshots) opened at /passkey, where
 * the vault page lists only the passkeys of the site asked for, or saves a new one (apps/web src/ui/apppasskey.ts).
 * Before the page is told anything, the caller is checked (Caller.java): a browser on Credential Manager's
 * privileged list (res/raw/privileged_browsers.json, Google's list, checked by signing key) gives the page's
 * origin; any other app must be linked to the site by the site's Digital Asset Links. The page talks to this
 * activity through window.CAPPasskey (the vault's origin, top frame only); the private key of the chosen
 * passkey passes through as a local value only, and leaving the screen closes it without answering.
 */
@RequiresApi(34)
public class PasskeyActivity extends MainActivity {
    private static final String TAG = "cap-passkey";
    static final String GET = "com.caplogue.capsecurity.passkey.GET";
    static final String CREATE = "com.caplogue.capsecurity.passkey.CREATE";

    private final Handler main = new Handler(Looper.getMainLooper());
    private boolean create;
    private String requestJson;
    private byte[] clientDataHash;
    private Passkey.Get get;
    private Passkey.Create make;
    /** Set once the caller is checked: the origin and rpId to answer for, or the reason to refuse. */
    private Caller.Ok who;
    private Passkey.Refused refused;
    private boolean checked;
    private String callerApp = "";
    /** The page's "request" waiting for the caller check. */
    private JavaScriptReplyProxy waitingReply;
    private String waitingId;
    /** The credential id made for this request (create), and its answer to the site once saved. */
    private Passkey.Made made;
    private boolean done;

    @Override
    protected void onCreate(Bundle state) {
        Intent intent = getIntent();
        create = CREATE.equals(intent.getAction());
        CallingAppInfo info = null;
        try {
            if (create) {
                ProviderCreateCredentialRequest r = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent);
                if (r != null && r.getCallingRequest() instanceof CreatePublicKeyCredentialRequest) {
                    CreatePublicKeyCredentialRequest c = (CreatePublicKeyCredentialRequest) r.getCallingRequest();
                    requestJson = c.getRequestJson();
                    clientDataHash = c.getClientDataHash();
                    info = r.getCallingAppInfo();
                    make = Passkey.readCreate(requestJson);
                }
            } else {
                ProviderGetCredentialRequest r = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent);
                if (r != null) for (CredentialOption o : r.getCredentialOptions()) {
                    if (o instanceof GetPublicKeyCredentialOption) {
                        GetPublicKeyCredentialOption g = (GetPublicKeyCredentialOption) o;
                        requestJson = g.getRequestJson();
                        clientDataHash = g.getClientDataHash();
                        info = r.getCallingAppInfo();
                        get = Passkey.readGet(requestJson);
                        break;
                    }
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "unreadable request: " + e.getMessage());
        }
        super.onCreate(state);
        if (info == null || (create ? make == null : get == null)) {
            Log.w(TAG, "started without a passkey request");
            fail(new Passkey.Refused("NotAllowedError", "no request"));
            return;
        }
        check(info);
    }

    /** Who asks, for which site: a browser's origin, or an app linked by the site (fetched off the main thread). */
    private void check(CallingAppInfo info) {
        final String requested = create ? make.rpId : get.rpId;
        callerApp = info.getPackageName();
        if (info.isOriginPopulated()) {
            try {
                String origin = info.getOrigin(privileged());
                if (origin == null) throw new Passkey.Refused("SecurityError", info.getPackageName() + " is not a browser on the privileged list");
                checkedAs(Caller.web(origin, requested), null);
                callerApp = "";
            } catch (Passkey.Refused e) {
                checkedAs(null, e);
            } catch (Exception e) {
                checkedAs(null, new Passkey.Refused("SecurityError", "the browser could not be checked: " + e.getMessage()));
            }
            return;
        }
        final byte[] cert = signer(info.getSigningInfo());
        final String pkg = info.getPackageName();
        new Thread(() -> {
            Caller.Ok ok = null;
            Passkey.Refused why = null;
            try {
                String rp = requested == null ? null : requested.trim().toLowerCase(java.util.Locale.ROOT);
                ok = Caller.app(pkg, cert, rp, Caller.hostname(rp) ? assetLinks(rp) : null, getPackageName());
            } catch (Passkey.Refused e) {
                why = e;
            }
            final Caller.Ok o = ok;
            final Passkey.Refused w = why;
            main.post(() -> checkedAs(o, w));
        }, "cap-passkey-dal").start();
    }

    private void checkedAs(Caller.Ok ok, Passkey.Refused why) {
        checked = true;
        who = ok;
        refused = why;
        if (why != null) Log.w(TAG, "refused " + callerApp + ": " + why.getMessage());
        else Log.i(TAG, (create ? "create" : "get") + " for " + ok.rpId + (ok.app ? " (app " + callerApp + ")" : ""));
        if (why != null) {
            // nothing of the vault is shown for a request that cannot be answered
            fail(why);
            return;
        }
        if (waitingReply != null) answerRequest(waitingReply, waitingId);
    }

    /** The one current signing key (an app with several signers is refused: which one would the site list?). */
    private static byte[] signer(SigningInfo s) {
        if (s == null) return null;
        Signature[] all = s.hasMultipleSigners() ? s.getApkContentsSigners() : s.getSigningCertificateHistory();
        if (all == null || all.length == 0 || (s.hasMultipleSigners() && all.length != 1)) return null;
        // without multiple signers the history ends with the current key
        return all[all.length - 1].toByteArray();
    }

    private String privileged() throws java.io.IOException {
        try (InputStream in = getResources().openRawResource(R.raw.privileged_browsers)) {
            return new String(readAll(in, 1 << 20), StandardCharsets.UTF_8);
        }
    }

    private static byte[] readAll(InputStream in, int max) throws java.io.IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        for (int n; (n = in.read(buf)) > 0; ) {
            out.write(buf, 0, n);
            if (out.size() > max) throw new java.io.IOException("too large");
        }
        return out.toByteArray();
    }

    /** https://<rpId>/.well-known/assetlinks.json, no redirects, at most 256 KB; null when it cannot be read. */
    private static String assetLinks(String rp) {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL("https://" + rp + "/.well-known/assetlinks.json").openConnection();
            c.setInstanceFollowRedirects(false);
            c.setConnectTimeout(5000);
            c.setReadTimeout(5000);
            c.setRequestProperty("Accept", "application/json");
            if (c.getResponseCode() != 200) return null;
            try (InputStream in = c.getInputStream()) {
                return new String(readAll(in, 256 * 1024), StandardCharsets.UTF_8);
            }
        } catch (Exception e) {
            Log.i(TAG, "assetlinks of " + rp + ": " + e.getClass().getSimpleName());
            return null;
        } finally {
            if (c != null) c.disconnect();
        }
    }

    @Override
    protected String startPath() {
        return "/passkey";
    }

    @Override
    protected void addBridges(WebView view, String origin) {
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) return;
        WebViewCompat.addWebMessageListener(view, "CAPPasskey", Collections.singleton(origin), (WebView v, WebMessageCompat message, Uri source, boolean isMainFrame, JavaScriptReplyProxy reply) -> {
            if (!isMainFrame || source == null || !origin.equals(com.caplogue.capsecurity.Bundle.originOf(source.toString()))) {
                Log.i(TAG, "dropped a message from " + source + (isMainFrame ? "" : " (not the top frame)"));
                return;
            }
            String id = "";
            try {
                JSONObject m = new JSONObject(String.valueOf(message.getData()));
                id = m.optString("id");
                switch (m.optString("op")) {
                    case "request":
                        if (!checked) {
                            waitingReply = reply;
                            waitingId = id;
                        } else answerRequest(reply, id);
                        return;
                    case "use":
                        use(reply, id, m.optString("passkey"));
                        return;
                    case "make":
                        make(reply, id);
                        return;
                    case "saved":
                        saved(reply, id, m.optString("credentialId"));
                        return;
                    case "cancel": {
                        reply.postMessage(new JSONObject().put("id", id).put("ok", true).toString());
                        String e = m.optString("error");
                        if (e.isEmpty()) cancelled();
                        else fail(new Passkey.Refused(e, "the vault page refused"));
                        return;
                    }
                    default:
                        reply.postMessage(new JSONObject().put("id", id).put("ok", false).put("error", "unknown operation").toString());
                }
            } catch (Exception e) {
                Log.w(TAG, "bad request " + e);
                try {
                    reply.postMessage(new JSONObject().put("id", id).put("ok", false).put("error", "bad request").toString());
                } catch (Exception ignored) {
                }
            }
        });
    }

    private void answerRequest(JavaScriptReplyProxy reply, String id) {
        waitingReply = null;
        try {
            JSONObject a = new JSONObject().put("id", id);
            if (who == null) {
                reply.postMessage(a.put("ok", false).toString());
                return;
            }
            a.put("ok", true).put("mode", create ? "create" : "get").put("origin", who.origin).put("rpId", who.rpId).put("app", who.app ? callerApp : "");
            if (create) {
                a.put("rpName", make.rpName == null ? "" : make.rpName).put("userName", make.userName).put("userDisplayName", make.userDisplayName)
                    .put("allow", new JSONArray()).put("exclude", new JSONArray(make.exclude));
            } else a.put("allow", new JSONArray(get.allow)).put("exclude", new JSONArray());
            reply.postMessage(a.toString());
        } catch (Exception e) {
            Log.w(TAG, "request answer: " + e);
        }
    }

    private void use(JavaScriptReplyProxy reply, String id, String passkeyJson) throws Exception {
        if (done || create || who == null) return;
        Map<String, Object> s = Json.object(passkeyJson);
        Passkey.Stored p = new Passkey.Stored();
        p.credentialId = Json.s(s, "credentialId");
        p.rpId = Json.s(s, "rpId");
        p.userHandle = Json.s(s, "userHandle");
        p.privateKey = Json.s(s, "privateKey");
        p.prfSecret = Json.s(s, "prfSecret");
        String answer;
        try {
            // checked again here: the passkey must be for this rpId and one the site listed
            answer = Passkey.assertion(p, get, who.rpId, who.origin, clientDataHash);
        } catch (Passkey.Refused e) {
            Log.w(TAG, "refused a passkey: " + e.getMessage());
            reply.postMessage(new JSONObject().put("id", id).put("ok", false).put("error", e.getMessage()).toString());
            return;
        }
        reply.postMessage(new JSONObject().put("id", id).put("ok", true).toString());
        Intent result = new Intent();
        PendingIntentHandler.setGetCredentialResponse(result, new GetCredentialResponse(new PublicKeyCredential(answer)));
        Log.i(TAG, "signed in to " + who.rpId);
        finishWith(RESULT_OK, result);
    }

    private void make(JavaScriptReplyProxy reply, String id) throws Exception {
        if (done || !create || who == null) return;
        try {
            if (made == null) made = Passkey.create(make, who.rpId, who.origin, clientDataHash, System.currentTimeMillis());
        } catch (Passkey.Refused e) {
            reply.postMessage(new JSONObject().put("id", id).put("ok", false).put("error", e.getMessage()).toString());
            fail(e);
            return;
        }
        reply.postMessage(new JSONObject().put("id", id).put("ok", true).put("stored", new JSONObject(made.storedJson)).toString());
    }

    private void saved(JavaScriptReplyProxy reply, String id, String credentialId) throws Exception {
        if (done || made == null || !made.credentialId.equals(credentialId)) {
            reply.postMessage(new JSONObject().put("id", id).put("ok", false).put("error", "not this passkey").toString());
            return;
        }
        reply.postMessage(new JSONObject().put("id", id).put("ok", true).toString());
        Intent result = new Intent();
        PendingIntentHandler.setCreateCredentialResponse(result, new CreatePublicKeyCredentialResponse(made.responseJson));
        Log.i(TAG, "saved a passkey for " + who.rpId);
        finishWith(RESULT_OK, result);
    }

    private static DomError dom(String name) {
        switch (name) {
            case "SecurityError": return new SecurityError();
            case "InvalidStateError": return new InvalidStateError();
            case "NotSupportedError": return new NotSupportedError();
            default: return new NotAllowedError();
        }
    }

    private void fail(Passkey.Refused e) {
        Intent result = new Intent();
        if (create) PendingIntentHandler.setCreateCredentialException(result, new CreatePublicKeyCredentialDomException(dom(e.name), e.getMessage()));
        else PendingIntentHandler.setGetCredentialException(result, new GetPublicKeyCredentialDomException(dom(e.name), e.getMessage()));
        finishWith(RESULT_OK, result);
    }

    private void cancelled() {
        Intent result = new Intent();
        if (create) PendingIntentHandler.setCreateCredentialException(result, new CreateCredentialCancellationException("cancelled"));
        else PendingIntentHandler.setGetCredentialException(result, new GetCredentialCancellationException("cancelled"));
        finishWith(RESULT_OK, result);
    }

    private void finishWith(int code, Intent result) {
        if (done) return;
        done = true;
        made = null;
        setResult(code, result);
        finish();
    }

    @Override
    protected boolean mayStayOpen() {
        return false;
    }

    /** Out of sight or the screen off: closes without answering (the vault is not kept open for later). */
    @Override
    protected void lockNow(String why) {
        Log.i(TAG, "closed (" + why + ")");
        if (!done) cancelled();
    }
}
