package com.caplogue.capsecurity;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.security.keystore.UserNotAuthenticatedException;
import android.util.Base64;
import android.util.Log;
import android.webkit.WebView;
import androidx.webkit.JavaScriptReplyProxy;
import androidx.webkit.WebMessageCompat;
import androidx.webkit.WebViewCompat;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Locale;
import java.util.function.Consumer;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import org.json.JSONObject;

/**
 * Device keys (v0.22) for the vault page, kept by the app instead of the WebView's localStorage (audit T-37).
 *
 * Each device key is encrypted (AES-GCM, the account bound in as associated data) with one Android
 * Keystore key that never leaves the phone's secure hardware and can only be used for a short while
 * after the phone's owner proved themselves (fingerprint or the phone's PIN: setUserAuthenticationRequired).
 * The encrypted keys sit in this app's private SharedPreferences, under a hash of the account email.
 *
 * The page posts a JSON string {id, op, email, key?} to window.CAPKeys (a WebMessageListener, added
 * only for the vault's origin); the answer is a JSON string {id, ok, key?, error?} posted back to the
 * same frame. get answers key "" when this phone has none. When the Keystore asks for the owner again,
 * the app shows its fingerprint prompt and then retries. A message from any frame but the top one, or
 * from another origin, is dropped unanswered.
 *
 * #5584, the phone's sign-in key ("master password + fingerprint, no security key"): one ECDSA P-256 key
 * pair per account, made in the Keystore with the same rule (usable only for a short while after the
 * fingerprint or the phone's PIN; the private half never leaves the secure hardware). The server keeps
 * the public half and takes this key's signature over a sign-in's one-time challenge in place of the
 * security key (apps/server/src/logindevice.ts). The ops, with the same answer shape (the value in key):
 * login-make (a new pair, answers the public half as base64url SPKI), login-keep (key = the id the
 * server gave it), login-id (that id, "" when none), login-sign (key = the text; answers the base64url
 * DER signature), login-forget.
 */
final class DeviceKeyBridge implements WebViewCompat.WebMessageListener {
    private static final String TAG = "cap-keys";
    private static final String ALIAS = "cap.devicekey.wrap";
    private static final String PREFS = "cap.devicekeys";
    /** #5584: the id the server gave this phone's sign-in key, per account slot */
    private static final String LOGIN_PREFS = "cap.logindevice";
    private static final int B64URL = Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING;
    /** How long one fingerprint or PIN lets the app use the Keystore key (the vault opens, then signs in). */
    static final int AUTH_SECONDS = 60;

    /** Shows the fingerprint (or PIN) prompt; exactly one of ok or fail runs on the UI thread. */
    interface Owner {
        void prove(Runnable ok, Consumer<String> fail);
    }

    private final Context context;
    private final String origin;
    private final Owner owner;

    DeviceKeyBridge(Context context, String origin, Owner owner) {
        this.context = context;
        this.origin = origin;
        this.owner = owner;
    }

    @Override
    public void onPostMessage(WebView view, WebMessageCompat message, Uri sourceOrigin, boolean isMainFrame, JavaScriptReplyProxy reply) {
        if (!isMainFrame || sourceOrigin == null || !origin.equals(Bundle.originOf(sourceOrigin.toString()))) {
            Log.i(TAG, "keys: dropped a message from " + sourceOrigin + (isMainFrame ? "" : " (not the top frame)"));
            return;
        }
        String id = "";
        try {
            JSONObject m = new JSONObject(String.valueOf(message.getData()));
            id = m.optString("id");
            String email = m.optString("email").trim().toLowerCase(Locale.ROOT);
            if (email.isEmpty()) throw new IllegalArgumentException("no email");
            run(reply, id, m.optString("op"), email, m.optString("key"), true);
        } catch (Exception e) {
            answer(reply, id, false, null, "bad request");
        }
    }

    private void run(JavaScriptReplyProxy reply, String id, String op, String email, String key, boolean mayAsk) {
        try {
            switch (op) {
                case "get":
                    answer(reply, id, true, get(email), null);
                    return;
                case "set":
                    if (key.isEmpty()) throw new IllegalArgumentException("no key");
                    set(email, key);
                    answer(reply, id, true, null, null);
                    return;
                case "remove":
                    prefs().edit().remove(slot(email)).apply();
                    Log.i(TAG, "keys: removed");
                    answer(reply, id, true, null, null);
                    return;
                case "login-id":
                    answer(reply, id, true, loginHas(email) ? loginPrefs().getString(loginSlot(email), "") : "", null);
                    return;
                case "login-make":
                    answer(reply, id, true, loginMake(email), null);
                    return;
                case "login-keep":
                    if (key.isEmpty() || !loginHas(email)) throw new IllegalArgumentException("no key");
                    loginPrefs().edit().putString(loginSlot(email), key).apply();
                    Log.i(TAG, "login key: registered with the server");
                    answer(reply, id, true, null, null);
                    return;
                case "login-sign":
                    if (key.isEmpty()) throw new IllegalArgumentException("no text");
                    try {
                        answer(reply, id, true, loginSign(email, key), null);
                    } catch (KeyPermanentlyInvalidatedException gone) {
                        // the phone's lock or fingerprints changed: this key is dead, the next sign-in registers a new one
                        Log.w(TAG, "login key: no longer usable, dropped");
                        loginForget(email);
                        answer(reply, id, false, null, "This phone's sign-in key is no longer usable.");
                    }
                    return;
                case "login-forget":
                    loginForget(email);
                    answer(reply, id, true, null, null);
                    return;
                default:
                    answer(reply, id, false, null, "unknown operation");
            }
        } catch (UserNotAuthenticatedException e) {
            if (!mayAsk) {
                answer(reply, id, false, null, "Confirm with your fingerprint or PIN to use the device key.");
                return;
            }
            Log.i(TAG, "keys: the Keystore asks for the owner again");
            owner.prove(() -> run(reply, id, op, email, key, false), why -> answer(reply, id, false, null, "Confirm with your fingerprint or PIN to use the device key."));
        } catch (KeyPermanentlyInvalidatedException e) {
            // the phone's lock was removed: the wrapped keys can never be opened again (the emergency kit still has the key)
            Log.w(TAG, "keys: the Keystore key is gone, dropping the wrapped keys");
            forget();
            answer(reply, id, true, op.equals("get") ? "" : null, null);
        } catch (Exception e) {
            Log.w(TAG, "keys: " + op + " failed: " + e);
            answer(reply, id, false, null, "This phone could not use its key store.");
        }
    }

    private String get(String email) throws Exception {
        String stored = prefs().getString(slot(email), null);
        if (stored == null) return "";
        byte[] blob = Base64.decode(stored, Base64.NO_WRAP);
        if (blob.length < 13) return "";
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, wrapKey(false), new GCMParameterSpec(128, blob, 0, 12));
        c.updateAAD(email.getBytes(StandardCharsets.UTF_8));
        byte[] plain = c.doFinal(blob, 12, blob.length - 12);
        return new String(plain, StandardCharsets.UTF_8);
    }

    private void set(String email, String key) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, wrapKey(true));
        c.updateAAD(email.getBytes(StandardCharsets.UTF_8));
        byte[] iv = c.getIV();
        byte[] ct = c.doFinal(key.getBytes(StandardCharsets.UTF_8));
        byte[] blob = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, blob, 0, iv.length);
        System.arraycopy(ct, 0, blob, iv.length, ct.length);
        prefs().edit().putString(slot(email), Base64.encodeToString(blob, Base64.NO_WRAP)).apply();
        Log.i(TAG, "keys: stored (wrapped by the Keystore)");
    }

    // ---------- #5584: the phone's sign-in key ----------

    private SharedPreferences loginPrefs() {
        return context.getSharedPreferences(LOGIN_PREFS, Context.MODE_PRIVATE);
    }

    private static String loginSlot(String email) throws Exception {
        return "lg." + slot(email).substring(3);
    }

    private static String loginAlias(String email) throws Exception {
        return "cap.login." + slot(email).substring(3);
    }

    private boolean loginHas(String email) throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        return ks.containsAlias(loginAlias(email));
    }

    private void loginForget(String email) throws Exception {
        loginPrefs().edit().remove(loginSlot(email)).apply();
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(loginAlias(email))) ks.deleteEntry(loginAlias(email));
    }

    /** A new key pair for the account (one it had is replaced, and its id forgotten); the public half as base64url SPKI. */
    private String loginMake(String email) throws Exception {
        loginForget(email);
        KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(loginAlias(email), KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true);
        if (Build.VERSION.SDK_INT >= 30) {
            b.setUserAuthenticationParameters(AUTH_SECONDS, KeyProperties.AUTH_BIOMETRIC_STRONG | KeyProperties.AUTH_DEVICE_CREDENTIAL);
        } else {
            setValidity(b);
        }
        if (Build.VERSION.SDK_INT >= 28) b.setUnlockedDeviceRequired(true);
        KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
        g.initialize(b.build());
        KeyPair pair = g.generateKeyPair();
        Log.i(TAG, "login key: made (user authentication required)");
        return Base64.encodeToString(pair.getPublic().getEncoded(), B64URL);
    }

    /** The text signed with the account's key (SHA256withECDSA, DER). Needs the owner within the last AUTH_SECONDS. */
    private String loginSign(String email, String text) throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        PrivateKey k = (PrivateKey) ks.getKey(loginAlias(email), null);
        if (k == null) throw new IllegalStateException("no sign-in key");
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(k);
        s.update(text.getBytes(StandardCharsets.UTF_8));
        String out = Base64.encodeToString(s.sign(), B64URL);
        Log.i(TAG, "login key: signed");
        return out;
    }

    /** The Keystore key; made on first use. It needs the owner (fingerprint or PIN) within the last AUTH_SECONDS. */
    private SecretKey wrapKey(boolean make) throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(ALIAS)) return (SecretKey) ks.getKey(ALIAS, null);
        if (!make) throw new KeyPermanentlyInvalidatedException("no wrapping key");
        KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            // a new fingerprint does not lock the owner out of their device keys (the PIN opens the key anyway)
            .setInvalidatedByBiometricEnrollment(false);
        if (Build.VERSION.SDK_INT >= 30) {
            b.setUserAuthenticationParameters(AUTH_SECONDS, KeyProperties.AUTH_BIOMETRIC_STRONG | KeyProperties.AUTH_DEVICE_CREDENTIAL);
        } else {
            setValidity(b);
        }
        if (Build.VERSION.SDK_INT >= 28) b.setUnlockedDeviceRequired(true);
        KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        g.init(b.build());
        Log.i(TAG, "keys: made the Keystore key (user authentication required)");
        return g.generateKey();
    }

    @SuppressWarnings("deprecation")
    private static void setValidity(KeyGenParameterSpec.Builder b) {
        b.setUserAuthenticationValidityDurationSeconds(AUTH_SECONDS);
    }

    private void forget() {
        prefs().edit().clear().apply();
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            ks.deleteEntry(ALIAS);
        } catch (Exception e) {
            Log.w(TAG, "keys: could not delete the Keystore key: " + e);
        }
    }

    private SharedPreferences prefs() {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    /** The account's slot: a hash, so the file does not list the emails. */
    private static String slot(String email) throws Exception {
        byte[] d = MessageDigest.getInstance("SHA-256").digest(("cap.dk:" + email).getBytes(StandardCharsets.UTF_8));
        StringBuilder s = new StringBuilder("dk.");
        for (byte x : d) s.append(String.format("%02x", x));
        return s.toString();
    }

    private static void answer(JavaScriptReplyProxy reply, String id, boolean ok, String key, String error) {
        try {
            JSONObject r = new JSONObject();
            r.put("id", id);
            r.put("ok", ok);
            if (key != null) r.put("key", key);
            if (error != null) r.put("error", error);
            reply.postMessage(r.toString());
        } catch (Exception e) {
            Log.w(TAG, "keys: could not answer: " + e);
        }
    }
}
