package com.caplogue.capsecurity;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.KeyAgreement;
import org.json.JSONObject;

/**
 * #3646: the app's own notifications of a computer's approval request (docs/PHONE_APPROVAL.md "Notifications").
 * The WebView has no Web Push, so the app registers with FCM itself. Like a browser it holds a P-256 key (here in
 * the Android Keystore, ECDH only) and a 16-byte auth secret, and the server encrypts the payload to them as RFC 8291
 * says (apps/server/src/fcm.ts): FCM carries only the ciphertext. The notification says what sw.js says: the kind
 * and the computer's name, nothing else. Opening it opens the app; after the unlock the card shows as before.
 */
final class Push {
    static final String CHANNEL = "approvals";
    private static final String ALIAS = "cap-push";
    private static final String PREFS = "cap-push";
    private static final int NOTE_ID = 2704;

    private Push() {}

    static SharedPreferences prefs(Context c) {
        return c.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    /** The owner turned it on in the vault (Security → Signed-in devices). */
    static boolean on(Context c) {
        return prefs(c).getBoolean("on", false);
    }

    static void setOn(Context c, boolean on) {
        prefs(c).edit().putBoolean("on", on).apply();
    }

    static boolean allowed(Context c) {
        return c.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED;
    }

    /** {p256dh, auth} as the server takes them (base64url; 65-byte uncompressed point, 16 bytes). */
    static JSONObject keys(Context c) throws Exception {
        return new JSONObject().put("p256dh", PushCrypto.b64u(PushCrypto.raw((ECPublicKey) keyStore().getCertificate(keyAlias()).getPublicKey()))).put("auth", PushCrypto.b64u(auth(c)));
    }

    /** Turning it off forgets the key and the secret: a new subscription gets new ones. */
    static void forget(Context c) {
        try {
            keyStore().deleteEntry(ALIAS);
        } catch (Exception ignored) {
            // nothing to delete
        }
        prefs(c).edit().remove("auth").putBoolean("on", false).apply();
    }

    private static KeyStore keyStore() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        return ks;
    }

    private static String keyAlias() throws Exception {
        KeyStore ks = keyStore();
        if (!ks.containsAlias(ALIAS)) {
            KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
            g.initialize(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_AGREE_KEY).setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1")).build());
            g.generateKeyPair();
        }
        return ALIAS;
    }

    private static byte[] auth(Context c) {
        SharedPreferences p = prefs(c);
        String s = p.getString("auth", null);
        if (s != null) return PushCrypto.unb64u(s);
        byte[] a = new byte[16];
        new SecureRandom().nextBytes(a);
        p.edit().putString("auth", PushCrypto.b64u(a)).apply();
        return a;
    }

    /** RFC 8291 + RFC 8188 (aes128gcm, one record): the payload the server encrypted to this install. */
    static String decrypt(Context c, byte[] body) throws Exception {
        KeyStore ks = keyStore();
        if (!ks.containsAlias(ALIAS)) throw new IllegalStateException("no key");
        ECPublicKey uaPub = (ECPublicKey) ks.getCertificate(ALIAS).getPublicKey();
        PrivateKey uaPriv = (PrivateKey) ks.getKey(ALIAS, null);
        return PushCrypto.open(body, uaPub, auth(c), (as) -> {
            KeyAgreement ka = KeyAgreement.getInstance("ECDH", "AndroidKeyStore");
            ka.init(uaPriv);
            ka.doPhase(as, true);
            return ka.generateSecret();
        });
    }

    /** sw.js PUSH_TEXT: the computer's name and the kind, nothing else. null for anything that is not a request. */
    static String[] text(Context c, String json) {
        JSONObject d;
        try {
            d = new JSONObject(json);
        } catch (Exception e) {
            return null;
        }
        if (!"approval".equals(d.optString("t"))) return null;
        String device = d.optString("device", "");
        if (device.length() > 64) device = device.substring(0, 64);
        if (device.isEmpty()) device = "?";
        int body = "fill".equals(d.optString("kind")) ? R.string.push_fill : R.string.push_unlock;
        return new String[] {c.getString(R.string.push_title), c.getString(body, device)};
    }

    static void show(Context c, String json) {
        String[] t = text(c, json);
        if (t == null || !allowed(c)) return;
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(CHANNEL, c.getString(R.string.push_channel), NotificationManager.IMPORTANCE_HIGH));
        Intent open = new Intent(c, MainActivity.class).setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent pi = PendingIntent.getActivity(c, NOTE_ID, open, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification n = new Notification.Builder(c, CHANNEL)
                .setSmallIcon(R.drawable.ic_push)
                .setContentTitle(t[0])
                .setContentText(t[1])
                .setStyle(new Notification.BigTextStyle().bigText(t[1]))
                .setCategory(Notification.CATEGORY_MESSAGE)
                // the lock screen shows that a request came, not the computer's name
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setPublicVersion(new Notification.Builder(c, CHANNEL).setSmallIcon(R.drawable.ic_push).setContentTitle(t[0]).build())
                .setTimeoutAfter(5 * 60_000L) // the request lapses after 5 minutes
                .setAutoCancel(true)
                .setContentIntent(pi)
                .build();
        nm.notify("cap-approval", NOTE_ID, n);
    }
}
