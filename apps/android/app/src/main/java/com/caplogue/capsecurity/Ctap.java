package com.caplogue.capsecurity;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * #1659: the parts of a WebAuthn client the app does itself when a YubiKey opens the vault (YubiKeyBridge).
 * Plain Java (no Android), so test/CtapTest.java checks them on the computer against the WebAuthn spec's
 * test vectors and a browser's own clientDataJSON.
 *
 * The vault page cannot get the PRF output from a YubiKey reliably inside the WebView, so the app talks to the
 * key itself (CTAP2 over NFC or USB, Yubico's library). For the vault to open with the same key the owner
 * registered on a computer (no registering again), the app must hand the key exactly what a browser hands it:
 *  - the PRF salt as the browser turns it into the hmac-secret salt: SHA-256("WebAuthn PRF" || 0x00 || salt)
 *  - a clientDataJSON the server's check accepts: type, challenge, origin = the vault's origin, crossOrigin false
 */
public final class Ctap {
    private Ctap() {}

    private static final byte[] PRF_LABEL = "WebAuthn PRF".getBytes(StandardCharsets.US_ASCII);

    /** WebAuthn §10.1.4 prf: the salt the browser gives the authenticator's hmac-secret for the page's PRF input. */
    public static byte[] prfSalt(byte[] input) {
        try {
            MessageDigest d = MessageDigest.getInstance("SHA-256");
            d.update(PRF_LABEL);
            d.update((byte) 0x00);
            d.update(input);
            return d.digest();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 missing", e);
        }
    }

    /**
     * The CollectedClientData, serialized the way browsers do (WebAuthn §5.8.1.1: type, challenge, origin,
     * crossOrigin in that order, nothing else). The challenge is the server's base64url text as it came.
     */
    public static byte[] clientDataJson(String type, String challenge, String origin) {
        if (!"webauthn.get".equals(type) && !"webauthn.create".equals(type)) throw new IllegalArgumentException("type");
        if (challenge == null || !challenge.matches("[A-Za-z0-9_-]{16,}")) throw new IllegalArgumentException("challenge");
        if (origin == null || !origin.matches("https?://[A-Za-z0-9.:\\[\\]-]+")) throw new IllegalArgumentException("origin");
        StringBuilder s = new StringBuilder("{\"type\":");
        jsonString(s, type);
        s.append(",\"challenge\":");
        jsonString(s, challenge);
        s.append(",\"origin\":");
        jsonString(s, origin);
        s.append(",\"crossOrigin\":false}");
        return s.toString().getBytes(StandardCharsets.UTF_8);
    }

    /** WebAuthn's CCDToString: quotes, backslash and control characters escaped. */
    private static void jsonString(StringBuilder s, String v) {
        s.append('"');
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            if (c == '"' || c == '\\') s.append('\\').append(c);
            else if (c < 0x20) s.append(String.format("\\u%04x", (int) c));
            else s.append(c);
        }
        s.append('"');
    }

    public static byte[] sha256(byte[] b) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(b);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 missing", e);
        }
    }

    /** What a CTAP2 authenticator's hmac-secret gives for a salt (FakeKey; the real key does this inside). */
    public static byte[] hmac(byte[] key, byte[] salt) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            return m.doFinal(salt);
        } catch (Exception e) {
            throw new IllegalStateException("HMAC-SHA256 missing", e);
        }
    }

    public static String b64(byte[] b) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    public static byte[] unb64(String s) {
        return Base64.getUrlDecoder().decode(s.replace('+', '-').replace('/', '_').replace("=", ""));
    }

    /**
     * The PRF input for the credential the key answered with: the server gives one salt per credential id
     * (prf_salts), the page asks the browser with evalByCredential. null = no salt for it (the vault cannot open).
     */
    public static byte[] saltFor(Map<String, String> salts, byte[] credentialId) {
        String s = salts.get(b64(credentialId));
        return s == null ? null : unb64(s);
    }

    /** The assertion as the page's toJSON sends it (webauthn.ts): no extension results, PRF goes separately. */
    public static String assertionJson(byte[] credentialId, byte[] clientDataJson, byte[] authData, byte[] signature, byte[] userHandle) {
        String id = b64(credentialId);
        StringBuilder s = new StringBuilder("{\"id\":\"").append(id).append("\",\"rawId\":\"").append(id).append("\",\"type\":\"public-key\",\"response\":{");
        s.append("\"clientDataJSON\":\"").append(b64(clientDataJson)).append("\",");
        s.append("\"authenticatorData\":\"").append(b64(authData)).append("\",");
        s.append("\"signature\":\"").append(b64(signature)).append('"');
        if (userHandle != null && userHandle.length > 0) s.append(",\"userHandle\":\"").append(b64(userHandle)).append('"');
        s.append("},\"authenticatorAttachment\":\"cross-platform\",\"clientExtensionResults\":{}}");
        return s.toString();
    }

    /** The registration as the page's toJSON sends it. transports: the way the key was reached ("usb", "nfc"). */
    public static String attestationJson(byte[] credentialId, byte[] clientDataJson, byte[] attestationObject, String... transports) {
        String id = b64(credentialId);
        StringBuilder s = new StringBuilder("{\"id\":\"").append(id).append("\",\"rawId\":\"").append(id).append("\",\"type\":\"public-key\",\"response\":{");
        s.append("\"clientDataJSON\":\"").append(b64(clientDataJson)).append("\",");
        s.append("\"attestationObject\":\"").append(b64(attestationObject)).append("\",\"transports\":[");
        for (int i = 0; i < transports.length; i++) {
            if (!transports[i].matches("[a-z-]+")) throw new IllegalArgumentException("transport");
            s.append(i == 0 ? "" : ",").append('"').append(transports[i]).append('"');
        }
        s.append("]},\"authenticatorAttachment\":\"cross-platform\",\"clientExtensionResults\":{}}");
        return s.toString();
    }

    // ---------- a little CBOR (FakeKey's attestation object and COSE key) ----------

    public static final class Cbor {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();

        private Cbor head(int major, long v) {
            if (v < 24) out.write((major << 5) | (int) v);
            else if (v < 0x100) {
                out.write((major << 5) | 24);
                out.write((int) v);
            } else if (v < 0x10000) {
                out.write((major << 5) | 25);
                out.write((int) (v >> 8));
                out.write((int) v);
            } else {
                out.write((major << 5) | 26);
                for (int i = 3; i >= 0; i--) out.write((int) (v >> (8 * i)));
            }
            return this;
        }

        public Cbor integer(long v) {
            return v >= 0 ? head(0, v) : head(1, -1 - v);
        }

        public Cbor bytes(byte[] b) {
            head(2, b.length);
            out.write(b, 0, b.length);
            return this;
        }

        public Cbor text(String t) {
            byte[] b = t.getBytes(StandardCharsets.UTF_8);
            head(3, b.length);
            out.write(b, 0, b.length);
            return this;
        }

        public Cbor map(int n) {
            return head(5, n);
        }

        public byte[] done() {
            return out.toByteArray();
        }
    }
}
