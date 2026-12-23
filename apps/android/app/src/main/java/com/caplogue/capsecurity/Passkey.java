package com.caplogue.capsecurity;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * #1660: the vault's passkeys as the phone's passkey provider (CapCredentialService, PasskeyActivity).
 *
 * The same authenticator as the browser extension's (packages/core src/passkey.ts), in plain Java so it is
 * tested on the computer against the core's own bytes (test/PasskeyTest.java, test/passkey-fixture.mjs):
 * ES256 keys, AAGUID CAP SECURITY's own (core AAGUID_HEX), flags UP UV BE BS (and AT when made), counter 0, "none" attestation, the
 * clientDataJSON fields in the browser's order, the PRF extension as HMAC-SHA256(secret, SHA-256("WebAuthn PRF"
 * ∥ 0x00 ∥ salt)). A passkey made here is stored in the vault in passkey.ts's StoredPasskey shape (PKCS#8,
 * base64url), so the extension, the web vault and this app use the same item.
 *
 * Origin and rpId are never taken from the request alone: the caller (Caller.java) works them out from the
 * calling app (a browser's own origin, or the app's signing key checked against the site's Digital Asset
 * Links) before anything here runs. When the caller is a browser that hashed its own clientDataJSON
 * (Credential Manager's clientDataHash), that hash is what is signed.
 */
public final class Passkey {
    private Passkey() {}

    public static final int ES256 = -7;
    static final int UP = 0x01, UV = 0x04, BE = 0x08, BS = 0x10, AT = 0x40;
    static final int BASE_FLAGS = UP | UV | BE | BS;
    /** CAP SECURITY's own AAGUID, as core AAGUID_HEX 34b898b0-ae15-4955-9f26-2a4132c48afb (#2547). Still "none" attestation. */
    static final byte[] AAGUID = {(byte) 0x34, (byte) 0xb8, (byte) 0x98, (byte) 0xb0, (byte) 0xae, 0x15, 0x49, 0x55, (byte) 0x9f, 0x26, 0x2a, 0x41, 0x32, (byte) 0xc4, (byte) 0x8a, (byte) 0xfb};
    private static final SecureRandom RNG = new SecureRandom();

    public static final class Refused extends Exception {
        /** WebAuthn's error name the site sees (NotAllowedError, InvalidStateError, NotSupportedError, SecurityError). */
        public final String name;

        Refused(String name, String m) {
            super(m);
            this.name = name;
        }
    }

    // ---------- bytes ----------

    public static String b64u(byte[] b) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    public static byte[] unb64u(String s) {
        if (s == null) throw new IllegalArgumentException("missing base64url");
        return Base64.getUrlDecoder().decode(s.replace('+', '-').replace('/', '_').replace("=", ""));
    }

    public static byte[] sha256(byte[] b) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(b);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        for (byte[] p : parts) o.write(p, 0, p.length);
        return o.toByteArray();
    }

    static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    // ---------- CBOR (what WebAuthn needs: unsigned and negative ints, byte and text strings, maps) ----------

    private static void head(ByteArrayOutputStream o, int major, long n) {
        if (n < 24) o.write((major << 5) | (int) n);
        else if (n < 0x100) {
            o.write((major << 5) | 24);
            o.write((int) n);
        } else if (n < 0x10000) {
            o.write((major << 5) | 25);
            o.write((int) (n >> 8));
            o.write((int) n & 0xff);
        } else {
            o.write((major << 5) | 26);
            for (int sh = 24; sh >= 0; sh -= 8) o.write((int) (n >> sh) & 0xff);
        }
    }

    /** Integer, String, byte[] and Map (in its own order) only, like passkey.ts's cborEncode. */
    public static byte[] cbor(Object v) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        cbor(o, v);
        return o.toByteArray();
    }

    private static void cbor(ByteArrayOutputStream o, Object v) {
        if (v instanceof Integer || v instanceof Long) {
            long n = ((Number) v).longValue();
            if (n >= 0) head(o, 0, n);
            else head(o, 1, -1 - n);
        } else if (v instanceof String) {
            byte[] b = utf8((String) v);
            head(o, 3, b.length);
            o.write(b, 0, b.length);
        } else if (v instanceof byte[]) {
            byte[] b = (byte[]) v;
            head(o, 2, b.length);
            o.write(b, 0, b.length);
        } else if (v instanceof Map) {
            Map<?, ?> m = (Map<?, ?>) v;
            head(o, 5, m.size());
            for (Map.Entry<?, ?> e : m.entrySet()) {
                cbor(o, e.getKey());
                cbor(o, e.getValue());
            }
        } else throw new IllegalArgumentException("CBOR: unsupported " + v);
    }

    // ---------- WebAuthn pieces ----------

    /** Exactly the browser's field order: type, challenge, origin, crossOrigin (passkey.ts clientDataJson). */
    public static byte[] clientDataJson(String type, String challenge, String origin) {
        return utf8("{\"type\":" + Json.str(type) + ",\"challenge\":" + Json.str(challenge) + ",\"origin\":" + Json.str(origin) + ",\"crossOrigin\":false}");
    }

    static byte[] u32(long n) {
        return new byte[] {(byte) (n >>> 24), (byte) (n >> 16), (byte) (n >> 8), (byte) n};
    }

    /** 32 bytes, big endian (a P-256 coordinate). */
    static byte[] fixed32(BigInteger v) {
        byte[] b = v.toByteArray();
        byte[] out = new byte[32];
        int n = Math.min(32, b.length);
        System.arraycopy(b, b.length - n, out, 32 - n, n);
        return out;
    }

    /** The COSE key of an ES256 public key, keys in passkey.ts's order (1, 3, -1, -2, -3). */
    public static byte[] coseKey(byte[] x, byte[] y) {
        Map<Object, Object> m = new LinkedHashMap<>();
        m.put(1, 2);
        m.put(3, ES256);
        m.put(-1, 1);
        m.put(-2, x);
        m.put(-3, y);
        return cbor(m);
    }

    public static byte[] authData(String rpId, int flags, byte[] credId, byte[] cose) {
        byte[] head = concat(sha256(utf8(rpId)), new byte[] {(byte) flags}, u32(0));
        if (credId == null) return head;
        return concat(head, AAGUID, new byte[] {(byte) (credId.length >> 8), (byte) credId.length}, credId, cose);
    }

    public static byte[] attestationObject(byte[] authData) {
        Map<Object, Object> m = new LinkedHashMap<>();
        m.put("fmt", "none");
        m.put("attStmt", new LinkedHashMap<>());
        m.put("authData", authData);
        return cbor(m);
    }

    public static String prfEval(String secret, String salt) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(unb64u(secret), "HmacSHA256"));
            return b64u(mac.doFinal(sha256(concat(utf8("WebAuthn PRF"), new byte[] {0}, unb64u(salt)))));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    // ---------- the requests (PublicKeyCredential{Creation,Request}OptionsJSON) ----------

    public static final class Prf {
        public String first, second;
    }

    public static final class Get {
        public String challenge;
        /** null = the origin's host (web callers only) */
        public String rpId;
        public final List<String> allow = new ArrayList<>();
        public Prf prf;
        public final Map<String, Prf> prfBy = new LinkedHashMap<>();
    }

    public static final class Create {
        public String challenge, rpId, rpName, userId, userName, userDisplayName;
        public final List<Integer> algs = new ArrayList<>();
        public final List<String> exclude = new ArrayList<>();
        public boolean credProps, prfAsked;
        public Prf prf;
    }

    private static Prf prf(Map<String, Object> m) {
        if (m == null || Json.s(m, "first") == null) return null;
        Prf p = new Prf();
        p.first = Json.s(m, "first");
        p.second = Json.s(m, "second");
        return p;
    }

    private static List<String> ids(List<Object> l) {
        List<String> out = new ArrayList<>();
        for (Object x : l) if (x instanceof Map) {
            @SuppressWarnings("unchecked") String id = Json.s((Map<String, Object>) x, "id");
            if (id != null && !id.isEmpty()) out.add(id);
        }
        return out;
    }

    public static Get readGet(String json) throws Json.Bad {
        Map<String, Object> m = Json.object(json);
        Get g = new Get();
        g.challenge = Json.s(m, "challenge");
        if (g.challenge == null || g.challenge.isEmpty()) throw new Json.Bad("no challenge");
        g.rpId = Json.s(m, "rpId");
        g.allow.addAll(ids(Json.a(m, "allowCredentials")));
        Map<String, Object> p = Json.o(Json.o(m, "extensions"), "prf");
        if (p != null) {
            g.prf = prf(Json.o(p, "eval"));
            Map<String, Object> by = Json.o(p, "evalByCredential");
            if (by != null) for (String k : by.keySet()) {
                Prf v = prf(Json.o(by, k));
                if (v != null) g.prfBy.put(k, v);
            }
        }
        return g;
    }

    public static Create readCreate(String json) throws Json.Bad {
        Map<String, Object> m = Json.object(json);
        Create c = new Create();
        c.challenge = Json.s(m, "challenge");
        Map<String, Object> rp = Json.o(m, "rp"), user = Json.o(m, "user");
        c.rpId = Json.s(rp, "id");
        c.rpName = Json.s(rp, "name");
        c.userId = Json.s(user, "id");
        c.userName = Json.s(user, "name");
        c.userDisplayName = Json.s(user, "displayName");
        if (c.challenge == null || c.challenge.isEmpty() || c.userId == null || c.userId.isEmpty()) throw new Json.Bad("no challenge or user id");
        if (c.userName == null) c.userName = "";
        if (c.userDisplayName == null) c.userDisplayName = c.userName;
        for (Object x : Json.a(m, "pubKeyCredParams")) if (x instanceof Map && ((Map<?, ?>) x).get("alg") instanceof Double) c.algs.add(((Double) ((Map<?, ?>) x).get("alg")).intValue());
        c.exclude.addAll(ids(Json.a(m, "excludeCredentials")));
        Map<String, Object> ext = Json.o(m, "extensions");
        c.credProps = Boolean.TRUE.equals(ext == null ? null : ext.get("credProps"));
        Map<String, Object> p = Json.o(ext, "prf");
        c.prfAsked = p != null;
        if (p != null) c.prf = prf(Json.o(p, "eval"));
        return c;
    }

    // ---------- making and using a passkey ----------

    /** A passkey as kept in a vault item (passkey.ts StoredPasskey; only the fields signing needs are read here). */
    public static final class Stored {
        public String credentialId, rpId, userHandle, privateKey, prfSecret;
    }

    /** What making a passkey gives: the item's passkey (JSON, for the vault page to save) and the site's answer. */
    public static final class Made {
        public String credentialId, storedJson, responseJson;
    }

    private static String prfJson(String secret, Prf p) {
        return "{\"first\":" + Json.str(prfEval(secret, p.first)) + (p.second != null ? ",\"second\":" + Json.str(prfEval(secret, p.second)) : "") + "}";
    }

    public static KeyPair newKey() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"), RNG);
            return g.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public static byte[] random(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    public static Made create(Create c, String rpId, String origin, byte[] clientDataHash, long now) throws Refused {
        return create(c, rpId, origin, clientDataHash, now, newKey(), random(32), random(32));
    }

    /** With the key, credential id and PRF secret given (the tests' known values). */
    public static Made create(Create c, String rpId, String origin, byte[] clientDataHash, long now, KeyPair kp, byte[] credId, byte[] prfSecret) throws Refused {
        if (!c.algs.contains(ES256)) throw new Refused("NotSupportedError", "the site does not accept ES256");
        ECPublicKey pub = (ECPublicKey) kp.getPublic();
        byte[] cose = coseKey(fixed32(pub.getW().getAffineX()), fixed32(pub.getW().getAffineY()));
        byte[] ad = authData(rpId, BASE_FLAGS | AT, credId, cose);
        byte[] cdj = clientDataJson("webauthn.create", c.challenge, origin);
        String id = b64u(credId);
        String secret = b64u(prfSecret);
        StringBuilder ext = new StringBuilder("{");
        if (c.credProps) ext.append("\"credProps\":{\"rk\":true}");
        if (c.prfAsked) {
            if (ext.length() > 1) ext.append(',');
            ext.append("\"prf\":{\"enabled\":true").append(c.prf != null ? ",\"results\":" + prfJson(secret, c.prf) : "").append('}');
        }
        ext.append('}');
        Made m = new Made();
        m.credentialId = id;
        m.storedJson = "{\"credentialId\":" + Json.str(id) + ",\"rpId\":" + Json.str(rpId) + ",\"userHandle\":" + Json.str(c.userId)
            + ",\"userName\":" + Json.str(c.userName) + ",\"userDisplayName\":" + Json.str(c.userDisplayName)
            + ",\"privateKey\":" + Json.str(b64u(kp.getPrivate().getEncoded())) + ",\"alg\":-7,\"created_at\":" + now
            + ",\"prfSecret\":" + Json.str(secret) + "}";
        m.responseJson = "{\"id\":" + Json.str(id) + ",\"rawId\":" + Json.str(id) + ",\"type\":\"public-key\",\"response\":{"
            + "\"clientDataJSON\":" + Json.str(b64u(cdj)) + ",\"attestationObject\":" + Json.str(b64u(attestationObject(ad)))
            + ",\"authenticatorData\":" + Json.str(b64u(ad)) + ",\"publicKey\":" + Json.str(b64u(pub.getEncoded()))
            + ",\"publicKeyAlgorithm\":-7,\"transports\":[\"internal\",\"hybrid\"]},\"authenticatorAttachment\":\"platform\""
            + ",\"clientExtensionResults\":" + ext + "}";
        return m;
    }

    /**
     * Signs a sign-in with a stored passkey. Refuses a passkey of another rpId or one the site did not list.
     * clientDataHash: the browser's own hash (signed as given), or null to hash the clientDataJSON built here.
     */
    public static String assertion(Stored p, Get g, String rpId, String origin, byte[] clientDataHash) throws Refused {
        if (p.rpId == null || !p.rpId.equals(rpId)) throw new Refused("NotAllowedError", "this passkey belongs to another site");
        if (!g.allow.isEmpty() && !g.allow.contains(p.credentialId)) throw new Refused("NotAllowedError", "the site did not ask for this passkey");
        byte[] ad = authData(rpId, BASE_FLAGS, null, null);
        byte[] cdj = clientDataJson("webauthn.get", g.challenge, origin);
        byte[] sig;
        try {
            PrivateKey k = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(unb64u(p.privateKey)));
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initSign(k);
            s.update(ad);
            s.update(clientDataHash != null ? clientDataHash : sha256(cdj));
            sig = s.sign(); // ASN.1 DER already, as WebAuthn wants
        } catch (Exception e) {
            throw new Refused("NotAllowedError", "this passkey's key cannot sign");
        }
        Prf want = g.prfBy.containsKey(p.credentialId) ? g.prfBy.get(p.credentialId) : g.prf;
        // an older passkey without a PRF secret answers no PRF (the vault page gives it one when it is next saved)
        String ext = want != null && p.prfSecret != null ? "{\"prf\":{\"results\":" + prfJson(p.prfSecret, want) + "}}" : "{}";
        return "{\"id\":" + Json.str(p.credentialId) + ",\"rawId\":" + Json.str(p.credentialId) + ",\"type\":\"public-key\",\"response\":{"
            + "\"clientDataJSON\":" + Json.str(b64u(cdj)) + ",\"authenticatorData\":" + Json.str(b64u(ad))
            + ",\"signature\":" + Json.str(b64u(sig)) + ",\"userHandle\":" + Json.str(p.userHandle == null ? "" : p.userHandle)
            + "},\"authenticatorAttachment\":\"platform\",\"clientExtensionResults\":" + ext + "}";
    }
}
