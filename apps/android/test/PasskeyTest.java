import com.caplogue.capsecurity.Caller;
import com.caplogue.capsecurity.Json;
import com.caplogue.capsecurity.Passkey;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.HexFormat;

/**
 * #1660: checks Passkey.java, Caller.java and Json.java on the computer (no phone).
 *
 * The byte formats against fixed values the vault's own authenticator gives (packages/core src/passkey.ts;
 * test/passkey-fixture.mjs prints them again), who may ask for which site's passkeys (a browser's origin, an
 * app's Digital Asset Links), and the request JSON as Chrome sends it.
 *
 * Modes for bundle-test.mjs, which checks the results with the core and the server's own verifier:
 *   --make &lt;rpId&gt; &lt;origin&gt; &lt;challenge&gt;                  a made passkey: {stored, response}
 *   --sign &lt;rpId&gt; &lt;origin&gt; &lt;challenge&gt; &lt;storedJson&gt;    a sign-in with that stored passkey (e.g. one the core made)
 */
public class PasskeyTest {
    static int fails = 0;

    static void ok(boolean c, String what) {
        System.out.println((c ? "ok   " : "FAIL ") + what);
        if (!c) fails++;
    }

    static String hex(byte[] b) {
        return HexFormat.of().formatHex(b);
    }

    static void refused(String what, Runnable0 r, String name) {
        try {
            r.run();
            ok(false, what + " (was allowed)");
        } catch (Passkey.Refused e) {
            ok(name == null || name.equals(e.name), what + " → " + e.name + ": " + e.getMessage());
        } catch (Exception e) {
            ok(false, what + " threw " + e);
        }
    }

    interface Runnable0 {
        void run() throws Exception;
    }

    static String createJson(String rp, String challenge) {
        return "{\"rp\":{\"id\":\"" + rp + "\",\"name\":\"Example\"},\"user\":{\"id\":\"dXNlci0x\",\"name\":\"alice@example.com\",\"displayName\":\"Alice\"},"
            + "\"challenge\":\"" + challenge + "\",\"pubKeyCredParams\":[{\"type\":\"public-key\",\"alg\":-8},{\"type\":\"public-key\",\"alg\":-7}],"
            + "\"timeout\":60000,\"excludeCredentials\":[],\"authenticatorSelection\":{\"residentKey\":\"required\",\"userVerification\":\"preferred\"},"
            + "\"attestation\":\"none\",\"extensions\":{\"credProps\":true,\"prf\":{\"eval\":{\"first\":\"AQID\"}}}}";
    }

    public static void main(String[] a) throws Exception {
        if (a.length > 0 && a[0].equals("--make")) {
            Passkey.Create c = Passkey.readCreate(createJson(a[1], a[3]));
            Passkey.Made m = Passkey.create(c, a[1], a[2], null, 1765500000000L);
            System.out.println("{\"stored\":" + m.storedJson + ",\"response\":" + m.responseJson + "}");
            return;
        }
        if (a.length > 0 && a[0].equals("--sign")) {
            Passkey.Get g = Passkey.readGet("{\"challenge\":\"" + a[3] + "\",\"rpId\":\"" + a[1] + "\",\"extensions\":{\"prf\":{\"eval\":{\"first\":\"AQID\"}}}}");
            var s = Json.object(a[4]);
            Passkey.Stored p = new Passkey.Stored();
            p.credentialId = Json.s(s, "credentialId");
            p.rpId = Json.s(s, "rpId");
            p.userHandle = Json.s(s, "userHandle");
            p.privateKey = Json.s(s, "privateKey");
            p.prfSecret = Json.s(s, "prfSecret");
            System.out.println(Passkey.assertion(p, g, a[1], a[2], null));
            return;
        }

        // ---------- JSON.stringify's strings ----------
        ok(Json.str("a\"b\\c\n\t\u0001é😀").equals("\"a\\\"b\\\\c\\n\\t\\u0001é😀\""), "Json.str writes what JSON.stringify writes (quotes, escapes, \\u0001, non-ASCII as is)");
        ok(Json.str("\ud800x").equals("\"\\ud800x\""), "Json.str: a lone surrogate as \\ud800 (well-formed JSON.stringify)");
        var parsed = Json.object("{\"a\":[1,true,null,\"x\\u00e9\"],\"b\":{\"c\":\"d\"}}");
        ok(Json.a(parsed, "a").size() == 4 && "xé".equals(Json.a(parsed, "a").get(3)) && "d".equals(Json.s(Json.o(parsed, "b"), "c")), "Json.parse reads objects, arrays, escapes");
        boolean bad = false;
        try {
            Json.parse("{\"a\":1} x");
        } catch (Json.Bad e) {
            bad = true;
        }
        ok(bad, "Json.parse refuses text after the JSON");

        // ---------- fixed values from packages/core passkey.ts (test/passkey-fixture.mjs) ----------
        byte[] cdj = Passkey.clientDataJson("webauthn.get", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "https://webauthn.io");
        ok(new String(cdj, StandardCharsets.UTF_8).equals("{\"type\":\"webauthn.get\",\"challenge\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\",\"origin\":\"https://webauthn.io\",\"crossOrigin\":false}"),
            "clientDataJSON: the core's bytes (type, challenge, origin, crossOrigin)");
        byte[] x = new byte[32], y = new byte[32];
        for (int i = 0; i < 32; i++) {
            x[i] = (byte) i;
            y[i] = (byte) (0xff - i);
        }
        byte[] cose = Passkey.coseKey(x, y);
        ok(hex(cose).equals("a5010203262001215820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f225820fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0"),
            "COSE key: the core's cborEncode bytes (1:2, 3:-7, -1:1, -2:x, -3:y)");
        byte[] credId = new byte[32];
        for (int i = 0; i < 32; i++) credId[i] = (byte) (0xa0 + i % 16);
        byte[] ad = Passkey.authData("webauthn.io", 0x1d | 0x40, credId, cose);
        ok(hex(ad).equals(FIXTURE_AUTHDATA), "authenticator data at creation: the core's bytes (rpIdHash, flags 0x5d, counter 0, AAGUID 0, credential id, COSE key)");
        ok(hex(Passkey.authData("webauthn.io", 0x1d, null, null)).equals(FIXTURE_AUTHDATA.substring(0, 64) + "1d00000000"), "authenticator data at sign-in: rpIdHash, flags 0x1d (UP UV BE BS), counter 0");
        ok(hex(Passkey.attestationObject(ad)).equals(FIXTURE_ATT), "attestationObject: the core's {fmt: none, attStmt: {}, authData}");
        ok(Passkey.prfEval("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "AQID").equals(FIXTURE_PRF), "PRF: the core's prfEval (HMAC over SHA-256(\"WebAuthn PRF\" ∥ 0 ∥ salt))");

        // ---------- the requests as Chrome / Credential Manager send them ----------
        Passkey.Create c = Passkey.readCreate(createJson("webauthn.io", "AAEC"));
        ok(c.rpId.equals("webauthn.io") && c.userId.equals("dXNlci0x") && c.algs.contains(-7) && c.credProps && c.prf != null && c.prf.first.equals("AQID"), "a creation request is read (rp, user, algorithms, credProps, prf)");
        Passkey.Get g = Passkey.readGet("{\"challenge\":\"AAEC\",\"rpId\":\"webauthn.io\",\"allowCredentials\":[{\"type\":\"public-key\",\"id\":\"abc\"}],\"userVerification\":\"preferred\"}");
        ok(g.rpId.equals("webauthn.io") && g.allow.size() == 1 && g.allow.get(0).equals("abc"), "a sign-in request is read (rpId, allowCredentials)");
        Passkey.Create noEs = Passkey.readCreate(createJson("webauthn.io", "AAEC").replace("\"alg\":-7", "\"alg\":-257"));
        refused("a site that does not take ES256", () -> Passkey.create(noEs, "webauthn.io", "https://webauthn.io", null, 0), "NotSupportedError");

        // made and used here: the signature checks with the public key, and a passkey of another site is refused
        KeyPair kp = Passkey.newKey();
        Passkey.Made m = Passkey.create(c, "webauthn.io", "https://webauthn.io", null, 1, kp, credId, new byte[32]);
        var stored = Json.object(m.storedJson);
        ok("webauthn.io".equals(Json.s(stored, "rpId")) && Passkey.b64u(credId).equals(Json.s(stored, "credentialId")) && stored.get("alg").equals(-7.0), "the stored passkey has passkey.ts's StoredPasskey fields");
        ok(m.responseJson.contains("\"credProps\":{\"rk\":true}") && m.responseJson.contains("\"prf\":{\"enabled\":true,\"results\":{\"first\":"), "the creation answers credProps and PRF");
        Passkey.Stored p = new Passkey.Stored();
        p.credentialId = Json.s(stored, "credentialId");
        p.rpId = "webauthn.io";
        p.userHandle = "dXNlci0x";
        p.privateKey = Json.s(stored, "privateKey");
        Passkey.Get g2 = Passkey.readGet("{\"challenge\":\"AAEC\",\"rpId\":\"webauthn.io\"}");
        var as = Json.object(Passkey.assertion(p, g2, "webauthn.io", "https://webauthn.io", null));
        var r = Json.o(as, "response");
        java.security.Signature v = java.security.Signature.getInstance("SHA256withECDSA");
        v.initVerify(kp.getPublic());
        v.update(Passkey.unb64u(Json.s(r, "authenticatorData")));
        v.update(java.security.MessageDigest.getInstance("SHA-256").digest(Passkey.unb64u(Json.s(r, "clientDataJSON"))));
        ok(v.verify(Passkey.unb64u(Json.s(r, "signature"))), "the sign-in's signature checks with the passkey's public key (authData ∥ SHA-256(clientDataJSON))");
        byte[] hash = new byte[32];
        java.util.Arrays.fill(hash, (byte) 7);
        var as2 = Json.o(Json.object(Passkey.assertion(p, g2, "webauthn.io", "https://webauthn.io", hash)), "response");
        v.initVerify(kp.getPublic());
        v.update(Passkey.unb64u(Json.s(as2, "authenticatorData")));
        v.update(hash);
        ok(v.verify(Passkey.unb64u(Json.s(as2, "signature"))), "a browser's own clientDataHash is what is signed");
        refused("a passkey of another site", () -> Passkey.assertion(p, g2, "evil.example", "https://evil.example", null), "NotAllowedError");
        Passkey.Get only = Passkey.readGet("{\"challenge\":\"AAEC\",\"rpId\":\"webauthn.io\",\"allowCredentials\":[{\"type\":\"public-key\",\"id\":\"other\"}]}");
        refused("a passkey the site did not list", () -> Passkey.assertion(p, only, "webauthn.io", "https://webauthn.io", null), "NotAllowedError");

        // ---------- who may ask for which site ----------
        Caller.Ok w = Caller.web("https://login.example.com", "example.com");
        ok(w.rpId.equals("example.com") && w.origin.equals("https://login.example.com") && !w.app, "a browser's page may use its own host or a parent domain");
        ok(Caller.web("https://webauthn.io", null).rpId.equals("webauthn.io"), "no rpId = the page's host");
        refused("a browser's page asking for another site", () -> Caller.web("https://evil.example", "webauthn.io"), "SecurityError");
        refused("a look-alike suffix (notexample.com for example.com)", () -> Caller.web("https://notexample.com", "example.com"), "SecurityError");
        refused("a plain http page", () -> Caller.web("http://example.com", null), "SecurityError");
        refused("an IP address", () -> Caller.web("https://192.168.0.1", null), "SecurityError");
        ok(Caller.web("http://localhost:8080", null).rpId.equals("localhost"), "http://localhost is allowed for development");

        byte[] cert = "a signing certificate".getBytes(StandardCharsets.UTF_8);
        byte[] other = "another certificate".getBytes(StandardCharsets.UTF_8);
        String fp = Caller.fingerprint(cert);
        String links = "[{\"relation\":[\"delegate_permission/common.handle_all_urls\",\"delegate_permission/common.get_login_creds\"],"
            + "\"target\":{\"namespace\":\"android_app\",\"package_name\":\"com.example.app\",\"sha256_cert_fingerprints\":[\"" + fp.toLowerCase() + "\"]}},"
            + "{\"relation\":[\"delegate_permission/common.get_login_creds\"],\"target\":{\"namespace\":\"web\",\"site\":\"https://example.com\"}}]";
        Caller.Ok ap = Caller.app("com.example.app", cert, "example.com", links, "com.caplogue.capsecurity");
        ok(ap.app && ap.rpId.equals("example.com") && ap.origin.equals("android:apk-key-hash:" + Passkey.b64u(Passkey.sha256(cert))), "an app linked by the site's assetlinks.json gets the site, origin android:apk-key-hash:<SHA-256>");
        refused("an app the site does not list (another package)", () -> Caller.app("com.evil.app", cert, "example.com", links, "com.caplogue.capsecurity"), "SecurityError");
        refused("the right package signed with another key", () -> Caller.app("com.example.app", other, "example.com", links, "com.caplogue.capsecurity"), "SecurityError");
        refused("a site whose assetlinks.json could not be read", () -> Caller.app("com.example.app", cert, "example.com", null, "com.caplogue.capsecurity"), "SecurityError");
        refused("a link only for opening URLs (handle_all_urls, not get_login_creds)",
            () -> Caller.app("com.example.app", cert, "example.com", links.replace(",\"delegate_permission/common.get_login_creds\"]", "]").replaceFirst("\\{\"relation\":\\[\"delegate_permission/common.get_login_creds\"\\],\"target\":\\{\"namespace\":\"web\"[^}]*\\}\\}", "{}"), "com.caplogue.capsecurity"),
            "SecurityError");
        refused("an app that names no site", () -> Caller.app("com.example.app", cert, null, links, "com.caplogue.capsecurity"), "SecurityError");
        refused("CAP SECURITY asking itself", () -> Caller.app("com.caplogue.capsecurity", cert, "example.com", links, "com.caplogue.capsecurity"), "NotAllowedError");
        ok(!Caller.dalAllows("not json", "com.example.app", cert), "a broken assetlinks.json allows nothing");

        if (fails > 0) {
            System.out.println(fails + " check(s) failed");
            System.exit(1);
        }
    }

    // from test/passkey-fixture.mjs (packages/core passkey.ts's own encoders)
    static final String FIXTURE_AUTHDATA = "74a6ea9213c99c2f74b22492b320cf40262a94c1a950a0397f29250b60841ef05d00000000000000000000000000000000000000000020a0a1a2a3a4a5a6a7a8a9aaabacadaeafa0a1a2a3a4a5a6a7a8a9aaabacadaeafa5010203262001215820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f225820fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0";
    static final String FIXTURE_ATT = "a363666d74646e6f6e656761747453746d74a068617574684461746158a474a6ea9213c99c2f74b22492b320cf40262a94c1a950a0397f29250b60841ef05d00000000000000000000000000000000000000000020a0a1a2a3a4a5a6a7a8a9aaabacadaeafa0a1a2a3a4a5a6a7a8a9aaabacadaeafa5010203262001215820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f225820fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0";
    static final String FIXTURE_PRF = "M0hxAjG8W7FkzO74sCyWoiK99Faa-faMKQ2sdWxrseQ";
}
