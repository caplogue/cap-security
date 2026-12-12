import com.caplogue.capsecurity.Ctap;
import com.caplogue.capsecurity.FakeKey;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.Map;

/**
 * #1659: checks Ctap.java and FakeKey.java on the computer (no phone, no YubiKey).
 *
 * The PRF salt and the authenticator's output against the WebAuthn Level 3 spec's own test vectors
 * (§16.17.1 "Pseudo-random function extension (prf)", seed = "WebAuthn PRF test vectors"): a key registered
 * in a browser on a computer gives the app the same PRF output, so it opens the same vault.
 * The clientDataJSON against what Chromium 158 itself made for the same challenges at https://vault.example.com
 * (a virtual authenticator over DevTools; test/clientdata-fixture.mjs prints them again).
 *
 * With "--dump" it prints one registration and one assertion of the fake key as JSON instead, which
 * bundle-test.mjs checks with the server's own verifier (@simplewebauthn/server).
 */
public class CtapTest {
    static int fails = 0;

    static void ok(boolean c, String what) {
        System.out.println((c ? "ok   " : "FAIL ") + what);
        if (!c) fails++;
    }

    static byte[] hex(String h) {
        return HexFormat.of().parseHex(h);
    }

    static byte[] seed(int last) {
        byte[] s = "WebAuthn PRF test vectors".getBytes(StandardCharsets.UTF_8);
        byte[] out = java.util.Arrays.copyOf(s, s.length + 1);
        out[s.length] = (byte) last;
        return out;
    }

    public static void main(String[] a) throws Exception {
        if (a.length > 0 && a[0].equals("--dump")) {
            System.out.println(dump(a[1], a[2], a[3]));
            return;
        }
        // §16.17.1.2: prf_eval_first = seed || 0x02, prf_eval_second = seed || 0x03
        ok(java.util.Arrays.equals(seed(2), hex("576562417574686e20505246207465737420766563746f727302")), "the spec's prf_eval_first");
        ok(java.util.Arrays.equals(Ctap.prfSalt(seed(2)), hex("527413ebb48293772df30f031c5ac4650c7de14bf9498671ae163447b6a772b3")), "salt1 = SHA-256(\"WebAuthn PRF\" || 0x00 || first), as the spec's vector");
        ok(java.util.Arrays.equals(Ctap.prfSalt(seed(3)), hex("d68ac03329a10ee5e0ec834492bb9a96a0e547baf563bf78ccbe8789b22e776b")), "salt2 from second, as the spec's vector");
        ok(!java.util.Arrays.equals(Ctap.prfSalt(seed(2)), Ctap.sha256(seed(2))), "the salt is not the plain hash of the input");
        // authenticator_cred_random = SHA-256(seed || 0x06); output1 / output2 = what the browser returns as results.first / second
        byte[] credRandom = Ctap.sha256(seed(6));
        ok(java.util.Arrays.equals(credRandom, hex("437e065e723a98b2f08f39d8baf7c53ecb3c363c5e5104bdaaf5d5ca2e028154")), "the spec's cred_random");
        ok(java.util.Arrays.equals(Ctap.hmac(credRandom, Ctap.prfSalt(seed(2))), hex("3c33e07d202c3b029cc21f1722767021bf27d595933b3d2b6a1b9d5dddc77fae")), "the key's output for salt1 = the browser's prf results.first");
        ok(java.util.Arrays.equals(Ctap.hmac(credRandom, Ctap.prfSalt(seed(3))), hex("a62a8773b19cda90d7ed4ef72a80a804320dbd3997e2f663805ad1fd3293d50b")), "the key's output for salt2 = results.second");
        // §16.17.1.1: evalByCredential is keyed by the credential id in base64url
        byte[] credId = Ctap.sha256(seed(0));
        ok(Ctap.b64(credId).equals("e02eZ9lPp0UdkF4vGRO4-NxlhWBkL1FCmsmb1tTfRyE"), "credential ids are base64url without padding (the spec's id)");
        Map<String, String> salts = Map.of("e02eZ9lPp0UdkF4vGRO4-NxlhWBkL1FCmsmb1tTfRyE", Ctap.b64(new byte[] {9, 10, 11, 12}), "AAAA", "AQID");
        ok(java.util.Arrays.equals(Ctap.saltFor(salts, credId), new byte[] {9, 10, 11, 12}), "the salt of the credential the key answered with");
        ok(Ctap.saltFor(salts, new byte[] {1, 2, 3}) == null, "no salt for a credential the server did not name");

        // Chromium 158, navigator.credentials.get / create at https://vault.example.com (test/clientdata-fixture.mjs)
        String chromeGet = "{\"type\":\"webauthn.get\",\"challenge\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\",\"origin\":\"https://vault.example.com\",\"crossOrigin\":false}";
        String chromeCreate = "{\"type\":\"webauthn.create\",\"challenge\":\"q83vEjRWeJA_q83vEjRWeA\",\"origin\":\"https://vault.example.com\",\"crossOrigin\":false}";
        ok(new String(Ctap.clientDataJson("webauthn.get", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "https://vault.example.com"), StandardCharsets.UTF_8).equals(chromeGet), "clientDataJSON for get is byte for byte Chromium's");
        ok(new String(Ctap.clientDataJson("webauthn.create", "q83vEjRWeJA_q83vEjRWeA", "https://vault.example.com"), StandardCharsets.UTF_8).equals(chromeCreate), "clientDataJSON for create is byte for byte Chromium's");
        ok(throwsOn(() -> Ctap.clientDataJson("webauthn.get", "abc\",\"origin\":\"https://evil.test", "https://vault.example.com")), "a challenge that is not base64url is refused (no JSON injection)");
        ok(throwsOn(() -> Ctap.clientDataJson("webauthn.get", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "https://vault.example.com/\"x")), "an origin with a quote is refused");
        ok(throwsOn(() -> Ctap.clientDataJson("payment.get", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "https://vault.example.com")), "only webauthn.get / webauthn.create");

        // the fake key used by the Android e2e: signs what it should, and its PRF follows the same rule
        ok(fakeKeyWorks(), "the fake key's assertion verifies with its public key and gives HMAC(credRandom, salt)");
        if (fails > 0) {
            System.out.println(fails + " failed");
            System.exit(1);
        }
    }

    interface Thrower {
        void run() throws Exception;
    }

    static boolean throwsOn(Thrower t) {
        try {
            t.run();
            return false;
        } catch (IllegalArgumentException e) {
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /** One registration and one assertion of the fake key for rpId / origin / challenge (base64url), as the page sends them. */
    static String dump(String rpId, String origin, String challenge) throws Exception {
        FakeKey k = new FakeKey();
        byte[] cdCreate = Ctap.clientDataJson("webauthn.create", challenge, origin);
        String reg = Ctap.attestationJson(k.idAfter(k.create(rpId, new byte[] {7, 7, 7})), cdCreate, k.lastAttestation(), "usb");
        byte[] cdGet = Ctap.clientDataJson("webauthn.get", challenge, origin);
        FakeKey.Assertion a = k.get(rpId, cdGet, java.util.List.of(k.id()), Ctap.prfSalt(new byte[] {1, 2, 3}));
        String auth = Ctap.assertionJson(a.id, cdGet, a.authData, a.signature, a.userHandle);
        return "{\"registration\":" + reg + ",\"assertion\":" + auth + "}";
    }

    static boolean fakeKeyWorks() throws Exception {
        FakeKey k = new FakeKey();
        k.create("vault.example.com", new byte[] {1});
        byte[] cd = Ctap.clientDataJson("webauthn.get", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "https://vault.example.com");
        byte[] salt = Ctap.prfSalt(new byte[] {9});
        FakeKey.Assertion a = k.get("vault.example.com", cd, java.util.List.of(k.id()), salt);
        java.security.Signature v = java.security.Signature.getInstance("SHA256withECDSA");
        v.initVerify(k.publicKey());
        v.update(a.authData);
        v.update(Ctap.sha256(cd));
        boolean signed = v.verify(a.signature);
        boolean flags = (a.authData[32] & 0x05) == 0x05;
        boolean prf = java.util.Arrays.equals(a.prf, Ctap.hmac(k.credRandomForTest(), salt));
        boolean refuses = false;
        try {
            k.get("vault.example.com", cd, java.util.List.of(new byte[] {1, 2}), salt);
        } catch (IllegalStateException e) {
            refuses = true;
        }
        return signed && flags && prf && refuses;
    }
}
