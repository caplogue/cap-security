package com.caplogue.capsecurity;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;

/**
 * #1659: a stand-in for a YubiKey, for the debug build started by the test only (test/android.mjs passes
 * cap.test.fakekey; MainActivity never makes one otherwise). Plain Java so test/CtapTest.java can run it too.
 *
 * It behaves like a CTAP2 key with hmac-secret: one P-256 credential made on "create", ES256 assertions
 * over authData || SHA-256(clientDataJSON) with the user present and verified, and the PRF output as the key
 * computes it, HMAC-SHA256(credRandom, salt) on the salt the app derived (Ctap.prfSalt). Kept in memory:
 * the app restarting forgets it, like pulling a key whose credential was never registered.
 */
public final class FakeKey {
    private final SecureRandom random = new SecureRandom();
    private KeyPair pair;
    private byte[] id;
    private byte[] credRandom;
    private byte[] userHandle;
    private int count;
    private byte[] attestation;

    public byte[] id() {
        return id;
    }

    /** The authenticator side of makeCredential: returns the attestation object ("none"). */
    public byte[] create(String rpId, byte[] userId) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"), random);
        pair = g.generateKeyPair();
        id = new byte[32];
        random.nextBytes(id);
        credRandom = new byte[32];
        random.nextBytes(credRandom);
        userHandle = userId;
        ByteArrayOutputStream ad = new ByteArrayOutputStream();
        ad.write(Ctap.sha256(rpId.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        ad.write(0x45); // UP | UV | AT
        ad.write(new byte[] {0, 0, 0, 0});
        ad.write(new byte[16]); // AAGUID: none
        ad.write(id.length >> 8);
        ad.write(id.length);
        ad.write(id);
        ad.write(coseKey((ECPublicKey) pair.getPublic()));
        attestation = new Ctap.Cbor().map(3)
            .text("fmt").text("none")
            .text("attStmt").map(0)
            .text("authData").bytes(ad.toByteArray())
            .done();
        return attestation;
    }

    /** The attestation object of the last create. */
    public byte[] lastAttestation() {
        return attestation;
    }

    /** For CtapTest: the id after a create (the argument only orders the calls). */
    public byte[] idAfter(byte[] attestationObject) {
        return id;
    }

    public java.security.PublicKey publicKey() {
        return pair.getPublic();
    }

    /** For CtapTest only: what the key keeps inside to compute hmac-secret. */
    public byte[] credRandomForTest() {
        return credRandom.clone();
    }

    /** One assertion with the user verified (the PIN). */
    public Assertion get(String rpId, byte[] clientDataJson, java.util.List<byte[]> allow, byte[] salt) throws Exception {
        return get(rpId, clientDataJson, allow, salt, true);
    }

    /** One assertion. Throws when this key does not hold any of the allowed credentials (like a real key). */
    public Assertion get(String rpId, byte[] clientDataJson, java.util.List<byte[]> allow, byte[] salt, boolean verified) throws Exception {
        if (pair == null) throw new IllegalStateException("no credentials");
        boolean known = allow.isEmpty();
        for (byte[] a : allow) known |= java.util.Arrays.equals(a, id);
        if (!known) throw new IllegalStateException("no credentials");
        ByteArrayOutputStream ad = new ByteArrayOutputStream();
        ad.write(Ctap.sha256(rpId.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        ad.write(verified ? 0x05 : 0x01); // UP | UV, or UP alone (#3262: a touch without the PIN)
        count++;
        ad.write(new byte[] {(byte) (count >> 24), (byte) (count >> 16), (byte) (count >> 8), (byte) count});
        byte[] authData = ad.toByteArray();
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(pair.getPrivate());
        s.update(authData);
        s.update(Ctap.sha256(clientDataJson));
        Assertion a = new Assertion();
        a.id = id;
        a.authData = authData;
        a.signature = s.sign();
        a.userHandle = userHandle;
        a.prf = salt == null ? null : Ctap.hmac(credRandom, salt);
        return a;
    }

    public static final class Assertion {
        public byte[] id;
        public byte[] authData;
        public byte[] signature;
        public byte[] userHandle;
        public byte[] prf;
    }

    private static byte[] coseKey(ECPublicKey k) {
        return new Ctap.Cbor().map(5)
            .integer(1).integer(2) // kty: EC2
            .integer(3).integer(-7) // alg: ES256
            .integer(-1).integer(1) // crv: P-256
            .integer(-2).bytes(fixed(k.getW().getAffineX()))
            .integer(-3).bytes(fixed(k.getW().getAffineY()))
            .done();
    }

    private static byte[] fixed(BigInteger v) {
        byte[] b = v.toByteArray();
        byte[] out = new byte[32];
        int n = Math.min(32, b.length);
        System.arraycopy(b, b.length - n, out, 32 - n, n);
        return out;
    }
}
