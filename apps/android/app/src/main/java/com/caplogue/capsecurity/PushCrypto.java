package com.caplogue.capsecurity;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * #3646: RFC 8291 (Web Push encryption) + RFC 8188 (aes128gcm, one record), the receiving side, as a browser does
 * it: the server encrypts with apps/server/src/webpush.ts encrypt (fcm.ts sends it through FCM). Plain Java, so
 * test/PushTest.java runs it with the JDK against the server's own encryption (test/bundle-test.mjs).
 */
final class PushCrypto {
    private PushCrypto() {}

    interface Ecdh {
        byte[] agree(PublicKey asPub) throws Exception;
    }

    static String b64u(byte[] b) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    static byte[] unb64u(String s) {
        return Base64.getUrlDecoder().decode(s);
    }

    /** The 65-byte uncompressed point the server takes as p256dh. */
    static byte[] raw(ECPublicKey k) {
        byte[] out = new byte[65];
        out[0] = 4;
        put32(k.getW().getAffineX(), out, 1);
        put32(k.getW().getAffineY(), out, 33);
        return out;
    }

    private static void put32(BigInteger v, byte[] out, int at) {
        byte[] b = v.toByteArray();
        int n = Math.min(b.length, 32);
        System.arraycopy(b, b.length - n, out, at + 32 - n, n);
    }

    private static byte[] hmac(byte[] key, byte[]... parts) throws Exception {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(key, "HmacSHA256"));
        for (byte[] p : parts) m.update(p);
        return m.doFinal();
    }

    /** body = salt(16) rs(4) idlen(1)=65 as_public(65) ciphertext; ecdh = the receiver's private half. */
    static String open(byte[] body, ECPublicKey uaPub, byte[] auth, Ecdh ecdh) throws Exception {
        if (body.length < 21 + 65 + 17) throw new IllegalArgumentException("short");
        ByteBuffer bb = ByteBuffer.wrap(body);
        byte[] salt = new byte[16];
        bb.get(salt);
        bb.getInt(); // rs: one record
        int idlen = bb.get() & 0xff;
        if (idlen != 65) throw new IllegalArgumentException("keyid");
        byte[] asRaw = new byte[65];
        bb.get(asRaw);
        byte[] ct = new byte[bb.remaining()];
        bb.get(ct);
        if (asRaw[0] != 4) throw new IllegalArgumentException("point");
        PublicKey asPub = KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(new BigInteger(1, Arrays.copyOfRange(asRaw, 1, 33)), new BigInteger(1, Arrays.copyOfRange(asRaw, 33, 65))), uaPub.getParams()));
        byte[] secret = ecdh.agree(asPub);
        byte[] ikm = hmac(hmac(auth, secret), "WebPush: info\0".getBytes(StandardCharsets.US_ASCII), raw(uaPub), asRaw, new byte[] {1});
        byte[] prk = hmac(salt, ikm);
        byte[] cek = Arrays.copyOf(hmac(prk, "Content-Encoding: aes128gcm\0".getBytes(StandardCharsets.US_ASCII), new byte[] {1}), 16);
        byte[] nonce = Arrays.copyOf(hmac(prk, "Content-Encoding: nonce\0".getBytes(StandardCharsets.US_ASCII), new byte[] {1}), 12);
        Cipher g = Cipher.getInstance("AES/GCM/NoPadding");
        g.init(Cipher.DECRYPT_MODE, new SecretKeySpec(cek, "AES"), new GCMParameterSpec(128, nonce));
        byte[] pt = g.doFinal(ct);
        int end = pt.length - 1;
        while (end >= 0 && pt[end] == 0) end--;
        if (end < 0 || pt[end] != 2) throw new IllegalArgumentException("padding");
        return new String(pt, 0, end, StandardCharsets.UTF_8);
    }
}
