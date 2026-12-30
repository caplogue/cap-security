package com.caplogue.capsecurity;

import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;

/** test/PushTest.java reaches the package-private PushCrypto through this. */
public final class PushCryptoAccess {
    public interface Ecdh {
        byte[] agree(PublicKey asPub) throws Exception;
    }

    public static String b64u(byte[] b) {
        return PushCrypto.b64u(b);
    }

    public static byte[] raw(ECPublicKey k) {
        return PushCrypto.raw(k);
    }

    public static String open(byte[] body, ECPublicKey ua, byte[] auth, Ecdh e) throws Exception {
        return PushCrypto.open(body, ua, auth, e::agree);
    }
}
