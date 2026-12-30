import com.caplogue.capsecurity.PushCryptoAccess;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import javax.crypto.KeyAgreement;

/**
 * #3646: the app opens what the server encrypts (PushCrypto.open against apps/server/src/webpush.ts encrypt).
 *   java PushTest --keys <dir>          makes a receiver (a software P-256 key in place of the Keystore's) and prints {p256dh, auth}
 *   java PushTest --open <dir> <b64u>   prints the plaintext of a body the server encrypted to it
 */
public class PushTest {
    public static void main(String[] a) throws Exception {
        Path dir = Path.of(a[1]);
        if (a[0].equals("--keys")) {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair kp = g.generateKeyPair();
            byte[] auth = new byte[16];
            new java.security.SecureRandom().nextBytes(auth);
            Files.write(dir.resolve("priv"), kp.getPrivate().getEncoded());
            Files.write(dir.resolve("pub"), kp.getPublic().getEncoded());
            Files.write(dir.resolve("auth"), auth);
            System.out.println("{\"p256dh\":\"" + PushCryptoAccess.b64u(PushCryptoAccess.raw((ECPublicKey) kp.getPublic())) + "\",\"auth\":\"" + PushCryptoAccess.b64u(auth) + "\"}");
            return;
        }
        KeyFactory kf = KeyFactory.getInstance("EC");
        var priv = kf.generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(dir.resolve("priv"))));
        var pub = (ECPublicKey) kf.generatePublic(new X509EncodedKeySpec(Files.readAllBytes(dir.resolve("pub"))));
        byte[] auth = Files.readAllBytes(dir.resolve("auth"));
        String text = PushCryptoAccess.open(Base64.getUrlDecoder().decode(a[2]), pub, auth, as -> {
            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(priv);
            ka.doPhase(as, true);
            return ka.generateSecret();
        });
        System.out.write(text.getBytes(StandardCharsets.UTF_8));
        System.out.flush();
    }
}
