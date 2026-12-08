import java.security.KeyPairGenerator;
import java.security.spec.RSAKeyGenParameterSpec;
import javax.crypto.Cipher;

public class LegacyCrypto {
    private static final String TRANSFORMATION = "DESede/CBC/PKCS5Padding";
    private static final int RSA_BITS = 1024;

    Cipher cipher() throws Exception {
        return Cipher.getInstance(
            TRANSFORMATION);
    }

    KeyPairGenerator generator() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(new RSAKeyGenParameterSpec(RSA_BITS, RSAKeyGenParameterSpec.F4));
        return kpg;
    }

    String banner() {
        return "Migrated away from Cipher.getInstance(\"RC4\")";
    }
}
