package bank.keys;

import java.security.KeyPairGenerator;
import java.security.spec.RSAKeyGenParameterSpec;

class KeyFactory {
    static final int LEGACY_BITS = 1024;

    static KeyPairGenerator generator(int bits) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(new RSAKeyGenParameterSpec(bits, RSAKeyGenParameterSpec.F4));
        return kpg;
    }

    static KeyPairGenerator partnerGenerator(int bits) throws Exception {
        // Two levels deep: not followed.
        return generator(bits);
    }

    void run() throws Exception {
        generator(LEGACY_BITS);
        this.generator(2048);
        partnerGenerator(512);
        String usage = "generator(512) is only for tests";
    }
}
