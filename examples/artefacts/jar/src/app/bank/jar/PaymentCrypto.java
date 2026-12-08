package bank.jar;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;

/** JCA calls whose algorithm names end up as class-file string constants. */
public final class PaymentCrypto {
    /** Inlined by javac into wrapCipher(): RSA key transport. */
    static final String WRAP = "RSA/ECB/PKCS1Padding";

    private PaymentCrypto() {}

    public static Cipher wrapCipher() throws Exception {
        return Cipher.getInstance(WRAP);
    }

    public static Cipher dataCipher() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }

    public static Signature legacySigner() throws Exception {
        return Signature.getInstance("SHA1withRSA");
    }

    public static KeyPairGenerator ecKeys() throws Exception {
        return KeyPairGenerator.getInstance("EC");
    }

    public static MessageDigest checksum() throws Exception {
        return MessageDigest.getInstance("MD5");
    }
}
