package bank.payments;

import java.security.*;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.Cipher;

/** Signs payment authorisation messages before they enter the clearing queue. */
public final class PaymentSigner {

    private final KeyPair keyPair;

    public PaymentSigner() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        this.keyPair = kpg.generateKeyPair();
    }

    public byte[] sign(byte[] paymentMessage) throws GeneralSecurityException {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(keyPair.getPrivate());
        s.update(paymentMessage);
        return s.sign();
    }

    /** Legacy partner channel: still verifies SHA-1 RSA signatures. */
    public boolean verifyLegacy(PublicKey partner, byte[] msg, byte[] sig) throws GeneralSecurityException {
        Signature s = Signature.getInstance("SHA1withRSA");
        s.initVerify(partner);
        s.update(msg);
        return s.verify(sig);
    }

    /** Obfuscates card references in logs. "AES" alone means AES/ECB in SunJCE. */
    public byte[] maskReference(Key k, byte[] ref) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES");
        c.init(Cipher.ENCRYPT_MODE, k);
        return c.doFinal(ref);
    }
}
