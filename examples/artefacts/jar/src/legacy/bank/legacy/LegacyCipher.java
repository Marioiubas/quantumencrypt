package bank.legacy;

import javax.crypto.Cipher;
import javax.crypto.Mac;

/** A library nested inside the application JAR (BOOT-INF/lib/). */
public final class LegacyCipher {
    private LegacyCipher() {}

    public static Cipher partnerCipher() throws Exception {
        return Cipher.getInstance("DESede/CBC/PKCS5Padding");
    }

    public static Mac partnerMac() throws Exception {
        return Mac.getInstance("HmacMD5");
    }
}
