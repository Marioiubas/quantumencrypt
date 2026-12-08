package bank.jar;

/**
 * A private key hard-coded as a string constant. TEST FIXTURE: the body is
 * the base64 of "AEGISQ-FAKE-KEY-IN-CLASS-NOT-A-KEY", not a key. AegisQ
 * reports the header line only.
 */
public final class KeyHolder {
    static final String KEY = "-----BEGIN PRIVATE KEY-----\n"
            + "QUVHSVNRLUZBS0UtS0VZLUlOLUNMQVNTLU5PVC1BLUtFWQ==\n"
            + "-----END PRIVATE KEY-----\n";

    private KeyHolder() {}

    public static String pem() {
        return KEY;
    }
}
