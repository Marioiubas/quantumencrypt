package bank.jar;

/**
 * Negative cases. Comments such as this one (RSA/ECB/PKCS1Padding,
 * SHA1withRSA) are not in the class file at all.
 */
public final class Notes {
    /** Prose that names an algorithm is not an algorithm name. */
    public static final String HELP = "RSA keys are rotated every year";

    /** Not "EC". */
    public static final String REGION = "EC2";

    /** An identifier: a UTF8 constant, never a string literal. */
    private int rsaKeySize = 2048;

    private Notes() {}

    /** A bare name in a class that uses no JCA engine class is not reported. */
    public static String algorithmLabel() {
        return "RSA";
    }

    public int size() {
        return rsaKeySize;
    }
}
