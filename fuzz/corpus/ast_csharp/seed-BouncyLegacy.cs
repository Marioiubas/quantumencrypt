using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;

internal static class BouncyLegacy
{
    internal const string Transformation = "DESede/CBC/PKCS7Padding";
    internal const int ArchiveBits = 1024;

    internal static AsymmetricCipherKeyPair ArchiveKey()
    {
        var generator = new RsaKeyPairGenerator();
        generator.Init(new RsaKeyGenerationParameters(
            BigInteger.ValueOf(65537),
            new SecureRandom(),
            ArchiveBits,
            80));
        return generator.GenerateKeyPair();
    }

    internal static IBufferedCipher Cipher() => CipherUtilities.GetCipher(
        Transformation);

    internal static ISigner Signer() => SignerUtilities.GetSigner("SHA1withRSA");

    internal static IAsymmetricCipherKeyPairGenerator Curve()
    {
        var g = GeneratorUtilities.GetKeyPairGenerator("ECDSA");
        var curve = ECNamedCurveTable.GetByName("secp256k1");
        return g;
    }

    // DigestUtilities.GetDigest("MD5") is gone; the comment must not count.
    internal static IDigest Digest() => DigestUtilities.GetDigest("SHA-256");
}
