using System.Security.Cryptography;

// .NET 10 ML-KEM (FIPS 203) and ML-DSA (FIPS 204), next to the classical
// algorithms they are meant to replace.
public static class PostQuantum
{
    public static MLKem Kem() => MLKem.GenerateKey(
        MLKemAlgorithm.MLKem1024);

    public static MLDsa Signer() => MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);

    public static ECDiffieHellman Classical() => ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

    public static string Plan() => """
        Replace ECDiffieHellman.Create() with MLKem.GenerateKey(MLKemAlgorithm.MLKem768).
        """;
}
