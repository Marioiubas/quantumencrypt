using System;
using System.Security.Cryptography;

public sealed class LegacyKeys
{
    private const int LegacyKeyBits = 1024;
    private const string Banner = "Never call RSA.Create(512) or MD5.Create() again";

    public RSA Signer() => RSA.Create(LegacyKeyBits);

    public RSACryptoServiceProvider Archive() =>
        new RSACryptoServiceProvider(
            LegacyKeyBits);

    public RSA Named() => RSA.Create(keySizeInBits: 2048);

    public ECDsa Curve() => ECDsa.Create(ECCurve.NamedCurves.nistP384);

    public byte[] Wrap(RSA rsa, byte[] key) => rsa.Encrypt(key, RSAEncryptionPadding.Pkcs1);

    public byte[] Fingerprint(byte[] data) => SHA1.HashData(data); // was MD5.HashData(data)

    public string Help() => @"Use
        TripleDES.Create() only to decrypt old archives";

    /* DES.Create() was removed in 2019. */
    public string Note(int n) => $"MD5.Create() ran {n} times, {Hash(SHA256.Create())}";

    private static string Hash(HashAlgorithm h) => h.ToString();

    public void Shadowed(int bits)
    {
        using var rsa = RSA.Create(bits);
    }
}
