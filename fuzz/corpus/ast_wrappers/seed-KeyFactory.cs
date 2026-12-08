using System.Security.Cryptography;

class KeyFactory
{
    const int LegacyBits = 1024;

    static RSA Make(int bits) => RSA.Create(bits);

    static RSA MakePartner(int bits)
    {
        // Two levels deep: not followed.
        return Make(bits);
    }

    void Run()
    {
        Make(LegacyBits);
        this.Make(bits: 2048);
        MakePartner(512);
        var usage = "Make(512) is only for tests"; // Make(768)
    }
}
