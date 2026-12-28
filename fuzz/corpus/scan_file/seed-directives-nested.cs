using System.Security.Cryptography;
class A {
void F() { var h = CryptoConfig
#if A
#if B
.CreateFromName("MD5")
#else
.CreateFromName("SHA1")
#endif
#elif C
.CreateFromName("DES")
#else
.CreateFromName("RC2")
#endif
; }
}
