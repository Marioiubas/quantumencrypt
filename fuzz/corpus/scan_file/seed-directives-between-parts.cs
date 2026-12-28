using System.Security.Cryptography;
class A {
  void F() { var h = SHA1
#if NET
 .HashData(d);
#else
 .Create().ComputeHash(d);
#endif
 }
}
