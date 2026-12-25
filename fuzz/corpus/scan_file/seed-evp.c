#include <openssl/evp.h>
void f(void) { EVP_MD_CTX *c; EVP_DigestInit(c, EVP_md5()); RSA_generate_key_ex(r, 1024, e, 0); }
