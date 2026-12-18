/*
 * Fixture source for examples/artefacts/bin/openssl-keygen, built by `cargo xtask artefacts bin`
 * against the system libcrypto 3.0. It is compiled, never run.
 *
 * What AegisQ should see in the binary:
 *   - DT_NEEDED libcrypto.so.3;
 *   - imports of EVP_PKEY_* and RSA_* functions (BN_* are imported too, but
 *     name no public-key operation and are not reported);
 *   - a PEM private-key header in .rodata. The "key" below is TEST ONLY
 *     filler, not a key: AegisQ reports its header line and nothing else.
 */
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <stdio.h>

static const char embedded_key[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "AEGISQTESTONLY0fakeBODY1line1notAkey2AEGISQTESTONLY0fakeBODY1line1\n"
    "AEGISQTESTONLY0fakeBODY1line2notAkey2AEGISQTESTONLY0fakeBODY1line2\n"
    "-----END PRIVATE KEY-----\n";

int keygen_evp(void) {
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) <= 0 ||
        EVP_PKEY_keygen(ctx, &key) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return 1;
    }
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);
    return 0;
}

int keygen_legacy(void) {
    RSA *rsa = RSA_new();
    BIGNUM *e = BN_new();
    int ok = rsa != NULL && e != NULL && BN_set_word(e, RSA_F4) && RSA_generate_key_ex(rsa, 1024, e, NULL);
    BN_free(e);
    RSA_free(rsa);
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc > 2) {
        fputs(embedded_key, stdout);
    }
    return argc > 1 ? keygen_legacy() : keygen_evp();
}
