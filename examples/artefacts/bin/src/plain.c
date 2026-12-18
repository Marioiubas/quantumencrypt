/*
 * Fixture source for examples/artefacts/bin/plain, built by `cargo xtask artefacts bin`. It
 * links only the C library. It names crypto libraries and functions in
 * strings, and a key-like phrase that is not a PEM header, but imports none
 * of them: AegisQ must report nothing for it.
 *
 * RSA_generate_key_ex(rsa, 1024, e, NULL) in a comment is not in the binary.
 */
#include <stdio.h>

static const char *const names[] = {
    "libcrypto.so.3",
    "libssl.so.3",
    "bcrypt.dll",
    "EVP_PKEY_keygen",
    "RSA_generate_key_ex",
    "BCryptGenerateKeyPair",
    "BEGIN PRIVATE KEY (not a PEM header: no dashes)",
};

int main(int argc, char **argv) {
    (void)argv;
    if (argc > 1) {
        for (unsigned i = 0; i < sizeof names / sizeof names[0]; i++) {
            puts(names[i]);
        }
    }
    return 0;
}
