# ELF and PE fixtures

Tiny executables for `aegisq scan`'s ELF/PE reader (`crates/aegisq-discovery/src/binary/elf_pe.rs`). They are committed so tests need no compiler; `build.sh` rebuilds them. None is ever run.

| File | Made by | What AegisQ reports |
|---|---|---|
| `openssl-keygen` | `cc` from `src/openssl_keygen.c`, against the system OpenSSL 3.0 libcrypto | `libcrypto.so.3` (version 3, symbol version `OPENSSL_3.0.0`) with its `EVP_PKEY_*` imports, an RSA finding for `EVP_PKEY_CTX_set_rsa_keygen_bits` and `RSA_*`, and a PEM private-key header in `.rodata` |
| `plain` | `cc` from `src/plain.c`, libc only | nothing: it names crypto libraries and functions in strings only |
| `cng-keygen.exe` | `make_pe.py` (a minimal PE32+ laid out by hand, no Windows toolchain) | `bcrypt.dll`, `ncrypt.dll`, `crypt32.dll` and `advapi32.dll` (CryptoAPI) with their imports; a certificate (copied from `examples/simulated-bank/pki/legacy-partner.pem`) and an EC private-key header in `.rdata` |
| `plain.exe` | `make_pe.py` | nothing: `kernel32.dll` and registry functions of `advapi32.dll` only, and crypto names in strings |

Findings from linked libraries are *linked, usage unknown*: a binary that imports `RSA_generate_key_ex` can generate RSA keys, but whether it does, and with which sizes, is not visible in its import table.

The private-key "bodies" after the PEM headers are TEST ONLY filler (`AEGISQTESTONLY0fake...`), not keys. AegisQ reports the header line only; `crates/aegisq-cli/tests/artefacts_bin.rs` checks that the filler reaches no output format.

The source files and `make_pe.py` hold crypto calls and PEM headers as text, so a scan of this whole directory also reports them as source and PEM findings; the tests scan copies of the four binaries.
