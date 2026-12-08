#!/usr/bin/env bash
# Rebuild the ELF and PE fixtures of examples/artefacts/bin/.
#
#   examples/artefacts/bin/build.sh
#
# The ELF fixtures need a C compiler and the OpenSSL 3.0 development files
# (Debian/Ubuntu: gcc and libssl-dev); the PE fixtures need only python3,
# because make_pe.py lays them out byte by byte (no Windows toolchain). The
# binaries are committed, so tests never run this; it documents how they
# were made. Nothing built here is executed.
#
# The ELF builds depend on the compiler and libcrypto version, so a rebuild
# may differ in bytes but not in what AegisQ reports: DT_NEEDED
# libcrypto.so.3, the EVP_PKEY_* and RSA_* imports, and one PEM header in
# .rodata (crates/aegisq-cli/tests/artefacts_bin.rs checks exactly that).

set -euo pipefail
cd "$(dirname "$0")"

cc=${CC:-cc}
# No build ID or debug information: smaller, and fewer bytes that vary.
flags=(-O1 -s -Wl,--build-id=none -Wall -Wno-deprecated-declarations)

"$cc" "${flags[@]}" -o openssl-keygen src/openssl_keygen.c -lcrypto
"$cc" "${flags[@]}" -o plain src/plain.c
python3 -I make_pe.py .

ls -l openssl-keygen plain cng-keygen.exe plain.exe
