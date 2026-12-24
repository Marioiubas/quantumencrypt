# OpenSSL 3.5 known-answer-test harness

`harness.c` is an out-of-process provider for `aegisq bench kat
--provider-cmd`: a small C program that answers the AegisQ provider protocol
([docs/PROVIDER_PROTOCOL.md](../../../docs/PROVIDER_PROTOCOL.md)) on its stdin
and stdout with OpenSSL 3.5's libcrypto. AegisQ never links to it, so there is
no Rust FFI and every crate stays `#![forbid(unsafe_code)]`.

The harness calls OpenSSL's public EVP API and nothing else. It implements
and composes no cryptography: its own code is a strict JSON reader for the
protocol's request shape, hex, and joining the ACVP seed inputs into the one
seed parameter OpenSSL takes. It is given published NIST ACVP test vectors
only, keeps no state between requests, and reads and writes no files.

## Build and run

```sh
prefix=$(cargo xtask openssl-build)              # the pinned OpenSSL 3.5 (tools/interop/PINS.toml)
cargo xtask openssl-harness "$prefix"            # -> tools/providers/openssl35/openssl35-kat
aegisq bench kat --provider-cmd tools/providers/openssl35/openssl35-kat

# the full ACVP sets (cargo xtask acvp-vectors fetch --out acvp --manifest ...)
aegisq bench kat --vectors acvp --provider aws-lc-rs --provider-cmd tools/providers/openssl35/openssl35-kat
```

`cargo xtask openssl-harness` (`xtask/src/openssl35_harness.rs`) compiles with `-std=c11 -Wall -Wextra -Werror -Wpedantic` and more,
links with an rpath (DT_RPATH, which `LD_LIBRARY_PATH` does not override) to
the prefix's `lib/`, and with `--sanitize` builds with
`-fsanitize=address,undefined -fno-sanitize-recover=all` instead (as
`openssl35-kat-asan`). It refuses a prefix that is not the pinned build
(`--unpinned` accepts another OpenSSL 3.5), and removes an earlier program
first, so a failed build leaves none to run by mistake. The harness refuses to start on a libcrypto older than
3.5, and its `about` line names the exact OpenSSL version it loaded.

The tests in `crates/aegisq-bench/tests/openssl35_kat.rs` build both variants
against `AEGISQ_OPENSSL35` (`<prefix>/bin/openssl`) and run the embedded
vector subsets through them, a negative control that alters every expected
value, and malformed-request checks; the sanitised build must give the same
verdicts and exit cleanly with no sanitizer report. They are skipped when
`AEGISQ_OPENSSL35` is unset, unless `AEGISQ_REQUIRE_OPENSSL35=1` (CI's
`interop-openssl35` job sets it, and also runs the full ACVP sets through the
harness).

## What OpenSSL 3.5 can run (spike result)

Checked against OpenSSL 3.5.10 (the pin in `tools/interop/PINS.toml`): the
settable parameters listed by `openssl list -kem-algorithms -verbose` and
`openssl list -signature-algorithms -verbose`, then the embedded and full
ACVP sets.

| Operation | Result | How |
|---|---|---|
| ML-KEM keyGen (512, 768, 1024) | supported | `EVP_PKEY_generate` with `OSSL_PKEY_PARAM_ML_KEM_SEED` = d ‖ z; `ek` and expanded `dk` read back as `OSSL_PKEY_PARAM_PUB_KEY` / `OSSL_PKEY_PARAM_PRIV_KEY` |
| ML-KEM encapsulation | supported | `EVP_PKEY_encapsulate` with `OSSL_KEM_PARAM_IKME` ("ikme") = m, OpenSSL's deterministic-testing entropy parameter |
| ML-KEM decapsulation (including implicit rejection) | supported | `EVP_PKEY_decapsulate` on the expanded `dk`, imported with `EVP_PKEY_new_raw_private_key_ex` |
| ML-KEM encapsulation-key check (FIPS 203 §7.2) | supported | accepted when `EVP_PKEY_new_raw_public_key_ex` imports `ek` (OpenSSL checks the length and modulus on import) |
| ML-KEM decapsulation-key check (FIPS 203 §7.3) | supported | accepted when `EVP_PKEY_new_raw_private_key_ex` imports `dk` (OpenSSL checks the embedded H(ek) on import) |
| ML-DSA keyGen (44, 65, 87) | supported | `EVP_PKEY_generate` with `OSSL_PKEY_PARAM_ML_DSA_SEED` = ξ; expanded `sk` read back |
| ML-DSA sigGen, external (pure) and internal, deterministic and hedged | supported | `EVP_PKEY_sign_message_init`: `message-encoding` 1 with `context-string` (external) or 0 (internal, the message is M′); `deterministic` = 1, or `test-entropy` = rnd for hedged |
| ML-DSA sigGen, external-μ, deterministic and hedged | supported | the `mu` parameter = 1: the message is μ |
| ML-DSA sigVer, external, internal and external-μ | supported | `EVP_PKEY_verify_message_init` with the same parameters; a public key OpenSSL will not import verifies nothing (`valid: false`) |
| ML-DSA sigGen and sigVer with pre-hash (HashML-DSA) | **skipped** | OpenSSL 3.5's ML-DSA signature has no pre-hash or digest parameter: HashML-DSA is not implemented |
| SLH-DSA keyGen (all 12 parameter sets) | supported | `EVP_PKEY_generate` with `OSSL_PKEY_PARAM_SLH_DSA_SEED` = SK.seed ‖ SK.prf ‖ PK.seed |
| SLH-DSA sigGen, external and internal, deterministic and hedged | supported | as for ML-DSA: `deterministic` = 1 (opt_rand = PK.seed), or `test-entropy` = addrnd |
| SLH-DSA sigVer, external and internal | supported | as for ML-DSA |
| SLH-DSA sigGen and sigVer with pre-hash (HashSLH-DSA) | **skipped** | OpenSSL 3.5's SLH-DSA signature has no pre-hash or digest parameter: HashSLH-DSA is not implemented |

`ml_kem_keygen_ek` is answered unsupported because `ml_kem_keygen` already
returns the expanded `dk`; AegisQ asks for it only when `ml_kem_keygen` is
unsupported.

On the full ACVP sets pinned in `crates/aegisq-bench/vectors/MANIFEST.json`
the harness passes 1512 cases, fails none and skips 591 (all pre-hash); with
aws-lc-rs alongside, the release-mode run takes about 4 minutes, almost all of
it SLH-DSA 's' signing. The embedded subset passes every case except the
pre-hash ones, in both the normal and the sanitised build.

## Requests the harness refuses

Each of these gets one `error` line, with the request's `id` when it could be
read (otherwise 0, which AegisQ treats as an answer to the wrong request, so a
failure), and the harness goes on to the next line:

- a line longer than 16 MiB (read to its end and discarded);
- anything but one JSON object with exactly `protocol`, `id`, `op`, `inputs`
  and optionally `param`: unknown or duplicate fields, trailing data, numbers
  that are negative, fractional or over 64 bits, inputs that are not strings,
  raw control characters or `\u` escapes outside U+0001 to U+007F;
- a protocol version other than 1;
- a missing, unexpected or non-hex input, or a seed of the wrong length.

An unknown operation or parameter set is answered *unsupported* with the
reason, as the protocol asks. A key OpenSSL rejects is an `error` for
encapsulation, decapsulation and signing, and the answer `accepted: false` or
`valid: false` for the key checks and verification; before reporting a
rejection the harness checks that OpenSSL has the algorithm at all, so a
missing algorithm can never pass a test that expects rejection.

A pass means OpenSSL produced the expected outputs for these inputs. It is not
FIPS 140-3 or CAVP validation and says nothing about side channels or the
quality of OpenSSL's randomness.

## Environment

The harness inherits its caller's environment, so `OPENSSL_CONF` and `OPENSSL_MODULES` decide which OpenSSL providers it loads. That is deliberate: pointing `OPENSSL_CONF` at a configuration that activates the FIPS provider runs the known-answer tests against it. The `about` line reports the libcrypto version, not the provider set, so record the configuration alongside any result. CI and `scripts/verify.sh --full` set `OPENSSL_CONF` to the pinned build's own `ssl/openssl.cnf`.
