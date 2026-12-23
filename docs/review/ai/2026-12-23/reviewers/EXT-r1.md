# EXT-r1: security and cryptography-usage review of the KAT providers and helpers

## Read
| File | SHA-256 | Lines read |
|---|---|---|
| crates/aegisq-bench/src/providers/mod.rs | 09a875578c9efc6b036b11eb868646c154319bebb35028a69e8225945b8b6d3e | all 17 |
| crates/aegisq-bench/src/providers/aws_lc.rs | c47306ff016cc18981c0f22b0473567e9e420bea0f2d7fc4345a49bafbd6dba6 | all 156 |
| crates/aegisq-bench/src/providers/rustcrypto.rs | 54aac35aee4af1c10d3b97bc61a1cb8de9116e45c3af0982acacfdf2d6b63d1c | all 293 |
| crates/aegisq-bench/src/kat/mod.rs | 2021322700ccdcbe907c6df44ce20326bc28e4e0b5406ebd40a96906295e48f8 | all 261 |
| crates/aegisq-bench/src/kat/mldsa.rs | 6933fe30e4a7f48c6f6e29f9beb6b07e5b68e8a26d437f223a89d0f731e604e3 | all 53 |
| crates/aegisq-bench/src/kat/mlkem.rs | f12552cd3bed6db24f37eff45f3441bb2411a00ddfd48f10275a4296565dc239 | all 52 |
| crates/aegisq-bench/src/kat/slhdsa.rs | 2ed7f4ea1f4bb115f5fb9644d87ddecf35790b6c5f1a08cc7a118d0d511def51 | all 63 |
| tools/providers/go-mlkem/main.go | 4b3dc606891ae74bd8e309348e12bdc0dd6c8de97f10f63c6fcbc936d29fcbd1 | all 237 |
| tools/providers/libcrux-pq/src/main.rs | 256e7d3300afb7827c0a4b2c9f932ab34b8b423133433a54e3f25b8db3b7d5f0 | all 423 |
| tools/providers/libcrux-pq/Cargo.toml | 1dc6b6e4cbea0558ed625d5c276f883550a3da1a6ed5f25c7de78f815ee71677 | all 28 |
| tools/providers/libcrux-pq/deny.toml | 93378dd26b71b055ec0d4aa541641ecb912a80858ff4f9847233944c2bf2ee78 | all 82 |
| tools/providers/openssl35/harness.c | 21bd1fec0a1de825d5540a3fc775fb1a5bff0b24f6f4dbdd355665905be94fd4 | all 1251 |
| xtask/src/openssl35_harness.rs | 380bc31c5e8670b7acbc27762d0cbf38cc2ecf4b90455c4e17e76faa4981c9bf | all 210 |

Also read for context: `docs/PROVIDER_PROTOCOL.md`, THREAT_MODEL T17-T19 and T29, the helper READMEs, `acvp.rs`, `provider.rs`, `hex.rs`, `providers/external.rs` lines 1-480, `cmd/bench.rs`, `xtask/src/openssl_build.rs`, `openssl_report.rs` lines 1-150, and the relevant library sources (ml-kem 0.3.4, ml-dsa 0.1.2, slh-dsa 0.2.0, aws-lc-rs 1.19.0, libcrux 0.0.13, OpenSSL 3.5.10).

## Verdicts
| Path | Verdict | Reason |
|---|---|---|
| crates/aegisq-bench/src/providers/mod.rs | APPROVE | registry only |
| crates/aegisq-bench/src/providers/aws_lc.rs | APPROVE | calls the named library; skips are accurate |
| crates/aegisq-bench/src/providers/rustcrypto.rs | CHANGES REQUESTED | EXT-r1-3: T19's "a failure, not a crash" is false for an ML-DSA `sk` |
| crates/aegisq-bench/src/kat/mod.rs | APPROVE | no path from a mismatch to Pass |
| crates/aegisq-bench/src/kat/mldsa.rs | CHANGES REQUESTED | EXT-r1-1: a pre-hash case can be run as pure and pass |
| crates/aegisq-bench/src/kat/mlkem.rs | APPROVE | EXT-r1-4 (low) open |
| crates/aegisq-bench/src/kat/slhdsa.rs | APPROVE | no finding of its own |
| tools/providers/go-mlkem/main.go | APPROVE | EXT-r1-7 (info) open |
| tools/providers/libcrux-pq (src/main.rs, Cargo.toml, deny.toml) | APPROVE | EXT-r1-5 (low) open |
| tools/providers/openssl35/harness.c | CHANGES REQUESTED | EXT-r1-2: signing randomness length not checked |
| xtask/src/openssl35_harness.rs | APPROVE | EXT-r1-6 (low) open |

## Findings

### EXT-r1-1: an ML-DSA pre-hash case without `hashAlg` is run as pure ML-DSA and can be reported as passed (medium)
- Where: `crates/aegisq-bench/src/kat/mldsa.rs:24` (`c.text("hashAlg")` gives `None` when the field is missing or not a string). `kat/slhdsa.rs:31-35` makes the same case an error.
- Input: the embedded ML-DSA sigVer set reduced to its `preHash: "preHash"`, `testPassed: false` cases (tc 29, 49, 77), with `hashAlg` deleted.
- Observed: `bench kat --vectors DIR` exits 0 with 5 passes and 1 skip, labelled `sigVer external`. Neither built-in provider implements HashML-DSA.
- Expected: a malformed-case failure and exit 1. `mldsa.rs:17` ("never a default") and T18/T19 say this cannot happen.
- Limits: needs an altered set. The embedded sets are not affected, and `testPassed: true` cases fail rather than pass. Without a `MANIFEST.json` the run only warns.
- Verified: reproduced with the prebuilt CLI.
- Fix: use the `slhdsa.rs` form (`ok_or("pre-hash test case has no 'hashAlg'")?`) and add a test. Consider also requiring `context` in external groups: `hex_or_empty` reads a missing one as empty, and rejection cases still passed with `context` deleted.

### EXT-r1-2: the OpenSSL harness does not check the length of `rnd` / `addrnd` (medium)
- Where: `tools/providers/openssl35/harness.c:926-931` (`sig_params`) and `935-965` (`sign`). `m`, `d`, `z` and the keygen seeds go through `need_len`; signing randomness does not. `kat/mldsa.rs:41` and `kat/slhdsa.rs:51` do not check it either.
- Observed: T29 ("checks seed lengths") and README line 88 are not true for this field. `bench kat` reports the affected cases as failed and exits 1. There is no false pass. Further detail is withheld and goes to the owner.
- Verified: reproduced.
- Fix: in `sign`, before the key import, require 32 bytes for `rnd` and n bytes for `addrnd` with `need_len`. Add wrong lengths to the malformed-request test in `tests/openssl35_kat.rs`.

### EXT-r1-3: a right-length but invalid ML-DSA secret key in a vector file panics `aegisq bench kat` (low; a stated T19 property is false)
- Where: `crates/aegisq-bench/src/providers/rustcrypto.rs:93-96`. ml-dsa documents that `from_expanded` can panic on malformed keys.
- Input: the embedded ML-DSA sigGen set with each `sk` replaced by random or `ff` bytes of the same length.
- Observed: `panicked at ml-dsa-0.1.2/src/encode.rs:76: assertion failed`, exit 101, no report. Expected: failed cases and a complete report (T19: "a malformed case is reported as a failure, not a crash"). The existing test only shortens values.
- Verified: reproduced. The same replacement of every other hex field caused no other panic (SLH-DSA sigGen was not run this way).
- Fix: range-check the packed s1/s2 coefficients before `from_expanded`, or catch the unwind around the call and return a failed answer. Add a same-length corruption test.

### EXT-r1-4: an ML-KEM group with a missing or unknown `function` is skipped, not refused (low)
- Where: `kat/mlkem.rs:26,46`; `kat/mod.rs:218` (`check_runnable`) does not look at `function`.
- Observed: with `function` removed from one encapDecap group and misspelt in another, `bench kat` exits 0 with 30 passes and 6 skips. Expected: refusal, as for other sets with no runner. The skips are visible, so this is not a false pass.
- Verified: reproduced. Fix: check `function` against the four known values when the set is loaded.

### EXT-r1-5: the libcrux helper says "portable backend" but runs AVX2 code on x86-64 (low)
- Where: `tools/providers/libcrux-pq/src/main.rs:240` (the `about` text, copied into reports) and the backend comment in its `Cargo.toml`.
- Why: both libcrux crates' `build.rs` turn on `simd256` for x86_64 and `simd128` for aarch64 whatever Cargo features are chosen, and the top-level functions pick the backend at run time.
- Observed: a debugger breakpoint was hit in `libcrux_ml_kem::ind_cca::instantiations::avx2::generate_keypair_avx2`, called from `mlkem768::generate_key_pair`, during `ml_kem_keygen`. Only `ml_kem_check_dk` calls the portable module explicitly.
- Effect: a report names a backend that did not run. Verified: reproduced on x86-64; aarch64 reasoned from source.
- Fix: build with `LIBCRUX_DISABLE_SIMD256=1` and `LIBCRUX_DISABLE_SIMD128=1`, call the `portable` modules, or correct both texts.

### EXT-r1-6: a failed harness build leaves the previous program in place (low)
- Where: `xtask/src/openssl35_harness.rs:140-141` ("a failed build never leaves a stale program behind under the requested name").
- Observed: with an existing `--out` file and `CC=false`, the command exits 1 and the old file is still there. A caller that ignores the exit status would test the old harness. The status itself is correct.
- Verified: reproduced with an xtask built from an unmodified copy of the pinned tree. Fix: remove `out` before compiling, or correct the comment.

### EXT-r1-7: two helper texts are out of date or too broad (info)
- `tools/providers/go-mlkem/main.go:19,77`: "Go's standard library has no ML-DSA" is a skip reason printed by a helper that here reports `Go go1.27.5`, and that toolchain has `crypto/mldsa`. Name Go 1.24, as the encapsulation reason does.
- `tools/providers/libcrux-pq/src/main.rs:1-3` calls the implementations formally verified; the helper's own README says "parts of which".

## Questions answered
1. **Providers and verdicts.** Each provider calls the library it names, in the claimed direction. Pass is produced only after whole-output comparison or a matching expected flag; Rejected and Failed become Fail, Unsupported becomes Skip. ML-KEM keyGen with only `ek` is labelled separately. A run where every case was skipped exits non-zero. The one false-pass path found is EXT-r1-1. Embedded sets: the OpenSSL harness had 0 failures and 153 passes, skipping only the 36 pre-hash cases; the libcrux and Go helpers had 0 failures.
2. **FIPS inputs.** The d||z order is right in every provider. External M' is `0 || len(ctx) || ctx || M`, or is formed by the library; internal takes M' as given; external-mu takes mu. Deterministic is rnd = 0^32 for ML-DSA and opt_rand = PK.seed for SLH-DSA. Implicit rejection output is compared. Key checks use the step where the library performs the FIPS 203 checks. Exception: EXT-r1-1.
3. **harness.c memory safety.** By reading, the parser's bounds, overflow check, NULL handling, ownership and cleanup hold, OpenSSL return codes are checked, and the error queue is cleared for each parsed request. An over-long line, NUL bytes and an unterminated last line were answered correctly. Exception: EXT-r1-2.
4. **Go and Rust helpers.** Both bound the request line, check lengths before fixed-size conversions and write one JSON line per request. Random and `ff` keys, signatures and ciphertexts of the right length caused no libcrux panic.
5. **False claims.** EXT-r1-1 ("never a default"), -2, -3, -5, -6, -7.
6. **openssl35_harness.rs.** It does not handle the tarball; `openssl_build.rs:189-192` checks the pinned SHA-256 before extraction. The harness command accepts any prefix with headers and a libcrypto and does not check that it is the pinned build. A missing compiler or failed compile exits 1; see EXT-r1-6 for the leftover file.

## Considered and rejected
- Failed key import counted as a correct rejection when the algorithm is missing: `algorithm_available` runs first.
- `EVP_PKEY_verify` error treated as `valid:false`: a general failure would also fail the valid cases.
- `parse_string` running past the buffer on a trailing backslash: bounds are checked in both passes.
- `malloc` memory released with `OPENSSL_clear_free`: the default allocator is malloc/free and the harness never replaces it.
- aws-lc-rs accepting invalid keys at import: the adapter judges by use, where AWS-LC runs the checks.
- sigGen passing with a corrupted `pk`: `pk` is not an input to signing.

## Not checked
- The full ACVP sets and the README's figures for them.
- A non-sanitizer build of the harness; macOS and aarch64 behaviour.
- Side channels, and the correctness of the libraries beyond the embedded vectors.
- `external.rs` as a review target; the repository's test suites were not run.
- Fuzzing was short (about 3 minutes, on the patched harness) and left out the SLH-DSA 's' parameter sets.
