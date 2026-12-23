# EXT-adv: adversary, known-answer tests and external providers

## Read

| File | SHA-256 | Lines read |
|---|---|---|
| crates/aegisq-bench/src/providers/mod.rs | 09a875578c9efc6b036b11eb868646c154319bebb35028a69e8225945b8b6d3e | all 17 |
| crates/aegisq-bench/src/providers/aws_lc.rs | c47306ff016cc18981c0f22b0473567e9e420bea0f2d7fc4345a49bafbd6dba6 | all 156 |
| crates/aegisq-bench/src/providers/rustcrypto.rs | 54aac35aee4af1c10d3b97bc61a1cb8de9116e45c3af0982acacfdf2d6b63d1c | all 293 |
| crates/aegisq-bench/src/kat/mod.rs | 2021322700ccdcbe907c6df44ce20326bc28e4e0b5406ebd40a96906295e48f8 | all 261 |
| crates/aegisq-bench/src/kat/mlkem.rs | f12552cd3bed6db24f37eff45f3441bb2411a00ddfd48f10275a4296565dc239 | all 52 |
| crates/aegisq-bench/src/kat/mldsa.rs | 6933fe30e4a7f48c6f6e29f9beb6b07e5b68e8a26d437f223a89d0f731e604e3 | all 53 |
| crates/aegisq-bench/src/kat/slhdsa.rs | 2ed7f4ea1f4bb115f5fb9644d87ddecf35790b6c5f1a08cc7a118d0d511def51 | all 63 |
| tools/providers/go-mlkem/main.go | 4b3dc606891ae74bd8e309348e12bdc0dd6c8de97f10f63c6fcbc936d29fcbd1 | all 237 |
| tools/providers/libcrux-pq/src/main.rs | 256e7d3300afb7827c0a4b2c9f932ab34b8b423133433a54e3f25b8db3b7d5f0 | all 423 |
| tools/providers/openssl35/harness.c | 21bd1fec0a1de825d5540a3fc775fb1a5bff0b24f6f4dbdd355665905be94fd4 | all 1251 |
| xtask/src/openssl35_harness.rs | 380bc31c5e8670b7acbc27762d0cbf38cc2ecf4b90455c4e17e76faa4981c9bf | all 210 |

Followed for context (no verdict): `crates/aegisq-bench/src/{acvp,lib,hex,provider,text}.rs`, `providers/external.rs`, `run_kat` in `crates/aegisq-cli/src/cmd/bench.rs`; parts of `xtask/src/{openssl_build,openssl_report,verify,common}.rs`, `tests/openssl35_kat.rs` and `tests/acvp_input.rs`; `docs/PROVIDER_PROTOCOL.md`; THREAT_MODEL T19 and T29; the openssl35 and libcrux-pq READMEs.

## Verdicts

| Path | Verdict | Reason |
|---|---|---|
| crates/aegisq-bench/src/providers/mod.rs | APPROVE | Nothing found |
| crates/aegisq-bench/src/providers/aws_lc.rs | APPROVE | Nothing found |
| crates/aegisq-bench/src/providers/rustcrypto.rs | CHANGES REQUESTED | EXT-adv-1: a crafted ML-DSA secret key panics the CLI |
| crates/aegisq-bench/src/kat/mod.rs | APPROVE | Low EXT-adv-5 open |
| crates/aegisq-bench/src/kat/mlkem.rs | APPROVE | Low EXT-adv-4 open |
| crates/aegisq-bench/src/kat/mldsa.rs | CHANGES REQUESTED | EXT-adv-2: a pre-hash case without `hashAlg` is run as pure ML-DSA and can pass |
| crates/aegisq-bench/src/kat/slhdsa.rs | APPROVE | Nothing found; it refuses the input behind EXT-adv-2 |
| tools/providers/go-mlkem/main.go | APPROVE | Info EXT-adv-9 open |
| tools/providers/libcrux-pq/src/main.rs | CHANGES REQUESTED | EXT-adv-6: reports "portable backend" while AVX2 code answers (stated fact is false) |
| tools/providers/openssl35/harness.c | APPROVE | No memory, protocol or verdict fault found |
| xtask/src/openssl35_harness.rs | CHANGES REQUESTED | EXT-adv-7: the stated "never leaves a stale program" is false |

EXT-adv-3 is in `crates/aegisq-bench/src/lib.rs`, outside the assigned paths; that file has no verdict here.

## Findings

### EXT-adv-1: a crafted ML-DSA sigGen vector panics `bench kat`
- Severity: medium. File: `crates/aegisq-bench/src/providers/rustcrypto.rs:93-96`.
- Input: the embedded `ML-DSA-sigGen-FIPS204.json`, one non-pre-hash case, with byte 128 of `sk` (the first byte of packed s1) set to `FF`. The length stays correct. Run `aegisq bench kat --vectors DIR`.
- Observed: exit 101, assertion failure in `ml-dsa-0.1.2/src/encode.rs:76`, no report at all, so every other result is lost. Same for ML-DSA-44, -65 and -87.
- Expected: that case fails and the run continues. T19 says a malformed case "is reported as a failure, not a crash".
- Cause: `ExpandedSigningKey::from_expanded` is documented upstream to panic on malformed keys; the adapter checks only the length. The T19 test only shortens values, and the ACVP fuzz target uses a provider that supports nothing.
- Verified: reproduced with the prebuilt binary, three parameter sets.
- Fix: before `from_expanded`, check that every packed s1/s2 value is at most 2*eta (3-bit fields <= 4 for ML-DSA-44/-87, 4-bit fields <= 8 for ML-DSA-65) and return `Rejected`. Add same-length corruptions to the T19 test. (Fix not tested.)

### EXT-adv-2: an ML-DSA pre-hash case without `hashAlg` is tested as pure ML-DSA
- Severity: medium. File: `crates/aegisq-bench/src/kat/mldsa.rs:24`.
- Input: the three embedded sigVer cases from `preHash: "preHash"` groups with `testPassed: false`, with `hashAlg` removed.
- Observed: exit 0, "5 passed, 0 failed, 1 skipped", labelled `sigVer external`. With `hashAlg` present neither built-in provider can run these cases (all skipped, exit 2).
- Expected: "malformed test case", as `slhdsa.rs:31-35` does. T19 says the interface is never left to a default. The same path is taken when `hashAlg` is not a string.
- Effect: a provider without HashML-DSA gets passes for HashML-DSA cases, because a pure verification rejects those signatures for the wrong reason.
- Verified: reproduced with the prebuilt binary. The equivalent SLH-DSA input gives 24 failures.
- Fix: `Some(c.text("hashAlg").ok_or("pre-hash test case has no 'hashAlg'")?)`.

### EXT-adv-3: a vector set listed in MANIFEST.json can be missing or altered and is silently not run
- Severity: medium. File: `crates/aegisq-bench/src/lib.rs:94-96`, `load_dir` (the `"testGroups"` text test followed by `continue`, before `check_listed`).
- Input: a manifest listing sets `a` and `b` with correct digests, and (i) no `b.json`, (ii) `b.json` holding `{}`, or (iii) `b.json` with the key written `"test\u0047roups"`.
- Observed: exit 0 and no warning in all three; only `a` is run and listed.
- Expected: an error. The digest check is skipped for exactly the files that no longer look like vector sets, and listed sets are never checked for presence.
- Verified: reproduced with the prebuilt binary.
- Fix: check every JSON file named in the manifest before the text test, and fail if a `sets` entry has no file.

### EXT-adv-4: an unknown or absent ML-KEM `function` is skipped, not refused
- Severity: low. File: `crates/aegisq-bench/src/kat/mlkem.rs:26,46`; `acvp.rs:85-89` checks signature groups only.
- Input: `encapDecap` with `decapsulation` spelled `Decapsulation` and the encapsulationKeyCheck `function` removed.
- Observed: exit 0, 27 passed, 45 skipped; no decapsulation or encapsulation-key check ran. The skips are visible, but under "the provider's API cannot run these tests", which is untrue.
- Expected: refusal, as for a set with no runner (T19, AQ-15).
- Verified: reproduced. Fix: require one of the four known functions in `VectorSet::check`.

### EXT-adv-5: strings from a vector file reach the text report unescaped
- Severity: low. File: `crates/aegisq-bench/src/kat/mod.rs:243-251` (`operation`, `parameter_set`), rendered by `text.rs`.
- Input: ML-KEM `function` set to a string with a newline and an ANSI colour sequence.
- Observed: exit 0; the newline and escape byte are printed raw, so a vector file can forge report lines.
- Expected: control characters replaced, as for external-provider text (T29) and evidence (T3).
- Verified: reproduced for `function`; `parameter_set` by reading. Fix: clean these strings when building `CaseResult`, or refuse unknown values.

### EXT-adv-6: the libcrux helper says "portable backend" while AVX2 code answers
- Severity: low. File: `tools/providers/libcrux-pq/src/main.rs:240`; same claim in its `Cargo.toml` comment.
- Scenario: a normal release build on x86-64 with AVX2.
- Observed: `about` says "(portable backend)", but a debugger breakpoint stops in `libcrux_ml_dsa::ml_dsa_generic::instantiations::avx2::ml_dsa_65::generate_key_pair` during `ml_dsa_keygen`. The crates' build scripts enable `simd256` on x86-64 and `simd128` on aarch64 even with those features off, and select at run time. ML-KEM has the same dispatch (read, not traced).
- Effect: the report credits passes to code that did not run. `ml_kem_check_dk` alone is forced to the portable module, so the SIMD variant of that check is not tested.
- Fix: build with `LIBCRUX_DISABLE_SIMD128=1` and `LIBCRUX_DISABLE_SIMD256=1`, or report the backend selected at run time.

### EXT-adv-7: a failed harness build leaves the old program in place
- Severity: low. File: `xtask/src/openssl35_harness.rs:140-157`.
- Input: an existing executable at the `--out` path, then a build that fails (a prefix with an empty `opensslv.h`, or a prefix that does not exist).
- Observed: exit 1, and the old program is still there and runs. The comment says a failed build "never leaves a stale program behind under the requested name".
- Effect limited: the exit status is 1 and no path is printed, so CI and `verify.sh` stop. A person who then runs the default path tests the old build.
- Verified: reproduced both cases. Fix: remove `out` before any check, or correct the comment.

### EXT-adv-8: the harness build does not check that the prefix is the pinned build
- Severity: low. File: `xtask/src/openssl35_harness.rs:123-136`.
- Input: a prefix whose `.aegisq-openssl35` stamp was overwritten with an "incomplete", other-version line.
- Observed: exit 0. Only a header and a library file are required. Documentation says it compiles against "the pinned OpenSSL 3.5"; after a pin change the default prefix may still hold the previous build.
- Mitigation: `about` prints the loaded version, and CI and `verify.sh` run `openssl-build` first.
- Verified: reproduced. Fix: compare the stamp with `PINS.toml`; require an explicit flag for any other prefix.

### EXT-adv-9: Go skip reasons are fixed text and are wrong on newer Go
- Severity: info. File: `tools/providers/go-mlkem/main.go:76-77`.
- Observed with Go 1.27.5: skips say "Go's standard library has no ML-DSA", although that toolchain has `crypto/mldsa`, and deterministic encapsulation exists in `crypto/mlkem/mlkemtest`. `go.mod` sets only a minimum version.
- Fix: word the reasons as limits of this helper, or pin the toolchain.

## Questions answered

1. **False pass or silent skip:** yes, EXT-adv-2 and -3; EXT-adv-4 is a visible skip with exit 0.
2. **C harness memory, crash, hang:** none found. An ASan/UBSan build against OpenSSL 3.5.10 (tarball SHA-256 equal to the pin) answered 12,000 mutated requests with 12,000 valid JSON lines, exit 0 and no sanitizer output; 13 hand-made edge inputs behaved as documented.
3. **CLI panic:** yes, EXT-adv-1.
4. **Wrong name, version or backend:** backend, EXT-adv-6. The built-in version strings match `Cargo.lock`, but they are literals and I found no test tying them to it.
5. **Unpinned source or stale program:** EXT-adv-7 and -8. `openssl-build` checks the SHA-256 before extraction (lines 189-192), and the harness has DT_RPATH to the prefix.
6. **FIPS parameters:** ML-KEM ciphertext lengths (`provider.rs`), SLH-DSA n, the pure M' prefix (`rustcrypto.rs:108-112`), and the seed orders d||z and SK.seed||SK.prf||PK.seed are right. AegisQ builds no pre-hash OID itself. Implicit rejection is compared by K.

## Considered and rejected

- Parser over-read on a trailing backslash or short `\u` escape in `harness.c`: the first pass bounds the string; confirmed under ASan.
- Harness reports a missing algorithm as a rejected key: `algorithm_available` runs first (lines 703-713).
- `OPENSSL_CONF` changes the provider under test: documented as deliberate in the README.
- Wrong expected values still pass: with ML-KEM decapsulation K altered, all 27 cases failed (OpenSSL, libcrux and both built-ins). In a run altering one expected value per case in every set, the only passes were decapsulation cases, where that run had flipped the unused `testPassed`, and Go "ek only" cases, where it had altered `dk`.
- Same-length corruption elsewhere: 36 mutated files covering ML-KEM, ML-DSA keyGen and sigVer, ML-DSA sigGen fields other than `sk`, and SLH-DSA sigVer gave exit 1, never a panic. SLH-DSA 'f' signing with an all-FF key also gave failures only.
- An all-skipped run is green: `bench.rs` exits 2 when nothing passed.

## Not checked

- The full ACVP sets; only the embedded subsets were run.
- FIPS text itself: parameters were checked from knowledge and by the vectors, not against the published documents.
- SLH-DSA requests of 9,000 bytes or more in the sanitizer fuzzing; libcrypto itself was not instrumented.
- macOS, aarch64, Windows, and the OpenSSL FIPS provider.
- Pre-hash OIDs inside libcrux beyond what the embedded vectors exercise.
- Side channels, and the correctness of the third-party libraries beyond these vectors.
- The proposed fixes were not built or tested.
