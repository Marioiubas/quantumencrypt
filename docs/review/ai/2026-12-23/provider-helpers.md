# Provider helpers and known-answer tests

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [EXT-r1](reviewers/EXT-r1.md) (reviewer), [EXT-adv](reviewers/EXT-adv.md) (adversary). Neither saw the other's result.

These files are G-SEC components in docs/REVIEW_STATUS.md but are not on the list of gated paths, so there is no ledger entry to propose for them.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-bench/src/kat/mldsa.rs` | `6933fe30e4a7f48c6f6e29f9beb6b07e5b68e8a26d437f223a89d0f731e604e3` | **changes requested** (2 of 2) |
| `crates/aegisq-bench/src/providers/rustcrypto.rs` | `54aac35aee4af1c10d3b97bc61a1cb8de9116e45c3af0982acacfdf2d6b63d1c` | **changes requested** (2 of 2) |
| `tools/providers/openssl35/harness.c` | `21bd1fec0a1de825d5540a3fc775fb1a5bff0b24f6f4dbdd355665905be94fd4` | **changes requested** (r1; the adversary found no fault and approved) |
| `tools/providers/libcrux-pq/src/main.rs` | `256e7d3300afb7827c0a4b2c9f932ab34b8b423133433a54e3f25b8db3b7d5f0` | **changes requested** (adversary; a stated fact is false; r1 approve) |
| `xtask/src/openssl35_harness.rs` | `380bc31c5e8670b7acbc27762d0cbf38cc2ecf4b90455c4e17e76faa4981c9bf` | **changes requested** (adversary; a stated rule is false; r1 approve) |
| `crates/aegisq-bench/src/kat/mlkem.rs` | `f12552cd3bed6db24f37eff45f3441bb2411a00ddfd48f10275a4296565dc239` | approved (2 of 2), one low open |
| `crates/aegisq-bench/src/kat/mod.rs` | `2021322700ccdcbe907c6df44ce20326bc28e4e0b5406ebd40a96906295e48f8` | approved (2 of 2) |
| `crates/aegisq-bench/src/kat/slhdsa.rs` | `2ed7f4ea1f4bb115f5fb9644d87ddecf35790b6c5f1a08cc7a118d0d511def51` | approved (2 of 2) |
| `crates/aegisq-bench/src/providers/mod.rs` | `09a875578c9efc6b036b11eb868646c154319bebb35028a69e8225945b8b6d3e` | approved (2 of 2) |
| `crates/aegisq-bench/src/providers/aws_lc.rs` | `c47306ff016cc18981c0f22b0473567e9e420bea0f2d7fc4345a49bafbd6dba6` | approved (2 of 2) |
| `tools/providers/go-mlkem/main.go` | `4b3dc606891ae74bd8e309348e12bdc0dd6c8de97f10f63c6fcbc936d29fcbd1` | approved (2 of 2), one info open |

What held: a pass needs a full comparison of the output or the expected flag. A run where nothing passed does not exit 0. Seed order, message prefixes, deterministic signing and implicit rejection are right for the cases in the embedded sets. The OpenSSL source is checked against its pinned SHA-256 before it is unpacked. The adversary sent 12,000 mutated requests to a sanitizer build of the C harness without a report.

## Findings (consolidated)

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| EXT-F1 | medium | False passes: an ML-DSA pre-hash case without `hashAlg` is run as pure ML-DSA, so a provider without HashML-DSA gets passes and exit 0 (`mldsa.rs:24`). T19 is false. The embedded sets are not affected. Reproduced by the lead | Refuse the case, as `slhdsa.rs` does | r1-1, adv-2 |
| EXT-F2 | medium | A set listed in `MANIFEST.json` that is missing, or no longer looks like a vector set, is not run: exit 0, no warning (`aegisq-bench/src/lib.rs:94-96`). Reproduced by the lead. Same as U78-F6 | Check every listed set for presence and digest first | adv-3 |
| EXT-F3 | medium | The harness does not check the length of the signing randomness (`harness.c:926-965`), although T29 says it checks seed lengths. No false pass. Further detail is withheld and goes to the owner | Check the length in `sign`, before the key import | r1-2 |
| EXT-F4 | medium (r1: low) | An ML-DSA signing key of the right length with one byte out of range ends `bench kat` with a panic, exit 101 and no report (`rustcrypto.rs:93-96`). T19 says "a failure, not a crash". Reproduced by the lead | Check the packed values before the call | r1-3, adv-1 |
| EXT-F5 | low | An ML-KEM case with an unknown or missing `function` is skipped, exit 0 (`mlkem.rs:26,46`) | Refuse it | r1-4, adv-4 |
| EXT-F6 | low | The libcrux helper reports a "portable backend", but AVX2 code runs on x86-64 (`main.rs:240`) | Report the backend that runs | r1-5, adv-6 |
| EXT-F7 | low | A failed harness build leaves the old program in place, although the comment says it does not; the build does not check that the prefix is the pinned OpenSSL (`openssl35_harness.rs:140`) | Delete the output first; check the version | r1-6, adv-7, adv-8 |
| EXT-F8 | low | Line ends and escape codes from a vector file reach the text report | Escape them | adv-5 |
| EXT-F9 | info | The Go helper's fixed reasons for skipping are out of date on Go 1.27.5 | Correct the text | r1-7, adv-9 |

## Dissent

`harness.c`: the adversary's fuzzing did not reach F3. r1 reproduced it, and the missing check is visible in the code, so the lead follows r1.

## Not checked

The full ACVP sets, macOS, aarch64 and Windows, side channels, the OpenSSL FIPS provider, and any fix. The adversary checked the FIPS parameters from knowledge and the vectors, not against the published texts.
