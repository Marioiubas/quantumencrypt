# U7 and U8: test vectors, provider helpers, `diff` and the CBOM reader

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [U789-r1](reviewers/U789-r1.md) (reviewer), [U789-adv](reviewers/U789-adv.md) (adversary). Neither saw the other's result. All paths are G-SEC. `evidence.rs` and `rules.rs`, which these two also read, are in [U9](U9-policy-rules.md).

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-report/src/diff.rs` | `ad1131362ce22c71bf1d03b52d05ab800aeb1beb8f2b2bb7df719680e8763047` | **changes requested** (2 of 2) |
| `crates/aegisq-report/src/cbom_in.rs` | `fcccde894de39f5923de28b39ffcc470dbff46c2d9b5cee65d9d5bad67376b9b` | **changes requested** (2 of 2) |
| `crates/aegisq-report/src/json_in.rs` | `b25e37c94d577ba919e14d44588c5ddbe4b4996f9aafa11930296e4d6a0c3e43` | **approved** (2 of 2) |
| `crates/aegisq-bench/src/acvp.rs` | `3683fe323062ce60b96fd25085b409262fa185fd2b328547540a8ce1e91f1634` | **approved** (2 of 2), low findings open |
| `crates/aegisq-bench/src/providers/external.rs` | `0752f602ae639da309933ec20440cc2d37629d5de7a437cf4dd1979675570a80` | **approved** (2 of 2), low findings open |

**What held:** no wrong answer of a provider counted as a pass; providers that hang, flood, stop early or answer something else give failed cases. 703 changed reports and CBOMs gave no control character and no `value` of a key in an output, apart from U78b-6. Wrong types, unknown statuses and deep nesting are refused.

## Findings (consolidated)

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| U78b-1 | **high** | `diff` matches findings by a 64-bit FNV-1a value alone (`diff.rs:623`, `core/src/finding.rs:310`). FNV-1a can be calculated backwards: a file name that gives a wanted value takes about 2 seconds to find. A pull request that adds MD5 or a private key in a file with such a name passes `--fail-on-new info`, exit 0, "new 0". With another file name the same content gives exit 1. Reproduced by the lead with fresh scans. `scan --fail-on` and `policy check` are not affected. Not a regression | Keep the fingerprint as an identifier, but match on the full identity (path, detector, algorithm, use) and its index. To refuse duplicates is not enough | adv F1 |
| U78b-2 | **high** | A CBOM component keeps one algorithm family only (`cbom_in.rs:462`). `SHA1withRSA`, `MD5withRSA`, `ecdsa-with-SHA1` and `TLS_RSA_WITH_RC4_128_MD5` pass a deny rule on `sha1`, `md5` or `rc4`, exit 0, and nothing names the component. These are ordinary names, so no attacker is needed. A rule on `status` does find them. Reproduced by the lead. Not a regression | Let a finding carry every family that the name and the OID give, and let a rule match any of them | adv F2 |
| U78b-3 | **high** | `cryptoRefArray` copies the whole algorithm for each reference (`cbom_in.rs:527,587`). 0.4 MB took 424 MB in the lead's run; about 1 MB stops the program at a limit of 4 GB. It stops, so no gate passes | Hold references, and each one once | r1-1, adv F4 |
| U78b-4 | medium | A later scan with a smaller scope passes: `--exclude 'gen/**'` hides a new DES file, `diff --fail-on-new info` exits 0 and says nothing. Reproduced by the lead | Compare `coverage.scope`; warn, or fail the gate when it became smaller | r1-2 |
| U78b-5 | medium | A new finding behind a new `aegisq:ignore` passes when an older suppressed one leaves the file in the same change (`hidden_by_suppression`). Reproduced by the lead | Compare the evidence of the suppressed findings, not their number | r1-3 |
| U78b-6 | medium (`ai_assets`: high for the adversary) | Errors repeat values of the document, up to 1024 characters, in ten CBOM fields. The lead put base64 text into `bomFormat` and it came out whole. `policy check` with `experimental-ai` does the same for `ai_assets` and prints line breaks, so lines can be forged (`cmd/policy.rs:219`). T27 says that an error never names a value | Fixed words, or `safe_name`; `json_error` for `ai_assets` | r1-4, adv F5 |
| U78b-7 | medium | Unclear CBOM data reads as safe, against "the worst of it decides": a suite that has only `identifiers`, `version` "1.0, 1.3", a secret key that refers to DES, `AES-256` with the parameter set `3DES` | What is not understood is unknown | r1-5 |
| U78b-8 | medium (U9 reviewer: low) | `type: private-key` under the asset type `algorithm`, `certificate` or `protocol` is no private-key finding; the schema allows it | Treat it as a private key, or refuse it | adv F3, U9-r1-5 |
| U78b-9 | medium | Components in `formulation`, `pedigree`, `metadata.tools` or under a misspelt top-level name are skipped without a note, and `compositions: incomplete` is ignored. The module promises a note | Count them in a note; read `incomplete` | adv F6, F7 |
| U78b-10 | low | Assumptions are not compared when one side is a CBOM; an unknown policy origin gives a note only; contradictions inside an edited report are not noticed; partly run vector sets, a set named `s.JSON`, and answers in the form of an array pass | See the reports | r1-6 to 9, adv F8, F9 |

## The findings of 2026-12-23

| Finding | Result | Why |
|---|---|---|
| U78-F1, F3, F6, F7, F8, F10, F11 | fixed | Original inputs. F1: a smaller scope is still silent (U78b-4) |
| U78-F2 | **partly**; answer not accepted | U78b-5 |
| U78-F4 | **partly**; answer not accepted | U78b-7 |
| U78-F5 | **partly**; answer not accepted | The same growth through another field (U78b-3) |
| U78-F9 | **partly**; answer not accepted | "Never the value" is false (U78b-6) |
| U78-F12 | answer accepted | Documented |
| EXT-F1, F2, F4, F5, F8, F9 | fixed | Original inputs |
| EXT-F6, F7 | fixed, checked by reading only | The parts could not be built here |
| EXT-F3 | open by the owner's decision | Details withheld |

### Provider helpers (not gated)

Read in full by one reviewer, hashes in [U789-r1](reviewers/U789-r1.md): `kat/{mod,mldsa,mlkem,slhdsa}.rs`, `providers/rustcrypto.rs`, `go-mlkem/main.go` approved; `libcrux-pq/src/main.rs` and `openssl35_harness.rs` approved by reading only; `openssl35/harness.c` changes requested, only for EXT-F3.

## Dissent

- U78b-1: the project says that the fingerprint makes no claim against tampering. The lead still takes high: the gate `--fail-on-new` rests on it, and the person who opens a pull request chooses file names.
- U78b-3 is rated high for the small input. It makes a check fail; it does not make it pass.

## Not checked

`--require-signed` together with these inputs, full ACVP sets, the OpenSSL 3.5 and libcrux helpers at run time, Windows.
