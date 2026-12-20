# Review status

Which parts of AegisQ use cryptography, which review gate covers each ([REVIEW_GATES.md](REVIEW_GATES.md)), and whether an independent human has reviewed it.

**Today nothing in AegisQ has had independent human review.** AegisQ calls maintained cryptographic libraries and never implements cryptography itself, but how it uses them, what it concludes from them, and how it classifies algorithms have been checked only by tests, CI and agents. Agent reviews never count as review ([CONTRIBUTING.md](../CONTRIBUTING.md)). The record of human reviews is [`docs/reviews/LEDGER.toml`](reviews/LEDGER.toml), which only the owner edits; it has no entries.

This file is kept by the lead. A row moves to a reviewed state only when the ledger has a matching entry, and its state names that entry (reviewer, date, scope).

## Components that use cryptography

| Component | Where | What AegisQ does with it | Gate | On by default | State |
|---|---|---|---|---|---|
| aws-lc-rs (AWS-LC, C) | `aegisq-bench` (`providers/aws_lc.rs`); `aegisq-probe` through rustls | Known-answer tests of ML-KEM and ML-DSA (it has no SLH-DSA); the cryptography under every probe handshake | G-SEC (C code) | Yes (`bench` and `probe` features) | no independent human review |
| rustls 0.23 | `aegisq-probe` (`tls.rs`); interop tests in `aegisq-bench` | TLS 1.3/1.2 handshakes with probed servers, one chosen group set per handshake; a certificate verifier that skips trust validation but checks handshake signatures | G-SEC (network) | Yes (`probe` feature) | no independent human review |
| RustCrypto `ml-kem` 0.3.4 and `ml-dsa` 0.1.2 (pre-1.0, pure Rust) | `aegisq-bench` only (`providers/rustcrypto.rs`; `deny.toml` bans them elsewhere) | Known-answer tests only; never used outside `aegisq-bench` | G-SEC | Yes (`bench` feature) | no independent human review |
| RustCrypto `slh-dsa` 0.2.0 (pre-1.0, pure Rust) | `aegisq-bench` only (`providers/rustcrypto.rs`; `deny.toml` bans it elsewhere) | SLH-DSA known-answer tests only; never used outside `aegisq-bench` | G-SEC | Yes (`bench` feature) | no independent human review |
| Go `crypto/tls` (Go 1.24) | `tools/interop/go-tls`, test-only | The other side of the hybrid TLS interop tests | G0 (test-only) | Not shipped | no independent human review |
| Out-of-process provider protocol | `aegisq-bench` (`providers/external.rs`), used by `bench kat --provider-cmd` | Starts the named program, sends it test-vector inputs, and parses its responses (bounded lines, timeout, strict envelope; T29) | G-SEC (new protocol parser, child process) | Only when `--provider-cmd` is given | no independent human review |
| Go `crypto/mlkem` helper (Go 1.24) | `tools/providers/go-mlkem`, run out of process | ML-KEM key generation (encapsulation key only) and encapsulation-key check known-answer tests | G-SEC (out-of-process provider) | Not shipped; built by the tests | no independent human review |
| libcrux helper: `libcrux-ml-kem` and `libcrux-ml-dsa` 0.0.13 (Rust, Cryspen) | `tools/providers/libcrux-pq`, outside the workspace, run out of process | ML-KEM and ML-DSA known-answer tests (every ML-KEM operation; ML-DSA except `external_mu` and pre-hashes other than SHAKE-128), as an implementation independent of the built-in providers | G-SEC (out-of-process provider) | Not shipped; built by the tests | no independent human review |
| OpenSSL 3.5 KAT harness and interop peer (C) | `tools/providers/openssl35` (a C program over OpenSSL 3.5's EVP API, spoken to over the external-provider protocol); OpenSSL 3.5 `s_server`/`s_client` in `crates/aegisq-bench/tests/interop_openssl.rs`, built from the pinned tarball by `cargo xtask openssl-build` | Known-answer tests of ML-KEM, ML-DSA and SLH-DSA, and hybrid TLS interop, against an independent implementation; AegisQ never links to OpenSSL | G-SEC (C code) | Not shipped; built by the tests and the `interop-openssl35` CI job | no independent human review |
| `experimental-signing`: RustCrypto `ssh-key` 0.7 (with `ed25519-dalek` and `p256`) and `sha2` | `aegisq-report` (`attest.rs`, feature `signing`), `aegisq-cli` (`cmd/attest.rs`); design in [design/signing.md](design/signing.md) | `aegisq attest` writes in-toto statements (SHA-256 of a report's exact bytes); `aegisq verify` and `diff --require-signed` verify SSHSIG signatures (Ed25519, ECDSA P-256) made outside AegisQ against an allowed-signers file. AegisQ never signs or holds a key (T28) | G-CRYPTO | No: off by default, outside the stability contract, output labelled `UNREVIEWED` | no independent human review |
| Classification table | `crates/aegisq-core/src/algorithm.rs`, snapshot `crates/aegisq-core/tests/snapshots/classification.txt` | Decides what AegisQ calls `classically-broken`, `quantum-vulnerable`, `reduced-margin`, `hybrid-pq` or `quantum-resistant` | G-CRYPTO | Yes | no independent human review |
| `x509-parser` 0.16 | `aegisq-discovery` (`material.rs`) | Parses certificates and public keys found in scanned files and sent by probed servers; never decodes private keys | G-SEC (untrusted input) | Yes | no independent human review |
| `sha2` 0.11 | `aegisq-report` (`cbom.rs`) | Derives the `--reproducible` CBOM serial number from the content; an identifier, not a security control. Its use in `attest.rs` is covered by the `experimental-signing` row | G0 | Yes | no independent human review (none needed for G0) |
| `rcgen` with aws-lc-rs | Dev-dependency of `aegisq-probe` and `aegisq-bench` | Generates throwaway test certificates for local TLS tests | G0 (test-only) | Not shipped | no independent human review (none needed for G0) |

Finding fingerprints (`aegisq_core::fingerprint`) use FNV-1a, which is not cryptography and makes no tamper-resistance claim.

## Human-verified data

| Data | Where | What a person checks | On by default | State |
|---|---|---|---|---|
| Example timeline packs (NIST IR 8547, CNSA 2.0, EU coordinated PQC roadmap) | `examples/policies/` | Each entry's date, quote and mapping against its source, then writes their name and the date into its `verified_by` (`cargo xtask policy-packs --release` fails until every entry has one) | No: examples, never loaded by default; every output labelled `UNREVIEWED` | no entry verified (15 entries); written by an agent from sources read on 2026-12-07 |
| Corpus labels (precision and recall baseline) | `tests/corpus/labels/`, `tests/corpus/holdout/` | A random sample of 50 required labels against the pinned sources: that each line names the algorithm, with the right name and usage ([tests/corpus/README.md](../tests/corpus/README.md) shows how to draw the sample) | Not shipped; used by the `corpus` CI gate | pending: no label spot-checked (12 packages, 503 required labels); written by agent sessions that wrote no detection rules, on 2026-12-08 |
| AI corpus labels (experimental `--ai` precision and recall baseline) | `tests/corpus/labels/ai/`, `tests/corpus/holdout/ai/`, synthetic negatives in `tests/corpus/ai-synthetic/` | A random sample of 50 required labels against the pinned sources: that each line holds that kind of AI asset (dependency, client construction, provider host, model identifier, MCP server entry), with the right provider ([tests/corpus/README.md](../tests/corpus/README.md), "AI corpus") | Not shipped; used by the `corpus` CI gate | pending: no label spot-checked (10 packages and the synthetic negatives, 91 required labels); written on 2026-12-08 by an agent session that wrote no AI detection rules |

## Known gaps before a G-SEC review can be recorded

- Every parser of untrusted input on a gated path has a fuzz target ([fuzz/README.md](../fuzz/README.md)); what is missing is the human review itself, recorded in `docs/reviews/LEDGER.toml`.
- The threat model rows exist for every gated path (T1, T5, T5b, T8, T12 to T16, T19, T26 to T34).

## Pending classification changes

Changes that moved an algorithm into `hybrid-pq` or `quantum-resistant` and still await human cryptographic review. Each entry names the commit (with its `REVIEW-NEEDED` line) and the algorithms.

- 1.1.0-dev, DA-4 (2026-12-20, owner's go-ahead the same day; awaiting human cryptographic review): the name classifier no longer reads `sha384` as SHA-3. Before, any name containing `sha3`, such as `sha384`, `SHA384`, `hmac-sha384` and `HmacSHA384`, became SHA-3 with the digits after `sha3` as its size. So these names were classified as `SHA3-84` or `HMAC-SHA3-84`, `quantum-resistant` at level L2 with 42 classical bits. That was a `quantum-resistant` entry for an algorithm that does not exist. Now `sha3` names SHA-3 only when a non-digit follows it, or when a SHA-3 size written without a separator follows it (`sha3256`). Those names map to the existing `SHA-384` and `HMAC-SHA-384` rows (`quantum-resistant`, L4). Effects:
  - No new row and no status raised.
  - The `SHA3-84` and `HMAC-SHA3-84` results are gone.
  - The snapshot's `identify_all` section gains the inputs `sha384`, `SHA384`, `hmac-sha384`, `HmacSHA384`, `SHA3-384`, `sha3_256` and `sha3256`, which pin the fix.
  - The commit carries a `REVIEW-NEEDED` line.
- 1.1.0-dev, DA-5 (2026-12-20, owner's go-ahead the same day; awaiting human cryptographic review): the name classifier no longer reads a digest size as an RSA modulus size. Before, the first number of 512 or more in an RSA name became the key size, so `RSA/ECB/OAEPWithSHA-512AndMGF1Padding` (a JCA transformation) and `RSA-SHA512` (a Node.js `createSign` name) were classified as `RSA-512`, `classically-broken` with 0 classical bits. Now a number is a key size only when it follows `rsa` directly or after one separator (`rsa2048`, `RSA-4096`, `RSA_4096`, `rsa:3072`). Effects:
  - Both names now map to the existing `RSA` row (size unknown, `quantum-vulnerable`). This is not a move into `hybrid-pq` or `quantum-resistant`; it is listed here because it changes a G-CRYPTO path and lowers a severity: findings that were `classically-broken` (critical) become `quantum-vulnerable`.
  - No row added or removed; no other snapshot line changed.
  - The snapshot's `identify_all` section gains eleven RSA inputs that pin the fix (the two above, `RSA/ECB/OAEPWithSHA-256AndMGF1Padding`, `RSA-OAEP-512`, `rsa_pss_rsae_sha512`, `RSA_PKCS1_SHA512`, `RSA_PSS_SHA512`, and the key sizes `rsa512`, `RSA-512`, `RSA_4096`, `rsa:3072`).
  - The commit carries a `REVIEW-NEEDED` line.
- v0.7 (workstream 07-04): cloud KMS key-spec names (`aegisq_core::kms_names`, section `kms_names` of the snapshot) map onto algorithms already in the table. 29 names map to `quantum-resistant` algorithms: AWS `SYMMETRIC_DEFAULT`, `HMAC_256/384/512`, `ML_DSA_44/65/87` and `ML_KEM_512/768/1024`; Google Cloud `GOOGLE_SYMMETRIC_ENCRYPTION`, `AES_256_GCM/CBC/CTR`, `AES_256_KWP`, `HMAC_SHA256/384/512`, `ML_KEM_768/1024`, `PQ_SIGN_ML_DSA_44/65/87` (and their `_EXTERNAL_MU` forms) and `PQ_SIGN_SLH_DSA_SHA2_128S` (and `PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256`); Azure `oct` 256. No name maps to `hybrid-pq` (Google Cloud `KEM_XWING` is left unclassified).
- The whole table as of v0.4 (the first snapshot): it has never had independent human review. That includes every `hybrid-pq` and `quantum-resistant` entry, for example X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, sntrup761x25519-sha512, ML-KEM, ML-DSA, SLH-DSA, FN-DSA, AES-192/256, ChaCha20-Poly1305, SHA-256 and longer, SHA-3, BLAKE2/3, the KDFs and UMAC-128.
