# G-CRYPTO reviewer package: `dev/2.x` at `6ee797e44922`

Prepared 2026-12-23 by an agent, unreviewed. It replaces the package pinned at `f8f01a7` (2026-12-22), which stays here as history: a review of that content is still valid for the paths marked "same as `f8f01a7`". **This package is not a review.** It pins exactly what a reviewer reads, human or AI, and lists what each path must be checked for. A test run, a fuzzing campaign, a bounded check or the author's own text does not count as review ([REVIEW_GATES.md](../../REVIEW_GATES.md#what-counts-as-a-review)). When this was written, no gated path at this content had a recorded review.

The reviewer is a cryptographer ([PLAN_1.0.md](../../PLAN_1.0.md) 10-01). Three gated paths: the classification snapshot, and the two files of the experimental signing feature.

## 1. What is pinned

| | |
|---|---|
| Branch | `dev/2.x` |
| Commit | `6ee797e44922af766a6e32a73dcf3fdc65fa283e26efb9b961a309372ea6df1f` |
| Version | `1.1.0-dev` |
| Verify at that commit | `scripts/verify.sh` printed "all gates passed" and exited 0 (2026-12-23), without `--full` |
| Hash list | [`dev2x-6ee797e.sha256`](dev2x-6ee797e.sha256): every gated path, `sha256sum` format |

Check the pin yourself before you start. In a clone of the repository:

```bash
git fetch origin dev/2.x
git checkout --detach 6ee797e44922af766a6e32a73dcf3fdc65fa283e26efb9b961a309372ea6df1f
git show FETCH_HEAD:docs/review/packages/dev2x-6ee797e.sha256 | sha256sum -c
cargo xtask review-gates --list
```

The hash list is read from the branch, because a commit cannot hold a list of its own hashes. Every line of `sha256sum -c` must read `OK`, and `review-gates --list` must print the same hashes. Read the file that commit holds; the package's own commit and later commits do not count. If you review any other content, record the hash you actually reviewed.

A review is bound to a path's SHA-256. When the file changes, the ledger entry stays as history and the change needs a new review: `cargo xtask review-gates` reports it as "changed since the review".

## 2. The paths

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | `493e874371c7a44faed565ebd21b195eaf26a65011c75877cf9d44c0185e46f6` | 479 | changed since rc.1 (2 commits); same as `f8f01a7` | not applicable (data) |
| `crates/aegisq-report/src/attest.rs` | `639ceff7cdee0ac40d18b1796b33b147fc1b30922f802c72d5eb6825673ef9ea` | 711 | unchanged since rc.1 (0 commits); same as `f8f01a7` | attest_verify, attest_allowed_signers |
| `crates/aegisq-cli/src/cmd/attest.rs` | `f2c598afb2034b2faf3d7b2e5d221d2b782bbd92af440e2fe4458267cbc56528` | 176 | unchanged since rc.1 (0 commits); same as `f8f01a7` | none (attest_verify covers the `attest.rs` it calls) |

## 3. C-1: the classification snapshot

**What is asked.** The snapshot is the gate: `crates/aegisq-core/tests/classification_snapshot.rs` renders every classification in `crates/aegisq-core/src/algorithm.rs` into it, and fails on any drift ([REVIEW_GATES.md](../../REVIEW_GATES.md#the-classification-snapshot)). The current snapshot (`493e8743…`) needs a review and a ledger entry.

**What was reviewed before.** The ledger holds one review of this path: Marios Xenos, 2026-12-13, sha256 `a05e7aabfc6754d1663cab754e7479cd4ef15d88837e98f67644be8934af9709` (the snapshot of v0.7, identical at `1.0.0-rc.1`). Its stated scope: classifications, post-quantum status, hybrid classifications, NIST categories, classical estimates, parameter sets, aliases and OID mappings; not implementation correctness, side-channel resistance or gateway security. That entry records the reviewer and the confirming owner as the same person.

**What changed since.** Two commits, both with a `REVIEW-NEEDED` line and owner go-ahead on 2026-12-20, awaiting cryptographic review (REVIEW_STATUS.md, "Pending classification changes"):

- `4797dec` (DA-4): the name classifier read any name containing `sha3`, such as `sha384` or `HmacSHA384`, as SHA-3 with a size of 84. Those names were `quantum-resistant` entries for an algorithm that does not exist. Now `sha3` names SHA-3 only when a non-digit or a SHA-3 size written without a separator follows it.
- `cccaef6` (DA-5): the first number of 512 or more in an RSA name became its key size, so `RSA/ECB/OAEPWithSHA-512AndMGF1Padding` and `RSA-SHA512` were `RSA-512`, `classically-broken`. Now a number is a key size only directly after `rsa` or after one separator. This lowers a severity: those findings become `quantum-vulnerable`.

No row of the table changed: no algorithm was added or removed and no status, level, estimate, parameter set or OID changed. The whole diff between the reviewed snapshot and the pinned one is 18 lines added to the `identify_all` section, which pin the two fixes:

```diff
@@ -285,6 +285,17 @@ sntrup761x25519-sha512 | HybridKem | kem | hybrid-pq | L1 | - | - | - | - | -
 "RSA-2048" -> RSA-2048
 "rsa4096" -> RSA-4096
 "rsaEncryption" -> RSA
+"RSA/ECB/OAEPWithSHA-512AndMGF1Padding" -> RSA
+"RSA/ECB/OAEPWithSHA-256AndMGF1Padding" -> RSA
+"RSA-OAEP-512" -> RSA
+"RSA-SHA512" -> RSA
+"rsa_pss_rsae_sha512" -> RSA
+"RSA_PKCS1_SHA512" -> RSA
+"RSA_PSS_SHA512" -> RSA
+"rsa512" -> RSA-512
+"RSA-512" -> RSA-512
+"RSA_4096" -> RSA-4096
+"rsa:3072" -> RSA-3072
 "DSA" -> DSA
 "DH" -> FFDH
 "DHE" -> FFDH
@@ -306,9 +317,16 @@ sntrup761x25519-sha512 | HybridKem | kem | hybrid-pq | L1 | - | - | - | - | -
 "SHA-224" -> SHA-224
 "SHA-256" -> SHA-256
 "SHA-384" -> SHA-384
+"sha384" -> SHA-384
+"SHA384" -> SHA-384
+"hmac-sha384" -> HMAC-SHA-384
+"HmacSHA384" -> HMAC-SHA-384
 "SHA-512" -> SHA-512
 "SHA3-224" -> SHA3-224
 "SHA3-256" -> SHA3-256
+"SHA3-384" -> SHA3-384
+"sha3_256" -> SHA3-256
+"sha3256" -> SHA3-256
 "SHA3-512" -> SHA3-512
 "SHAKE128" -> SHAKE128
 "SHAKE256" -> SHAKE256
```

Reproduce it with `git diff f64be83 6ee797e44922 -- crates/aegisq-core/tests/snapshots/classification.txt` (`f64be83` holds the reviewed snapshot).

**Questions for the reviewer.**

1. Is each of the 18 mappings right?
2. Should `RSA-OAEP-512` and the `rsa_pss_rsae_sha512`-style TLS scheme names map to `RSA` of unknown size, as now?
3. Does the 2026-12-13 scope carry over to the unchanged rows, or does the reviewer re-review the whole table at the new hash? The ledger binds the entry to the whole file, so a new entry covers the whole file either way.

### Observation O-1: what a snapshot review covers

The snapshot pins the table and only the spellings its `identify_all` section lists. How `identify` treats any other spelling lives in `algorithm.rs`, which is not hash-bound: REVIEW_GATES.md says so on purpose, so that a refactor that changes no classification needs no review. The consequence: the DA-4 and DA-5 defects existed under the reviewed hash `a05e7aab…`, because `sha384` and `RSA-SHA512` were not among its spellings. A review of the snapshot is a review of the table and of the listed spellings, not of the classifier on all input.

This package changes nothing. Options for the owner:

- (a) add `crates/aegisq-core/src/algorithm.rs` to the G-CRYPTO paths, so that every classifier change needs a review;
- (b) keep the gate, and add a generated set of spellings (for example every hash, MAC and RSA name the corpus and the rules produce) to `identify_all`, so the snapshot covers more of the classifier;
- (c) keep it as it is, and state the scope in each ledger entry.

## 4. C-2 and C-3: experimental signing

`attest.rs` (in-toto statements, SSHSIG verification through `ssh-key`, the allowed-signers parser) and `cmd/attest.rs` (`aegisq attest`, `aegisq verify`, and the check behind `diff --require-signed`). Both are **unchanged since `1.0.0-rc.1`**, so a review of either hash serves both branches. The feature is off by default, outside the stability contract, and its output is labelled `UNREVIEWED`. AegisQ never signs and reads no private key.

Read with: [design/signing.md](../../design/signing.md), whose section "Open questions for the reviewer" asks four questions (principal matching, RSA and security keys, the SSHSIG version check, the predicate type); THREAT_MODEL T28; fuzz targets `attest_verify` and `attest_allowed_signers`.

**Known open findings on these files** (review input from 2026-12-14, recorded in [aegisq-code-review-2026-12-14.md](../aegisq-code-review-2026-12-14.md); its reviewer is not named there, so it is input, not a recorded review):

- **AQ-11** (partly confirmed): a duplicate key in `subject.digest` is last-wins (a `BTreeMap`), the predicate is not parsed, `subject.name` is not read, and a code comment over-claims.
- **AQ-12** (confirmed as a requirement): no principal match, no freshness, no binding to the inputs of `diff --require-signed`, so replay, swapped inputs and other signers are accepted.

No code change was made for either: both files are G-CRYPTO with changes requested, and no fix may be written before approval. The revised G-CRYPTO packet for AQ-11 and AQ-12 (the threats, the proposed checks, and test vectors once approved) is written and unreviewed: [AQ11_AQ12_GCRYPTO_PACKET.md](../AQ11_AQ12_GCRYPTO_PACKET.md). A reviewer may record the current hashes as reviewed-with-changes-requested; that is the owner's call.

## 5. Cryptographic dependencies at the pin

Not gated paths, and not reviewed by AegisQ's reviewers: they are reviewed maintained implementations that AegisQ calls ([REVIEW_STATUS.md](../../REVIEW_STATUS.md#components-that-use-cryptography)). Listed so a reviewer knows exactly which versions the pinned commit builds. Versions and registry checksums are from `Cargo.lock` at the pin.

| Crate | Version | Checksum (`Cargo.lock`) | Used by | Note |
|---|---|---|---|---|
| `aws-lc-rs` | 1.19.0 | `048006790404103c488e6c5616b3e7e702a71292aadda08e8f7698a9e0d2eb53` | `aegisq-bench` provider; `aegisq-probe` through rustls | AWS-LC is C |
| `aws-lc-sys` | 0.47.0 | `8bfbe32ac36b3c428696ce315464181bc4029d689fd58e3f2a4e58c252242f52` | the AWS-LC C library under aws-lc-rs |  |
| `rustls` | 0.23.48 | `86c8de8f13bac4bb046743409c751e2343621c0293a805c143ede57c5c95c3f8` | `aegisq-probe` handshakes; interop tests |  |
| `ml-kem` | 0.3.4 | `84ca78b66f46050d49fa21693ae8adab2081d8101b65d8067316b6b70b64a0d1` | `aegisq-bench` only (`deny.toml` bans it elsewhere) | pre-1.0 |
| `ml-dsa` | 0.1.2 | `6f6d49c3f3f0e10e18ca975ffda66f8da0ec36521c1d911adcbc521bf0743f5c` | `aegisq-bench` only | pre-1.0 |
| `slh-dsa` | 0.2.0 | `0dd7976c8380341ee0de5d3f492465e8dd7d4f8a8d77819676346de9143313a8` | `aegisq-bench` only | pre-1.0 |
| `ssh-key` | 0.7.0 | `f6bea0e1abf950d9a4512167530a3610fedd97c2c818ef5e14063ee2a4655a27` | SSHSIG verification in `attest.rs` (`experimental-signing`) |  |
| `ed25519-dalek` | 3.0.0 | `6ebaa1a2bf1290ab3bfe5a7b771d050ebffab2711c19a81691c683a5144a25de` | Ed25519 verification under ssh-key |  |
| `p256` | 0.14.0 | `d2c9239b2dbc807adbbe147e8cf72ea7450c3a0aabe62cb8e75ff4ec22e1f72a` | ECDSA P-256 verification under ssh-key |  |
| `ecdsa` | 0.17.1 | `b31635845eb6b8be1cc614f7362b617641f5cac177e88da15cc759461c832d53` | under p256 |  |
| `sha2` | 0.11.3 | `820083d430c52864bf834423fc988cbcf61685d6f9d22a765a64e3f6cfe3521c` | report digests in `attest.rs`; hashing in tooling |  |
| `x509-parser` | 0.16.0 | `fcbc162f30700d6f3f82a24bf7cc62ffe7caea42c0b2cba8bf7f3ae50cf51f69` | certificate parsing in `material.rs` (G-SEC) |  |

`ring` 0.17.14 is in `Cargo.lock` only as an optional dependency of `rustls-webpki` 0.103.17: `cargo tree --locked -i ring --target all --all-features -e normal,dev,build` prints nothing, so no build includes it.

Out of process, not shipped, used in differential tests: Go 1.24 `crypto/mlkem`, OpenSSL 3.5.10 (SHA-256-pinned tarball) and `libcrux-ml-kem`/`libcrux-ml-dsa` 0.0.13. They stay as independent references.

## 6. Out of scope

- Implementation correctness, side channels and randomness of the dependencies above.
- Any new cryptographic construction: none is implemented, and none may be before its approval (H-2).
- The P0a privacy, vault and ledger designs.

## Recording a review (the owner only)

Neither the reviewer nor an agent edits the ledger. The reviewer sends the owner what they reviewed, and the owner adds one entry per path to `docs/reviews/LEDGER.toml` in this format ([REVIEW_GATES.md](../../REVIEW_GATES.md)):

```toml
[[review]]
path = "<path from the table>"
sha256 = "<the hash you reviewed>"
gate = "<G-SEC or G-CRYPTO>"
reviewer = "<full name, or the AI review session>"
reviewer_kind = "<human or ai>"
date = <YYYY-MM-DD>
scope = "<what was reviewed, and what was not>"
verified_by = "<owner, confirming the reviewer and the hash>"
```

A finding does not need an entry: send it to the owner. Each fix changes the hash, and the fixed content needs its own review.

## Appendix: commits that changed each path since `1.0.0-rc.1`

For a reviewer who already knows rc.1 (`f64be83`). The ledger binds the review to the whole file, so a reviewer must still read the whole file, not only these commits.

- `crates/aegisq-core/tests/snapshots/classification.txt`:
  - `cccaef6` 2026-12-20: Classifier: a digest size is not an RSA key size (DA-5)
  - `4797dec` 2026-12-20: core: sha384 is SHA-2-384, not a SHA3-84 (DA-4)
