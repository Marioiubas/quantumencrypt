# G-CRYPTO reviewer package: `dev/2.x` at `4cfb9218338a`

Prepared 2026-12-24 by an agent, unreviewed. It replaces the package pinned at `6ee797e` (2026-12-23), which stays here as history. **That package had an AI review on 2026-12-23** ([its summary](../ai/2026-12-23/SUMMARY.md)); this pin holds the fixes. A review of the old content is still valid for the paths marked "same as `6ee797e`". What the author says about each finding is in [RESPONSE.md](../ai/2026-12-23/RESPONSE.md): read it after forming your own view. **This package is not a review.** It pins exactly what a reviewer reads, human or AI, and lists what each path must be checked for. A test run, a fuzzing campaign, a bounded check or the author's own text does not count as review ([REVIEW_GATES.md](../../REVIEW_GATES.md#what-counts-as-a-review)). When this was written, no gated path at this content had a recorded review.

The reviewer is a cryptographer ([PLAN_1.0.md](../../PLAN_1.0.md) 10-01). Four gated paths: the two classification snapshots, and the two files of the experimental signing feature.

## 1. What is pinned

| | |
|---|---|
| Branch | `dev/2.x` |
| Commit | `4cfb9218338a56154aec04c5b9b3787a27619890e1156a852be440da1fdd6785` |
| Version | `1.1.0-dev` |
| Verify at that commit | See [CANDIDATE.md](../../CANDIDATE.md) |
| Hash list | [`dev2x-4cfb921.sha256`](dev2x-4cfb921.sha256): every gated path, `sha256sum` format |

Check the pin yourself before you start. In a clone of the repository:

```bash
git fetch origin dev/2.x
git checkout --detach 4cfb9218338a56154aec04c5b9b3787a27619890e1156a852be440da1fdd6785
git show FETCH_HEAD:docs/review/packages/dev2x-4cfb921.sha256 | sha256sum -c
cargo xtask review-gates --list
```

The hash list is read from the branch, because a commit cannot hold a list of its own hashes. Every line of `sha256sum -c` must read `OK`, and `review-gates --list` must print the same hashes. Read the file that commit holds; the package's own commit and later commits do not count. If you review any other content, record the hash you actually reviewed.

A review is bound to a path's SHA-256. When the file changes, the ledger entry stays as history and the change needs a new review: `cargo xtask review-gates` reports it as "changed since the review".

## 2. The paths

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | `1743b731795965c069958c559f46833ccc32d47832aefd1d3370c7b02a905237` | 608 | changed since rc.1 (3 commits); **changed since** `6ee797e` | not applicable (data) |
| `crates/aegisq-core/tests/snapshots/spellings.txt` | `06b69f8b1be8e415c66b21710904cbffe583830378f2d7eea797fc4918afe13f` | 1882 | new since rc.1 (1 commit); **new** | not applicable (data) |
| `crates/aegisq-report/src/attest.rs` | `be287ed37967e34c068e052a185fefd21081f6b712b4833c00ad35ad0765e327` | 1114 | changed since rc.1 (1 commit); **changed since** `6ee797e` | attest_verify, attest_allowed_signers |
| `crates/aegisq-cli/src/cmd/attest.rs` | `e705a46f08279c0b2e5642bc255fa1b89228f707a9e885e9c60170a77ad2dfd7` | 280 | changed since rc.1 (1 commit); **changed since** `6ee797e` | none (attest_verify covers the `attest.rs` it calls) |

## 3. C-1: the two classification snapshots

**What is asked.** The snapshots are the gate: `crates/aegisq-core/tests/classification_snapshot.rs` renders every classification of `algorithm.rs` and `algorithm/names.rs` into `classification.txt`, and how the names in lists AegisQ did not write are read (IANA and OpenSSL suites, SSH names, the 994 names of the AI review) into `spellings.txt`. The test fails on any drift ([REVIEW_GATES.md](../../REVIEW_GATES.md#the-classification-snapshot)). Both need a review and a ledger entry at the hashes above.

**What was reviewed before.** The ledger holds one review of `classification.txt`: Marios Xenos, 2026-12-13, sha256 `a05e7aabfc6754d1663cab754e7479cd4ef15d88837e98f67644be8934af9709` (v0.7). That entry records the reviewer and the confirming owner as the same person. The AI review of 2026-12-23 read `493e8743…` and asked for changes (C1-F1 to C1-F15).

**What changed since that review.** 30 rows changed, 129 were added, none removed. [REVIEW_STATUS.md](../../REVIEW_STATUS.md#pending-classification-changes) lists the changes by kind, with those that raise a status. See them all with:

```bash
git diff 6ee797e44922 4cfb9218338a -- crates/aegisq-core/tests/snapshots/classification.txt
```

**Questions for the reviewer.**

1. Is each new `quantum-resistant` and `hybrid-pq` row right: SHA-512/256, HashML-DSA, HashSLH-DSA, ML-KEM, ML-DSA and FN-DSA without a parameter set, sntrup4591761x25519-sha512, and the composites?
2. FN-DSA stays `quantum-resistant` although no FIPS 206 is published. Should it?
3. SHAKE128 and UMAC-128 are now `reduced-margin`, as AES-128 is. SHA-224 and the like have level 0. Is NIST IR 8547, Table 8, read correctly?
4. RSA and FFDH strengths follow SP 800-56B r2, Tables 2 and 4 (152 bits for 4096, 200 for 8192). Is a size with no published estimate best left empty?
5. Kyber, Dilithium, SPHINCS+ and Falcon keep their own names and are `reduced-margin`. Is that the right status for drafts?
6. In `spellings.txt`, is any name read as safer than it is? A name with a part that is not understood must be `unknown`.

**What a snapshot review covers** (observation O-1, still true in part): the table and the listed names, not the classifier on all input. `algorithm.rs` and `algorithm/names.rs` are not bound by hash. `spellings.txt` makes the list much longer than before.

## 4. C-2 and C-3: experimental signing

`attest.rs` (in-toto statements, SSHSIG verification through `ssh-key`, the allowed-signers parser) and `cmd/attest.rs` (`aegisq attest`, `aegisq verify`, and the check behind `diff --require-signed`). **Both are largely new at this pin.** The feature is off by default, outside the stability contract, and its output is labelled `UNREVIEWED`. AegisQ never signs and reads no private key.

The AI review of 2026-12-23 ([C2-attest.md](../ai/2026-12-23/C2-attest.md)) asked for changes (C2-F1 to C2-F13) and answered the questions of the [packet for AQ-11 and AQ-12](../AQ11_AQ12_GCRYPTO_PACKET.md). The owner approved fixing what it found, and the checks were built on those answers. **No cryptographic construction was added.** `ed25519-dalek`, already used through `ssh-key`, is now called directly for one check, `is_weak`.

Read with: [design/signing.md](../../design/signing.md), THREAT_MODEL T28, and the fuzz targets `attest_verify` and `attest_allowed_signers`.

**Questions for the reviewer.**

1. Does a statement have exactly one reading: repeated keys at any depth, escaped keys, trailing data, several subjects or digests?
2. Must one allowed-signers line hold the key, the namespace and the principal, and is every line that OpenSSH reads differently an error?
3. Do `--signer`, the order of the declared times and the equal subjects close AQ-12, except for freshness? `verify` cannot show that a report is recent: the time is the signer's word.
4. Are the two exceptions, `--allow-unordered` and `--allow-subject-change`, visible enough?
5. Does every failure exit 1 or 2, and none 0?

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
| `ed25519-dalek` | 3.0.0 | `6ebaa1a2bf1290ab3bfe5a7b771d050ebffab2711c19a81691c683a5144a25de` | Ed25519 verification under ssh-key; `is_weak` in `attest.rs` |  |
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

For a reviewer who already knows rc.1 (`f64be83`). The ledger binds the review to the whole file, so a reviewer must still read the whole file, not only these commits. Merges are left out.

- `crates/aegisq-core/tests/snapshots/classification.txt`:
  - `f82608a` 2026-12-24: Classify an algorithm name only when every part of it is understood
  - `cccaef6` 2026-12-20: Classifier: a digest size is not an RSA key size (DA-5)
  - `4797dec` 2026-12-20: core: sha384 is SHA-2-384, not a SHA3-84 (DA-4)
- `crates/aegisq-core/tests/snapshots/spellings.txt`:
  - `f82608a` 2026-12-24: Classify an algorithm name only when every part of it is understood
- `crates/aegisq-report/src/attest.rs`:
  - `ace4244` 2026-12-24: signed reports: name the signer, one reading, and two inputs that belong together
- `crates/aegisq-cli/src/cmd/attest.rs`:
  - `ace4244` 2026-12-24: signed reports: name the signer, one reading, and two inputs that belong together
