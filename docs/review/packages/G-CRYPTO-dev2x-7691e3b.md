# G-CRYPTO reviewer package: `dev/2.x` at `7691e3bca143`

Prepared 2026-12-26 by an agent, unreviewed. It replaces the package pinned at `328392d` (2026-12-25), which stays here as history. **That one had an AI review on 2026-12-26** ([its summary](../ai/2026-12-26-328392d/SUMMARY.md)): of its 57 paths 28 were approved, 20 had an approval of the same content from before, and changes were asked for in nine. This pin holds the fixes. An approval of the old content still holds for the paths marked "same as `328392d`", and only for those. What the author says about each finding is in [RESPONSE.md](../ai/2026-12-26-328392d/RESPONSE.md): read it after forming your own view. **This package is not a review.** It pins exactly what a reviewer reads, human or AI, and lists what each path must be checked for. A test run, a fuzzing campaign, a bounded check or the author's own text does not count as review ([REVIEW_GATES.md](../../REVIEW_GATES.md#what-counts-as-a-review)). When this was written, none of these paths had a review of this content in the ledger. For all but `attest.rs` an AI approval of it is proposed.

The reviewer is a cryptographer ([PLAN_1.0.md](../../PLAN_1.0.md) 10-01). Six gated paths: the two classification snapshots, the check that a JSON document has one reading, the one that says which kind of report it is, and the two files of the experimental signing feature.

## 1. What is pinned

| | |
|---|---|
| Branch | `dev/2.x` |
| Commit | `7691e3bca1432dcc9927b1383cd8ef44b5518165d9bbf3425926f5df711ed456` |
| Version | `1.1.0-dev` |
| Verify at that commit | See [CANDIDATE.md](../../CANDIDATE.md) |
| Hash list | [`dev2x-7691e3b.sha256`](dev2x-7691e3b.sha256): every gated path, `sha256sum` format |

Check the pin yourself before you start. In a clone of the repository:

```bash
git fetch origin dev/2.x
git checkout --detach 7691e3bca1432dcc9927b1383cd8ef44b5518165d9bbf3425926f5df711ed456
git show FETCH_HEAD:docs/review/packages/dev2x-7691e3b.sha256 | sha256sum -c
cargo xtask review-gates --list
```

The hash list is read from the branch, because a commit cannot hold a list of its own hashes. Every line of `sha256sum -c` must read `OK`, and `review-gates --list` must print the same hashes. Read the file that commit holds; the package's own commit and later commits do not count. If you review any other content, record the hash you actually reviewed.

A review is bound to a path's SHA-256. When the file changes, the ledger entry stays as history and the change needs a new review: `cargo xtask review-gates` reports it as "changed since the review".

## 2. The paths

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | `a51a108bf968b5895adda05c6907284d072759e9605bbda062a463cf2f16b151` | 1015 | changed since rc.1 (7 commits); same as `328392d` | not applicable (data) |
| `crates/aegisq-core/tests/snapshots/spellings.txt` | `0b5a41c9d0afbaf1b2490427b8cd63b3aa7fc6cda804f03cd20a57f0b425aebf` | 1995 | new since rc.1 (5 commits); same as `328392d` | not applicable (data) |
| `crates/aegisq-core/src/one_reading.rs` | `d216139af67d14745debb0e88c01f8e8a43805c906d71692288e43c29731d52f` | 230 | new since rc.1 (3 commits); same as `328392d` | attest_verify, acvp_json, external_reply |
| `crates/aegisq-policy/src/document.rs` | `4994776634d7a424366900b54a8555fa70bbd0729ef72903d6c2f74e46a9edfe` | 72 | new since rc.1 (1 commit); same as `328392d` | attest_verify in part |
| `crates/aegisq-report/src/attest.rs` | `23bc865529323aa8e353a50013c425ceff74e89122a3580902d27d5b06e794c5` | 1365 | changed since rc.1 (5 commits); **changed since** `328392d` | attest_verify, attest_allowed_signers |
| `crates/aegisq-cli/src/cmd/attest.rs` | `8fdec676b5636364886494a29b07b3e1820b5403443bc5dd7ec56d3d607fb764` | 441 | changed since rc.1 (5 commits); same as `328392d` | none (attest_verify covers the `attest.rs` it calls) |

## 3. C-1: the two classification snapshots

**What is asked.** The snapshots are the gate: `crates/aegisq-core/tests/classification_snapshot.rs` renders every classification of `algorithm.rs` and `algorithm/names.rs` into `classification.txt`, and how the names in lists AegisQ did not write are read (IANA and OpenSSL suites, SSH names, the 994 names of the AI review) into `spellings.txt`. The test fails on any drift ([REVIEW_GATES.md](../../REVIEW_GATES.md#the-classification-snapshot)). Both need a review and a ledger entry at the hashes above.

**What was reviewed before.** The ledger holds one review of `classification.txt`: Marios Xenos, 2026-12-13, sha256 `a05e7aabfc6754d1663cab754e7479cd4ef15d88837e98f67644be8934af9709` (v0.7). That entry records the reviewer and the confirming owner as the same person. The AI review of 2026-12-23 read `493e8743…`, that of 2026-12-24 read `1743b731…`, those of 2026-12-25 read `5599b4d6…` and `710307ad…`, and that of 2026-12-26 read the content at this pin and approved both files.

**What changed since the last review.** Nothing in either file. The code beside them did: `algorithm.rs` now also ranks curves and parameter sets by strength, for `diff`.

**Questions for the reviewer.**

1. DSA is `classically-broken` at every size, and the documents say that this status means broken or withdrawn. Is that right for `DSA-2048` and `DSA-3072`, which SP 800-131A Rev. 2 still accepts?
2. A name with a part that is not understood must be `unknown`: digests beside a pre-hash name, unread parts of a TLS suite, `AES-192-XTS`. Is any name still read as safer than it is?
3. Long DSA keys have 128 bits of classical strength at most. Is that the right limit?
4. FN-DSA stays `quantum-resistant` although no FIPS 206 is published, and the status of the older sntrup hybrids is open too. Both wait for the owner.
5. `HMAC-RIPEMD-160` is `reduced-margin`, and a short tag (`HMAC-SHA256-32`) does not lower the status (CB-7). The owner has not decided either.

**What a snapshot review covers** (observation O-1, still true in part): the table and the listed names, not the classifier on all input. `algorithm.rs` and `algorithm/names.rs` are not bound by hash. The full row of every name in `spellings.txt` is in `classification.txt`.

## 4. C-2, C-3 and C-4: experimental signing

`attest.rs` (in-toto statements, SSHSIG verification through `ssh-key`, the allowed-signers parser), `cmd/attest.rs` (`aegisq attest`, `aegisq verify`, and the check behind `diff --require-signed`) and `one_reading.rs` (repeated keys, and keys that differ only in case). The feature is off by default, outside the stability contract, and its output is labelled `UNREVIEWED`. AegisQ never signs and reads no private key.

`policy/src/document.rs` says which kind of report a document is, for `diff`, `attest`, `verify` and `policy check` alike. The last review approved `cmd/attest.rs` and `document.rs`, and asked for changes in `attest.rs` (CA-1): the names of the fields of a report were built again for every line of a file. They are built once now. **No cryptographic construction was added.** `ed25519-dalek`, already used through `ssh-key`, is called directly for one check, `is_weak`.

Read with: [design/signing.md](../../design/signing.md), THREAT_MODEL T28, and the fuzz targets `attest_verify` and `attest_allowed_signers`.

**Questions for the reviewer.**

1. Does a statement, and the report under it, have exactly one reading: repeated keys at any depth, escaped keys, keys that differ only in case, trailing data?
2. `verify` and `diff --require-signed` refuse a report that repeats a key. JSON Lines are checked line by line. A signed file that starts as JSON does and cannot be read as JSON is refused; a table or Markdown passes. Is that the right line?
3. `--before-sha256` names the baseline. Without it the output says that any earlier signed report passes. Is that text enough, or must it refuse?
4. Must one allowed-signers line hold the key, the namespace and the principal, and is every line that OpenSSH reads differently an error?
5. Does every failure exit 1 or 2, and none 0? A closed standard output is the one known exception to the text, not to the status (V5-5, [signing.md](../../design/signing.md)).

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
  - `69bfc37` 2026-12-25: Mask more forms of secrets, find more private keys, rate unread digests
  - `45048e2` 2026-12-25: Discovery: a DSA key is reported with its size
  - `5cc836f` 2026-12-25: Read calls, imports and settings that were silently missed
  - `49b3824` 2026-12-24: Read every part of an algorithm name, and render all of it in the snapshot
  - `f82608a` 2026-12-24: Classify an algorithm name only when every part of it is understood
  - `cccaef6` 2026-12-20: Classifier: a digest size is not an RSA key size (DA-5)
  - `4797dec` 2026-12-20: core: sha384 is SHA-2-384, not a SHA3-84 (DA-4)
- `crates/aegisq-core/tests/snapshots/spellings.txt`:
  - `69bfc37` 2026-12-25: Mask more forms of secrets, find more private keys, rate unread digests
  - `45048e2` 2026-12-25: Discovery: a DSA key is reported with its size
  - `5cc836f` 2026-12-25: Read calls, imports and settings that were silently missed
  - `49b3824` 2026-12-24: Read every part of an algorithm name, and render all of it in the snapshot
  - `f82608a` 2026-12-24: Classify an algorithm name only when every part of it is understood
- `crates/aegisq-core/src/one_reading.rs`:
  - `4ac8d5c` 2026-12-25: Signed diffs: a named baseline, and one reading also in another case
  - `c10d9c8` 2026-12-24: bench: one reading of vector sets and provider answers
  - `a1adfd2` 2026-12-24: attest: refuse keys that differ in case, odd key lines and large heads
- `crates/aegisq-policy/src/document.rs`:
  - `cc8224c` 2026-12-25: Fix the findings of the ninth review in reports, rules, probe and data policy
- `crates/aegisq-report/src/attest.rs`:
  - `cc92a8e` 2026-12-26: Read sizes, curves and versions of foreign CBOMs by family, and ask old servers for both keys
  - `cc8224c` 2026-12-25: Fix the findings of the ninth review in reports, rules, probe and data policy
  - `4ac8d5c` 2026-12-25: Signed diffs: a named baseline, and one reading also in another case
  - `a1adfd2` 2026-12-24: attest: refuse keys that differ in case, odd key lines and large heads
  - `ace4244` 2026-12-24: signed reports: name the signer, one reading, and two inputs that belong together
- `crates/aegisq-cli/src/cmd/attest.rs`:
  - `cc8224c` 2026-12-25: Fix the findings of the ninth review in reports, rules, probe and data policy
  - `76a70e3` 2026-12-25: Policy hints: no hint about a name that the rule also has in AegisQ's spelling
  - `4ac8d5c` 2026-12-25: Signed diffs: a named baseline, and one reading also in another case
  - `c7a03ee` 2026-12-24: diff: match by identity, notice a smaller scope, say what signatures show
  - `ace4244` 2026-12-24: signed reports: name the signer, one reading, and two inputs that belong together
