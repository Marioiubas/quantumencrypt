# AegisQ code review input, received 2026-12-14

Source: provided by the owner (Marios Xenos) in the development session on 2026-12-14. The reviewer's name and independence are **not recorded here**. Until the owner records a named, independent human reviewer (and, for G-CRYPTO, a cryptographer) in `docs/reviews/LEDGER.toml` against exact file hashes, this document is review *input*, not a recorded review. Its disposition for the two G-CRYPTO files is **changes requested**: it approves nothing.

The review baseline is not stated; it was received when dev/2.x was at `2bddd9f`. Each finding is checked against the current code before any change (section 7).

The reviewer's own framing: some findings are directly visible implementation defects; others are security requirements for future integration, or candidates that need a regression test. They are not 16 confirmed exploitable vulnerabilities.

## 1. Most important findings

| ID | Priority | Finding |
|---|---|---|
| AQ-01 | High | Policy waivers can produce a transformation-required outcome without a complete transformation plan. |
| AQ-02 | High (candidate) | Policy decision ranking may discard distinct transformation obligations when combining decisions. |
| AQ-03 | High | Missing runtime counters do not trigger configured limits. Production enforcement needs authoritative counters. |
| AQ-05 | High | The external benchmark provider uses an unbounded response queue, creating memory-exhaustion risk. |
| AQ-06 | High | Incomplete CBOM imports and duplicate identities can undermine evidence comparisons. |
| AQ-12 | High (integration) | A valid report signature does not establish freshness, deployment authorization or the required signer role. |
| AQ-08 | Medium to high | Filesystem checks followed by separate file opens introduce race conditions. |
| AQ-11 | Medium to high | Attestation JSON parsing needs stricter duplicate-field handling and semantic validation. |

## 2. Policy engine (the reviewer's biggest concern)

Files: `crates/aegisq-policy/src/data/format.rs`, `resolve.rs`, `engine.rs`, `replay.rs`.

AegisQ is expected to take part in Noetform Trust's decisions about whether data may be transmitted, transformed or processed, so an incorrect policy decision could affect the whole platform.

Required enforcement behaviour: stop treating policy decisions as merely ranked outcomes. An authorization decision should carry its complete obligations: destination, transformation requirements, data classification, credential scope, limits and policy provenance. A decision must not become executable simply because its outcome is allow-with-transform.

## 3. Cryptographic review

| File | Assessment |
|---|---|
| `crates/aegisq-report/src/attest.rs` | Changes requested |
| `crates/aegisq-cli/src/cmd/attest.rs` | Changes requested |

Good choices noted: an established SSH signature implementation, namespace verification, allowed-signer checks, and verification against the exact report bytes. The reviewer did not establish a cryptographic primitive failure or a signature-forgery vulnerability in the inspected code.

The main concern is authenticity versus authorization:

| A valid signature can establish | It does not by itself establish |
|---|---|
| Integrity of the signed bytes | Accuracy of the report |
| Possession of an authorized signing key | Authorization to deploy a particular model |
| Authenticity relative to a configured trust store | Freshness of the evidence |
| Signature namespace | Compliance with the current policy |
| Cryptographic verification | Independent security approval |

For Noetform, evidence needs both cryptographic authenticity and contextual authorization before it can influence deployment decisions.

## 4. Remaining findings

| ID | Area | Required improvement |
|---|---|---|
| AQ-04 | Policy replay | Compare complete security obligations and fixture identities, not just outcome labels |
| AQ-07 | Network probing | Introduce absolute end-to-end deadlines |
| AQ-09 | OCI discovery | Verify content digests rather than relying on declared digest paths |
| AQ-10 | SSH discovery | Strengthen packet completeness and structural validation |
| AQ-13 | Allow-list parsing | Bound file sizes, entry counts and processing complexity |
| AQ-14 | MCP discovery | Distinguish mutable version tags from immutable dependencies |
| AQ-15 | Cryptographic benchmarks | Strengthen ACVP input validation and test-vector identity |
| AQ-16 | Key-material discovery | Eliminate potentially excessive parser work and improve malformed-input tests |

## 5. Practices the reviewer noted as sound

Private-key recognition does not record private key contents. Archive scanning generally works without extracting untrusted archives onto the filesystem. Several parsers have explicit resource limits. Network probing uses allow-listed targets. Experimental cryptographic functionality is marked as unreviewed. Most concerns are about composition, evidence integrity, resource exhaustion and enforcement boundaries, not a need to redesign AegisQ.

## 6. Remediation order (the reviewer's)

1. Policy correctness: AQ-01, AQ-02, AQ-03, AQ-04.
2. Evidence integrity and cryptographic authorization: AQ-06, AQ-11, AQ-12.
3. Resource exhaustion and filesystem safety: AQ-05, AQ-07, AQ-08, AQ-13, AQ-16.
4. Discovery and protocol accuracy: AQ-09, AQ-10, AQ-14, AQ-15.

## 7. Triage against the code

Checked read-only against `2bddd9f` by agents working in this repository. This is an agent triage, not an independent review: it confirms or narrows each finding and points at code, and it approves nothing. Line numbers refer to `2bddd9f`. Severity in the last column is the triage's own reading where it differs from the reviewer's.

| ID | Verdict | Where and how | Proposed fix | Note |
|---|---|---|---|---|
| AQ-01 | Confirmed | A flow waiver whose `grant.outcome` is `allow-with-transform` turns deny or reroute into allow-with-transform with an empty transform list (`aegisq-policy` format.rs:2120-2125, engine.rs:927, 934-938). The resolver reference model (resolve.rs:1273-1278) does the same, so the property tests agree with the bug | Deny with rule `aegisq.transform-missing` whenever the outcome is allow-with-transform and the list is empty; require `grant.transform` or reject the grant | |
| AQ-02 | Confirmed, different mechanism | (a) The tie-break `>=` at engine.rs:1142 lets the higher-class decision replace a lower one including its transforms: flows `t-internal-dropfield` (drop-field) and `t-conf-uncat-redact` (redact) to the same destination; adding an email detection loses drop-field. This breaks the W1-19e promise that a detection never loosens. (b) `Decision.transforms` is `Vec<TransformKind>` and loses per-transform categories | Merge transforms among applicable decisions and deny when they cannot be merged; carry (kind, categories, source flow). Extend the W1-19e property test, which missed (a) | |
| AQ-03 | Confirmed | engine.rs:953 treats a missing counter as not exceeded | A matching limit with no counter applies `on_exceed`, or denies with `aegisq.counter-missing` | |
| AQ-04 | Partly confirmed | `check()` compares transform and `reroute_to`, but only `outcome` is mandatory (fixture.rs:293-304). Waivers, the full rules list and categories are never compared; the baseline `Compared` ignores effective class, mode, waivers and rules; cases match by id only | Require `expect.transform` and `reroute_to` where the outcome implies them; add `expect.waivers`; extend `Compared` with a hash of the decision facts | |
| AQ-05 | Confirmed | `aegisq-bench` providers/external.rs:426 uses an unbounded `mpsc::channel()`; the stdout thread (:438-452) queues every line whether or not a request is outstanding. Repro: a helper that floods after its first answer grew the parent from 2.6 MB to 1.43 GB in 2 s | `mpsc::sync_channel(1)`; optionally treat an unsolicited line as a protocol error | Medium: the helper already runs as the user, but the module treats helper output as untrusted |
| AQ-06 | Confirmed | cbom_in.rs: one `aegisq:occurrenceIdentity` switches to exact mode and drops unidentified components (612-614, 481-483); a malformed `cryptographic_asset` is skipped (538-540); a duplicate bom-ref is first-wins (349-351, 450); a duplicate fingerprint is last-wins (diff.rs:509-510). In each case a remaining RSA finding shows as resolved and `policy check` passes; `policy check` does not print `snapshot.notes` (cmd/policy.rs:97) | Return `CbomError::Invalid` for these inputs, or mark the snapshot incomplete and fail the gate on it; print the notes | High, as the reviewer says |
| AQ-07 | Partly confirmed | SOCKS, STARTTLS and legacy TLS already enforce a whole-message deadline. Unbounded: the rustls handshake loop (`aegisq-probe` tls.rs:144-147), the SSH banner, packet and KEXINIT reads (ssh.rs:38-49, 88-97, 114-117), and `probe_one` (lib.rs:338-430) has no per-target budget. Repro: one byte per 60 ms against a 100 ms timeout held an SSH probe for 9 s | Deadline reader (reuse `ByDeadline`) for TLS and SSH; per-target budget in `probe_one` | Medium: an allow-listed hostile server can stall a sequential run |
| AQ-08 | Partly confirmed | Walker (`aegisq-discovery` lib.rs): type and size come from lstat (:382, :403), then `std::fs::read(path)` (:414) follows a swapped symlink with no cap; a FIFO hangs it. `ai/user_configs.rs:254` opens before the fstat check, so a FIFO blocks. `binary/oci.rs:735-756` reopens by path without a dev/ino check. `cmd/mod.rs:93` follows a symlinked `aegisq.toml`, read uncapped (`aegisq-policy` config.rs:134) | Open with `O_NOFOLLOW` and `O_NONBLOCK`, fstat the handle, require a regular file under the limit, read through `take(max+1)`, use one handle for sniff and read | Low to Medium: needs write access to the tree during the scan |
| AQ-09 | Confirmed, documented | oci.rs:23 says digests are labels; blobs are never hashed | Hash blobs; label a mismatch `unverified:` | |
| AQ-10 | Partly confirmed | ssh.rs parses 6 of 10 name-lists, does not check padding or alignment, accepts trailing bytes and empty names. Also found: the client-to-server cipher and MAC lists are discarded (ssh.rs:80, 82; lib.rs:691 reports server-to-client only), so a server offering `3des-cbc` or `hmac-md5` only client-to-server gets a clean report | Parse all ten lists strictly; report both directions | The direction gap is a false negative and is the more important part |
| AQ-11 | Partly confirmed | Known fields reject duplicates, but `SubjectIn.digest` is a `BTreeMap` (attest.rs:232) where a duplicate key is last-wins; the predicate is never parsed (221-227); `subject.name` is not read; the comment at 247-248 over-claims | Duplicate-key rejection, `deny_unknown_fields`, exactly one subject matching the report file name, strict predicate | `attest.rs` is G-CRYPTO with changes requested: report only, no code change before review |
| AQ-12 | Confirmed as a requirement for future integration | No principal match (attest.rs:549-566), no freshness, no binding to the diff inputs; `diff --require-signed` accepts replay, swapped inputs and other signers (cmd/diff.rs:60-64). ROADMAP.md:39 and signing.md:7 over-claim; signing.md and T28 have no replay or freshness row | Wording fixes in ROADMAP.md and signing.md can go ahead; the verification changes are G-CRYPTO | G-CRYPTO files: report only |
| AQ-13 | Confirmed | allow.rs:376 reads uncapped with no entry limit; duplicate detection is quadratic with string formatting (:337, :363); `select` and `matching` (:384-412) are requests × targets. 8,000 entries took 8.4 s, 32,000 took 152 s | Cap the file (about 1 MiB) and entries (about 4,096 targets, 64 proxies); key duplicates and matching on a `HashMap` | Low: operator-written input |
| AQ-14 | Confirmed | mcp.rs:765-775, 914-917: npx `pkg@1` and `@scope/pkg@2` count as pinned; any non-`latest` Docker tag counts as pinned; `contains("@sha256:")` accepts a malformed digest | npx pinned only with a full semver; Docker pinned only with `@sha256:` and 64 hex digits | |
| AQ-15 | Partly confirmed | `--vectors DIR` sets have no hash or manifest check; a missing `tcId` becomes 0; duplicate ids and empty groups are accepted; ML-DSA `signatureInterface` and `preHash` defaults inflate the pass count; a set-level skip exits 0 | Manifest with hashes for vector sets; reject missing or duplicate ids and empty groups; no defaults for interface fields; a skip is not a pass | |
| AQ-16 | Confirmed | material.rs:132 counts lines from the start of the text for every PEM block. A 2 MiB file of empty certificate blocks took 11.2 s and produced no findings; many such files multiply it | Count lines incrementally from the previous block; optionally cap blocks and findings per file | Low to Medium |

### Proposed order of work

1. Policy correctness, fail closed, each with a regression test that fails before the fix: AQ-01, AQ-03, AQ-02, AQ-04.
2. Evidence integrity outside the gated files: AQ-06, then the ROADMAP.md and signing.md wording for AQ-12.
3. Resource and filesystem: AQ-05, AQ-07, AQ-08, AQ-16, AQ-13.
4. Discovery: AQ-10 (direction gap first), AQ-14, AQ-15, AQ-09.
5. AQ-11 and the verification part of AQ-12 wait for the G-CRYPTO review of `attest.rs` and `cmd/attest.rs`.

Changes to G-SEC paths still need the owner's review entries in `docs/reviews/LEDGER.toml` after they land; agents do not add them.

### Remediation status

Agent-written fixes; none is reviewed. Most files changed are G-SEC paths (policy engine and loaders, `cbom_in.rs`, the probe, `acvp.rs`, `providers/external.rs`, `oci.rs`, `user_configs.rs`), so each needs an owner ledger entry after review. Each fix has a test that fails on the code before it, except where noted.

| ID | Status | Commit subject |
|---|---|---|
| AQ-01 | Fixed: the grant is refused at parse time; the engine and the reference model skip it | `fix(policy): a flow waiver cannot grant allow-with-transform (AQ-01)` |
| AQ-02 | Part (a) fixed: equal decisions across classes combine their transforms, and conflicting reroutes deny. Part (b), the categories each transform covers, is open | `fix(policy): equal decisions across classes keep every transform (AQ-02)` |
| AQ-03 | Fixed: a missing counter counts as exceeded | `fix(policy): a missing counter does not pass a velocity limit (AQ-03)` |
| AQ-04 | Fixed for effects, waivers, categories and the baseline's decision facts. Which transform covers which category is not compared, because decisions do not record it (AQ-02(b)) | `fix(policy): policy test checks effects, waivers and the baseline's decision facts (AQ-04)`, `fix(policy): policy test checks and compares categories (AQ-04)` |
| AQ-05 | Fixed: the response queue holds one line, so a flooding helper blocks instead of growing memory | `fix(bench): bound an external provider's response queue (AQ-05)` |
| AQ-06 | Fixed: duplicate bom-refs and fingerprints, cryptoProperties on another component type, and unidentified components in exact mode are refused; `policy check` prints the snapshot notes | `fix(report): refuse a CBOM that can only be read in part (AQ-06)` |
| AQ-07 | Fixed: the TLS handshake and the SSH banner and KEXINIT finish within one timeout, and a target's whole probe within four (`TARGET_BUDGET_TIMEOUTS`); one that runs out is reported as failed with no findings | `fix(probe): one deadline per TLS handshake and SSH exchange (AQ-07)`, `fix(probe): a time budget for each target's whole probe (AQ-07)` |
| AQ-08 | Fixed for the walker, OCI layout files, `--ai-user-configs` and the auto-loaded `aegisq.toml` (a link is refused; policy files capped at 1 MiB). The walk and OCI layout reads go by directory handle (`cap-std`, owner-approved dependency), so a directory swapped for a link mid-walk is refused; a test swaps one during the walk, and the same swap under the old `walkdir` walk read the file outside the tree. `--ai-user-configs` still opens by path with a same-file check | `fix(discovery): read what was checked, through one handle (AQ-08)`, `fix(discovery): walk directories by handle, so a swapped directory is not followed (AQ-08)` |
| AQ-09 | Fixed: each layer, manifest and nested index is hashed; a layer that does not match, or one named by a manifest or index that does not match, is labelled `unverified:`. The top `index.json` and a `docker save` `manifest.json` have no digest to check | `fix(discovery): check image layers against their digests (AQ-09)`, `fix(discovery): check image manifests and indexes against their digests (AQ-09)` |
| AQ-10 | Fixed: both directions of ciphers and MACs are reported, and the KEXINIT and its packet are read whole and strictly | `fix(probe): report SSH ciphers and MACs both ways, read KEXINIT whole (AQ-10)` |
| AQ-11 | Not started: `attest.rs` is G-CRYPTO with changes requested | |
| AQ-12 | Wording fixed in ROADMAP.md, signing.md and THREAT_MODEL T28. Verification changes wait for G-CRYPTO review | `docs(signing): state what a signed report does not show (AQ-12 wording)` |
| AQ-13 | Fixed: 1 MiB, 4,096 targets and 64 proxies; duplicates and requests by lookup | `fix(probe): cap the allow-list and match by lookup (AQ-13)` |
| AQ-14 | Fixed: npx pinned only with one exact version, Docker only with a `@sha256:` digest of 64 hex digits | `fix(discovery): count only exact versions and digests as MCP pins (AQ-14)` |
| AQ-15 | Fixed: tcId, tgId and empty-group checks; no interface defaults; unrunnable sets refused; a `MANIFEST.json` in `--vectors DIR` is checked (without one, a warning). The runnable and manifest tests use new interfaces, so only the parser tests were run against the old code | `fix(bench): check ACVP vector sets before their cases count (AQ-15)` |
| AQ-16 | Fixed: PEM block lines are counted on from the previous block; reported lines unchanged | `fix(discovery): count PEM block lines on from the previous block (AQ-16)` |
