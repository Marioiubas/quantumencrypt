# G-SEC reviewer package: `dev/2.x` at `6ee797e44922`

Prepared 2026-12-23 by an agent, unreviewed. It replaces the package pinned at `f8f01a7` (2026-12-22), which stays here as history: a review of that content is still valid for the paths marked "same as `f8f01a7`". **This package is not a review.** It pins exactly what a reviewer reads, human or AI, and lists what each path must be checked for. A test run, a fuzzing campaign, a bounded check or the author's own text does not count as review ([REVIEW_GATES.md](../../REVIEW_GATES.md#what-counts-as-a-review)). When this was written, no gated path at this content had a recorded review.

The reviewer is a security reviewer of untrusted-input parsers and network behaviour ([PLAN_1.0.md](../../PLAN_1.0.md) 10-01). 39 paths in 10 review units. Units U5 and U10 are experimental, outside the 1.0 contract, and could be reviewed separately.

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

## 2. Review units

### U1. Key and certificate material in scanned files

Threat model rows: T1, T5 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: X-1, X-2 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Private keys are recognised by their header line only and their contents never read (X-1); certificate and key parsing of untrusted bytes through x509-parser 0.16 (T5). The 2026-12-08 `jar` and `oci` finding (a PEM header line reaching reports) was fixed in `8d669b1`; its regression inputs are in the fuzz corpus. Since rc.1: PEM block lines are counted on from the previous block (AQ-16); RSA public keys that do not decode, RSA-PSS sizes, OpenSSH certificates, their authorities and signatures, and damaged SSH keys of every type (C29, C32, C33, C34). That last group has a guide of its own, with the diff to read, the questions and the negative controls: [SSH-RSA-C29-C34-dev2x-f8f01a7.md](SSH-RSA-C29-C34-dev2x-f8f01a7.md). It pins the last package; the only later change is that a private key label over 64 characters is left out of the finding. Check that the finding itself is still reported.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/material.rs` | `ed14e38fd18065fc9d9702912e6f83dd66fb1bf50e0f0108a3588e19ce92b6f4` | 611 | changed since rc.1 (8 commits); **changed since** `f8f01a7` | material_der, material_pem, material_ssh_keys |

### U2. Source syntax analysis (tree-sitter, C parsers)

Threat model rows: T5b ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-4, D-5, D-6 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Untrusted source passed to C parsers within the 2 MiB size cap and the parse budget; iterative walks; which nodes count as calls, strings and comments; constants and wrappers followed within one file and one level. A crash inside the C parsers is not contained by `catch_unwind` (PERFORMANCE.md). Changes since rc.1: the string and comment distinction (W1 scaffold), AI SDK call sites, and helper following behind `experimental-helpers` (DA step 5b, off by default). New since the last package: an identifier without text is never bound, and the clock is read every 16 nodes, because the limit of 750 ms did not hold. Look for loops whose single step still has no bound.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/ast/mod.rs` | `238077a7676cc63a1c752da561777b9b04cebcbde0d0be4f558d2b7914fb4b2a` | 1135 | changed since rc.1 (5 commits); **changed since** `f8f01a7` | every ast_* target |
| `crates/aegisq-discovery/src/ast/python.rs` | `1df8417a9490ba50b692f75fbf8706ef97e097f5e0853b876424a49ee6312829` | 134 | changed since rc.1 (2 commits); same as `f8f01a7` | ast_python |
| `crates/aegisq-discovery/src/ast/java.rs` | `1b5e7a0449c5e632b15a66c99891e4622f98ddbb0d6b262a1d6fece19ab2fb79` | 73 | unchanged since rc.1 (0 commits); same as `f8f01a7` | ast_java |
| `crates/aegisq-discovery/src/ast/go.rs` | `93e2480d98f4c5467a14a8136e687e55dad4369fb222d3294b6ce8fd420612de` | 87 | unchanged since rc.1 (0 commits); same as `f8f01a7` | ast_go |
| `crates/aegisq-discovery/src/ast/typescript.rs` | `4d16780031cf1b62fcea98f036c9080cfc78a9a1366d89ed68f7dcecdc79d89b` | 407 | changed since rc.1 (1 commit); same as `f8f01a7` | ast_ts |
| `crates/aegisq-discovery/src/ast/csharp.rs` | `e29585e2d26b3df7e43c21fb8f3c1ac6aa5656553d8a8ba8f67c0f830d065b11` | 479 | unchanged since rc.1 (0 commits); same as `f8f01a7` | ast_csharp |
| `crates/aegisq-discovery/src/ast/rust.rs` | `cfa9478cd14b724ca84efef07ce1b76d404f47621748152f40d3b31d262f6ddb` | 550 | unchanged since rc.1 (0 commits); same as `f8f01a7` | ast_rust |
| `crates/aegisq-discovery/src/ast/wrappers.rs` | `4e0e0094ca6bab008f8d5764dff6be514c64c5d19fa4cd379ed24b21b69c69a6` | 860 | changed since rc.1 (5 commits); **changed since** `f8f01a7` | ast_wrappers |

### U3. Archives, images and binaries

Threat model rows: T31, T32 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-2, D-5, X-5 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Entry, decompressed-byte and ratio limits; encrypted members skipped; entry names and digests never used as paths; links recorded and never followed; content skipped inside an archive, layer or executable counted as a coverage failure. Since rc.1: image layers, manifests and indexes checked against their digests (AQ-09), files read through one handle and directories walked by handle (AQ-08), the coverage failure (DA-6), and key stores and class files on disk through the same code (C30, C31: check that no byte of a key store reaches an output, T32). New since the last package: a layer path with a control character is refused, and a long section name or key label is left out of the evidence.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/binary/elf_pe.rs` | `61bde85ec0cc67272a4d4fb01e545fd0c91b26d371185453151679f7d6b0e66b` | 1035 | changed since rc.1 (2 commits); **changed since** `f8f01a7` | elf_pe |
| `crates/aegisq-discovery/src/binary/archive.rs` | `6beb23b579c932c5c8179fc4158349925d34a194f6b017ea9903c36b8fe2da96` | 404 | changed since rc.1 (1 commit); same as `f8f01a7` | jar |
| `crates/aegisq-discovery/src/binary/jar.rs` | `5027f591bdfaa1025418a74802f77507818f8a226e04c6995d79080c6e7314ee` | 684 | changed since rc.1 (4 commits); same as `f8f01a7` | jar |
| `crates/aegisq-discovery/src/binary/oci.rs` | `0ef1f1db46f493d760ded0614e4f8fac5f8728bbcac054973ca7c6bda832530b` | 1714 | changed since rc.1 (7 commits); **changed since** `f8f01a7` | oci |

### U4. Cloud KMS exports and Terraform

Threat model rows: T33 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: X-4 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Field allow-lists; values kept only as plausible key-spec names or identifiers; Terraform state skipped unless `--include-tfstate`; parse errors reported by position only. New in this package: the changed copy of the HCL parser ([vendor/README.md](../../../vendor/README.md)). Compare `expr.rs` with the published file (`vendor/UPSTREAM.sha256`), and check that only the time of a failed parse changed: not what is accepted, the tree or the error.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/kms/terraform.rs` | `0d8b22917dc8afc63a07d983ca8620fe333e16a7493182759b0dc64314f65df7` | 964 | changed since rc.1 (1 commit); **changed since** `f8f01a7` | hcl |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | `5c1cfafa4b6d7bdfc37620361895c7255d91e6f48c06a493662319f09f690d18` | 1044 | changed since rc.1 (1 commit); same as `f8f01a7` | kms_json |
| `vendor/hcl-edit/src/parser/expr.rs` | `113a360e14ceacdce52b2d50600286f1e2ed5300bba3b4df0b6ea4f1880adc50` | 953 | new since rc.1 (1 commit); **not in the last package** | hcl |

### U5. AI asset discovery (`experimental-ai`, outside 1.0)

Threat model rows: T38, T43, T44 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: X-3, X-5 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

New since rc.1 and never reviewed. MCP configuration field allow-list and typed visitors; per-user configuration locations, symbolic links refused; AI SDK call sites, base-URL routes and the exact-host `gateway` rule. A credential found here must reach no output (X-3).

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/ai/mcp.rs` | `ea0c13bacbc7e3b1859b93a32321662e9e7c8ec504af8090b4095046df55e1b5` | 1562 | new since rc.1 (4 commits); same as `f8f01a7` | mcp_config |
| `crates/aegisq-discovery/src/ai/user_configs.rs` | `4b0105de37a17cb17d1c61dda635fc5af5a8166312370e2ffd1eb430e94fcaee` | 402 | new since rc.1 (2 commits); same as `f8f01a7` | none |
| `crates/aegisq-discovery/src/ai/callsite.rs` | `9b20bffb0687ff97a5b45eaf98a69788ea59294bf9a7cc8d2a1b2d626c7f2b43` | 1592 | new since rc.1 (3 commits); same as `f8f01a7` | none (ai_endpoint_url covers `ai/endpoint.rs`, which it calls) |

### U6. Network probe

Threat model rows: T8, T13, T14, T15, T16, T34 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: H-3 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Which endpoints may be contacted (allow-list), exactly what is sent, bounded replies. The TLS verifier records certificates without validating trust; it must stay unavailable to anything but the probe (H-3), and the gateway must never inherit it.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-probe/src/allow.rs` | `8e89db5ad3ec23a89c5911fc86177e68e0200c5d95d97b684846429725235553` | 586 | changed since rc.1 (1 commit); same as `f8f01a7` | allow_list |
| `crates/aegisq-probe/src/lib.rs` | `57164833099d4a4f035c48464aade92f4fdb83a8301ac2283ae00de2eec81f72` | 1009 | changed since rc.1 (2 commits); same as `f8f01a7` | none |
| `crates/aegisq-probe/src/tls.rs` | `2cc1562a2136ce9580984ddb10e9deabd3722e6076ba0f9d66a50bfd69d190aa` | 220 | changed since rc.1 (1 commit); same as `f8f01a7` | none (the handshake is rustls and AWS-LC) |
| `crates/aegisq-probe/src/ssh.rs` | `ed31205e4de61dadfcfb7ae59c28e1205f891288dba05ec8dc780fce934c64d3` | 338 | changed since rc.1 (2 commits); same as `f8f01a7` | probe_ssh |
| `crates/aegisq-probe/src/legacy.rs` | `bfe9c2e2c75d8c1c58e64022faabf2ca2833858de04d78763f3cc3d31dcd2b1a` | 514 | changed since rc.1 (1 commit); same as `f8f01a7` | server_hello |
| `crates/aegisq-probe/src/socks.rs` | `6d79f20da7ecfdd3192cf07c4e8992575ba52a44fa436609150fb98d102c6b28` | 428 | unchanged since rc.1 (0 commits); same as `f8f01a7` | socks_reply |
| `crates/aegisq-probe/src/starttls/mod.rs` | `04f0c959ccd08ab8f13b53d7f55707af2e663f986ac285f0ec75437a60afbf6d` | 323 | unchanged since rc.1 (0 commits); same as `f8f01a7` | smtp_reply |
| `crates/aegisq-probe/src/starttls/smtp.rs` | `c15abdaa1a4844e7f83ba888fe1b27a2a92748c9228f3a7a285ecf8a2406505a` | 101 | unchanged since rc.1 (0 commits); same as `f8f01a7` | smtp_reply |
| `crates/aegisq-probe/src/starttls/ldap.rs` | `612b5a104660acb8e6caded52e2d806b3fadb626ac82104c17b98cfd9b78d226` | 380 | unchanged since rc.1 (0 commits); same as `f8f01a7` | ldap_ber |
| `crates/aegisq-probe/src/starttls/postgres.rs` | `bca6da0c9f6b0228ff01c7f0dfc42f08eb8092b1aff92f79402da7cf041a6122` | 104 | unchanged since rc.1 (0 commits); same as `f8f01a7` | none |

### U7. Benchmark input and the out-of-process provider protocol

Threat model rows: T19, T29 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: B-3 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

The ACVP vector-set parser; the child process started by `bench kat --provider-cmd` and the parser of its replies.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-bench/src/acvp.rs` | `305dde2788b0be2bb72468a9855d0e854197d5b45f974536449189a62b8fdcf3` | 145 | changed since rc.1 (1 commit); same as `f8f01a7` | acvp_json |
| `crates/aegisq-bench/src/providers/external.rs` | `e391b849d6773c988004fc9c284926983cdfead60f18fa60e18cdf8630f42cab` | 633 | changed since rc.1 (1 commit); same as `f8f01a7` | external_reply |

### U8. Report readers

Threat model rows: T12, T27 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-1 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

The report parser behind `aegisq diff`, and the CBOM reader, which never reads key-material values. Since rc.1: AI assets and approved gateway hosts in diff, and a CBOM that can only be read in part is refused (AQ-06).

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-report/src/diff.rs` | `610be2c883c0706c98299069ddc92c400150dd8426cf115a6b442dce6a062853` | 960 | changed since rc.1 (2 commits); same as `f8f01a7` | snapshot_json |
| `crates/aegisq-report/src/cbom_in.rs` | `cf3a15ccc83c68121fafc6587238a24e7409e872d1e93b130089966b2b1c6423` | 699 | changed since rc.1 (2 commits); same as `f8f01a7` | cbom_in |

### U9. Policy rules

Threat model rows: T26 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-1 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

The policy rule parser behind `aegisq policy check`, and the invariant that no rule can waive a private-key finding.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-policy/src/rules.rs` | `43396454a855e26302103fd9753b096d69e9ce5d4e2d9a92859901846dee4a75` | 1543 | changed since rc.1 (3 commits); same as `f8f01a7` | policy_rules |

### U10. Data-policy engine (`experimental-data-policy`, outside 1.0)

Threat model rows: T37, T40, T42 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: section P, which points to I-1 to I-24 of FORMAL_POLICY_SPEC.md ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

New since rc.1 and never reviewed. The document and waiver parser, the resolver (a project may only tighten its org), the decision engine, fixtures and replay. Open items for the reviewer: FP-6 option (a) (`engine.rs`, `resolve.rs`, 2026-12-21); FP-7 (`resolve.rs`, 2026-12-22: whether flows grouped by `distinct_lists` are interchangeable as sources of candidates); waiver file order, which must decide audit attribution only; and the bounded checks E-1 to E-6 of FORMAL_VERIFICATION_PLAN.md, which are evidence for the reviewer, not a review. The engine decides no real traffic.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-policy/src/data/format.rs` | `e7b17d11269aa1c1c7c1165fea86177627bd323ae6295a6e20b5231b15b9d5bb` | 2482 | new since rc.1 (9 commits); same as `f8f01a7` | data_policy |
| `crates/aegisq-policy/src/data/resolve.rs` | `4b34a02baa2947f4d3247e0d49c21db8415bcb31aea80eaa89d176fc0e7a3b92` | 2275 | new since rc.1 (16 commits); same as `f8f01a7` | data_policy (through `resolve::resolve`) |
| `crates/aegisq-policy/src/data/engine.rs` | `41abc181770aab6404deb9a4a9b17b9807d9ca90791d3cf982371f125a363ca3` | 1576 | new since rc.1 (15 commits); same as `f8f01a7` | none |
| `crates/aegisq-policy/src/data/fixture.rs` | `2a7ab7c83d7fbfd6b5721f2106d28f72267e6e892ce0aabb3c9ada7e73433bb9` | 744 | new since rc.1 (5 commits); same as `f8f01a7` | data_policy (through `fixture::parse`) |
| `crates/aegisq-policy/src/data/replay.rs` | `49de76ba09992148688e1d65b4b2d1eed9bf6596bb421c0432a40cfa0f5048bc` | 642 | new since rc.1 (6 commits); same as `f8f01a7` | none |

## 3. Evidence for the reviewer, which is not review

- Tests: every gate of `scripts/verify.sh` passed at the pin (2026-12-23). The last `--full` run, with the full NIST ACVP sets, was at `f8f01a7`.
- Fuzzing: two campaign runs at the last pin, 18,000 s a target. They found four problems, fixed at this pin. No hour counts for this pin yet ([QUALIFICATION.md](../../../fuzz/QUALIFICATION.md), [STATUS.md](../../../fuzz/STATUS.md)). Paths whose fuzz column reads "none" have no target of their own.
- A search for inputs whose time grows faster than their size, over all 37 fuzz targets, found the two time problems fixed in `6ee797e` (QUALIFICATION.md).
- The data-policy engine: FORMAL_POLICY_SPEC.md and FORMAL_VERIFICATION_PLAN.md, with bounded checks, and mutation testing with 18 listed survivors that nobody independent has looked at ([MUTATION_TESTING.md](../../MUTATION_TESTING.md)).

## 4. Out of scope

- The dependencies themselves (rustls, AWS-LC, tree-sitter, x509-parser and the others in REVIEW_STATUS.md): the review covers how AegisQ uses them. Their versions at the pin are listed in the G-CRYPTO package, section 4.
- The gateway, vault and privacy designs (P0a), which have their own packets in `docs/review/`.
- Production use: no review recorded here makes any component fit for production secrets or customer data before P0b.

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

- `crates/aegisq-discovery/src/material.rs`:
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
  - `f8f01a7` 2026-12-22: Tell SSH signatures with SHA-1 from SHA-2, and refuse malformed SSH keys
  - `77ca67e` 2026-12-22: Report the key of the authority that signed an OpenSSH certificate
  - `04880f8` 2026-12-22: Report OpenSSH certificates; count unknown SSH key types as not read (C33)
  - `d6a3b97` 2026-12-22: Count ssh-rsa keys that do not decode as not read (C32)
  - `02c66d9` 2026-12-22: Read RSA-PSS key sizes; count undecodable RSA keys anywhere (C29)
  - `f586cf0` 2026-12-22: Count RSA PUBLIC KEY blocks that do not decode as not read (C29)
  - `0003791` 2026-12-14: fix(discovery): count PEM block lines on from the previous block (AQ-16)
- `crates/aegisq-discovery/src/ast/mod.rs`:
  - `6ee797e` 2026-12-23: Hold the syntax analysis limit, and bound path patterns
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
  - `43278c5` 2026-12-20: DA step 5b: helper following behind experimental-helpers; corpus v1 kept
  - `eaebda8` 2026-12-09: W1-08-ai-callsites: AI SDK client call sites with their route in scan --ai
  - `6cc4f8e` 2026-12-08: W1-00-scaffold: Feature flags, clap variants and string/comment distinction
- `crates/aegisq-discovery/src/ast/python.rs`:
  - `5070b18` 2026-12-09: W1-18a-review-ai: AI discovery and AI output fixes from the W1 pre-review
  - `eaebda8` 2026-12-09: W1-08-ai-callsites: AI SDK client call sites with their route in scan --ai
- `crates/aegisq-discovery/src/ast/typescript.rs`:
  - `6cc4f8e` 2026-12-08: W1-00-scaffold: Feature flags, clap variants and string/comment distinction
- `crates/aegisq-discovery/src/ast/wrappers.rs`:
  - `6ee797e` 2026-12-23: Hold the syntax analysis limit, and bound path patterns
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
  - `43278c5` 2026-12-20: DA step 5b: helper following behind experimental-helpers; corpus v1 kept
  - `eaebda8` 2026-12-09: W1-08-ai-callsites: AI SDK client call sites with their route in scan --ai
  - `6cc4f8e` 2026-12-08: W1-00-scaffold: Feature flags, clap variants and string/comment distinction
- `crates/aegisq-discovery/src/binary/elf_pe.rs`:
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
  - `b88f3f6` 2026-12-20: DA-6: content not analysed inside archives makes a scan incomplete
- `crates/aegisq-discovery/src/binary/archive.rs`:
  - `b88f3f6` 2026-12-20: DA-6: content not analysed inside archives makes a scan incomplete
- `crates/aegisq-discovery/src/binary/jar.rs`:
  - `4db7c42` 2026-12-22: Analyse class files on disk, as in a JAR (C31)
  - `2c273e2` 2026-12-22: Report key stores on disk, as in archives (C30)
  - `b88f3f6` 2026-12-20: DA-6: content not analysed inside archives makes a scan incomplete
  - `a261be9` 2026-12-09: W1-08b-ai-diff-archives: diff for AI assets, scan --ai --image, ignores in archive members
- `crates/aegisq-discovery/src/binary/oci.rs`:
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
  - `b88f3f6` 2026-12-20: DA-6: content not analysed inside archives makes a scan incomplete
  - `3c21f67` 2026-12-18: fix(discovery): walk directories by handle, so a swapped directory is not followed (AQ-08)
  - `778834b` 2026-12-17: fix(discovery): check image manifests and indexes against their digests (AQ-09)
  - `8d3d0c5` 2026-12-14: fix(discovery): check image layers against their digests (AQ-09)
  - `6d27ead` 2026-12-14: fix(discovery): read what was checked, through one handle (AQ-08)
  - `a261be9` 2026-12-09: W1-08b-ai-diff-archives: diff for AI assets, scan --ai --image, ignores in archive members
- `crates/aegisq-discovery/src/kms/terraform.rs`:
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
- `crates/aegisq-discovery/src/kms/cli_json.rs`:
  - `a27386e` 2026-12-14: Use as_chunks for UTF-16 decoding in cloud CLI KMS exports
- `vendor/hcl-edit/src/parser/expr.rs`:
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
- `crates/aegisq-discovery/src/ai/mcp.rs`:
  - `dc6f3ab` 2026-12-14: fix(discovery): count only exact versions and digests as MCP pins (AQ-14)
  - `5070b18` 2026-12-09: W1-18a-review-ai: AI discovery and AI output fixes from the W1 pre-review
  - `7a2416e` 2026-12-09: W1-09-ai-user-mcp: Per-user MCP configurations, opt-in with --ai-user-configs
  - `6ac2f90` 2026-12-08: W1-02-aibom-secrets: AI credentials, endpoints and MCP configuration
- `crates/aegisq-discovery/src/ai/user_configs.rs`:
  - `6d27ead` 2026-12-14: fix(discovery): read what was checked, through one handle (AQ-08)
  - `7a2416e` 2026-12-09: W1-09-ai-user-mcp: Per-user MCP configurations, opt-in with --ai-user-configs
- `crates/aegisq-discovery/src/ai/callsite.rs`:
  - `dd69049` 2026-12-09: W1-08e-ai-rule-fixes: False positives and missing clients from the holdout report
  - `94e080a` 2026-12-09: W1-08c-ai-gateway-route: Approved gateway hosts reach scan --ai
  - `eaebda8` 2026-12-09: W1-08-ai-callsites: AI SDK client call sites with their route in scan --ai
- `crates/aegisq-probe/src/allow.rs`:
  - `d4b3bdc` 2026-12-14: fix(probe): cap the allow-list and match by lookup (AQ-13)
- `crates/aegisq-probe/src/lib.rs`:
  - `a7631a2` 2026-12-17: fix(probe): a time budget for each target's whole probe (AQ-07)
  - `a8878aa` 2026-12-14: fix(probe): report SSH ciphers and MACs both ways, read KEXINIT whole (AQ-10)
- `crates/aegisq-probe/src/tls.rs`:
  - `f492420` 2026-12-14: fix(probe): one deadline per TLS handshake and SSH exchange (AQ-07)
- `crates/aegisq-probe/src/ssh.rs`:
  - `a8878aa` 2026-12-14: fix(probe): report SSH ciphers and MACs both ways, read KEXINIT whole (AQ-10)
  - `f492420` 2026-12-14: fix(probe): one deadline per TLS handshake and SSH exchange (AQ-07)
- `crates/aegisq-probe/src/legacy.rs`:
  - `f492420` 2026-12-14: fix(probe): one deadline per TLS handshake and SSH exchange (AQ-07)
- `crates/aegisq-bench/src/acvp.rs`:
  - `f072789` 2026-12-14: fix(bench): check ACVP vector sets before their cases count (AQ-15)
- `crates/aegisq-report/src/diff.rs`:
  - `94e080a` 2026-12-09: W1-08c-ai-gateway-route: Approved gateway hosts reach scan --ai
  - `a261be9` 2026-12-09: W1-08b-ai-diff-archives: diff for AI assets, scan --ai --image, ignores in archive members
- `crates/aegisq-bench/src/providers/external.rs`:
  - `6123bc7` 2026-12-14: fix(bench): bound an external provider's response queue (AQ-05)
- `crates/aegisq-report/src/cbom_in.rs`:
  - `17a58a4` 2026-12-14: fix(report): refuse a CBOM that can only be read in part (AQ-06)
  - `a261be9` 2026-12-09: W1-08b-ai-diff-archives: diff for AI assets, scan --ai --image, ignores in archive members
- `crates/aegisq-policy/src/rules.rs`:
  - `e0354cb` 2026-12-09: W1-19b-v1-leftovers: 1.x error and reason text no longer repeat input
  - `94e080a` 2026-12-09: W1-08c-ai-gateway-route: Approved gateway hosts reach scan --ai
  - `f1d8b8e` 2026-12-08: W1-03-aibom-gate: AIBOM policy hooks, corpus and inventory feed
- `crates/aegisq-policy/src/data/format.rs`:
  - `c298c3e` 2026-12-14: fix(policy): a flow waiver cannot grant allow-with-transform (AQ-01)
  - `2de10ee` 2026-12-13: W1-19d-waiver-strict-uncategorised: Waivers follow the strict reading
  - `6120bc0` 2026-12-09: W1-19a-policy-coverage: Close the data-policy category-coverage gaps, failing closed
  - `e0354cb` 2026-12-09: W1-19b-v1-leftovers: 1.x error and reason text no longer repeat input
  - `71a5b22` 2026-12-09: W1-18b-review-policy-parse: Data-policy parser fixes from the W1 pre-review
  - `944ae20` 2026-12-09: W1-06b-transform-precedence: Explicit flow denies are final in transform mode
  - `f1d8b8e` 2026-12-08: W1-03-aibom-gate: AIBOM policy hooks, corpus and inventory feed
  - `8d2fad3` 2026-12-08: W1-05-policy-resolve: Org to project inheritance with the outcome-based check
  - `f9a9fe5` 2026-12-08: W1-04-policy-format: data-policy v2 parser, schema and policy lint
- `crates/aegisq-policy/src/data/resolve.rs`:
  - `b46258a` 2026-12-22: Test what the resolver's check counts, and document FP-7 as fixed
  - `9757b85` 2026-12-22: Count all of the resolver check's work in its step limit (FP-7)
  - `4924020` 2026-12-21: Fix FP-6 with option (a): a transform flow applies only where it holds on a part
  - `d60854e` 2026-12-20: policy: a reroute keeps the original destination's protections (I-24)
  - `470d8cc` 2026-12-20: policy: per-part transform obligations (AQ-02(b), Option B); fix FP-5
  - `5325fc1` 2026-12-20: policy: refuse project flows that widen a waiver's reach; FP-2 tests
  - `9fc57e1` 2026-12-20: policy: deny conflicting reroutes (FP-4); keep waivers to addressed views (FP-2)
  - `e74d129` 2026-12-14: fix(policy): equal decisions across classes keep every transform (AQ-02)
  - `c298c3e` 2026-12-14: fix(policy): a flow waiver cannot grant allow-with-transform (AQ-01)
  - `2ed352d` 2026-12-13: W1-19e-per-part-coverage: Coverage per request part, so a detector hit cannot loosen a decision
  - `2de10ee` 2026-12-13: W1-19d-waiver-strict-uncategorised: Waivers follow the strict reading
  - `d1329c2` 2026-12-09: W1-19c-strict-uncategorised: Only a named `uncategorised` covers uncategorised content
  - `6120bc0` 2026-12-09: W1-19a-policy-coverage: Close the data-policy category-coverage gaps, failing closed
  - `6e64535` 2026-12-09: W1-18c-review-policy-engine: Decision semantics and resolver fixes from the W1 pre-review
  - `944ae20` 2026-12-09: W1-06b-transform-precedence: Explicit flow denies are final in transform mode
  - `8d2fad3` 2026-12-08: W1-05-policy-resolve: Org to project inheritance with the outcome-based check
- `crates/aegisq-policy/src/data/engine.rs`:
  - `4924020` 2026-12-21: Fix FP-6 with option (a): a transform flow applies only where it holds on a part
  - `d60854e` 2026-12-20: policy: a reroute keeps the original destination's protections (I-24)
  - `470d8cc` 2026-12-20: policy: per-part transform obligations (AQ-02(b), Option B); fix FP-5
  - `9fc57e1` 2026-12-20: policy: deny conflicting reroutes (FP-4); keep waivers to addressed views (FP-2)
  - `8adf96d` 2026-12-20: docs: propose the formal policy specification (P3); fix FP-1
  - `e74d129` 2026-12-14: fix(policy): equal decisions across classes keep every transform (AQ-02)
  - `a782584` 2026-12-14: fix(policy): a missing counter does not pass a velocity limit (AQ-03)
  - `c298c3e` 2026-12-14: fix(policy): a flow waiver cannot grant allow-with-transform (AQ-01)
  - `2ed352d` 2026-12-13: W1-19e-per-part-coverage: Coverage per request part, so a detector hit cannot loosen a decision
  - `2de10ee` 2026-12-13: W1-19d-waiver-strict-uncategorised: Waivers follow the strict reading
  - `d1329c2` 2026-12-09: W1-19c-strict-uncategorised: Only a named `uncategorised` covers uncategorised content
  - `6120bc0` 2026-12-09: W1-19a-policy-coverage: Close the data-policy category-coverage gaps, failing closed
  - `6e64535` 2026-12-09: W1-18c-review-policy-engine: Decision semantics and resolver fixes from the W1 pre-review
  - `944ae20` 2026-12-09: W1-06b-transform-precedence: Explicit flow denies are final in transform mode
  - `f45e6c9` 2026-12-08: W1-06-policy-test: Decision engine and aegisq policy test
- `crates/aegisq-policy/src/data/fixture.rs`:
  - `17ea9b6` 2026-12-17: fix(policy): policy test checks and compares categories (AQ-04)
  - `103c2ab` 2026-12-14: fix(policy): policy test checks effects, waivers and the baseline's decision facts (AQ-04)
  - `e0354cb` 2026-12-09: W1-19b-v1-leftovers: 1.x error and reason text no longer repeat input
  - `6e64535` 2026-12-09: W1-18c-review-policy-engine: Decision semantics and resolver fixes from the W1 pre-review
  - `f45e6c9` 2026-12-08: W1-06-policy-test: Decision engine and aegisq policy test
- `crates/aegisq-policy/src/data/replay.rs`:
  - `470d8cc` 2026-12-20: policy: per-part transform obligations (AQ-02(b), Option B); fix FP-5
  - `17ea9b6` 2026-12-17: fix(policy): policy test checks and compares categories (AQ-04)
  - `103c2ab` 2026-12-14: fix(policy): policy test checks effects, waivers and the baseline's decision facts (AQ-04)
  - `6120bc0` 2026-12-09: W1-19a-policy-coverage: Close the data-policy category-coverage gaps, failing closed
  - `6e64535` 2026-12-09: W1-18c-review-policy-engine: Decision semantics and resolver fixes from the W1 pre-review
  - `f45e6c9` 2026-12-08: W1-06-policy-test: Decision engine and aegisq policy test
