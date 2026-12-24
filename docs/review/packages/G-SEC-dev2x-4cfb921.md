# G-SEC reviewer package: `dev/2.x` at `4cfb9218338a`

Prepared 2026-12-24 by an agent, unreviewed. It replaces the package pinned at `6ee797e` (2026-12-23), which stays here as history. **That package had an AI review on 2026-12-23** ([its summary](../ai/2026-12-23/SUMMARY.md)); this pin holds the fixes. A review of the old content is still valid for the paths marked "same as `6ee797e`". What the author says about each finding is in [RESPONSE.md](../ai/2026-12-23/RESPONSE.md): read it after forming your own view. **This package is not a review.** It pins exactly what a reviewer reads, human or AI, and lists what each path must be checked for. A test run, a fuzzing campaign, a bounded check or the author's own text does not count as review ([REVIEW_GATES.md](../../REVIEW_GATES.md#what-counts-as-a-review)). When this was written, no gated path at this content had a recorded review.

The reviewer is a security reviewer of untrusted-input parsers and network behaviour ([PLAN_1.0.md](../../PLAN_1.0.md) 10-01). 44 paths in 10 review units. Units U5 and U10 are experimental, outside the 1.0 contract, and could be reviewed separately.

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

## 2. Review units

### U1. Key and certificate material in scanned files

Threat model rows: T1, T5 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: X-1, X-2 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Private keys are recognised by their header line, or by the outer structure of a DER file, and their contents never reach an output (X-1). Certificate and key parsing of untrusted bytes goes through x509-parser 0.16 (T5). New at this pin: `untrusted.rs` holds the only rules for masking secrets and cleaning names; every detector and writer must use them. `material.rs` now finds PEM blocks behind a NUL byte, after a mentioned header and in escaped text, and DER under any file name. Look for a secret shape that passes `untrusted.rs`, for a writer that does not call it, and for a key form that is neither reported nor counted. The changes to RSA and SSH keys before this pin have a guide with negative controls: [SSH-RSA-C29-C34-dev2x-f8f01a7.md](SSH-RSA-C29-C34-dev2x-f8f01a7.md).

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/material.rs` | `f1ba13f18b8ec660a8429a8da7cd6219cca7536a57ecf00b585dff97da6f6054` | 1380 | changed since rc.1 (10 commits); **changed since** `6ee797e` | material_der, material_pem, material_ssh_keys |
| `crates/aegisq-core/src/untrusted.rs` | `b5159701af12363b64983d07aa378518942e9d58ba369d7a81740f97ee0880d4` | 1407 | new since rc.1 (3 commits); **new** | none of its own; most targets check their output through it |

### U2. Source syntax analysis (tree-sitter, C parsers)

Threat model rows: T5b ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-4, D-5, D-6 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Untrusted source passed to C parsers within the 2 MiB size cap and the parse budget; iterative walks; which nodes count as calls, strings and comments; constants and wrappers followed within one file and one level. A crash inside the C parsers is not contained by `catch_unwind` (PERFORMANCE.md). New at this pin: the size cap is checked on the decoded text, the rendered text is bounded (`MAX_RENDERED`), a name bound twice is not resolved, text under a parse error is not trusted as inert, and the cap of 256 wrapper candidates is gone. The helper module `source/lexical.rs` is not gated. Look for a binding form that is still missed, code taken for text, and a step without a bound.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/ast/mod.rs` | `5c88f36bf42cf34efb7d3735dd0e018376d4fc79c955b458bd161542d79a34b4` | 1495 | changed since rc.1 (7 commits); **changed since** `6ee797e` | every ast_* target |
| `crates/aegisq-discovery/src/ast/python.rs` | `9c5a250e4f275c03bab0edecaed2c6c7774327a41c9b54c291c552cd82bfb8f6` | 204 | changed since rc.1 (3 commits); **changed since** `6ee797e` | ast_python |
| `crates/aegisq-discovery/src/ast/java.rs` | `8b78a3c42f56bcccb25cc0d336951c9fa60f1bd12751a5bb1e215ff5d802fb6e` | 102 | changed since rc.1 (1 commit); **changed since** `6ee797e` | ast_java |
| `crates/aegisq-discovery/src/ast/go.rs` | `04f16f14486e7b35a4f64f3d4cac22b218f6c61d0ac476dcfc39d7a730a0995a` | 113 | changed since rc.1 (1 commit); **changed since** `6ee797e` | ast_go |
| `crates/aegisq-discovery/src/ast/typescript.rs` | `415f7578617d8b0d0baa0daada2487da42bf5fd39441349dee502f6566642be9` | 459 | changed since rc.1 (2 commits); **changed since** `6ee797e` | ast_ts |
| `crates/aegisq-discovery/src/ast/csharp.rs` | `82bfdb67174ba0010b1c85c7e55f24850fd07b40972c43b4bea922c764ed6055` | 522 | changed since rc.1 (1 commit); **changed since** `6ee797e` | ast_csharp |
| `crates/aegisq-discovery/src/ast/rust.rs` | `6bf1e3e12b4cfc6a9237406d3a7ab454e78fde5216180568e420ffa2cff544c8` | 567 | changed since rc.1 (2 commits); **changed since** `6ee797e` | ast_rust |
| `crates/aegisq-discovery/src/ast/wrappers.rs` | `504438cef73d186a8f0b0eebd786a0ac04d5c40e7deae48d0c952042a80a37d7` | 958 | changed since rc.1 (6 commits); **changed since** `6ee797e` | ast_wrappers |

### U3. Archives, images and binaries

Threat model rows: T31, T32 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-2, D-5, X-5 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Entry, decompressed-byte and ratio limits; encrypted members skipped; entry names and digests never used as paths; links recorded and never followed; content that is skipped is counted as a coverage failure. New at this pin: AegisQ walks tar headers with its own `TarReader`, reads every gzip member and data after an end marker, reads files that no image manifest names, finds a zip by its end record, and caps findings (50,000 a file, 200,000 a scan). Compare what it reads with what `tar`, Java, Python and a container runtime read, and look for anything neither read nor counted.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/binary/elf_pe.rs` | `7d4003c5fb57c7917fff1f26e066e06a629a798d6a47e8e8906ba44183082cd3` | 1214 | changed since rc.1 (3 commits); **changed since** `6ee797e` | elf_pe |
| `crates/aegisq-discovery/src/binary/archive.rs` | `230cf59b118c6765573ec84c83cd946282c7134daffce8b40c60a3f6d32dec0d` | 583 | changed since rc.1 (3 commits); **changed since** `6ee797e` | jar |
| `crates/aegisq-discovery/src/binary/jar.rs` | `6fcd880ba71bc1984ba94d3f3fb4ac8fa7c613bfcd192c2e5851b28c2f502809` | 706 | changed since rc.1 (6 commits); **changed since** `6ee797e` | jar |
| `crates/aegisq-discovery/src/binary/oci.rs` | `8b5ed9457b7e98d1bc8bd16eea776d7ab8fd29e9fdbe21292a672abcf381fc04` | 2176 | changed since rc.1 (8 commits); **changed since** `6ee797e` | oci |

### U4. Cloud KMS exports and Terraform

Threat model rows: T33 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: X-4 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Field allow-lists; values kept only as plausible key-spec names or identifiers; Terraform state skipped unless `--include-tfstate`; parse errors reported by position only. New at this pin: `.tofu` and `.tf.json`, state backups under any name, no default assumed from state, several JSON values in one export. `expr.rs` has not changed, and its review of 2026-12-23 asked for changes: **U4-F1 to U4-F3 are still open** (details withheld, [RESPONSE.md](../ai/2026-12-23/RESPONSE.md)).

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/kms/terraform.rs` | `b97678340f9149e5f374ac5fc0309bc2f85e1f512fd4cfac4cd5292fd9d8565d` | 1240 | changed since rc.1 (3 commits); **changed since** `6ee797e` | hcl |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | `2643ead1e1f18192d37a45f6ac3f71736f4765259f67a7f67d2a43865bfe6421` | 1178 | changed since rc.1 (3 commits); **changed since** `6ee797e` | kms_json |
| `vendor/hcl-edit/src/parser/expr.rs` | `113a360e14ceacdce52b2d50600286f1e2ed5300bba3b4df0b6ea4f1880adc50` | 953 | new since rc.1 (1 commit); same as `6ee797e` | hcl |

### U5. AI asset discovery (`experimental-ai`, outside 1.0)

Threat model rows: T38, T43, T44 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: X-3, X-5 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

MCP configuration field allow-list; per-user configuration locations, symbolic links refused; AI SDK call sites, base-URL routes and the exact-host `gateway` rule. A credential found here must reach no output (X-3). New at this pin: a tolerant MCP reader, a route only from one whole literal of the call itself, `pinned` only for one registry name with one exact version, and a fault in one file no longer ends the scan. Look for a route or a pin that says more than the file does.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/ai/mcp.rs` | `dabafd7162d5d0986df9e7c34e14fe85476c2e8f29c08f4af7c69a2b65a75bc8` | 2338 | new since rc.1 (5 commits); **changed since** `6ee797e` | mcp_config |
| `crates/aegisq-discovery/src/ai/user_configs.rs` | `5000e67046abe1361231a0c566717df6759772f325923be0808b9097ccdf0d20` | 442 | new since rc.1 (3 commits); **changed since** `6ee797e` | none |
| `crates/aegisq-discovery/src/ai/callsite.rs` | `bf8be0914b20a7a11ccbac3166d9e4922fdd47a3f0c3cb104e92bbdd5857f261` | 2280 | new since rc.1 (5 commits); **changed since** `6ee797e` | none (ai_endpoint_url covers `ai/endpoint.rs`, which it calls) |

### U6. Network probe

Threat model rows: T8, T13, T14, T15, T16, T34 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: H-3 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Which endpoints may be contacted (allow-list), exactly what is sent, bounded replies. The TLS verifier records certificates without validating trust; it must stay unavailable to anything but the probe (H-3), and the gateway must never inherit it. New at this pin: each group is accepted, refused or not determined; `tls12.rs` sends a fixed ClientHello of its own; the time budget covers the name lookup and the plaintext exchanges; `mask.rs` hides proxy credentials a server echoes. An encoded copy of a credential is not masked. Look for a failure that reads as "refused", and for bytes sent beyond those the threat model lists.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-probe/src/allow.rs` | `064b230892f4df0a6a839a77c82c9d43cd600d24bbe2f50d453890a8543a0028` | 738 | changed since rc.1 (3 commits); **changed since** `6ee797e` | allow_list |
| `crates/aegisq-probe/src/lib.rs` | `be4ff7601b1d36460b8507646a2a848d31583895b3ecf5b795e83d10681c62f6` | 1299 | changed since rc.1 (4 commits); **changed since** `6ee797e` | none |
| `crates/aegisq-probe/src/tls.rs` | `7a0b979bd285191e4d3ba5de6609aec630386f23d15a9f3a1879460c43085ab0` | 322 | changed since rc.1 (2 commits); **changed since** `6ee797e` | none (the handshake is rustls and AWS-LC) |
| `crates/aegisq-probe/src/ssh.rs` | `ed31205e4de61dadfcfb7ae59c28e1205f891288dba05ec8dc780fce934c64d3` | 338 | changed since rc.1 (2 commits); same as `6ee797e` | probe_ssh |
| `crates/aegisq-probe/src/legacy.rs` | `5179da3d1c7f07f02f041afccaa9b817ae6e06025d8936d05f6378ff72845f8f` | 582 | changed since rc.1 (2 commits); **changed since** `6ee797e` | server_hello |
| `crates/aegisq-probe/src/tls12.rs` | `374841c2d83b28ed35fee960f2564dc9cc3576be617b8406e64e978dc86f7352` | 139 | new since rc.1 (1 commit); **new** | none of its own |
| `crates/aegisq-probe/src/mask.rs` | `02bd29255a68de78b1e8ec8a182aee5090a90a7179d5de6e0aa641b0d70de370` | 158 | new since rc.1 (1 commit); **new** | none |
| `crates/aegisq-probe/src/socks.rs` | `6d79f20da7ecfdd3192cf07c4e8992575ba52a44fa436609150fb98d102c6b28` | 428 | unchanged since rc.1 (0 commits); same as `6ee797e` | socks_reply |
| `crates/aegisq-probe/src/starttls/mod.rs` | `3c4f2dbb3cfc4815981aa5ea3ad67bbb0c621e6d7a3876c1e153ec3f0661916b` | 321 | changed since rc.1 (1 commit); **changed since** `6ee797e` | smtp_reply |
| `crates/aegisq-probe/src/starttls/smtp.rs` | `c15abdaa1a4844e7f83ba888fe1b27a2a92748c9228f3a7a285ecf8a2406505a` | 101 | unchanged since rc.1 (0 commits); same as `6ee797e` | smtp_reply |
| `crates/aegisq-probe/src/starttls/ldap.rs` | `612b5a104660acb8e6caded52e2d806b3fadb626ac82104c17b98cfd9b78d226` | 380 | unchanged since rc.1 (0 commits); same as `6ee797e` | ldap_ber |
| `crates/aegisq-probe/src/starttls/postgres.rs` | `bca6da0c9f6b0228ff01c7f0dfc42f08eb8092b1aff92f79402da7cf041a6122` | 104 | unchanged since rc.1 (0 commits); same as `6ee797e` | none |

### U7. Benchmark input and the out-of-process provider protocol

Threat model rows: T19, T29 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: B-3 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

The ACVP vector-set parser; the child process started by `bench kat --provider-cmd` and the parser of its replies. New at this pin: a set, group or provider that drops out of a run is an error, and a panic in a provider is a failed case. The child inherits the environment, and only each reply has a time limit (documented). Look for a run that passes although something did not run.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-bench/src/acvp.rs` | `3683fe323062ce60b96fd25085b409262fa185fd2b328547540a8ce1e91f1634` | 170 | changed since rc.1 (2 commits); **changed since** `6ee797e` | acvp_json |
| `crates/aegisq-bench/src/providers/external.rs` | `0752f602ae639da309933ec20440cc2d37629d5de7a437cf4dd1979675570a80` | 636 | changed since rc.1 (2 commits); **changed since** `6ee797e` | external_reply |

### U8. Report readers

Threat model rows: T12, T27 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-1 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

The report parser behind `aegisq diff`, and the CBOM reader, which never reads key-material values. New at this pin: `json_in.rs` reads both formats with errors that never quote the input; the worst reading of a component counts; sizes are bounded; `--fail-on-new` fails on an incomplete scan and on a new finding behind a new suppression. Look for a worse later scan that still exits 0.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-report/src/diff.rs` | `ad1131362ce22c71bf1d03b52d05ab800aeb1beb8f2b2bb7df719680e8763047` | 1226 | changed since rc.1 (4 commits); **changed since** `6ee797e` | snapshot_json |
| `crates/aegisq-report/src/json_in.rs` | `b25e37c94d577ba919e14d44588c5ddbe4b4996f9aafa11930296e4d6a0c3e43` | 102 | new since rc.1 (1 commit); **new** | snapshot_json, cbom_in |
| `crates/aegisq-report/src/cbom_in.rs` | `fcccde894de39f5923de28b39ffcc470dbff46c2d9b5cee65d9d5bad67376b9b` | 1123 | changed since rc.1 (3 commits); **changed since** `6ee797e` | cbom_in |

### U9. Policy rules

Threat model rows: T26 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-1 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

The policy rule parser behind `aegisq policy check`, and the invariant that no rule can waive a private-key finding. New at this pin: `evidence.rs` reads whether the scan was complete and where its scopes came from; an incomplete scan does not pass; a pinned rule file is refused with scopes of the scanned tree, unless `--trust-scanned-scopes`. A report says these things about itself, so whoever can edit the report can change them. Look for a report that is silent and passes without a note.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-policy/src/rules.rs` | `8546ed415d9843b13c8a31db8f731847bdc501515a16d3210aaf11eb47019fed` | 1696 | changed since rc.1 (5 commits); **changed since** `6ee797e` | policy_rules |
| `crates/aegisq-policy/src/evidence.rs` | `0dd838578294d0af25c04600a8f60d4739e0030fa04f3349e693f1b7b566cdef` | 123 | new since rc.1 (1 commit); **new** | snapshot_json |

### U10. Data-policy engine (`experimental-data-policy`, outside 1.0)

Threat model rows: T37, T40, T42 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: section P, which points to I-1 to I-24 of FORMAL_POLICY_SPEC.md ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

New since rc.1; the review of 2026-12-23 asked for changes in every file. The document and waiver parser, the resolver, the decision engine, fixtures and replay. New at this pin: an effective policy carries its org policy word for word, and the engine decides every request under both, the more restrictive winning. This org floor, not the resolver, is now what keeps a project from loosening its org. A reroute target is judged as a direct request, and no transform lowers `restricted`. Look for a request that is decided more loosely than the org file alone would decide it. Evidence, not review: 745,960 random requests over 18,649 resolved projects with none looser; the bounded checks E-1 to E-11 at the default bound (E-7 did not finish at the full bound); 162 of the 337 mutants of `engine.rs` and none of `resolve.rs` were run on this code. The engine decides no real traffic.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-policy/src/data/format.rs` | `147358845d7837aca6578e9c930338d6891969f8c22db2895b98bb9f4a8502cb` | 2633 | new since rc.1 (11 commits); **changed since** `6ee797e` | data_policy |
| `crates/aegisq-policy/src/data/resolve.rs` | `c11b7664ae7d931b71525c7320ec55f73df45f57c02835c9f20cf7bf2354bfc0` | 2412 | new since rc.1 (18 commits); **changed since** `6ee797e` | data_policy (through `resolve::resolve`) |
| `crates/aegisq-policy/src/data/engine.rs` | `4211e8a5e3c574f0aebf7919f8d3c2dcd5b40b7d65da6fe58512c84a196a5b7f` | 1760 | new since rc.1 (16 commits); **changed since** `6ee797e` | none |
| `crates/aegisq-policy/src/data/fixture.rs` | `c5e8d7f9e039e2a53a91b167946cda4c455686461731781586dbfaba3b5dcec6` | 784 | new since rc.1 (6 commits); **changed since** `6ee797e` | data_policy (through `fixture::parse`) |
| `crates/aegisq-policy/src/data/replay.rs` | `06427091809ffdfdccf1ad71958c1146bfbb9aacb3fd929b7bc7868b57e3630f` | 694 | new since rc.1 (7 commits); **changed since** `6ee797e` | none |

## 3. Evidence for the reviewer, which is not review

- Tests: [CANDIDATE.md](../../CANDIDATE.md) says which runs passed at this pin. The author wrote these tests.
- Fuzzing: no hour counts for this pin yet ([QUALIFICATION.md](../../../fuzz/QUALIFICATION.md), [STATUS.md](../../../fuzz/STATUS.md)). Earlier hours were spent on other code. Paths whose fuzz column reads "none" have no target of their own.
- The review of 2026-12-23, with its [reports by unit and reviewer](../ai/2026-12-23/). It was made by AI sessions that wrote none of the code.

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

For a reviewer who already knows rc.1 (`f64be83`). The ledger binds the review to the whole file, so a reviewer must still read the whole file, not only these commits. Merges are left out.

- `crates/aegisq-discovery/src/material.rs`:
  - `824315e` 2026-12-24: Key material: read or count every PEM block and DER key (U1-F2, F4, F6 to F12)
  - `3f812ba` 2026-12-24: Read the digest of an RSASSA-PSS certificate signature
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
  - `f8f01a7` 2026-12-22: Tell SSH signatures with SHA-1 from SHA-2, and refuse malformed SSH keys
  - `77ca67e` 2026-12-22: Report the key of the authority that signed an OpenSSH certificate
  - `04880f8` 2026-12-22: Report OpenSSH certificates; count unknown SSH key types as not read (C33)
  - `d6a3b97` 2026-12-22: Count ssh-rsa keys that do not decode as not read (C32)
  - `02c66d9` 2026-12-22: Read RSA-PSS key sizes; count undecodable RSA keys anywhere (C29)
  - `f586cf0` 2026-12-22: Count RSA PUBLIC KEY blocks that do not decode as not read (C29)
  - `0003791` 2026-12-14: fix(discovery): count PEM block lines on from the previous block (AQ-16)
- `crates/aegisq-core/src/untrusted.rs`:
  - `76cd957` 2026-12-24: AI keys: one list of prefixes for finding and for masking
  - `824315e` 2026-12-24: Key material: read or count every PEM block and DER key (U1-F2, F4, F6 to F12)
  - `1cb8dd1` 2026-12-24: One place that makes untrusted text safe: secrets, control characters, links
- `crates/aegisq-discovery/src/ast/mod.rs`:
  - `2d7e337` 2026-12-24: AI call sites: read only the call's own arguments, and never panic on text
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
  - `6ee797e` 2026-12-23: Hold the syntax analysis limit, and bound path patterns
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
  - `43278c5` 2026-12-20: DA step 5b: helper following behind experimental-helpers; corpus v1 kept
  - `eaebda8` 2026-12-09: W1-08-ai-callsites: AI SDK client call sites with their route in scan --ai
  - `6cc4f8e` 2026-12-08: W1-00-scaffold: Feature flags, clap variants and string/comment distinction
- `crates/aegisq-discovery/src/ast/python.rs`:
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
  - `5070b18` 2026-12-09: W1-18a-review-ai: AI discovery and AI output fixes from the W1 pre-review
  - `eaebda8` 2026-12-09: W1-08-ai-callsites: AI SDK client call sites with their route in scan --ai
- `crates/aegisq-discovery/src/ast/java.rs`:
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
- `crates/aegisq-discovery/src/ast/go.rs`:
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
- `crates/aegisq-discovery/src/ast/typescript.rs`:
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
  - `6cc4f8e` 2026-12-08: W1-00-scaffold: Feature flags, clap variants and string/comment distinction
- `crates/aegisq-discovery/src/ast/csharp.rs`:
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
- `crates/aegisq-discovery/src/ast/rust.rs`:
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
  - `f82608a` 2026-12-24: Classify an algorithm name only when every part of it is understood
- `crates/aegisq-discovery/src/ast/wrappers.rs`:
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
  - `6ee797e` 2026-12-23: Hold the syntax analysis limit, and bound path patterns
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
  - `43278c5` 2026-12-20: DA step 5b: helper following behind experimental-helpers; corpus v1 kept
  - `eaebda8` 2026-12-09: W1-08-ai-callsites: AI SDK client call sites with their route in scan --ai
  - `6cc4f8e` 2026-12-08: W1-00-scaffold: Feature flags, clap variants and string/comment distinction
- `crates/aegisq-discovery/src/binary/elf_pe.rs`:
  - `22ac0e0` 2026-12-24: Read or count everything an archive, an image or an executable holds
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
  - `b88f3f6` 2026-12-20: DA-6: content not analysed inside archives makes a scan incomplete
- `crates/aegisq-discovery/src/binary/archive.rs`:
  - `22ac0e0` 2026-12-24: Read or count everything an archive, an image or an executable holds
  - `92b45fe` 2026-12-24: Fix the kms_json fuzz check for a zip named as an export
  - `b88f3f6` 2026-12-20: DA-6: content not analysed inside archives makes a scan incomplete
- `crates/aegisq-discovery/src/binary/jar.rs`:
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
  - `22ac0e0` 2026-12-24: Read or count everything an archive, an image or an executable holds
  - `4db7c42` 2026-12-22: Analyse class files on disk, as in a JAR (C31)
  - `2c273e2` 2026-12-22: Report key stores on disk, as in archives (C30)
  - `b88f3f6` 2026-12-20: DA-6: content not analysed inside archives makes a scan incomplete
  - `a261be9` 2026-12-09: W1-08b-ai-diff-archives: diff for AI assets, scan --ai --image, ignores in archive members
- `crates/aegisq-discovery/src/binary/oci.rs`:
  - `22ac0e0` 2026-12-24: Read or count everything an archive, an image or an executable holds
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
  - `b88f3f6` 2026-12-20: DA-6: content not analysed inside archives makes a scan incomplete
  - `3c21f67` 2026-12-18: fix(discovery): walk directories by handle, so a swapped directory is not followed (AQ-08)
  - `778834b` 2026-12-17: fix(discovery): check image manifests and indexes against their digests (AQ-09)
  - `8d3d0c5` 2026-12-14: fix(discovery): check image layers against their digests (AQ-09)
  - `6d27ead` 2026-12-14: fix(discovery): read what was checked, through one handle (AQ-08)
  - `a261be9` 2026-12-09: W1-08b-ai-diff-archives: diff for AI assets, scan --ai --image, ignores in archive members
- `crates/aegisq-discovery/src/kms/terraform.rs`:
  - `531ebb4` 2026-12-24: Read .tofu and .tf.json, and count cloud keys that are not read
  - `f82608a` 2026-12-24: Classify an algorithm name only when every part of it is understood
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
- `crates/aegisq-discovery/src/kms/cli_json.rs`:
  - `531ebb4` 2026-12-24: Read .tofu and .tf.json, and count cloud keys that are not read
  - `f82608a` 2026-12-24: Classify an algorithm name only when every part of it is understood
  - `a27386e` 2026-12-14: Use as_chunks for UTF-16 decoding in cloud CLI KMS exports
- `vendor/hcl-edit/src/parser/expr.rs`:
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
- `crates/aegisq-discovery/src/ai/mcp.rs`:
  - `31114f4` 2026-12-24: MCP configurations: read them whole or say so, and record no path or key
  - `dc6f3ab` 2026-12-14: fix(discovery): count only exact versions and digests as MCP pins (AQ-14)
  - `5070b18` 2026-12-09: W1-18a-review-ai: AI discovery and AI output fixes from the W1 pre-review
  - `7a2416e` 2026-12-09: W1-09-ai-user-mcp: Per-user MCP configurations, opt-in with --ai-user-configs
  - `6ac2f90` 2026-12-08: W1-02-aibom-secrets: AI credentials, endpoints and MCP configuration
- `crates/aegisq-discovery/src/ai/user_configs.rs`:
  - `31114f4` 2026-12-24: MCP configurations: read them whole or say so, and record no path or key
  - `6d27ead` 2026-12-14: fix(discovery): read what was checked, through one handle (AQ-08)
  - `7a2416e` 2026-12-09: W1-09-ai-user-mcp: Per-user MCP configurations, opt-in with --ai-user-configs
- `crates/aegisq-discovery/src/ai/callsite.rs`:
  - `31114f4` 2026-12-24: MCP configurations: read them whole or say so, and record no path or key
  - `2d7e337` 2026-12-24: AI call sites: read only the call's own arguments, and never panic on text
  - `dd69049` 2026-12-09: W1-08e-ai-rule-fixes: False positives and missing clients from the holdout report
  - `94e080a` 2026-12-09: W1-08c-ai-gateway-route: Approved gateway hosts reach scan --ai
  - `eaebda8` 2026-12-09: W1-08-ai-callsites: AI SDK client call sites with their route in scan --ai
- `crates/aegisq-probe/src/allow.rs`:
  - `5c237a4` 2026-12-24: Allow-list errors: test that numbers in the wrong place are not repeated (U6-F8)
  - `2607042` 2026-12-24: Allow-list: one rule for addresses, and errors without values (U6-F7, U6-F8)
  - `d4b3bdc` 2026-12-14: fix(probe): cap the allow-list and match by lookup (AQ-13)
- `crates/aegisq-probe/src/lib.rs`:
  - `21f98c5` 2026-12-24: Probe: no answer is not a refusal, and nothing a server sends is trusted (U6)
  - `1842e2b` 2026-12-24: Read OpenSSL group lists and SSH name lists by their own syntax
  - `a7631a2` 2026-12-17: fix(probe): a time budget for each target's whole probe (AQ-07)
  - `a8878aa` 2026-12-14: fix(probe): report SSH ciphers and MACs both ways, read KEXINIT whole (AQ-10)
- `crates/aegisq-probe/src/tls.rs`:
  - `21f98c5` 2026-12-24: Probe: no answer is not a refusal, and nothing a server sends is trusted (U6)
  - `f492420` 2026-12-14: fix(probe): one deadline per TLS handshake and SSH exchange (AQ-07)
- `crates/aegisq-probe/src/ssh.rs`:
  - `a8878aa` 2026-12-14: fix(probe): report SSH ciphers and MACs both ways, read KEXINIT whole (AQ-10)
  - `f492420` 2026-12-14: fix(probe): one deadline per TLS handshake and SSH exchange (AQ-07)
- `crates/aegisq-probe/src/legacy.rs`:
  - `21f98c5` 2026-12-24: Probe: no answer is not a refusal, and nothing a server sends is trusted (U6)
  - `f492420` 2026-12-14: fix(probe): one deadline per TLS handshake and SSH exchange (AQ-07)
- `crates/aegisq-probe/src/tls12.rs`:
  - `21f98c5` 2026-12-24: Probe: no answer is not a refusal, and nothing a server sends is trusted (U6)
- `crates/aegisq-probe/src/mask.rs`:
  - `21f98c5` 2026-12-24: Probe: no answer is not a refusal, and nothing a server sends is trusted (U6)
- `crates/aegisq-probe/src/starttls/mod.rs`:
  - `21f98c5` 2026-12-24: Probe: no answer is not a refusal, and nothing a server sends is trusted (U6)
- `crates/aegisq-bench/src/acvp.rs`:
  - `648b006` 2026-12-24: bench: no vector set, group or provider drops out of a run unseen
  - `f072789` 2026-12-14: fix(bench): check ACVP vector sets before their cases count (AQ-15)
- `crates/aegisq-report/src/diff.rs`:
  - `57b0862` 2026-12-24: diff: a gate does not pass on what the reports cannot show
  - `0ad9b5c` 2026-12-24: Clean names and messages in every scan output (U1-F5, U5-F3, U6-F2)
  - `94e080a` 2026-12-09: W1-08c-ai-gateway-route: Approved gateway hosts reach scan --ai
  - `a261be9` 2026-12-09: W1-08b-ai-diff-archives: diff for AI assets, scan --ai --image, ignores in archive members
- `crates/aegisq-report/src/json_in.rs`:
  - `57b0862` 2026-12-24: diff: a gate does not pass on what the reports cannot show
- `crates/aegisq-bench/src/providers/external.rs`:
  - `648b006` 2026-12-24: bench: no vector set, group or provider drops out of a run unseen
  - `6123bc7` 2026-12-14: fix(bench): bound an external provider's response queue (AQ-05)
- `crates/aegisq-report/src/cbom_in.rs`:
  - `57b0862` 2026-12-24: diff: a gate does not pass on what the reports cannot show
  - `17a58a4` 2026-12-14: fix(report): refuse a CBOM that can only be read in part (AQ-06)
  - `a261be9` 2026-12-09: W1-08b-ai-diff-archives: diff for AI assets, scan --ai --image, ignores in archive members
- `crates/aegisq-policy/src/rules.rs`:
  - `0f42bd8` 2026-12-24: Policy: approve an MCP server only for what was approved
  - `34de3bc` 2026-12-24: policy check: an incomplete scan or a tree's own scopes cannot pass a gate
  - `e0354cb` 2026-12-09: W1-19b-v1-leftovers: 1.x error and reason text no longer repeat input
  - `94e080a` 2026-12-09: W1-08c-ai-gateway-route: Approved gateway hosts reach scan --ai
  - `f1d8b8e` 2026-12-08: W1-03-aibom-gate: AIBOM policy hooks, corpus and inventory feed
- `crates/aegisq-policy/src/evidence.rs`:
  - `57b0862` 2026-12-24: diff: a gate does not pass on what the reports cannot show
- `crates/aegisq-policy/src/data/format.rs`:
  - `2261bc8` 2026-12-24: policy: test the org floor exhaustively, one spelling for IPv6, and the seeds
  - `197d638` 2026-12-24: policy: decide every request by the org policy as well (U10-F1 to F16, P0A-F43)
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
  - `2261bc8` 2026-12-24: policy: test the org floor exhaustively, one spelling for IPv6, and the seeds
  - `197d638` 2026-12-24: policy: decide every request by the org policy as well (U10-F1 to F16, P0A-F43)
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
  - `197d638` 2026-12-24: policy: decide every request by the org policy as well (U10-F1 to F16, P0A-F43)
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
  - `197d638` 2026-12-24: policy: decide every request by the org policy as well (U10-F1 to F16, P0A-F43)
  - `17ea9b6` 2026-12-17: fix(policy): policy test checks and compares categories (AQ-04)
  - `103c2ab` 2026-12-14: fix(policy): policy test checks effects, waivers and the baseline's decision facts (AQ-04)
  - `e0354cb` 2026-12-09: W1-19b-v1-leftovers: 1.x error and reason text no longer repeat input
  - `6e64535` 2026-12-09: W1-18c-review-policy-engine: Decision semantics and resolver fixes from the W1 pre-review
  - `f45e6c9` 2026-12-08: W1-06-policy-test: Decision engine and aegisq policy test
- `crates/aegisq-policy/src/data/replay.rs`:
  - `197d638` 2026-12-24: policy: decide every request by the org policy as well (U10-F1 to F16, P0A-F43)
  - `470d8cc` 2026-12-20: policy: per-part transform obligations (AQ-02(b), Option B); fix FP-5
  - `17ea9b6` 2026-12-17: fix(policy): policy test checks and compares categories (AQ-04)
  - `103c2ab` 2026-12-14: fix(policy): policy test checks effects, waivers and the baseline's decision facts (AQ-04)
  - `6120bc0` 2026-12-09: W1-19a-policy-coverage: Close the data-policy category-coverage gaps, failing closed
  - `6e64535` 2026-12-09: W1-18c-review-policy-engine: Decision semantics and resolver fixes from the W1 pre-review
  - `f45e6c9` 2026-12-08: W1-06-policy-test: Decision engine and aegisq policy test
