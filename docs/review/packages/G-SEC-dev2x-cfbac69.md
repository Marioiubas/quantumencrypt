# G-SEC reviewer package: `dev/2.x` at `cfbac697ac59`

Prepared 2026-12-25 by an agent, unreviewed. It replaces the packages pinned at `e2684ad` (2026-12-25) and `fac40d1` (2026-12-24), which stay here as history. It differs from `e2684ad` in two gated files, `untrusted.rs` and `ast/rust.rs`, where fuzzing found two panics ([QUALIFICATION.md](../../../fuzz/QUALIFICATION.md)). **The sixth candidate, `98982a7`, which has the same gated files as that package, had an AI review on 2026-12-25** ([its summary](../ai/2026-12-25/SUMMARY.md)): 33 of its 52 paths approved, changes asked for in 19. This pin holds the fixes. An approval of the old content still holds for the paths marked "same as `98982a7`", and only for those. What the author says about each finding is in [RESPONSE.md](../ai/2026-12-25/RESPONSE.md): read it after forming your own view. **This package is not a review.** It pins exactly what a reviewer reads, human or AI, and lists what each path must be checked for. A test run, a fuzzing campaign, a bounded check or the author's own text does not count as review ([REVIEW_GATES.md](../../REVIEW_GATES.md#what-counts-as-a-review)). When this was written, nine of the gated paths had a recorded review of this content, by an AI ([LEDGER.toml](../../reviews/LEDGER.toml)).

The reviewer is a security reviewer of untrusted-input parsers and network behaviour ([PLAN_1.0.md](../../PLAN_1.0.md) 10-01). 50 paths in 10 review units. Units U5 and U10 are experimental, outside the 1.0 contract, and could be reviewed separately.

## 1. What is pinned

| | |
|---|---|
| Branch | `dev/2.x` |
| Commit | `cfbac697ac59ca816ea62907801be9f7a2492d13c9781c2cf50d05dd46da70d2` |
| Version | `1.1.0-dev` |
| Verify at that commit | See [CANDIDATE.md](../../CANDIDATE.md) |
| Hash list | [`dev2x-cfbac69.sha256`](dev2x-cfbac69.sha256): every gated path, `sha256sum` format |

Check the pin yourself before you start. In a clone of the repository:

```bash
git fetch origin dev/2.x
git checkout --detach cfbac697ac59ca816ea62907801be9f7a2492d13c9781c2cf50d05dd46da70d2
git show FETCH_HEAD:docs/review/packages/dev2x-cfbac69.sha256 | sha256sum -c
cargo xtask review-gates --list
```

The hash list is read from the branch, because a commit cannot hold a list of its own hashes. Every line of `sha256sum -c` must read `OK`, and `review-gates --list` must print the same hashes. Read the file that commit holds; the package's own commit and later commits do not count. If you review any other content, record the hash you actually reviewed.

A review is bound to a path's SHA-256. When the file changes, the ledger entry stays as history and the change needs a new review: `cargo xtask review-gates` reports it as "changed since the review".

## 2. Review units

### U1. Key and certificate material in scanned files

Threat model rows: T1, T5 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: X-1, X-2 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Private keys are recognised by their header line, by the outer structure of a DER file, or by the shape of the other key formats, and their contents never reach an output (X-1). Certificate and key parsing of untrusted bytes goes through x509-parser 0.16 (T5). `untrusted.rs` and its modules hold the only rules for masking secrets and cleaning names. New at this pin: defaults of secret settings and credentials in the query of an address are masked, the result of a hash stays readable, WireGuard keys with a comment and JSON Web Keys in C# and Python literals are found, and the size of a DSA key is read. A share of short random strings that nothing marks as a secret is still shown. Look for a secret that a common call or setting shows, for a writer that does not call these rules, for a key form that is neither reported nor counted, and for a line whose masking takes long.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/material.rs` | `3d7a8e60c93df9d7d7ac562c202c7d6650b749e06db437c628f29e1d6dc6f113` | 1568 | changed since rc.1 (13 commits); **changed since** `98982a7` | material_der, material_pem, material_ssh_keys |
| `crates/aegisq-discovery/src/material/shapes.rs` | `dc7ee9bcf6b6195b118ee5b12e497952d740a501735b925f65fb3156a30d8d9a` | 590 | new since rc.1 (3 commits); **changed since** `98982a7` | material_pem in part; none of its own |
| `crates/aegisq-core/src/untrusted.rs` | `0f6b256a49737addc7e77099a91e62726f6e788d3411b4c6e753be1c522ae8a5` | 4248 | new since rc.1 (8 commits); **changed since** `98982a7` | none of its own; most targets check their output through it |

### U2. Source syntax analysis (tree-sitter, C parsers)

Threat model rows: T5b ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-4, D-5, D-6 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Untrusted source passed to C parsers within the 2 MiB size cap and the parse budget; iterative walks; which nodes count as calls, strings and comments; constants and wrappers followed within one file and one level. New at this pin: the parsers run in a process of their own with a memory and a time limit (`process.rs`), and its answer is read as untrusted; a file that ends that process is counted (T5b, [SECURITY_ASSUMPTIONS.md](../../SECURITY_ASSUMPTIONS.md)). Imports in comments and strings no longer count, a name imported twice keeps both readings, a call whose arguments cannot be read is reported, and every call that selects its algorithm at run time is listed. `source.rs`, `source/imports.rs` and `protocols.rs` are not gated; the last review suggests gating them. Look for a way to write a call that is still missed, for a file whose failure is not counted, for an answer of the process that is believed wrongly, and for a step without a bound.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/ast/mod.rs` | `16b6763a2ee2e305ceace0895a97982aa8b48c413bcd49387b6831dd4609c86d` | 1966 | changed since rc.1 (12 commits); **changed since** `98982a7` | every ast_* target |
| `crates/aegisq-discovery/src/ast/process.rs` | `9020fb7648e90ceedb47ae8e25b15c716451f58169893741d5efa9a1a0c272ed` | 336 | new since rc.1 (1 commit); **new** | ast_answer (the answers) |
| `crates/aegisq-discovery/src/ast/python.rs` | `7ec487810af9d5aafd52246503e7965b6923e3a79d63b8869e7291afdab55aeb` | 232 | changed since rc.1 (4 commits); same as `98982a7` | ast_python |
| `crates/aegisq-discovery/src/ast/java.rs` | `95c853987e064e45dad4abd0bc7ece576183a31970889d27f839594dd4a0ed3c` | 300 | changed since rc.1 (3 commits); **changed since** `98982a7` | ast_java |
| `crates/aegisq-discovery/src/ast/go.rs` | `0b74d01c0453650593ef0a7e289b4daa3e145836381c0a32e700a4297fa4f4dd` | 133 | changed since rc.1 (2 commits); same as `98982a7` | ast_go |
| `crates/aegisq-discovery/src/ast/typescript.rs` | `0926138bb82422db4eaa59c5a9b0b39027e65e7e165a1b0b05213343e2e012c1` | 483 | changed since rc.1 (4 commits); **changed since** `98982a7` | ast_ts |
| `crates/aegisq-discovery/src/ast/csharp.rs` | `adaff3cf69ca9fcf4535bf2ca34c76d33a181a17e72ff8348072b1a3c0c5461c` | 672 | changed since rc.1 (4 commits); **changed since** `98982a7` | ast_csharp |
| `crates/aegisq-discovery/src/ast/rust.rs` | `96572af8766ae1af5d09b827bd7ac408e9dee1c145ecd55206fbb87b0bb9be86` | 683 | changed since rc.1 (6 commits); **changed since** `98982a7` | ast_rust |
| `crates/aegisq-discovery/src/ast/wrappers.rs` | `2a569cbb81a623999e47bcda995eeadc663ea2098791b2511b80bab0207bf205` | 1145 | changed since rc.1 (8 commits); **changed since** `98982a7` | ast_wrappers |

### U3. Archives, images and binaries

Threat model rows: T31, T32 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-2, D-5, X-5 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Entry, decompressed-byte and ratio limits; encrypted members skipped; entry names and digests never used as paths; links recorded and never followed on disk; content that is skipped is counted as a coverage failure. New at this pin: `names.rs` gives the names under which a member and a hard link are read (backslashes, NUL bytes, targets in other layers); small compressible members, JMOD files, tars without a magic number and large executable JARs are read; data behind a script is counted; the text read of one archive is bounded by its size. Of a small zip a scan can still take about 18 seconds. The limits are the author's choice, and `binary/limits.rs` is not gated. Compare what it reads with what `tar`, Java, Python and a container runtime read, and look for anything neither read nor counted.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/binary/elf_pe.rs` | `19d74285a7abed07c32ded6f6bf8adba6dc868621320a1afb9aaa070f566c7ff` | 1419 | changed since rc.1 (7 commits); **changed since** `98982a7` | elf_pe |
| `crates/aegisq-discovery/src/binary/archive.rs` | `8ebb96acc37862ad03c84e783e60025c5068e5eced042bf84714fbdd04f7c5f2` | 1147 | changed since rc.1 (6 commits); **changed since** `98982a7` | jar |
| `crates/aegisq-discovery/src/binary/names.rs` | `0fa74a76a982d125c3d40f02300d38262580c641d33f756eaddd8f3d2aa94ad1` | 286 | new since rc.1 (1 commit); **new** | jar, oci (through their callers) |
| `crates/aegisq-discovery/src/binary/jar.rs` | `30ca29f010257f7186d652aacaab758102e155119db2048922089551d11cdbd4` | 970 | changed since rc.1 (10 commits); **changed since** `98982a7` | jar |
| `crates/aegisq-discovery/src/binary/oci.rs` | `913f284aec1253c367eece56ddc095127b7babbd4138f77e5d3ebd6a7b08d0e1` | 2768 | changed since rc.1 (12 commits); **changed since** `98982a7` | oci |

### U4. Cloud KMS exports and Terraform

Threat model rows: T33 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: X-4 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Field allow-lists; values kept only as plausible key-spec names or identifiers; Terraform state skipped unless `--include-tfstate`; parse errors reported by position only. New at this pin: `values.rs` finds the key specs that a condition, a local or a variable default names, reports them as possible, and makes the scan incomplete; more module calls count as not analysed (a local of another file counts only where the argument may hold a key); the state of keys and projections of exports are read. `expr.rs` has not changed, and its review asked for changes: **U4-F1 to U4-F3 are still open** (details withheld, [RESPONSE.md](../ai/2026-12-25/RESPONSE.md)). Look for a key spec that is dropped in silence, for a text of an expression in a report, and for a default that is assumed wrongly.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/kms/terraform.rs` | `8e2bf33c43b585e3fe57d1c6581e2cf035e49ca3f4dd77d72d8b02277ab52591` | 2448 | changed since rc.1 (5 commits); **changed since** `98982a7` | hcl |
| `crates/aegisq-discovery/src/kms/terraform/values.rs` | `18d822e4529a9256a255f7dc910a181db0611aab966e5152f8aca425d00ff88f` | 630 | new since rc.1 (1 commit); **new** | hcl (through terraform.rs) |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | `ca84a4d9ff2b22287637f7d79f9c96182c3566f5a15a87b6d4f16b434803265a` | 1872 | changed since rc.1 (7 commits); **changed since** `98982a7` | kms_json |
| `vendor/hcl-edit/src/parser/expr.rs` | `113a360e14ceacdce52b2d50600286f1e2ed5300bba3b4df0b6ea4f1880adc50` | 953 | new since rc.1 (1 commit); same as `98982a7` | hcl |

### U5. AI asset discovery (`experimental-ai`, outside 1.0)

Threat model rows: T38, T43, T44 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: X-3, X-5 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

MCP configuration field allow-list; per-user configuration locations, symbolic links refused; AI SDK call sites, base-URL routes and the exact-host `gateway` rule. A credential found here must reach no output (X-3). New at this pin: a server may have any name; a package that another interpreter, container engine or command runs has no pin; more launchers and more forms of a client are read. Values of `env` are in doubt and not read; deno is only noted. Look for a route or a pin that says more than the file does, and for a server that is neither listed nor counted.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/ai/mcp.rs` | `d660581240b39fd8e3383eda7502994b91a180905e72888329f9515b01bcecb7` | 3686 | new since rc.1 (9 commits); **changed since** `98982a7` | mcp_config |
| `crates/aegisq-discovery/src/ai/user_configs.rs` | `5000e67046abe1361231a0c566717df6759772f325923be0808b9097ccdf0d20` | 442 | new since rc.1 (3 commits); same as `98982a7` | none |
| `crates/aegisq-discovery/src/ai/callsite.rs` | `49cf80e57c7b9b94402e734b65ff2a37ff4bf7d1d3f5534c3b9e302b3931e936` | 3241 | new since rc.1 (11 commits); **changed since** `98982a7` | none (ai_endpoint_url covers `ai/endpoint.rs`, which it calls) |

### U6. Network probe

Threat model rows: T8, T13, T14, T15, T16, T34 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: H-3 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Which endpoints may be contacted (allow-list), exactly what is sent, bounded replies. The TLS verifier records certificates without validating trust; it must stay unavailable to anything but the probe (H-3), and the gateway must never inherit it. New at this pin: every different certificate chain is reported, at most 32 certificates; a refusal counts as an answer only after a CertificateRequest; the advice names the groups that are not tested. **What is sent has not changed.** TLS 1.0 and 1.1 are not tried after STARTTLS; P-521, X448 and ffdhe are not offered in TLS 1.3. Look for a failure that reads as "refused", and for bytes sent beyond those the threat model lists.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-probe/src/allow.rs` | `064b230892f4df0a6a839a77c82c9d43cd600d24bbe2f50d453890a8543a0028` | 738 | changed since rc.1 (3 commits); same as `98982a7` | allow_list |
| `crates/aegisq-probe/src/lib.rs` | `27d1351ab33c32487eb68095e7cc565a40eedfc2bd03379a6a1d66e23a7cc1de` | 1662 | changed since rc.1 (6 commits); **changed since** `98982a7` | none |
| `crates/aegisq-probe/src/tls.rs` | `70bc7f966fe7e861ed00457028486e18d5e5e8a39f852eae3df26c37e6ac5a54` | 490 | changed since rc.1 (4 commits); **changed since** `98982a7` | none (the handshake is rustls and AWS-LC) |
| `crates/aegisq-probe/src/ssh.rs` | `ed31205e4de61dadfcfb7ae59c28e1205f891288dba05ec8dc780fce934c64d3` | 338 | changed since rc.1 (2 commits); same as `98982a7` | probe_ssh |
| `crates/aegisq-probe/src/legacy.rs` | `12fdab367137886587deac522c8b27f9acb41871b4a323c84b3b2092558bc8ca` | 663 | changed since rc.1 (3 commits); same as `98982a7` | server_hello |
| `crates/aegisq-probe/src/tls12.rs` | `374841c2d83b28ed35fee960f2564dc9cc3576be617b8406e64e978dc86f7352` | 139 | new since rc.1 (1 commit); same as `98982a7` | none of its own |
| `crates/aegisq-probe/src/mask.rs` | `4b1ddd470e81654e3a925e5b863ae42ad24b8ac1864ba038b66eaab844883570` | 160 | new since rc.1 (2 commits); same as `98982a7` | none |
| `crates/aegisq-probe/src/socks.rs` | `6d79f20da7ecfdd3192cf07c4e8992575ba52a44fa436609150fb98d102c6b28` | 428 | unchanged since rc.1 (0 commits); same as `98982a7` | socks_reply |
| `crates/aegisq-probe/src/starttls/mod.rs` | `3c4f2dbb3cfc4815981aa5ea3ad67bbb0c621e6d7a3876c1e153ec3f0661916b` | 321 | changed since rc.1 (1 commit); same as `98982a7` | smtp_reply |
| `crates/aegisq-probe/src/starttls/smtp.rs` | `c15abdaa1a4844e7f83ba888fe1b27a2a92748c9228f3a7a285ecf8a2406505a` | 101 | unchanged since rc.1 (0 commits); same as `98982a7` | smtp_reply |
| `crates/aegisq-probe/src/starttls/ldap.rs` | `612b5a104660acb8e6caded52e2d806b3fadb626ac82104c17b98cfd9b78d226` | 380 | unchanged since rc.1 (0 commits); same as `98982a7` | ldap_ber |
| `crates/aegisq-probe/src/starttls/postgres.rs` | `bca6da0c9f6b0228ff01c7f0dfc42f08eb8092b1aff92f79402da7cf041a6122` | 104 | unchanged since rc.1 (0 commits); same as `98982a7` | none |

### U7. Benchmark input and the out-of-process provider protocol

Threat model rows: T19, T29 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: B-3 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

The ACVP vector-set parser; the child process started by `bench kat --provider-cmd` and the parser of its replies. Neither file has changed since `98982a7`, and the review of 2026-12-25 approved both. The child inherits the environment, and only each reply has a time limit (documented).

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-bench/src/acvp.rs` | `c2174ed05a9d6d343ad814af9d3798c895dfe00756d126eb9df7d210b8d2041f` | 193 | changed since rc.1 (3 commits); same as `98982a7` | acvp_json |
| `crates/aegisq-bench/src/providers/external.rs` | `8346096cca2ff5c249d9bd2e67f84d7f1b3c290e7bd6e6ca3c924efff1943f9b` | 643 | changed since rc.1 (3 commits); same as `98982a7` | external_reply |

### U8. Report readers

Threat model rows: T12, T27 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-1 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

The report parser behind `aegisq diff`, and the CBOM reader, which never reads key-material values. New at this pin: `diff --fail-on-new` fails when the later scan covers less (a part of the repository, another place in it, fewer `--kms-export` files), and the diff says how many unchanged findings have another line; the CBOM reader takes small keys and assets without a location as findings, and reads the fields that say how a finding came about. The place of a scan is known only inside a git repository. Look for a worse later scan that still exits 0.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-report/src/diff.rs` | `f7b4792de151cb15947b79a3c6a7501f025e3b41dcb64430e1a223bdffae75d7` | 1715 | changed since rc.1 (9 commits); **changed since** `98982a7` | snapshot_json |
| `crates/aegisq-report/src/json_in.rs` | `4f5bca27764ada134a27265b9c5dd5735b1ff5a8538c21a42749848c3058d580` | 85 | new since rc.1 (3 commits); same as `98982a7` | snapshot_json, cbom_in |
| `crates/aegisq-report/src/cbom_in.rs` | `5005a09ef5b1a2bef2640ec75bbad7803bb42afb2590ae08452004549aa281d6` | 1818 | changed since rc.1 (11 commits); **changed since** `98982a7` | cbom_in |

### U9. Policy rules

Threat model rows: T26 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-1 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

The policy rule parser behind `aegisq policy check`, and the invariant that no rule can waive a private-key finding. New at this pin: a waiver must name every algorithm of a finding; a deny rule matches other spellings of a name, a waiver does not; a rule on `DSA` holds for every size; `--max-age` and `--subject` refuse a report that is old or of another subject; work is counted by the bytes compared. `cmd/policy.rs`, which makes the exit code, is not gated. A report says these things about itself, so whoever can edit the report can change them. Look for a report that is silent and passes without a note, for a waiver wider than its text, and for a spelling that a deny rule misses.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-policy/src/rules.rs` | `777a9326d126f03b3f5e9d6743025a6eaa9e2a98515158a94900640f54021c9e` | 2358 | changed since rc.1 (13 commits); **changed since** `98982a7` | policy_rules |
| `crates/aegisq-core/src/recognised.rs` | `a21e31bc1a9d9f7b76389530aff54eff39cd53f2fc9ae3da7b1db546c07f88c8` | 160 | new since rc.1 (2 commits); **changed since** `98982a7` | policy_rules, cbom_in (through their callers) |
| `crates/aegisq-policy/src/evidence.rs` | `91c220c829e29f027a56f72a4236971fb0d2014e9bd622c6a1907046922bb13c` | 640 | new since rc.1 (5 commits); **changed since** `98982a7` | snapshot_json |

### U10. Data-policy engine (`experimental-data-policy`, outside 1.0)

Threat model rows: T37, T40, T42 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: section P, which points to I-1 to I-24 of FORMAL_POLICY_SPEC.md ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

New since rc.1. The document and waiver parser, the resolver, the decision engine, fixtures and replay. An effective policy carries its org policy word for word, and the engine decides every request under both, the more restrictive winning. New at this pin: a declaration of a destination counts only between `declared_on` and `review_by`, its jurisdictions included; a flow is no longer called overridden by an equal one; repeated values are matched once. Look for a request that is decided more loosely than the org file alone would decide it. Evidence, not review: the reference model and the bounded checks E-1 to E-11 at the default bound. The mutation run was not repeated. The engine decides no real traffic.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-policy/src/data/format.rs` | `fb6379f42d7a822e9d8f3e3f5ee030fa328f5c9c52a71d110b913d5fcf1a8b05` | 2764 | new since rc.1 (14 commits); **changed since** `98982a7` | data_policy |
| `crates/aegisq-policy/src/data/resolve.rs` | `66eec7c42f203d16fafcb1af5e8238425c93dc3ea7712ea46c0c2a0c57d37323` | 2602 | new since rc.1 (20 commits); **changed since** `98982a7` | data_policy (through `resolve::resolve`) |
| `crates/aegisq-policy/src/data/engine.rs` | `6ebc1c8ea27eaeb9cc7a9cda4b69bf9dbb6915e7da7c3d265b67b040bb71a0c0` | 2455 | new since rc.1 (21 commits); **changed since** `98982a7` | none |
| `crates/aegisq-policy/src/data/flowset.rs` | `2e5d6e05d74aef7390aeef7ed895ecfb9fe6c29c147c2705c61f6c8b4723aa6d` | 272 | new since rc.1 (2 commits); **changed since** `98982a7` | none |
| `crates/aegisq-policy/src/data/fixture.rs` | `8a242195baeec2a62947441cbcccd02c92a8738950558f4475e9b8e13929d977` | 854 | new since rc.1 (7 commits); same as `98982a7` | data_policy (through `fixture::parse`) |
| `crates/aegisq-policy/src/data/replay.rs` | `b0ecc8d475b7c5b466fd449d24c669a6f70e07fec2c4cecedf334d1491362c78` | 855 | new since rc.1 (10 commits); **changed since** `98982a7` | none |

## 3. Evidence for the reviewer, which is not review

- Tests: [CANDIDATE.md](../../CANDIDATE.md) says which runs passed at this pin. The author wrote these tests.
- Fuzzing: no hour counts for this pin yet ([QUALIFICATION.md](../../../fuzz/QUALIFICATION.md), [STATUS.md](../../../fuzz/STATUS.md)). Earlier hours were spent on other code. Paths whose fuzz column reads "none" have no target of their own.
- The reviews of [2026-12-23](../ai/2026-12-23/), [2026-12-24](../ai/2026-12-24/) and [2026-12-25](../ai/2026-12-25/), with their reports. They were made by AI sessions that wrote none of the code.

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
  - `45048e2` 2026-12-25: Discovery: a DSA key is reported with its size
  - `12358c3` 2026-12-24: Link no private module in the comment of material.rs
  - `5d1ced0` 2026-12-24: Report private keys without a PEM header, and count key files that nothing read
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
- `crates/aegisq-discovery/src/material/shapes.rs`:
  - `45048e2` 2026-12-25: Discovery: a DSA key is reported with its size
  - `1139dbd` 2026-12-25: Mask defaults of secrets, count key specs set by expressions
  - `5d1ced0` 2026-12-24: Report private keys without a PEM header, and count key files that nothing read
- `crates/aegisq-core/src/untrusted.rs`:
  - `cfbac69` 2026-12-25: Fix two panics on characters of several bytes that fuzzing found
  - `1139dbd` 2026-12-25: Mask defaults of secrets, count key specs set by expressions
  - `16d4065` 2026-12-24: Mask the password of Rust's pbkdf2_hmac, and no field name after a secret one
  - `1933c4c` 2026-12-24: Mask secrets in calls over several lines, addresses and random text of any alphabet
  - `d33c467` 2026-12-24: Fix the faults that the fixes of the third candidate brought in
  - `76cd957` 2026-12-24: AI keys: one list of prefixes for finding and for masking
  - `824315e` 2026-12-24: Key material: read or count every PEM block and DER key (U1-F2, F4, F6 to F12)
  - `1cb8dd1` 2026-12-24: One place that makes untrusted text safe: secrets, control characters, links
- `crates/aegisq-discovery/src/ast/mod.rs`:
  - `5cc836f` 2026-12-25: Read calls, imports and settings that were silently missed
  - `987cf2d` 2026-12-25: Parse source code in a process of its own
  - `0f9656f` 2026-12-24: discovery: use a constant or a wrapper's argument only where it holds
  - `d33c467` 2026-12-24: Fix the faults that the fixes of the third candidate brought in
  - `00ebf5f` 2026-12-24: Fix a panic and a missed string that fuzzing found, and four checks
  - `2d7e337` 2026-12-24: AI call sites: read only the call's own arguments, and never panic on text
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
  - `6ee797e` 2026-12-23: Hold the syntax analysis limit, and bound path patterns
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
  - `43278c5` 2026-12-20: DA step 5b: helper following behind experimental-helpers; corpus v1 kept
  - `eaebda8` 2026-12-09: W1-08-ai-callsites: AI SDK client call sites with their route in scan --ai
  - `6cc4f8e` 2026-12-08: W1-00-scaffold: Feature flags, clap variants and string/comment distinction
- `crates/aegisq-discovery/src/ast/process.rs`:
  - `987cf2d` 2026-12-25: Parse source code in a process of its own
- `crates/aegisq-discovery/src/ast/python.rs`:
  - `0f9656f` 2026-12-24: discovery: use a constant or a wrapper's argument only where it holds
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
  - `5070b18` 2026-12-09: W1-18a-review-ai: AI discovery and AI output fixes from the W1 pre-review
  - `eaebda8` 2026-12-09: W1-08-ai-callsites: AI SDK client call sites with their route in scan --ai
- `crates/aegisq-discovery/src/ast/java.rs`:
  - `5cc836f` 2026-12-25: Read calls, imports and settings that were silently missed
  - `0f9656f` 2026-12-24: discovery: use a constant or a wrapper's argument only where it holds
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
- `crates/aegisq-discovery/src/ast/go.rs`:
  - `0f9656f` 2026-12-24: discovery: use a constant or a wrapper's argument only where it holds
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
- `crates/aegisq-discovery/src/ast/typescript.rs`:
  - `5cc836f` 2026-12-25: Read calls, imports and settings that were silently missed
  - `0f9656f` 2026-12-24: discovery: use a constant or a wrapper's argument only where it holds
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
  - `6cc4f8e` 2026-12-08: W1-00-scaffold: Feature flags, clap variants and string/comment distinction
- `crates/aegisq-discovery/src/ast/csharp.rs`:
  - `45048e2` 2026-12-25: Discovery: a DSA key is reported with its size
  - `5cc836f` 2026-12-25: Read calls, imports and settings that were silently missed
  - `0f9656f` 2026-12-24: discovery: use a constant or a wrapper's argument only where it holds
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
- `crates/aegisq-discovery/src/ast/rust.rs`:
  - `cfbac69` 2026-12-25: Fix two panics on characters of several bytes that fuzzing found
  - `45048e2` 2026-12-25: Discovery: a DSA key is reported with its size
  - `5cc836f` 2026-12-25: Read calls, imports and settings that were silently missed
  - `0f9656f` 2026-12-24: discovery: use a constant or a wrapper's argument only where it holds
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
  - `f82608a` 2026-12-24: Classify an algorithm name only when every part of it is understood
- `crates/aegisq-discovery/src/ast/wrappers.rs`:
  - `5cc836f` 2026-12-25: Read calls, imports and settings that were silently missed
  - `0f9656f` 2026-12-24: discovery: use a constant or a wrapper's argument only where it holds
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
  - `6ee797e` 2026-12-23: Hold the syntax analysis limit, and bound path patterns
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
  - `43278c5` 2026-12-20: DA step 5b: helper following behind experimental-helpers; corpus v1 kept
  - `eaebda8` 2026-12-09: W1-08-ai-callsites: AI SDK client call sites with their route in scan --ai
  - `6cc4f8e` 2026-12-08: W1-00-scaffold: Feature flags, clap variants and string/comment distinction
- `crates/aegisq-discovery/src/binary/elf_pe.rs`:
  - `45048e2` 2026-12-25: Discovery: a DSA key is reported with its size
  - `147a008` 2026-12-25: Name every server and every way it is started, and read import lists once
  - `01c23ed` 2026-12-25: Read archive members under every name that their readers give them
  - `ff0b8f1` 2026-12-24: discovery: read or count every byte of an archive, within bounds
  - `22ac0e0` 2026-12-24: Read or count everything an archive, an image or an executable holds
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
  - `b88f3f6` 2026-12-20: DA-6: content not analysed inside archives makes a scan incomplete
- `crates/aegisq-discovery/src/binary/archive.rs`:
  - `147a008` 2026-12-25: Name every server and every way it is started, and read import lists once
  - `01c23ed` 2026-12-25: Read archive members under every name that their readers give them
  - `ff0b8f1` 2026-12-24: discovery: read or count every byte of an archive, within bounds
  - `22ac0e0` 2026-12-24: Read or count everything an archive, an image or an executable holds
  - `92b45fe` 2026-12-24: Fix the kms_json fuzz check for a zip named as an export
  - `b88f3f6` 2026-12-20: DA-6: content not analysed inside archives makes a scan incomplete
- `crates/aegisq-discovery/src/binary/names.rs`:
  - `01c23ed` 2026-12-25: Read archive members under every name that their readers give them
- `crates/aegisq-discovery/src/binary/jar.rs`:
  - `147a008` 2026-12-25: Name every server and every way it is started, and read import lists once
  - `01c23ed` 2026-12-25: Read archive members under every name that their readers give them
  - `fac40d1` 2026-12-24: Compile the archive prefix scan on Rust 1.90
  - `ff0b8f1` 2026-12-24: discovery: read or count every byte of an archive, within bounds
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
  - `22ac0e0` 2026-12-24: Read or count everything an archive, an image or an executable holds
  - `4db7c42` 2026-12-22: Analyse class files on disk, as in a JAR (C31)
  - `2c273e2` 2026-12-22: Report key stores on disk, as in archives (C30)
  - `b88f3f6` 2026-12-20: DA-6: content not analysed inside archives makes a scan incomplete
  - `a261be9` 2026-12-09: W1-08b-ai-diff-archives: diff for AI assets, scan --ai --image, ignores in archive members
- `crates/aegisq-discovery/src/binary/oci.rs`:
  - `147a008` 2026-12-25: Name every server and every way it is started, and read import lists once
  - `01c23ed` 2026-12-25: Read archive members under every name that their readers give them
  - `987cf2d` 2026-12-25: Parse source code in a process of its own
  - `ff0b8f1` 2026-12-24: discovery: read or count every byte of an archive, within bounds
  - `22ac0e0` 2026-12-24: Read or count everything an archive, an image or an executable holds
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
  - `b88f3f6` 2026-12-20: DA-6: content not analysed inside archives makes a scan incomplete
  - `3c21f67` 2026-12-18: fix(discovery): walk directories by handle, so a swapped directory is not followed (AQ-08)
  - `778834b` 2026-12-17: fix(discovery): check image manifests and indexes against their digests (AQ-09)
  - `8d3d0c5` 2026-12-14: fix(discovery): check image layers against their digests (AQ-09)
  - `6d27ead` 2026-12-14: fix(discovery): read what was checked, through one handle (AQ-08)
  - `a261be9` 2026-12-09: W1-08b-ai-diff-archives: diff for AI assets, scan --ai --image, ignores in archive members
- `crates/aegisq-discovery/src/kms/terraform.rs`:
  - `1139dbd` 2026-12-25: Mask defaults of secrets, count key specs set by expressions
  - `3478c99` 2026-12-24: kms: count what an export or a Terraform file does not show (U4b-2 to U4b-7)
  - `531ebb4` 2026-12-24: Read .tofu and .tf.json, and count cloud keys that are not read
  - `f82608a` 2026-12-24: Classify an algorithm name only when every part of it is understood
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
- `crates/aegisq-discovery/src/kms/terraform/values.rs`:
  - `1139dbd` 2026-12-25: Mask defaults of secrets, count key specs set by expressions
- `crates/aegisq-discovery/src/kms/cli_json.rs`:
  - `1139dbd` 2026-12-25: Mask defaults of secrets, count key specs set by expressions
  - `dfc3e49` 2026-12-24: Read a named KMS export with NUL bytes as a scan does
  - `3478c99` 2026-12-24: kms: count what an export or a Terraform file does not show (U4b-2 to U4b-7)
  - `d33c467` 2026-12-24: Fix the faults that the fixes of the third candidate brought in
  - `531ebb4` 2026-12-24: Read .tofu and .tf.json, and count cloud keys that are not read
  - `f82608a` 2026-12-24: Classify an algorithm name only when every part of it is understood
  - `a27386e` 2026-12-14: Use as_chunks for UTF-16 decoding in cloud CLI KMS exports
- `vendor/hcl-edit/src/parser/expr.rs`:
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
- `crates/aegisq-discovery/src/ai/mcp.rs`:
  - `147a008` 2026-12-25: Name every server and every way it is started, and read import lists once
  - `01c23ed` 2026-12-25: Read archive members under every name that their readers give them
  - `c15d14f` 2026-12-24: ai: list MCP servers wherever a file names them, or count the file (U5b-1, U5b-2, U5b-5)
  - `85b2ac3` 2026-12-24: Keep credentials out of names, versions and the subject of the feed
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
  - `ed757c9` 2026-12-25: Run the time test of the loops on the code that reads them
  - `6a86cee` 2026-12-25: Use smaller inputs in the linear time test of the AI rules
  - `147a008` 2026-12-25: Name every server and every way it is started, and read import lists once
  - `1f23ef7` 2026-12-24: ai: find renamed clients and notebooks, and follow later options (U5b-4, U5b-7, U5b-8)
  - `0f9656f` 2026-12-24: discovery: use a constant or a wrapper's argument only where it holds
  - `d33c467` 2026-12-24: Fix the faults that the fixes of the third candidate brought in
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
  - `43cd541` 2026-12-25: Report every certificate chain the probe received
  - `190eeec` 2026-12-24: Probe: keep what was observed and report older versions
  - `21f98c5` 2026-12-24: Probe: no answer is not a refusal, and nothing a server sends is trusted (U6)
  - `1842e2b` 2026-12-24: Read OpenSSL group lists and SSH name lists by their own syntax
  - `a7631a2` 2026-12-17: fix(probe): a time budget for each target's whole probe (AQ-07)
  - `a8878aa` 2026-12-14: fix(probe): report SSH ciphers and MACs both ways, read KEXINIT whole (AQ-10)
- `crates/aegisq-probe/src/tls.rs`:
  - `43cd541` 2026-12-25: Report every certificate chain the probe received
  - `190eeec` 2026-12-24: Probe: keep what was observed and report older versions
  - `21f98c5` 2026-12-24: Probe: no answer is not a refusal, and nothing a server sends is trusted (U6)
  - `f492420` 2026-12-14: fix(probe): one deadline per TLS handshake and SSH exchange (AQ-07)
- `crates/aegisq-probe/src/ssh.rs`:
  - `a8878aa` 2026-12-14: fix(probe): report SSH ciphers and MACs both ways, read KEXINIT whole (AQ-10)
  - `f492420` 2026-12-14: fix(probe): one deadline per TLS handshake and SSH exchange (AQ-07)
- `crates/aegisq-probe/src/legacy.rs`:
  - `190eeec` 2026-12-24: Probe: keep what was observed and report older versions
  - `21f98c5` 2026-12-24: Probe: no answer is not a refusal, and nothing a server sends is trusted (U6)
  - `f492420` 2026-12-14: fix(probe): one deadline per TLS handshake and SSH exchange (AQ-07)
- `crates/aegisq-probe/src/tls12.rs`:
  - `21f98c5` 2026-12-24: Probe: no answer is not a refusal, and nothing a server sends is trusted (U6)
- `crates/aegisq-probe/src/mask.rs`:
  - `190eeec` 2026-12-24: Probe: keep what was observed and report older versions
  - `21f98c5` 2026-12-24: Probe: no answer is not a refusal, and nothing a server sends is trusted (U6)
- `crates/aegisq-probe/src/starttls/mod.rs`:
  - `21f98c5` 2026-12-24: Probe: no answer is not a refusal, and nothing a server sends is trusted (U6)
- `crates/aegisq-bench/src/acvp.rs`:
  - `c10d9c8` 2026-12-24: bench: one reading of vector sets and provider answers
  - `648b006` 2026-12-24: bench: no vector set, group or provider drops out of a run unseen
  - `f072789` 2026-12-14: fix(bench): check ACVP vector sets before their cases count (AQ-15)
- `crates/aegisq-report/src/diff.rs`:
  - `027f656` 2026-12-25: Gates: what a scan left out, a report's age and subject, and changed lines
  - `768ce35` 2026-12-25: The declared scope names its target and its KMS exports
  - `99e6d39` 2026-12-25: CBOM reader: no asset vanishes, and the size of a key counts
  - `c7a03ee` 2026-12-24: diff: match by identity, notice a smaller scope, say what signatures show
  - `16c9a76` 2026-12-24: probe --fail-on: fail when a target could not be checked
  - `57b0862` 2026-12-24: diff: a gate does not pass on what the reports cannot show
  - `0ad9b5c` 2026-12-24: Clean names and messages in every scan output (U1-F5, U5-F3, U6-F2)
  - `94e080a` 2026-12-09: W1-08c-ai-gateway-route: Approved gateway hosts reach scan --ai
  - `a261be9` 2026-12-09: W1-08b-ai-diff-archives: diff for AI assets, scan --ai --image, ignores in archive members
- `crates/aegisq-report/src/json_in.rs`:
  - `c10d9c8` 2026-12-24: bench: one reading of vector sets and provider answers
  - `24b6eaa` 2026-12-24: Read a CBOM in full and match rules on every algorithm it names
  - `57b0862` 2026-12-24: diff: a gate does not pass on what the reports cannot show
- `crates/aegisq-bench/src/providers/external.rs`:
  - `c10d9c8` 2026-12-24: bench: one reading of vector sets and provider answers
  - `648b006` 2026-12-24: bench: no vector set, group or provider drops out of a run unseen
  - `6123bc7` 2026-12-14: fix(bench): bound an external provider's response queue (AQ-05)
- `crates/aegisq-report/src/cbom_in.rs`:
  - `76a70e3` 2026-12-25: Policy hints: no hint about a name that the rule also has in AegisQ's spelling
  - `4ac8d5c` 2026-12-25: Signed diffs: a named baseline, and one reading also in another case
  - `ff23506` 2026-12-25: NIST pack: weak keys of unknown use fail today; OIDs of weak ciphers are recognised
  - `768ce35` 2026-12-25: The declared scope names its target and its KMS exports
  - `99e6d39` 2026-12-25: CBOM reader: no asset vanishes, and the size of a key counts
  - `c7a03ee` 2026-12-24: diff: match by identity, notice a smaller scope, say what signatures show
  - `24b6eaa` 2026-12-24: Read a CBOM in full and match rules on every algorithm it names
  - `a3d735e` 2026-12-24: Refuse pinned scope rules that a pull request can turn off, and bound matching
  - `57b0862` 2026-12-24: diff: a gate does not pass on what the reports cannot show
  - `17a58a4` 2026-12-14: fix(report): refuse a CBOM that can only be read in part (AQ-06)
  - `a261be9` 2026-12-09: W1-08b-ai-diff-archives: diff for AI assets, scan --ai --image, ignores in archive members
- `crates/aegisq-policy/src/rules.rs`:
  - `45048e2` 2026-12-25: Discovery: a DSA key is reported with its size
  - `528512f` 2026-12-25: Policy rules: a rule for another directory is not run on every path
  - `76a70e3` 2026-12-25: Policy hints: no hint about a name that the rule also has in AegisQ's spelling
  - `027f656` 2026-12-25: Gates: what a scan left out, a report's age and subject, and changed lines
  - `95af2b7` 2026-12-25: Policy rules: a waiver names every algorithm, a deny rule holds in every spelling
  - `a1adfd2` 2026-12-24: attest: refuse keys that differ in case, odd key lines and large heads
  - `24b6eaa` 2026-12-24: Read a CBOM in full and match rules on every algorithm it names
  - `a3d735e` 2026-12-24: Refuse pinned scope rules that a pull request can turn off, and bound matching
  - `0f42bd8` 2026-12-24: Policy: approve an MCP server only for what was approved
  - `34de3bc` 2026-12-24: policy check: an incomplete scan or a tree's own scopes cannot pass a gate
  - `e0354cb` 2026-12-09: W1-19b-v1-leftovers: 1.x error and reason text no longer repeat input
  - `94e080a` 2026-12-09: W1-08c-ai-gateway-route: Approved gateway hosts reach scan --ai
  - `f1d8b8e` 2026-12-08: W1-03-aibom-gate: AIBOM policy hooks, corpus and inventory feed
- `crates/aegisq-core/src/recognised.rs`:
  - `ff23506` 2026-12-25: NIST pack: weak keys of unknown use fail today; OIDs of weak ciphers are recognised
  - `24b6eaa` 2026-12-24: Read a CBOM in full and match rules on every algorithm it names
- `crates/aegisq-policy/src/evidence.rs`:
  - `027f656` 2026-12-25: Gates: what a scan left out, a report's age and subject, and changed lines
  - `768ce35` 2026-12-25: The declared scope names its target and its KMS exports
  - `c7a03ee` 2026-12-24: diff: match by identity, notice a smaller scope, say what signatures show
  - `a3d735e` 2026-12-24: Refuse pinned scope rules that a pull request can turn off, and bound matching
  - `57b0862` 2026-12-24: diff: a gate does not pass on what the reports cannot show
- `crates/aegisq-policy/src/data/format.rs`:
  - `46d9b10` 2026-12-25: Data policy: a declaration counts from the day it is made, jurisdictions included
  - `733d48e` 2026-12-24: Lower a class only when all of the data is transformed, and bound the engine
  - `0b768ec` 2026-12-24: Name no key in the error for a table header given twice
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
  - `46d9b10` 2026-12-25: Data policy: a declaration counts from the day it is made, jurisdictions included
  - `733d48e` 2026-12-24: Lower a class only when all of the data is transformed, and bound the engine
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
  - `76a70e3` 2026-12-25: Policy hints: no hint about a name that the rule also has in AegisQ's spelling
  - `f19cf6e` 2026-12-25: Data policy: texts, equal flows and warning limits
  - `442e9cd` 2026-12-25: Data policy: a step counts the names it copies
  - `9267f88` 2026-12-24: Settle the lints and record the full runs of the policy checks
  - `733d48e` 2026-12-24: Lower a class only when all of the data is transformed, and bound the engine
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
- `crates/aegisq-policy/src/data/flowset.rs`:
  - `442e9cd` 2026-12-25: Data policy: a step counts the names it copies
  - `733d48e` 2026-12-24: Lower a class only when all of the data is transformed, and bound the engine
- `crates/aegisq-policy/src/data/fixture.rs`:
  - `733d48e` 2026-12-24: Lower a class only when all of the data is transformed, and bound the engine
  - `197d638` 2026-12-24: policy: decide every request by the org policy as well (U10-F1 to F16, P0A-F43)
  - `17ea9b6` 2026-12-17: fix(policy): policy test checks and compares categories (AQ-04)
  - `103c2ab` 2026-12-14: fix(policy): policy test checks effects, waivers and the baseline's decision facts (AQ-04)
  - `e0354cb` 2026-12-09: W1-19b-v1-leftovers: 1.x error and reason text no longer repeat input
  - `6e64535` 2026-12-09: W1-18c-review-policy-engine: Decision semantics and resolver fixes from the W1 pre-review
  - `f45e6c9` 2026-12-08: W1-06-policy-test: Decision engine and aegisq policy test
- `crates/aegisq-policy/src/data/replay.rs`:
  - `f19cf6e` 2026-12-25: Data policy: texts, equal flows and warning limits
  - `442e9cd` 2026-12-25: Data policy: a step counts the names it copies
  - `733d48e` 2026-12-24: Lower a class only when all of the data is transformed, and bound the engine
  - `197d638` 2026-12-24: policy: decide every request by the org policy as well (U10-F1 to F16, P0A-F43)
  - `470d8cc` 2026-12-20: policy: per-part transform obligations (AQ-02(b), Option B); fix FP-5
  - `17ea9b6` 2026-12-17: fix(policy): policy test checks and compares categories (AQ-04)
  - `103c2ab` 2026-12-14: fix(policy): policy test checks effects, waivers and the baseline's decision facts (AQ-04)
  - `6120bc0` 2026-12-09: W1-19a-policy-coverage: Close the data-policy category-coverage gaps, failing closed
  - `6e64535` 2026-12-09: W1-18c-review-policy-engine: Decision semantics and resolver fixes from the W1 pre-review
  - `f45e6c9` 2026-12-08: W1-06-policy-test: Decision engine and aegisq policy test
