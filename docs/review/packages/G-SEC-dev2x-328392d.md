# G-SEC reviewer package: `dev/2.x` at `328392d74648`

Prepared 2026-12-25 by an agent, unreviewed. It replaces the package pinned at `cfbac69` (2026-12-25), which stays here as history. **That one had an AI review on 2026-12-25** ([its summary](../ai/2026-12-25-cfbac69/SUMMARY.md)): of its 55 paths 18 were approved, 17 had an approval of the same content from before, and changes were asked for in 20. This pin holds the fixes. An approval of the old content still holds for the paths marked "same as `cfbac69`", and only for those. What the author says about each finding is in [RESPONSE.md](../ai/2026-12-25-cfbac69/RESPONSE.md): read it after forming your own view. **This package is not a review.** It pins exactly what a reviewer reads, human or AI, and lists what each path must be checked for. A test run, a fuzzing campaign, a bounded check or the author's own text does not count as review ([REVIEW_GATES.md](../../REVIEW_GATES.md#what-counts-as-a-review)). When this was written, seven of the gated paths had a recorded review of this content, by an AI ([LEDGER.toml](../../reviews/LEDGER.toml)).

The reviewer is a security reviewer of untrusted-input parsers and network behaviour ([PLAN_1.0.md](../../PLAN_1.0.md) 10-01). 51 paths in 10 review units. Units U5 and U10 are experimental, outside the 1.0 contract, and could be reviewed separately.

## 1. What is pinned

| | |
|---|---|
| Branch | `dev/2.x` |
| Commit | `328392d746489c6dffd0a3eb27a7bbea5170de5ed2458ce83106de86ffee3622` |
| Version | `1.1.0-dev` |
| Verify at that commit | See [CANDIDATE.md](../../CANDIDATE.md) |
| Hash list | [`dev2x-328392d.sha256`](dev2x-328392d.sha256): every gated path, `sha256sum` format |

Check the pin yourself before you start. In a clone of the repository:

```bash
git fetch origin dev/2.x
git checkout --detach 328392d746489c6dffd0a3eb27a7bbea5170de5ed2458ce83106de86ffee3622
git show FETCH_HEAD:docs/review/packages/dev2x-328392d.sha256 | sha256sum -c
cargo xtask review-gates --list
```

The hash list is read from the branch, because a commit cannot hold a list of its own hashes. Every line of `sha256sum -c` must read `OK`, and `review-gates --list` must print the same hashes. Read the file that commit holds; the package's own commit and later commits do not count. If you review any other content, record the hash you actually reviewed.

A review is bound to a path's SHA-256. When the file changes, the ledger entry stays as history and the change needs a new review: `cargo xtask review-gates` reports it as "changed since the review".

## 2. Review units

### U1. Key and certificate material in scanned files

Threat model rows: T1, T5 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: X-1, X-2 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Private keys are recognised by their header line, by the outer structure of a DER file, or by the shape of the other key formats, and their contents never reach an output (X-1). Certificate and key parsing of untrusted bytes goes through x509-parser 0.16 (T5). `untrusted.rs` and its modules hold the only rules for masking secrets and cleaning names. New at this pin: the value of an option of a command, of a header and of a server's password setting is masked, in quotes, lists and chains of calls; so are the key of a token call, what a secret is compared with or copied to, and random text in every kind of literal; the start of an address counts whole characters (one of several bytes ended a scan). Private keys in PVK files and CryptoAPI blobs, and JSON Web Keys in more kinds of literals, are found; the forms that are still silent are listed at the top of `shapes.rs`. A share of short random strings that nothing marks as a secret is still shown. Look for a secret that a common call or setting shows, for a writer that does not call these rules, for a key form that is neither reported nor counted, and for a line whose masking takes long.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/material.rs` | `f78597efed241b0a81d6e8dd5cd3c52fe54076841a6c0609059f61bdebc78fd0` | 1568 | changed since rc.1 (14 commits); **changed since** `cfbac69` | material_der, material_pem, material_ssh_keys |
| `crates/aegisq-discovery/src/material/shapes.rs` | `522e4ca86796ab20e0e544b2016d305ae013575aa27a0150ffac58d8073d4154` | 830 | new since rc.1 (4 commits); **changed since** `cfbac69` | material_pem in part; none of its own |
| `crates/aegisq-core/src/untrusted.rs` | `3937799b0c7d570081503ca18b29336b9e73c06f3bd7c52fe97a4cbc54aa14ba` | 4993 | new since rc.1 (10 commits); **changed since** `cfbac69` | redact |

### U2. Source syntax analysis (tree-sitter, C parsers)

Threat model rows: T5b ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-4, D-5, D-6 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Untrusted source passed to C parsers within the 2 MiB size cap and the parse budget; iterative walks; which nodes count as calls, strings and comments; constants and wrappers followed within one file and one level. New at this pin: every file, member and export has a guard, so a fault costs one file and is counted; the evidence of a call is built in one pass and bounded; the parser process is started as the running program itself, cannot be dumped, and is asked no more after eight files in a row without an answer (`process.rs`); its answer must be made of text of the file and stays within a total. More forms of a weak call are found, and a byte-order mark hides nothing. `discovery/src/lib.rs` (the guard), `source.rs`, `source/imports.rs` and `protocols.rs` are not gated; read them with this unit. Look for a way to write a call that is still missed, for a file whose failure is not counted, for an answer of the process that is believed wrongly, and for a step without a bound.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/ast/mod.rs` | `76648ccd3a96fd1c7b11a9e9b16b17b49df858e89a539d105c81a2ca6b4f1416` | 1993 | changed since rc.1 (13 commits); **changed since** `cfbac69` | every ast_* target |
| `crates/aegisq-discovery/src/ast/process.rs` | `2947d0f7107269c0782c41c6a089586deacb4acddceebcc3a237bb29652d1abf` | 420 | new since rc.1 (2 commits); **changed since** `cfbac69` | ast_answer (the answers) |
| `crates/aegisq-discovery/src/ast/python.rs` | `7ec487810af9d5aafd52246503e7965b6923e3a79d63b8869e7291afdab55aeb` | 232 | changed since rc.1 (4 commits); same as `cfbac69` | ast_python |
| `crates/aegisq-discovery/src/ast/java.rs` | `95c853987e064e45dad4abd0bc7ece576183a31970889d27f839594dd4a0ed3c` | 300 | changed since rc.1 (3 commits); same as `cfbac69` | ast_java |
| `crates/aegisq-discovery/src/ast/go.rs` | `0b74d01c0453650593ef0a7e289b4daa3e145836381c0a32e700a4297fa4f4dd` | 133 | changed since rc.1 (2 commits); same as `cfbac69` | ast_go |
| `crates/aegisq-discovery/src/ast/typescript.rs` | `fad70cd34821262edac53e69d67ea7d8ceb13bc1bf1960c480efd270812a1f60` | 497 | changed since rc.1 (5 commits); **changed since** `cfbac69` | ast_ts |
| `crates/aegisq-discovery/src/ast/csharp.rs` | `adaff3cf69ca9fcf4535bf2ca34c76d33a181a17e72ff8348072b1a3c0c5461c` | 672 | changed since rc.1 (4 commits); same as `cfbac69` | ast_csharp |
| `crates/aegisq-discovery/src/ast/rust.rs` | `96572af8766ae1af5d09b827bd7ac408e9dee1c145ecd55206fbb87b0bb9be86` | 683 | changed since rc.1 (6 commits); same as `cfbac69` | ast_rust |
| `crates/aegisq-discovery/src/ast/wrappers.rs` | `c8088f99dcc46ae1357fa176a25be6355a067ef7dfe679587102275676775ef8` | 1156 | changed since rc.1 (9 commits); **changed since** `cfbac69` | ast_wrappers |

### U3. Archives, images and binaries

Threat model rows: T31, T32 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-2, D-5, X-5 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Entry, decompressed-byte and ratio limits; encrypted members skipped; entry names and digests never used as paths; links recorded and never followed on disk; content that is skipped is counted as a coverage failure. New at this pin: a link is looked up in all layers; a name that readers understand differently is counted; the tables of an ELF file are found by address as the loader finds them, and one without a clear place is counted; the certificates of an APK signature are read, from the public description and tested with made files only; a large JAR behind a start script is read inside other archives; two shapes of an ELF file that kept a scan busy are bounded. Of a small zip a scan can still take about 18 seconds. The limits are the author's choice, and `binary/limits.rs` is not gated. Compare what it reads with what `tar`, Java, Python and a container runtime read, and look for anything neither read nor counted.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/binary/elf_pe.rs` | `f879b14801837af301297915941f0fa35d6b468adb7c2d93624dfb3a3a064e5c` | 2082 | changed since rc.1 (8 commits); **changed since** `cfbac69` | elf_pe |
| `crates/aegisq-discovery/src/binary/archive.rs` | `a938f3fb68729929fd4b45e607682e4ff8e12ade86ef48a19d5a484ab865ac9b` | 1250 | changed since rc.1 (7 commits); **changed since** `cfbac69` | jar |
| `crates/aegisq-discovery/src/binary/names.rs` | `aad6fa9e09bcbbeedd377e140a4c472a6dfbddbc34d2fd8fe1054591956977d5` | 474 | new since rc.1 (2 commits); **changed since** `cfbac69` | jar, oci (through their callers) |
| `crates/aegisq-discovery/src/binary/jar.rs` | `3f750004ae8c6d393af3126443f7627e90c785838081c4ad9e285d138b0b9194` | 982 | changed since rc.1 (12 commits); **changed since** `cfbac69` | jar |
| `crates/aegisq-discovery/src/binary/oci.rs` | `e1b01c585e689c747e0b5bb7bfd02d23241ac02ad05f4eb6a74510ccb9fa8b63` | 2915 | changed since rc.1 (13 commits); **changed since** `cfbac69` | oci |

### U4. Cloud KMS exports and Terraform

Threat model rows: T33 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: X-4 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Field allow-lists; values kept only as plausible key-spec names or identifiers; Terraform state skipped unless `--include-tfstate`; parse errors reported by position only. New at this pin: `values.rs` is written anew with one budget in bytes for each file, paid before anything is read, copied or compared, and what is cut is counted; Google and Azure keys without an identifier are read; more module arguments and other resource types that set a key spec count; a key without a known spec makes the scan incomplete. `expr.rs` has not changed, and its review asked for changes: **U4-F1 to U4-F3 are still open** (details withheld, [RESPONSE.md](../ai/2026-12-25-cfbac69/RESPONSE.md)). Look for a key spec that is dropped in silence, for a text of an expression in a report, and for a default that is assumed wrongly.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/kms/terraform.rs` | `2a43e9c3f4c7c979527c534c483505ea496667932407aa348a8e3d7ba76f54c5` | 2526 | changed since rc.1 (6 commits); **changed since** `cfbac69` | hcl |
| `crates/aegisq-discovery/src/kms/terraform/values.rs` | `ebf3955abf8c859ebdc2952fddd0afd5161e1c80482096b1de420b8e6273d897` | 1165 | new since rc.1 (2 commits); **changed since** `cfbac69` | hcl (through terraform.rs) |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | `652a252eb073a72f13a66f28e37b67de66959cfead17f05663d1ca2aa7a9b651` | 1914 | changed since rc.1 (8 commits); **changed since** `cfbac69` | kms_json |
| `vendor/hcl-edit/src/parser/expr.rs` | `113a360e14ceacdce52b2d50600286f1e2ed5300bba3b4df0b6ea4f1880adc50` | 953 | new since rc.1 (1 commit); same as `cfbac69` | hcl |

### U5. AI asset discovery (`experimental-ai`, outside 1.0)

Threat model rows: T38, T43, T44 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: X-3, X-5 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

MCP configuration field allow-list; per-user configuration locations, symbolic links refused; AI SDK call sites, base-URL routes and the exact-host `gateway` rule. A credential found here must reach no output (X-3). New at this pin: an address among the arguments of a server is its route, and bridges get a note; a client that may go elsewhere has no default route; a package that is an interpreter or launcher is not pinned; files of more clients are read, and configurations in forms that are not read are counted. Not followed: a client passed as a parameter, and the packages of other makers in Go, Java, C# and Rust. Look for a route or a pin that says more than the file does, and for a server that is neither listed nor counted.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/ai/mcp.rs` | `7b4afce1703c3d5ad4e67f4f221f9dc9c5612aca76a7af0c1c6ee6bdd5dfa687` | 3935 | new since rc.1 (10 commits); **changed since** `cfbac69` | mcp_config |
| `crates/aegisq-discovery/src/ai/user_configs.rs` | `5000e67046abe1361231a0c566717df6759772f325923be0808b9097ccdf0d20` | 442 | new since rc.1 (3 commits); same as `cfbac69` | none |
| `crates/aegisq-discovery/src/ai/callsite.rs` | `6c2d15881c89802b82322025eb100f3177310f72c210fed9c81cccabd9619d26` | 3523 | new since rc.1 (12 commits); **changed since** `cfbac69` | none (ai_endpoint_url covers `ai/endpoint.rs`, which it calls) |

### U6. Network probe

Threat model rows: T8, T13, T14, T15, T16, T34 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: H-3 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Which endpoints may be contacted (allow-list), exactly what is sent, bounded replies. The TLS verifier records certificates without validating trust; it must stay unavailable to anything but the probe (H-3), and the gateway must never inherit it. New at this pin: **at most two more connections**, to the same target and address and inside the same time, ask for a certificate of the other kind of key, and only when every certificate seen is of one kind; the certificate of a TLS 1.2, 1.1 or 1.0 answer is read; one that came before a handshake broke off is reported as such, and never counts as verified. TLS 1.0 and 1.1 are not tried after STARTTLS; P-521, X448 and ffdhe are not offered in TLS 1.3. Look for a failure that reads as "refused", and for bytes sent beyond those the threat model lists.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-probe/src/allow.rs` | `064b230892f4df0a6a839a77c82c9d43cd600d24bbe2f50d453890a8543a0028` | 738 | changed since rc.1 (3 commits); same as `cfbac69` | allow_list |
| `crates/aegisq-probe/src/lib.rs` | `ded4a986280432806c024bc9704a413621dcbbaef50b3d19d94ee66eef95ca56` | 1682 | changed since rc.1 (7 commits); **changed since** `cfbac69` | none |
| `crates/aegisq-probe/src/tls.rs` | `4007d3e3a67cc6346994ac08745743f4862f4a5ce2dfe5dc4e6e4fec41546a97` | 634 | changed since rc.1 (5 commits); **changed since** `cfbac69` | none (the handshake is rustls and AWS-LC) |
| `crates/aegisq-probe/src/ssh.rs` | `8bf57ef2bcf4e44a57a5792a840e82350cc9db14baaa3271e4af46fa4ed790f4` | 345 | changed since rc.1 (3 commits); **changed since** `cfbac69` | probe_ssh |
| `crates/aegisq-probe/src/legacy.rs` | `31e4aa3dbb79b74bb1a6dabc2e6d175cce429f40bcbfc2e085358b9126461c94` | 779 | changed since rc.1 (5 commits); **changed since** `cfbac69` | server_hello |
| `crates/aegisq-probe/src/tls12.rs` | `e0115714d9b402308f1e52ae0b33ad96dab14365aaec00b95051c9636a055e7b` | 190 | new since rc.1 (2 commits); **changed since** `cfbac69` | none of its own |
| `crates/aegisq-probe/src/mask.rs` | `4b1ddd470e81654e3a925e5b863ae42ad24b8ac1864ba038b66eaab844883570` | 160 | new since rc.1 (2 commits); same as `cfbac69` | none |
| `crates/aegisq-probe/src/socks.rs` | `6d79f20da7ecfdd3192cf07c4e8992575ba52a44fa436609150fb98d102c6b28` | 428 | unchanged since rc.1 (0 commits); same as `cfbac69` | socks_reply |
| `crates/aegisq-probe/src/starttls/mod.rs` | `3c4f2dbb3cfc4815981aa5ea3ad67bbb0c621e6d7a3876c1e153ec3f0661916b` | 321 | changed since rc.1 (1 commit); same as `cfbac69` | smtp_reply |
| `crates/aegisq-probe/src/starttls/smtp.rs` | `c15abdaa1a4844e7f83ba888fe1b27a2a92748c9228f3a7a285ecf8a2406505a` | 101 | unchanged since rc.1 (0 commits); same as `cfbac69` | smtp_reply |
| `crates/aegisq-probe/src/starttls/ldap.rs` | `612b5a104660acb8e6caded52e2d806b3fadb626ac82104c17b98cfd9b78d226` | 380 | unchanged since rc.1 (0 commits); same as `cfbac69` | ldap_ber |
| `crates/aegisq-probe/src/starttls/postgres.rs` | `bca6da0c9f6b0228ff01c7f0dfc42f08eb8092b1aff92f79402da7cf041a6122` | 104 | unchanged since rc.1 (0 commits); same as `cfbac69` | none |

### U7. Benchmark input and the out-of-process provider protocol

Threat model rows: T19, T29 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: B-3 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

The ACVP vector-set parser; the child process started by `bench kat --provider-cmd` and the parser of its replies. Neither file has changed since `98982a7`, and the first review of 2026-12-25 approved both. The child inherits the environment, and only each reply has a time limit (documented).

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-bench/src/acvp.rs` | `c2174ed05a9d6d343ad814af9d3798c895dfe00756d126eb9df7d210b8d2041f` | 193 | changed since rc.1 (3 commits); same as `cfbac69` | acvp_json |
| `crates/aegisq-bench/src/providers/external.rs` | `8346096cca2ff5c249d9bd2e67f84d7f1b3c290e7bd6e6ca3c924efff1943f9b` | 643 | changed since rc.1 (3 commits); same as `cfbac69` | external_reply |

### U8. Report readers

Threat model rows: T12, T27 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-1 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

The report parser behind `aegisq diff`, and the CBOM reader, which never reads key-material values. New at this pin: the kind of a document is decided in one place, `policy/src/document.rs` (G-CRYPTO); two findings with a place are never one because of their component; a smaller size or one more broken version is worse also at the same priority; the CBOM reader keeps the size, curve and mode beside a name and refuses component types that CycloneDX does not have. Scans of two repositories both named "." cannot be told apart. The place of a scan is known only inside a git repository. Look for a worse later scan that still exits 0.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-report/src/diff.rs` | `92d53e60ba871ae1f629a7af13586b011d0a093f3d42abf688f41357cec59be9` | 1800 | changed since rc.1 (11 commits); **changed since** `cfbac69` | snapshot_json |
| `crates/aegisq-report/src/json_in.rs` | `4f5bca27764ada134a27265b9c5dd5735b1ff5a8538c21a42749848c3058d580` | 85 | new since rc.1 (3 commits); same as `cfbac69` | snapshot_json, cbom_in |
| `crates/aegisq-report/src/cbom_in.rs` | `3e2e4ade5da6147c571229c4a769ac8f4e028f69d3f472b8ec8937a7ff5ae646` | 1865 | changed since rc.1 (13 commits); **changed since** `cfbac69` | cbom_in |

### U9. Policy rules

Threat model rows: T26 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-1 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

The policy rule parser behind `aegisq policy check`, and the invariant that no rule can waive a private-key finding. New at this pin: `beside.rs`: a rule sees the size, curve and mode that a CBOM gives beside a name, and a waiver has to name them; a wildcard waives only what it names; every pattern that can match nothing is named; a scope that cannot be read gives a warning; all formats say whether age and subject were checked. `cmd/policy.rs`, which makes the exit code, is not gated. A report says these things about itself, so whoever can edit the report can change them. Look for a report that is silent and passes without a note, for a waiver wider than its text, and for a spelling that a deny rule misses.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-policy/src/rules.rs` | `681f15b9226be041a2028ec2a770fdcdc759c92ec0b5a77dbfc521697c81650e` | 2541 | changed since rc.1 (14 commits); **changed since** `cfbac69` | policy_rules |
| `crates/aegisq-policy/src/beside.rs` | `35ede89960c927089cbe24b3b21dbefc548d728240cdce006667536830e75394` | 205 | new since rc.1 (1 commit); **new** | policy_rules and cbom_in in part; none of its own |
| `crates/aegisq-core/src/recognised.rs` | `09a9bac2c8bd41c9f8ed4d7b8194bc4b2d5506f65a220d68470b550ead65a1fa` | 210 | new since rc.1 (3 commits); **changed since** `cfbac69` | policy_rules, cbom_in (through their callers) |
| `crates/aegisq-policy/src/evidence.rs` | `bb7121de5bb5b306857c2100124e385fb0556d55179a5f42b7c55babc1596757` | 651 | new since rc.1 (6 commits); **changed since** `cfbac69` | snapshot_json |

### U10. Data-policy engine (`experimental-data-policy`, outside 1.0)

Threat model rows: T37, T40, T42 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: section P, which points to I-1 to I-24 of FORMAL_POLICY_SPEC.md ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

New since rc.1. The document and waiver parser, the resolver, the decision engine, fixtures and replay. An effective policy carries its org policy word for word, and the engine decides every request under both, the more restrictive winning. New at this pin: a reroute to a destination that the baseline does not name gates as a loosening; a lost category is never a tightening; the org policy inside an effective one is asked as if it stood alone; the list of what is overridden follows what was applied. Look for a request that is decided more loosely than the org file alone would decide it. Evidence, not review: the reference model and the bounded checks E-1 to E-11 at the default bound. The mutation run was not repeated. The engine decides no real traffic.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-policy/src/data/format.rs` | `b9dcdb21e1a1b007d9d660554da639f22e2602564ba83309ef8d4ac568ba5665` | 2767 | new since rc.1 (15 commits); **changed since** `cfbac69` | data_policy |
| `crates/aegisq-policy/src/data/resolve.rs` | `66eec7c42f203d16fafcb1af5e8238425c93dc3ea7712ea46c0c2a0c57d37323` | 2602 | new since rc.1 (20 commits); same as `cfbac69` | data_policy (through `resolve::resolve`) |
| `crates/aegisq-policy/src/data/engine.rs` | `b79e916f03c89eca68ed111731cc4911831a8a0e0e798468cea7e03bef3fc3fb` | 2464 | new since rc.1 (22 commits); **changed since** `cfbac69` | none |
| `crates/aegisq-policy/src/data/flowset.rs` | `2e5d6e05d74aef7390aeef7ed895ecfb9fe6c29c147c2705c61f6c8b4723aa6d` | 272 | new since rc.1 (2 commits); same as `cfbac69` | none |
| `crates/aegisq-policy/src/data/fixture.rs` | `8a242195baeec2a62947441cbcccd02c92a8738950558f4475e9b8e13929d977` | 854 | new since rc.1 (7 commits); same as `cfbac69` | data_policy (through `fixture::parse`) |
| `crates/aegisq-policy/src/data/replay.rs` | `e5dfcd5595a43c22eb93ffd2e66b51e9a11a85f3963ff5b84ccabece57cd67ea` | 885 | new since rc.1 (11 commits); **changed since** `cfbac69` | none |

## 3. Evidence for the reviewer, which is not review

- Tests: [CANDIDATE.md](../../CANDIDATE.md) says which runs passed at this pin. The author wrote these tests.
- Fuzzing: no hour counts for this pin yet ([QUALIFICATION.md](../../../fuzz/QUALIFICATION.md), [STATUS.md](../../../fuzz/STATUS.md)). Earlier hours were spent on other code. Paths whose fuzz column reads "none" have no target of their own.
- The reviews of [2026-12-23](../ai/2026-12-23/), [2026-12-24](../ai/2026-12-24/) and 2026-12-25 ([first](../ai/2026-12-25/), [second](../ai/2026-12-25-cfbac69/)), with their reports. They were made by AI sessions that wrote none of the code.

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
  - `69bfc37` 2026-12-25: Mask more forms of secrets, find more private keys, rate unread digests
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
  - `69bfc37` 2026-12-25: Mask more forms of secrets, find more private keys, rate unread digests
  - `45048e2` 2026-12-25: Discovery: a DSA key is reported with its size
  - `1139dbd` 2026-12-25: Mask defaults of secrets, count key specs set by expressions
  - `5d1ced0` 2026-12-24: Report private keys without a PEM header, and count key files that nothing read
- `crates/aegisq-core/src/untrusted.rs`:
  - `a292248` 2026-12-25: Mask the value of an option whose command stands on a line before
  - `69bfc37` 2026-12-25: Mask more forms of secrets, find more private keys, rate unread digests
  - `cfbac69` 2026-12-25: Fix two panics on characters of several bytes that fuzzing found
  - `1139dbd` 2026-12-25: Mask defaults of secrets, count key specs set by expressions
  - `16d4065` 2026-12-24: Mask the password of Rust's pbkdf2_hmac, and no field name after a secret one
  - `1933c4c` 2026-12-24: Mask secrets in calls over several lines, addresses and random text of any alphabet
  - `d33c467` 2026-12-24: Fix the faults that the fixes of the third candidate brought in
  - `76cd957` 2026-12-24: AI keys: one list of prefixes for finding and for masking
  - `824315e` 2026-12-24: Key material: read or count every PEM block and DER key (U1-F2, F4, F6 to F12)
  - `1cb8dd1` 2026-12-24: One place that makes untrusted text safe: secrets, control characters, links
- `crates/aegisq-discovery/src/ast/mod.rs`:
  - `06be580` 2026-12-25: Source analysis: bounded evidence, a guard for each file, silent calls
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
  - `06be580` 2026-12-25: Source analysis: bounded evidence, a guard for each file, silent calls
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
  - `06be580` 2026-12-25: Source analysis: bounded evidence, a guard for each file, silent calls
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
  - `06be580` 2026-12-25: Source analysis: bounded evidence, a guard for each file, silent calls
  - `5cc836f` 2026-12-25: Read calls, imports and settings that were silently missed
  - `0f9656f` 2026-12-24: discovery: use a constant or a wrapper's argument only where it holds
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
  - `6ee797e` 2026-12-23: Hold the syntax analysis limit, and bound path patterns
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
  - `43278c5` 2026-12-20: DA step 5b: helper following behind experimental-helpers; corpus v1 kept
  - `eaebda8` 2026-12-09: W1-08-ai-callsites: AI SDK client call sites with their route in scan --ai
  - `6cc4f8e` 2026-12-08: W1-00-scaffold: Feature flags, clap variants and string/comment distinction
- `crates/aegisq-discovery/src/binary/elf_pe.rs`:
  - `1bebc8e` 2026-12-25: Read or count what archives, images and executables could hide (U3)
  - `45048e2` 2026-12-25: Discovery: a DSA key is reported with its size
  - `147a008` 2026-12-25: Name every server and every way it is started, and read import lists once
  - `01c23ed` 2026-12-25: Read archive members under every name that their readers give them
  - `ff0b8f1` 2026-12-24: discovery: read or count every byte of an archive, within bounds
  - `22ac0e0` 2026-12-24: Read or count everything an archive, an image or an executable holds
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
  - `b88f3f6` 2026-12-20: DA-6: content not analysed inside archives makes a scan incomplete
- `crates/aegisq-discovery/src/binary/archive.rs`:
  - `1bebc8e` 2026-12-25: Read or count what archives, images and executables could hide (U3)
  - `147a008` 2026-12-25: Name every server and every way it is started, and read import lists once
  - `01c23ed` 2026-12-25: Read archive members under every name that their readers give them
  - `ff0b8f1` 2026-12-24: discovery: read or count every byte of an archive, within bounds
  - `22ac0e0` 2026-12-24: Read or count everything an archive, an image or an executable holds
  - `92b45fe` 2026-12-24: Fix the kms_json fuzz check for a zip named as an export
  - `b88f3f6` 2026-12-20: DA-6: content not analysed inside archives makes a scan incomplete
- `crates/aegisq-discovery/src/binary/names.rs`:
  - `1bebc8e` 2026-12-25: Read or count what archives, images and executables could hide (U3)
  - `01c23ed` 2026-12-25: Read archive members under every name that their readers give them
- `crates/aegisq-discovery/src/binary/jar.rs`:
  - `06be580` 2026-12-25: Source analysis: bounded evidence, a guard for each file, silent calls
  - `1bebc8e` 2026-12-25: Read or count what archives, images and executables could hide (U3)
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
  - `1bebc8e` 2026-12-25: Read or count what archives, images and executables could hide (U3)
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
  - `b5b55bc` 2026-12-25: Bound what Terraform expressions cost, and close gaps in KMS and AI discovery
  - `1139dbd` 2026-12-25: Mask defaults of secrets, count key specs set by expressions
  - `3478c99` 2026-12-24: kms: count what an export or a Terraform file does not show (U4b-2 to U4b-7)
  - `531ebb4` 2026-12-24: Read .tofu and .tf.json, and count cloud keys that are not read
  - `f82608a` 2026-12-24: Classify an algorithm name only when every part of it is understood
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
- `crates/aegisq-discovery/src/kms/terraform/values.rs`:
  - `b5b55bc` 2026-12-25: Bound what Terraform expressions cost, and close gaps in KMS and AI discovery
  - `1139dbd` 2026-12-25: Mask defaults of secrets, count key specs set by expressions
- `crates/aegisq-discovery/src/kms/cli_json.rs`:
  - `b5b55bc` 2026-12-25: Bound what Terraform expressions cost, and close gaps in KMS and AI discovery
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
  - `b5b55bc` 2026-12-25: Bound what Terraform expressions cost, and close gaps in KMS and AI discovery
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
  - `b5b55bc` 2026-12-25: Bound what Terraform expressions cost, and close gaps in KMS and AI discovery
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
  - `cc8224c` 2026-12-25: Fix the findings of the ninth review in reports, rules, probe and data policy
  - `43cd541` 2026-12-25: Report every certificate chain the probe received
  - `190eeec` 2026-12-24: Probe: keep what was observed and report older versions
  - `21f98c5` 2026-12-24: Probe: no answer is not a refusal, and nothing a server sends is trusted (U6)
  - `1842e2b` 2026-12-24: Read OpenSSL group lists and SSH name lists by their own syntax
  - `a7631a2` 2026-12-17: fix(probe): a time budget for each target's whole probe (AQ-07)
  - `a8878aa` 2026-12-14: fix(probe): report SSH ciphers and MACs both ways, read KEXINIT whole (AQ-10)
- `crates/aegisq-probe/src/tls.rs`:
  - `cc8224c` 2026-12-25: Fix the findings of the ninth review in reports, rules, probe and data policy
  - `43cd541` 2026-12-25: Report every certificate chain the probe received
  - `190eeec` 2026-12-24: Probe: keep what was observed and report older versions
  - `21f98c5` 2026-12-24: Probe: no answer is not a refusal, and nothing a server sends is trusted (U6)
  - `f492420` 2026-12-14: fix(probe): one deadline per TLS handshake and SSH exchange (AQ-07)
- `crates/aegisq-probe/src/ssh.rs`:
  - `cc8224c` 2026-12-25: Fix the findings of the ninth review in reports, rules, probe and data policy
  - `a8878aa` 2026-12-14: fix(probe): report SSH ciphers and MACs both ways, read KEXINIT whole (AQ-10)
  - `f492420` 2026-12-14: fix(probe): one deadline per TLS handshake and SSH exchange (AQ-07)
- `crates/aegisq-probe/src/legacy.rs`:
  - `d86dbf5` 2026-12-25: State and fuzz the bound of the TLS answer with its certificates
  - `cc8224c` 2026-12-25: Fix the findings of the ninth review in reports, rules, probe and data policy
  - `190eeec` 2026-12-24: Probe: keep what was observed and report older versions
  - `21f98c5` 2026-12-24: Probe: no answer is not a refusal, and nothing a server sends is trusted (U6)
  - `f492420` 2026-12-14: fix(probe): one deadline per TLS handshake and SSH exchange (AQ-07)
- `crates/aegisq-probe/src/tls12.rs`:
  - `cc8224c` 2026-12-25: Fix the findings of the ninth review in reports, rules, probe and data policy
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
  - `3e6e18a` 2026-12-25: See a broken protocol version that is added to another one in CBOMs too
  - `cc8224c` 2026-12-25: Fix the findings of the ninth review in reports, rules, probe and data policy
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
  - `3e6e18a` 2026-12-25: See a broken protocol version that is added to another one in CBOMs too
  - `cc8224c` 2026-12-25: Fix the findings of the ninth review in reports, rules, probe and data policy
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
  - `cc8224c` 2026-12-25: Fix the findings of the ninth review in reports, rules, probe and data policy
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
- `crates/aegisq-policy/src/beside.rs`:
  - `cc8224c` 2026-12-25: Fix the findings of the ninth review in reports, rules, probe and data policy
- `crates/aegisq-core/src/recognised.rs`:
  - `69bfc37` 2026-12-25: Mask more forms of secrets, find more private keys, rate unread digests
  - `ff23506` 2026-12-25: NIST pack: weak keys of unknown use fail today; OIDs of weak ciphers are recognised
  - `24b6eaa` 2026-12-24: Read a CBOM in full and match rules on every algorithm it names
- `crates/aegisq-policy/src/evidence.rs`:
  - `cc8224c` 2026-12-25: Fix the findings of the ninth review in reports, rules, probe and data policy
  - `027f656` 2026-12-25: Gates: what a scan left out, a report's age and subject, and changed lines
  - `768ce35` 2026-12-25: The declared scope names its target and its KMS exports
  - `c7a03ee` 2026-12-24: diff: match by identity, notice a smaller scope, say what signatures show
  - `a3d735e` 2026-12-24: Refuse pinned scope rules that a pull request can turn off, and bound matching
  - `57b0862` 2026-12-24: diff: a gate does not pass on what the reports cannot show
- `crates/aegisq-policy/src/data/format.rs`:
  - `cc8224c` 2026-12-25: Fix the findings of the ninth review in reports, rules, probe and data policy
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
  - `cc8224c` 2026-12-25: Fix the findings of the ninth review in reports, rules, probe and data policy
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
  - `cc8224c` 2026-12-25: Fix the findings of the ninth review in reports, rules, probe and data policy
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
