# G-SEC reviewer package: `dev/2.x` at `fac40d1c7a24`

Prepared 2026-12-24 by an agent, unreviewed. It replaces the package pinned at `4cfb921` (2026-12-24), which stays here as history. **That package had an AI review on 2026-12-24** ([its summary](../ai/2026-12-24/SUMMARY.md)): 20 of its 48 paths approved, changes asked for in 28. This pin holds the fixes. An approval of the old content still holds for the paths marked "same as `4cfb921`", and only for those. What the author says about each finding is in [RESPONSE.md](../ai/2026-12-24/RESPONSE.md): read it after forming your own view. **This package is not a review.** It pins exactly what a reviewer reads, human or AI, and lists what each path must be checked for. A test run, a fuzzing campaign, a bounded check or the author's own text does not count as review ([REVIEW_GATES.md](../../REVIEW_GATES.md#what-counts-as-a-review)). When this was written, no gated path at this content had a recorded review.

The reviewer is a security reviewer of untrusted-input parsers and network behaviour ([PLAN_1.0.md](../../PLAN_1.0.md) 10-01). 47 paths in 10 review units. Units U5 and U10 are experimental, outside the 1.0 contract, and could be reviewed separately.

## 1. What is pinned

| | |
|---|---|
| Branch | `dev/2.x` |
| Commit | `fac40d1c7a2488d38068a5436a3166043ab80e3103c9fce6f934f717dea1168f` |
| Version | `1.1.0-dev` |
| Verify at that commit | See [CANDIDATE.md](../../CANDIDATE.md) |
| Hash list | [`dev2x-fac40d1.sha256`](dev2x-fac40d1.sha256): every gated path, `sha256sum` format |

Check the pin yourself before you start. In a clone of the repository:

```bash
git fetch origin dev/2.x
git checkout --detach fac40d1c7a2488d38068a5436a3166043ab80e3103c9fce6f934f717dea1168f
git show FETCH_HEAD:docs/review/packages/dev2x-fac40d1.sha256 | sha256sum -c
cargo xtask review-gates --list
```

The hash list is read from the branch, because a commit cannot hold a list of its own hashes. Every line of `sha256sum -c` must read `OK`, and `review-gates --list` must print the same hashes. Read the file that commit holds; the package's own commit and later commits do not count. If you review any other content, record the hash you actually reviewed.

A review is bound to a path's SHA-256. When the file changes, the ledger entry stays as history and the change needs a new review: `cargo xtask review-gates` reports it as "changed since the review".

## 2. Review units

### U1. Key and certificate material in scanned files

Threat model rows: T1, T5 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: X-1, X-2 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Private keys are recognised by their header line, by the outer structure of a DER file, or by the shape of the other key formats, and their contents never reach an output (X-1). Certificate and key parsing of untrusted bytes goes through x509-parser 0.16 (T5). `untrusted.rs` holds the only rules for masking secrets and cleaning names. New at this pin: it reads literals, brackets, calls and names in every language the scanner reads, and masks the key arguments of calls, also over several lines (`Context`); `material/shapes.rs` finds private keys without a PEM header (JSON Web Keys, age, WireGuard, PuTTY, OpenPGP and others); a file named as a key in which nothing was read is counted. A share of short random strings that nothing marks as a secret is still shown; the comment of `untrusted.rs` has the measured numbers. Look for a secret that a common call or setting shows, for a writer that does not call these rules, and for a key form that is neither reported nor counted. The changes to RSA and SSH keys before `4cfb921` have a guide with negative controls: [SSH-RSA-C29-C34-dev2x-f8f01a7.md](SSH-RSA-C29-C34-dev2x-f8f01a7.md).

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/material.rs` | `e2838fc96dd8ea4014c05c670e9e7c826b13eeaa25802e77daecefa2c5c2e29a` | 1525 | changed since rc.1 (12 commits); **changed since** `4cfb921` | material_der, material_pem, material_ssh_keys |
| `crates/aegisq-discovery/src/material/shapes.rs` | `4dbbea2f65b18130abe7f216f7930e8af8d6d8c4b27eac7fbd18e8a25940043e` | 550 | new since rc.1 (1 commit); **new** | material_pem in part; none of its own |
| `crates/aegisq-core/src/untrusted.rs` | `1a0c845c011856615b4ab50b737f4bc6ec6d4863b77a64629b37b7d222b84b75` | 3618 | new since rc.1 (6 commits); **changed since** `4cfb921` | none of its own; most targets check their output through it |

### U2. Source syntax analysis (tree-sitter, C parsers)

Threat model rows: T5b ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-4, D-5, D-6 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Untrusted source passed to C parsers within the 2 MiB size cap and the parse budget; iterative walks; which nodes count as calls, strings and comments; constants and wrappers followed within one file and one level. A crash inside the C parsers is not contained by `catch_unwind` (PERFORMANCE.md), and **U2b-4 is still open** (details withheld, [RESPONSE.md](../ai/2026-12-24/RESPONSE.md)). New at this pin: gaps and comments between the parts of a call are taken out before any rule sees it, constants have a scope in each grammar, the receiver of a method no longer shifts the arguments of a wrapper, renamed imports are followed, and a size counts only as a whole argument of its call. `source.rs`, `source/imports.rs` and `source/lexical.rs` are not gated, and the last review suggests gating the first two. Look for a way to write a call that is still missed, code taken for text, a size of another call, and a step without a bound.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/ast/mod.rs` | `7338efd44088da833024f7b5b2d6b1b16aa00689fc3b723e26f3a858c7f00bb9` | 1774 | changed since rc.1 (10 commits); **changed since** `4cfb921` | every ast_* target |
| `crates/aegisq-discovery/src/ast/python.rs` | `7ec487810af9d5aafd52246503e7965b6923e3a79d63b8869e7291afdab55aeb` | 232 | changed since rc.1 (4 commits); **changed since** `4cfb921` | ast_python |
| `crates/aegisq-discovery/src/ast/java.rs` | `9650b6eaf6264deaa98fc71f193413b75e34279a7be13ef8656f61cfb92e1862` | 195 | changed since rc.1 (2 commits); **changed since** `4cfb921` | ast_java |
| `crates/aegisq-discovery/src/ast/go.rs` | `0b74d01c0453650593ef0a7e289b4daa3e145836381c0a32e700a4297fa4f4dd` | 133 | changed since rc.1 (2 commits); **changed since** `4cfb921` | ast_go |
| `crates/aegisq-discovery/src/ast/typescript.rs` | `c23bf9d9e424f557c22323b3061d37c83e20f741cca26d865b1bb249aca225b1` | 491 | changed since rc.1 (3 commits); **changed since** `4cfb921` | ast_ts |
| `crates/aegisq-discovery/src/ast/csharp.rs` | `d225dfc133264fad6ee3ffdd3d782dc3a45728fe2544fc928ff2ce1b6b177460` | 587 | changed since rc.1 (2 commits); **changed since** `4cfb921` | ast_csharp |
| `crates/aegisq-discovery/src/ast/rust.rs` | `f5abb2f8b579eec4182d82bd184793c616641257d67a80084784a9d786853553` | 646 | changed since rc.1 (3 commits); **changed since** `4cfb921` | ast_rust |
| `crates/aegisq-discovery/src/ast/wrappers.rs` | `12ff28dc8fbba939e31d653a2021c59254cc54a49970af0d1c6f91895dc67b1d` | 1054 | changed since rc.1 (7 commits); **changed since** `4cfb921` | ast_wrappers |

### U3. Archives, images and binaries

Threat model rows: T31, T32 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-2, D-5, X-5 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Entry, decompressed-byte and ratio limits; encrypted members skipped; entry names and digests never used as paths; links recorded and never followed; content that is skipped is counted as a coverage failure. New at this pin: AegisQ reads the structure of a ZIP file itself, every directory that Java, Python, Go or `unzip` would follow, and every byte belongs to an entry or a known structure or is counted; a ZIP behind any other content is found; global PAX headers name members, and members whose names readers read differently are counted; the 100:1 ratio (at least 1 MiB) holds for all levels of a file together; findings are bounded in bytes (32 MiB a file, 96 MiB a scan), PAX names to 16 MiB. The limits are the author's choice. Compare what it reads with what `tar`, Java, Python and a container runtime read, and look for anything neither read nor counted.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/binary/elf_pe.rs` | `300de045fefeb78d99c163f325301fe9dd507b756b66e07fb1aba72bf0d6c628` | 1377 | changed since rc.1 (4 commits); **changed since** `4cfb921` | elf_pe |
| `crates/aegisq-discovery/src/binary/archive.rs` | `abf89a37cfa281e1a5b3290c664e44bbf3589ecdd6b524f0f1ff14325ba8cfed` | 1107 | changed since rc.1 (4 commits); **changed since** `4cfb921` | jar |
| `crates/aegisq-discovery/src/binary/jar.rs` | `c40053eec227a3479a0b88c7fe895a47c3450035f98e141462b6fc8a6ffc3722` | 968 | changed since rc.1 (8 commits); **changed since** `4cfb921` | jar |
| `crates/aegisq-discovery/src/binary/oci.rs` | `dce20cb2b5c27c1d734def59196bb131c6fc7bcb6fa7be6b961c422d9b832304` | 2484 | changed since rc.1 (9 commits); **changed since** `4cfb921` | oci |

### U4. Cloud KMS exports and Terraform

Threat model rows: T33 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: X-4 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Field allow-lists; values kept only as plausible key-spec names or identifiers; Terraform state skipped unless `--include-tfstate`; parse errors reported by position only. New at this pin: known fields of an unexpected shape are searched, `dynamic` blocks are read, a Google version template is said to be one, and exports, variable files, plans and state that are not read are counted. `expr.rs` has not changed, and its review of 2026-12-23 asked for changes: **U4-F1 to U4-F3 are still open** (details withheld, [RESPONSE.md](../ai/2026-12-24/RESPONSE.md)). Look for a key spec that is dropped in silence and for a default that is assumed wrongly.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/kms/terraform.rs` | `ea2c646a486325e5c5dd32fcaab25a5031d0d98f63b35d2d1c6046a4c013075a` | 1883 | changed since rc.1 (4 commits); **changed since** `4cfb921` | hcl |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | `8576aeb6474d5ca595e7597f5fa8b5b55294deb61686c7b1e0698b0a88489e66` | 1570 | changed since rc.1 (6 commits); **changed since** `4cfb921` | kms_json |
| `vendor/hcl-edit/src/parser/expr.rs` | `113a360e14ceacdce52b2d50600286f1e2ed5300bba3b4df0b6ea4f1880adc50` | 953 | new since rc.1 (1 commit); same as `4cfb921` | hcl |

### U5. AI asset discovery (`experimental-ai`, outside 1.0)

Threat model rows: T38, T43, T44 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: X-3, X-5 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

MCP configuration field allow-list; per-user configuration locations, symbolic links refused; AI SDK call sites, base-URL routes and the exact-host `gateway` rule. A credential found here must reach no output (X-3). New at this pin: servers are found at any depth under the keys clients use, or the file is counted; a command that is a shell, an interpreter or a call has no package and no pin; options given to a client later make its route `unresolved`; renamed clients and notebooks are followed. Names of files and directories are printed as they are. Look for a route or a pin that says more than the file does, and for a server that is neither listed nor counted.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/ai/mcp.rs` | `9ea33abc818f9090d296bbe9591867787fa42d9c550b80f9dd3025b934eaccbf` | 3040 | new since rc.1 (7 commits); **changed since** `4cfb921` | mcp_config |
| `crates/aegisq-discovery/src/ai/user_configs.rs` | `5000e67046abe1361231a0c566717df6759772f325923be0808b9097ccdf0d20` | 442 | new since rc.1 (3 commits); same as `4cfb921` | none |
| `crates/aegisq-discovery/src/ai/callsite.rs` | `ec18536855e9363f5ac338e1be3444ed25c14a4655182a9c31854bc5c2aaf2e8` | 2957 | new since rc.1 (8 commits); **changed since** `4cfb921` | none (ai_endpoint_url covers `ai/endpoint.rs`, which it calls) |

### U6. Network probe

Threat model rows: T8, T13, T14, T15, T16, T34 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: H-3 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Which endpoints may be contacted (allow-list), exactly what is sent, bounded replies. The TLS verifier records certificates without validating trust; it must stay unavailable to anything but the probe (H-3), and the gateway must never inherit it. New at this pin: what was observed is kept when a later connection fails, an older TLS version in any ServerHello and SSH-1 in a banner are findings, a certificate that cannot be read is one too, a report has `coverage`, and names with a dot are looked up without the search list. TLS 1.0 and 1.1 are not tried after STARTTLS; the report says so. An encoded copy of a proxy credential is not masked. Look for a failure that reads as "refused", and for bytes sent beyond those the threat model lists.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-probe/src/allow.rs` | `064b230892f4df0a6a839a77c82c9d43cd600d24bbe2f50d453890a8543a0028` | 738 | changed since rc.1 (3 commits); same as `4cfb921` | allow_list |
| `crates/aegisq-probe/src/lib.rs` | `fc5431da0f11fe6d038f536848eebdf33c0964004225a4bb5ad43f64fb62a9cc` | 1619 | changed since rc.1 (5 commits); **changed since** `4cfb921` | none |
| `crates/aegisq-probe/src/tls.rs` | `5e564e0fa93a35c62d231f4e98b8ca4c82072cb112b06c616c37e9b7ad1d3622` | 417 | changed since rc.1 (3 commits); **changed since** `4cfb921` | none (the handshake is rustls and AWS-LC) |
| `crates/aegisq-probe/src/ssh.rs` | `ed31205e4de61dadfcfb7ae59c28e1205f891288dba05ec8dc780fce934c64d3` | 338 | changed since rc.1 (2 commits); same as `4cfb921` | probe_ssh |
| `crates/aegisq-probe/src/legacy.rs` | `12fdab367137886587deac522c8b27f9acb41871b4a323c84b3b2092558bc8ca` | 663 | changed since rc.1 (3 commits); **changed since** `4cfb921` | server_hello |
| `crates/aegisq-probe/src/tls12.rs` | `374841c2d83b28ed35fee960f2564dc9cc3576be617b8406e64e978dc86f7352` | 139 | new since rc.1 (1 commit); same as `4cfb921` | none of its own |
| `crates/aegisq-probe/src/mask.rs` | `4b1ddd470e81654e3a925e5b863ae42ad24b8ac1864ba038b66eaab844883570` | 160 | new since rc.1 (2 commits); **changed since** `4cfb921` | none |
| `crates/aegisq-probe/src/socks.rs` | `6d79f20da7ecfdd3192cf07c4e8992575ba52a44fa436609150fb98d102c6b28` | 428 | unchanged since rc.1 (0 commits); same as `4cfb921` | socks_reply |
| `crates/aegisq-probe/src/starttls/mod.rs` | `3c4f2dbb3cfc4815981aa5ea3ad67bbb0c621e6d7a3876c1e153ec3f0661916b` | 321 | changed since rc.1 (1 commit); same as `4cfb921` | smtp_reply |
| `crates/aegisq-probe/src/starttls/smtp.rs` | `c15abdaa1a4844e7f83ba888fe1b27a2a92748c9228f3a7a285ecf8a2406505a` | 101 | unchanged since rc.1 (0 commits); same as `4cfb921` | smtp_reply |
| `crates/aegisq-probe/src/starttls/ldap.rs` | `612b5a104660acb8e6caded52e2d806b3fadb626ac82104c17b98cfd9b78d226` | 380 | unchanged since rc.1 (0 commits); same as `4cfb921` | ldap_ber |
| `crates/aegisq-probe/src/starttls/postgres.rs` | `bca6da0c9f6b0228ff01c7f0dfc42f08eb8092b1aff92f79402da7cf041a6122` | 104 | unchanged since rc.1 (0 commits); same as `4cfb921` | none |

### U7. Benchmark input and the out-of-process provider protocol

Threat model rows: T19, T29 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: B-3 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

The ACVP vector-set parser; the child process started by `bench kat --provider-cmd` and the parser of its replies. New at this pin: sets and replies must have one reading (`one_reading.rs`, in the G-CRYPTO package), errors quote nothing, and a provider that skipped a part is named (the exit code stays 0). The child inherits the environment, and only each reply has a time limit (documented). Look for a run that passes although something did not run.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-bench/src/acvp.rs` | `c2174ed05a9d6d343ad814af9d3798c895dfe00756d126eb9df7d210b8d2041f` | 193 | changed since rc.1 (3 commits); **changed since** `4cfb921` | acvp_json |
| `crates/aegisq-bench/src/providers/external.rs` | `8346096cca2ff5c249d9bd2e67f84d7f1b3c290e7bd6e6ca3c924efff1943f9b` | 643 | changed since rc.1 (3 commits); **changed since** `4cfb921` | external_reply |

### U8. Report readers

Threat model rows: T12, T27 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-1 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

The report parser behind `aegisq diff`, and the CBOM reader, which never reads key-material values. New at this pin: `diff` matches findings by path, detector, asset, algorithm and usage, not by the fingerprint alone; a smaller scope of the later scan makes the comparison inconclusive; the evidence of suppressed findings is compared; the CBOM reader reads components wherever they stand, takes what it does not understand as unknown and refuses a private key under another type. Look for a worse later scan that still exits 0.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-report/src/diff.rs` | `cfda6e888520e53f50ab5a6dc13921d2769e16cf988b8e68637d4290a8eafb92` | 1604 | changed since rc.1 (6 commits); **changed since** `4cfb921` | snapshot_json |
| `crates/aegisq-report/src/json_in.rs` | `4f5bca27764ada134a27265b9c5dd5735b1ff5a8538c21a42749848c3058d580` | 85 | new since rc.1 (3 commits); **changed since** `4cfb921` | snapshot_json, cbom_in |
| `crates/aegisq-report/src/cbom_in.rs` | `ad438c0dd8c1ffd10a7ea3d6fe3dba5353238e1ed7e876be0ac607dab8697a53` | 1576 | changed since rc.1 (6 commits); **changed since** `4cfb921` | cbom_in |

### U9. Policy rules

Threat model rows: T26 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-1 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

The policy rule parser behind `aegisq policy check`, and the invariant that no rule can waive a private-key finding. New at this pin: `recognised.rs` gives every algorithm of a name and an OID, a deny rule matches any of them, and a waiver must cover all; a pinned rule for a scope that the scan did not have is an error, and an unknown origin counts as untrusted; the work of matching is bounded. `cmd/policy.rs`, which makes the exit code, is not gated, and the last review suggests gating it. A report says these things about itself, so whoever can edit the report can change them. Look for a report that is silent and passes without a note, and for a waiver wider than its text.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-policy/src/rules.rs` | `091161aeadf6c4b4f1b051defb97602b0903d6c1de2eb47ae31c19854cb4da71` | 2021 | changed since rc.1 (8 commits); **changed since** `4cfb921` | policy_rules |
| `crates/aegisq-core/src/recognised.rs` | `0a0ba003192c48b49db62cac773314415eee068438a63957ce6796228c7f5e06` | 103 | new since rc.1 (1 commit); **new** | policy_rules, cbom_in (through their callers) |
| `crates/aegisq-policy/src/evidence.rs` | `e0950a1da37c2d9f519abe011c90f8954b09c39d0396259dd0af688c60ae0240` | 463 | new since rc.1 (3 commits); **changed since** `4cfb921` | snapshot_json |

### U10. Data-policy engine (`experimental-data-policy`, outside 1.0)

Threat model rows: T37, T40, T42 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: section P, which points to I-1 to I-24 of FORMAL_POLICY_SPEC.md ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

New since rc.1. The document and waiver parser, the resolver, the decision engine, fixtures and replay. An effective policy carries its org policy word for word, and the engine decides every request under both, the more restrictive winning. New at this pin: `flowset.rs` holds the sets of flows by which the engine matches and covers; a transform lowers a class only where the org declares what detects it (`detected_by`), and not when it found nothing; every decision names the waivers without which it would be another; a lower request class is a loosening; runs are bounded. Look for a request that is decided more loosely than the org file alone would decide it. Evidence, not review: 1,089,560 random requests under the old and the new engine, 0 looser and 41,347 stricter; 33 negative controls; the bounded checks E-1 to E-11 at the default bound (E-7 not at the full bound). The mutation run was not repeated. The engine decides no real traffic.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-policy/src/data/format.rs` | `d73b9e66bd9860ef8fe601a0c238b78dbb4e5a8388034f4241206176679ca38f` | 2744 | new since rc.1 (13 commits); **changed since** `4cfb921` | data_policy |
| `crates/aegisq-policy/src/data/resolve.rs` | `a1a24424bad3d3d7c3697ddbb5d4f16ab80a232bc1fe26e37d74452b3f30b712` | 2599 | new since rc.1 (19 commits); **changed since** `4cfb921` | data_policy (through `resolve::resolve`) |
| `crates/aegisq-policy/src/data/engine.rs` | `8675d9888274c74d1085be6e707850050dd0934840b635d30fbe3bbc84fb0603` | 2346 | new since rc.1 (18 commits); **changed since** `4cfb921` | none |
| `crates/aegisq-policy/src/data/flowset.rs` | `5bce0c670d462f7ad47a546dd2eaff71f61551162ec7f6028ec654e66791077e` | 271 | new since rc.1 (1 commit); **new** | none |
| `crates/aegisq-policy/src/data/fixture.rs` | `8a242195baeec2a62947441cbcccd02c92a8738950558f4475e9b8e13929d977` | 854 | new since rc.1 (7 commits); **changed since** `4cfb921` | data_policy (through `fixture::parse`) |
| `crates/aegisq-policy/src/data/replay.rs` | `e5dc7305a934572d5652c39cfc4972e759e01eaaa8fb5a7b066f7c465082a12c` | 850 | new since rc.1 (8 commits); **changed since** `4cfb921` | none |

## 3. Evidence for the reviewer, which is not review

- Tests: [CANDIDATE.md](../../CANDIDATE.md) says which runs passed at this pin. The author wrote these tests.
- Fuzzing: no hour counts for this pin yet ([QUALIFICATION.md](../../../fuzz/QUALIFICATION.md), [STATUS.md](../../../fuzz/STATUS.md)). Earlier hours were spent on other code. Paths whose fuzz column reads "none" have no target of their own.
- The reviews of [2026-12-23](../ai/2026-12-23/) and [2026-12-24](../ai/2026-12-24/), with their reports by unit and reviewer. They were made by AI sessions that wrote none of the code.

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
  - `5d1ced0` 2026-12-24: Report private keys without a PEM header, and count key files that nothing read
- `crates/aegisq-core/src/untrusted.rs`:
  - `16d4065` 2026-12-24: Mask the password of Rust's pbkdf2_hmac, and no field name after a secret one
  - `1933c4c` 2026-12-24: Mask secrets in calls over several lines, addresses and random text of any alphabet
  - `d33c467` 2026-12-24: Fix the faults that the fixes of the third candidate brought in
  - `76cd957` 2026-12-24: AI keys: one list of prefixes for finding and for masking
  - `824315e` 2026-12-24: Key material: read or count every PEM block and DER key (U1-F2, F4, F6 to F12)
  - `1cb8dd1` 2026-12-24: One place that makes untrusted text safe: secrets, control characters, links
- `crates/aegisq-discovery/src/ast/mod.rs`:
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
- `crates/aegisq-discovery/src/ast/python.rs`:
  - `0f9656f` 2026-12-24: discovery: use a constant or a wrapper's argument only where it holds
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
  - `5070b18` 2026-12-09: W1-18a-review-ai: AI discovery and AI output fixes from the W1 pre-review
  - `eaebda8` 2026-12-09: W1-08-ai-callsites: AI SDK client call sites with their route in scan --ai
- `crates/aegisq-discovery/src/ast/java.rs`:
  - `0f9656f` 2026-12-24: discovery: use a constant or a wrapper's argument only where it holds
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
- `crates/aegisq-discovery/src/ast/go.rs`:
  - `0f9656f` 2026-12-24: discovery: use a constant or a wrapper's argument only where it holds
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
- `crates/aegisq-discovery/src/ast/typescript.rs`:
  - `0f9656f` 2026-12-24: discovery: use a constant or a wrapper's argument only where it holds
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
  - `6cc4f8e` 2026-12-08: W1-00-scaffold: Feature flags, clap variants and string/comment distinction
- `crates/aegisq-discovery/src/ast/csharp.rs`:
  - `0f9656f` 2026-12-24: discovery: use a constant or a wrapper's argument only where it holds
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
- `crates/aegisq-discovery/src/ast/rust.rs`:
  - `0f9656f` 2026-12-24: discovery: use a constant or a wrapper's argument only where it holds
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
  - `f82608a` 2026-12-24: Classify an algorithm name only when every part of it is understood
- `crates/aegisq-discovery/src/ast/wrappers.rs`:
  - `0f9656f` 2026-12-24: discovery: use a constant or a wrapper's argument only where it holds
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
  - `6ee797e` 2026-12-23: Hold the syntax analysis limit, and bound path patterns
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
  - `43278c5` 2026-12-20: DA step 5b: helper following behind experimental-helpers; corpus v1 kept
  - `eaebda8` 2026-12-09: W1-08-ai-callsites: AI SDK client call sites with their route in scan --ai
  - `6cc4f8e` 2026-12-08: W1-00-scaffold: Feature flags, clap variants and string/comment distinction
- `crates/aegisq-discovery/src/binary/elf_pe.rs`:
  - `ff0b8f1` 2026-12-24: discovery: read or count every byte of an archive, within bounds
  - `22ac0e0` 2026-12-24: Read or count everything an archive, an image or an executable holds
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
  - `b88f3f6` 2026-12-20: DA-6: content not analysed inside archives makes a scan incomplete
- `crates/aegisq-discovery/src/binary/archive.rs`:
  - `ff0b8f1` 2026-12-24: discovery: read or count every byte of an archive, within bounds
  - `22ac0e0` 2026-12-24: Read or count everything an archive, an image or an executable holds
  - `92b45fe` 2026-12-24: Fix the kms_json fuzz check for a zip named as an export
  - `b88f3f6` 2026-12-20: DA-6: content not analysed inside archives makes a scan incomplete
- `crates/aegisq-discovery/src/binary/jar.rs`:
  - `fac40d1` 2026-12-24: Compile the archive prefix scan on Rust 1.90
  - `ff0b8f1` 2026-12-24: discovery: read or count every byte of an archive, within bounds
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
  - `22ac0e0` 2026-12-24: Read or count everything an archive, an image or an executable holds
  - `4db7c42` 2026-12-22: Analyse class files on disk, as in a JAR (C31)
  - `2c273e2` 2026-12-22: Report key stores on disk, as in archives (C30)
  - `b88f3f6` 2026-12-20: DA-6: content not analysed inside archives makes a scan incomplete
  - `a261be9` 2026-12-09: W1-08b-ai-diff-archives: diff for AI assets, scan --ai --image, ignores in archive members
- `crates/aegisq-discovery/src/binary/oci.rs`:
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
  - `3478c99` 2026-12-24: kms: count what an export or a Terraform file does not show (U4b-2 to U4b-7)
  - `531ebb4` 2026-12-24: Read .tofu and .tf.json, and count cloud keys that are not read
  - `f82608a` 2026-12-24: Classify an algorithm name only when every part of it is understood
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
- `crates/aegisq-discovery/src/kms/cli_json.rs`:
  - `dfc3e49` 2026-12-24: Read a named KMS export with NUL bytes as a scan does
  - `3478c99` 2026-12-24: kms: count what an export or a Terraform file does not show (U4b-2 to U4b-7)
  - `d33c467` 2026-12-24: Fix the faults that the fixes of the third candidate brought in
  - `531ebb4` 2026-12-24: Read .tofu and .tf.json, and count cloud keys that are not read
  - `f82608a` 2026-12-24: Classify an algorithm name only when every part of it is understood
  - `a27386e` 2026-12-14: Use as_chunks for UTF-16 decoding in cloud CLI KMS exports
- `vendor/hcl-edit/src/parser/expr.rs`:
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
- `crates/aegisq-discovery/src/ai/mcp.rs`:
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
  - `190eeec` 2026-12-24: Probe: keep what was observed and report older versions
  - `21f98c5` 2026-12-24: Probe: no answer is not a refusal, and nothing a server sends is trusted (U6)
  - `1842e2b` 2026-12-24: Read OpenSSL group lists and SSH name lists by their own syntax
  - `a7631a2` 2026-12-17: fix(probe): a time budget for each target's whole probe (AQ-07)
  - `a8878aa` 2026-12-14: fix(probe): report SSH ciphers and MACs both ways, read KEXINIT whole (AQ-10)
- `crates/aegisq-probe/src/tls.rs`:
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
  - `c7a03ee` 2026-12-24: diff: match by identity, notice a smaller scope, say what signatures show
  - `24b6eaa` 2026-12-24: Read a CBOM in full and match rules on every algorithm it names
  - `a3d735e` 2026-12-24: Refuse pinned scope rules that a pull request can turn off, and bound matching
  - `57b0862` 2026-12-24: diff: a gate does not pass on what the reports cannot show
  - `17a58a4` 2026-12-14: fix(report): refuse a CBOM that can only be read in part (AQ-06)
  - `a261be9` 2026-12-09: W1-08b-ai-diff-archives: diff for AI assets, scan --ai --image, ignores in archive members
- `crates/aegisq-policy/src/rules.rs`:
  - `a1adfd2` 2026-12-24: attest: refuse keys that differ in case, odd key lines and large heads
  - `24b6eaa` 2026-12-24: Read a CBOM in full and match rules on every algorithm it names
  - `a3d735e` 2026-12-24: Refuse pinned scope rules that a pull request can turn off, and bound matching
  - `0f42bd8` 2026-12-24: Policy: approve an MCP server only for what was approved
  - `34de3bc` 2026-12-24: policy check: an incomplete scan or a tree's own scopes cannot pass a gate
  - `e0354cb` 2026-12-09: W1-19b-v1-leftovers: 1.x error and reason text no longer repeat input
  - `94e080a` 2026-12-09: W1-08c-ai-gateway-route: Approved gateway hosts reach scan --ai
  - `f1d8b8e` 2026-12-08: W1-03-aibom-gate: AIBOM policy hooks, corpus and inventory feed
- `crates/aegisq-core/src/recognised.rs`:
  - `24b6eaa` 2026-12-24: Read a CBOM in full and match rules on every algorithm it names
- `crates/aegisq-policy/src/evidence.rs`:
  - `c7a03ee` 2026-12-24: diff: match by identity, notice a smaller scope, say what signatures show
  - `a3d735e` 2026-12-24: Refuse pinned scope rules that a pull request can turn off, and bound matching
  - `57b0862` 2026-12-24: diff: a gate does not pass on what the reports cannot show
- `crates/aegisq-policy/src/data/format.rs`:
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
  - `733d48e` 2026-12-24: Lower a class only when all of the data is transformed, and bound the engine
  - `197d638` 2026-12-24: policy: decide every request by the org policy as well (U10-F1 to F16, P0A-F43)
  - `470d8cc` 2026-12-20: policy: per-part transform obligations (AQ-02(b), Option B); fix FP-5
  - `17ea9b6` 2026-12-17: fix(policy): policy test checks and compares categories (AQ-04)
  - `103c2ab` 2026-12-14: fix(policy): policy test checks effects, waivers and the baseline's decision facts (AQ-04)
  - `6120bc0` 2026-12-09: W1-19a-policy-coverage: Close the data-policy category-coverage gaps, failing closed
  - `6e64535` 2026-12-09: W1-18c-review-policy-engine: Decision semantics and resolver fixes from the W1 pre-review
  - `f45e6c9` 2026-12-08: W1-06-policy-test: Decision engine and aegisq policy test
