# G-SEC reviewer package: `dev/2.x` at `f6698601fe75`

Prepared 2027-01-01 by an agent, unreviewed. It replaces the package pinned at `e7f854c` (2026-12-31), which stays here as history. **That one had a small AI review on the same day** ([its summary](../ai/2026-12-31-e7f854c/SUMMARY.md)), which looked at the one change there, a check of a fuzz target, and asked for no further one. The second long fuzz run then stopped at another check of its own that was wrong ([QUALIFICATION.md](../../../fuzz/QUALIFICATION.md)); this pin holds the corrected check, in `fuzz.rs` of the policy crate, and a stricter one in that of discovery, which are not gated. No gated file and no product code changed, so an approval of the old content still holds for every path here. **This package is not a review.** It pins exactly what a reviewer reads, human or AI, and lists what each path must be checked for. A test run, a fuzzing campaign, a bounded check or the author's own text does not count as review ([REVIEW_GATES.md](../../REVIEW_GATES.md#what-counts-as-a-review)). When this was written, seven of the gated paths had a recorded review of this content, by an AI ([LEDGER.toml](../../reviews/LEDGER.toml)).

The reviewer is a security reviewer of untrusted-input parsers and network behaviour ([PLAN_1.0.md](../../PLAN_1.0.md) 10-01). 53 paths in 10 review units. Units U5 and U10 are experimental, outside the 1.0 contract, and could be reviewed separately.

## 1. What is pinned

| | |
|---|---|
| Branch | `dev/2.x` |
| Commit | `f6698601fe756e0687b6bf30c02e4af07b34cfe716be025d57e8f7ed86b27d70` |
| Version | `1.1.0-dev` |
| Verify at that commit | See [CANDIDATE.md](../../CANDIDATE.md) |
| Hash list | [`dev2x-f669860.sha256`](dev2x-f669860.sha256): every gated path, `sha256sum` format |

Check the pin yourself before you start. In a clone of the repository:

```bash
git fetch origin dev/2.x
git checkout --detach f6698601fe756e0687b6bf30c02e4af07b34cfe716be025d57e8f7ed86b27d70
git show FETCH_HEAD:docs/review/packages/dev2x-f669860.sha256 | sha256sum -c
cargo xtask review-gates --list
```

The hash list is read from the branch, because a commit cannot hold a list of its own hashes. Every line of `sha256sum -c` must read `OK`, and `review-gates --list` must print the same hashes. Read the file that commit holds; the package's own commit and later commits do not count. If you review any other content, record the hash you actually reviewed.

A review is bound to a path's SHA-256. When the file changes, the ledger entry stays as history and the change needs a new review: `cargo xtask review-gates` reports it as "changed since the review".

## 2. Review units

### U1. Key and certificate material in scanned files

Threat model rows: T1, T5 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: X-1, X-2 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Private keys are recognised by their header line, by the outer structure of a DER file, or by the shape of the other key formats, and their contents never reach an output (X-1). Certificate and key parsing of untrusted bytes goes through x509-parser 0.16 (T5). `untrusted.rs` and its modules hold the only rules for masking secrets and cleaning names. No file of this unit changed at this pin. New at an earlier one: in `untrusted.rs`, the change of the one before to `written_spans` is taken back (`plain_literals` is gone), and an escaped sign after `%20s.` is of the secret (`ends_format`). New at an earlier one: `%20s` and its like are formats only where nothing goes on after them that can be a value (`ends_format`). New at an earlier one: an escaped quotation mark is read as an escaped one, and the text once more with another sign in its place (`Decoded::of`, `secret_spans`); `%20s` and `%64x` are formats where no word goes on (`character`); and an AWS access key ID after `Bearer` or `Basic`, or before a dot, is masked with what follows it (`known_tokens`). New at an earlier one: every part of a run between its escapes is judged as if it stood alone, by `known_tokens` and `random_runs` (`pieces`, `lead`; `long_hex` for the digits of an escape); a text with escapes is read once more as what they stand for, and the places found there are carried back (`Decoded`, `character`, `secret_spans`); an AWS access key ID is its 20 characters; and a run is also judged without its padding. New at an earlier one: the parts of a run between its escapes (`%2f`, `\u003d`) are judged by themselves where the run as a whole does not look random (`between_escapes`), and only such a part is masked; and `Context::with` takes other readings of the same file, so that a value is masked by what stands before it in any of them. New at an earlier one: sixteen hexadecimal digits in a row are masked also where the first of them belong to an escape. New at an earlier one: in `untrusted.rs`, a text that can be read in two ways is read both as at the last pin and as at the one before it, and what either reading masks is masked. That concerns an option after `mysql` on a line, a word before a call with a literal, and `=` after a colon. RESPONSE.md has a comparison with both pins on generated and real lines. A share of short random strings that nothing marks as a secret is still shown. Look for a secret that a common call or setting shows, for a writer that does not call these rules, for a key form that is neither reported nor counted, and for a line whose masking takes long.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/material.rs` | `f78597efed241b0a81d6e8dd5cd3c52fe54076841a6c0609059f61bdebc78fd0` | 1568 | changed since rc.1 (14 commits); same as `e7f854c` | material_der, material_pem, material_ssh_keys |
| `crates/aegisq-discovery/src/material/shapes.rs` | `522e4ca86796ab20e0e544b2016d305ae013575aa27a0150ffac58d8073d4154` | 830 | new since rc.1 (4 commits); same as `e7f854c` | material_pem in part; none of its own |
| `crates/aegisq-core/src/untrusted.rs` | `9dccd3d2e7623e690424e5fe9cee7096218faa50b8313eba72fe955e7de254d2` | 6685 | new since rc.1 (26 commits); same as `e7f854c` | redact |

### U2. Source syntax analysis (tree-sitter, C parsers)

Threat model rows: T5b ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-4, D-5, D-6 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Untrusted source passed to C parsers within the 2 MiB size cap and the parse budget; iterative walks; which nodes count as calls, strings and comments; constants and wrappers followed within one file and one level. No file of this unit changed at this pin. Outside the gate, `source/dynamic.rs` did at the last one (`is_literal`): a quotation mark alone is no literal, and the length of an argument is no longer made smaller than nothing. New at an earlier one, in the same file (`scan`): the parts of a call in C# are looked at also where its class is written by a name of `using`. New at an earlier one, in the same file (`Call::merge`): that a part of a call in C# is not read wins over a fixed name in another reading. New at an earlier one, in `source/code.rs`: a call in C# counts as chosen at run time where the readings do not have each combination of its `#if` parts (`Combinations`). New at an earlier one: `ast/mod.rs` leaves a backslash at the end of a line of Python out of the text of a call. Outside the gate, `source/lexical.rs` changed most: three searches that took the square of the length of a line, texts of Ruby and Java, and what the grammars of C# and Java get in place of a sign of a comment that is none. `source/code.rs` leaves out lines with `#if` in C, and one line of `lib.rs` changed. New at an earlier one: only tests changed in this unit: the time tests of `ast/csharp.rs` and `ast/rust.rs` measure computing time, with the same limit. Outside the gate, `source/lexical.rs` has one function that says what starts a comment, `source/imports.rs` follows an import that goes on after a backslash in files with CRLF, and `source/dynamic.rs` skips lines without a word that a selection starts with. Read these with this unit. Look for a way to write a call that is still missed, for a file whose failure is not counted, for an answer of the process that is believed wrongly, and for a step without a bound.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/ast/mod.rs` | `a00fb7d43653cb5810ff310a8e312ea82e68cd4686fe5dee54ed1cb3e32aa304` | 1994 | changed since rc.1 (14 commits); same as `e7f854c` | every ast_* target |
| `crates/aegisq-discovery/src/ast/process.rs` | `2947d0f7107269c0782c41c6a089586deacb4acddceebcc3a237bb29652d1abf` | 420 | new since rc.1 (2 commits); same as `e7f854c` | ast_answer (the answers) |
| `crates/aegisq-discovery/src/ast/python.rs` | `7ec487810af9d5aafd52246503e7965b6923e3a79d63b8869e7291afdab55aeb` | 232 | changed since rc.1 (4 commits); same as `e7f854c` | ast_python |
| `crates/aegisq-discovery/src/ast/java.rs` | `95c853987e064e45dad4abd0bc7ece576183a31970889d27f839594dd4a0ed3c` | 300 | changed since rc.1 (3 commits); same as `e7f854c` | ast_java |
| `crates/aegisq-discovery/src/ast/go.rs` | `0b74d01c0453650593ef0a7e289b4daa3e145836381c0a32e700a4297fa4f4dd` | 133 | changed since rc.1 (2 commits); same as `e7f854c` | ast_go |
| `crates/aegisq-discovery/src/ast/typescript.rs` | `fad70cd34821262edac53e69d67ea7d8ceb13bc1bf1960c480efd270812a1f60` | 497 | changed since rc.1 (5 commits); same as `e7f854c` | ast_ts |
| `crates/aegisq-discovery/src/ast/csharp.rs` | `0ca585336489d0564acc9f48c23f3927943255c66181e798899d22b04ceb93a7` | 671 | changed since rc.1 (5 commits); same as `e7f854c` | ast_csharp |
| `crates/aegisq-discovery/src/ast/rust.rs` | `62ed77c5984a10dff3e5cecdb50736372efc812fff1f374f1f0c0215b2357f4b` | 682 | changed since rc.1 (7 commits); same as `e7f854c` | ast_rust |
| `crates/aegisq-discovery/src/ast/wrappers.rs` | `803fecfb2a03c73ce7ce692b6f22b1e3a88d9ca05376cc1219da0607f6249345` | 1164 | changed since rc.1 (10 commits); same as `e7f854c` | ast_wrappers |

### U3. Archives, images and binaries

Threat model rows: T31, T32 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-2, D-5, X-5 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Entry, decompressed-byte and ratio limits; encrypted members skipped; entry names and digests never used as paths; links recorded and never followed on disk; content that is skipped is counted as a coverage failure. No file of this unit changed at this pin. New at an earlier one: the members of a top-level archive or image share one time, 10 seconds and 30 for each MiB (`binary/limits.rs` and `discovery/src/lib.rs`, not gated); `jar.rs` and `oci.rs` go through the same guard. A PEM header behind the end of a GNU long name is counted. A scan of a small zip takes about those 10 seconds and what its last member takes. The limits are the author's choice, and `binary/limits.rs` is not gated. Compare what it reads with what `tar`, Java, Python and a container runtime read, and look for anything neither read nor counted.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/binary/elf_pe.rs` | `3338f7b6720f778ce0890029b82ebd64237da2262e6c1a8f8b42d257dba0af86` | 2270 | changed since rc.1 (10 commits); same as `e7f854c` | elf_pe |
| `crates/aegisq-discovery/src/binary/archive.rs` | `c12fad3b26d2929a04252e27dc0868a4ee7fe1fe93fb28699dffbafa0224d1fd` | 1253 | changed since rc.1 (8 commits); same as `e7f854c` | jar |
| `crates/aegisq-discovery/src/binary/names.rs` | `fac6f4a8e3b469b2e68e843b9f9d95672b991f5da26e381d9d861504b7149d2e` | 518 | new since rc.1 (4 commits); same as `e7f854c` | jar, oci (through their callers) |
| `crates/aegisq-discovery/src/binary/jar.rs` | `f934e5668ae6043433c15f122529aa6e05fd6a0876cc6ca3097572c62c318f64` | 982 | changed since rc.1 (13 commits); same as `e7f854c` | jar |
| `crates/aegisq-discovery/src/binary/oci.rs` | `a2394dc48e3fd6fe4a0b7500a14635159e937120f1491c7197060f3ccfa8f137` | 3206 | changed since rc.1 (16 commits); same as `e7f854c` | oci |

### U4. Cloud KMS exports and Terraform

Threat model rows: T33 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: X-4 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Field allow-lists; values kept only as plausible key-spec names or identifiers; Terraform state skipped unless `--include-tfstate`; parse errors reported by position only. No file of this unit changed at this pin. New at an earlier one: `kms/terraform.rs` has only other tests. In the vendored parser (`nesting.rs`), only the first key of an object may have an object in it, and the search for one looks into the collection of a `for` in a template. Look for a key spec that is dropped in silence, for a text of an expression in a report, and for a default that is assumed wrongly.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/kms/terraform.rs` | `3381b9195f319e39a895d25c896d53b6098f6b32e7c034d02d99fcac30006a46` | 2677 | changed since rc.1 (11 commits); same as `e7f854c` | hcl |
| `crates/aegisq-discovery/src/kms/terraform/values.rs` | `baaf2d421c4bcf3186d30640e2c1e1faa20bfb254f04204749ad956ad7b58277` | 1175 | new since rc.1 (3 commits); same as `e7f854c` | hcl (through terraform.rs) |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | `652a252eb073a72f13a66f28e37b67de66959cfead17f05663d1ca2aa7a9b651` | 1914 | changed since rc.1 (8 commits); same as `e7f854c` | kms_json |
| `vendor/hcl-edit/src/parser/expr.rs` | `bdb4c45b52812f4b910a5f6277c356bc6e4f918082add8e7b201571d988500e5` | 958 | new since rc.1 (3 commits); same as `e7f854c` | hcl |
| `vendor/hcl-edit/src/parser/template.rs` | `0ee11ae71f23145416e7c4117a5c00c29e901354f7733e8c11eee5951e416eb6` | 262 | new since rc.1 (2 commits); same as `e7f854c` | hcl |
| `vendor/hcl-edit/src/parser/nesting.rs` | `da1bd3a49a442e1a09cde360f846f48c237954916858acb2dc89dcc46b5e0fad` | 197 | new since rc.1 (6 commits); same as `e7f854c` | hcl |

### U5. AI asset discovery (`experimental-ai`, outside 1.0)

Threat model rows: T38, T43, T44 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: X-3, X-5 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

MCP configuration field allow-list; per-user configuration locations, symbolic links refused; AI SDK call sites, base-URL routes and the exact-host `gateway` rule. A credential found here must reach no output (X-3). No file of this unit changed at this pin. New at an earlier one: in `mcp.rs`, each launcher has its own list of flags (`npx`, `bunx`, `pnpm dlx` and `yarn dlx` had one together), taken from what the real program runs; a flag that is not on the list leaves the package unknown. What `--python` of uvx and pipx may be is only a version in a known form, and a package of pipx is read as pip reads it. A package whose arguments start another one, and one from a list of those that run what their arguments say, is in doubt. Not followed: a client passed as a parameter, and the packages of other makers in Go, Java, C# and Rust. Look for a route or a pin that says more than the file does, and for a server that is neither listed nor counted.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-discovery/src/ai/mcp.rs` | `feac4aa4eb6bdb027f56bdd52a93bd75e2d05ccd7ec1bfab2c8e22171450ce55` | 4641 | new since rc.1 (21 commits); same as `e7f854c` | mcp_config |
| `crates/aegisq-discovery/src/ai/user_configs.rs` | `5000e67046abe1361231a0c566717df6759772f325923be0808b9097ccdf0d20` | 442 | new since rc.1 (3 commits); same as `e7f854c` | none |
| `crates/aegisq-discovery/src/ai/callsite.rs` | `3964487a8b67e4059d9ad436ec43b13234d2c261add149cc1285c20fc17c6de2` | 3618 | new since rc.1 (14 commits); same as `e7f854c` | none (ai_endpoint_url covers `ai/endpoint.rs`, which it calls) |

### U6. Network probe

Threat model rows: T8, T13, T14, T15, T16, T34 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: H-3 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

Which endpoints may be contacted (allow-list), exactly what is sent, bounded replies. The TLS verifier records certificates without validating trust; it must stay unavailable to anything but the probe (H-3), and the gateway must never inherit it. No file of this unit changed at this pin. New at an earlier one: a server that takes only TLS 1.0 or 1.1 is asked for its other certificate **with one more connection for each of these versions that it accepted**, to the same target and address; a refused version in answer to the second question is a gap. The last review attacked the probe and found nothing of medium severity or above. TLS 1.0 and 1.1 are not tried after STARTTLS; P-521, X448 and ffdhe are not offered in TLS 1.3. Look for a failure that reads as "refused", and for bytes sent beyond those the threat model lists.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-probe/src/allow.rs` | `064b230892f4df0a6a839a77c82c9d43cd600d24bbe2f50d453890a8543a0028` | 738 | changed since rc.1 (3 commits); same as `e7f854c` | allow_list |
| `crates/aegisq-probe/src/lib.rs` | `294f40fc406fa6e2ccf8e96d2a3cf0f2fdaa34421f72a3801bcdab50cfc761ca` | 1683 | changed since rc.1 (8 commits); same as `e7f854c` | none |
| `crates/aegisq-probe/src/tls.rs` | `ff6f21cac66f9d6db685167eb059518191652e369f92867f2e7d051f232e2606` | 665 | changed since rc.1 (6 commits); same as `e7f854c` | none (the handshake is rustls and AWS-LC) |
| `crates/aegisq-probe/src/ssh.rs` | `8bf57ef2bcf4e44a57a5792a840e82350cc9db14baaa3271e4af46fa4ed790f4` | 345 | changed since rc.1 (3 commits); same as `e7f854c` | probe_ssh |
| `crates/aegisq-probe/src/legacy.rs` | `6c0a764280566750a21c019909db9f51702b7f94b4bed4ecede7ae510bf21819` | 791 | changed since rc.1 (6 commits); same as `e7f854c` | server_hello |
| `crates/aegisq-probe/src/tls12.rs` | `e0115714d9b402308f1e52ae0b33ad96dab14365aaec00b95051c9636a055e7b` | 190 | new since rc.1 (2 commits); same as `e7f854c` | none of its own |
| `crates/aegisq-probe/src/mask.rs` | `4b1ddd470e81654e3a925e5b863ae42ad24b8ac1864ba038b66eaab844883570` | 160 | new since rc.1 (2 commits); same as `e7f854c` | none |
| `crates/aegisq-probe/src/socks.rs` | `6d79f20da7ecfdd3192cf07c4e8992575ba52a44fa436609150fb98d102c6b28` | 428 | unchanged since rc.1 (0 commits); same as `e7f854c` | socks_reply |
| `crates/aegisq-probe/src/starttls/mod.rs` | `3c4f2dbb3cfc4815981aa5ea3ad67bbb0c621e6d7a3876c1e153ec3f0661916b` | 321 | changed since rc.1 (1 commit); same as `e7f854c` | smtp_reply |
| `crates/aegisq-probe/src/starttls/smtp.rs` | `c15abdaa1a4844e7f83ba888fe1b27a2a92748c9228f3a7a285ecf8a2406505a` | 101 | unchanged since rc.1 (0 commits); same as `e7f854c` | smtp_reply |
| `crates/aegisq-probe/src/starttls/ldap.rs` | `612b5a104660acb8e6caded52e2d806b3fadb626ac82104c17b98cfd9b78d226` | 380 | unchanged since rc.1 (0 commits); same as `e7f854c` | ldap_ber |
| `crates/aegisq-probe/src/starttls/postgres.rs` | `bca6da0c9f6b0228ff01c7f0dfc42f08eb8092b1aff92f79402da7cf041a6122` | 104 | unchanged since rc.1 (0 commits); same as `e7f854c` | none |

### U7. Benchmark input and the out-of-process provider protocol

Threat model rows: T19, T29 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: B-3 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

The ACVP vector-set parser; the child process started by `bench kat --provider-cmd` and the parser of its replies. Neither file has changed since `98982a7`, and the first review of 2026-12-25 approved both. The child inherits the environment, and only each reply has a time limit (documented).

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-bench/src/acvp.rs` | `c2174ed05a9d6d343ad814af9d3798c895dfe00756d126eb9df7d210b8d2041f` | 193 | changed since rc.1 (3 commits); same as `e7f854c` | acvp_json |
| `crates/aegisq-bench/src/providers/external.rs` | `8346096cca2ff5c249d9bd2e67f84d7f1b3c290e7bd6e6ca3c924efff1943f9b` | 643 | changed since rc.1 (3 commits); same as `e7f854c` | external_reply |

### U8. Report readers

Threat model rows: T12, T27 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-1 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

The report parser behind `aegisq diff`, and the CBOM reader, which never reads key-material values. No file of this unit changed at this pin. New at an earlier one: in `cbom_in.rs`, the second finding for the own name of a key is there also for a name with more in it than the algorithm and beside an unknown OID, whenever the reference does not have that name, and for a cipher that is all that the name of a public key says. The place of a scan is known only inside a git repository. Look for a worse later scan that still exits 0.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-report/src/diff.rs` | `522a5d1a7aeb3e50e0f9d32e8d508c0a2b0da1a656eb21e03eea79a4af2e6047` | 2147 | changed since rc.1 (15 commits); same as `e7f854c` | snapshot_json |
| `crates/aegisq-report/src/json_in.rs` | `4f5bca27764ada134a27265b9c5dd5735b1ff5a8538c21a42749848c3058d580` | 85 | new since rc.1 (3 commits); same as `e7f854c` | snapshot_json, cbom_in |
| `crates/aegisq-report/src/cbom_in.rs` | `4c9af549f192babe5a5190d032adc0e16e28c44a5e677dc162d16937d1dbc4e0` | 2213 | changed since rc.1 (25 commits); same as `e7f854c` | cbom_in |

### U9. Policy rules

Threat model rows: T26 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: D-1 ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

The policy rule parser behind `aegisq policy check`, and the invariant that no rule can waive a private-key finding. No file of this unit changed at this pin. New at an earlier one: `beside.rs`: the mode is taken from the name where the field says `other`; 128, 192 and 256 count beside every name of AES, and each number of a list. `cmd/policy.rs`, which makes the exit code, is not gated. A report says these things about itself, so whoever can edit the report can change them. Look for a report that is silent and passes without a note, for a waiver wider than its text, and for a spelling that a deny rule misses.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-policy/src/rules.rs` | `681f15b9226be041a2028ec2a770fdcdc759c92ec0b5a77dbfc521697c81650e` | 2541 | changed since rc.1 (14 commits); same as `e7f854c` | policy_rules |
| `crates/aegisq-policy/src/beside.rs` | `3d2613f1f9b66096c187ef67a205791707c46b0a0d941e0061eb3d12b9d5ed82` | 467 | new since rc.1 (6 commits); same as `e7f854c` | policy_rules and cbom_in in part; none of its own |
| `crates/aegisq-core/src/recognised.rs` | `09a9bac2c8bd41c9f8ed4d7b8194bc4b2d5506f65a220d68470b550ead65a1fa` | 210 | new since rc.1 (3 commits); same as `e7f854c` | policy_rules, cbom_in (through their callers) |
| `crates/aegisq-policy/src/evidence.rs` | `d5490b45c64f08f439aa8f0f793d2efb4ca136b75ccf53cbebfe4426999492db` | 660 | new since rc.1 (8 commits); same as `e7f854c` | snapshot_json |

### U10. Data-policy engine (`experimental-data-policy`, outside 1.0)

Threat model rows: T37, T40, T42 ([THREAT_MODEL.md](../../THREAT_MODEL.md)). Invariants: section P, which points to I-1 to I-24 of FORMAL_POLICY_SPEC.md ([SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md)).

New since rc.1. The document and waiver parser, the resolver, the decision engine, fixtures and replay. An effective policy carries its org policy word for word, and the engine decides every request under both, the more restrictive winning. No file of this unit changed at this pin. New at an earlier one: a reroute to a destination that the baseline does not name gates as a loosening; a lost category is never a tightening; the org policy inside an effective one is asked as if it stood alone; the list of what is overridden follows what was applied. Look for a request that is decided more loosely than the org file alone would decide it. Evidence, not review: the reference model and the bounded checks E-1 to E-11 at the default bound. The mutation run was not repeated. The engine decides no real traffic.

| Path | SHA-256 at the pin | Lines | Since rc.1 and since the last package | Fuzz target |
|---|---|---:|---|---|
| `crates/aegisq-policy/src/data/format.rs` | `b9dcdb21e1a1b007d9d660554da639f22e2602564ba83309ef8d4ac568ba5665` | 2767 | new since rc.1 (15 commits); same as `e7f854c` | data_policy |
| `crates/aegisq-policy/src/data/resolve.rs` | `66eec7c42f203d16fafcb1af5e8238425c93dc3ea7712ea46c0c2a0c57d37323` | 2602 | new since rc.1 (20 commits); same as `e7f854c` | data_policy (through `resolve::resolve`) |
| `crates/aegisq-policy/src/data/engine.rs` | `b79e916f03c89eca68ed111731cc4911831a8a0e0e798468cea7e03bef3fc3fb` | 2464 | new since rc.1 (22 commits); same as `e7f854c` | none |
| `crates/aegisq-policy/src/data/flowset.rs` | `2e5d6e05d74aef7390aeef7ed895ecfb9fe6c29c147c2705c61f6c8b4723aa6d` | 272 | new since rc.1 (2 commits); same as `e7f854c` | none |
| `crates/aegisq-policy/src/data/fixture.rs` | `8a242195baeec2a62947441cbcccd02c92a8738950558f4475e9b8e13929d977` | 854 | new since rc.1 (7 commits); same as `e7f854c` | data_policy (through `fixture::parse`) |
| `crates/aegisq-policy/src/data/replay.rs` | `e5dfcd5595a43c22eb93ffd2e66b51e9a11a85f3963ff5b84ccabece57cd67ea` | 885 | new since rc.1 (11 commits); same as `e7f854c` | none |

## 3. Evidence for the reviewer, which is not review

- Tests: [CANDIDATE.md](../../CANDIDATE.md) says which runs passed at this pin. The author wrote these tests.
- Fuzzing: no hour counts for this pin yet ([QUALIFICATION.md](../../../fuzz/QUALIFICATION.md), [STATUS.md](../../../fuzz/STATUS.md)). Earlier hours were spent on other code. Paths whose fuzz column reads "none" have no target of their own.
- The reviews of [2026-12-23](../ai/2026-12-23/), [2026-12-24](../ai/2026-12-24/), 2026-12-25 ([first](../ai/2026-12-25/), [second](../ai/2026-12-25-cfbac69/)) and 2026-12-26 ([first](../ai/2026-12-26-328392d/), [second](../ai/2026-12-26-7691e3b/), [third](../ai/2026-12-26-b6f67ba/)) and 2026-12-27 ([first](../ai/2026-12-27-6edadcd/), [second](../ai/2026-12-27-51814f5/), [third](../ai/2026-12-27-22909f2/), [fourth](../ai/2026-12-27-97dccee/)) and 2026-12-28 ([one](../ai/2026-12-28-c2c2a5e/), [two](../ai/2026-12-28-876d2dd/)) and 2026-12-29 ([one](../ai/2026-12-29-a05e150/), [two](../ai/2026-12-29-540d041/), [three](../ai/2026-12-29-ace308a/), [four](../ai/2026-12-29-c259816/), [five](../ai/2026-12-29-f087e3f/), [six](../ai/2026-12-29-a26df37/)), 2026-12-31 ([one](../ai/2026-12-31-69b9e4f/), [one](../ai/2026-12-31-e7f854c/)), with their reports. They were made by AI sessions that wrote none of the code.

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
  - `f087e3f` 2026-12-29: Fix the findings of the AI review of c259816
  - `c259816` 2026-12-29: Fix the findings of the AI review of ace308a: masking and C# with #if
  - `ace308a` 2026-12-29: Fix the findings of the AI review of 540d041
  - `540d041` 2026-12-29: Masking reads escapes as what they stand for; nested #if in C#
  - `a05e150` 2026-12-29: Judge the parts between escapes, and the parts of an #if, by themselves
  - `264f32d` 2026-12-28: Mask digits that go on after an escape, and read each branch of C#
  - `51814f5` 2026-12-27: Close the rest of the must-fix findings of the AI review of 6edadcd
  - `c4f7ee6` 2026-12-27: Fix the must-fix findings of the AI review of 6edadcd
  - `2063554` 2026-12-26: Read a call in a literal of the other kind only where one can be
  - `37cfe2f` 2026-12-26: Fix the findings of the AI review of b6f67ba
  - `a292a85` 2026-12-26: Name more of the forms that are still shown
  - `ffadded` 2026-12-26: Tell an array of C from an object with an index
  - `75ccc61` 2026-12-26: Read the secret of a command in every kind of literal
  - `4ed8785` 2026-12-26: Make each excerpt once, watch the clock in source code, answer the review
  - `72fab8b` 2026-12-26: Source rules and masking: findings of the review of 328392d
  - `eef7460` 2026-12-26: Fix the two faults that the short fuzz run of 856d383 found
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
  - `76c41c7` 2026-12-27: Fix what the AI review of 97dccee found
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
  - `4f8ed03` 2026-12-26: Fix findings of the review of 7691e3b: archives, Terraform, MCP, source rules
  - `45048e2` 2026-12-25: Discovery: a DSA key is reported with its size
  - `5cc836f` 2026-12-25: Read calls, imports and settings that were silently missed
  - `0f9656f` 2026-12-24: discovery: use a constant or a wrapper's argument only where it holds
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
- `crates/aegisq-discovery/src/ast/rust.rs`:
  - `4f8ed03` 2026-12-26: Fix findings of the review of 7691e3b: archives, Terraform, MCP, source rules
  - `cfbac69` 2026-12-25: Fix two panics on characters of several bytes that fuzzing found
  - `45048e2` 2026-12-25: Discovery: a DSA key is reported with its size
  - `5cc836f` 2026-12-25: Read calls, imports and settings that were silently missed
  - `0f9656f` 2026-12-24: discovery: use a constant or a wrapper's argument only where it holds
  - `13ac4de` 2026-12-24: Source analysis: read calls as the languages write them
  - `f82608a` 2026-12-24: Classify an algorithm name only when every part of it is understood
- `crates/aegisq-discovery/src/ast/wrappers.rs`:
  - `a05e150` 2026-12-29: Judge the parts between escapes, and the parts of an #if, by themselves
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
  - `1e7110b` 2026-12-26: Bound what names, links and shared blobs cost in executables and images
  - `eef7460` 2026-12-26: Fix the two faults that the short fuzz run of 856d383 found
  - `1bebc8e` 2026-12-25: Read or count what archives, images and executables could hide (U3)
  - `45048e2` 2026-12-25: Discovery: a DSA key is reported with its size
  - `147a008` 2026-12-25: Name every server and every way it is started, and read import lists once
  - `01c23ed` 2026-12-25: Read archive members under every name that their readers give them
  - `ff0b8f1` 2026-12-24: discovery: read or count every byte of an archive, within bounds
  - `22ac0e0` 2026-12-24: Read or count everything an archive, an image or an executable holds
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
  - `b88f3f6` 2026-12-20: DA-6: content not analysed inside archives makes a scan incomplete
- `crates/aegisq-discovery/src/binary/archive.rs`:
  - `1e7110b` 2026-12-26: Bound what names, links and shared blobs cost in executables and images
  - `1bebc8e` 2026-12-25: Read or count what archives, images and executables could hide (U3)
  - `147a008` 2026-12-25: Name every server and every way it is started, and read import lists once
  - `01c23ed` 2026-12-25: Read archive members under every name that their readers give them
  - `ff0b8f1` 2026-12-24: discovery: read or count every byte of an archive, within bounds
  - `22ac0e0` 2026-12-24: Read or count everything an archive, an image or an executable holds
  - `92b45fe` 2026-12-24: Fix the kms_json fuzz check for a zip named as an export
  - `b88f3f6` 2026-12-20: DA-6: content not analysed inside archives makes a scan incomplete
- `crates/aegisq-discovery/src/binary/names.rs`:
  - `b13bf76` 2026-12-26: Look at the clock in the readers, and describe the fixes
  - `1e7110b` 2026-12-26: Bound what names, links and shared blobs cost in executables and images
  - `1bebc8e` 2026-12-25: Read or count what archives, images and executables could hide (U3)
  - `01c23ed` 2026-12-25: Read archive members under every name that their readers give them
- `crates/aegisq-discovery/src/binary/jar.rs`:
  - `4f8ed03` 2026-12-26: Fix findings of the review of 7691e3b: archives, Terraform, MCP, source rules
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
  - `4f8ed03` 2026-12-26: Fix findings of the review of 7691e3b: archives, Terraform, MCP, source rules
  - `b13bf76` 2026-12-26: Look at the clock in the readers, and describe the fixes
  - `1e7110b` 2026-12-26: Bound what names, links and shared blobs cost in executables and images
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
  - `c4f7ee6` 2026-12-27: Fix the must-fix findings of the AI review of 6edadcd
  - `37cfe2f` 2026-12-26: Fix the findings of the AI review of b6f67ba
  - `4f8ed03` 2026-12-26: Fix findings of the review of 7691e3b: archives, Terraform, MCP, source rules
  - `12e4f6e` 2026-12-26: Read nested AI calls once, and approve no MCP server with an unread address
  - `d6948cd` 2026-12-26: Fix three more faults of the vendored HCL parser
  - `b5b55bc` 2026-12-25: Bound what Terraform expressions cost, and close gaps in KMS and AI discovery
  - `1139dbd` 2026-12-25: Mask defaults of secrets, count key specs set by expressions
  - `3478c99` 2026-12-24: kms: count what an export or a Terraform file does not show (U4b-2 to U4b-7)
  - `531ebb4` 2026-12-24: Read .tofu and .tf.json, and count cloud keys that are not read
  - `f82608a` 2026-12-24: Classify an algorithm name only when every part of it is understood
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
- `crates/aegisq-discovery/src/kms/terraform/values.rs`:
  - `4f8ed03` 2026-12-26: Fix findings of the review of 7691e3b: archives, Terraform, MCP, source rules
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
  - `4f8ed03` 2026-12-26: Fix findings of the review of 7691e3b: archives, Terraform, MCP, source rules
  - `d6948cd` 2026-12-26: Fix three more faults of the vendored HCL parser
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
- `vendor/hcl-edit/src/parser/template.rs`:
  - `d6948cd` 2026-12-26: Fix three more faults of the vendored HCL parser
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
- `vendor/hcl-edit/src/parser/nesting.rs`:
  - `51814f5` 2026-12-27: Close the rest of the must-fix findings of the AI review of 6edadcd
  - `c4f7ee6` 2026-12-27: Fix the must-fix findings of the AI review of 6edadcd
  - `37cfe2f` 2026-12-26: Fix the findings of the AI review of b6f67ba
  - `4f8ed03` 2026-12-26: Fix findings of the review of 7691e3b: archives, Terraform, MCP, source rules
  - `d6948cd` 2026-12-26: Fix three more faults of the vendored HCL parser
  - `3d59cc4` 2026-12-23: Fix the four crashes of fuzz campaign run 1
- `crates/aegisq-discovery/src/ai/mcp.rs`:
  - `2da5c14` 2026-12-28: Fix what a third reader found in the last change
  - `f2611ba` 2026-12-28: Fix what another reader found in the changes before the pin
  - `add1fe8` 2026-12-27: Fix what a second reader found in the changes before the pin
  - `76c41c7` 2026-12-27: Fix what the AI review of 97dccee found
  - `97dccee` 2026-12-27: Fix the findings of the AI review of 22909f2
  - `22909f2` 2026-12-27: Fix the findings of the AI review of 51814f5
  - `c4f7ee6` 2026-12-27: Fix the must-fix findings of the AI review of 6edadcd
  - `37cfe2f` 2026-12-26: Fix the findings of the AI review of b6f67ba
  - `4f8ed03` 2026-12-26: Fix findings of the review of 7691e3b: archives, Terraform, MCP, source rules
  - `b13bf76` 2026-12-26: Look at the clock in the readers, and describe the fixes
  - `12e4f6e` 2026-12-26: Read nested AI calls once, and approve no MCP server with an unread address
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
  - `b13bf76` 2026-12-26: Look at the clock in the readers, and describe the fixes
  - `12e4f6e` 2026-12-26: Read nested AI calls once, and approve no MCP server with an unread address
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
  - `cc92a8e` 2026-12-26: Read sizes, curves and versions of foreign CBOMs by family, and ask old servers for both keys
  - `cc8224c` 2026-12-25: Fix the findings of the ninth review in reports, rules, probe and data policy
  - `43cd541` 2026-12-25: Report every certificate chain the probe received
  - `190eeec` 2026-12-24: Probe: keep what was observed and report older versions
  - `21f98c5` 2026-12-24: Probe: no answer is not a refusal, and nothing a server sends is trusted (U6)
  - `1842e2b` 2026-12-24: Read OpenSSL group lists and SSH name lists by their own syntax
  - `a7631a2` 2026-12-17: fix(probe): a time budget for each target's whole probe (AQ-07)
  - `a8878aa` 2026-12-14: fix(probe): report SSH ciphers and MACs both ways, read KEXINIT whole (AQ-10)
- `crates/aegisq-probe/src/tls.rs`:
  - `cc92a8e` 2026-12-26: Read sizes, curves and versions of foreign CBOMs by family, and ask old servers for both keys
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
  - `cc92a8e` 2026-12-26: Read sizes, curves and versions of foreign CBOMs by family, and ask old servers for both keys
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
  - `c4f7ee6` 2026-12-27: Fix the must-fix findings of the AI review of 6edadcd
  - `37cfe2f` 2026-12-26: Fix the findings of the AI review of b6f67ba
  - `b4fb2b0` 2026-12-26: Compare the strength in diff once for each algorithm, by kind, size and level
  - `cc92a8e` 2026-12-26: Read sizes, curves and versions of foreign CBOMs by family, and ask old servers for both keys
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
  - `2da5c14` 2026-12-28: Fix what a third reader found in the last change
  - `f2611ba` 2026-12-28: Fix what another reader found in the changes before the pin
  - `add1fe8` 2026-12-27: Fix what a second reader found in the changes before the pin
  - `76c41c7` 2026-12-27: Fix what the AI review of 97dccee found
  - `97dccee` 2026-12-27: Fix the findings of the AI review of 22909f2
  - `22909f2` 2026-12-27: Fix the findings of the AI review of 51814f5
  - `51814f5` 2026-12-27: Close the rest of the must-fix findings of the AI review of 6edadcd
  - `c4f7ee6` 2026-12-27: Fix the must-fix findings of the AI review of 6edadcd
  - `37cfe2f` 2026-12-26: Fix the findings of the AI review of b6f67ba
  - `fed9378` 2026-12-26: Keep up to 256 broken parts of a protocol, so diff sees the last one
  - `b4fb2b0` 2026-12-26: Compare the strength in diff once for each algorithm, by kind, size and level
  - `cc92a8e` 2026-12-26: Read sizes, curves and versions of foreign CBOMs by family, and ask old servers for both keys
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
  - `51814f5` 2026-12-27: Close the rest of the must-fix findings of the AI review of 6edadcd
  - `c4f7ee6` 2026-12-27: Fix the must-fix findings of the AI review of 6edadcd
  - `37cfe2f` 2026-12-26: Fix the findings of the AI review of b6f67ba
  - `e74ba3e` 2026-12-26: Read the OID of a curve with a prefix, and the size that SHA-3 leaves open
  - `cc92a8e` 2026-12-26: Read sizes, curves and versions of foreign CBOMs by family, and ask old servers for both keys
  - `cc8224c` 2026-12-25: Fix the findings of the ninth review in reports, rules, probe and data policy
- `crates/aegisq-core/src/recognised.rs`:
  - `69bfc37` 2026-12-25: Mask more forms of secrets, find more private keys, rate unread digests
  - `ff23506` 2026-12-25: NIST pack: weak keys of unknown use fail today; OIDs of weak ciphers are recognised
  - `24b6eaa` 2026-12-24: Read a CBOM in full and match rules on every algorithm it names
- `crates/aegisq-policy/src/evidence.rs`:
  - `75c8e7d` 2026-12-26: Test that a suppressed finding hides none that was taken out of a report
  - `4f8ed03` 2026-12-26: Fix findings of the review of 7691e3b: archives, Terraform, MCP, source rules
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
