# Review gates

AegisQ is built largely by agents. Tests and CI catch many mistakes, but they cannot replace an independent reviewer who reads the code. This document says which changes need such a review before they are released, and how it is recorded. [REVIEW_STATUS.md](REVIEW_STATUS.md) lists the current state of every component that uses cryptography.

## The three gates

| Gate | Applies to | Needs before release |
|---|---|---|
| **G0** | Everything that makes no security claim: documentation, output formatting, CLI plumbing, new detection rules that only *find* names, tests | The normal workflow: tests first, CI green, integration by the lead |
| **G-SEC** | A new parser of untrusted input (scanned files, probed servers, vector files, reports, CBOMs), new or changed network behaviour (`aegisq probe`, the allow-list), FFI, or C code (in-process or out-of-process) | A fuzz target for the parser, a row in [THREAT_MODEL.md](THREAT_MODEL.md) in the same commit as the feature, and an independent security review, recorded in the ledger |
| **G-CRYPTO** | Anything that signs, encrypts or verifies signatures, or changes what AegisQ calls safe (moving an algorithm into `hybrid-pq` or `quantum-resistant`) | Independent cryptographic review, recorded in the ledger. Until then the feature stays behind a non-default `experimental-*` feature (or in `examples/`), and its output is labelled `UNREVIEWED` |

When a change could fall under two gates, the stricter one applies. A change that makes no security claim but touches a gated path below still changes that path's hash, so it needs the path re-reviewed before release.

The fuzz scaffold arrives in v0.5 (workstream 05-06). Until then the existing G-SEC paths have threat-model rows and bounded designs, but no fuzz targets; that gap is listed in [REVIEW_STATUS.md](REVIEW_STATUS.md).

## What counts as a review

A review counts only when:

- it was done by a named reviewer, human or AI, independent of the change's author;
- the reviewer looked at the exact content recorded (one SHA-256 per path);
- the owner recorded it in [`docs/reviews/LEDGER.toml`](reviews/LEDGER.toml), or said which entries may be recorded there (as for the nine AI reviews on 2026-12-25).

**AI reviews count since 2026-12-23.** The owner decided that day: "project change ai review is accepted as much as human". Before, only a human review counted, and older documents and the header of the ledger, which only the owner edits, still say so; this page wins. For an AI review:

- the reviewer is another session than the one that wrote the change, and it changes no product code;
- its report is in the repository, and says what was read, what was not, and what was found;
- its ledger entry has `reviewer_kind = "ai"` and names the review session, never a person. `cargo xtask review-gates` counts human and AI reviews apart, and no document may call an AI review a human one.

What this does not change: author and reviewer can be the same kind of model and share the same blind spots, so an AI review is weaker evidence of independence than a review by an outside expert. It is not an external security assessment, and nobody outside the project has reviewed AegisQ.

These never count as a review gate: what the author of a change writes about it, including its own QA before integration; a cargo-vet entry; a passing test suite; a passing known-answer test or interop run. They are useful evidence for the reviewer, nothing more.

The ledger, `.github/allowed_signers`, sign-off files (`docs/review/*-signoff.md`) and every `verified_by` field are owner-only files ([CONTRIBUTING.md](../CONTRIBUTING.md)).

## Gated paths

The advisory check below hashes these files. Each row is one ledger entry when reviewed.

| Gate | Path | Why it is gated |
|---|---|---|
| `G-CRYPTO` | `crates/aegisq-core/tests/snapshots/classification.txt` | The full classification table: what AegisQ calls `hybrid-pq` or `quantum-resistant` |
| `G-CRYPTO` | `crates/aegisq-core/tests/snapshots/spellings.txt` | How the names in lists AegisQ did not write are read: IANA and OpenSSL suites, SSH names, the names of the AI review |
| `G-SEC` | `crates/aegisq-core/src/untrusted.rs` | The rules for text AegisQ did not write: which secrets are masked and which characters are cleaned before anything is stored, printed or written to a report (T3, T5) |
| `G-SEC` | `crates/aegisq-core/src/recognised.rs` | Every algorithm that a name or an OID gives: a deny rule matches any of them, and a waiver must cover all (T26, T27) |
| `G-SEC` | `crates/aegisq-discovery/src/material.rs` | Certificate and key parsing of scanned files; private keys recognised by header only (T1, T5) |
| `G-SEC` | `crates/aegisq-discovery/src/material/shapes.rs` | Private keys without a PEM header (PuTTY, age, WireGuard, JSON Web Keys and others): known by their shape, their value never kept (T1, T5) |
| `G-SEC` | `crates/aegisq-discovery/src/ast/mod.rs` | Untrusted source passed to the tree-sitter C parsers: the size cap, the parse budget, the iterative walks and call rendering (T5b) |
| `G-SEC` | `crates/aegisq-discovery/src/ast/process.rs` | The process that runs the C parsers: how it is started, its limits, and the check of its answers, which are untrusted input (T5b) |
| `G-SEC` | `crates/aegisq-discovery/src/ast/python.rs` | The Python grammar: which nodes are calls, strings and comments, and which assignments bind constants (T5b) |
| `G-SEC` | `crates/aegisq-discovery/src/ast/java.rs` | The Java grammar, as for Python (T5b) |
| `G-SEC` | `crates/aegisq-discovery/src/ast/go.rs` | The Go grammar, as for Python (T5b) |
| `G-SEC` | `crates/aegisq-discovery/src/ast/typescript.rs` | The TypeScript, TSX and JavaScript grammars, as for Python, and which object literals are matched as option bags (T5b) |
| `G-SEC` | `crates/aegisq-discovery/src/ast/csharp.rs` | The C# grammar, as for Python, including which parts of an interpolated string are inert (T5b) |
| `G-SEC` | `crates/aegisq-discovery/src/ast/rust.rs` | The Rust grammar, as for Python (T5b) |
| `G-SEC` | `crates/aegisq-discovery/src/ast/wrappers.rs` | Wrapper following for every grammar: which calls are followed and which parameters are substituted, within the parse budget (T5b) |
| `G-SEC` | `crates/aegisq-discovery/src/binary/elf_pe.rs` | The ELF and PE reader: only headers, library and import tables and read-only sections are parsed, within the import, PEM-header and 64 MiB caps; PEM private keys in read-only data by header line only (T31, T32) |
| `G-SEC` | `crates/aegisq-discovery/src/binary/archive.rs` | The in-memory zip walker for JAR, WAR and EAR archives: entry, decompressed-byte and ratio limits, encrypted members skipped, entry names never used as paths (T31) |
| `G-SEC` | `crates/aegisq-discovery/src/binary/jar.rs` | The class-file constant-pool parser, nested-archive depth, and key stores recognised by magic bytes or DER prefix only (T31, T32) |
| `G-SEC` | `crates/aegisq-discovery/src/binary/oci.rs` | The in-memory tar and gzip walker and the OCI and `docker save` image readers: tar header checksums, long-name and PAX caps, entry, decompressed-byte and ratio limits, manifest size and count caps, symbolic links recorded and never followed, entry names and digests never used as paths, local paths only (T31, T32) |
| `G-SEC` | `crates/aegisq-discovery/src/binary/names.rs` | Names of archive members and hard links: which rules a second name leads to, targets in other layers, and what is counted when a link leads nowhere (T31) |
| `G-SEC` | `crates/aegisq-discovery/src/kms/terraform.rs` | Terraform `.tf` and state parsing: the resource and attribute allow-list, values kept only as plausible key-spec names, state skipped unless `--include-tfstate`, parse errors reported by position only (T33) |
| `G-SEC` | `crates/aegisq-discovery/src/kms/terraform/values.rs` | Values in expressions of Terraform: which key specs a condition, a local or a variable default names, and which module calls count as not analysed; no text of an expression is kept (T33) |
| `G-SEC` | `crates/aegisq-discovery/src/kms/cli_json.rs` | Cloud CLI KMS export parsing: the shapes recognised, the field allow-list and the typed `serde` visitors that skip every other field, identifiers kept only when they look like identifiers, string, list and key-count caps, parse errors reported by position only (T33) |
| `G-SEC` | `vendor/hcl-edit/src/parser/expr.rs` | HCL expression parser of untrusted `.tf` files, changed from upstream ([vendor/README.md](../vendor/README.md)): that a failed parse costs less time and gives the same error, that an empty heredoc is recognised first, and that every key of an object is charged before it is compared (T33) |
| `G-SEC` | `vendor/hcl-edit/src/parser/template.rs` | HCL template and heredoc parser of untrusted `.tf` files, changed from upstream ([vendor/README.md](../vendor/README.md)): that a heredoc ends where Terraform ends it, and that nested heredocs take time in proportion to their depth (T33) |
| `G-SEC` | `vendor/hcl-edit/src/parser/nesting.rs` | Nesting and work limits of the HCL parser, changed from upstream: that the limit on comparing object keys covers the whole file and is not undone when the parser goes back (T33) |
| `G-SEC` | `crates/aegisq-discovery/src/ai/mcp.rs` | MCP client configuration parsing (`experimental-ai`): the field allow-list and typed `serde` visitors, the launcher flag tables (an unknown flag before the package records no package), the plain-program-name rule for `command`, size, depth and count caps, and the per-user reader of `scan_user` (T38, T44); no human review recorded |
| `G-SEC` | `crates/aegisq-discovery/src/ai/user_configs.rs` | The per-user MCP configurations read outside the scanned tree with `--ai-user-configs` (`experimental-ai`): the fixed location table, symbolic links refused, the opened file checked against the checked one, locations reported as `~/` (T44); no human review recorded |
| `G-SEC` | `crates/aegisq-discovery/src/ai/callsite.rs` | AI SDK call sites (`experimental-ai`): which constructions are matched outside the inert ranges, how a base URL resolves to a route, and the exact-host equality behind `gateway` (T43); no human review recorded |
| `G-SEC` | `crates/aegisq-probe/src/allow.rs` | Allow-list semantics: which endpoints the probe may contact (T13) |
| `G-SEC` | `crates/aegisq-probe/src/lib.rs` | Probe network behaviour: what is sent, to whom, how often (T8, T13) |
| `G-SEC` | `crates/aegisq-probe/src/tls.rs` | TLS handshakes with untrusted servers, and the certificate verifier that skips trust validation (T14, T15) |
| `G-SEC` | `crates/aegisq-probe/src/ssh.rs` | The SSH banner and KEXINIT parser (T14) |
| `G-SEC` | `crates/aegisq-probe/src/legacy.rs` | The fixed TLS 1.0/1.1 ClientHellos and the bounded ServerHello and Certificate reader (T8, T14, T16) |
| `G-SEC` | `crates/aegisq-probe/src/tls12.rs` | The fixed TLS 1.2 ClientHellos and the bounded ServerHello and Certificate reader (T8, T14) |
| `G-SEC` | `crates/aegisq-probe/src/mask.rs` | Proxy credentials hidden in all text that comes from a server or proxy (T34) |
| `G-SEC` | `crates/aegisq-probe/src/socks.rs` | The SOCKS5 client: credential handling and bounded proxy replies (T8, T13, T34) |
| `G-SEC` | `crates/aegisq-probe/src/starttls/mod.rs` | The STARTTLS framework and bounded SMTP reply reader (T8, T14) |
| `G-SEC` | `crates/aegisq-probe/src/starttls/smtp.rs` | The SMTP STARTTLS exchange: exactly the bytes sent (T8) |
| `G-SEC` | `crates/aegisq-probe/src/starttls/ldap.rs` | The LDAP StartTLS request and bounded BER reader (T8, T14) |
| `G-SEC` | `crates/aegisq-probe/src/starttls/postgres.rs` | The PostgreSQL SSLRequest exchange (T8, T14) |
| `G-SEC` | `crates/aegisq-bench/src/acvp.rs` | The ACVP vector-set parser (T19) |
| `G-SEC` | `crates/aegisq-report/src/diff.rs` | The report parser behind `aegisq diff` (T12) |
| `G-SEC` | `crates/aegisq-report/src/json_in.rs` | The JSON reader behind native reports and CBOMs: what is refused, and that errors never quote the input (T12, T27) |
| `G-SEC` | `crates/aegisq-bench/src/providers/external.rs` | The out-of-process provider protocol: the child process started by `bench kat --provider-cmd` and the parser of its responses (T29) |
| `G-SEC` | `crates/aegisq-report/src/cbom_in.rs` | The CBOM reader behind CBOM input to `aegisq diff` and `aegisq policy check`, including the rule that key-material values are never read (T27) |
| `G-SEC` | `crates/aegisq-policy/src/rules.rs` | The policy rule parser behind `aegisq policy check`, and the invariant that no rule can waive a private-key finding (T26) |
| `G-SEC` | `crates/aegisq-policy/src/beside.rs` | What a CBOM of another tool says beside the name of an algorithm (size, curve, mode): what a deny rule sees and what a waiver has to name (T26, T27) |
| `G-SEC` | `crates/aegisq-policy/src/evidence.rs` | What a report says about its own completeness and the origin of its assumptions, on which `diff --fail-on-new` and `policy check` decide (T12, T26) |
| `G-SEC` | `crates/aegisq-policy/src/data/format.rs` | The parser of the unified data-policy document and waiver file (`experimental-data-policy`): unknown keys, caps, exact hosts, and the refusal of waivers in project files (T37) |
| `G-SEC` | `crates/aegisq-policy/src/data/resolve.rs` | The resolver behind `aegisq policy resolve` (`experimental-data-policy`): the closed list of changes a project may make, the merge into the effective policy, and the outcome-based check that a project only tightens its org (T40) |
| `G-SEC` | `crates/aegisq-policy/src/data/engine.rs` | The decision engine behind `aegisq policy test` (`experimental-data-policy`), meant to be the gateway's: classification, flow matching, the built-in invariants (credential egress, kill switch, unknown destination, drift, failed reroutes and transforms), modes, waivers and limits (T42) |
| `G-SEC` | `crates/aegisq-policy/src/data/flowset.rs` | The sets of flows by which the decision engine asks which flows match and whether one covers a value (`experimental-data-policy`) |
| `G-SEC` | `crates/aegisq-policy/src/data/fixture.rs` | The fixture parser of `aegisq policy test`: untrusted TOML with size and count caps, and the credential-shape check that refuses a fixture carrying real secrets without quoting them (T42) |
| `G-SEC` | `crates/aegisq-policy/src/data/replay.rs` | The replay and baseline comparison of `aegisq policy test`: case results, coverage, and the loosening gate of `--fail-on-change` (T42) |
| `G-CRYPTO` | `crates/aegisq-core/src/one_reading.rs` | Whether a JSON document that somebody signed has one reading: repeated keys and keys that differ only in case (T28). Provider answers and vector sets use it too (T19) |
| `G-CRYPTO` | `crates/aegisq-policy/src/document.rs` | Which kind of report a JSON document is, asked by `attest`, `verify`, `diff` and `policy check` alike, so that the check of a signed report reads what the reader reads (T27, T28) |
| `G-CRYPTO` | `crates/aegisq-report/src/attest.rs` | In-toto statements over reports, SSHSIG signature verification through `ssh-key`, and the allowed-signers parser (`experimental-signing`, T28) |
| `G-CRYPTO` | `crates/aegisq-cli/src/cmd/attest.rs` | `aegisq attest`, `aegisq verify` and the check behind `diff --require-signed`: which bytes are verified and which failures exit 1 or 2 (`experimental-signing`, T28) |

The G-CRYPTO entries for classification are the two *snapshots*, not `algorithm.rs` and `algorithm/names.rs`: refactoring those without changing any classification leaves the snapshots, and so the review, intact. Later workstreams add their paths here and to `GATED` in `xtask/src/review_gates.rs` in the same commit as the feature (for example `ast/typescript.rs`, `ast/csharp.rs` and `ast/rust.rs` when their grammars are enabled in v0.6, the archive walkers of v0.7, the STARTTLS and SOCKS5 code of v0.8). A test keeps this table and the script in step.

## The classification snapshot

`crates/aegisq-core/tests/classification_snapshot.rs` renders every classification in `crates/aegisq-core/src/algorithm.rs` (name, family, primitive, status, NIST level, classical bits, parameters, OID), every `identify_all` spelling it covers, and every `from_oid` mapping, into `crates/aegisq-core/tests/snapshots/classification.txt`, and what the names in `crates/aegisq-core/tests/names/` are read as into `spellings.txt` beside it, and fails on any drift. The test never writes the file on its own. To accept a change:

```sh
AEGISQ_UPDATE_SNAPSHOT=1 cargo test -p aegisq-core --test classification_snapshot
```

and commit the regenerated file with the code change. When the change moves any algorithm into `hybrid-pq` or `quantum-resistant` (including a new algorithm that arrives with one of those statuses), the failing test says so, and:

- the commit message carries a line `REVIEW-NEEDED: <algorithm>: <old status> -> <new status>`, one per algorithm or one summarising line;
- [REVIEW_STATUS.md](REVIEW_STATUS.md) gets an entry under "Pending classification changes";
- the snapshot's hash no longer matches the ledger, so the advisory check warns until it is reviewed.

Lowering a status, or any other change, still needs the snapshot updated deliberately, but no `REVIEW-NEEDED` line.

## The advisory check

`cargo xtask review-gates` (`xtask/src/review_gates.rs`) hashes every gated path and compares the result with the ledger:

```sh
cargo xtask review-gates            # warnings, exit 0 (CI)
cargo xtask review-gates --release  # every problem is an error, exit 1
cargo xtask review-gates --list     # gate, SHA-256 and path, for a ledger entry
```

CI runs it in normal mode, so it warns but never fails the build. It is a signal for the lead and the owner. The enforcement is the owner's: repository rules that restrict who creates `v*` tags, and a `release` environment that needs the owner's approval. A release candidate is ready for the owner only when `--release` passes, which today it cannot: no gated path has a recorded review at its current content.

The script reads only the gated files and the ledger, caps the ledger at 1 MiB, compares paths named in the ledger as strings without opening them, and never touches the network. A malformed ledger is reported as a problem, not a crash.
