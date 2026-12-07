# Threat model: AegisQ Discovery

This document covers **AegisQ itself** (`aegisq scan`, `aegisq probe` and `aegisq bench`): what it touches, who might attack it, and what it guarantees. Threats to the systems being scanned are the subject of the scan reports.

## Assets

| Asset | Why it matters |
|---|---|
| Scanned source code and configuration | May be proprietary, and may contain secrets |
| Private keys present in the scanned tree | Must never be copied, decoded or transmitted |
| Scan and probe output (CBOM, SARIF, reports) | A map of an organisation's cryptographic weaknesses and, for probes, its reachable endpoints. **Treat it as sensitive** |
| Endpoints that are probed | Must be ones the operator is authorised to assess |
| The operator's machine and CI runner | The scanner runs with the operator's privileges |

## Trust boundaries

1. **Scanned files are untrusted input.** A repository may be crafted to attack the tool that reads it.
2. **Policy files (`aegisq.toml`) are trusted configuration.** They change priorities, not behaviour. However, `aegisq.toml` is auto-loaded from the scan root, so in CI a pull request can change its own scan's priorities. In CI, pin the policy with `--config` to a file outside the pull request's control.
3. **Output files are written to locations the operator chooses.**
4. **Probed servers are untrusted.** Everything they send (TLS records, certificates, SSH banners and packets) is parsed as hostile input.
5. **The allow-list is trusted configuration**, like the policy file. It is the only source of probe targets.
6. **Test vectors have pinned provenance.** The embedded ACVP vectors come from one ACVP-Server commit; a vector directory passed with `--vectors` is input the operator chose, parsed as untrusted JSON.

## Threats and mitigations

| # | Threat | Mitigation in v0.1 |
|---|---|---|
| T1 | Private key material is exfiltrated through reports | Private keys are detected from the PEM/OpenSSH header line by regex. Their bodies are never base64-decoded or parsed. Evidence stores only the header line. The CBOM `related-crypto-material` component never carries `value`. An end-to-end test asserts a fixture key body does not appear in JSON or CBOM output |
| T2 | Secrets in source lines are copied into evidence | `redact()` replaces long mixed alphanumeric/base64 runs with `[REDACTED]` and caps excerpts at 160 characters |
| T3 | Terminal or report injection through crafted evidence (ANSI escapes, Markdown tables) | Control characters are stripped from evidence. Markdown cells escape pipes and newlines. JSON and SARIF are produced by a serialiser |
| T4 | Denial of service through huge files or pathological input | Files over 2 MiB are skipped. Lines over 2,000 characters are skipped by source rules. The Rust `regex` crate guarantees linear-time matching (no catastrophic backtracking). Binary files are detected and skipped |
| T5 | Malformed certificates trigger memory-safety bugs | Parsing uses `x509-parser`, which is written in safe Rust. Parse failures are skipped silently |
| T5b | Crafted Python, Java or Go source triggers a bug in the tree-sitter parser | Tree-sitter's runtime and grammars are **C**, so this is the scanner's one non-memory-safe input path. They are widely deployed and continuously fuzzed (OSS-Fuzz), but untrusted input reaches them. Mitigations: files over 2 MiB are never parsed; parsing and call rendering share a 750 ms budget per file, after which the file falls back to line rules and a warning is recorded; AegisQ's own tree walks are iterative, so deep nesting cannot exhaust the stack. Tested with 2 MB adversarial inputs (800k nested calls, random bytes): each finished in under 2 s. To run no C parser at all, use `--no-syntax` or build `aegisq-discovery` without the default `ast` feature |
| T6 | Symlink tricks read files outside the scan root | `walkdir` runs with `follow_links(false)` |
| T7 | The scanner executes or evaluates project code | It never does. There is no build-script execution, no dependency resolution and no plug-in loading |
| T8 | Network exfiltration | `aegisq scan` opens no network connections at all. `aegisq probe` connects only to allow-listed endpoints and sends them nothing beyond protocol handshakes: TLS ClientHellos (with the endpoint's own name as SNI) and the SSH version banner `SSH-2.0-AegisQ_probe` |
| T9 | False assurance: a clean report is read as "quantum-safe" | Reports state their method and limitations, label the CRQC curve as illustrative, and describe configuration as *offered* rather than *negotiated*. See [SECURITY_ASSUMPTIONS.md](SECURITY_ASSUMPTIONS.md) |
| T10 | A PR weakens its own scan in CI by editing `aegisq.toml` | Documented above. Use `--config` with a protected policy file |
| T11 | A PR hides findings with `aegisq:ignore` comments | Suppressed findings are never dropped: they stay in JSON and CBOM output, appear in a dedicated Markdown section with their reasons and in SARIF as `inSource` suppressions, and `aegisq diff` reports them as *suppressed*, never *resolved*. Private-key findings cannot be suppressed. `--no-suppressions` re-scans with every suppression ignored. Suppression reasons are redacted like other evidence |
| T12 | Crafted JSON reports fed to `aegisq diff` | Reports are parsed by `serde_json` into typed structures; no field is executed or interpreted as a path. Treat a diff as only as trustworthy as the two reports it compares |
| T13 | The probe is pointed at systems the operator may not assess | Targets come only from an allow-list file of exact `host` + `port` + `protocol` entries. Wildcards, CIDR ranges, URLs and port 0 are rejected when the file is loaded. Targets named on the command line must match an entry exactly, or the run stops with exit code 2 before any connection is made (tested by asserting a listener on the unlisted port receives nothing). There is no discovery, scanning of ranges, retry loop or concurrency: each target gets about seven sequential handshakes, each with a timeout of at most 60 s |
| T14 | A hostile server attacks the probe | TLS is handled by rustls, which is memory-safe Rust; its cryptography is AWS-LC (C, FIPS-validated builds exist). Certificates go through `x509-parser`. The SSH reader is AegisQ's own safe Rust: at most 32 pre-banner lines of 256 bytes, one packet of at most 64 KiB, bounds-checked name-lists. Every connection has connect, read and write timeouts. Banners and errors are redacted before they reach reports |
| T15 | A man in the middle falsifies probe results | The probe does not validate certificate trust (it must work against internal CAs), so an on-path attacker could present its own certificate and its own key-exchange choices. Handshake signatures are still verified against the presented certificate. Probe results describe what was observed from the probing host; run probes from a network position you trust, and compare the recorded certificate with the expected one |
| T16 | Results are read as proof that every path is PQ-protected | Reports from `aegisq probe` say what was tested and what was not: one vantage point, the probed group set, no TLS 1.0/1.1. Different load-balancer members or listeners can behave differently |
| T17 | Altered test vectors make a faulty provider look correct | The embedded vectors are pinned to an ACVP-Server commit, and a test checks each file against the SHA-256 in `MANIFEST.json`. `acvp_vectors.py fetch --manifest` refuses downloads whose SHA-256 differs from the pinned source files. CI runs the full sets fetched that way |
| T18 | A harness bug reports an untested operation as passed | Operations a provider cannot run are answered *unsupported* and reported as skipped, never as passed. A negative-control test alters every expected value and requires each previously passing case to fail (checked by deliberately disabling a comparison, which the test then catches). An end-to-end test confirms one altered value makes `aegisq bench kat` exit 1 |
| T19 | Crafted vector files attack the harness | Vector sets are parsed by `serde_json` into typed structures; hex is decoded with explicit errors, and lengths are checked before a provider is called, so a malformed case is reported as a failure, not a crash. RustCrypto `slh-dsa` panics on a seed or randomizer of the wrong length, so the provider checks every SLH-DSA seed, key, randomizer and signature length first; a test shortens every hex value in the embedded sets and requires a result, never a panic |
| T20 | Reports leak to other local users, or a planted symlink redirects or overwrites a file when a report is written | Every output file (`--output`, `--json`, `--cbom`, `--sarif`, `--markdown`, and `diff` and `bench kat` output) is opened with `O_NOFOLLOW` and created with mode 0600 on Unix, so a symbolic link at the output path is refused (exit 2) and nothing is written to its target. Tested end to end, including a dangling link. An existing regular file keeps its permissions; links in parent directories are followed as usual. On other platforms the link check runs before opening (best effort) |
| T21 | A swapped or altered CycloneDX schema lets an invalid CBOM pass validation | The schemas are vendored in `schemas/cyclonedx/` from a tagged commit of the CycloneDX specification. `scripts/validate_cbom.py` never downloads anything, and refuses to run (exit 2) when a schema's SHA-256 differs from `SHA256SUMS` or a schema is missing; its tests run it with network access blocked and with a tampered schema |
| T22 | A compromised or vulnerable dependency, or GitHub Action, enters the build | Cargo calls in CI and `scripts/verify.sh` use `--locked`. `cargo deny` fails on RustSec advisories (vulnerable, unsound, unmaintained or yanked crates), licences outside the allow-list, sources other than crates.io, and RustCrypto `ml-kem`/`ml-dsa`/`slh-dsa` anywhere but in `aegisq-bench`. Third-party actions are pinned by commit SHA (checked by a test), and Dependabot proposes updates that must pass the same gates. Every crate root is `#![forbid(unsafe_code)]`. This narrows, but does not remove, the risk of a malicious release of a pinned dependency |
| T23 | An agent-written change makes AegisQ call vulnerable cryptography safe, or a change to a parser or to probe behaviour ships with no human having looked at it | Every classification (status, family, primitive, parameters, the names and OIDs that map to it) is pinned by a snapshot test that fails on any drift and is regenerated only on purpose; a change into `hybrid-pq` or `quantum-resistant` is called out by the test and needs a `REVIEW-NEEDED` commit line and an entry in `docs/REVIEW_STATUS.md`. `scripts/check_review_gates.py` hashes the snapshot and the G-SEC paths and compares them with the owner-only ledger `docs/reviews/LEDGER.toml`, so CI warns whenever a gated path lacks a matching human review, and `--release` fails. Reviews by agents never count. Residual risk: the check is advisory; the enforcement is the owner's repository rules and release environment, and today no component has had independent human review |

## Out of scope

- Probing anything outside the allow-list, including range or service discovery. Use dedicated, authorised tooling for that.
- Binary and container image analysis.
- Side-channel, constant-time and randomness testing of cryptographic providers; `aegisq bench` checks functional correctness only.
- Supply-chain verification of AegisQ release artefacts (signed releases are on the roadmap).
