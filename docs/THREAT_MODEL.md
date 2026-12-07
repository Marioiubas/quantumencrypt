# Threat model: AegisQ Discovery

This document covers the **scanner itself**: what it touches, who might attack it, and what it guarantees. Threats to the systems being scanned are the subject of the scan reports.

## Assets

| Asset | Why it matters |
|---|---|
| Scanned source code and configuration | May be proprietary, and may contain secrets |
| Private keys present in the scanned tree | Must never be copied, decoded or transmitted |
| Scan output (CBOM, SARIF, reports) | A map of an organisation's cryptographic weaknesses. **Treat it as sensitive** |
| The operator's machine and CI runner | The scanner runs with the operator's privileges |

## Trust boundaries

1. **Scanned files are untrusted input.** A repository may be crafted to attack the tool that reads it.
2. **Policy files (`aegisq.toml`) are trusted configuration.** They change priorities, not behaviour. However, `aegisq.toml` is auto-loaded from the scan root, so in CI a pull request can change its own scan's priorities. In CI, pin the policy with `--config` to a file outside the pull request's control.
3. **Output files are written to locations the operator chooses.**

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
| T8 | Network exfiltration | The scanner opens no network connections at all |
| T9 | False assurance: a clean report is read as "quantum-safe" | Reports state their method and limitations, label the CRQC curve as illustrative, and describe configuration as *offered* rather than *negotiated*. See [SECURITY_ASSUMPTIONS.md](SECURITY_ASSUMPTIONS.md) |
| T10 | A PR weakens its own scan in CI by editing `aegisq.toml` | Documented above. Use `--config` with a protected policy file |
| T11 | A PR hides findings with `aegisq:ignore` comments | Suppressed findings are never dropped: they stay in JSON and CBOM output, appear in a dedicated Markdown section with their reasons and in SARIF as `inSource` suppressions, and `aegisq diff` reports them as *suppressed*, never *resolved*. Private-key findings cannot be suppressed. `--no-suppressions` re-scans with every suppression ignored. Suppression reasons are redacted like other evidence |
| T12 | Crafted JSON reports fed to `aegisq diff` | Reports are parsed by `serde_json` into typed structures; no field is executed or interpreted as a path. Treat a diff as only as trustworthy as the two reports it compares |

## Out of scope for v0.1

- Live network probing. When it arrives, it must only target endpoints the operator is authorised to assess.
- Binary and container image analysis.
- Supply-chain verification of AegisQ release artefacts (signed releases are on the roadmap).
