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
| T6 | Symlink tricks read files outside the scan root | `walkdir` runs with `follow_links(false)` |
| T7 | The scanner executes or evaluates project code | It never does. There is no build-script execution, no dependency resolution and no plug-in loading |
| T8 | Network exfiltration | The scanner opens no network connections at all |
| T9 | False assurance: a clean report is read as "quantum-safe" | Reports state their method and limitations, label the CRQC curve as illustrative, and describe configuration as *offered* rather than *negotiated*. See [SECURITY_ASSUMPTIONS.md](SECURITY_ASSUMPTIONS.md) |
| T10 | A PR weakens its own scan in CI by editing `aegisq.toml` | Documented above. Use `--config` with a protected policy file |

## Out of scope for v0.1

- Live network probing. When it arrives, it must only target endpoints the operator is authorised to assess.
- Binary and container image analysis.
- Supply-chain verification of AegisQ release artefacts (signed releases are on the roadmap).
