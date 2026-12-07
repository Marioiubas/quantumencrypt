# AegisQ

**Open-source post-quantum migration infrastructure.** AegisQ is a working name, not a cleared trademark.

AegisQ's goal is to help banks, custodians, fintechs and public institutions move existing systems to quantum-resistant cryptography without breaking the systems that depend on them. The approach is to build the migration machinery around the NIST standards (FIPS 203/204/205) rather than invent new algorithms.

This repository contains the first component, **AegisQ Discovery**. It is a read-only scanner that:

1. finds the cryptography in a codebase and its configuration,
2. writes it out as a **CycloneDX 1.6 Cryptography Bill of Materials (CBOM)**,
3. ranks every finding with an explicit **Mosca risk model**, so teams can see what to migrate first and why.

A companion command, `aegisq probe`, checks what allow-listed TLS and SSH endpoints actually **negotiate**, not just what their configuration offers.

> **Status: prototype.** AegisQ v0.1 has not been externally reviewed. It analyses cryptography and never implements it. Treat its output as a starting inventory to verify, not as an audit.

## Quick start

```bash
cargo build --release
```

This needs Rust 1.90 or later, a C compiler and CMake: the tree-sitter grammars (used to parse Python, Java and Go) and AWS-LC (used by `aegisq probe`) are C. `cargo build --release --no-default-features` builds a pure-Rust scanner that uses line rules only and has no `probe` command.

```bash
./target/release/aegisq scan examples/simulated-bank
```

```text
AegisQ Discovery 0.1.0 — simulated-bank

  61 findings   41 need action (quantum-vulnerable or classically broken)   14 post-quantum safe
  critical 10   high 17   medium 6   low 14   info 14
  Policy: examples/simulated-bank/aegisq.toml. Defaults X = 10 y data lifetime, Y = 5 y migration, 6 scope(s); CRQC arrival curve is the ILLUSTRATIVE default (set your own in aegisq.toml)

  PRIORITY  SCORE  ASSET                              STATUS               P(Z<H)  LOCATION
  critical    100  TLS ssl_protocols                  classically-broken        -  infra/nginx/nginx.conf:9
  critical    100  certificate legacy-partner.example classically-broken        -  pki/legacy-partner.pem:1
  critical    100  AES-ECB                            classically-broken        -  services/payments/.../PaymentSigner.java:35
  critical     95  private key (PKCS#1 RSA)           quantum-vulnerable      45%  secrets/legacy-hsm-export.pem:1
  high         88  RSA-3072                           quantum-vulnerable      94%  services/archive/archive.py:8
  high         75  ECDSA                              quantum-vulnerable      49%  services/payments/.../PaymentSigner.java:19
  ...
```

Write every output format in one run:

```bash
./target/release/aegisq scan examples/simulated-bank --cbom bank.cbom.json --sarif bank.sarif --markdown bank-migration.md --json bank.json
```

Other commands:

```bash
aegisq classify X25519MLKEM768 SHA1withRSA ecdh-sha2-nistp256 2.16.840.1.101.3.4.3.18
```

```bash
aegisq mosca --data-lifetime 25 --migration-years 6
```

```bash
aegisq diff before.json after.json
```

## Probing live endpoints

Configuration shows what a server *offers*; `aegisq probe` shows what it *negotiates*. It only contacts endpoints written in an allow-list file, one exact host and port per entry (see [examples/probe/allow-list.toml](examples/probe/allow-list.toml)). Anything else is refused before a connection is opened.

```bash
aegisq probe --allow-list allow-list.toml
```

```bash
aegisq probe --allow-list allow-list.toml tls://online.bank.example:443 --json probe.json
```

| Protocol | What the probe does | What it reports |
|---|---|---|
| TLS | Ordinary handshakes with rustls (AWS-LC): one per key-exchange group (X25519MLKEM768, SecP256r1MLKEM768, X25519, P-256, P-384) on TLS 1.3, one as a PQ-capable client offering X25519MLKEM768 first, and one TLS 1.2-only. Each is closed with `close_notify`; no application data is sent | which groups the server accepts; what a PQ-capable client actually gets; **silent downgrade** (hybrid supported but classical chosen); whether TLS 1.2 is still accepted; the negotiated cipher suite; the served certificate chain (recorded, not validated) |
| SSH | Exchanges version banners and reads the server's clear-text `SSH_MSG_KEXINIT`, then disconnects. No key exchange, no authentication | KEX (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`, classical), host-key, cipher and MAC lists |

Probe findings use the same model as scan findings, with locations such as `tls://online.bank.example:443`, so every output format, `--fail-on`, policy scopes (`paths = ["tls://online.bank.example:*"]`) and `aegisq diff` work on them. Only probe systems you own or are authorised to assess.

## What it finds

| Source | Examples |
|---|---|
| **Source code** in Python, Java/Kotlin, Go, JS/TS, Rust, C/C++ (OpenSSL), C#, Solidity, Ruby, PHP. Python, Java and Go are also parsed (tree-sitter), to follow calls split over several lines and key sizes held in constants, and to ignore names inside strings and comments | `rsa.generate_private_key(key_size=2048)`, `Signature.getInstance("SHA256withECDSA")`, `Cipher.getInstance("AES")` (silently ECB), `ecdh.P256()`, `mlkem.GenerateKey768()`, `ecrecover(...)` |
| **TLS configuration** (nginx, Apache httpd, `openssl.cnf`) | protocol versions, cipher suites, key-exchange groups. It reports whether a hybrid group such as `X25519MLKEM768` is offered and whether a classical fallback remains |
| **SSH configuration** (`sshd_config`, `ssh_config`) | `KexAlgorithms` (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`, classical), host-key, cipher and MAC lists |
| **Certificates** (PEM/DER) | key algorithm and size, signature algorithm, validity window, CA flag. It recognises the ML-DSA and SLH-DSA OIDs |
| **Key material** | public keys (SPKI, PKCS#1, OpenSSH). Private keys are flagged **from their header line only, and their contents are never decoded** |
| **Dependencies** (Cargo, npm, PyPI, Go modules, Maven/Gradle) | crypto libraries, including ones whose maintainers call them experimental (liboqs bindings) and blockchain signing stacks |

Each finding records what the cryptography is **used for**: key establishment, encryption, authentication, transaction signing, or integrity. Usage decides which quantum threat applies.

## How findings are prioritised

The scanner uses Mosca's inequality with an explicit probability curve. Let `X` be how long data must stay confidential, `Y` how long the migration takes, and `F_Z` the cumulative probability that a cryptographically relevant quantum computer (CRQC) exists within a given number of years.

| Usage | Exposure | Why |
|---|---|---|
| Key establishment, encryption | `F_Z(X + Y)` | *Harvest now, decrypt later*: traffic recorded today is decrypted later |
| Authentication (signatures, certificates) | `F_Z(min(Y, L))` | A forgery matters only while the key is trusted. `L` is the remaining certificate validity |
| Signatures that must stay non-repudiable for `S` years | `F_Z(Y + S)` | Payments, contracts, audit trails |

Anything broken classically today (MD5, SHA-1, 3DES, RSA-1024, AES-ECB, TLS 1.0) is **critical**, whatever the quantum timeline. Hybrid and standardised post-quantum algorithms are **info**.

**`F_Z` is an input, not a fact.** AegisQ ships an *illustrative* curve and labels it as such in every report. Set your own estimate, and set per-scope lifetimes, in `aegisq.toml`:

```toml
[mosca]
data_lifetime_years = 10
migration_years = 5
crqc_cdf = [[5, 0.05], [10, 0.20], [15, 0.45], [20, 0.65], [30, 0.90]]

[[scope]]
name = "Archive protection"
paths = ["services/archive/**"]
data_lifetime_years = 30

[[scope]]
name = "Payment authorisation"
paths = ["services/payments/**"]
signature_validity_years = 10
```

See [docs/SECURITY_ASSUMPTIONS.md](docs/SECURITY_ASSUMPTIONS.md) for the full model and its limits.

## Output formats

| Format | Use |
|---|---|
| `cbom` | CycloneDX 1.6 CBOM. Validated against the official schema. Risk data is under `aegisq:` properties |
| `sarif` | SARIF 2.1.0 for GitHub code scanning and other CI dashboards |
| `markdown` | Prioritised migration report for engineers and risk owners |
| `json` | Full AegisQ model: findings, assessments, assumptions and scan statistics |
| `text` | Terminal summary (default) |

To gate CI on the scan, add `--fail-on high`: the command exits with status 1 when any finding is at or above that priority. Status 2 means the scan itself failed.

## Tracking migration progress

`aegisq diff` compares two JSON reports and shows what was resolved, what is new and what changed priority. Findings are matched by path, rule, asset, algorithm and usage, not by line number, so code that merely moved is not reported as changed.

```bash
aegisq scan . --json before.json        # e.g. on the main branch, or last quarter
```

```bash
aegisq scan . --json after.json         # after the migration work
```

```bash
aegisq diff before.json after.json --format markdown --output progress.md
```

```text
  need action   41 → 34 (-7)
  critical      10 → 6 (-4)
  high          17 → 12 (-5)
  ...
  resolved 7   new 2   worsened 0   improved 3   suppressed 1   unsuppressed 0   unchanged 50

  CHANGE       PRIORITY             ASSET                              LOCATION
  new          info                 ML-KEM-768                         services/archive/archive.py:12
  suppressed   critical             MD5                                services/identity/identity.py:16
  improved     high → low           TLS ssl_ecdh_curve                 infra/nginx/nginx.conf:11
  resolved     high                 RSA-3072                           services/archive/archive.py:8
```

In a pull request, `aegisq diff main.json pr.json --fail-on-new high` fails only on findings the change introduces or makes worse. *Resolved* means no longer detected by static analysis. It is evidence of progress, not proof that the old cryptography is gone from production. The diff warns when the two scans used different policies or AegisQ versions.

## Suppressing a finding

Put `aegisq:ignore` and a reason on the finding's line, or in a comment on the line directly above it:

```python
session = hashlib.md5(customer_id.encode()).hexdigest()  # aegisq:ignore not a security boundary; app retired 2027-03
```

Suppressed findings are not deleted. They are excluded from the counts, priorities and `--fail-on`, but they stay in the JSON and the CBOM, are listed with their reasons in the Markdown report, and appear as dismissed (`inSource` suppressions) in SARIF. `aegisq diff` reports a newly suppressed finding as *suppressed*, never as *resolved*. Private-key findings cannot be suppressed. Run with `--no-suppressions` to audit everything that has been silenced.

## Design principles

- **Read-only, and offline unless asked.** `aegisq scan` makes no network connections, executes no project code and writes nothing except the outputs you ask for. Only `aegisq probe` touches the network, and only endpoints in its allow-list.
- **Private keys are never read.** Detection works from the armour header. Evidence excerpts are redacted and stripped of control characters.
- **Standards, not inventions.** Recommendations point to FIPS 203/204/205, hybrid TLS (RFC 10024), ML-KEM in CMS (RFC 9936), and validated providers.
- **Explainable.** Every finding names the rule that produced it, and every priority comes with its rationale and its Mosca horizon.

## Repository layout

```
crates/
  aegisq-core/        algorithm taxonomy (names, OIDs, suites → classical/quantum status), finding model
  aegisq-discovery/   scanners: source rules, TLS/SSH config, certificates & keys, manifests
  aegisq-policy/      Mosca model, aegisq.toml policy scopes, prioritisation and recommendations
  aegisq-probe/       allow-listed live TLS (rustls) and SSH (KEXINIT) probing
  aegisq-report/      CycloneDX 1.6 CBOM, SARIF, Markdown, text; scan-to-scan diff
  aegisq-cli/         the `aegisq` binary (scan, probe, diff, classify, mosca) and end-to-end tests
examples/simulated-bank/   flagship demo: a bank with legacy, vulnerable and hybrid cryptography
examples/probe/            allow-list template for `aegisq probe`
docs/                      architecture, threat model, security assumptions, roadmap, research notes
```

## Development

```bash
cargo test --workspace
```

```bash
cargo clippy --all-targets -- -D warnings
```

```bash
python3 scripts/validate_cbom.py bank.cbom.json
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Threat model of the scanner](docs/THREAT_MODEL.md)
- [Security assumptions and the risk model](docs/SECURITY_ASSUMPTIONS.md)
- [Roadmap](docs/ROADMAP.md)
- [Review of the mathematical foundations in the vision document](docs/research/VISION_REVIEW.md)
- [Security policy](SECURITY.md)

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option. Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion in this work, as defined in the Apache-2.0 license, is dual-licensed as above, without any additional terms or conditions.
