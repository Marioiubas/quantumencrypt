# Roadmap

The order follows the vision document's recommendation: get the inventory right first, because every later component (gateway, vault, migration evidence) consumes it.

## v0.1 Discovery (this release)

- [x] Algorithm taxonomy covering names, JCA strings, OpenSSL/IANA cipher suites, TLS groups, SSH names, JOSE ids and PKIX OIDs (including ML-DSA, SLH-DSA and ML-KEM)
- [x] Source rules for 10 languages, recording usage (key establishment, encryption, authentication, transaction signing, integrity)
- [x] TLS configuration (nginx, Apache httpd, `openssl.cnf`) and SSH configuration (`sshd_config`, `ssh_config`)
- [x] Certificates (PEM/DER), public keys (SPKI, PKCS#1, OpenSSH), and private-key detection from header only
- [x] Dependency manifests (Cargo, npm, PyPI, Go, Maven/Gradle)
- [x] Mosca risk engine with an explicit CRQC curve, per-scope policy, and confidentiality, authentication and non-repudiation horizons
- [x] CycloneDX 1.6 CBOM (schema-validated), SARIF 2.1.0, Markdown, JSON and text output
- [x] `--fail-on` CI gate
- [x] Simulated-bank demo with end-to-end tests

## v0.2 Discovery depth

- [x] **Syntax-aware source analysis** (tree-sitter) for Python, Java and Go: multi-line calls, intra-file constant propagation (`KEY_SIZE = 1024; ... key_size=KEY_SIZE`), and no matches inside strings or comments. See `examples/syntax-cases`
- [x] Syntax analysis for TypeScript/TSX and JavaScript: WebCrypto algorithm objects, Node `crypto`, jose and node-forge, with multi-line calls and object literals, constants and no matches in strings, template literals or comments. See `examples/syntax-cases/ts` and `examples/syntax-cases/js`
- [x] Syntax analysis for C#: System.Security.Cryptography, BouncyCastle and the .NET 10 ML-KEM/ML-DSA classes, with multi-line calls, `const` fields and locals, named arguments, and no matches in regular, verbatim, raw or interpolated-string text or comments. See `examples/syntax-cases/csharp`
- [x] Syntax analysis for Rust: the `rsa` and `openssl` crates, ring and aws-lc-rs, rustls key-exchange groups, named groups and signature schemes, RustCrypto curves and the ml-kem/ml-dsa crates, with multi-line calls and method chains, `const`/`static` items and immutable `let` bindings, and no matches in strings, raw strings, macro string arguments or comments. See `examples/syntax-cases/rust`
- [x] Precision and recall measured on a labelled corpus of pinned real-world packages (`tests/corpus/`), with a CI gate on any regression from the committed baseline. It covers Rust, JavaScript, TypeScript, Python, Go and Java; a C# package is still to be added, and a human spot-check of 50 labels is pending
- [x] Follow simple wrappers within a file, one level deep, in every parsed language (`def make_key(bits): return rsa.generate_private_key(key_size=bits)` called as `make_key(1024)`). See `examples/syntax-cases/wrappers`
- [x] **Authorised live probes** (`aegisq probe`). TLS 1.3 handshakes per group and as a PQ-capable client, recording the negotiated group, suite and certificate chain and flagging silent downgrade to classical groups; TLS 1.2 acceptance; SSH KEXINIT offers. Only allow-listed `host:port` entries are contacted, each at one IP address (an optional `address` pin, or the first resolved address), with an `--audit-log` of every contact ([ALLOWLIST.md](ALLOWLIST.md))
- [ ] Probe extensions: QUIC/HTTP3 and SSH host-key capture
- [x] STARTTLS in `aegisq probe` (v0.8): SMTP (`EHLO`, `STARTTLS`), LDAP (the StartTLS extended operation) and PostgreSQL (`SSLRequest`), each sending only its documented plaintext request before the TLS handshakes
- [x] Probing through a SOCKS5 proxy for segmented networks (v0.8): the proxy is an allow-list entry contacted at one address, with no authentication or username and password from named environment variables; pinned targets are sent by address, others resolved by the proxy
- [x] TLS 1.0/1.1 acceptance detection in `aegisq probe` (v0.8): one fixed ClientHello per version, reading only the ServerHello; acceptance is reported as classically broken, and an unreadable answer as not determined
- [x] **Binary and archive scanning**: JAR/WAR class constants, ELF/PE imports of libcrypto, container image layers. In v0.7: JAR, WAR and EAR archives (class-file constants, key stores by magic, nested archives and text members; `examples/artefacts/jar`), ELF and PE executables (linked crypto libraries and imports; `examples/artefacts/bin`), and container images from local files (`aegisq scan --image` with an OCI layout or a `docker save` tarball, every layer's files through the same rules, whiteouts noted; `examples/artefacts/oci`). Registry pulls, zstd layers and Mach-O are not supported
- [x] **Cloud KMS inventories** from exported configuration (key specs only, never key material). In v0.7: Terraform `.tf` files (and state with `--include-tfstate`; `examples/kms/terraform`) and AWS, Google Cloud and Azure CLI JSON exports (`aws kms describe-key`, `gcloud kms keys list`, `az keyvault key show`, recognised by shape or named with `--kms-export`; `examples/kms/cli`). HSM and PKCS#11 inventories are not covered and are planned after 1.0
- [x] Suppression with an `aegisq:ignore` comment and a reason; suppressed findings stay visible (JSON, CBOM, Markdown, SARIF `inSource`)
- [x] Stable finding fingerprints that survive line moves (also emitted as SARIF `partialFingerprints`)

## v0.3 Migration evidence

- [x] **Scan diff**: `aegisq diff before.json after.json` reports resolved, new, worsened, improved and newly suppressed findings, as text, JSON or a Markdown progress report; `--fail-on-new` gates pull requests on regressions only
- [x] Diff directly from CBOMs, AegisQ's own (exactly, by per-occurrence identity) and other tools' (best effort); done in v0.5
- [x] Signed scan reports, so a changed byte in a report is detected and the report names a key from an allowed-signers file (not who ran the scan, when, or that the two reports of a diff belong together; see the limits in [design/signing.md](design/signing.md)): in-toto statements and verification of SSHSIG signatures made outside AegisQ (`attest`, `verify`, `diff --require-signed`), behind the non-default `experimental-signing` feature and UNREVIEWED until a human review is recorded; done in v0.5
- [x] **Policy as code**: declarative rules (for example "no RSA key transport in scope *Archive* after 2027-06-30") evaluated against a report or a CBOM; done in v0.5
- [x] Mapping to regulatory timelines (configurable; nothing hard-coded): example packs in v0.5, unverified

## v0.4 Bench

- [x] **Known-answer tests** (`aegisq bench kat`) for ML-KEM and ML-DSA against NIST ACVP vectors, with aws-lc-rs and RustCrypto `ml-kem`/`ml-dsa` as providers. A trimmed subset is embedded, pinned by commit and SHA-256; CI also runs the full sets. Unsupported operations are reported as skipped, and negative controls check that wrong answers fail
- [x] **SLH-DSA (FIPS 205) known-answer tests**: key generation, deterministic and hedged signing, and verification for all 12 parameter sets, with RustCrypto `slh-dsa` as the provider (aws-lc-rs 1.19 does not expose SLH-DSA, so its rows are skipped). The embedded subset keeps every 'f' parameter set and one 's' case per hash family; CI runs the full sets in release mode
- [x] **Out-of-process providers**: `aegisq bench kat --provider-cmd` runs a provider as a separate process over a JSON-lines protocol ([PROVIDER_PROTOCOL.md](PROVIDER_PROTOCOL.md)) with a per-request timeout, a 1 MiB response limit and strict parsing, so crashes, hangs and malformed answers fail. The Go 1.24 `crypto/mlkem` helper runs ML-KEM key generation (encapsulation key only) and the encapsulation-key check; the rest is skipped with reasons
- [x] **OpenSSL 3.5 as a known-answer-test provider**: a C harness (`tools/providers/openssl35`) answers the provider protocol with OpenSSL 3.5's EVP API only, built with `-Wall -Wextra -Werror` against the pinned OpenSSL 3.5 and run in CI under AddressSanitizer and UndefinedBehaviorSanitizer. It runs every ML-KEM, ML-DSA and SLH-DSA operation except pre-hash signing (HashML-DSA, HashSLH-DSA), which OpenSSL 3.5 does not implement and which is skipped with that reason; CI runs the full ACVP sets through it
- [x] **Hybrid TLS 1.3 interoperability** between rustls (aws-lc-rs) and Go 1.24 `crypto/tls`, in both directions, with classical-only and `GODEBUG=tlsmlkem=0` controls, and `aegisq probe` against the Go server
- [x] **OpenSSL 3.5 in the interop matrix**: rustls against a SHA-256-pinned OpenSSL 3.5 source build (`s_server`/`s_client`) for X25519MLKEM768 and SecP256r1MLKEM768 in both directions, with classical and mismatched-group controls, and `aegisq probe` against `s_server -groups SecP256r1MLKEM768`
- [x] **Size and handshake-byte measurements** (`aegisq bench sizes`): the published FIPS 203/204/205 key, ciphertext and signature sizes, cross-checked against aws-lc-rs and RustCrypto output, and TLS 1.3 ClientHello, ServerHello and whole-handshake bytes per group (X25519, P-256, X25519MLKEM768, SecP256r1MLKEM768, MLKEM768, MLKEM1024), deterministic and labelled as capacity-planning data

Deferred to after 1.0, with reasons: **cross-file constants and wrappers** (needs a project-wide symbol table; v0.6 follows them within a file, one level deep); **BoringSSL** (unversioned, no SecP256r1MLKEM768; would need a pinned commit and a non-gating job); **liboqs** (its maintainers advise against relying on it for sensitive production data; at most a non-gating research provider); informational **speed measurements** (`bench speed`, never gated); **artefact and KMS gaps left by v0.7** (images over 64 MiB, which are read in memory; zstd layers, which need a pure-Rust decoder; layer digest verification; Terraform `.tf.json` and state over 2 MiB; BKS/UBER key stores, and key stores on disk outside archives; statically linked crypto, `dlopen`/`LoadLibrary` and Mach-O; algorithms chosen by runtime strings in CNG/EVP calls; HSM and PKCS#11 inventories, which need a live token).
- [x] **Review gates**: G0, G-SEC and G-CRYPTO with an owner-only human review ledger, a classification snapshot that fails on drift, and an advisory ledger check in CI. See [REVIEW_STATUS.md](REVIEW_STATUS.md)
- [x] **Output contract**: `schema_version` in the JSON, diff and bench reports; `--reproducible` and `SOURCE_DATE_EPOCH` for byte-identical JSON, SARIF and CBOM; golden files for the examples; output files created 0600 and never written through a symlink; [CHANGELOG.md](../CHANGELOG.md)

## v0.5 Evidence and governance

- [x] **Published schemas and CLI contract tests**: JSON Schemas of the report, diff and bench formats generated from the types into `schemas/` with a drift test, validated in CI; a test that pins every subcommand's flags and the exit codes; the v0.4.0 report and CBOM in `tests/compat/v0.4.0/`, diffed against the current output by test
- [x] **Interface freeze** (v0.9): [STABILITY.md](STABILITY.md) states the 1.x contract; golden tests pin every subcommand's `--help`, the published schemas, the SARIF rule IDs and fp1 fingerprints; the `aegisq.toml`, allow-list and policy files of 0.4.0 and 0.8.0 load by test; a deprecation-warning helper for flags; shell completions and man pages from a hidden `aegisq generate`
- [x] **Release pipeline** (v0.9): `release.yml` re-runs CI, then builds x86_64 and aarch64 Linux (every feature) and x86_64 musl, macOS arm64 and Windows (pure Rust) with `--locked`, `SOURCE_DATE_EPOCH`, path remapping and cargo-auditable, with `SHA256SUMS`, per-target SBOMs, AegisQ's own CBOM, schemas, completions and man pages, a non-gating reproducibility check, build provenance and a cosign signature in an owner-approved environment, and a draft release only ([RELEASING.md](RELEASING.md)). The GitHub dry run and the rc.1 attestation rehearsal wait for Actions to run again
- [x] **User documentation and the 1.0 review packet** (v0.9): [INSTALL.md](INSTALL.md), [VERIFYING_RELEASES.md](VERIFYING_RELEASES.md), [MIGRATING.md](MIGRATING.md) and [CLI.md](CLI.md), generated from the pinned `--help` text with a drift test; [review/1.0-packet.md](review/1.0-packet.md) for the named human reviewers (every G-CRYPTO and G-SEC item with its review state, the threat-model changes since 0.4.0, every `hybrid-pq` and `quantum-resistant` classification, the allow-list semantics, the signing design, the unverified timeline entries, fuzz hours, the interop and known-answer-test matrices, known limitations and a sign-off template); a test that fails when the README, the documents or report output claim "quantum-safe", "compliant", "FIPS validated", "certified", "audited" or "production-ready"
- [x] **Policy as code over native JSON** (`aegisq policy check`): declarative TOML rules with scope and path globs, matches on asset, family, algorithm, status and usage, `after` deadlines and expiring waivers, as text, JSON, SARIF or Markdown, with the rule file's SHA-256 in every output and `--policy-sha256` to pin it. Private-key findings are always a violation and cannot be waived ([POLICY.md](POLICY.md))
- [x] **CBOM ingest**: every CBOM occurrence carries the finding's fingerprint (`aegisq:fingerprint`) and assessment (`aegisq:occurrenceIdentity`), so `aegisq diff` and `aegisq policy check` read AegisQ's CBOMs exactly like its JSON; other tools' CBOMs are read best effort (identity from `bom-ref`, algorithm and location) and labelled so. Input is detected by content, capped at 32 MiB, and key-material `value` fields are never read or echoed
- [x] **Example regulatory timeline packs** (`examples/policies/`): NIST IR 8547, CNSA 2.0 and the EU coordinated PQC roadmap as editable `policy check` rule files, never loaded by default. Every entry has a source link, a retrieved date and a quoted sentence; all are labelled UNREVIEWED until a person fills in `verified_by`, and `scripts/check_policy_packs.py --release` fails until then

## Later: components that *implement* cryptography

These depend on mature, validated providers, and each needs independent cryptographic review before release (see [SECURITY.md](../SECURITY.md)):

- **Gateway**: a hybrid-TLS terminating proxy in front of legacy services
- **Vault**: envelope re-encryption of stored data with ML-KEM (CMS KEMRecipientInfo, RFC 9936)
- **Chain**: signature-size and fee simulator for PQ transaction signatures; custody migration planning
- **Studio**: web UI over the CBOM and its diffs
- **After 1.0, privacy infrastructure**: AI gateway, data-in-use policy, AIBOM, vault and audit ledger, planned in [PLAN_2.0.md](PLAN_2.0.md). Nothing is reviewed; built so far, behind non-default experimental features:
  - [x] AI assets from dependency manifests and the CycloneDX AIBOM (`scan --ai`, `--aibom`; W1-01, `experimental-ai`, UNREVIEWED)
  - [x] AI credentials, endpoints and MCP configuration (`scan --ai`; W1-02, `experimental-ai`, UNREVIEWED)
  - [x] AI rules and the built-in `aegisq.ai-credential` rule in `policy check`, the inventory feed (`scan --inventory-feed`) and the AI corpus gate (W1-03, `experimental-ai`, UNREVIEWED; human spot-check of the AI labels pending)
  - [x] The unified data-policy document and `aegisq policy lint` (W1-04, `experimental-data-policy`, UNREVIEWED)
  - [x] Org to project inheritance with the outcome-based tightening check, `aegisq policy resolve` (W1-05, `experimental-data-policy`, UNREVIEWED)
  - [x] The decision engine and `aegisq policy test`: fixture replay, coverage and the decision-diff gate (W1-06, `experimental-data-policy`, UNREVIEWED)
  - [x] Explicit flow denies are final in `transform` mode unless the flow is `transformable` (W1-06b, `experimental-data-policy`, UNREVIEWED)
  - [x] AI SDK client call sites with their route (base URL) and the AI environment variables they read (`scan --ai`; W1-08, `experimental-ai`, UNREVIEWED)
  - [x] Per-user MCP client configurations, opt-in (`scan --ai --ai-user-configs`; W1-09, `experimental-ai`, UNREVIEWED; locations unconfirmed against client versions)
  - [x] `aegisq diff` for AI assets, `scan --ai --image`, and `aegisq:ignore` on AI assets in archive members (W1-08b, `experimental-ai`, UNREVIEWED)
  - [x] Approved gateway hosts reach `scan --ai` (`--ai-gateway-host`, `--data-policy` with `[discovery.ai] approved_hosts`) and the `provider` route (W1-08c, `experimental-ai`, UNREVIEWED)
  - [x] Held-out call-site labels for the AI corpus: seven application-style packages in Python, Go, JavaScript, TypeScript, Rust, Java and C#, agent-written and awaiting the owner's spot-check (W1-08d, `experimental-ai`, UNREVIEWED)
  - [x] Call-site rule fixes from the holdout report: `package.json` keywords, async-openai configuration values, constants holding environment variable names, and Gemini, Vertex AI, Ollama and Cohere clients (W1-08e, `experimental-ai`, UNREVIEWED)
  - [x] `scan --policy` renamed `scan --data-policy`, with no alias, so it is not confused with the crypto policy of `--config` (W1-08f, `experimental-ai`, UNREVIEWED)
  - [x] Category-coverage gaps closed, failing closed: implicit `uncategorised` category, all-of coverage of sources and detections, lint for narrow transforms (W1-19a, `experimental-data-policy`, UNREVIEWED)
  - [x] Only a flow that names `uncategorised` covers uncategorised content, with a lint warning for broad allowing flows (W1-19c, `experimental-data-policy`, UNREVIEWED)
  - [x] Only a waiver grant that names `uncategorised` reaches uncategorised content, with a lint warning for waivers without categories (W1-19d, `experimental-data-policy`, UNREVIEWED)
  - [x] Coverage per data part, so a detector hit cannot loosen a decision; a part without a source binding counts as an unmatched source (W1-19e, `experimental-data-policy`, UNREVIEWED)

## Explicit non-goals

- Inventing new cryptographic algorithms. Original research belongs in a separate repository and needs peer review.
- Custody of real assets by unaudited code.
- Quantum key distribution hardware integration.
