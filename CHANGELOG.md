# Changelog

All notable changes to AegisQ are recorded here. The format follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Before 1.0, a minor version may change the CLI and the output formats; [docs/PLAN_1.0.md](docs/PLAN_1.0.md) describes the stability contract that 1.0 will promise.

No version has been tagged yet. The entries below name the commits each version corresponds to.

## [Unreleased]

Development towards 0.5.0. The workspace version is `0.5.0-dev`.

### Added

- JSON Schemas (draft 2020-12) of the native formats, generated from the Rust types with schemars: `schemas/aegisq-report.v1.schema.json` (`scan` and `probe` JSON), `schemas/aegisq-diff.v1.schema.json` and `schemas/aegisq-bench.v1.schema.json` (`bench kat` and `bench sizes` JSON). Drift tests regenerate them and fail when a field is renamed, removed or retyped without the schema changing (`AEGISQ_UPDATE_SCHEMAS=1` regenerates them). They pin `tool`, `schema_version` "1" and the bench `format`, and allow unknown properties, so adding a field stays compatible. `scripts/validate_report.py` validates AegisQ JSON against them offline; CI and `scripts/verify.sh` validate the simulated bank's report, a diff, both bench reports and the v0.4.0 report.
- `crates/aegisq-cli/tests/cli_contract.rs`: pins every subcommand's flags, defaults and possible values as `--help` prints them, and exit codes 0, 1 and 2 for representative cases, including a known-answer-test negative control (an altered expected value exits 1).
- `tests/compat/v0.4.0/`: the simulated bank's JSON report and CBOM as AegisQ 0.4.0 wrote them. A test diffs the report against the current output (exit 0, no change) and checks the current CBOM keeps its components and `aegisq:*` property names.
- `aegisq policy check --policy RULES.toml REPORT.json`: policy as code over the native JSON report ([docs/POLICY.md](docs/POLICY.md)). Rules are declarative TOML (`schema_version = 1`; no includes, fetched URLs, file reads or expressions; unknown keys rejected; 1 MiB cap) with an id, description, scope and path globs, matches on asset, family, algorithm, status and usage, an `after` deadline, a severity and an optional source link; waive rules exempt findings, optionally `until` a date. `--as-of` sets the evaluation date, `--fail-on` the gate (exit 1), and `--policy-sha256` refuses a rule file with another SHA-256 before anything is evaluated (exit 2). Output as text, JSON (`schema_version` "1", `schemas/aegisq-policy-check.v1.schema.json`), SARIF or Markdown, each naming the rule file's SHA-256. Private-key findings are always a violation of the built-in `aegisq.private-key` rule; a rule that tries to waive them is rejected at load (exit 2). The rule file format is published as `schemas/aegisq-policy-rules.v1.schema.json`, and `crates/aegisq-policy/src/rules.rs` is a new G-SEC gated path (threat-model row T26).
- CBOM input to `aegisq diff` and `aegisq policy check`. Either accepts a CycloneDX 1.6 CBOM wherever it accepts a JSON report, told apart by content (`aegisq_report::cbom_in`). AegisQ's own CBOMs read back as the same findings and fingerprints as the JSON of the same scan, so a diff between the two shows no change and a policy check gives the same violations. Other tools' CBOMs, and AegisQ's from before 0.5, are read best effort: identity from `bom-ref`, algorithm and location, AegisQ's classification, default assumptions, usage unknown; the diff JSON then carries `"best_effort": true` and a warning, and `policy check` notes it on stderr. CBOM input is capped at 32 MiB (exit 2 above it), parsed into typed structures that never read key-material `value`, `id`, `securedBy` or `additionalContext`, with kept strings capped and stripped of control characters (threat-model row T27; `cbom_in.rs` is a new G-SEC gated path). `examples/cbom/` holds a CBOM as another tool might write it.
- Experimental, UNREVIEWED, off by default (`--features experimental-signing`, outside the stability contract): tamper-evident reports. `aegisq attest REPORT` writes an in-toto Statement v1 naming the SHA-256 of the report's exact bytes and a predicate (tool and report versions, `schema_version`, the SHA-256 of `--policy`, the declared `--reproducible`), or with `--format dsse` an unsigned DSSE envelope, or with `--format predicate` the predicate alone for `cosign attest-blob`. `aegisq verify REPORT --allowed-signers FILE [--sig FILE] [--statement FILE]` verifies an SSHSIG signature made outside AegisQ (`ssh-keygen -Y sign -n aegisq-report`; Ed25519 or ECDSA P-256) with the RustCrypto `ssh-key` crate, over the report or over a statement that names it; exit 0 verified, 1 not, 2 usage error. `aegisq diff --require-signed --allowed-signers FILE` refuses (exit 2) an input without a valid signature at `<input>.sig`. AegisQ never signs or holds a key and refuses private-key input. Every output is labelled UNREVIEWED; `attest.rs` and `cmd/attest.rs` are new G-CRYPTO gated paths (threat-model row T28; design in `docs/design/signing.md`). CI and `scripts/verify.sh` run clippy, the tests and the no-C-dependencies check with the feature.
- Fuzzing: `fuzz/`, a cargo-fuzz project outside the workspace with 14 targets over the parsers of untrusted input (PEM, DER and OpenSSH keys; nginx, httpd, `openssl.cnf` and `sshd_config`; dependency manifests; `aegisq:ignore`; an SSH server's banner and KEXINIT; the allow-list; ACVP vector files; JSON reports; CBOMs; policy rule files; `aegisq.toml`). Each calls a `#[doc(hidden)] pub fn fuzz_*` in the owning crate that also checks the parser's invariants (no private-key body or key-material `value` in any output, evidence redacted, private keys never suppressed or waived, allow-list entries exact, no known-answer pass without a provider). `crates/aegisq-cli/tests/fuzz_corpus.rs` replays the committed corpora (seeded from `examples/`, plus crash regressions) on stable in every test run; `.github/workflows/fuzz.yml` fuzzes every target for 10 minutes nightly and the targets a push touches for 30 seconds, and uploads crash inputs and a run-hours ledger.
- CBOM: every component with evidence carries, per occurrence and in occurrence order, an `aegisq:fingerprint` property (the finding's fingerprint) and an `aegisq:occurrenceIdentity` property (compact JSON with the fingerprint, usage, priority, score, status, scope, primary algorithm and suppression reason).

### Changed

- CBOM: a library named by several manifests is one `library` component with one occurrence per manifest entry; before, only the first occurrence was kept. The diff JSON gains an optional `best_effort` field (schema updated).
- The `bench kat` and `bench sizes` JSON is written from typed documents (`KatDocument`, `SizesDocument`) instead of ad hoc JSON values, so the schema can be derived from them. The output bytes are unchanged.

### Fixed

- `aegisq probe` (SSH): a KEXINIT name-list holding any byte outside printable US-ASCII (RFC 4251), such as a newline, is now refused as malformed. Before, a hostile server could put a newline in an algorithm name and so add a line to the text the probe re-parses into findings.
- `aegisq probe`: an allow-list entry with an IPv6 address written in upper-case hex (such as `2001:DB8::A`) could not be selected by name, because requests are compared in lower case; the address is now stored in lower case, like host names. Found with the `allow_list` fuzz target's invariant. The set of allowed addresses is unchanged.

## [0.4.0] - 2026-12-07

Bench and the release foundations: SLH-DSA, OpenSSL 3.5 and out-of-process known-answer-test providers, OpenSSL 3.5 in the hybrid TLS interop matrix, size and handshake-byte measurements, the output contract (`schema_version`, reproducible output), supply-chain CI and review gates. Not tagged by the agents; see the commit that sets version 0.4.0.

### Added

- `aegisq bench kat`: NIST ACVP known-answer tests for ML-KEM (FIPS 203) and ML-DSA (FIPS 204) against aws-lc-rs and RustCrypto `ml-kem`/`ml-dsa`, with an embedded, provenance-pinned subset of the vectors, negative controls, and skipped (never passed) results for operations a provider cannot run. Hybrid TLS 1.3 interoperability tests between rustls (aws-lc-rs) and Go 1.24 `crypto/tls`, and `aegisq probe` against the Go server (dbee337).
- `schema_version: "1"` in the native JSON report, the `aegisq diff` JSON and the `aegisq bench kat` JSON. Adding a field keeps the number; renaming or removing one raises it.
- `aegisq scan --reproducible`, and support for `SOURCE_DATE_EPOCH`: the report time and the clock that measures certificate lifetimes are fixed (to `SOURCE_DATE_EPOCH`, or to 1970-01-01T00:00:00Z when it is unset), and the CBOM serial number becomes a name-based UUIDv8 derived from the SHA-256 of the CBOM's content. Two runs over the same input give byte-identical JSON, SARIF and CBOM. Setting `SOURCE_DATE_EPOCH` alone has the same effect; a malformed value is a usage error (exit 2).
- `aegisq diff --reproducible`, accepted for symmetry: diff output was already deterministic.
- Golden JSON, SARIF and CBOM files for `examples/simulated-bank` and `examples/syntax-cases`, and a pre-0.4 report fixture that `aegisq diff` must keep reading.
- This changelog.
- `aegisq bench kat`: SLH-DSA (FIPS 205) known-answer tests (key generation, deterministic and hedged signing, verification; external and internal interfaces) for all 12 parameter sets, with RustCrypto `slh-dsa` 0.2.0 as the provider. HashSLH-DSA (pre-hash) cases are skipped because `slh-dsa` does not implement it, and aws-lc-rs rows are skipped as not exposed by aws-lc-rs 1.19. The embedded subset gains 90 SLH-DSA cases (every 'f' parameter set, and one 's' case per hash family), `scripts/acvp_vectors.py` and `MANIFEST.json` pin the SLH-DSA keyGen, sigGen and sigVer sets by ACVP-Server commit and SHA-256, and the negative controls cover SLH-DSA. The dev profile optimises `aegisq-bench`, `slh-dsa` and the hash crates it runs, so `cargo test` stays fast.
- CI hardening: CycloneDX schemas vendored in `schemas/cyclonedx/` and pinned by SHA-256 (CBOM validation never downloads), a cargo-deny policy (`deny.toml`), an MSRV 1.90 check, Dependabot, and `scripts/verify.sh`, which runs the CI gates locally.
- Hybrid TLS 1.3 interoperability tests between rustls (aws-lc-rs) and OpenSSL 3.5 `s_server`/`s_client` for X25519MLKEM768 and SecP256r1MLKEM768 in both directions, with classical X25519 and P-256 controls, mismatched-group and certificate negative controls, and `aegisq probe` against `s_server -groups SecP256r1MLKEM768`. `scripts/build_openssl.sh` builds the OpenSSL 3.5 release pinned by version and SHA-256 in `tools/interop/PINS.toml` and refuses a tarball whose hash does not match; the CI `interop-openssl35` job caches the build and requires the tests to run.
- `aegisq bench kat --provider-cmd <program>` (with `--provider-arg` and `--provider-timeout`): known-answer tests against an out-of-process provider over a JSON-lines protocol on its stdin and stdout (`docs/PROVIDER_PROTOCOL.md`), with a per-request timeout, a 1 MiB response-line limit and strict parsing; a crash, hang or malformed answer is a failure, never a pass, and the run exits 1. `tools/providers/go-mlkem` answers with Go 1.24 `crypto/mlkem`: ML-KEM-768/1024 key generation, compared on the encapsulation key only and reported as "keyGen (ek only)", and the encapsulation-key check; encapsulation (no deterministic API), decapsulation and the decapsulation-key check (expanded keys cannot be imported), ML-KEM-512, ML-DSA and SLH-DSA are skipped with reasons. The bench `Provider` trait gains `ml_kem_keygen_ek`, skip reasons that need not be static, and a `Failed` answer that is always a failure.
- OpenSSL 3.5 as a known-answer-test provider: `tools/providers/openssl35` is a C harness that answers the provider protocol with OpenSSL 3.5's EVP API only (`build.sh` builds it against the pinned OpenSSL 3.5 with `-Wall -Wextra -Werror`, or with `--sanitize` under ASan/UBSan). It runs ML-KEM key generation, encapsulation, decapsulation and both key checks; ML-DSA key generation, signing and verification (external, internal, external-μ; deterministic and hedged); and SLH-DSA key generation, signing and verification (external and internal) for all 12 parameter sets. HashML-DSA and HashSLH-DSA are skipped because OpenSSL 3.5 does not implement them. On the full ACVP sets it passes 1512 cases and fails none. The CI `interop-openssl35` job builds it both ways, runs its tests (embedded sets, a negative control, malformed requests) and the full sets through it.
- Governance: review gates G0, G-SEC and G-CRYPTO (`docs/REVIEW_GATES.md`), the review state of every component that uses cryptography (`docs/REVIEW_STATUS.md`; none has had independent human review), `CONTRIBUTING.md` with the owner-only files, and an empty human review ledger (`docs/reviews/LEDGER.toml`) that only the owner fills. A classification snapshot test pins every algorithm's family, primitive and status and fails on drift, and `scripts/check_review_gates.py` compares the gated paths with the ledger (a warning in CI; `--release` makes it fatal).
- `aegisq bench sizes`: the published public-key, secret-key, ciphertext, shared-secret and signature sizes of every ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) parameter set (`aegisq_core::sizes`, constants only), cross-checked against the output lengths of aws-lc-rs and RustCrypto, and the ClientHello, ServerHello and whole-handshake bytes of a rustls TLS 1.3 handshake over in-memory pipes for X25519, P-256, X25519MLKEM768, SecP256r1MLKEM768, MLKEM768 and MLKEM1024. Text or JSON (`"format": "aegisq-bench-sizes/1"`, `schema_version` "1"), labelled as capacity-planning data, not a security property, and the same on every run. Exits 1 when a provider's output length differs from the published size or a handshake fails. The command is no longer a hidden placeholder.

### Changed

- The workspace version is 0.4.0. Every commit before the 0.4 work reported `0.1.0`.
- Output files are created with mode 0600 on Unix, and AegisQ refuses (exit 2) to write through a symbolic link at an output path. An existing regular file keeps its permissions. This applies to every file `scan`, `probe`, `diff` and `bench kat` write.
- Findings that tie on priority, score and location are ordered by asset name and fingerprint, CBOM components by `bom-ref`, CBOM dependencies by `ref`, and diff entries that tie by asset and fingerprint, so output never depends on discovery order.
- `aegisq diff` refuses a report whose `schema_version` is not `"1"`, instead of misreading fields that may have changed. Reports without `schema_version` (from before 0.4) are still read.
- Every crate root is `#![forbid(unsafe_code)]`, and every crate is `publish = false`.
- CI is split into lint, test, pure-rust, msrv, deny, cbom and acvp-full jobs; every cargo call passes `--locked`, and every third-party action is pinned by full commit SHA.
- Internal restructuring with no change in behaviour or output: the CLI is split into one module per subcommand (`crates/aegisq-cli/src/cmd/`), and the known-answer-test runner into one module per algorithm (`crates/aegisq-bench/src/kat/`). The bench `Provider` trait gains SLH-DSA (FIPS 205) operations, which default to unsupported with a reason; aws-lc-rs reports them as not exposed by aws-lc-rs 1.19. `slh-dsa` 0.2 is added to `aegisq-bench` for the SLH-DSA known-answer tests, and CI has an `interop-openssl35` job.

## 0.2 and 0.3 (developed together, never released separately)

The roadmap's v0.2 (discovery depth) and v0.3 (migration evidence) were built interleaved, in commits e7ae664 to fcb3cdc, while the crate version still said `0.1.0`. Neither was released or tagged on its own, so they are recorded here as one entry rather than split after the fact.

### Added

- `aegisq diff`: compares two JSON reports and reports resolved, new, worsened, improved, suppressed and unsuppressed findings as text, JSON or Markdown; `--fail-on-new` gates pull requests on regressions only, and the diff warns when policies or tool versions differ (e7ae664).
- Stable finding fingerprints from path, detector, asset, algorithm and usage, not line number; SARIF results carry them as `partialFingerprints` (e7ae664).
- `aegisq:ignore <reason>` suppressions. Suppressed findings stay in JSON and CBOM output, are listed in Markdown and marked as `inSource` suppressions in SARIF, and never count as resolved; private keys cannot be suppressed; `--no-suppressions` audits them (e7ae664).
- Detection of liboqs-python KEM and signature usage (e7ae664).
- Syntax-aware source analysis for Python, Java and Go with tree-sitter: multi-line calls, conservative intra-file constant propagation, and no matches inside strings or comments, with a 2 MiB size limit, a 750 ms budget per file and a fallback to line rules. `--no-syntax`, or a `--no-default-features` build, runs no C parser (39472bd, 8d52947).
- `aegisq probe`: allow-listed live probing of TLS 1.3 groups (including X25519MLKEM768 and SecP256r1MLKEM768), TLS 1.2 acceptance and SSH KEXINIT offers. Only exact allow-listed host, port and protocol entries are contacted (5321c73).

### Changed

- Minimum supported Rust version raised to 1.90 (tree-sitter 0.27) (39472bd).
- Licensed under MIT OR Apache-2.0 (eb99358).

### Fixed

- CI checkout for the SHA-256 object-format repository, and the CBOM validator's Python dependencies installed in a virtual environment (eb99358).
- `aegisq probe` no longer reports a silent downgrade when a server lacks X25519MLKEM768 but accepts SecP256r1MLKEM768, or when the PQ-capable client's handshake fails; TLS 1.2-only servers no longer get an empty group list (fcb3cdc).

## [0.1.0] - 2026-12-07

Commit f99b851, the first version.

### Added

- `aegisq scan`: a read-only scanner for cryptography in source code (10 languages), TLS and SSH configuration, certificates and public keys, private-key headers (never their bodies) and dependency manifests.
- An algorithm taxonomy covering names, JCA strings, cipher suites, TLS groups, SSH names, JOSE identifiers and PKIX OIDs.
- A Mosca risk model with an explicit, illustrative CRQC arrival curve and per-scope policy in `aegisq.toml`.
- Output as a CycloneDX 1.6 CBOM, SARIF 2.1.0, Markdown, JSON and text, and the `--fail-on` CI gate.
- `aegisq classify` and `aegisq mosca`.
- The simulated-bank example with end-to-end tests, a CBOM schema validation script, CI, and the architecture, threat model, security assumptions and roadmap documents.
