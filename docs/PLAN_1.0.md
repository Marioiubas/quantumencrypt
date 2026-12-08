# Plan to 1.0

Produced by a planning panel of agents (product, architecture, security and release lenses, an adversarial critic and a synthesiser) on 2026-12-07, and maintained by the lead agent as work lands. It is a plan, not a commitment: decisions marked for the owner have defaults that apply until the owner says otherwise.

## What 1.0 is

AegisQ 1.0 is a stable, read-only post-quantum migration assessment toolkit for banks and fintechs. It does not implement cryptography. It covers:
- Discovery (`aegisq scan`): source with AST for Python, Java, Go, TS/JS, C# and Rust; configuration, certificates and keys detected by header only; dependencies; JAR/WAR, ELF/PE and local OCI/`docker save` archives; Terraform `.tf` and cloud CLI KMS exports (key specs only).
- Allow-listed Probe: TLS 1.3/1.2 hybrid groups that rustls/aws-lc-rs ship, TLS 1.0/1.1 detection, STARTTLS for SMTP/LDAP/PostgreSQL, SOCKS5, and SSH KEXINIT.
- Migration evidence: `diff` (native and CBOM input), declarative policy as code with editable example timeline packs, and an in-toto/DSSE statement over the exact report bytes. Signing is always done outside AegisQ, and signature verification stays behind `experimental-signing` until a human reviews it.
- Bench: NIST ACVP known-answer tests for ML-KEM, ML-DSA and SLH-DSA across aws-lc-rs, RustCrypto, Go `crypto/mlkem` and OpenSSL 3.5 (out-of-process); interop between rustls, Go 1.24 and OpenSSL 3.5 for X25519MLKEM768 and SecP256r1MLKEM768; deterministic size and handshake-byte measurements.

1.0 promises:
- Semver stability of the CLI, exit codes, report, CBOM and SARIF formats, fingerprints and config files.
- Untrusted-input paths that are bounded, fuzzed and listed in the threat model.
- Signed release artefacts with build provenance.
- Wording that never claims "quantum-safe", "compliant", "validated" or "audited".

1.0 ships no Gateway, Vault, Chain or Studio code. The agents' end state is `1.0.0-rc.N`: every automated gate is green, a draft release exists, and a review packet is ready. Version 1.0.0 exists only after a named human reviewer signs `docs/review/1.0-signoff.md` and the owner creates the tag.

## Stability contract

- CLI: subcommands and flags of scan, probe, bench (kat, sizes), diff, policy check, classify, mosca, attest and verify. `attest` and `verify` stay outside the contract while experimental-signing is off by default. Removing or renaming a flag needs a deprecation warning for at least one minor release, and only happens in a major release.
- Exit codes: 0 means OK, 1 means a gate tripped (--fail-on, --fail-on-new, policy violation, KAT failure, verify failure), 2 means a usage, config or allow-list error (including a refused probe target or an unsigned input under --require-signed).
- Native JSON report, diff JSON and bench JSON carry `schema_version` (major only, "1" at 1.0), and their JSON Schemas are published in schemas/. Adding a field is a minor change; renaming or removing one is a major change.
- CBOM: CycloneDX 1.6 validity against the vendored, SHA-256-pinned schemas, plus the `aegisq:*` property names, including the per-occurrence `aegisq:fingerprint`.
- SARIF: rule IDs and partialFingerprints.
- Fingerprint algorithm fp1. `aegisq diff` must accept reports from every earlier release; compat fixtures from tests/compat/v0.4.0 onward are checked by test.
- Config file formats: aegisq.toml, the probe allow-list (protocol values, proxy, address pin, single-address semantics) and the policy rule file (with its own schema_version). Fixtures from the v0.4 era and later must keep loading.
- Determinism: `--reproducible` / SOURCE_DATE_EPOCH produces byte-identical JSON, SARIF and CBOM for the same input.
- Invariants that are never relaxed within 1.x: private key bodies are never decoded or emitted; `scan` makes no network access; `probe` contacts only allow-listed endpoints, one address per entry; private-key findings cannot be suppressed or waived by policy.
- Not part of the contract: library crate APIs (all crates stay publish = false until the owner decides on crates.io), timing output from bench, wording of human-readable text and Markdown, and anything behind an experimental-* feature.

## Development workflow

- Threat-model row numbers named in workstream descriptions below are indicative. v0.4 used T20 to T25 and T29; each new row takes the next free number when it is integrated (T26 next), and the description of what it covers is what binds.
- Roles. The lead integrates, verifies, commits and pushes to claude/serene-gauss-gga9t0. At most 2 build agents run at once, each in its own git worktree (`git worktree add ../aq-<id> claude/serene-gauss-gga9t0`). No pull requests.
- Wave scaffold. At the start of each milestone wave, the lead alone lands a scaffold commit with all new dependencies and workspace members, the clap enum variants, module stubs and dispatch hooks, so Cargo.lock is final before worktrees are created. Build agents may not add dependencies; if one is missing they stop and report it.
- Pairing. Within a milestone, run workstreams in the listed order and pair only those whose `owns` sets are disjoint. Pairs per milestone:
  - v0.4: 04-01+04-02, then 04-03 alone (the lead does 04-04), 04-05+04-06, 04-07+04-08, then 04-09.
  - v0.5: 05-01, then 05-02, then 05-03+05-04, then 05-05+05-06.
  - v0.6: 06-01+06-02, then 06-03+06-05, then 06-04.
  - v0.7: 07-01+07-02, then 07-03+07-04, then 07-05.
  - v0.8: 08-01 alone, then 08-02+08-03, then 08-04+08-05.
  - v0.9: 09-01+09-02, then 09-03, then 09-04.
- Lead-only files: README.md, docs/ROADMAP.md, docs/ARCHITECTURE.md, docs/THREAT_MODEL.md, docs/SECURITY_ASSUMPTIONS.md, SECURITY.md, .github/workflows/ci.yml, root Cargo.toml and Cargo.lock. Build agents put proposed edits to these in their handback as a patch, and the lead applies them in the same commit as the feature.
- Shared edits listed in a workstream (mod lines, clap wiring, fuzz/Cargo.toml [[bin]] entries, algorithm.rs) are kept minimal. The lead resolves conflicts at integration. Only one workstream per wave may edit crates/aegisq-core/src/algorithm.rs.
- Tests first. Every workstream starts with a failing test that encodes its acceptance criterion:
  - detection rules need a positive case, a negative case (string or comment) and a fixture;
  - KAT and interop work needs a negative control;
  - parsers of untrusted input need a bounded design, a fuzz target and a threat-model row before merge;
  - bug fixes start with a reproducing test.
- Handback gate. Every build agent runs scripts/verify.sh, once 04-02 has landed, before handing back: fmt, clippy -D warnings with default and no-default-features, `cargo test --locked` with AEGISQ_REQUIRE_INTEROP=1, the pure-Rust cargo tree guard, `cargo +1.90 check`, cargo deny, and CBOM and schema validation. It rebases onto the branch tip first. The handback lists files changed, the proposed patches for lead-only files, the CHANGELOG line, and any acceptance item it could not verify.
- Integration. The lead re-runs scripts/verify.sh (with --full for bench and probe work), lands one logical commit per workstream with its CHANGELOG [Unreleased] line, pushes after each integration (never batched), and watches CI with `gh run watch`.
  - If CI goes red, fix forward within one commit or revert at once. Never stack work on a red branch.
  - Never relax -D warnings, add #[ignore], or remove AEGISQ_REQUIRE_* to get green.
- Commit messages say what changed and why, and end with the session's required attribution lines.
- Versioning. Each milestone closes with a commit that sets [workspace.package] version = X.Y.0 and finalises the CHANGELOG, then a commit that bumps to X.(Y+1).0-dev.
  - The lead records 'ready to tag vX.Y.0 at <sha>' in its report.
  - Tags are created by the owner, or by the lead only for pre-1.0 tags the owner has delegated in writing.
  - Work continues on the next milestone without waiting for the tag.
- Review gates. Items marked human_review_gate stay behind non-default experimental-* features or in examples/, and their output is labelled UNREVIEWED.
  - Any change to the classification snapshot that touches hybrid-pq or quantum-resistant needs a REVIEW-NEEDED commit line and an entry in docs/REVIEW_STATUS.md.
  - Second-agent review of changes to material.rs, allow.rs, classification or signing is pre-integration QA only.
- Hard stops. Stop and escalate to the owner, without proceeding, on:
  - any code that implements or composes cryptography beyond calling a maintained provider's API;
  - anything that could read or emit private key material;
  - widening the probe allow-list semantics;
  - creating any tag without delegation;
  - publishing a release or crate;
  - editing owner-only files.
- Heavy toolchains (the OpenSSL 3.5 build, fuzzing, the corpus, perf) live in separate cached CI jobs with AEGISQ_REQUIRE_<X>=1, so a missing dependency fails rather than skips. A matrix item is not done until its job is green on the branch.
- A threat-model row ships in the same commit as the feature it covers. The lead removes out-of-scope lines that become false in the same commit.

## v0.4

Finish Bench (SLH-DSA, OpenSSL 3.5 interop and KAT provider, external-provider protocol, sizes) and lay the release and contract foundations every later milestone depends on: correct version, schema_version, reproducible output, offline CBOM validation, supply-chain CI and governance docs.

### 04-01-contract: Version, schema_version, CHANGELOG and reproducible output

Changes:
- Set `[workspace.package] version = "0.4.0-dev"`.
- Add `schema_version: "1"` to `Report` (crates/aegisq-report/src/lib.rs), to the diff JSON, and to `bench kat --format json`. Keep `diff::Snapshot` lenient: a missing schema_version means a pre-0.4 report.
- Add `--reproducible` and honour SOURCE_DATE_EPOCH:
  - `generated` is fixed to the epoch;
  - the CBOM serialNumber becomes a UUIDv5/v8 derived from the SHA-256 of the content instead of v4;
  - all collections are sorted stably.
- Change `write_out` to create files with mode 0600 on Unix (OpenOptions plus mode) and to refuse to follow symlinks at the output path.
- Backfill CHANGELOG.md in Keep a Changelog format:
  - 0.1.0 = f99b851;
  - 0.2/0.3 developed interleaved (e7ae664..fcb3cdc), stated honestly;
  - [Unreleased] for the current work.
- Add a test-side normaliser and golden files under crates/aegisq-cli/tests/golden/ for examples/simulated-bank and examples/syntax-cases (JSON, SARIF, CBOM).

Owns: `crates/aegisq-report/src/lib.rs`, `crates/aegisq-report/src/cbom.rs`, `crates/aegisq-report/src/diff.rs`, `crates/aegisq-cli/tests/reproducible.rs`, `crates/aegisq-cli/tests/golden/`, `CHANGELOG.md`  
Shared edits: Cargo.toml: workspace version -> 0.4.0-dev; add uuid feature v5 (lead lands in the wave scaffold).; crates/aegisq-cli/src/main.rs: --reproducible flag on scan/diff and write_out change (before the 04-04 split; 04-04 depends on this).  
Depends on: nothing

Acceptance:
- Two runs of `aegisq scan examples/simulated-bank --reproducible --format json/--sarif/--cbom` are byte-identical (test).
- Report JSON contains schema_version "1" and version "0.4.0-dev"; diff of a fixture report without schema_version still works (test).
- Output files are created 0600 on Unix (test reads metadata).
- CBOM still validates with scripts/validate_cbom.py.
- fmt, clippy -D warnings, workspace tests and the pure-Rust no-default-features job pass.

### 04-02-ci-hardening: Offline CBOM schemas, supply-chain CI, MSRV, forbid(unsafe_code), verify.sh

CBOM validation and supply-chain checks:
- Vendor the CycloneDX bom-1.6, spdx and jsf-0.82 schemas into schemas/cyclonedx/ with a SHA256SUMS file. Change scripts/validate_cbom.py to take `--schema-dir` (the default) and never fetch from `master`.
- Add deny.toml:
  - licenses: MIT, Apache-2.0, BSD-2/3, ISC, Unicode-3.0, OpenSSL, plus anything else with a written reason;
  - advisories: deny;
  - sources: crates.io only;
  - bans: RustCrypto ml-kem/ml-dsa/slh-dsa may only appear with wrappers = ["aegisq-bench"].

Scripts and code:
- Add scripts/verify.sh, which mirrors CI exactly: fmt, gofmt/go vet, clippy default and no-default-features, `cargo test --locked` with AEGISQ_REQUIRE_INTEROP=1, the pure-Rust cargo tree guard, `cargo +1.90 check`, cargo deny, and CBOM validation. `--full` adds the OpenSSL 3.5 jobs and the full ACVP sets.
- Add `#![forbid(unsafe_code)]` to every crate root.
- Add .github/dependabot.yml for cargo, gomod and github-actions.
- Add a composite action .github/actions/checkout-sha256/action.yml that wraps the existing SHA-256 checkout.

Proposed ci.yml, handed back as a patch for the lead to apply:
- Split into jobs: lint, test, pure-rust, msrv (1.90, default and no-default-features), deny, cbom, acvp-full.
- Pass --locked to every cargo call.
- Pin every third-party action by commit SHA.

Owns: `schemas/cyclonedx/`, `scripts/validate_cbom.py`, `deny.toml`, `scripts/verify.sh`, `.github/dependabot.yml`, `.github/actions/checkout-sha256/action.yml`  
Shared edits: .github/workflows/ci.yml: job split, --locked, SHA pins, msrv and deny jobs (the lead applies the handed-back patch).; One-line #![forbid(unsafe_code)] in each crate's lib.rs/main.rs (trivial; the lead resolves any conflict with 04-01).  
Depends on: nothing

Acceptance:
- validate_cbom.py runs with network disabled and fails if a vendored schema's SHA-256 does not match.
- `cargo deny check` passes locally; a test crate added to the bans list is rejected (manual check recorded in handback).
- `cargo +1.90 check --workspace --all-targets --locked` passes with and without default features.
- Every crate root has #![forbid(unsafe_code)] and the workspace builds.
- CI green on the branch with the split jobs after the lead applies the ci.yml patch; all actions pinned by 40/64-hex SHA.

### 04-03-governance: Review gates, review status, owner-only files and classification snapshot

Documents:
- docs/REVIEW_GATES.md defines three gates:
  - G0: no security claim;
  - G-SEC: new untrusted-input parser, network behaviour, FFI or C code. Needs a fuzz target, a threat-model row and a human security reviewer before release;
  - G-CRYPTO: signs, encrypts, verifies signatures, or changes what AegisQ calls safe. Needs independent human cryptographic review; until then the feature is off by default and its output is labelled UNREVIEWED.
- docs/REVIEW_STATUS.md lists every component that uses cryptography and its review state. Today nothing has had human review.
- CONTRIBUTING.md lists owner-only files that agents must never edit: docs/reviews/LEDGER.toml entries, .github/allowed_signers, the release environment configuration, docs/review/*-signoff.md and verified_by fields. It also says that review by a second agent is pre-integration QA and never a review gate.

Classification snapshot:
- Add a test in crates/aegisq-core/tests/classification_snapshot.rs that renders the full (canonical name -> family, status, usage) table from algorithm.rs into tests/snapshots/classification.txt and fails on drift.
- Any change that moves an algorithm into hybrid-pq or quantum-resistant must update the snapshot explicitly, and the commit must carry a REVIEW-NEEDED line.

Advisory check:
- Add scripts/check_review_gates.py. It hashes the snapshot file, not algorithm.rs, plus the gated paths, and compares them with docs/reviews/LEDGER.toml.
- It only warns in CI. It is a signal; the real enforcement is the owner's repository rules.

Owns: `docs/REVIEW_GATES.md`, `docs/REVIEW_STATUS.md`, `CONTRIBUTING.md`, `crates/aegisq-core/tests/classification_snapshot.rs`, `crates/aegisq-core/tests/snapshots/classification.txt`, `scripts/check_review_gates.py`, `docs/reviews/LEDGER.toml`  
Shared edits: .github/workflows/ci.yml: advisory check_review_gates.py step (lead).; README.md: link REVIEW_STATUS.md (lead).  
Depends on: 04-02-ci-hardening

Acceptance:
- The snapshot test fails when a status in algorithm.rs is changed (shown by a temporary local edit, recorded in the handback).
- check_review_gates.py exits 0 with a warning on a mismatch in normal mode, and exits 1 with --release.
- REVIEW_STATUS.md lists aws-lc-rs, rustls, RustCrypto ml-kem/ml-dsa/slh-dsa, the future external providers and experimental-signing, each with state 'no independent human review'.
- LEDGER.toml is created empty, with a header comment saying that only the owner adds entries.

### 04-04-refactor: Refactor for parallel work: split the CLI into cmd/, split kat/, scaffold the provider trait (lead)

The lead does this alone, with no behaviour change.
- Split crates/aegisq-cli/src/main.rs into src/cmd/{scan,probe,bench,diff,classify,mosca}.rs. main.rs keeps only the clap enum and dispatch.
- Split crates/aegisq-bench/src/kat.rs into kat/{mod,mlkem,mldsa}.rs.
- Add `SlhParam` and `slh_dsa_keygen/sign/verify` to the Provider trait, defaulting to Unsupported with a reason. aws-lc-rs 1.19 has no SLH-DSA, so that provider reports 'not exposed by aws-lc-rs 1.19'.
- Pre-add the clap variants and `todo!()`-free stubs for v0.4: `bench kat --provider-cmd`, `bench sizes`.
- Add the slh-dsa 0.2 dependency to aegisq-bench.
- Pre-add the OpenSSL CI job skeleton, guarded by AEGISQ_REQUIRE_OPENSSL35.

Owns: `crates/aegisq-cli/src/main.rs`, `crates/aegisq-cli/src/cmd/`, `crates/aegisq-bench/src/kat/`, `crates/aegisq-bench/src/provider.rs`, `crates/aegisq-bench/src/providers/mod.rs`  
Shared edits: Cargo.toml / crates/aegisq-bench/Cargo.toml: slh-dsa = "0.2" (default-features as needed for alloc).; .github/workflows/ci.yml: empty interop-openssl35 job skeleton.  
Depends on: 04-01-contract, 04-02-ci-hardening

Acceptance:
- Every existing test passes unchanged.
- The normalised (--reproducible) JSON, SARIF and CBOM for simulated-bank and syntax-cases match the 04-01 golden files byte for byte.
- `aegisq bench kat` output is identical before and after, apart from the new skipped SLH-DSA rows.
- Cargo.lock is final for the wave (slh-dsa resolved, MSRV 1.87 <= 1.90).

### 04-05-slhdsa-kat: SLH-DSA (FIPS 205) known-answer tests

Provider and vectors:
- Implement kat/slhdsa.rs for keyGen, sigGen (deterministic and, where ACVP supplies the additional randomness, hedged) and sigVer, across the 12 parameter sets.
- The RustCrypto slh-dsa 0.2 provider goes in providers/rustcrypto.rs (SLH section only).
- Extend scripts/acvp_vectors.py and vectors/MANIFEST.json to pin the SLH-DSA keyGen, sigGen and sigVer files by ACVP-Server commit and SHA-256.

Embedded subset (keeps `cargo test` fast):
- All 'f' variants trimmed.
- One 's' case per hash family (SHA2 and SHAKE).

The full set runs only in the acvp-full job, in release mode with a timeout, and its duration is recorded.

Also:
- Extend tests/negative_controls.rs to SLH-DSA. This is the only allowed edit to an existing test file.
- Report external-mu and pre-hash (HashSLH-DSA) cases as skipped with a reason if the provider lacks the API.

Owns: `crates/aegisq-bench/src/kat/slhdsa.rs`, `crates/aegisq-bench/src/providers/rustcrypto.rs`, `crates/aegisq-bench/vectors/SLH-DSA-*.json`, `crates/aegisq-bench/vectors/MANIFEST.json`, `scripts/acvp_vectors.py`, `crates/aegisq-bench/tests/negative_controls.rs`  
Shared edits: .github/workflows/ci.yml: acvp-full job timeout and SLH-DSA fetch (lead).; README.md provider table and ROADMAP checkbox (lead).  
Depends on: 04-04-refactor

Acceptance:
- The embedded SLH-DSA subset passes for RustCrypto; aws-lc-rs rows show 'skipped: not exposed by aws-lc-rs 1.19'.
- The negative control alters every expected value, and every previously passing SLH-DSA case fails.
- The full sets fetched with `acvp_vectors.py fetch --manifest` pass in release mode; the CI job duration is recorded in the handback, and the timeout is set to at least 2x that.
- `cargo test -p aegisq-bench` stays under the current runtime + 60 s in debug.

### 04-06-openssl35-interop: Pinned OpenSSL 3.5 build and rustls<->OpenSSL hybrid TLS interop

Build:
- scripts/build_openssl.sh builds the OpenSSL 3.5.x LTS release tarball from github.com/openssl/openssl/releases.
- Pin the exact patch version and tarball SHA-256 in tools/interop/PINS.toml, and verify the hash before extracting.
- Configure with --prefix=${AEGISQ_OPENSSL35_PREFIX:-~/.cache/aegisq/openssl-3.5} and no-docs.
- The script prints the prefix. The tests read AEGISQ_OPENSSL35=<prefix>/bin/openssl.
- Everything runs with explicit PATH, LD_LIBRARY_PATH and OPENSSL_CONF so the system OpenSSL 3.0.13 can never be picked up, and a check asserts `openssl version` reports 3.5.

Tests (crates/aegisq-bench/tests/interop_openssl.rs):
- rustls client to `s_server`, and `s_client` to the rustls server, for X25519MLKEM768 and SecP256r1MLKEM768.
- Classical-only controls (X25519, P-256) in both directions.
- Each cell asserts the negotiated group on the rustls side.
- `aegisq probe` against `s_server -groups SecP256r1MLKEM768` reports that group (it is already offered at tls.rs:26).
- The tests are skipped unless AEGISQ_OPENSSL35 is set; AEGISQ_REQUIRE_OPENSSL35=1 turns a skip into a failure.

CI and alternatives:
- Propose an interop-openssl35 CI job with an actions/cache key of hashFiles(PINS.toml, build_openssl.sh).
- A debian:trixie container job is an accepted alternative; document it as the fallback.

Owns: `scripts/build_openssl.sh`, `tools/interop/PINS.toml`, `tools/interop/openssl/`, `crates/aegisq-bench/tests/interop_openssl.rs`  
Shared edits: .github/workflows/ci.yml: interop-openssl35 job with cache (lead).; docs/SECURITY_ASSUMPTIONS.md: interop scope; SecP384r1MLKEM1024 recorded as not tested or probed because the provider does not ship it (lead).  
Depends on: 04-04-refactor

Acceptance:
- Locally, the build script produces OpenSSL 3.5.x; a tampered PINS hash makes it fail before extraction.
- With AEGISQ_OPENSSL35 set, all 8 matrix cells pass and assert the expected group; with AEGISQ_REQUIRE_OPENSSL35=1 and no build, the test fails.
- The probe test reports SecP256r1MLKEM768 as negotiated against OpenSSL 3.5.
- The CI interop-openssl35 job is green and a cache hit is shown on the second run.

### 04-07-external-provider: Out-of-process provider protocol and Go crypto/mlkem helper

Protocol:
- Implement providers/external.rs, a JSON-lines protocol over the stdin/stdout of a child process started with `--provider-cmd <path> [args]`.
- One request per KAT operation, carrying op, parameter set and hex inputs. Each response is `{ok, outputs}`, `{unsupported, reason}` or `{error}`.
- Limits: a per-request timeout, a maximum response line of 1 MiB, and strict serde with deny_unknown_fields. If the child crashes or a response is malformed, the case is reported as a failure, never as a pass.

Go helper (tools/providers/go-mlkem/):
- Uses Go 1.24 crypto/mlkem: keygen from seed and decapsulation.
- Encapsulation has no deterministic API, so it answers unsupported with a reason, and a test checks that skip.

Also document the protocol in docs/PROVIDER_PROTOCOL.md.

Owns: `crates/aegisq-bench/src/providers/external.rs`, `tools/providers/go-mlkem/`, `crates/aegisq-bench/tests/external_provider.rs`, `docs/PROVIDER_PROTOCOL.md`  
Shared edits: crates/aegisq-cli/src/cmd/bench.rs: wire --provider-cmd (the stub exists from 04-04).; .github/workflows/ci.yml: build the Go helper and run it in the test job (lead).  
Depends on: 04-04-refactor

Acceptance:
- `aegisq bench kat --provider-cmd tools/providers/go-mlkem/go-mlkem` passes what Go 1.24 `crypto/mlkem` can express: ML-KEM key generation (encapsulation key only) and the encapsulation-key check, and reports everything else as skipped with a reason. (Amended at v0.4 close: decapsulation vectors carry only the expanded decapsulation key, which `crypto/mlkem` cannot import.)
- A negative control run through the external protocol fails every altered case.
- A helper that crashes, hangs or returns oversized or malformed lines produces failures and exit 1, never a pass (tests use a scripted fake helper).
- gofmt and go vet are clean; the pure-Rust guard is unaffected (aegisq-bench is still excluded).

### 04-08-sizes: Size and handshake-byte measurements (`aegisq bench sizes`)

Size table:
- Add crates/aegisq-core/src/sizes.rs with the published FIPS 203/204/205 public-key, secret-key, ciphertext and signature sizes per parameter set. These are constants only, with no cryptography.

Measurements (aegisq-bench/src/measure.rs):
- Cross-check the table against the actual output lengths from aws-lc-rs and RustCrypto.
- Wrap a rustls loopback connection in a byte-counting Read+Write wrapper per group (X25519, P-256, X25519MLKEM768, SecP256r1MLKEM768, MLKEM768, MLKEM1024) to measure ClientHello, ServerHello and total handshake bytes.
- Output JSON with schema_version.

Also:
- An optional informational `bench speed` that is never gated.
- Results are labelled capacity-planning data, not a security property.

Owns: `crates/aegisq-core/src/sizes.rs`, `crates/aegisq-bench/src/measure.rs`, `crates/aegisq-bench/tests/sizes.rs`  
Shared edits: crates/aegisq-core/src/lib.rs: `pub mod sizes;`.; crates/aegisq-cli/src/cmd/bench.rs: `bench sizes` (stub from 04-04). Coordinate with 04-07 because both edit bench.rs; the lead merges.  
Depends on: 04-04-refactor

Acceptance:
- A unit test asserts the table values: for example ML-KEM-768 ek = 1184 B and ct = 1088 B, ML-DSA-65 sig = 3309 B, SLH-DSA-SHA2-128s sig = 7856 B, SLH-DSA-SHA2-128f sig = 17088 B.
- A provider cross-check test agrees with the table for every parameter set a provider supports.
- Invariant test: the X25519MLKEM768 ClientHello is at least 1184 B larger than the X25519 one; the MLKEM768 ServerHello is at least ct(ML-KEM-768) - 32 = 1056 B larger than the X25519 one (the 1088 B ciphertext replaces the 32 B X25519 share) and at least 1088 B in total. (Corrected at integration; the original wording said "at least 1088 B larger", which is off by the replaced share.)
- No timing thresholds in CI.

### 04-09-openssl35-kat: OpenSSL 3.5 KAT provider (C harness over the external protocol)

Spike first. Confirm that the pinned 3.5.x exposes the parameters needed for deterministic tests:
- ML-KEM keygen from seed (OSSL_PKEY_PARAM_ML_KEM_SEED);
- deterministic encapsulation via an IKME / test-entropy parameter;
- ML-DSA keygen from seed, plus the deterministic sign and test-entropy parameters;
- SLH-DSA keygen from seeds and deterministic signing.

Operations without such a parameter are answered unsupported with the reason.

Then write tools/providers/openssl35/harness.c, a small C program implementing the 04-07 protocol over EVP calls only. It is built with -Wall -Wextra -Werror against the 04-06 prefix, and CI also builds it with -fsanitize=address,undefined. No Rust FFI: forbid(unsafe_code) stays workspace-wide. The harness only calls OpenSSL APIs and composes no cryptography.

Owns: `tools/providers/openssl35/`  
Shared edits: .github/workflows/ci.yml: build the harness (normal and ASan) in the interop-openssl35 job (lead).; README.md provider table (lead).  
Depends on: 04-06-openssl35-interop, 04-07-external-provider

Acceptance:
- The spike result is recorded in tools/providers/openssl35/README.md, listing each operation as supported or skipped with the reason.
- The embedded ML-KEM, ML-DSA and SLH-DSA subsets pass or skip with reasons; the full sets pass in the interop-openssl35 CI job.
- The negative control through the harness fails every altered case.
- The ASan/UBSan build runs the embedded set with no reports.

Exit criteria:
- All v0.4 workstreams integrated; CI green on every job, including interop-openssl35 and acvp-full.
- ROADMAP v0.4 items checked. liboqs and BoringSSL are moved to post-1.0 with reasons. SecP384r1MLKEM1024 is documented as not probed.
- THREAT_MODEL T17/T18 cover SLH-DSA and external providers; a new row T29 covers the external provider process and the C harness.
- The lead sets the version to 0.4.0, finalises the CHANGELOG section, and records 'ready to tag v0.4.0 at <sha>' for the owner. The owner, or an agent with written delegation, creates the tag. The version then goes to 0.5.0-dev.

## v0.5

Evidence and governance: a published report schema and contract tests, declarative policy as code with example timeline packs, CBOM ingest with per-occurrence identity, a tamper-evident in-toto statement with external signing (experimental), and a fuzz scaffold, all before more parsers are added.

### 05-01-schema-contract: Published JSON Schemas and CLI contract tests

Derive schemars::JsonSchema on the report, diff and bench output types, and generate them into:
- schemas/aegisq-report.v1.schema.json
- schemas/aegisq-diff.v1.schema.json
- schemas/aegisq-bench.v1.schema.json

A drift test regenerates the schemas and fails if they differ. A validation step (scripts/validate_report.py, using the vendored jsonschema) validates the simulated-bank report.

crates/aegisq-cli/tests/cli_contract.rs pins:
- the flag sets in each subcommand's --help;
- exit codes 0/1/2 for representative cases.

Commit tests/compat/v0.4.0/ (the v0.4.0 bank report and CBOM). A test runs `aegisq diff` from each compat fixture to the current output.

Owns: `schemas/aegisq-*.schema.json`, `scripts/validate_report.py`, `crates/aegisq-cli/tests/cli_contract.rs`, `crates/aegisq-report/tests/schema_drift.rs`, `tests/compat/v0.4.0/`  
Shared edits: Cargo.toml: schemars (lead, wave scaffold).; crates/aegisq-report/src/lib.rs, diff.rs; crates/aegisq-bench output types: derive JsonSchema only.; .github/workflows/ci.yml: validate_report.py step (lead).  
Depends on: nothing

Acceptance:
- The schema drift test fails when a field is renamed (local check recorded in the handback).
- The simulated-bank JSON validates against the published schema in CI.
- The diff from the compat fixture to the current output exits 0 and reports no spurious changes.
- The contract test fails if a flag is removed or an exit code changes.

### 05-02-policy: Policy as code: `aegisq policy check` over native JSON

Rule file:
- Declarative TOML (no includes, URLs, file reads, expressions or code), with `schema_version = 1`.
- Each `[[rule]]` has id, description, a scope glob, match on family / algorithm / status / usage, an optional `after = YYYY-MM-DD` deadline, severity, and an optional source URL.

The command `aegisq policy check --policy rules.toml <report.json> [--as-of DATE] [--fail-on SEV] [--policy-sha256 HEX] [--format text|json|sarif|markdown]`:
- prints the policy SHA-256 in every output;
- refuses to run if `--policy-sha256` does not match.

Invariant: private-key findings are always a violation. No rule can waive them; a rule that tries is rejected when loaded.

Input limits: a size cap on the rule file, and unknown keys are rejected.

Owns: `crates/aegisq-policy/src/rules.rs`, `crates/aegisq-policy/tests/rules.rs`, `crates/aegisq-cli/src/cmd/policy.rs`, `crates/aegisq-cli/tests/policy_cli.rs`, `docs/POLICY.md`  
Shared edits: crates/aegisq-policy/src/lib.rs: `pub mod rules;`.; crates/aegisq-cli/src/main.rs: Policy subcommand variant (lead scaffold).; docs/THREAT_MODEL.md: T27, where policy can relax gates (lead).  
Depends on: 05-01-schema-contract

Acceptance:
- The rule 'no RSA key transport in scope Archive after 2027-06-30' fires on the examples/simulated-bank report with --as-of 2027-07-01 and not with --as-of 2027-06-01; exit codes are 1 and 0. (Amended at integration: the exit codes are checked on the bank scanned with `--exclude 'secrets/**'`, because the bank's private-key fixture is always a violation and so trips the gate on any date. On the whole bank the rule is a violation on 2027-07-01 and pending on 2027-06-01.)
- A rule trying to waive private-key findings is rejected at load (exit 2).
- A --policy-sha256 mismatch exits 2 before evaluation.
- SARIF output validates; JSON output carries schema_version.
- The pure-Rust no-default-features build includes policy check and passes.

### 05-03-cbom-ingest: CBOM ingest, per-occurrence identity, diff and policy over CBOMs

CBOM writer:
- Add `aegisq:fingerprint` to each `evidence.occurrences` entry in cbom.rs.
- (Amended in 05-03: CycloneDX 1.6 occurrences allow no properties (`additionalProperties: false`), so each occurrence's `aegisq:fingerprint`, and an `aegisq:occurrenceIdentity` with its usage, assessment, scope, primary algorithm and suppression, are component properties, one pair per occurrence in occurrence order. The threat-model row for foreign CBOMs is T27, the next free number.)

CBOM reader (report/src/cbom_in.rs):
- Parses CycloneDX 1.6 JSON into the Snapshot model.
- File cap of 32 MiB.
- Always drops `cryptoProperties.relatedCryptoMaterialProperties.value`, along with any field that could carry key bytes, and never echoes it.
- For foreign CBOMs without aegisq fingerprints, it falls back to a per-component identity (bom-ref plus algorithm) and labels the diff 'best effort'.

Integration:
- diff::Snapshot auto-detects native JSON versus CBOM.
- `policy check` accepts a CBOM as input.

Owns: `crates/aegisq-report/src/cbom_in.rs`, `crates/aegisq-report/tests/cbom_in.rs`, `examples/cbom/`  
Shared edits: crates/aegisq-report/src/cbom.rs (occurrence property) and diff.rs (format detection).; crates/aegisq-cli/src/cmd/policy.rs and cmd/diff.rs: input detection (after 05-02 lands).; docs/THREAT_MODEL.md: T25 for foreign CBOMs (lead).  
Depends on: 05-02-policy

Acceptance:
- Round trip: scan -> CBOM -> diff against the native JSON of the same scan shows zero changes.
- An external CBOM fixture containing a `value` field: a test asserts the value bytes appear in no output (text, JSON, Markdown, SARIF).
- A 33 MiB input is refused with exit 2.
- `policy check` on the simulated-bank CBOM gives the same violations as on its JSON.

### 05-04-timeline-packs: Example regulatory timeline policy packs (editable data, human-verified) (human review gate)

Write examples/policies/{nist-ir-8547.toml, cnsa-2.0.toml, eu-pqc-roadmap.toml} in the 05-02 format. Each one:
- is an example and is never loaded by default;
- gives every dated entry a source URL, a retrieved date, a quoted source sentence and `verified_by = ""`;
- states in its header 'mapping, not legal advice; verify against source'.

scripts/check_policy_packs.py:
- validates each pack against the rule schema and checks that every entry has a source;
- with --release, fails if any verified_by is empty.

VISION_REVIEW lists unverified items; any date not found in a primary source is left out rather than guessed.

Owns: `examples/policies/`, `scripts/check_policy_packs.py`  
Shared edits: .github/workflows/ci.yml: check_policy_packs.py (normal mode) step (lead).  
Depends on: 05-02-policy

Acceptance:
- Every pack loads with `aegisq policy check` against simulated-bank.
- check_policy_packs.py passes in normal mode and fails with --release while verified_by is empty.
- Every entry has a URL and a quoted sentence; no entry lacks a source.

### 05-05-attest: Tamper-evident reports: in-toto statement plus externally made signatures (experimental-signing) (human review gate)

Everything here sits behind the non-default CLI feature `experimental-signing`. It is excluded from the pure-Rust default and from the stability contract until a human review is recorded.

`aegisq attest <report>` writes an in-toto Statement v1:
- subject = report file name plus the SHA-256 of the exact bytes (no JSON canonicalisation);
- predicateType = an aegisq URI;
- predicate = tool version, schema_version, policy SHA-256 and the --reproducible flag.

The statement is wrapped as an unsigned DSSE payload for external signers, for example `ssh-keygen -Y sign -n aegisq-report`, `cosign attest-blob`, or a KMS or HSM.

`aegisq verify <report> --sig <file> --allowed-signers <file>`:
- recomputes the digest;
- verifies SSHSIG (Ed25519, ECDSA P-256) with the RustCrypto ssh-key crate;
- for Sigstore bundles, documents `cosign verify-blob` and does not reimplement it.

`diff --require-signed` refuses unsigned or invalid inputs with exit 2.

AegisQ never generates or stores signing keys: there is no --key path outside #[cfg(test)]. Test keys are committed fixtures labelled TEST ONLY.

ML-DSA is accepted only as a single external signature once standard tooling emits it. There is no composite or dual-signature semantics. Write docs/design/signing.md for the human reviewer.

Owns: `crates/aegisq-report/src/attest.rs`, `crates/aegisq-cli/src/cmd/attest.rs`, `crates/aegisq-cli/tests/attest_cli.rs`, `crates/aegisq-cli/tests/fixtures/signing/`, `docs/design/signing.md`  
Shared edits: Cargo.toml: ssh-key (ed25519, p256 features), sha2 (lead scaffold).; crates/aegisq-cli/Cargo.toml: experimental-signing feature; main.rs Attest/Verify variants behind cfg (lead scaffold).; crates/aegisq-cli/src/cmd/diff.rs: --require-signed.; docs/THREAT_MODEL.md: T26, covering stripping, digest mismatch and key theft (lead).  
Depends on: 05-01-schema-contract, 05-03-cbom-ingest

Acceptance:
- Flipping one byte in the report, or in the signature, makes `aegisq verify` exit 1.
- Stripping the signature makes `diff --require-signed` exit 2; a valid SSHSIG from an allowed signer exits 0.
- A signer not in allowed-signers exits 1.
- `cargo tree` shows no new C dependency; the feature is off in the default and the no-default-features builds.
- All output from verify is labelled UNREVIEWED until a ledger entry exists; REVIEW_STATUS.md lists it.

### 05-06-fuzz-scaffold: Fuzz scaffold over the existing parsers plus corpus replay on stable

Create fuzz/ as a cargo-fuzz project outside the workspace, with targets for:
- material::scan_pem_text and scan_der;
- the nginx, httpd, openssl.cnf and sshd parsers;
- the deps manifests;
- suppress::apply;
- probe ssh KEXINIT and the banner;
- AllowList::from_toml;
- ACVP JSON;
- Snapshot::from_json;
- cbom_in;
- the policy TOML.

Expose stable `#[doc(hidden)] pub fn fuzz_*` entry points where needed.

On every push, crates/aegisq-cli/tests/fuzz_corpus.rs replays fuzz/corpus/<target>/* on stable. A scheduled workflow .github/workflows/fuzz.yml (nightly toolchain) runs 10 minutes per target and uploads crashes and the accumulated run time as artefacts. A push-time 30 s smoke run covers targets whose crate changed. Seed the corpora from examples/.

Owns: `fuzz/`, `.github/workflows/fuzz.yml`, `crates/aegisq-cli/tests/fuzz_corpus.rs`  
Shared edits: One `#[doc(hidden)] pub mod fuzz` per crate: discovery, probe, bench, report and policy lib.rs.; .github/workflows/ci.yml: 30 s smoke step (lead).  
Depends on: 05-02-policy, 05-03-cbom-ingest

Acceptance:
- `cargo +nightly fuzz build` succeeds for every target; each runs 60 s locally with no crash (logged in the handback).
- The corpus replay test runs in the stable test job in under 30 s.
- The scheduled workflow runs on the default branch and uploads a run-hours artefact.
- Any crash found is fixed, with a regression test, before integration.

Exit criteria:
- CI green, including schema validation, policy tests, compat diff and corpus replay; the fuzz workflow has completed at least one scheduled run.
- ROADMAP v0.3 items: policy as code, CBOM diff and timeline mapping checked; signed reports marked 'experimental, pending human review'.
- THREAT_MODEL rows T25, T26 and T27 added; T12 updated for CBOM input.
- REVIEW_STATUS.md lists experimental-signing (UNREVIEWED) and the example packs (dates unverified).
- Version 0.5.0 and CHANGELOG; ready-to-tag note for the owner; then 0.6.0-dev.

Amended at the v0.5 close (lead):
- Threat rows: v0.5 added T26 (policy rule files), T27 (CBOM input) and T28 (experimental signing); T25 was already taken in v0.4. T12 now points to T27 and T28. The next free row is T30 (T29 is the external-provider protocol).
- The scheduled fuzz run cannot happen until the owner makes `main` the default branch and merges into it. Until then the evidence is the push-triggered run of `fuzz.yml` (run 47933900724): all 14 targets ran their smoke time without a crash and the `fuzz-run-hours` artefact was uploaded. The scheduled-run criterion carries over to the first release after the default branch changes.
- Added at the close: SSH KEXINIT names outside printable US-ASCII are refused (found by the 05-06 review), and three more fuzz targets (`attest_allowed_signers`, `attest_verify`, `external_reply`). The two signing targets found two flaws in the unreviewed experimental-signing code (namespace case, non-UTF-8 statements); both were fixed by narrowing what is accepted.
- 05-04 was integrated by the lead: its build agent ran out of time before committing; the work was rebased onto the integrated head and passed verify.sh.

## v0.6

Source depth: syntax-aware rules for TS/JS, C# and Rust, one-level in-file wrapper following, and recall and precision measured on a labelled corpus from pinned real-world repositories, gated on no regression.

Carried over from v0.5 (lead), binding on every v0.6+ workstream:
- `crates/aegisq-cli/tests/cli_contract.rs` diffs every `tests/compat/<ver>/` report against current output. A workstream that legitimately changes detection on `examples/simulated-bank` lists the expected changes in that test in the same commit; the compat fixtures are never regenerated.
- A new flag or subcommand is added to the pinned lists in `cli_contract.rs` in the same commit.
- A new parser of untrusted input (including each new tree-sitter grammar path and artefact format) gets a `fuzz_*` entry point, a `fuzz/fuzz_targets/` file, a `[[bin]]`, a seeded corpus and a row in `fuzz_corpus.rs` `targets()` before it is integrated (see fuzz/README.md).
- Native JSON output changes regenerate `schemas/*.schema.json` with `AEGISQ_UPDATE_SCHEMAS=1` and must stay additive (a minor change) within schema_version 1.
- On a workspace version bump, refresh `fuzz/Cargo.lock` (`cargo metadata --manifest-path fuzz/Cargo.toml --format-version 1`).
- Disk is limited: delete `target/` (and `fuzz/target`) in a worktree once its verify run is done; keep fetched test inputs outside the repository and delete them too.
- From 2026-12-08, GitHub Actions has refused to start some jobs because of the owner's account billing. A job reported as "not started because recent account payments have failed" is not a code failure: report it as blocked, and rely on the local `scripts/verify.sh` result for that gate.

### 06-00-ast-scaffold: Split ast.rs per grammar and add grammar dependencies (lead)

The lead does this alone. Split crates/aegisq-discovery/src/ast.rs into ast/{mod.rs, python.rs, java.rs, go.rs} behind a per-grammar trait: language(), call-node kinds, a constant-assignment matcher and a rule table.

Add tree-sitter-typescript, tree-sitter-javascript, tree-sitter-c-sharp and tree-sitter-rust at versions ABI-compatible with tree-sitter 0.27, and check this with a load test per grammar before any agent starts.

Pre-register empty ast/{typescript,csharp,rust}.rs modules and file-extension dispatch.

The 750 ms budget, the 2 MiB cap and the iterative walks stay in mod.rs.

Owns: `crates/aegisq-discovery/src/ast/`  
Shared edits: Cargo.toml and crates/aegisq-discovery/Cargo.toml: new grammar deps under the ast feature.  
Depends on: nothing

Acceptance:
- Existing syntax-cases tests and the normalised simulated-bank golden files are unchanged.
- Each new grammar loads and parses a trivial file in a unit test.
- The pure-Rust guard still shows no tree-sitter in no-default-features.

### 06-01-ast-tsjs: TypeScript/JavaScript syntax rules

Rules for WebCrypto (subtle.generateKey, importKey and sign with algorithm objects, including namedCurve and modulusLength), Node crypto (generateKeyPairSync('rsa', {modulusLength}), createSign, createCipheriv, createECDH, createHash) and jose/node-forge.

The rules handle:
- multi-line calls;
- object-literal properties;
- const propagation within the file;
- no matches inside strings, template literals or comments.

Also add cases under examples/syntax-cases/ts/ and js/, and a fuzz target in fuzz/fuzz_targets/ast_ts.rs.

Owns: `crates/aegisq-discovery/src/ast/typescript.rs`, `examples/syntax-cases/ts/`, `examples/syntax-cases/js/`, `crates/aegisq-cli/tests/syntax_cases_ts.rs`, `fuzz/fuzz_targets/ast_ts.rs`  
Shared edits: fuzz/Cargo.toml: [[bin]] ast_ts (the lead merges).  
Depends on: 06-00-ast-scaffold

Acceptance:
- Every case in examples/syntax-cases/ts|js produces exactly the expected findings, with no findings from strings or comments.
- The 2 MB adversarial input (deep nesting and random bytes) finishes in under 2 s and falls back to line rules on budget expiry.
- The fuzz target builds and runs 60 s locally with no crash.

### 06-02-ast-csharp: C# syntax rules

Rules for System.Security.Cryptography (RSA.Create(bits), new RSACryptoServiceProvider(bits), ECDsa.Create(ECCurve.NamedCurves.*), Aes, TripleDES, SHA1/MD5, RSAEncryptionPadding.Pkcs1), BouncyCastle (GeneratorUtilities, RsaKeyPairGenerator with KeyGenerationParameters) and the .NET 10 ML-KEM/ML-DSA classes, if their names are confirmed in the official docs.

The rules handle:
- multi-line calls;
- const fields;
- no matches in strings, verbatim strings or comments.

Also add cases and a fuzz target.

Owns: `crates/aegisq-discovery/src/ast/csharp.rs`, `examples/syntax-cases/csharp/`, `crates/aegisq-cli/tests/syntax_cases_csharp.rs`, `fuzz/fuzz_targets/ast_csharp.rs`  
Shared edits: fuzz/Cargo.toml [[bin]] ast_csharp.; crates/aegisq-core/src/algorithm.rs only if new identifiers are needed. Only one workstream per wave may edit it; 06-02 holds that slot in wave 1.  
Depends on: 06-00-ast-scaffold

Acceptance:
- All C# syntax cases produce exactly the expected findings.
- The adversarial 2 MB test passes in under 2 s.
- Any new algorithm names go through algorithm.rs only with a classification snapshot update flagged REVIEW-NEEDED. If a PQ class is added as quantum-resistant, it is listed for human review.

### 06-03-ast-rust: Rust syntax rules

Rules for:
- rsa (RsaPrivateKey::new(&mut rng, bits));
- ring, aws-lc-rs and rustls (named groups, signature algorithms, kx groups);
- RustCrypto p256/k256/ed25519;
- openssl crate (Rsa::generate(bits), Nid);
- ml-kem/ml-dsa use.

The rules handle:
- consts and statics;
- no matches in strings, raw strings or comments.

Also add cases and a fuzz target.

Owns: `crates/aegisq-discovery/src/ast/rust.rs`, `examples/syntax-cases/rust/`, `crates/aegisq-cli/tests/syntax_cases_rust.rs`, `fuzz/fuzz_targets/ast_rust.rs`  
Shared edits: fuzz/Cargo.toml [[bin]] ast_rust.  
Depends on: 06-00-ast-scaffold

Acceptance:
- All Rust syntax cases produce exactly the expected findings.
- The adversarial 2 MB test passes in under 2 s.
- Scanning this repository itself does not produce findings from test fixtures inside string literals.

### 06-04-wrappers: One-level in-file wrapper following

In ast/wrappers.rs, for every grammar: when a function in the same file passes one of its parameters straight into a recognised key-size or curve argument, a call to that function with a literal or a constant is resolved one level deep. For example, `def make_key(bits): return rsa.generate_private_key(key_size=bits)` called as `make_key(1024)`.

Bounds:
- one level;
- at most 256 wrapper candidates per file;
- inside the existing 750 ms budget.

No cross-file resolution; that is post-1.0.

Owns: `crates/aegisq-discovery/src/ast/wrappers.rs`, `examples/syntax-cases/wrappers/`, `crates/aegisq-cli/tests/syntax_cases_wrappers.rs`  
Shared edits: crates/aegisq-discovery/src/ast/mod.rs: call the wrapper pass (small hook).  
Depends on: 06-01-ast-tsjs, 06-02-ast-csharp, 06-03-ast-rust

Acceptance:
- Wrapper cases in Python, Java, Go, TS and C# resolve the literal key size; two-level wrappers are explicitly not resolved (negative case).
- The adversarial test with 10k wrapper definitions stays under 2 s.
- Existing golden files are unchanged.

### 06-05-corpus: Labelled corpus from pinned OSS commits with a no-regression gate

tests/corpus/MANIFEST.toml pins about 8 to 12 real repositories by commit and tarball SHA-256, chosen for Java/Spring, .NET, TS/Node, Go, Python and Rust code that uses cryptography.

scripts/corpus.py fetches them into a cache and refuses a SHA mismatch.

Labelling:
- Labels live in tests/corpus/labels/*.toml (file, line, expected algorithm, usage).
- They are written in an agent session that did not write any of the rules, and it records its method.
- 20% of the repositories are held out. Their labels sit in tests/corpus/holdout/ and are not shown to rule-writing sessions.
- A human spot-checks a random sample of 50 labels.

scripts/corpus_eval.py computes precision and recall into tests/corpus/BASELINE.json. CI runs it in a separate job and fails on any regression from the committed baseline. It does not gate on an absolute threshold.

Owns: `tests/corpus/`, `scripts/corpus.py`, `scripts/corpus_eval.py`  
Shared edits: .github/workflows/ci.yml: corpus job with a cache (lead).  
Depends on: 06-01-ast-tsjs, 06-02-ast-csharp

Acceptance:
- corpus.py fetch is reproducible and verified by hash; the eval prints per-language precision and recall.
- Removing one rule (a local check) makes the regression gate fail.
- The baseline is committed; the method and the labeller session are recorded in tests/corpus/README.md; the human spot-check is listed as pending in REVIEW_STATUS.md until done.

Exit criteria:
- CI green, including the corpus regression job; fuzz targets for all six grammars run in the scheduled job.
- THREAT_MODEL T5b is extended to TS/JS, C# and Rust grammars, with the catch_unwind limitation documented (it does not catch C aborts; the budget and size cap are the mitigation).
- ROADMAP: AST extension checked; cross-file constants moved to post-1.0.
- Version 0.6.0 and CHANGELOG; ready-to-tag note; then 0.7.0-dev.

Amended at the v0.6 close (lead):
- A container restart interrupted wave 4. The two build agents' uncommitted work was saved as WIP commits, and new agents finished 06-04 and 06-05 from it. The lead integrated both: 06-05 first, then 06-04 rebased onto it and checked against the corpus gate (numbers unchanged).
- The `catch_unwind` the exit criteria assume did not exist. It was added at the close (`analyze_guarded` in aegisq-discovery's lib.rs), and T5b documents its limit.
- The scheduled fuzz run is still deferred until `main` is the default branch (see the v0.5 amendment). The `ast_ts`, `ast_csharp`, `ast_rust` and `ast_wrappers` targets cover all six grammars; `ast_wrappers` is the only one for Python, Java and Go, so dedicated targets for those three are a 09-02 item.
- C# is missing from the labelled corpus: NuGet ships compiled code, and GitHub archives were not reachable from the build sessions. This carries over to 09-02.
- Review notes for the human G-SEC reviewer of `ast/mod.rs`: `is_direct_argument` (06-03) resolves identifiers passed to any nested call, not only to a method chain's receiver, which is wider than its stated intent. TS/JS options objects stored in a variable and passed by name are not followed.

## v0.7

Inventory beyond source: JAR/WAR, ELF/PE imports, local OCI/docker-save images, and KMS inventories from Terraform `.tf` files and cloud CLI JSON exports. Everything is bounded, in memory, header-only for keys and network-free.

Amendment (wave 2): the v0.7 threat rows landed as T31 (archive bombs and path traversal), T32 (key material inside binaries and layers) and T33 (secrets in KMS and Terraform exports), because T20-T22 were taken. Read every T20/T21/T22 in this section as T31/T32/T33. 07-03 and 07-04 also inherit from waves 1-2: archive members are scanned through `crate::scan_bytes_in` with `session.depth` raised by one and suppressions applied per text member; a module sets `READS_LARGE_FILES` to read past the 2 MiB text cap; tar handling must verify the header checksum (07-00 detection only checks `ustar` at offset 257); 07-04 owns `.tfstate` and `--include-tfstate`; new walkers add their files to the G-SEC gated paths in docs/REVIEW_GATES.md and scripts/check_review_gates.py in the same commit.

### 07-00-artefact-scaffold: Archive limits, binary dispatch hook and threat-model rows (lead)

The lead does this alone, and writes the THREAT_MODEL rows before any parser code:
- T20: archive bombs and path traversal.
- T21: key material inside binaries and layers.
- T22: secrets in KMS and Terraform exports.

Add pure-Rust dependencies:
- object (read-only, no compression features that pull in C);
- zip with deflate via miniz_oxide only;
- tar;
- flate2 with the rust_backend;
- hcl-rs, confirmed pure Rust.

Add discovery/src/binary/{mod.rs, limits.rs} with a Limits struct:
- max decompressed bytes per scan of 512 MiB;
- max entries 100k;
- max ratio 100:1;
- max depth 3;
- max member size 2 MiB for text rules.

Add a dispatch hook in scan_bytes_with that runs before the is_binary early return (lib.rs:153), plus stub modules jar.rs, elf_pe.rs, oci.rs, kms/{mod,terraform,cli_json}.rs and core/src/kms_names.rs.

Owns: `crates/aegisq-discovery/src/binary/mod.rs`, `crates/aegisq-discovery/src/binary/limits.rs`, `crates/aegisq-discovery/src/kms/mod.rs`, `crates/aegisq-core/src/kms_names.rs`  
Shared edits: Cargo.toml, crates/aegisq-discovery/Cargo.toml: new deps.; crates/aegisq-discovery/src/lib.rs: dispatch hook before is_binary.; docs/THREAT_MODEL.md: T20-T22; the 'Binary and container image analysis' out-of-scope line is removed in the commit that ships 07-01.  
Depends on: nothing

Acceptance:
- The pure-Rust `cargo tree` guard is still clean with the new dependencies.
- Golden files are unchanged (stubs return no findings).
- T20 to T22 rows exist before any parser is merged.

### 07-01-jar: In-memory archive walker and JAR/WAR class constants

binary/archive.rs walks zip archives (JAR, WAR, EAR) as streams in memory, enforcing Limits. It never extracts to disk and ignores entry paths for any file-system purpose.

binary/jar.rs parses the class-file constant pool with bounded counts and lengths, reads only UTF8 and String constants, and feeds them through the existing taxonomy: JCA strings such as "RSA/ECB/PKCS1Padding", "SHA1withRSA" and "EC". Nested JARs are followed up to the depth limit. Text members (properties, XML, PEM) go through the existing rules.

Key material:
- JKS, JCEKS and PKCS#12 members are reported by magic or OID prefix only.
- PEM private keys in members are reported by header only.
- Nothing is ever decrypted or tried with passwords.
- Evidence is the member path and offset, never bytes.

Also add a fuzz target.

Owns: `crates/aegisq-discovery/src/binary/archive.rs`, `crates/aegisq-discovery/src/binary/jar.rs`, `examples/artefacts/jar/`, `crates/aegisq-cli/tests/artefacts_jar.rs`, `fuzz/fuzz_targets/jar.rs`  
Shared edits: fuzz/Cargo.toml [[bin]] jar.  
Depends on: 07-00-artefact-scaffold

Acceptance:
- The fixture JAR (built by a committed script from tiny Java sources, with the fixture binary committed) yields the expected JCA findings with member path evidence.
- Zip bomb (42.zip-style), nested depth 10, 200k entries and ratio tests each stop at the limit with a warning and no OOM.
- The T1 end-to-end test extended: a PEM private key and a PKCS#12 file inside the JAR produce header-only findings, and the key body or base64 appears in no output.
- The fuzz target runs 60 s with no crash.

### 07-02-elf-pe: ELF/PE crypto-library imports

binary/elf_pe.rs uses `object` to read:
- dynamic library dependencies: libcrypto/libssl version, libgnutls, bcrypt.dll, ncrypt.dll, crypt32.dll;
- imported symbols: EVP_PKEY_*, RSA_generate_key*, BCryptGenerateKeyPair, CryptAcquireContext and similar.

These are mapped to library-level findings with a 'linked, usage unknown' confidence. It also detects PEM headers in read-only data sections, header only.

Limits: only the headers and symbol tables are parsed, with the 2 MiB text cap lifted to a 64 MiB binary cap.

Fixtures are built by a committed script (cc against the system libcrypto 3.0, mingw if available, otherwise a committed tiny PE), and the fixture binaries are committed. Also add a fuzz target.

Owns: `crates/aegisq-discovery/src/binary/elf_pe.rs`, `examples/artefacts/bin/`, `crates/aegisq-cli/tests/artefacts_bin.rs`, `fuzz/fuzz_targets/elf_pe.rs`  
Shared edits: fuzz/Cargo.toml [[bin]] elf_pe.  
Depends on: 07-00-artefact-scaffold

Acceptance:
- The ELF fixture reports libcrypto.so.3 and the specific EVP and RSA imports; the PE fixture reports the bcrypt imports.
- Truncated and corrupt ELF/PE inputs yield parse warnings, not panics (tests).
- The fuzz target runs 60 s with no crash; the pure-Rust guard is clean.

### 07-03-oci: Local OCI layout and docker-save image scanning (`scan --image`)

binary/oci.rs reads OCI image-layout directories or tarballs and `docker save` tarballs from local paths only. There are no registry pulls, and scan stays network-free.

It parses index.json or manifest.json with size caps, then walks each layer tar (gzip via flate2) in memory through the archive walker. Whiteouts are handled logically. Symlinks and hardlinks are recorded but never followed.

Every member goes through the existing text, certificate and key rules and through 07-01/07-02 for nested JARs and binaries. Findings carry `image:layer-digest:path`. /etc/ssh/ssh_host_*_key and private keys are reported by header only.

The `--image <path>` CLI flag goes in cmd/scan.rs.

Owns: `crates/aegisq-discovery/src/binary/oci.rs`, `examples/artefacts/oci/`, `crates/aegisq-cli/tests/artefacts_oci.rs`, `fuzz/fuzz_targets/oci.rs`  
Shared edits: crates/aegisq-cli/src/cmd/scan.rs: --image flag.; fuzz/Cargo.toml [[bin]] oci.  
Depends on: 07-01-jar, 07-02-elf-pe

Acceptance:
- A fixture OCI tarball (generated by a committed script with Python tarfile, no docker needed) yields expected findings from its config files, certificates, a JAR and an ELF across two layers.
- An ssh host key and a PEM key inside a layer produce header-only findings; a test asserts the body appears in no output.
- Layer bomb and path traversal (../, absolute paths, symlink-to-root) tests pass; nothing is written to disk (the test checks the temp dir is unchanged).
- `scan --image` with a URL-like argument is rejected with exit 2.

### 07-04-kms-terraform: KMS inventory from Terraform .tf files

kms/terraform.rs parses .tf files with hcl-rs, using an attribute allow-list per resource type:
- aws_kms_key: key_spec, customer_master_key_spec, key_usage, enable_key_rotation;
- google_kms_crypto_key: purpose, version_template.algorithm, rotation_period;
- azurerm_key_vault_key: key_type, key_size, curve, key_opts;
- tls_private_key: algorithm, rsa_bits, ecdsa_curve only.

Every other attribute value is dropped before a Finding is built. *.tfstate is skipped by default. With --include-tfstate it is read through the same allow-list.

Map the provider algorithm names (for example RSA_2048, ECC_NIST_P256, EC_SIGN_P256_SHA256, ML_DSA_65) into the taxonomy in kms_names.rs. Any new quantum-resistant mapping is flagged REVIEW-NEEDED.

Owns: `crates/aegisq-discovery/src/kms/terraform.rs`, `crates/aegisq-core/src/kms_names.rs`, `examples/kms/terraform/`, `crates/aegisq-cli/tests/kms_terraform.rs`, `fuzz/fuzz_targets/hcl.rs`  
Shared edits: crates/aegisq-cli/src/cmd/scan.rs: --include-tfstate (coordinate with 07-03; the lead merges).; fuzz/Cargo.toml [[bin]] hcl.  
Depends on: 07-00-artefact-scaffold

Acceptance:
- Fixture .tf files yield key spec and usage findings for each of the three clouds.
- A fixture tfstate containing tls_private_key.private_key_pem plus a fake secret: the default scan skips it; with --include-tfstate the PEM body and secret appear in no output (test greps every output format).
- Malformed HCL yields a warning, not a panic; the fuzz target runs 60 s clean.

### 07-05-kms-cli-json: KMS inventory from AWS/GCP/Azure CLI JSON exports

kms/cli_json.rs recognises, by shape, the output of:
- `aws kms describe-key` and list-keys plus describe;
- `gcloud kms keys list --format=json`;
- `az keyvault key list` and show.

It deserialises only allow-listed fields (KeySpec, KeyUsage, Origin, KeyState, algorithm, protectionLevel, kty, crv, key_size, key_ops) into typed structs, so unknown fields are never retained.

A test fixture includes fake `Plaintext`, `CiphertextBlob`, `d`, `p`, `q` and `k` fields and asserts they never appear in any output.

Add `--kms-export <file>` for files that are not auto-detected.

Owns: `crates/aegisq-discovery/src/kms/cli_json.rs`, `examples/kms/cli/`, `crates/aegisq-cli/tests/kms_cli.rs`, `fuzz/fuzz_targets/kms_json.rs`  
Shared edits: crates/aegisq-core/src/kms_names.rs: additional names (after 07-04).; crates/aegisq-cli/src/cmd/scan.rs: --kms-export.  
Depends on: 07-04-kms-terraform

Acceptance:
- The AWS, GCP and Azure fixtures yield findings with spec and usage only.
- The fake key-material fields are absent from JSON, CBOM, SARIF, Markdown and text output (test).
- The fuzz target runs 60 s clean.

Exit criteria:
- CI green; every new parser has a fuzz target in the scheduled job and corpus replay on push.
- THREAT_MODEL T20-T22 are final; the 'Binary and container image analysis' out-of-scope line is removed; ARCHITECTURE.md has a data-flow diagram for the binary and KMS paths (lead).
- ROADMAP binary/archive and KMS items checked; HSM/PKCS#11 moved to post-1.0.
- Version 0.7.0 and CHANGELOG; ready-to-tag note; then 0.8.0-dev.

Amended at the v0.7 close (lead):
- The threat rows are T31-T33, not T20-T22 (see the amendment at the top of v0.7).
- From 2026-12-08 GitHub Actions refused to start any job for account billing, so CI confirmed nothing from `50dac00` onwards; every push in v0.7 was gated on a full local `scripts/verify.sh`. `--full` (acvp-full, OpenSSL 3.5, corpus) was not run in v0.7 and must run before 1.0.0-rc.
- Integrator agents were cut off while `verify.sh` (30-60 minutes) was still running, twice. From 07-05 on, the integrator merges and runs targeted checks only, and the lead runs the full `verify.sh`, pushes and removes the worktrees.
- Lead decisions: a file named with `--kms-export` that is not an export falls back to the ordinary rules (naming a file never hides a finding); key identifiers (AWS KeyId, GCP key ring and key, Azure key name), kept only when identifier-shaped, are allowed in KMS evidence so findings in one export can be told apart. Image findings are labelled `image!<layer digest>!<path>`, matching JAR labels, rather than the plan's `image:layer-digest:path`.
- Deferred to after 1.0 (ROADMAP): images over 64 MiB (read in memory), zstd layers, layer digest verification, Terraform `.tf.json`, state over 2 MiB, BKS/UBER key stores, key stores on disk outside archives, static linking, `dlopen`, Mach-O, runtime algorithm strings in CNG/EVP calls, HSM and PKCS#11.
- For 09-02: the new fuzz targets (`jar`, `elf_pe`, `oci`, `hcl`, `kms_json`) join the sustained campaign.
- The release commit `16deca9` was pushed with a failing unit test (a wrong warning assertion in the lead's own test), because the wrapper's exit code was read instead of `verify.sh`'s. `217c1d7` fixes it and is the commit to tag v0.7.0. Rule from here: run `verify.sh` so the background task's exit status is `verify.sh`'s own, and read that status, not the log tail.

## v0.8

Probe coverage for the protocols banks run (STARTTLS SMTP/LDAP/PostgreSQL, TLS 1.0/1.1 detection, SOCKS5), with allow-list semantics specified and tightened first: one address per entry, the resolved IP recorded, an optional address pin and an audit log.

Amendment after 08-01 (lead): the allow-list v2 and its QA fixes are integrated (`ade55af`, `0378ddc`). The DNS row is T34, not T24. For 08-02 to 08-05:
- New protocols replace the stubs in `not_supported_yet()` and the empty match arm in `probe_one` in crates/aegisq-probe/src/lib.rs. Every connection goes through `route()` (one address, chosen once) and `connect_to()`, and only after `probe_one` has passed the `Outcome::Attempt` record to the audit callback; never open a socket anywhere else.
- 08-05: follow docs/ALLOWLIST.md for ATYP; the proxy is contacted at the one address `route()` gives for the proxy entry; credentials are read from the named environment variables only at connect time and never stored in `Contact`, warnings or findings.
- Hosts that look numeric but are not standard IP addresses are refused at load (`validate_host`); keep that when touching allow.rs.
- Deferred QA nits (lead, before 09-01): an existing audit file keeps its mode; only the first refused request is logged; IPv6 literal spellings are not canonicalised (`2001:db8::a` vs its long form).

Amended at the v0.8 close (lead):
- All five workstreams are integrated (`ade55af`, `0378ddc`, `2c0e8b1`, `d136663`, `413f6cf`, `ad27636`). Integration decision: the TLS 1.0/1.1 check runs for `tls` targets only, since running it through STARTTLS was never tested; STARTTLS summaries say so. `not_supported_yet()` is gone; `skipped` now means only unusable proxy credentials.
- A second-agent security review of the v0.8 probe diff found nothing must-fix. Its two should-fix items are fixed: the TLS 1.0/1.1 reply must arrive whole within one timeout (a trickling server could hold a connection for days), and a `[[proxy]]` with credentials must be pinned or written as an IP address (a spoofed DNS answer could otherwise receive the clear-text RFC 1929 credentials). Nits left: the SMTP reply parser re-parses from the start on each read (bounded CPU), and credential bytes are not zeroised.
- The deferred 08-01 nits: every refused request is now logged, and IP hosts are kept in canonical spelling (one IPv6 address written two ways is one endpoint). An existing audit file keeps its mode; this is documented rather than changed, because changing an operator's file is surprising.
- Lead decisions: an unpinned proxied target whose host is an IP address is sent as ATYP IPv4/IPv6 (resolved_by `literal`), as ALLOWLIST.md says; `legacy.rs`, `socks.rs` and `starttls/` join G-SEC. `Finding.address` stays in the native JSON report only: CBOM and SARIF do not carry it in 1.0 (adding it later is additive).
- ROADMAP: STARTTLS, TLS 1.0/1.1 and SOCKS5 are checked; QUIC/HTTP3 and SSH host-key capture stay open for after 1.0.
- For 09-02: the new fuzz targets (`smtp_reply`, `server_hello`, `ldap_ber`, `socks_reply`) join the sustained campaign.
- Version 0.8.0 and CHANGELOG; ready-to-tag note; then 0.9.0-dev.

### 08-01-allowlist-semantics: Allow-list v2 semantics, single-address connect, audit log (security-critical, run alone)

First write docs/ALLOWLIST.md, the allow-list specification:
- Protocol values: tls, ssh, smtp-starttls, ldap-starttls, postgres-starttls.
- Optional `address = "IP"` pin.
- `[[proxy]]` entries (socks5, host, port, credentials via env var name only), and a per-target `proxy = "name"`.
- The probe contacts exactly one address per target: the pin if present, otherwise the first resolved address. It records that IP in every observation.
- With SOCKS, it sends ATYP=IPv4/IPv6 when a pin is present, otherwise ATYP=domain, and records 'resolved by proxy'.
- The proxy itself must be an allow-list entry.
- Credentials never appear in reports.

Then implement it in allow.rs (Protocol enum, parsing, validation, still no wildcards, CIDR or URLs) and in lib.rs connect(), which today tries every address at lib.rs:61-73.

Also add `--audit-log <file>`: append-only JSON lines of target, resolved IP, timestamp, OS user and outcome. Create the dispatch stubs for the new protocols.

The lead and a second agent do QA on this before integration. QA by a second agent is not human review.

Owns: `docs/ALLOWLIST.md`, `crates/aegisq-probe/src/allow.rs`, `crates/aegisq-probe/src/lib.rs`, `crates/aegisq-probe/tests/allowlist_v2.rs`  
Shared edits: schemas/aegisq-report.v1.schema.json regenerated (additive).; docs/THREAT_MODEL.md: T13 updated, new T24 (DNS); T8 rewritten to list exact bytes per protocol (lead).  
Depends on: nothing

Acceptance:
- A hostname resolving to two loopback addresses (via a pin and a test resolver hook) is contacted on exactly one; the second listener receives zero bytes.
- Every observation records the IP used; the JSON schema is updated additively.
- Allow-list files from v0.4 load unchanged (compat fixture).
- A proxy that is not an allow-list entry is rejected at load with exit 2.
- Audit-log lines are written for every attempted contact, including failures.

### 08-02-starttls-smtp: STARTTLS framework and SMTP

probe/src/starttls/{mod.rs, smtp.rs} upgrades a plaintext session before handing the socket to the existing rustls probe path.

SMTP sends exactly 'EHLO aegisq-probe\r\n' and 'STARTTLS\r\n'. The reply parser is bounded: at most 64 lines of 512 B, multi-line 250- handling, and timeouts.

Tests:
- a scripted in-process responder;
- the TLS side reuses rcgen certificates;
- refusal cases (no STARTTLS advertised, 454, garbage).

Also add a fuzz target for the reply parser.

Owns: `crates/aegisq-probe/src/starttls/mod.rs`, `crates/aegisq-probe/src/starttls/smtp.rs`, `crates/aegisq-probe/tests/starttls_smtp.rs`, `fuzz/fuzz_targets/smtp_reply.rs`  
Shared edits: fuzz/Cargo.toml [[bin]] smtp_reply.  
Depends on: 08-01-allowlist-semantics

Acceptance:
- The loopback responder yields TLS findings, including the negotiated group, for an smtp-starttls target.
- Refusal and garbage responses yield a clear error observation, no panic, and the documented exit code.
- A test captures the bytes the probe sends and asserts they equal exactly the documented EHLO and STARTTLS lines.
- The fuzz target runs 60 s clean.

### 08-03-legacy-tls: TLS 1.0/1.1 acceptance detection

probe/src/legacy.rs sends a fixed, hand-built TLS 1.0 and then 1.1 ClientHello. These are static bytes with no key exchange: a fixed cipher list, SNI and fixed random bytes.

The bounded parser reads the record header and the ServerHello legacy_version and cipher only (at most 16 KiB), then closes the connection. The handshake is never completed and nothing is decrypted. Acceptance is reported as classically-broken.

The loopback test runs `OPENSSL_CONF=/dev/null openssl s_server -tls1 -cipher 'DEFAULT:@SECLEVEL=0'` with the system OpenSSL 3.0.13. A rustls server is the 'not accepted' control. Also add a fuzz target for the ServerHello parser.

Owns: `crates/aegisq-probe/src/legacy.rs`, `crates/aegisq-probe/tests/legacy_tls.rs`, `fuzz/fuzz_targets/server_hello.rs`  
Shared edits: fuzz/Cargo.toml [[bin]] server_hello.; docs/THREAT_MODEL.md T16 and docs/SECURITY_ASSUMPTIONS.md §3 (lead).  
Depends on: 08-01-allowlist-semantics

Acceptance:
- OpenSSL s_server -tls1 is detected as accepting TLS 1.0 and flagged classically-broken; s_server -tls1_1 likewise; rustls reports not accepted.
- Alerts, truncation and oversized records produce 'unknown' with a reason, never a panic.
- Probe reports drop the 'no TLS 1.0/1.1' limitation line (T16 updated).
- The fuzz target runs 60 s clean.

### 08-04-starttls-ldap-pg: STARTTLS for LDAP and PostgreSQL

starttls/ldap.rs sends the fixed ExtendedRequest for OID 1.3.6.1.4.1.1466.20037 and runs a bounded BER parser for the ExtendedResponse result code only (depth and length limits).

starttls/postgres.rs sends the fixed 8-byte SSLRequest and reads a single 'S' or 'N' byte.

Tests use scripted responders, including refusal cases. Add fuzz targets for the BER parser.

Owns: `crates/aegisq-probe/src/starttls/ldap.rs`, `crates/aegisq-probe/src/starttls/postgres.rs`, `crates/aegisq-probe/tests/starttls_ldap_pg.rs`, `fuzz/fuzz_targets/ldap_ber.rs`  
Shared edits: fuzz/Cargo.toml [[bin]] ldap_ber.  
Depends on: 08-02-starttls-smtp

Acceptance:
- Both protocols yield TLS findings against the loopback responders; 'N' and non-success result codes are reported as 'STARTTLS refused'.
- Byte-capture tests assert exactly the documented request bytes.
- The BER fuzz target runs 60 s clean.

### 08-05-socks5: SOCKS5 proxy support for segmented networks

probe/src/socks.rs implements a SOCKS5 client (RFC 1928): no-auth, and username/password (RFC 1929) with credentials read from the env var named in the allow-list.

The target is checked against the allow-list before any byte goes to the proxy. ATYP follows docs/ALLOWLIST.md. The reply parser is bounded.

Reports record the proxy name and 'resolved by proxy' or the pinned IP, and never credentials.

Tests run against an in-process SOCKS5 server. Add a fuzz target for the reply parser.

Owns: `crates/aegisq-probe/src/socks.rs`, `crates/aegisq-probe/tests/socks5.rs`, `fuzz/fuzz_targets/socks_reply.rs`  
Shared edits: fuzz/Cargo.toml [[bin]] socks_reply.  
Depends on: 08-01-allowlist-semantics

Acceptance:
- For a target not on the allow-list, the proxy receives zero bytes and the exit code is 2 (mirrors the T13 test).
- A pinned address sends ATYP IPv4; an unpinned one sends ATYP domain and records 'resolved by proxy'.
- The credential value appears in no output or audit log (test).
- TLS, SSH and STARTTLS targets work through the proxy in loopback tests.

Exit criteria:
- CI green; all new probe parsers are in the scheduled fuzz job.
- THREAT_MODEL T8, T13, T16 and T24 are updated, and T23 lists every byte sent per protocol; SECURITY_ASSUMPTIONS §3 lists what is and is not tested (QUIC, SecP384r1MLKEM1024 and full SSH host-key capture are not tested).
- ROADMAP probe items checked; QUIC and full SSH host-key capture moved to post-1.0; KEXINIT host-key algorithms noted as already done.
- Version 0.8.0 and CHANGELOG; ready-to-tag note; then 0.9.0-dev. Feature freeze for the 1.0 contract begins.

## v0.9

Release candidate: freeze the interfaces, run a sustained fuzz campaign and a performance bound, build a release pipeline that produces a draft release with provenance, write complete user docs, and prepare a review packet. The agents' end state is 1.0.0-rc.N handed to the owner.

Amendment at the v0.9 start (lead): GitHub Actions has refused to start any job since 2026-12-08 (account billing), so no workflow can run on GitHub until the owner fixes it. The workstreams below write the workflows as planned, but their acceptance is split:
- Agents do and verify locally: golden and compat tests (09-01); `scripts/synth_repo.py` and a local 1M-line scan measured with `/usr/bin/time -v`, recorded in docs/PERFORMANCE.md with the machine described (09-02); a short local fuzz pass (at least 5 minutes per target, crashes turned into regression tests first) with the hours recorded in fuzz/STATUS.md (09-02); release.yml checked with `actionlint` if available and a local build of the x86_64 Linux artefacts, SHA256SUMS, SBOM and self-CBOM through a script the workflow also calls, so the dry run's steps are exercised (09-03); all docs and the review packet (09-04).
- Blocked on the owner, listed in the packet: the 24 CPU-hours per fuzz target, the scheduled fuzz and perf jobs being green on the default branch, the workflow_dispatch release dry run on GitHub, other platforms' builds, and `gh attestation verify` on a tagged rc.
- `verify.sh --full` (acvp-full, OpenSSL 3.5, corpus) is run by the lead before the version is set to 1.0.0-rc.1.
- Carry-overs for 09-02: dedicated Python/Java/Go AST fuzz targets, a C# corpus package, and the v0.7/v0.8 fuzz targets (`jar`, `elf_pe`, `oci`, `hcl`, `kms_json`, `smtp_reply`, `server_hello`, `ldap_ber`, `socks_reply`) in the campaign.
- Integrators merge and run targeted checks; the lead runs the full `verify.sh`, pushes and cleans up (as in v0.7 and v0.8). Agents never create tags.

### 09-01-freeze: Interface freeze, config contracts, completions and man pages

Finalise docs/STABILITY.md (the contract above).

Golden tests pin:
- --help for every subcommand;
- exit codes;
- all JSON schemas;
- SARIF rule IDs;
- fp1 fingerprints for a fixed fixture set.

Contract tests load v0.4-era and later aegisq.toml, allow-list and policy files from tests/compat/.

Add a deprecation-warning helper for flags.

Generate shell completions and man pages with clap_complete and clap_mangen from a hidden `aegisq generate` subcommand or an xtask.

Commit tests/compat/v0.8.0/.

Owns: `docs/STABILITY.md`, `crates/aegisq-cli/tests/golden_help/`, `crates/aegisq-cli/tests/config_compat.rs`, `tests/compat/v0.8.0/`, `crates/aegisq-cli/src/cmd/generate.rs`  
Shared edits: Cargo.toml: clap_complete, clap_mangen (lead).; crates/aegisq-cli/src/main.rs: hidden Generate variant (lead).  
Depends on: nothing

Acceptance:
- Changing any help text, flag, exit code or schema fails a golden test.
- All compat config fixtures load; diff from the v0.4.0 and v0.8.0 report fixtures to the current output works.
- Completions are generated for bash, zsh, fish and PowerShell; the man page renders.

### 09-02-fuzz-perf: Sustained fuzz campaign, crash regressions and performance bound

Fuzzing:
- Raise the scheduled fuzz job to 30 minutes per target per night, with corpus minimisation committed weekly.
- Add a run-hours ledger artefact (fuzz/STATUS.md is regenerated from artefacts by the lead).
- Every crash becomes a regression test before the fix.

Performance:
- Add scripts/synth_repo.py, which generates a deterministic 1M-line multi-language repository.
- A scheduled perf job records wall time and peak RSS (/usr/bin/time -v) for scan, and the bound is documented in docs/PERFORMANCE.md.
- The push-time CI runs a 50k-line version with a generous timeout.

Finally, document the catch_unwind and C-abort limits.

Owns: `.github/workflows/fuzz.yml`, `fuzz/STATUS.md`, `scripts/synth_repo.py`, `docs/PERFORMANCE.md`, `.github/workflows/perf.yml`  
Shared edits: .github/workflows/ci.yml: 50k-line perf smoke step (lead).  
Depends on: nothing

Acceptance:
- At least 24 accumulated CPU-hours per target with no open crash, recorded in an artefact before rc.
- The 1M-line scan completes within the documented bound on ubuntu-latest, with peak memory recorded.
- The scheduled jobs run on the default branch and are green.

### 09-03-release-pipeline: Release workflow: binaries, checksums, SBOM, self-CBOM, provenance, draft release

Add .github/workflows/release.yml, triggered by `push: tags: ['v*']` and by workflow_dispatch for a dry run.

Gate and checkout:
- It re-runs the required CI jobs on the commit.
- It uses the checkout-sha256 composite action.

Builds, all with --locked, SOURCE_DATE_EPOCH and --remap-path-prefix, and with cargo auditable:
- x86_64-unknown-linux-gnu, full features;
- aarch64-unknown-linux-gnu, full features, on an ubuntu-24.04-arm runner;
- x86_64-unknown-linux-musl, pure-Rust;
- macOS arm64 and Windows x86_64, pure-Rust only.

Artefacts:
- SHA256SUMS;
- a CycloneDX SBOM via cargo-cyclonedx, validated offline;
- AegisQ's own CBOM;
- the JSON schemas;
- completions and man pages.

Provenance and publishing:
- actions/attest-build-provenance runs in a job that uses the `release` GitHub Environment (owner is the required reviewer), with id-token and attestations write permission granted to that job only.
- It creates a draft GitHub Release only.
- A non-gating reproducibility check (two builds compared) is reported.

Also write docs/RELEASING.md, the per-release checklist, including the step `gh attestation verify`.

Agents may run the workflow_dispatch dry run on the branch. Tag-triggered runs happen only when the owner pushes a tag.

Owns: `.github/workflows/release.yml`, `docs/RELEASING.md`  
Shared edits: README.md: install and verify section (lead).; docs/THREAT_MODEL.md: remove 'signed releases are on the roadmap' once the rc attestation verifies (lead).  
Depends on: 09-01-freeze

Acceptance:
- The workflow_dispatch dry run on the branch produces all five artefacts, SHA256SUMS, SBOM and CBOM as workflow artefacts (verified with gh run download).
- The provenance job is skipped or blocked without environment approval in the dry run; the job permissions are least-privilege (reviewed in the handback).
- RELEASING.md covers an rc.1 rehearsal for the SHA-256 repository and the fallback (SHA256SUMS plus a cosign keyless signature) if attestation fails with SHA-256 commit IDs.

### 09-04-docs-packet: User documentation and the 1.0 review packet

User documentation:
- docs/INSTALL.md;
- docs/VERIFYING_RELEASES.md;
- docs/CLI.md, generated from clap with a drift test;
- docs/MIGRATING.md, covering changes since 0.x.

The review packet, docs/review/1.0-packet.md, contains:
- the threat model diff since v0.4;
- the classification snapshot with every hybrid-pq and quantum-resistant entry and its source;
- the allow-list semantics;
- the signing design (experimental);
- the timeline packs with unverified dates;
- fuzz hours;
- interop and KAT matrices with skips;
- known limitations;
- an empty docs/review/1.0-signoff.md template for the named human reviewer.

Also a proposed ARCHITECTURE.md data-flow update and a SECURITY.md update (supported versions, 90-day disclosure, GHSA process), handed back as a patch to the lead.

Owns: `docs/INSTALL.md`, `docs/VERIFYING_RELEASES.md`, `docs/CLI.md`, `docs/MIGRATING.md`, `docs/review/1.0-packet.md`, `docs/review/1.0-signoff.md`  
Shared edits: README.md, docs/ARCHITECTURE.md, SECURITY.md, docs/THREAT_MODEL.md, docs/ROADMAP.md: the lead applies the handed-back patches.  
Depends on: 09-01-freeze, 09-03-release-pipeline

Acceptance:
- Every doc is linked from the README; the CLI.md drift test is green.
- The packet lists every G-CRYPTO and G-SEC item with its review state; nothing is described as production-ready, audited or validated.
- A grep test in CI fails if README or report text contains 'quantum-safe', 'compliant', 'FIPS validated' or 'certified' outside a negation or disclaimer list.

Exit criteria:
- All required CI jobs, the scheduled fuzz and perf jobs, the interop jobs and the release dry run are green on one commit.
- The lead sets the version to 1.0.0-rc.1, and the CHANGELOG has a 'Breaking since 0.x' section.
- The owner pushes the v1.0.0-rc.1 tag; the release workflow produces a draft release; `gh attestation verify` succeeds on its artefacts. The agents verify this and report.
- The review packet is handed to the owner. The agents stop here, apart from fixes the reviewers ask for (each fix produces rc.N+1).

Amended at the v0.9 close (lead):
- Integrated as `ec0463b` (09-01), `ef476fa` (09-02), `4bddb56` (09-03) and `6ee946f` (09-04); each workstream returned `partial` only for criteria that need GitHub Actions, plus the items below.
- 09-02's `jar` and `oci` targets found that a private-key finding's evidence was the whole line of its PEM header, so text sharing that line (short body fragments included) could reach reports, against T1. The agent stopped as the Never list requires; the lead fixed it (`8d669b1`: the evidence is the header match alone), kept both crash inputs as regression corpus, and fuzzed both targets a further 361 s each with no crash. `material.rs` is a G-SEC path, so the fix awaits the same human review as the rest of it.
- Lead fixes at the close: SARIF now declares the `AQ000` rule its results already used; the summaries say "post-quantum or hybrid" rather than "post-quantum safe"; `fuzz/ledger.py` records libFuzzer's fuzzing seconds rather than wall time including the build; three tests no longer leak a temporary directory per run (the cause of the disk exhaustion during the workstreams).
- Not met locally and left open: a C# corpus package (no reachable source); man pages checked for roff structure only (no roff renderer); the empty `docs/review/1.0-signoff.md`, which the Never list reserves for the owner (its template is section 13 of the packet).
- `scripts/verify.sh --full` passed at `ee99a9a`; the version was set to 1.0.0-rc.1 in `f64be83`, and the packet records both. Exit criteria 1 and 3 (CI, scheduled jobs and the dry run green on one commit; the owner's tag, the draft release and `gh attestation verify`) wait for the owner to restore GitHub Actions. The agents stop at 1.0.0-rc.1.

## v1.0

Human-gated release. Independent human review signs off the threat model, the classification taxonomy, the probe allow-list semantics, the timeline dates and the experimental signing design. The owner creates the v1.0.0 tag and publishes the release.

### 10-01-human-review: Independent human review and sign-off (human review gate, not buildable by agents)

A named human reviewer works through docs/review/1.0-packet.md and signs docs/review/1.0-signoff.md. The reviewer is a cryptographer for the taxonomy and signing design, and a security reviewer for the threat model, allow-list and parsers.

The owner or a named human fills `verified_by` in the example timeline packs and adds entries to docs/reviews/LEDGER.toml.

experimental-signing stays off by default and outside the contract unless that review explicitly approves it. Agents can only fix findings, producing rc.N+1; they cannot close this gate.

Owns: `docs/review/1.0-signoff.md`, `docs/reviews/LEDGER.toml`, `examples/policies/ (verified_by fields)`  
Shared edits: SECURITY.md: the 'no external security review' wording changes only if an external security assessment was actually done (owner).  
Depends on: 09-04-docs-packet

Acceptance:
- 1.0-signoff.md is signed by a named human, with scope and date.
- check_policy_packs.py --release passes, or the unverified packs are removed from the release.
- check_review_gates.py --release passes.

### 10-02-owner-release: Owner tags v1.0.0 and publishes the release (human review gate, not buildable by agents)

The owner:
- bumps the version to 1.0.0, or approves the lead's bump commit;
- creates the v1.0.0 tag;
- approves the release environment;
- publishes the draft release.

The agents then run `gh attestation verify` on the published artefacts, scan examples/simulated-bank with the published binary, compare the result to the golden file, and move the version to 1.1.0-dev.

README drops 'prototype' but keeps 'not an audit / not FIPS 140-3 validation / not legal advice'.

Owns:   
Shared edits: Cargo.toml version, CHANGELOG, README status line (the lead, after the owner's go-ahead).  
Depends on: 10-01-human-review

Acceptance:
- The tag was created by the owner; the release workflow is green; attestations verify; the published binary's output matches the golden file.

Exit criteria:
- The v1.0.0 tag was created by the owner and the release is published with verified provenance.
- A signed human sign-off exists; nothing that implements or verifies cryptography is described as production-ready without a ledger entry.

## After 1.0

- Gateway (hybrid-TLS proxy) and Vault (CMS KEMRecipientInfo envelope re-encryption). Both implement cryptographic constructions, so before any code: a design doc (docs/design/gateway.md, vault.md), independent human cryptographic approval of the design, and a separate repository or track. They are excluded from the 1.0 tree entirely (SECURITY.md).
- A Chain fee and size simulator using core::sizes only, with no keys and no wallet data. Custody migration planning is dropped from this repository.
- A static single-file HTML report, with CSP and escaping tests, as the replacement for Studio. A hosted Studio is never built.
- Cross-file constant and wrapper resolution. Its cost is high, and the marginal recall gain should be measured on the corpus first.
- QUIC/HTTP3 probing. It needs quinn and a heavy dependency, and is rare in bank back ends.
- Full SSH host-key capture through russh with a handler that aborts before authentication. It sends KEX traffic, so it needs a new row listing the bytes sent. The host-key algorithms from KEXINIT are already reported.
- BoringSSL provider and interop. It is unversioned and lacks SecP256r1MLKEM768. It would use a pinned commit, a separate non-gating job, and the external-provider protocol.
- liboqs. If ever added: the oqs crate with vendored source behind a bench-liboqs feature, labelled 'research implementation' and non-gating.
- HSM/PKCS#11 inventories (`pkcs11-tool -O` and vendor listings), because the output is vendor-specific.
- Per-occurrence diff of other tools' CBOMs beyond best effort.
- ML-DSA or composite report signatures. These wait for standard external tooling and a final IETF composite specification, plus human cryptographic review.
- SecP384r1MLKEM1024 probing, once rustls/aws-lc-rs ship the group natively. It will never be hand-built.
- crates.io publication of library crates, and a stable library API.
- Gating the reproducible-build check once it has been stable over several releases.

## Never

- Inventing cryptographic algorithms or constructions: no hand-written primitives, KEM combiners, KDFs, key wrap, composite or dual-signature semantics, or TLS/SSH key exchanges. That includes building SecP384r1MLKEM1024 by hand.
- Custody of real cryptocurrency or real assets, and ingesting wallet exports, balances, WIF, xprv or seed phrases.
- Any code path that decodes, decrypts or emits a private-key body: PKCS#12/JKS decryption, password guessing, parsing tfstate key material, an --include-key-material flag.
- Network access from `aegisq scan`: registry pulls, fetching CBOMs, policies or timelines by URL, auto-updates.
- Probe range or service discovery, wildcards, CIDR ranges, concurrency, retry loops, or contacting more than one address per allow-list entry.
- AegisQ generating, storing or holding long-lived signing keys; production private keys on CI runners or other general-purpose compute.
- Agents creating or pushing any v* tag without the owner's explicit written delegation; agents publishing releases or crates; agents editing review ledgers, allowed_signers, sign-off files or verified_by fields.
- Counting agent-written reviews, cargo-vet certifications or second-agent QA as the human review gate.
- Report or README wording such as 'quantum-safe', 'compliant', 'FIPS validated', 'certified' or 'audited'.
- Enabling any G-CRYPTO feature by default without a human ledger entry.
- Rust FFI (`unsafe`) to C providers; C providers run out of process only.
- A hosted Studio or any service that stores organisations' weakness maps.
- RustCrypto ml-kem/ml-dsa/slh-dsa (pre-1.0, unaudited) used outside aegisq-bench.

## Risks

- OpenSSL 3.5 may not expose deterministic seed or entropy parameters for every ML-KEM, ML-DSA or SLH-DSA operation. Mitigation: the 04-09 spike comes first, and unsupported operations are reported as skipped with reasons, never faked.
- The OpenSSL source build makes CI slow or flaky. Mitigation: a pinned tarball, a cache keyed on the pins, a separate job, and debian:trixie as the documented fallback. Flakiness is treated as a blocker.
- The SHA-256 object-format repository breaks actions/attest-build-provenance or release tooling. Mitigation: an rc.1 rehearsal, with the fallback of SHA256SUMS plus a cosign keyless signature.
- tree-sitter grammar crate versions are ABI-incompatible with tree-sitter 0.27. Mitigation: the lead checks in the 06-00 scaffold before agents start, and pins compatible versions or bumps tree-sitter together with every grammar.
- C grammar or C harness crashes (aborts or segfaults) are not caught by catch_unwind. Mitigation: size caps, the 750 ms budget, fuzzing, ASan for the C harness, and the --no-syntax and pure-Rust builds, all documented in T5b and T29.
- SLH-DSA full-set runtime makes the acvp-full job too long. Mitigation: release mode, a recorded duration, a timeout, and the embedded subset limited to 'f' variants plus one 's' per hash family.
- AI-written timeline dates or classification entries are wrong. Mitigation: a source URL and a quoted sentence per entry, verified_by gated at rc, the classification snapshot plus human sign-off, and nothing shipped as a default.
- Corpus labels are biased by the agents that write the rules. Mitigation: a separate labelling session, a held-out split, a human spot-check, and a no-regression gate instead of an absolute threshold.
- Parallel agents conflict on shared files (main.rs, lib.rs, Cargo.lock). Mitigation: the cmd/ and ast/ splits, wave scaffolds, the dependency freeze per wave, and lead-only files.
- A '1.0' label is read as audited or production cryptography. Mitigation: REVIEW_STATUS.md, a wording grep test, a 'not an audit / not FIPS 140-3 validation' statement, and no Gateway or Vault code in the tree.
- Owner-side enforcement (tag rulesets, the release environment) is not configured, so an agent could technically push a tag. Mitigation: the owner configures these before v0.4 closes (see questions); until then the workflow rules forbid it and the lead reports every tag on the remote.
- Human reviewer availability delays 1.0 indefinitely. Mitigation: agents reach rc.N with a complete packet, and the review scope is limited to the classification snapshot, the threat model, allow-list semantics and signing design.
- Repository-hosted large fixtures (JAR, ELF, OCI) bloat history. Mitigation: tiny generated fixtures with committed generator scripts, plus a per-fixture size cap.

## Decisions for the owner (defaults apply until answered)

- Who is the named human reviewer for 10-01: a cryptographer for the taxonomy and signing design, and a security reviewer for the threat model, allow-list and parsers? Is an external security assessment or pentest required for 1.0? Default: 1.0 requires the human sign-off. If no external assessment is done, SECURITY.md keeps the 'no external security review' statement.
- Will you configure a repository ruleset restricting v* tag creation to you, and a `release` GitHub Environment with you as required reviewer, before v0.4 closes? Default: yes, requested at the v0.4 handoff; until then agents follow the written rule.
- Do you delegate creation of pre-1.0 tags (v0.4.0 to v0.9.0 and 1.0.0-rc.N) to the lead agent, in writing? Default: no. The lead reports 'ready to tag' with a SHA and continues on X.Y+1.0-dev.
- Signature format for report verification: SSHSIG through the ssh-key crate (works with hardware tokens and KMS-backed ssh-agents), with Sigstore bundles verified by an external cosign? Is a classical (Ed25519/ECDSA) signature on PQC evidence acceptable until standard tooling supports ML-DSA? Default: yes to both, behind experimental-signing.
- Is keyless Sigstore signing and GitHub build provenance on GitHub-hosted runners acceptable, given the ephemeral key lives on general-purpose compute but is not a long-lived production key? Default: yes, recorded in SECURITY.md.
- Which regulatory timelines go into the example packs, and who fills verified_by? Default: NIST IR 8547 draft/final, CNSA 2.0 and the EU coordinated roadmap, verified by you or a named delegate.
- Publishing: is the name 'AegisQ' cleared for GitHub releases, and do you want crates.io publication? Default: GitHub draft releases only; all crates publish = false.
- OpenSSL 3.5 in CI: is building a pinned source tarball acceptable, or do you prefer a debian:trixie container? Default: pinned source build with cache; trixie as fallback.
- Which corpus repositories may be used (licences and the bank-like profile), and who does the human spot-check of labels? Default: permissively licensed public repos pinned by commit; you spot-check 50 labels.
