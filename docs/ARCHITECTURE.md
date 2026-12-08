# Architecture

AegisQ's long-term goal is a cryptographic-agility platform. Version 0.1 builds the foundation every later component depends on: knowing **what cryptography exists, where it is, what it is used for, and how urgent each piece is**.

## Data flow

```
   files on disk (read-only)          local images (scan --image), named
             │                        KMS exports (scan --kms-export)
             │                                       │
             ├─ binary::dispatch (by magic bytes, before the binary skip):
             │    zip/JAR/WAR/EAR ── binary/archive.rs + jar.rs (class
             │                       constants, key stores by magic)
             │    ELF/PE ─────────── binary/elf_pe.rs (linked crypto
             │                       libraries, imports, PEM headers)
             │    tar/gzip/OCI ───── binary/oci.rs (layers, whiteouts)
             │    in memory, never extracted; binary::Limits (512 MiB,
             │    100k entries, 100:1, depth 3); each member goes back
             │    through scan_bytes_in at depth+1 ──┐
             │                                       │ (members)
             ├─ kms::scan (allow-listed fields only, typed serde):
             │    .tf / *.tfstate (opt-in) ─ kms/terraform.rs
             │    AWS/GCP/Azure CLI JSON ─── kms/cli_json.rs
             │    names → aegisq-core kms_names
             ▼                                       ▼
        ┌──────────────┬──────────────────────────────┐
        ▼              ▼              ▼               ▼
   source rules   TLS/SSH config   PEM/DER/SSH     manifests
   (10 languages, (nginx, httpd,   certificates,   (Cargo, npm,
   syntax-aware    openssl.cnf,    public keys,    PyPI, Go,
   for 6)          sshd_config)    private-key     Maven/Gradle)
                                   headers
        └──────────────┬──────────────────────────────┘
                       │          aegisq-probe (allow-listed endpoints only):
                       │          TLS handshakes per group, SSH KEXINIT
                       │◄─────────────────────────────────────────────
                       ▼
          Finding { asset, algorithm, usage, location, evidence, detector }
                       │                       ▲
                       │       aegisq-core: identify("SHA256withECDSA"),
                       │       from_oid("2.16.840.1.101.3.4.3.18"), ...
                       ▼
          aegisq-policy: assess(finding, policy)
            status → Mosca horizon → exposure F_Z(h) → priority, score,
            rationale, recommendation
                       │
                       ▼
          aegisq-report: CBOM · SARIF · Markdown · JSON · text
                       │
                       ▼
          aegisq diff, aegisq policy check: JSON reports or CBOMs (read
          back by cbom_in) → resolved / new / worsened / improved /
          suppressed, matched by fingerprint; policy violations
```

## Crates

| Crate | Responsibility | Notes |
|---|---|---|
| `aegisq-core` | Algorithm taxonomy and finding model | `identify_all` parses plain names, JCA strings, OpenSSL/IANA cipher suites, TLS groups, SSH names, JOSE ids. `from_oid` maps PKIX OIDs, including ML-DSA, SLH-DSA and ML-KEM. `sizes`: the published key, ciphertext and signature sizes of every ML-KEM, ML-DSA and SLH-DSA parameter set (constants only). No dependencies beyond `serde` |
| `aegisq-discovery` | Scanners | Line-based regex rules, refined by tree-sitter syntax analysis for Python, Java, Go, TypeScript/TSX, JavaScript, C# and Rust (`ast/`: multi-line calls, constant propagation, string/comment filtering; `ast/mod.rs` holds the size cap, the parse budget and the iterative walks, and one module per grammar implements the `Syntax` trait: the tree-sitter language, call, string and comment node kinds, the constant-assignment matcher and a rule table; `ast/wrappers.rs` follows wrapper functions one level deep for every grammar), a small config parser per dialect, `x509-parser` for certificates. Never follows symlinks, skips binaries and files over 2 MiB, and excludes vendored and build directories by default. Artefacts: `binary/` recognises archives, executables and image layers by magic bytes before the binary-file skip and hands them to `jar.rs`, `elf_pe.rs` or `oci.rs`, all bounded by `binary/limits.rs` (512 MiB decompressed per scan, 100,000 entries per artefact, 100:1 ratio, depth 3, 2 MiB text members, 64 MiB artefacts; in memory, never extracted). `jar.rs` (JAR, WAR, EAR) walks zip archives with `binary/archive.rs` (central directory one entry at a time, members inflated chunk by chunk against the caps, encrypted members skipped) and sends each member to the class-file constant-pool reader (String and Class constants only; JCA-shaped literals through the taxonomy), the key-store sniffer (JKS, JCEKS, PKCS#12 by magic or DER prefix) or back through `scan_bytes_in` one level deeper, so text members and nested archives get the same rules as files; findings are located at `archive!member`. `elf_pe.rs` reads ELF and PE files with `object` (headers, the library list, imported symbols and their GNU symbol versions, read-only sections) into library-level findings (`binary.linked-library`, `binary.imported-symbol`: linked, usage unknown) and passes PEM headers in read-only data to the PEM rules, header only for private keys. `oci.rs` walks tar and gzip-compressed tar with `tar` (header checksums verified, GNU long names and PAX records capped, links recorded and never followed) and `flate2`, as a stream charged against the caps, and sends each member through `jar.rs`'s member path; it also reads container images from local paths for `aegisq scan --image` (an OCI layout directory or tarball, or a `docker save` tarball: `index.json`, manifests and `manifest.json` capped at 1 MiB, 64 manifests and 1,024 layers), walks the layers in manifest order, labels findings `image!<layer digest>!<path>`, and applies whiteouts and replacements logically (a hit from a file a later layer deletes is kept with a note). KMS: the `kms/` hook hands `.tf` files to `terraform.rs`, which parses them with `hcl-rs` and reads `aws_kms_key`, `google_kms_crypto_key`, `azurerm_key_vault_key` and `tls_private_key` resources through an attribute allow-list per type, mapping key specs and usages through `aegisq_core::kms_names` (findings `terraform.<type>`); `*.tfstate` is skipped in `scan_bytes_in` before any rule reads it, or with `--include-tfstate` deserialised into typed structures that name only the allow-listed attributes. The hook hands `.json` files to `cli_json.rs`, which recognises `aws kms describe-key`, `gcloud kms keys list` and `az keyvault key show` output by shape (`list-keys` and `az keyvault key list` output give a warning: no specs), deserialising each array item in turn through hand-written `serde` visitors into structures that name only the allow-listed fields (findings `kms-cli.<aws|gcp|azure>`, no line); files named with `scan --kms-export` are matched by canonical path during the walk, or read after it, and go to `cli_json::scan_export` first (UTF-16 with a byte-order mark decoded); a named file in the tree that is not an export then gets the ordinary rules |
| `aegisq-policy` | Risk engine | `mosca`: piecewise-linear CRQC CDF and the three exposure horizons. `config`: `aegisq.toml` with glob scopes. `risk`: status → priority → recommendation. `rules`: the declarative rule files of `policy check` ([POLICY.md](POLICY.md)), parsed with a size cap and `deny_unknown_fields`, and evaluated over assessed findings on a given date into violations, pending deadlines, waivers and suppressions; private-key findings are always a violation of the built-in `aegisq.private-key` rule, and a waiver that names key material is rejected at load |
| `aegisq-probe` | Live probing | `allow`: the allow-list (exact host and port only). `tls`: rustls with AWS-LC, one `ClientConfig` per handshake so each offers a chosen set of groups; certificates are recorded through a verifier that skips trust validation but still checks handshake signatures. `ssh`: banner exchange and a bounded KEXINIT parser. `tls_findings` and `ssh_findings` are pure functions from an observation to findings, tested without a network |
| `aegisq-bench` | Known-answer tests | `acvp`: ACVP `internalProjection.json` vector sets. `provider`: the `Provider` trait, whose operations each answer a value, a rejection, or *unsupported* with a reason, so a provider claims only what its public API offers; it covers ML-KEM, ML-DSA and SLH-DSA (aws-lc-rs 1.19 does not expose SLH-DSA). `providers`: aws-lc-rs and RustCrypto `ml-kem`/`ml-dsa`/`slh-dsa`, and `providers/external.rs`, which speaks the out-of-process provider protocol ([PROVIDER_PROTOCOL.md](PROVIDER_PROTOCOL.md)) with a child process started by `bench kat --provider-cmd`: requests are written and responses read on their own threads, so each response has a timeout, lines are capped at 1 MiB, the envelope is parsed with `deny_unknown_fields`, and a crash, hang or malformed line stops the provider so its remaining cases fail. A provider that holds ML-KEM decapsulation keys only in seed form may answer key generation with the encapsulation key alone; those cases are labelled *keyGen (ek only)*. `kat`: runs every case against every provider, with one module per algorithm (`kat/mlkem.rs`, `kat/mldsa.rs`, `kat/slhdsa.rs`); for key checks, a key counts as accepted when it can be imported *and used*, since AWS-LC checks keys on use. Vectors: a trimmed subset embedded at a pinned commit (`vectors/MANIFEST.json`; for SLH-DSA every 'f' parameter set plus one 's' case per hash family, because 's' signing is slow), or full sets from a directory. The dev profile optimises `aegisq-bench`, `slh-dsa` and the hash crates it runs, so the SLH-DSA subset stays fast under `cargo test`. `measure` (`bench sizes`): cross-checks `aegisq_core::sizes` against provider output lengths (aws-lc-rs through its own API, other providers through the trait with fixed inputs; a difference fails, an unexposed operation is skipped) and counts the bytes of a rustls TLS 1.3 handshake per group with a `Counting` `Read + Write` wrapper over in-memory pipes, with a throwaway Ed25519 certificate of fixed serial so the counts are deterministic. Tests include negative controls and the rustls ↔ Go and rustls ↔ OpenSSL 3.5 interop matrices (OpenSSL runs as a separate `openssl` process, built from a pinned tarball by `scripts/build_openssl.sh`) |
| `aegisq-report` | Output and comparison | The CBOM uses CycloneDX 1.6 `cryptographic-asset` components. AegisQ risk data lives in namespaced `properties`, so the document validates against the official schema. Every occurrence carries its finding's fingerprint and assessment (`aegisq:fingerprint` and `aegisq:occurrenceIdentity` properties, one pair per occurrence, since CycloneDX occurrences hold no properties). `cbom_in` reads a CBOM back into the same snapshot model as a JSON report: AegisQ's own exactly, other tools' best effort (identity from `bom-ref`, algorithm and location; AegisQ's classification and default assumptions), through typed structures that leave key-material `value`, `id`, `securedBy` and `additionalContext` unread, with a 32 MiB cap. `diff` compares two JSON reports or CBOMs (told apart by content) by finding fingerprint. `attest` (feature `signing`, enabled by the CLI's non-default `experimental-signing`; UNREVIEWED) builds in-toto Statement v1 documents over a report's exact bytes and verifies SSHSIG signatures made outside AegisQ through the RustCrypto `ssh-key` crate (Ed25519 and ECDSA P-256, version 1, namespace `aegisq-report`) against a strict subset of OpenSSH's allowed-signers format; it never signs and refuses private-key input ([design/signing.md](design/signing.md)). `schema` generates the JSON Schemas of the native report and diff formats from their types (schemars, draft 2020-12), committed in `schemas/aegisq-*.v1.schema.json` and kept current by a drift test; `aegisq-bench`'s `schema` does the same for the bench formats |
| `aegisq-cli` | `aegisq` binary | `scan` (a directory, or `--image` for a local container image; never a registry), `probe`, `bench kat`, `bench sizes`, `diff`, `policy check`, `classify`, `mosca`; with the non-default `experimental-signing` feature also `attest`, `verify` and `diff --require-signed` (`cmd/attest.rs`), outside the stability contract. `main.rs` holds only the clap command enum and the dispatch; each subcommand's arguments and `run` live in `cmd/<name>.rs`, and `cmd/mod.rs` holds the shared report output (`emit`, `write_out`) and policy loading. Exit codes: 0 ok, 1 gate hit (`--fail-on`, `diff --fail-on-new`, a `policy check` violation, a failed known-answer test, a provider output length that differs from the published size), 2 error, including a target outside the allow-list. Features `ast`, `probe` and `bench` are on by default; without them the binary is pure Rust. `tests/cli_contract.rs` pins every subcommand's flags, defaults and possible values as `--help` prints them, the exit codes, and that `diff` reads the reports of earlier releases (`tests/compat/<version>/`) |

## Key modelling decisions

**Syntax analysis refines the rules; it does not replace them.** For Python, Java, Go, TypeScript and JavaScript, `ast/` renders each multi-line call, and each call that passes a resolvable constant, as one logical line, which the same pattern rules scan before the physical line. A match in a rendered call must start in the callee, so nested calls are not reported twice. TypeScript and JavaScript object literals are option bags: in a call they are part of the call's logical line and a match may also start at one of their property keys; elsewhere a multi-line one is a logical line of its own. Their keys are then dropped from physical-line matching, so a property such as `modulusLength: 2048` is reported once, together with the `name` that says which scheme it belongs to. A call to a wrapper function of the same file (one that passes a parameter straight into a call the rules recognise) with a literal or constant argument gets that body call, rendered with the value, as a logical line at the line of the call; one level only, at most 256 (wrapper, body call) pairs per file, and only where the value makes the rules report something they would not report without it. On physical lines, matches that start inside a string or comment are dropped. When parsing fails or exceeds its budget, the file gets line rules only and the scan records a warning. One rule set serves both paths, and every other language keeps working unchanged.

**Usage is first-class.** The same RSA key is a harvest-now-decrypt-later problem when it wraps archive keys, and a much smaller one when it signs short-lived tokens. Rules record usage when the API reveals it (`Signature.getInstance` means authentication, `KeyAgreement` means key establishment). When usage is unknown, the risk engine assumes the worst case (confidentiality) and says so in the rationale.

**Protocol findings describe what is offered.** A TLS groups list `X25519MLKEM768:X25519` produces one protocol finding (`pq_offered`, `classical_offered`) and one algorithm finding per group. Classical groups listed after a hybrid are marked `fallback` and downgraded one priority level: they are negotiated only with peers that lack post-quantum support.

**Probes measure negotiation, and look for the gap.** A configuration says `X25519MLKEM768` is offered; a probe asks whether a PQ-capable client gets it. Each group is first tried alone, which shows what the server accepts. A second handshake offers what a current browser offers (X25519MLKEM768 first, then X25519 and P-256), and its result sets `pq_offered`: the live protocol finding reports what mainstream clients get, not what some client could get. When that client does not get a hybrid, the finding says which of three cases applies, because each has a different fix:

- *silent downgrade*: the server accepts a hybrid the client offered, alone, but chose a classical group (server preference order or a TLS-terminating middlebox);
- *hybrid the client does not offer*: for example SecP256r1MLKEM768 without X25519MLKEM768 (enable X25519MLKEM768);
- *the combined handshake failed* while single-group handshakes succeeded, which is what a large ML-KEM ClientHello tripping a middlebox looks like.

Accepting TLS 1.2 sets `classical_offered`, because TLS 1.2 has no standardised PQ key exchange, and a group negotiated only over TLS 1.2 is still listed.

**Known-answer tests never turn "cannot test" into "passed".** A provider answers *unsupported* for operations its API cannot express (seeded ML-KEM key generation in aws-lc-rs, deterministic signing, HashML-DSA), and the report lists those as skipped with the reason. Hedged signatures cannot match a vector, so they are not compared. A negative-control test alters every expected value in the embedded vectors and requires every previously passing case to fail, so a comparison that silently stopped running would be caught.

**Certificates use their validity window.** A leaf that expires in a year has an authentication horizon of one year. A 20-year root CA is bounded by the migration time instead.

**Fingerprints, not line numbers.** Each finding gets a fingerprint: a hash of its path, detector, asset name, algorithm and usage, plus its position among identical findings in the same file. `aegisq diff` and SARIF `partialFingerprints` use it, so moving code does not look like fixing and re-introducing it.

**Suppressions are flags, not deletions.** `aegisq:ignore` sets `Finding.suppressed` to the reason. Every writer filters on `AssessedFinding::is_active()` for counts and gates, and still shows the suppressed finding somewhere a reviewer will see it.

**Merged components in the CBOM, identity per occurrence.** All occurrences of one algorithm become one `algorithm` component with `evidence.occurrences`, and all manifests that name one library one `library` component. The component's `aegisq:priority` is that of its worst occurrence; each occurrence's own fingerprint, usage, priority, status and scope travel in its `aegisq:occurrenceIdentity` property, so reading the CBOM back loses no finding.

## Build and supply chain

Every crate root is `#![forbid(unsafe_code)]`; C code enters only through the optional `ast`, `probe` and `bench` features, and a CI job checks that the CLI without default features, and with only `experimental-signing`, has no C dependencies. `deny.toml` sets the licence, advisory, source and ban policy (RustCrypto `ml-kem`, `ml-dsa` and `slh-dsa` are allowed only under `aegisq-bench`). CI is split into lint, test, pure-rust, msrv (Rust 1.90), deny, cbom and acvp-full jobs, plus interop-openssl35, which builds OpenSSL 3.5 from a tarball pinned by SHA-256 in `tools/interop/PINS.toml` (cached on the pins and the build script) and runs the rustls ↔ OpenSSL tests, and builds the OpenSSL 3.5 KAT harness (`tools/providers/openssl35`, normally and with ASan/UBSan) to run its tests and the full ACVP sets through it; `scripts/verify.sh` runs the same gates locally. A `corpus` job measures the scanner's precision and recall on the labelled corpus in `tests/corpus/` (pinned package archives fetched by `scripts/corpus.py`, hand-written labels, a held-out split) and fails on any fall from the committed `BASELINE.json` (`scripts/corpus_eval.py`; method in [tests/corpus/README.md](../tests/corpus/README.md)). CBOMs are validated offline against the CycloneDX schemas vendored in `schemas/cyclonedx/`, each pinned by SHA-256, and the cbom job also validates the bank's JSON report, a diff, both bench reports and the v0.4.0 compat report against the published `schemas/aegisq-*.v1.schema.json` (`scripts/validate_report.py`).

`fuzz/` is a cargo-fuzz project outside the workspace (it needs a nightly toolchain). Each parser of untrusted input has a `#[doc(hidden)] pub fn fuzz_*(&[u8])` in its crate's `fuzz` module (discovery, probe, bench, report and policy) that runs the parser and checks its invariants; the fuzz targets are one-line wrappers around them, and `crates/aegisq-cli/tests/fuzz_corpus.rs` replays the committed corpora (`fuzz/corpus/<target>/`, seeds and crash regressions) through the same functions on stable in every test run. `.github/workflows/fuzz.yml` fuzzes every target for 10 minutes nightly and, on push, the targets whose crates changed for 30 seconds, uploading crash inputs and a run-hours ledger ([fuzz/README.md](../fuzz/README.md)).

## Review gates

What AegisQ calls each algorithm is pinned by `crates/aegisq-core/tests/classification_snapshot.rs`, which renders the whole classification (every constructor in `algorithm.rs`, the `identify_all` spellings and the `from_oid` mappings) into `tests/snapshots/classification.txt` and fails on drift; the file is only ever regenerated on purpose. That snapshot and the files behind untrusted-input parsing and network behaviour are the gated paths of [REVIEW_GATES.md](REVIEW_GATES.md). `scripts/check_review_gates.py` hashes them and compares the hashes with the owner-only ledger `docs/reviews/LEDGER.toml`; CI runs it as a warning. [REVIEW_STATUS.md](REVIEW_STATUS.md) lists the review state of every component that uses cryptography.

## Extending

- **A new source rule** is one line in `RULES` (`crates/aegisq-discovery/src/source.rs`). Rules are ordered most-specific first. On each line, the first rule to report an algorithm family wins.
- **A new algorithm name or OID** goes into `identify_all` or `from_oid` (`crates/aegisq-core/src/algorithm.rs`), with a unit test, and into the inputs of the classification snapshot. Regenerate the snapshot on purpose; if anything becomes `hybrid-pq` or `quantum-resistant`, follow [REVIEW_GATES.md](REVIEW_GATES.md).
- **A new library** is one entry in `KNOWN` (`crates/aegisq-discovery/src/deps.rs`).
- **A new subcommand** is a module in `crates/aegisq-cli/src/cmd/` with its clap `Args` and a `run` function, plus one variant and one dispatch arm in `main.rs`.
- **A new known-answer-test algorithm** is a module in `crates/aegisq-bench/src/kat/` that turns one ACVP test case into `Provider` calls, plus one arm in `kat::run_case`. Provider operations default to *unsupported* with a reason, so existing providers need no change. An operation that out-of-process providers should offer also needs a request in `providers/external.rs` and a row in [PROVIDER_PROTOCOL.md](PROVIDER_PROTOCOL.md).
- **A provider in another language** is a program that speaks [PROVIDER_PROTOCOL.md](PROVIDER_PROTOCOL.md), run with `bench kat --provider-cmd`; it needs no Rust code (see `tools/providers/go-mlkem`, and `tools/providers/openssl35`, a C harness over OpenSSL 3.5's EVP API).
- **A new output format** reads `aegisq_report::Report`. Keep its collections in a canonical order (no hash-map iteration, no discovery-order ties), take time only from `Report::generated`, and add it to the golden files in `crates/aegisq-cli/tests/golden/`, so `--reproducible` stays byte-identical.

## Where this goes next

The target platform described in the vision (Gateway, Vault, Agility & Policy, Chain, Bench, Studio) builds on this inventory:

- **Migration**: `aegisq diff` (in `aegisq-report/src/diff.rs`) already compares two scans by fingerprint, from JSON reports or CBOMs (other tools' best effort), and with `experimental-signing` can refuse unsigned inputs. Next the signing design needs its human review.
- **Agility & Policy**: `aegisq policy check` already evaluates declarative rules with deadlines and waivers ([POLICY.md](POLICY.md)) over JSON reports or CBOMs. Example regulatory timeline packs (NIST IR 8547, CNSA 2.0, the EU coordinated roadmap) live in `examples/policies/` as unverified, editable data that is never loaded by default; an owner must verify each entry before relying on it.
- **Gateway** and **Vault** consume the inventory to decide what to wrap first.

See [ROADMAP.md](ROADMAP.md).
