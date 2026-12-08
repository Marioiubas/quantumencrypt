# Fuzzing

Coverage-guided fuzzing (cargo-fuzz, libFuzzer) of the parsers that read untrusted input: scanned files, SSH, SMTP, LDAP and PostgreSQL servers, TLS servers' replies to the legacy-version check, SOCKS5 proxies' replies, the probe allow-list, ACVP vector files, out-of-process provider responses, reports, CBOMs, policy files, and the allowed-signers files, statements and signatures of `experimental-signing`. This directory is a cargo-fuzz project outside the AegisQ workspace, because cargo-fuzz needs a nightly toolchain; nothing in it is part of the `aegisq` binary.

## How it fits together

- Each crate that owns a parser has a `#[doc(hidden)] pub mod fuzz` with one `pub fn fuzz_*(data: &[u8])` per parser. The function runs the parser and checks the invariants that must hold for every input; a violation panics, which libFuzzer reports as a crash. These are not part of the library API.
- `fuzz_targets/<target>.rs` is a one-line libFuzzer wrapper around that function, with `#![forbid(unsafe_code)]` (the `fuzz_target!` macro supplies the entry point libFuzzer calls).
- `corpus/<target>/` holds committed inputs: `seed-*` files written from the repository's examples by `seed_corpus.py`, and `regression-*` files for every crash found. `crates/aegisq-cli/tests/fuzz_corpus.rs` replays them through the same functions on stable Rust in every `cargo test` run, and checks that every target has a corpus, a `fuzz_targets/` file that calls its entry point and a `[[bin]]` in `Cargo.toml`.
- `.github/workflows/fuzz.yml` runs every target for 30 minutes each night (and on demand), keeping each target's grown corpus in the Actions cache, and a 30-second smoke run of the targets whose crates a push changed (`select_targets.py`). On Sundays it also minimises each grown corpus (`cargo fuzz cmin`), saves it back to the cache and uploads it (`fuzz-corpus-<target>`). Every run uploads crash inputs and a run-hours ledger (`fuzz-run-hours`, written by `ledger.py sum`) as artefacts.
- `ledger.py` keeps the account of fuzzing time: `run` fuzzes every target locally and writes a ledger, `sum` turns a run's records into one, and `status` regenerates [STATUS.md](STATUS.md) from the ledgers kept in `ledgers/` (local runs, and the workflow's artefacts once downloaded). 1.0 needs 24 CPU-hours per target with no open crash.

## Targets

| Target | Entry point | Parser | Invariants checked besides "no panic" |
|---|---|---|---|
| `material_pem` | `aegisq_discovery::fuzz::fuzz_pem` | `material::scan_pem_text` | Evidence is redacted and bounded; no line of a private key's body reaches its finding |
| `material_der` | `aegisq_discovery::fuzz::fuzz_der` | `material::scan_der` | At most one finding; evidence redacted |
| `material_ssh_keys` | `aegisq_discovery::fuzz::fuzz_ssh_public_keys` | `material::scan_ssh_public_keys` | Evidence redacted |
| `config_tls` | `aegisq_discovery::fuzz::fuzz_config_tls` | `protocols::scan_tls` (nginx, Apache httpd, `openssl.cnf`) | Evidence redacted |
| `config_ssh` | `aegisq_discovery::fuzz::fuzz_config_ssh` | `protocols::scan_ssh` (`sshd_config`, `ssh_config`) | Evidence redacted |
| `deps_manifest` | `aegisq_discovery::fuzz::fuzz_manifest` | `deps::scan_manifest` (the first byte picks the manifest kind) | Only library findings; evidence redacted |
| `suppress_apply` | `aegisq_discovery::fuzz::fuzz_suppress` | `suppress::apply` (the first byte picks the file kind) | A private-key finding is never suppressed; the count returned matches; reasons have no control characters |
| `probe_ssh` | `aegisq_probe::fuzz::fuzz_ssh_server` | An SSH server's banner and KEXINIT, as `aegisq probe` reads them | Only SSH-2.0/1.99 banners accepted; findings located at the endpoint; no control characters |
| `smtp_reply` | `aegisq_probe::fuzz::fuzz_smtp_reply` | `starttls::parse_reply` on the whole input, then an SMTP STARTTLS exchange (`starttls::smtp::starttls`) against a server played from the input (the first byte sets the read size, then two big-endian lengths split the greeting, the EHLO reply and the STARTTLS reply) | An accepted reply has a code from 200 to 559 and 1 to 64 lines without control characters; the client sends only `EHLO aegisq-probe` and then `STARTTLS`, exactly, the latter only after a 250 reply advertising it, and succeeds only after both; errors are bounded and free of control characters |
| `ldap_ber` | `aegisq_probe::fuzz::fuzz_ldap_ber` | `starttls::ldap::parse_response` (the bounded BER parser) on the input after its first byte, then the LDAP StartTLS exchange (`starttls::ldap::starttls`) and the PostgreSQL SSLRequest exchange (`starttls::postgres::starttls`) against a server that answers with those bytes (the first byte sets the read size) | The parser never waits for more than 8 KiB; a parsed response has a message ID and result code from 0 to 2^31-1 and a printable diagnostic of at most 80 characters; each client sends exactly its one documented request; LDAP succeeds only on a whole success response to message ID 1 and PostgreSQL only on a lone `S`, with nothing read after it; errors are bounded and free of control characters |
| `allow_list` | `aegisq_probe::fuzz::fuzz_allow_list` | `AllowList::from_toml` | Every entry is one exact host (no wildcard, range, URL or path) and a non-zero port, with an address pin that names one host; every proxy a target uses is an exact `[[proxy]]` entry of the same file, with credentials named only by environment variable; no endpoint is listed twice; selecting an entry by its own name gives exactly that entry ([docs/ALLOWLIST.md](../docs/ALLOWLIST.md)) |
| `acvp_json` | `aegisq_bench::fuzz::fuzz_acvp` | `VectorSet::from_json`, the case accessors and the known-answer-test loop, against a provider that supports nothing | One result per case and never a pass |
| `external_reply` | `aegisq_bench::fuzz::fuzz_external_reply` | The provider protocol of `bench kat --provider-cmd`: `read_line` (the first byte sets the line cap), `parse_reply`, and a whole `External` session (handshake and operations) answered by the lines | No line longer than the cap; a reply to another request id (or none) is never accepted and stops the provider; the name is `external:` and `[A-Za-z0-9._-]{1,40}`; every reason, error and the about line reaching a report has no control characters and is bounded |
| `snapshot_json` | `aegisq_report::fuzz::fuzz_snapshot_json` | `Snapshot::from_json` and `Snapshot::from_bytes` | A snapshot diffed with itself shows no change; every diff format renders |
| `cbom_in` | `aegisq_report::fuzz::fuzz_cbom_in` | `cbom_in::read` | As above, and no `relatedCryptoMaterialProperties.value` reaches any output |
| `attest_allowed_signers` | `aegisq_report::fuzz::fuzz_allowed_signers` | `AllowedSigners::parse` (feature `signing`) | Every entry has principals, an Ed25519 or ECDSA P-256 key, and no options or one exact `namespaces` list naming `aegisq-report` (with case); errors name a line, never its content |
| `attest_verify` | `aegisq_report::fuzz::fuzz_attest_verify` | `check_statement` and `verify_sshsig` (feature `signing`) against the TEST ONLY keys and reports of `crates/aegisq-cli/tests/fixtures/signing/` (the first byte picks a signature over either report, or a length-prefixed statement and its signature) | Nothing verifies but a committed valid signature over its own message; an accepted statement is UTF-8 and names the report's digest; errors are printable and bounded |
| `policy_rules` | `aegisq_policy::fuzz::fuzz_rules` | `RuleSet::from_bytes` | On every date, a private key is a violation of `aegisq.private-key` and no rule waives or suppresses it |
| `policy_config` | `aegisq_policy::fuzz::fuzz_config` | `Policy::from_toml` (`aegisq.toml`) | Exposure probabilities lie in [0, 1] over finite horizons; scores at most 100 |
| `data_policy` | `aegisq_policy::fuzz::fuzz_data_policy` | `data::format::parse` (unified data-policy documents and waiver files, `experimental-data-policy`) and `data::lint::lint` on several dates, alone and against itself as parent | The SHA-256 is that of the input; a project never carries waivers or kill-switch operators; endpoints, server names and approved hosts are exact; a declaration past `review_by` reads as `unknown` retention and training use in the library and in lint output; lint findings are bounded and free of control characters |
| `ast_ts` | `aegisq_discovery::fuzz::fuzz_ast_ts` | `ast::analyze` and the source rules for TypeScript, TSX and JavaScript (the first byte picks the grammar): the tree-sitter parse, the walks, call and object-literal rendering | Every rendered line is at most 2000 bytes, sits on a line of the file, and its key and string ranges lie inside it on character boundaries; findings are redacted and located on a line of the file |
| `ast_csharp` | `aegisq_discovery::fuzz::fuzz_ast_csharp` | `ast::analyze` with tree-sitter-c-sharp (C runtime and grammar), then a `.cs` scan with syntax analysis | Rendered calls stay inside their own text; resolved constants come from lines of the file; evidence redacted; at most one analysis or fallback per file |
| `ast_rust` | `aegisq_discovery::fuzz::fuzz_ast_rust` | `ast::analyze` with tree-sitter-rust (C runtime and grammar), then a `.rs` scan with syntax analysis | As for `ast_csharp` |
| `ast_python` | `aegisq_discovery::fuzz::fuzz_ast_python` | `ast::analyze` with tree-sitter-python (C runtime and grammar), then a `.py` scan with syntax analysis | As for `ast_csharp` |
| `ast_java` | `aegisq_discovery::fuzz::fuzz_ast_java` | `ast::analyze` with tree-sitter-java, then a `.java` scan with syntax analysis | As for `ast_csharp` |
| `ast_go` | `aegisq_discovery::fuzz::fuzz_ast_go` | `ast::analyze` with tree-sitter-go, then a `.go` scan with syntax analysis | As for `ast_csharp` |
| `ast_wrappers` | `aegisq_discovery::fuzz::fuzz_ast_wrappers` | `ast::analyze` with one-level wrapper following (`ast/wrappers.rs`) in every parsed grammar (the first byte picks Python, Java, Go, TypeScript, TSX, JavaScript, C# or Rust), then a scan with syntax analysis | As for `ast_csharp`, and every value substituted into a rendered line, and the wrapper and parameter a note names, is text of the file |
| `jar` | `aegisq_discovery::fuzz::fuzz_jar` | `binary::jar` over the in-memory zip walker `binary::archive` (JAR, WAR, EAR): the central directory, inflation within scaled-down `binary::Limits`, class-file constant pools (also parsed on their own when the input starts with `CAFEBABE`), key-store magic, nested archives and text members | A private-key finding comes only from a PEM header line (`pem.private-key`) or a key store's magic or DER prefix (`jar.keystore`) and carries nothing else; evidence redacted; member paths and warnings free of control characters; the decompressed-byte cap holds and the nesting depth is restored |
| `oci` | `aegisq_discovery::fuzz::fuzz_oci` | `binary::oci` with the `tar` crate and `flate2`: tar headers (checksums verified), GNU long names and PAX records, links and whiteouts, gzip inflation within scaled-down `binary::Limits`, OCI and `docker save` image manifests, and layer members through the same rules as the `jar` target (input starting with the gzip magic is read as gzip, anything else as tar) | As for `jar`, and in plain tar input no line of a private key's body reaches a private-key finding; member findings are labelled inside the archive (`fuzz.tar!...`) |
| `hcl` | `aegisq_discovery::fuzz::fuzz_hcl` | `kms::terraform`: a `.tf` file through `hcl::edit`'s parser and the KMS resource allow-list, and the same bytes as Terraform state (JSON into typed structures, with `include_tfstate`, through `scan_bytes_in`) | Findings only from `terraform.<type>` detectors of allow-listed types; evidence names only that type's allow-listed attributes and every quoted value is a plausible key-spec name; state findings have no line; at most 10,000 findings; evidence redacted; notes and warnings bounded, without control characters |
| `kms_json` | `aegisq_discovery::fuzz::fuzz_kms_json` | `kms::cli_json`: AWS, Google Cloud and Azure CLI JSON exports into typed structures that name only the allow-listed fields, as an auto-detected `.json` file (through `scan_bytes_in`) and as a file named with `--kms-export` (`scan_export`, which also decodes UTF-16 with a byte-order mark) | Findings only from the `kms-cli.<provider>` detectors, without a line; evidence is `key <identifier>` and that provider's allow-listed fields only, and every quoted value is a plausible key-spec name; both reads agree; at most 10,000 findings; evidence redacted; notes and warnings bounded, without control characters |
| `server_hello` | `aegisq_probe::fuzz::fuzz_server_hello` | `legacy::read_server_hello`: a server's reply to the TLS 1.0/1.1 ClientHello, as `aegisq probe` reads it (the first byte picks the version offered), and the findings made from it | At most the record header and 16 KiB of record body are read; only a ServerHello for the offered version choosing an offered cipher suite counts as accepted, and only that reaches a finding; reasons are bounded, without control characters |
| `socks_reply` | `aegisq_probe::fuzz::fuzz_socks_reply` | `socks::connect`: the SOCKS5 client of a proxied target against a proxy played from the input (the first byte picks an IPv4 pin, an IPv6 pin or a host name, whether credentials are used, and the read size; the rest is everything the proxy sends) | The client sends only the documented greeting, then the RFC 1929 request only after the proxy chose it, then the CONNECT request only after an accepted method and credentials, exactly and in order; it reads at most 266 bytes and succeeds only after a success reply; errors are bounded, free of control characters and never repeat the credentials |
| `elf_pe` | `aegisq_discovery::fuzz::fuzz_elf_pe` | `binary::elf_pe` with `object`: an ELF or PE file's library list, imports (with symbol versions) and read-only sections, and the PEM rules on headers found there | Only linked-library, imported-symbol and PEM findings, without a line; notes and warnings bounded, without control characters; no line of a private key's body reaches any finding |

`fuzz/Cargo.toml` turns on `aegisq-report`'s `signing` feature, so the two `attest_*` targets build; `fuzz_corpus.rs` replays their corpora only with the CLI's `experimental-signing` feature (`cargo test -p aegisq-cli --features experimental-signing --test fuzz_corpus`). It also turns on `aegisq-discovery`'s `ast` feature, so the `ast_*` targets run the tree-sitter C parsers (`ast_ts` for TypeScript, TSX and JavaScript, `ast_csharp` for C#, `ast_rust` for Rust, `ast_python`, `ast_java` and `ast_go` for those three, and `ast_wrappers` for all eight grammars with wrapper following); the other discovery targets still run line rules only. The TLS handshake (rustls) is not fuzzed here.

## Running locally

```sh
rustup toolchain install nightly
cargo install --locked cargo-fuzz@0.13.2
cargo +nightly fuzz build                 # every target
mkdir -p /tmp/aegisq-fuzz/material_pem    # new inputs go here, not into the committed corpus
cargo +nightly fuzz run material_pem /tmp/aegisq-fuzz/material_pem fuzz/corpus/material_pem -- -max_total_time=60
cargo test -p aegisq-cli --test fuzz_corpus   # replay the committed corpora on stable
```

Give a scratch directory as the first corpus, as above: libFuzzer writes the inputs it finds to the first directory it is given, and `fuzz/corpus/` should hold only seeds and regressions.

A local campaign over every target, with its run hours recorded:

```sh
cargo +nightly fuzz build
python3 -I fuzz/ledger.py run --seconds 300 --jobs 3 --out /tmp/aegisq-fuzz-run   # --jobs at most the free cores
cp /tmp/aegisq-fuzz-run/fuzz-run-hours.json fuzz/ledgers/<run_id>.json           # run_id is in the ledger
python3 -I fuzz/ledger.py status --write fuzz/STATUS.md fuzz/ledgers/*.json
```

`run` exits 1 if any target crashed, with the inputs in `<out>/artifacts/<target>/`. To count the workflow's runs, download each run's `fuzz-run-hours` artefact into `ledgers/` (named `<event>-<run_id>.json`) and regenerate STATUS.md the same way; `scripts/tests/test_fuzz_ledger.py` fails while STATUS.md does not match the ledgers.

## When a target crashes

1. Reproduce it: `cargo +nightly fuzz run <target> fuzz/artifacts/<target>/crash-<hash>`.
2. Copy the input to `corpus/<target>/regression-<what>` and add a unit test in the owning crate that reproduces it; both fail before the fix.
3. Fix the parser, not the check, unless the check was wrong.

## Adding a target

Add the entry point to the crate's `fuzz` module (with a unit test), `fuzz_targets/<target>.rs`, a `[[bin]]` in `Cargo.toml`, seeds in `corpus/<target>/` (through `seed_corpus.py` where they come from examples), and a row in `targets()` of `crates/aegisq-cli/tests/fuzz_corpus.rs`; that test fails until all of them exist.

## Maintenance

`fuzz/Cargo.lock` is separate from the workspace's and names the version of every AegisQ crate. After a version bump, refresh it with `cargo metadata --manifest-path fuzz/Cargo.toml --format-version 1 > /dev/null`; `fuzz_corpus.rs` fails until then, and the fuzz workflow refuses a stale lock.

The ACVP seeds are cut from the vector sets in `crates/aegisq-bench/vectors/` (see its `NOTICE.md`).
