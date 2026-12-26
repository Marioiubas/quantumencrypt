# AegisQ

**Open-source post-quantum migration infrastructure.** AegisQ is a working name, not a cleared trademark.

AegisQ's goal is to help banks, custodians, fintechs and public institutions move existing systems to quantum-resistant cryptography without breaking the systems that depend on them. The approach is to build the migration machinery around the NIST standards (FIPS 203/204/205) rather than invent new algorithms.

This repository contains the first component, **AegisQ Discovery**. It is a read-only scanner that:

1. finds the cryptography in a codebase and its configuration,
2. writes it out as a **CycloneDX 1.6 Cryptography Bill of Materials (CBOM)**,
3. ranks every finding with an explicit **Mosca risk model**, so teams can see what to migrate first and why.

A companion command, `aegisq probe`, checks what allow-listed TLS and SSH endpoints actually **negotiate**, not just what their configuration offers. `aegisq bench kat` checks post-quantum providers against NIST's known-answer test vectors, and `aegisq bench sizes` reports key, signature and TLS handshake sizes for capacity planning.

> **Status: prototype.** AegisQ v0.1 has not been externally reviewed. It analyses cryptography and never implements it. Treat its output as a starting inventory to verify, not as an audit.

## Quick start

```bash
cargo build --release
```

This needs Rust 1.90 or later, a C compiler and CMake: the tree-sitter grammars (used to parse Python, Java, Go, TypeScript, JavaScript, C# and Rust) and AWS-LC (used by `aegisq probe` and `aegisq bench`) are C. `cargo build --release --no-default-features` builds a pure-Rust scanner that uses line rules only and has neither `probe` nor `bench`.

No release has been published yet. Releases will carry `aegisq` for x86_64 and aarch64 Linux with every feature, and the pure-Rust scanner for x86_64 Linux (musl), macOS on Apple silicon and Windows, with `SHA256SUMS`, per-target SBOMs, AegisQ's own CBOM, the JSON Schemas, shell completions and man pages. Check a download before running it:

```bash
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify aegisq-<version>-x86_64-unknown-linux-gnu.tar.gz --repo marioiubas/quantumencrypt
```

[docs/INSTALL.md](docs/INSTALL.md) covers both builds, the features and shell completions, and [docs/VERIFYING_RELEASES.md](docs/VERIFYING_RELEASES.md) every check of a download; [docs/RELEASING.md](docs/RELEASING.md) describes the artefacts, how they are built (reproducibly, with build provenance) and the cosign signature over `SHA256SUMS`.

```bash
./target/release/aegisq scan examples/simulated-bank
```

```text
AegisQ Discovery 0.1.0 — simulated-bank

  61 findings   41 need action (quantum-vulnerable or classically broken)   14 post-quantum or hybrid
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

Scan a container image exported to a local file (an OCI layout or a `docker save` tarball; AegisQ never pulls from a registry):

```bash
docker save registry.example/app:1.4 -o app.tar
./target/release/aegisq scan --image app.tar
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

Configuration shows what a server *offers*; `aegisq probe` shows what it *negotiates*. It only contacts endpoints written in an allow-list file, one exact host and port per entry (see [examples/probe/allow-list.toml](examples/probe/allow-list.toml) and the specification in [docs/ALLOWLIST.md](docs/ALLOWLIST.md)). Anything else is refused before a connection is opened. Each entry is contacted at exactly one IP address: the entry's optional `address` pin, or else the first address its name resolves to, never a second one; every finding records that address. `--audit-log FILE` appends a JSON line per target (time, user, target, address, outcome). A target in a segmented network can be reached through a SOCKS5 proxy that is itself an allow-list entry (`proxy = "dmz"`, with credentials only as the names of environment variables); the proxy resolves the target's name unless it is pinned, and findings and the audit log name the proxy.

```bash
aegisq probe --allow-list allow-list.toml
```

```bash
aegisq probe --allow-list allow-list.toml tls://online.bank.example:443 --json probe.json
```

| Protocol | What the probe does | What it reports |
|---|---|---|
| TLS | Ordinary handshakes with rustls (AWS-LC): one per key-exchange group (X25519MLKEM768, SecP256r1MLKEM768, X25519, P-256, P-384) on TLS 1.3, one as a PQ-capable client offering X25519MLKEM768 first, and one TLS 1.2-only. Each is closed with `close_notify`; no application data is sent. Then one fixed TLS 1.0 and one TLS 1.1 ClientHello (rustls cannot speak these versions): the probe reads the ServerHello's version and cipher suite and closes the connection without completing the handshake | which groups the server accepts; what a PQ-capable client actually gets; **silent downgrade** (hybrid supported but classical chosen); whether TLS 1.2 is still accepted; whether TLS 1.0 or 1.1 is accepted (classically broken), or why that could not be determined; the negotiated cipher suite; the served certificate chain (recorded, not validated) |
| SMTP STARTTLS (`smtp-starttls`) | On every connection, reads the greeting, sends exactly `EHLO aegisq-probe` and, if the server advertises it, `STARTTLS`, then runs the TLS 1.2/1.3 handshakes above over the upgraded connection (the TLS 1.0/1.1 check is not run). Nothing else is sent in plain text | as for TLS; a server that does not offer STARTTLS, refuses it (such as `454`) or sends a malformed reply is a warning |
| LDAP StartTLS (`ldap-starttls`) | On every connection, sends exactly the StartTLS extended request (OID 1.3.6.1.4.1.1466.20037) and reads the response with a bounded BER parser, then runs the TLS 1.2/1.3 handshakes as for SMTP. No bind or search | as for TLS; a result code other than success, a notice of disconnection or a malformed response is a warning (`STARTTLS refused` or `STARTTLS failed`) |
| PostgreSQL (`postgres-starttls`) | On every connection, sends exactly the 8-byte `SSLRequest` and reads the one-byte answer; after `S`, runs the TLS 1.2/1.3 handshakes as for SMTP. No startup message, user or database name | as for TLS; `N` or an error response is a warning (`STARTTLS refused`) |
| SSH | Exchanges version banners and reads the server's clear-text `SSH_MSG_KEXINIT`, then disconnects. No key exchange, no authentication | KEX (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`, classical), host-key, cipher and MAC lists |

Probe findings use the same model as scan findings, with locations such as `tls://online.bank.example:443`, `smtp-starttls://mx.bank.example:25` or `postgres-starttls://ledger-db.bank.example:5432`, so every output format, `--fail-on`, policy scopes (`paths = ["tls://online.bank.example:*"]`) and `aegisq diff` work on them. Only probe systems you own or are authorised to assess.

## Checking post-quantum providers

`aegisq bench kat` runs NIST's ACVP known-answer tests for ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) against two built-in providers: **aws-lc-rs** (AWS-LC, the library rustls and `aegisq probe` use) and RustCrypto's pure-Rust **`ml-kem`**, **`ml-dsa`** and **`slh-dsa`**.

```bash
aegisq bench kat
```

With no arguments it uses 189 cases embedded in the binary, trimmed from the [ACVP-Server](https://github.com/usnistgov/ACVP-Server) vectors at a pinned commit: per test group, the smallest cases, a valid and an invalid case where the group has both, and an empty-context case where it has one. SLH-DSA's small ('s') parameter sets are slow to sign with, so for SLH-DSA every fast ('f') parameter set is kept that way, plus one 's' case per hash family (SHA2 and SHAKE) per vector set. [MANIFEST.json](crates/aegisq-bench/vectors/MANIFEST.json) lists every case kept and the SHA-256 of each source and trimmed file; NIST's notice is in [NOTICE.md](crates/aegisq-bench/vectors/NOTICE.md). To run the full sets (2,103 cases; about three minutes in a release build, most of it SLH-DSA signing), download them; `--manifest` refuses any file whose SHA-256 differs from the pinned one:

```bash
cargo xtask acvp-vectors fetch --out acvp --manifest crates/aegisq-bench/vectors/MANIFEST.json
```

```bash
aegisq bench kat --vectors acvp --format json --output kat.json
```

Exit status: 0 when every test that ran passed, 1 when any failed, 2 on an error (including when nothing could run). A provider is asked only for what its public API offers, and everything else is reported as skipped with the reason, never as passed. On the full sets both built-in providers pass every test they can run (1636 passed, 0 failed, 2570 skipped), and so does OpenSSL 3.5 through its out-of-process harness:

| Provider | Runs | Skips, and why |
|---|---|---|
| aws-lc-rs 1.19 | ML-KEM decapsulation and both key checks; ML-DSA key generation; ML-DSA verification with an empty context | ML-KEM key generation and encapsulation (no seeded or deterministic interface); all ML-DSA signing (always hedged, so outputs cannot match a vector); verification with a context string, pre-hash, internal or external-μ; all SLH-DSA (not exposed by aws-lc-rs 1.19) |
| RustCrypto ml-kem 0.3.4, ml-dsa 0.1.2, slh-dsa 0.2.0 | All ML-KEM tests; ML-DSA key generation, deterministic and hedged signing, verification (external, internal, external-μ); SLH-DSA key generation, deterministic and hedged signing, and verification (external and internal) for all 12 parameter sets | HashML-DSA and HashSLH-DSA (pre-hash, not implemented); hedged external-μ signing (no interface) |
| libcrux-ml-kem and libcrux-ml-dsa 0.0.13, out of process ([tools/providers/libcrux-pq](tools/providers/libcrux-pq/README.md)) | All ML-KEM tests for the three parameter sets; ML-DSA key generation, deterministic and hedged signing and verification (external and internal), and HashML-DSA with SHAKE-128. On the full sets: 597 passed, 0 failed | ML-DSA external-μ (libcrux takes the message, not μ) and HashML-DSA with any pre-hash but SHAKE-128, 258 cases; SLH-DSA (not in libcrux) |
| OpenSSL 3.5.10, out of process ([tools/providers/openssl35](tools/providers/openssl35/README.md)) | All ML-KEM tests; ML-DSA key generation, deterministic and hedged signing and verification (external, internal, external-μ); SLH-DSA key generation, deterministic and hedged signing, and verification (external and internal) for all 12 parameter sets. On the full sets: 1512 passed, 0 failed | HashML-DSA and HashSLH-DSA (pre-hash: OpenSSL 3.5 has no pre-hash parameter), 591 cases |

A test that alters every expected value and requires each previously passing case to fail guards against a harness that compares nothing. Passing known-answer tests shows correct outputs for these inputs; it is not FIPS 140-3 validation, and says nothing about side channels or randomness.

**Out-of-process providers.** `--provider-cmd <program>` adds a provider that runs as a separate process and answers one JSON request per line on its stdin, as described in [docs/PROVIDER_PROTOCOL.md](docs/PROVIDER_PROTOCOL.md), so providers written in other languages need no linking and no FFI. A crash, a timeout (`--provider-timeout`, default 30 s), a response line over 1 MiB or a malformed response is a failure, never a pass, and after a crash, a timeout or a broken line every later case of that provider fails too. [tools/providers/go-mlkem](tools/providers/go-mlkem) is such a provider for Go 1.24's `crypto/mlkem`:

```bash
go build -C tools/providers/go-mlkem -o go-mlkem .
aegisq bench kat --provider-cmd tools/providers/go-mlkem/go-mlkem
```

Go's public API holds decapsulation keys in seed form and has no deterministic encapsulation, so the helper runs key generation (reported as *keyGen (ek only)*: the encapsulation key is compared, the expanded decapsulation key cannot be) and the encapsulation-key check for ML-KEM-768 and ML-KEM-1024. Encapsulation, decapsulation and the decapsulation-key check are skipped with the reason (ACVP vectors give expanded decapsulation keys, which Go cannot import), as are ML-KEM-512, ML-DSA and SLH-DSA, which Go does not implement.

[tools/providers/openssl35](tools/providers/openssl35/README.md) is a small C program that answers the same protocol with OpenSSL 3.5's EVP API, using the seed, `ikme`, `deterministic` and `test-entropy` parameters OpenSSL provides for deterministic testing. It is built against the pinned OpenSSL 3.5 (below) with `-Wall -Wextra -Werror`, and CI also builds and runs it with AddressSanitizer and UndefinedBehaviorSanitizer:

```bash
cargo xtask openssl-harness "$(cargo xtask openssl-build)"
aegisq bench kat --provider-cmd tools/providers/openssl35/openssl35-kat
```

**Sizes and handshake bytes.** `aegisq bench sizes` prints the published public-key, secret-key, ciphertext, shared-secret and signature sizes of every ML-KEM, ML-DSA and SLH-DSA parameter set (FIPS 203 Table 3, FIPS 204 Table 2, FIPS 205 Table 2), checks each against the lengths aws-lc-rs and RustCrypto actually output (a difference fails; what a provider does not expose, such as SLH-DSA in aws-lc-rs 1.19, is skipped with the reason), and counts the bytes of a rustls TLS 1.3 handshake for X25519, P-256, X25519MLKEM768, SecP256r1MLKEM768, MLKEM768 and MLKEM1024. The handshakes run between a rustls client and server over in-memory pipes (no network), each side offering only the measured group, with a throwaway Ed25519 certificate:

```bash
aegisq bench sizes --format json --output sizes.json
```

| Group | ClientHello | ServerHello | Whole handshake |
|---|---:|---:|---:|
| X25519 | 232 | 127 | 884 |
| X25519MLKEM768 | 1416 | 1215 | 3156 |
| MLKEM1024 | 1768 | 1663 | 3956 |

These are capacity-planning data (MTU and first-flight budgets, certificate and storage sizes), not a security property, and real deployments differ in certificate chains and extensions. The output has no timings, so it is the same on every run. Exit status: 0, or 1 when a provider's output length differs from the published size or a handshake fails.

**Hybrid TLS interoperability.** `crates/aegisq-bench/tests/interop_go.rs` runs rustls (aws-lc-rs) against Go 1.24 `crypto/tls` ([tools/interop/go-tls](tools/interop/go-tls)) in both directions on loopback, with certificate validation and an application-data echo, and runs `aegisq probe` against the Go server. It needs Go; CI sets `AEGISQ_REQUIRE_INTEROP=1` so a missing toolchain fails instead of skipping.

| Client offers | Server accepts | Negotiated |
|---|---|---|
| rustls: X25519MLKEM768 | Go: X25519MLKEM768 | X25519MLKEM768 |
| rustls: X25519MLKEM768, X25519 (either order) | Go defaults | X25519MLKEM768 |
| rustls: X25519MLKEM768, X25519 | Go defaults, `GODEBUG=tlsmlkem=0` | X25519 |
| rustls: X25519MLKEM768 | Go: X25519 | no handshake |
| Go: X25519MLKEM768, or Go defaults | rustls: X25519MLKEM768, X25519 | X25519MLKEM768 |
| Go defaults, `GODEBUG=tlsmlkem=0` | rustls: X25519MLKEM768, X25519 | X25519 |
| Go: X25519 | rustls: X25519MLKEM768 | no handshake |
| `aegisq probe` | Go defaults / `tlsmlkem=0` | X25519MLKEM768 / X25519 |

`crates/aegisq-bench/tests/interop_openssl.rs` runs rustls against OpenSSL 3.5 `s_server` and `s_client` in both directions, built from a release tarball pinned by version and SHA-256 in `tools/interop/PINS.toml` (`cargo xtask openssl-build`; see [tools/interop/openssl](tools/interop/openssl/README.md)). It runs when `AEGISQ_OPENSSL35` names the built `openssl`, and checks that it reports exactly the pinned version, so the system OpenSSL cannot stand in; the CI `interop-openssl35` job sets `AEGISQ_REQUIRE_OPENSSL35=1`.

| Client offers | Server accepts | Negotiated |
|---|---|---|
| rustls or `s_client`: one of X25519MLKEM768, SecP256r1MLKEM768, X25519, P-256 | the other side: the same group | that group |
| rustls: X25519MLKEM768, X25519, P-256 | `s_server` defaults | X25519MLKEM768 |
| `s_client` defaults | rustls: X25519MLKEM768, X25519, P-256 | X25519MLKEM768 |
| one group | the other side: a different group | no handshake |
| `aegisq probe` | `s_server -groups SecP256r1MLKEM768` / defaults | SecP256r1MLKEM768 only / X25519MLKEM768 |

OpenSSL 3.5 does not enable SecP256r1MLKEM768 by default. SecP384r1MLKEM1024 is not tested, because rustls with aws-lc-rs does not ship it. BoringSSL is not in the matrix yet.

**TLS 1.0/1.1 detection.** `crates/aegisq-probe/tests/legacy_tls.rs` runs the system OpenSSL 3.0 as `OPENSSL_CONF=/dev/null openssl s_server -tls1` (and `-tls1_1`) `-cipher 'DEFAULT:@SECLEVEL=0'` on loopback and checks that `aegisq probe` reports that version accepted and classically broken, with a rustls server as the "not accepted" control. It needs the `openssl` command; under `AEGISQ_REQUIRE_INTEROP=1` a missing one fails instead of skipping.

## What it finds

| Source | Examples |
|---|---|
| **Source code** in Python, Java/Kotlin, Go, JS/TS, Rust, C/C++ (OpenSSL), C#, Solidity, Ruby, PHP. Python, Java, Go, TypeScript, JavaScript, C# and Rust are also parsed (tree-sitter), to follow calls and object literals split over several lines, key sizes held in constants or passed through a wrapper function of the same file, and to ignore names inside strings and comments | `rsa.generate_private_key(key_size=2048)`, `Signature.getInstance("SHA256withECDSA")`, `Cipher.getInstance("AES")` (silently ECB), `ecdh.P256()`, `mlkem.GenerateKey768()`, `ecrecover(...)` |
| **TLS configuration** (nginx, Apache httpd, `openssl.cnf` with `default_md` and `default_bits`, OpenVPN) | protocol versions, cipher suites, key-exchange groups. It reports whether a hybrid group such as `X25519MLKEM768` is offered and whether a classical fallback remains. The proposals of an `ipsec.conf` count as not analysed |
| **SSH configuration** (`sshd_config`, `ssh_config`) | `KexAlgorithms` (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`, classical), host-key, cipher and MAC lists |
| **Certificates** (PEM/DER) | key algorithm and size, signature algorithm, validity window, CA flag. It recognises the ML-DSA and SLH-DSA OIDs |
| **Key material** | public keys (SPKI, PKCS#1, OpenSSH). Private keys are flagged **from their header line only, and their contents are never decoded**. JKS, JCEKS and PKCS#12 key stores are flagged from their leading bytes and never opened |
| **Dependencies** (Cargo, npm, PyPI, Go modules, Maven/Gradle) | crypto libraries, including ones whose maintainers call them experimental (liboqs bindings) and blockchain signing stacks |
| **JAR, WAR and EAR archives**, read in memory within fixed caps (nested archives 3 deep, 100,000 entries, a 100:1 ratio, 512 MiB inflated per scan) | JCA names in class-file string constants (`"RSA/ECB/PKCS1Padding"`, `"SHA1withRSA"`, `"EC"`), reported at `app.jar!com/bank/Crypto.class` (class files outside an archive are read the same way); JKS, JCEKS and PKCS#12 key stores by their magic bytes only (never opened); members such as PEM keys, certificates and `pom.xml` through the rules above |
| **Terraform** and OpenTofu (`.tf`, `.tofu`, `.tf.json`; `*.tfstate` and its backups only with `--include-tfstate`) | KMS and generated keys with their key spec and usage, from an attribute allow-list per resource: `aws_kms_key` (`RSA_3072`, `ECC_NIST_P256`, `ML_DSA_65`), `google_kms_crypto_key` (`EC_SIGN_P256_SHA256`), `azurerm_key_vault_key` (`RSA-HSM` 2048, `EC` P-384), `tls_private_key` and their variants. A resource that can have one of several conditional blocks is reported once for each. State with a post-quantum version template and no version of the key counts as not analysed. So does a key whose spec is an expression; specs that the file names for it (in the branches of a condition, in a local or in the default of a variable) are reported as possible ones. Module inputs are not followed: a module call that sets a key spec (`key_spec`, `key_algorithm`, `key_type = "RSA"`, also inside a map, a `for` expression or a local of the same file), or that may do so through a local of another file or a decoded text, counts as not analysed (a local of another file does not when the argument's name says that it holds no key, such as `name` or `tags`), and so do `*.tfvars`, Terragrunt and Terraform Stacks files and `terraform show -json` output. No other value is read; state is skipped by default because it can hold secrets and private keys in plain text |
| **Cloud KMS CLI exports** (`.json`, `.jsonl` and `.ndjson` files recognised by shape; any other file with `aegisq scan --kms-export FILE`) | key spec and usage from `aws kms describe-key` (`RSA_3072`, `ECC_NIST_P256`, `ML_DSA_65`), `gcloud kms keys list --format=json` (`EC_SIGN_P384_SHA384`, `PQ_SIGN_ML_DSA_65`) and `az keyvault key show` (`RSA-HSM`, `EC` `P-256K`), through a field allow-list; `Plaintext`, `CiphertextBlob`, a JWK's private members, descriptions and tags are never read. Output that names keys without their specs (`list-keys`, `list-aliases`, `az keyvault key list`) counts as not analysed, and so does a Google key whose version template is post-quantum while its versions are not in the file: the template holds for new versions only. A key that the same file both lists and describes is not counted. A Google version or an Azure key that is destroyed or disabled is reported with a note. Output of a projection is read when a key spec stands beside a usage, purpose or state of the provider |
| **Executables** (ELF, PE; up to 64 MiB, headers, import tables and read-only data only) | the crypto libraries a binary links (`libcrypto.so.3`, `libgnutls`, `bcrypt.dll`, `ncrypt.dll`, `crypt32.dll`) and its imports (`EVP_PKEY_keygen`, `RSA_generate_key_ex`, `BCryptGenerateKeyPair`, `CryptAcquireContextW`), reported as *linked, usage unknown*; PEM headers embedded in read-only data |
| **Container images and tar archives** (`aegisq scan --image` with an OCI image layout, as a directory or a tarball, or a `docker save` tarball; tar and gzip-compressed tar files found in a scan; local files only, read in memory within the same caps) | every file of every layer through the rules above (configuration, certificates, JARs, executables), reported at `app.tar!sha256:<layer>!etc/nginx/nginx.conf`; SSH host keys and other PEM keys from their header line only; a file a later layer deletes or replaces is still reported, with a note that it ships in its layer but not in the final file system |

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

To gate CI on the scan, add `--fail-on high`: the command exits with status 1 when any finding is at or above that priority, **or when the scan is incomplete** (since 1.1; [MIGRATING.md](docs/MIGRATING.md#110-scan---fail-on-also-fails-an-incomplete-scan)). Status 2 means the scan itself failed.

Every report says what was analysed and what was not, under `coverage`: the declared scope that completeness is measured against, the `coverage_failures` inside it (code in a language without rules, a dependency directory not entered, an unreadable file...), which make the scan incomplete and its evidence `inconclusive`, and the `scope_exclusions` that a flag such as `--exclude` or a documented default declared. A complete scan is not proof that the code is secure: the rules find only the patterns they match. `--allow-incomplete` lets an advisory job exit 0 on an incomplete scan without changing what the report says.

The JSON report, the `aegisq diff` JSON, the `aegisq policy check` JSON and the `aegisq bench kat` and `aegisq bench sizes` JSON carry `"schema_version": "1"`. Adding a field keeps the number; renaming or removing one raises it. `aegisq diff` still reads reports written before the field existed, and a test diffs the 0.4.0 and 0.8.0 reports in `tests/compat/` against the current output. Their JSON Schemas (draft 2020-12, generated from the Rust types) are published in `schemas/`: `aegisq-report.v1.schema.json`, `aegisq-diff.v1.schema.json`, `aegisq-bench.v1.schema.json` and `aegisq-policy-check.v1.schema.json` (and `aegisq-policy-rules.v1.schema.json` for rule files; the experimental, UNREVIEWED `aegisq-policy.v2.schema.json` describes the unified data-policy document of `aegisq policy lint`, outside the stability contract). They allow unknown properties, so a 1.x consumer keeps validating newer 1.x reports.

For byte-identical output from the same input (to commit reports, or to compare them as files), add `--reproducible`, or set [`SOURCE_DATE_EPOCH`](https://reproducible-builds.org/specs/source-date-epoch/). The clock is fixed to `SOURCE_DATE_EPOCH`, or to 1970-01-01T00:00:00Z when it is unset. That clock also measures certificate lifetimes, so set it to the date you want to assess at. The CBOM serial number is then derived from the CBOM's content instead of being random.

Output files are created readable by their owner only (mode 0600 on Unix), and AegisQ refuses to write through a symbolic link at an output path.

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

In a pull request, `aegisq diff main.json pr.json --fail-on-new high` fails on findings the change introduces or makes worse, and when the scan of the pull request was incomplete or covered less than the earlier one, for example because of a new `--exclude` or because it scanned only a part of the repository (`--allow-incomplete` turns that off). One weak use replaced by another of the same kind in the same file counts as unchanged; the diff says how many such lines changed. *Resolved* means no longer detected by static analysis. It is evidence of progress, not proof that the old cryptography is gone from production. The diff warns when the two scans used different policies or AegisQ versions.

Either side can also be a CycloneDX 1.6 CBOM (detected by content, up to 32 MiB). AegisQ's own CBOMs carry each finding's fingerprint and assessment (`aegisq:fingerprint` and `aegisq:occurrenceIdentity` on every component, one per occurrence), so a CBOM compares exactly like the JSON of the same scan. A CBOM from another tool, or from AegisQ before 0.5, is read *best effort*: each occurrence of a cryptographic asset is identified by the component's `bom-ref`, its algorithm and its location, classified by AegisQ and assessed with the default assumptions, and the diff says so. Key-material `value` fields are never read, so they cannot reach any output. See [examples/cbom/](examples/cbom/).

### Signed reports (experimental, UNREVIEWED)

Built with `--features experimental-signing` (off by default, outside the stability contract, and not yet reviewed by an independent human, so every output says `UNREVIEWED`), AegisQ can check that a report is exactly the one someone signed. AegisQ never signs and never holds a key: sign with `ssh-keygen` (a file key, a PIV token or an agent; FIDO `sk-*` keys are not accepted), `cosign` or an HSM.

```bash
ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n aegisq-report after.json     # writes after.json.sig
aegisq verify after.json --allowed-signers allowed_signers --signer ci@example.test   # exit 0 verified, 1 not
aegisq diff before.json after.json --require-signed --allowed-signers allowed_signers --signer ci@example.test
```

`--require-signed` refuses (exit 2) an input without a valid SSHSIG signature (Ed25519 or ECDSA P-256, namespace `aegisq-report`) at `<input>.sig` from a key that the OpenSSH allowed-signers file lists for the `--signer` you name, and inputs that do not declare a later time for the later one or that declare different subjects (`--before-signer` with `--after-signer`, `--allow-unordered` and `--allow-subject-change` are the explicit exceptions). Time and subject are what the signer declared, not proof of when a scan ran, and an older signed report is accepted as either input unless you say which one you expect (`--before-sha256` for the baseline; `--after-sha256`, or `--after-not-before` with a time, for the later input). Name each system with `scan --subject NAME` and expect it with `--subject NAME`: by default the subject is only the name of the scanned directory. `aegisq attest report.json` writes an in-toto statement naming the SHA-256 of the report's exact bytes (or an unsigned DSSE envelope, or the predicate alone for `cosign attest-blob`); sign the statement and check it with `aegisq verify report.json --statement report.statement.json --allowed-signers FILE --signer PRINCIPAL`. AegisQ does not verify DSSE signatures. Sigstore bundles are checked with `cosign verify-blob`. See [docs/design/signing.md](docs/design/signing.md).

### AI assets (experimental, UNREVIEWED)

Built with `--features experimental-ai` (off by default, outside the stability contract, and not yet reviewed by an independent human), `aegisq scan PATH --ai` also lists AI SDKs, agent frameworks, vector databases and cloud model SDKs declared in Cargo, npm, PyPI, Go and Maven/Gradle manifests. They go in an optional `ai_assets` array (schema in `schemas/experimental/`), SARIF rules AQ101 to AQ107, an AI section with its limits in the text and Markdown reports, and with `--aibom FILE` a separate CycloneDX 1.6 AIBOM. Every asset carries a fixed evidence string, never a line of the manifest. Without `--ai`, every output is unchanged. A declared package is not proof the code calls it, and the AI assets are not part of the cryptographic findings or the CBOM. `--ai` also works with `--image` and inside archives, and `aegisq diff` of two `--ai` reports adds an AI section (new, resolved, suppressed and changed assets, such as a client whose route moved off the gateway) that never counts towards `--fail-on-new`. See [examples/ai-manifests/](examples/ai-manifests/). The same flag also reports AI provider credentials (provider, pattern and location only, never a value; inline `aegisq:ignore` does not hide them), AI endpoint hosts in string literals and configuration (normalised to scheme, host and port), model identifiers at low confidence, and MCP servers from MCP client configuration files (allow-listed fields only: never `env` or header values or arguments beyond the package). See also [examples/ai-config/](examples/ai-config/). AI SDK and vector database clients constructed in Python, Java, Go, TypeScript/JavaScript, C# and Rust code are listed too, and an SDK client's `route` says whether its base URL is the SDK default (`default-provider`), a known AI provider API host (`provider`), the organisation's AI gateway (`gateway`: an exact host given with `--ai-gateway-host HOST` or in the `[discovery.ai] approved_hosts` of a data policy named with `--data-policy FILE`), another host (`other-host`) or not visible statically (`unresolved`, never read as the gateway), with the normalised endpoint where there is one and the names of the known AI environment variables the call reads.

`--ai-user-configs` (with `--ai`) also reads the per-user MCP client configurations that Claude Code, Claude Desktop, Cursor, VS Code, Cline, Windsurf, Gemini CLI and the Amazon Q Developer CLI keep in the home directory, at fixed known locations only, through the same allow-list; they are reported as `~/...`, never with the home path or the user name, symbolic links are not followed, and Claude Code's `~/.claude.json` is read for its MCP servers only. Without the flag nothing outside the scanned tree is read. A report made with it describes one person's tools, so treat it as that person's data.

`--inventory-feed FILE` also writes the crypto and AI inventory as JSON Lines, one record per finding and AI asset with its fingerprint and no evidence, for IntelligenceOS or any other store to ingest (schema `schemas/experimental/aegisq-inventory.v1.schema.json`); it is written to a file only, never sent. When several repositories feed one store, `--feed-subject NAME` (for example `$GITHUB_REPOSITORY`) gives each record a subject that is unique across them. In the same build, `aegisq policy check` can gate AI assets: rule files gain AI asset kinds, `provider`, `host`, `route` and `approved` matches and an `[ai]` table of exact approved hosts and MCP servers (wildcards are refused), and every AI credential is a violation of the built-in rule `aegisq.ai-credential` unless a rule waives it by path until a date. A rule file that uses these keys fails closed (exit 2) in any other build. See [docs/POLICY.md](docs/POLICY.md#ai-assets-experimental). The precision and recall of `--ai` are measured on a labelled AI corpus with a no-regression gate ([tests/corpus/README.md](tests/corpus/README.md#ai-corpus-experimental-unreviewed)).

## Policy as code

`aegisq policy check` evaluates your own rules, written as data in a TOML file, against a JSON report or a CBOM (read as by `aegisq diff`):

```toml
schema_version = 1

[[rule]]
id = "archive-rsa-key-transport"
description = "No RSA key transport in scope Archive after 2027-06-30"
scope = "Archive*"
match = { family = ["rsa"], usage = ["key-establishment"] }
after = 2027-06-30
severity = "high"
```

```bash
aegisq policy check --policy rules.toml scan.json --as-of 2027-07-01 --policy-sha256 <sha256 of rules.toml>
```

Matches before a rule's deadline are listed as *pending*; after it they are violations and the command exits 1. Waive rules exempt matching findings, optionally until a date, and stay visible in the output. Private-key findings are always a violation: no rule can waive them, and a rule that tries is rejected. Every output (text, JSON, SARIF, Markdown) names the rule file's SHA-256, and `--policy-sha256` refuses a rule file that differs (exit 2). The report of an incomplete scan does not pass (exit 1). With a pinned rule file, rules that use `scope`, like the one above, need a scan with `--config` and an `aegisq.toml` from outside the scanned tree, or `--trust-scanned-scopes`: a pull request could otherwise redefine the scopes. AegisQ ships no rules of its own; see [docs/POLICY.md](docs/POLICY.md).

`examples/policies/` holds example timeline packs for NIST IR 8547, CNSA 2.0 and the EU coordinated PQC roadmap. Each is a mapping, not legal advice: every entry quotes its source sentence with a link and the date it was read, and stays UNREVIEWED until a person fills in its `verified_by`. AegisQ never loads them by default; copy one, check it against the source, and edit it to your estate.

## Suppressing a finding

Put `aegisq:ignore` and a reason on the finding's line, or in a comment on the line directly above it:

```python
session = hashlib.md5(customer_id.encode()).hexdigest()  # aegisq:ignore not a security boundary; app retired 2027-03
```

The reason is the comment's own text: in a block comment (`/* ... */`, `<!-- ... -->`) it ends at the comment's terminator, so code after the comment is never recorded.

Suppressed findings are not deleted. They are excluded from the counts, priorities and `--fail-on`, but they stay in the JSON and the CBOM, are listed with their reasons in the Markdown report, and appear as dismissed (`inSource` suppressions) in SARIF. `aegisq diff` reports a newly suppressed finding as *suppressed*, never as *resolved*. Private-key findings cannot be suppressed. Run with `--no-suppressions` to audit everything that has been silenced.

## Design principles

- **Read-only, and offline unless asked.** `aegisq scan` makes no network connections, executes no project code and writes nothing except the outputs you ask for. The one program it starts is itself: source code is parsed by C libraries, so that runs in a second `aegisq` process, and a crash there costs one file its syntax analysis and marks the scan incomplete. Only `aegisq probe` touches the network, and only endpoints in its allow-list. `aegisq bench` reads test vectors from the binary or a directory you name and makes no connections (`bench sizes` runs its TLS handshakes over in-memory pipes).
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
  aegisq-bench/       NIST ACVP known-answer tests (ML-KEM, ML-DSA, SLH-DSA) for aws-lc-rs and RustCrypto; size and handshake-byte measurements; hybrid TLS interop tests
  aegisq-report/      CycloneDX 1.6 CBOM (written and read), SARIF, Markdown, text; scan-to-scan diff; in-toto statements and SSHSIG verification (experimental-signing)
  aegisq-cli/         the `aegisq` binary (scan, probe, bench, diff, policy, classify, mosca; attest and verify with experimental-signing) and end-to-end tests
examples/simulated-bank/   flagship demo: a bank with legacy, vulnerable and hybrid cryptography
examples/artefacts/jar/    a small JAR fixture (fake keys), built from its Java sources by `cargo xtask artefacts jar`
examples/artefacts/bin/    tiny ELF and PE fixtures for executable scanning (`cargo xtask artefacts bin` and `pe`)
examples/artefacts/oci/    a two-layer image as an OCI tarball and a docker save tarball (fake keys); `cargo xtask artefacts oci` rebuilds them
examples/kms/terraform/    Terraform KMS keys for AWS, Google Cloud and Azure, and a state file (fake secrets)
examples/kms/cli/          AWS, Google Cloud and Azure CLI KMS exports (fake key material)
examples/probe/            allow-list template for `aegisq probe`
examples/cbom/             a CBOM as another tool might write it, for `diff` and `policy check` input
scripts/verify.sh          run every CI gate locally (the gate of record while GitHub Actions is blocked);
                           a shim for `cargo xtask verify` (xtask/src/verify.rs)
xtask/                     repository tooling in Rust (`cargo xtask`): CBOM and report validators, review gates,
                           policy packs, the feature matrix, the synthetic performance repository, the fuzz
                           target selection, run-hours ledger and seeds, the OpenSSL report check, the ACVP
                           vectors (fetch at the pinned commit and verify; trim for embedding), the labelled
                           corpus and its gates, and the release artefacts (`cargo xtask release`: build,
                           package and check them, for release.yml and the local dry run), and the binary
                           fixtures of examples/artefacts (`cargo xtask artefacts`), and the pinned
                           OpenSSL 3.5 test peer (`cargo xtask openssl-build`, tools/interop/PINS.toml)
vendor/                    hcl-edit, built with four changes (vendor/README.md)
schemas/cyclonedx/         CycloneDX 1.6 JSON schemas, vendored at a tagged commit and pinned by SHA-256
schemas/aegisq-*.v1.schema.json  JSON Schemas of the native report, diff and bench formats (generated, drift-tested)
tests/compat/              output of earlier releases that `aegisq diff` must keep reading
fuzz/                      cargo-fuzz targets over the parsers of untrusted input, and their corpora (nightly toolchain)
tools/interop/go-tls/      Go crypto/tls test peer for the hybrid TLS interoperability tests
tools/interop/openssl/     notes and build-script tests for the OpenSSL 3.5 test peer
tools/providers/           out-of-process KAT providers: Go crypto/mlkem (go-mlkem), libcrux ML-KEM and ML-DSA (libcrux-pq), OpenSSL 3.5 C harness (openssl35)
docs/                      architecture, threat model, security assumptions, roadmap, research notes
```

## Development

```bash
scripts/verify.sh
```

(the same as `cargo xtask verify`; the gates are Rust, in `xtask/src/verify.rs`, and run each command directly, without a shell) runs the same gates as CI: rustfmt, gofmt and go vet, clippy with `-D warnings` (with and without default features), the workspace tests with the Go interoperability test required, the pure-Rust dependency check, `cargo +1.90 check` (the minimum supported Rust version), `cargo deny` (advisories, licences, bans and sources, configured in `deny.toml`), and CBOM and JSON Schema validation. It also builds and tests the workspace with every `experimental-*` feature of the CLI at once, with and without default features, checks that build for C dependencies without default features, and runs `cargo +1.90 check` on it; `cargo xtask feature-matrix` reads the features from `Cargo.toml`, so a new one joins the matrix on its own, and fails when default features enable one. Every cargo call uses `--locked`. `scripts/verify.sh --full` also runs the known-answer tests on the full ACVP vector sets, and builds the pinned OpenSSL 3.5 (once, into `~/.cache/aegisq/openssl-3.5`) to run the OpenSSL interoperability test. It needs Rust stable and 1.90, Go 1.24 or later (for the interoperability and external-provider tests), and `cargo-deny`; `--full` also needs curl and a C toolchain (gcc, make and perl for OpenSSL).

GitHub Actions has refused to start jobs for account billing since 2026-12-08, so `scripts/verify.sh` is the gate of record until Actions runs again or the owner records otherwise ([docs/PLAN_2.0.md](docs/PLAN_2.0.md), W1-07-ci). Its experimental-feature steps have no CI job yet. A test that fails only sometimes blocks integration like any other failure: it is fixed or its cause found, never retried until it passes, skipped or loosened.

For a quicker loop, `cargo test --workspace` runs the tests; the Go interoperability test is skipped when `go` is not installed, and the OpenSSL one when `AEGISQ_OPENSSL35` is unset.

```bash
cargo xtask validate-cbom bank.cbom.json
```

validates a CBOM against the CycloneDX schemas in `schemas/cyclonedx/`. It never downloads a schema or resolves a reference outside those files, and refuses to run if a schema's SHA-256 differs from `schemas/cyclonedx/SHA256SUMS`. `cargo xtask validate-report bank.json` does the same for AegisQ's native JSON (scan, diff and bench reports) against `schemas/aegisq-*.v1.schema.json`.

The JSON Schemas are generated from the Rust types; after an intended format change, regenerate them with `AEGISQ_UPDATE_SCHEMAS=1 cargo test -p aegisq-report -p aegisq-bench --test schema_drift` and review the diff. `crates/aegisq-cli/tests/cli_contract.rs` pins each subcommand's flags and the exit codes; a new flag is added to its lists in the same commit. `crates/aegisq-cli/tests/golden_help/` pins the full `--help` text, the published schemas, the SARIF rule IDs and the fp1 fingerprints, and `config_compat.rs` loads the configuration files of earlier releases; after an intended change, regenerate the golden files with `AEGISQ_UPDATE_GOLDEN=1 cargo test -p aegisq-cli --test golden_help` ([docs/STABILITY.md](docs/STABILITY.md)). [docs/CLI.md](docs/CLI.md) is generated from the pinned help by `crates/aegisq-cli/tests/user_docs.rs` (regenerate it the same way with `--test user_docs`), and `crates/aegisq-cli/tests/wording.rs` fails when this README, the documents or report output claim what AegisQ never claims ([CONTRIBUTING.md](CONTRIBUTING.md#wording)).

Shell completions and man pages are generated from the binary: `aegisq generate completions bash` (or zsh, fish, powershell, elvish) and `aegisq generate man --out-dir DIR`.

`fuzz/` holds cargo-fuzz targets for the parsers of untrusted input (`cargo +nightly fuzz run <target>`; see [fuzz/README.md](fuzz/README.md)). Their committed corpora are replayed on stable by `cargo test`, through `crates/aegisq-cli/tests/fuzz_corpus.rs`, and the hours each target has been fuzzed are in [fuzz/STATUS.md](fuzz/STATUS.md).

`cargo xtask synth-repo measure --aegisq target/release/aegisq --lines 1000000` scans a deterministic synthetic repository under `/usr/bin/time -v` and records wall time and peak memory; [docs/PERFORMANCE.md](docs/PERFORMANCE.md) gives the bound and the measurements.

Every crate is `#![forbid(unsafe_code)]` and `publish = false`, and GitHub Actions are pinned by commit SHA.

## Documentation

- [Installing](docs/INSTALL.md): release archives, building from source, features, completions and man pages
- [Command-line reference](docs/CLI.md): the `--help` of every command, generated from the binary's command definitions
- [Verifying a release](docs/VERIFYING_RELEASES.md): checksums, build provenance and the signature over `SHA256SUMS`
- [Migrating from 0.x](docs/MIGRATING.md): what changed before 1.0 for baselines, configuration and pipelines
- [Architecture](docs/ARCHITECTURE.md)
- [Threat model of the scanner](docs/THREAT_MODEL.md)
- [Performance](docs/PERFORMANCE.md): the scan bound on a 1,000,000-line repository, and what a crash in a parser does
- [Policy as code](docs/POLICY.md): the rule file format of `aegisq policy check`
- [Stability contract](docs/STABILITY.md): what 1.x keeps compatible (CLI, exit codes, formats, fingerprints, config files) and how it is enforced
- [Releasing](docs/RELEASING.md): the release artefacts, how to verify them, and the per-release checklist
- [Signed reports](docs/design/signing.md): design of `experimental-signing` (UNREVIEWED)
- [Security assumptions and the risk model](docs/SECURITY_ASSUMPTIONS.md)
- [Review status](docs/REVIEW_STATUS.md): which components use cryptography, and their human review state (none has had independent human review yet)
- [Review gates](docs/REVIEW_GATES.md) and [contributing](CONTRIBUTING.md)
- [1.0 review packet](docs/review/1.0-packet.md): what the named reviewers of 1.0 review, and where each item stands
- [Roadmap](docs/ROADMAP.md)
- [Changelog](CHANGELOG.md)
- [Review of the mathematical foundations in the vision document](docs/research/VISION_REVIEW.md)
- [Security policy](SECURITY.md)

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option. Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion in this work, as defined in the Apache-2.0 license, is dual-licensed as above, without any additional terms or conditions.
