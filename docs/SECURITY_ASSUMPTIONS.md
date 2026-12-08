# Security assumptions and the risk model

AegisQ's priorities are only as good as their inputs. This document lists every assumption so a reviewer can challenge it.

## 1. Classification of algorithms

| Status | Meaning | Examples |
|---|---|---|
| `classically-broken` | Broken, or disallowed by NIST SP 800-131A / FIPS 186-5, **today** | MD5, SHA-1 (signatures and hashes), DES, 3DES, RC4, Blowfish, RSA/DH < 2048 bits, DSA, AES-ECB, SSLv3, TLS 1.0/1.1 |
| `quantum-vulnerable` | Broken in polynomial time by Shor's algorithm on a CRQC | RSA ≥ 2048, finite-field DH, ECDSA, ECDH, Ed25519/Ed448, X25519/X448, secp256k1 |
| `reduced-margin` | No efficient quantum attack, but a margin that some policies reject | AES-128 (NIST Category 1, but CNSA 2.0 requires AES-256), SHA-224, HMAC-SHA-1, UMAC-64 |
| `hybrid-pq` | Classical and post-quantum combined; secure if either component holds | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, mlkem768x25519-sha256, sntrup761x25519-sha512 |
| `quantum-resistant` | Standardised PQ, or symmetric/hash primitives with ≥ 192-bit keys or ≥ 256-bit digests | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), FN-DSA, AES-192/256, ChaCha20-Poly1305, SHA-256+, SHA-3 |
| `unknown` | Not enough evidence, e.g. `AES` with no key size, or `createSign('SHA256')` where the key type decides | — |

Notes:

- **AES-128 is not broken by Grover's algorithm.** NIST *defines* PQC security Category 1 by the cost of attacking AES-128, partly because Grover search parallelises poorly under realistic circuit-depth limits. AegisQ reports it as `reduced-margin` with low priority. Its recommendation tells you to move only where policy or very long data lifetimes require it.
- **HMAC-SHA-1 is not classically broken.** HMAC security rests on PRF properties, not collision resistance. AegisQ reports it as `reduced-margin` because most policies deprecate it.
- **Using a FIPS algorithm is not the same as FIPS 140-3 validation.** The scanner does not assess implementations.
- **This table has not had independent human cryptographic review.** It is pinned by a snapshot test (`crates/aegisq-core/tests/snapshots/classification.txt`), so it cannot change by accident, but its content is the judgement of the people and agents who wrote it. See [REVIEW_STATUS.md](REVIEW_STATUS.md) and [REVIEW_GATES.md](REVIEW_GATES.md).

## 2. The Mosca model

For an asset protected by a quantum-vulnerable algorithm:

| Usage | Horizon `h` | Exposure |
|---|---|---|
| Key establishment, data encryption | `X + Y` | `F_Z(X + Y)` |
| Authentication | `min(Y, L)` | `F_Z(min(Y, L))` |
| Any signature in a scope with `S > 0` | `Y + S` | `F_Z(Y + S)` |
| Transaction signing (blockchain) | `Y` | `F_Z(Y)` |
| Unknown | `X + Y` (worst case, flagged in the rationale) | `F_Z(X + Y)` |

Definitions:

- `X`: the data's confidentiality lifetime.
- `Y`: migration time.
- `L`: remaining validity of the certificate or key.
- `S`: how long a signature must remain non-repudiable.
- `Z`: years until a CRQC exists.
- `F_Z`: the cumulative distribution function of `Z`.

Exposure maps to priority through thresholds (defaults: **high ≥ 30%**, **medium ≥ 10%**, otherwise low). The thresholds are configurable.

### Assumptions behind it

1. **`F_Z` is a subjective input.** The built-in curve (5% at 5 years, 20% at 10, 45% at 15, 65% at 20, 90% at 30) is **illustrative**. It is not derived from any survey and is not a forecast. Every report says when it is in use. Organisations should replace it with an estimate their risk function owns.
2. **Harvest now, decrypt later assumes the adversary records the traffic or data.** For data that never leaves a trusted boundary, the real exposure is lower than reported.
3. **Authentication exposure assumes keys are revoked when migration completes.** If old keys stay trusted, `L` is longer than the certificate validity suggests.
4. **Blockchain transaction signing uses `F_Z(Y)`.** Funds controlled by an exposed public key stay at risk until they move to a PQ-protected account. That move needs chain-level support, which is outside any single organisation's control, so `Y` should be set conservatively.
5. **`Y` is per scope and is not inferred.** Discovery shortens `Y` by making the inventory cheap. That is the main lever an engineering team controls.
6. **`L` is measured from the scan's clock.** Normally that is the current time. With `--reproducible` or `SOURCE_DATE_EPOCH` it is the fixed date, or 1970-01-01 when `SOURCE_DATE_EPOCH` is unset, which makes every certificate look decades longer-lived. Set `SOURCE_DATE_EPOCH` to the date you want to assess at.

## 3. What discovery can and cannot see

- **`aegisq scan` sees configuration, not negotiation.** A TLS server configured with `X25519MLKEM768:X25519` still negotiates X25519 with clients that lack PQ support. When TLS groups are not configured at all, the effective set depends on the library version, and AegisQ reports this explicitly. `aegisq probe` closes part of this gap.
- **`aegisq probe` sees one path, from one place.** It reports what an endpoint negotiated with the probing host at that moment. Load-balancer members, other listeners, other client paths and other network positions can differ. It tests five TLS groups (two hybrid, three classical) on TLS 1.3, a PQ-capable client, and TLS 1.2. It checks whether TLS 1.0 and TLS 1.1 are accepted with one fixed ClientHello each, reading only the ServerHello's version and cipher suite; acceptance is reported as classically broken, and an answer it cannot interpret (an alert other than `protocol_version`, a timeout, a malformed reply) is reported as not determined rather than not accepted. A server that accepts TLS 1.0/1.1 only with cipher suites outside the fixed list (CBC suites with SHA-1, and 3DES) shows as not determined. It does not test SSLv3, other groups, or pure ML-KEM; a group outside the probed set can still be enabled. A *silent downgrade* means the server accepts a hybrid that the PQ-capable client offered, yet chose a classical group for that client; the probe does not say why. A server whose only hybrid is one browsers do not offer, or whose combined handshake fails, is reported separately. For `smtp-starttls` targets the same TLS 1.2/1.3 handshakes run after an SMTP STARTTLS exchange on each connection; the result describes the TLS a sending mail server gets when it uses STARTTLS, not whether senders insist on it (an on-path attacker can strip STARTTLS from a session, which the probe does not test); TLS 1.0/1.1 acceptance is checked for `tls` targets only. `ldap-starttls` and `postgres-starttls` targets work the same way after the LDAP StartTLS extended operation or the PostgreSQL SSLRequest: they show the TLS a client gets when it asks for TLS, not whether clients ask (LDAP clients that never send StartTLS, or PostgreSQL clients with `sslmode=prefer` or weaker, can still be downgraded to plain text by an on-path attacker, which the probe does not test), and an LDAPS port (636) or a PostgreSQL server reached only with direct TLS (`sslnegotiation=direct`) is probed as a `tls` target instead. For SSH it reads the server's offer (KEXINIT), which is what the server *will* negotiate with an OpenSSH client that prefers the same algorithm, but it does not complete a key exchange.
- **Through a SOCKS5 proxy, the probe sees what the proxy delivers.** A target with a `proxy` is reached from the proxy's position, not the probing host's, and an unpinned name is resolved by the proxy's resolver, so the report cannot say which address answered (findings carry no `address`, and a note says the proxy resolved the name). The proxy relays every byte and could alter results (THREAT_MODEL T15). RFC 1929 sends the username and password to the proxy in clear text. The client is tested against an in-process SOCKS5 server on loopback (no authentication and username and password; ATYP IPv4 and domain end to end, ATYP IPv6 by its request bytes only), not against production proxies such as Dante or SSH dynamic forwarding; GSSAPI authentication, BIND and UDP ASSOCIATE are not supported.
- **Pattern rules work on single lines, except in Python, Java, Go, TypeScript, JavaScript, C# and Rust.** There, syntax analysis joins calls split across lines, resolves constants defined in the same file, and ignores names inside strings and comments; in TypeScript and JavaScript it also reads a multi-line object literal (a WebCrypto algorithm, Node key-generation options) as one unit, but not an options object built in one place and passed in another. In Rust, calls inside macro arguments (`vec![…]`, `assert!(…)`) keep single-line rules, and paths to constants (`Self::BITS`) are not resolved. A key size or curve passed to a wrapper function of the same file as a literal or constant is followed one level deep; a value passed through two wrappers, through a wrapper that reassigns its parameter, or to a wrapper defined twice in the file is not. In every language, a value computed at runtime, read from configuration, passed through more than one wrapper function, or defined in another file can be missed. Dead code can be over-reported.
- **Vendored dependencies are skipped by default** (`--include-vendored` to include them). Transitive use through a library shows up only as the library dependency.
- **In a JAR, WAR or EAR, AegisQ sees string constants, not calls.** A JCA name such as `"RSA/ECB/PKCS1Padding"` in a class's constant pool is reported against the class (`app.jar!com/bank/Crypto.class`, no line), with the usage its shape implies; the bytecode is not read, so which call uses the name, and whether it runs, is not known. A bare name (`"RSA"`, `"EC"`, `"AES"`) counts only in a class that refers to a JCA engine class, and a name built at runtime or read from configuration is missed. A key store (JKS, JCEKS, PKCS#12) is reported from its leading bytes as possible private key material, whether or not it holds a private key. Members past a cap (nested more than 3 deep, over 2 MiB of text, past 100:1 compression, past 100,000 entries or 512 MiB inflated per scan) and encrypted members are skipped with a warning, not scanned.
- **An executable's imports say what it can call, not what it calls.** For ELF and PE files AegisQ reads the libraries a binary links and the symbols it imports from them, so findings are *linked, usage unknown* (low confidence): importing `RSA_generate_key_ex` or `BCryptGenerateKeyPair` says nothing about key sizes, nor whether the code path runs. Statically linked libraries, libraries loaded with `dlopen` or `LoadLibrary`, Mach-O files, and algorithms chosen by a runtime string (`BCryptOpenAlgorithmProvider(L"RSA")`, `EVP_PKEY_CTX_new_from_name`) are not seen. A PEM private key in read-only data is reported from its header line only.
- **A container image is scanned as its layers, from a local file.** `aegisq scan --image` reads an OCI image layout (a directory or a tarball) or a `docker save` tarball; it never pulls from a registry, so export the image first. Every file of every layer goes through the rules for files, JARs and executables; an SSH host key or any other PEM private key is reported from its header line only. A file that a later layer deletes (a whiteout) or replaces is still reported, with a note that it ships in its layer but is not in the final file system: anyone with the image can still read it. Layer digests are labels; AegisQ does not hash blobs to verify them, so it says what the files claim, not that the image is the one a registry serves. Not read: zstd-compressed layers, images over 64 MiB on disk (read in memory; a warning names the cap), tar members after a PAX `size` record or a GNU sparse member (the walk stops with a warning), and the image's configuration blob (environment variables, entrypoint). Symbolic and hard links in layers are recorded, never followed, so a file reached only through a link is reported at its own path once.
- **HSM configuration and databases are not scanned.** KMS keys declared in Terraform `.tf` files are read for their key spec and usage only; Terraform state is skipped unless `--include-tfstate` is given, and even then only allow-listed attributes are read. A `.tf` file says what Terraform would create, not what the cloud account holds now.
- **A cloud KMS CLI export is a snapshot, and only some exports carry key specs.** `aws kms describe-key`, `gcloud kms keys list --format=json` and `az keyvault key show` output is read for key spec, usage, origin, state and protection level only, when a `.json` file has one of their shapes or a file is named with `--kms-export`; AegisQ never calls a cloud API, so the inventory is as complete and as current as the export. `aws kms list-keys` and `az keyvault key list` output names keys without their specs, and gives a warning instead of findings. `az keyvault key show` prints no key size, and AegisQ does not measure the RSA modulus, so an Azure RSA or `oct` key is reported without its size (medium confidence). A spec name AegisQ does not know (`SM2`, `KEM_XWING`) is reported as unclassified, never guessed.

## 4. What `aegisq bench` shows

- **A passing known-answer test shows correct outputs for those inputs.** It is not FIPS 140-3 or CAVP validation (those require an accredited lab and the full ACVP protocol), and it says nothing about side channels, fault resistance or the quality of a provider's randomness.
- **Skipped is not passed.** Production APIs deliberately hide internals: aws-lc-rs exposes no seeded ML-KEM key generation and signs only with fresh randomness, so those vectors cannot be run against it. The report lists every skip and its reason. Its ML-KEM encapsulation and ML-DSA signing are covered only indirectly, by the decapsulation and verification tests.
- **An out-of-process provider is only as trustworthy as the program you name.** `--provider-cmd` runs it with your privileges and sends it published test vectors only. AegisQ checks its answers, not what it is: a pass says that program gave the expected outputs, under the name it announced (prefixed `external:`). The Go `crypto/mlkem` helper's *keyGen (ek only)* rows compare the encapsulation key alone, because Go does not expose the expanded decapsulation key.
- **The OpenSSL 3.5 rows test one pinned build through its test parameters.** The harness in `tools/providers/openssl35` reaches deterministic outputs through parameters OpenSSL documents for testing (key generation from seeds, ML-KEM `ikme`, the `deterministic` and `test-entropy` signature parameters); a pass says that build computes the expected values from those inputs, not how it draws randomness in normal use. HashML-DSA and HashSLH-DSA are skipped because OpenSSL 3.5 does not implement them. The rows describe the build pinned in `tools/interop/PINS.toml`, not other versions or distribution builds.
- **The embedded subset is small.** 99 cases cover every test group, not every case; run the full sets (`--vectors`) before relying on a result.
- **The interoperability matrix is one version of each library, on loopback.** It shows that rustls and Go 1.24 agree on X25519MLKEM768 with each other's default settings, and that rustls and the pinned OpenSSL 3.5 build (`tools/interop/PINS.toml`) agree on X25519MLKEM768 and SecP256r1MLKEM768 in both directions, with classical X25519 and P-256 controls; other versions, other builds, middleboxes and ClientHello sizes on real networks can behave differently. The negotiated group is read on the rustls side of each connection. OpenSSL 3.5 enables X25519MLKEM768 but not SecP256r1MLKEM768 by default. SecP384r1MLKEM1024 is neither tested nor probed: rustls with aws-lc-rs does not ship it, and AegisQ does not build key exchanges itself.
- **Sizes are capacity-planning data, not a security property.** `aegisq bench sizes` reports how many bytes keys, ciphertexts, signatures and handshakes take. Agreement between a provider's output lengths and the published table says nothing about the correctness of the bytes (that is what the known-answer tests are for). The handshake counts describe one configuration: rustls with aws-lc-rs, TLS 1.3 only, one group offered, a single self-signed Ed25519 certificate, no resumption or ALPN; real certificate chains, extensions, GREASE, ECH and clients that send more than one key share change them. The server's Ed25519 key is generated for the run, held only in memory and never written or printed; only lengths are reported.

## 5. What the recommendations assume

Recommendations name standardised algorithms and constructions:

- FIPS 203/204/205 for ML-KEM, ML-DSA and SLH-DSA;
- RFC 10024 for hybrid TLS 1.3 key agreement;
- RFC 9936 for ML-KEM in CMS.

They assume a maintained, preferably validated provider. They are not a substitute for:

- review by a cryptographer of the specific protocol and its parameters;
- side-channel analysis of the implementation;
- FIPS 140-3 or Common Criteria validation where regulation requires it;
- interoperability testing with every counterparty.

Experimental libraries are flagged. The Open Quantum Safe maintainers explicitly advise against relying on liboqs to protect sensitive production data.

## 6. What `aegisq policy check` shows

- **The rules are the organisation's, not AegisQ's.** `policy check` evaluates the rule file it is given and ships no rules except the built-in private-key rule. A passing check means no finding in the report matched a deny rule past its deadline without being waived or suppressed. It says nothing about cryptography the scan did not see (section 3), and it is not a legal or regulatory assessment. The example timeline packs in `examples/policies/` are mappings to verify against their sources, labelled UNREVIEWED until a person fills in each entry's `verified_by`, and never loaded by default.
- **Deadlines are evaluated on one date.** `--as-of` defaults to today (UTC); every output states the date used. A rule with `after = 2027-06-30` is a violation from 2027-07-01.
- **Scope rules depend on the scan's policy.** `scope` matches the policy scope a finding fell into when the report was written, so the same rule can match differently when `aegisq.toml` scopes change between scans.
- **A CBOM from another tool is read best effort.** Its algorithms are classified by AegisQ's own taxonomy and assessed with the default assumptions and an unknown usage (so the worst case); scopes from `aegisq.toml` do not apply, so scope rules match none of its findings. Findings are only as complete as that tool's CBOM: secret keys and other related material, components without occurrences and non-cryptographic components are not compared. A diff involving such a CBOM is labelled best effort, and a component whose `bom-ref` changes between runs looks resolved and new.
- **Waivers are trusted.** A waive rule can exempt any finding except a private key. Review waivers like code, give them an expiry with `until`, and pin the rule file with `--policy-sha256` where the code under test must not change its own gate.

## 7. What a verified signature shows (experimental-signing, UNREVIEWED)

- **A signature says who vouched for exactly these bytes, not that they are right.** `aegisq verify` and `diff --require-signed` show that a key in your allowed-signers file signed the report (or an in-toto statement naming its SHA-256) for the namespace `aegisq-report`. They say nothing about whether the scan was complete or its findings correct.
- **The allowed-signers file decides whose signatures count.** Keep it outside the code under review, like a policy file. AegisQ shows the principals of the signing key but does not match them, has no revocation list, and an SSHSIG carries no signing time: a stolen key stays valid until it is removed from the file.
- **The signatures are classical.** Ed25519 and ECDSA P-256 could be forged by a future quantum computer. That is accepted for short-lived migration evidence until standard signing tools emit ML-DSA.
- **An AI credential finding says where, never what.** It names the provider, the pattern and the location. The value is read only to match it against the pattern and the placeholder heuristic; no part of it, its length or a hash of it is recorded, so a finding cannot be used to confirm a candidate key or to correlate one key across repositories. Keys in formats no pattern knows, and keys assigned to variables the table does not name, are missed (threat row T38).
- **Endpoints are exact hosts.** Only hosts in the endpoint table (and a few fixed-suffix patterns) are reported; a gateway, proxy or self-hosted model under another name is not recognised as AI, and a URL assembled at run time is invisible. In source files, URLs in comments are not reported; without syntax analysis that rests on a line heuristic (quoted text on lines that do not start with a comment marker).
- **MCP configurations are read where they are scanned.** `scan --ai` reads MCP client files found in the scanned tree. Desktop clients usually keep theirs in a home directory, which AegisQ reads only if a user points `scan` at it; doing so inventories that user's tools and the names of their credentials (never the values).
- **It is unreviewed.** The feature is off by default and outside the stability contract until an independent human review is recorded ([REVIEW_STATUS.md](REVIEW_STATUS.md)); do not rely on it as the only control.

## 8. What release provenance shows

- **Provenance says where an artefact came from, not that it is right.** A build provenance attestation (`gh attestation verify`) and the cosign signature over `SHA256SUMS` show that a file was built by this repository's `release.yml` from the tagged commit and has not changed since ([RELEASING.md](RELEASING.md)). They say nothing about whether that code is free of defects.
- **GitHub, its hosted runners and Sigstore are trusted.** Signing is keyless: each run gets a short-lived certificate for the workflow's identity through GitHub's OIDC token, so no long-lived signing key exists, but the ephemeral key does live on a general-purpose runner (the owner's default decision in docs/PLAN_1.0.md). AegisQ itself never generates, stores or holds a signing key.
- **The owner's approval is the control.** The jobs that sign and create the draft release run only after the owner approves the `release` environment, and only the owner publishes. A tag ruleset and that environment are repository settings, outside this code.
- **Reproducibility is reported, not enforced.** A second x86_64 Linux build is compared byte for byte in every run, but a difference does not fail the release until the check has been stable over several releases.
- **Not yet exercised on a tag.** No release has been tagged, and attestation has not yet been tried with this repository's SHA-256 commit IDs; the rc.1 rehearsal decides whether releases carry attestations or rely on the cosign fallback.

## 9. What AI discovery shows (experimental-ai, UNREVIEWED)

- **A clean AI inventory is not evidence of no AI use.** `aegisq scan --ai` reports what its rules match in the scanned files, today the AI packages declared in dependency manifests. AI used through a package the table does not list, through plain HTTP calls, URLs built at run time, keys in a secret store, binaries without source, browser use of AI products or AI features inside SaaS tools is invisible to it. Every AI section of a report says so (threat row T36).
- **It cannot prevent bypass.** It is static detection. Keeping workloads from calling AI providers directly needs network controls outside AegisQ (egress policy, an egress gateway, DNS policy) and no provider credentials on workloads. A gate on AI assets is a CI hygiene control, never the only bypass control.
- **Provider names are attributions, not facts.** A provider is named from the rule table by package name. Nothing about a provider's data retention, region or training terms is recorded or implied.
- **A passing AI gate says only that the reported AI assets passed the rules.** `policy check` with AI rules evaluates the `ai_assets` of the report it is given. A report written without `--ai`, a CBOM, or a tree whose AI use the rules cannot see passes an AI gate trivially; the output says so when the rules use AI keys and there are no AI assets. Approval is by exact host or MCP package name, so it cannot tell a gateway from another service on the same host, and it says nothing about what the gateway enforces. An AI credential is a violation of the built-in rule `aegisq.ai-credential` unless a rule waives it by path until a date: whoever controls the rule file controls that waiver, so pin the file with `--policy-sha256` (threat row T41).
- **The inventory feed is as sensitive as the report.** `scan --inventory-feed` writes one JSON line per cryptographic finding and per AI asset, without evidence or notes, to a file only (0600); AegisQ never sends it anywhere. It still tells its reader which AI services are used and where credentials were found. Once another system ingests it, its protection is that system's (threat row T41).
- **The AI corpus numbers are a regression baseline, not an accuracy claim.** `tests/corpus/AI_BASELINE.json` measures `--ai` on ten pinned libraries and SDKs and a set of synthetic negatives, labelled by an agent and not yet spot-checked by a person. Its precision and recall say how the rules behave on that sample, not on any other code base.
- **It is unreviewed.** The feature is off by default and outside the stability contract until an independent human review is recorded; its output is labelled UNREVIEWED.

## 10. What `aegisq policy lint` shows (experimental-data-policy, UNREVIEWED)

- **A well-formed policy, not a correct one.** Lint checks that a data-policy document parses, that its references resolve, that waivers stay within the org's limits and sit in an org-controlled file, and which declarations have lapsed on the lint date. It cannot tell whether the classes, flows and destinations express what the organisation intends.
- **Declarations are not verified.** A destination's retention, training use, region and jurisdictions are what the operator declared. AegisQ treats them as lapsed (`unknown`) after `review_by`, and never calls a destination "verified".
- **`approved_by` is a record, not authentication.** The parser cannot check that the named person approved a waiver; code-owner review of the org and waiver files is the control.
- **`policy resolve` proves tightening against its own decision model.** The outcome check compares the effective policy with the org's under AegisQ's rules for matching flows and assigning classes. The decision engine and any gateway must apply the same rules, or a resolved project can still be looser in practice. The effective policy is a plain file: pin its SHA-256 where it is loaded, because whoever can edit it after resolution can loosen it.
- **No enforcement yet.** Nothing in the CLI enforces a data policy; the gateway that would is a separate, unbuilt project ([PLAN_2.0.md](PLAN_2.0.md)).
