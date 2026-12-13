# P0a adversarial security test plan

Status: **agent-written plan; nothing is approved and no test exists yet.**
Input: section 6 ("Required security testing") of the owner's P0a design review
input, [p0a-owner-design-review-2026-12-13.md](p0a-owner-design-review-2026-12-13.md),
and the acceptance tests the remediation added to the designs. Plan:
[PLAN_2.0.md](../PLAN_2.0.md) workstream P0A-R-packet.

Every test below is a requirement on a work item of the enforcement track
(the gateway repository, PLAN_2.0.md W1-10 onward). None may be written as
gateway, vault or ledger code before the design it tests has a P0a entry in
`docs/reviews/LEDGER.toml`, and tests of a G-CRYPTO item wait for that item's
approval. A passing run of these tests never counts as P0a or P0b.

## Rules for every test

1. **Synthetic data only.** Fixtures, corpora, credentials, keys and prompts
   are synthetic. A fixture whose text matches a credential pattern is refused
   (PLAN_2.0.md "Development workflow").
2. **Canary.** Every test that handles secrets or content runs the canary
   rule: a synthetic marker, and any 8-character substring of it, must not
   appear in any log, metric, trace, decision or posture record, ledger record,
   error message or KMS request.
3. **Negative control.** Every test names a build or input that must fail it,
   so that a test which cannot fail is caught. A test without a working
   negative control does not count as run.
4. **Keys.** Production cryptographic keys are never distributed to general-purpose test or compute worker pools. Tests use keys created for the test in a local KMS emulator or a dedicated test account, destroyed after the run.
5. **Every mode.** Unless a row says otherwise, a test runs in `observe`,
   `warn`, `transform` and `fail-closed`; authentication and certificate
   failures deny in every mode, `observe` included.
6. **Zero bytes.** Where a row says "zero application bytes", a capture at the
   destination (a test server or proxy under the test's control) shows no
   application-data record, no prompt canary and no credential canary.

## Section 6 rows

Each row of review section 6 maps to one planned test (`AT-` id). The
"Design tests" column names the numbered acceptance tests in the designs that
the planned test is made of: privacy-architecture.md section 11.11 ("arch"),
pseudonymization-dlp.md section 14 ("dlp"), vault-and-ledger.md sections 1.13
("vault") and 2.11 ("ledger").

| Review test | Test | Findings | Design tests | Acceptance criterion | Negative control | Work item | Gate |
|---|---|---|---|---|---|---|---|
| TLS certificate validation | AT-01 | TLS-01 | arch 1, 2 | A wrong hostname, an untrusted root, an expired certificate and (with a supplied CRL) a revoked certificate are each rejected in every mode with zero application bytes at the server; the gateway repository's dependency and source checks fail when an `aegisq-probe` dependency or a `dangerous()` call is planted | A gateway build that installs the probe's `RecordOnly` verifier, or any verifier returning `ServerCertVerified::assertion()`, sends the request and fails | W1-10 (configuration module, dependency and source checks); W1-14 (every leg) | G-SEC |
| Hybrid enforcement | AT-02 | TLS-03 | arch 3, 4 | A `strict-hybrid` leg against a classical-only server is denied with zero application bytes, no prompt canary and no credential canary at the server; the captured ClientHello lists only approved groups in `supported_groups` and `key_share`; the same holds for a hybrid-capable server that presents an invalid certificate | A build that writes the request before the group check (or falls back to a classical group) delivers bytes to the server and fails | W1-14 | G-CRYPTO (group list), G-SEC |
| TLS resumption | AT-03 | TLS-02 | arch 5, 6 | With resumption disabled, a second connection performs a full handshake even when the server issues tickets, and early data is never sent; after a policy change that tightens a destination's profile the next request opens a new connection; a request under another tenant's credential never reuses a pooled connection | A build with the default rustls resumption store, or a pool keyed by host alone, resumes or reuses and fails | W1-14 (handshake settings); W1-10 (pool partitioning and invalidation) | G-SEC |
| Pseudonym isolation | AT-04 | PS-02, PS-05 | dlp 2, 3, 8 | A surrogate minted in one namespace and presented in another tenant, project, session, principal, workload, effective user or uncleared sink is never restored (zero original-value bytes at the client); revocation, policy change, kill switch or session end between two stream events leaves later occurrences in surrogate form; a replica that cannot confirm the epoch restores nothing | A build that authorizes only at minting, or keys the table by session alone, restores across the boundary and fails | W1-20 | G-CRYPTO (surrogates), G-SEC |
| Streaming boundaries | AT-05 | PS-04 | dlp 5, 6 | Surrogates, detector matches, URLs and markup split at every byte position across SSE events and TCP reads give the same released output as `buffer-full`; split code points are joined; invalid UTF-8, an over-long SSE line, too many streams, too deep JSON and an over-long unclosed construct each halt with zero held bytes released; a default `confidential` session receives nothing before the response is complete | A build that releases on the 512-character window alone fails the split test for a URL longer than the window | W1-12 (bounded parser, release invariant); W1-20 (surrogate hold-back) | G-SEC |
| Output rendering | AT-06 | PS-03 | dlp 4 | For each supported renderer, a corpus of original values containing markup, URL schemes, `www.` prefixes, bidirectional controls and NUL, placed next to links, autolinks, images, HTML, code and table cells, yields no node, link, autolink, image or HTML element absent from the surrogate-form parse and no restored value inside a URL; nothing is restored for an unknown renderer | A build that splices values without context-safe encoding, or skips the reparse, introduces active content and fails | W1-20 (restoration pipeline); W1-12 (link and image guardrails) | G-SEC |
| Concurrent sessions | AT-07 | PS-02, PS-05, VK-06 | dlp 7; vault 8 | Parallel requests carrying one value get one surrogate; concurrent draws never insert a duplicate identifier; a revocation concurrent with a restoration is never lost; after rotation, revocation, kill switch or policy change no injection uses an old cache entry once the replica confirmed the generation; tenant B never receives tenant A's cache entry | A mapping table without insert-if-absent, or a credential cache keyed by destination alone, produces a duplicate or a cross-tenant entry and fails | W1-20 (mappings); W1-10 (credential cache for brokering) | G-SEC |
| Ledger write failure | AT-08 | LD-02 | ledger 1, 2 | With the intent store unwritable, an enforcing request is denied with zero application bytes and no credential at the destination; killing the replica after the first byte and restarting yields an `unresolved` outcome before any new intent and a consistent open-intent count in the next checkpoint | A build that writes the record after transmission, or skips the restart scan, fails | W1-10 (intent and outcome records); W1-21 (chain and checkpoints) | G-SEC |
| Ledger tampering | AT-09 | LD-01, LD-04 | ledger 3, 4, 7, 11 | Flipping one byte, removing a middle interval, reordering records or presenting a conflicting history for an anchored checkpoint makes `ledger verify` exit 1; the signer refuses skipped or repeated numbers, wrong previous hashes, non-extending heads, unretired stream removal, unauthorised genesis, inconsistent counts and a second body for an accepted number; fault injection around the atomic commit never leaves a signature without state | A signer that checks only request authentication, or a verifier that checks signatures but not chain extension, accepts a tampered history and fails | W1-21 (verifier, signer service) | G-CRYPTO (C11, C12), G-SEC |
| Checkpoint rollback | AT-10 | LD-03, LD-07 | ledger 5, 6, 10 | An older, correctly signed ledger presented with a newer trusted head yields `verification failed` for freshness and exit 1; without a head it is `not verified` and exits 1 under `--profile strong`; a truncated ledger without retention evidence never uses its first retained checkpoint as a trust root; every summary lists every result class; a checkpoint whose `sig_alg` or key version is outside policy fails | A verifier that trusts the first supplied checkpoint passes the truncated ledger and fails the test | W1-21 | G-CRYPTO (C13), G-SEC |
| Vault substitution | AT-11 | VK-01, VK-02, VK-04 | vault 1, 6 | A ciphertext or wrapped data key moved to another tenant's, credential's, version's, object's or purpose's record fails to decrypt; an object with a valid envelope is refused when its manifest is missing, rolled back, signed outside the allowed publishers, mixes parts of two versions or names a recipient outside the policy | A store whose associated data omits the version, or a consumer that checks only AuthEnvelopedData authentication, opens the moved or substituted object and fails | W2-01 (credentials); W2-02 (objects and manifests) | G-CRYPTO (C1, C14), G-SEC |
| Credential rollback | AT-12 | VK-02 | vault 2 | Restoring an earlier store record, which decrypts, is refused before use because the authoritative version record (secret-manager version or rollback-resistant record) names a newer version; an unreadable version record denies | A vault that trusts the store's own version field or the KMS encryption context uses the restored credential and fails | W1-10 (secret-manager references in W1); W2-01 (built-in store) | G-SEC, G-CRYPTO (C1, C2) |
| Nonce lifecycle | AT-13 | VK-01 | vault 3 | Under restarts, retries and many concurrent writers of one credential or object, an instrumented KMS and envelope library count exactly one encryption per data key | A build with a shared per-tenant key and random IVs is flagged by the counter and fails | W2-01; W2-02 | G-CRYPTO (C1, C3) |
| Erasure | AT-14 | VK-03, LD-05 | vault 5; ledger 8 | For each granularity of vault-and-ledger.md 1.10.1, a deployment with a backup, a snapshot, a KMS replica and an E1 recipient reports `erasure incomplete` with each remaining path until destroyed or expired, and never reports `disabled (reversible)` or `pending deletion` as erased; destroying one epoch key leaves the neighbouring epochs verifiable and that epoch unverifiable | A reporter that inspects only the live store reports erased too early; an HKDF-from-root epoch design recovers the destroyed key; both fail | W2-03 (crypto-shredding); W2-08 (ledger erasure keys) | G-CRYPTO (C7, C10), G-SEC |
| Secret leakage | AT-15 | TLS-04, LD-06, VK-02 | arch 7; dlp canary; vault 4, 11; ledger 9, 12 | The canary rule passes over every log, error, metric, trace, decision record, posture record, ledger record, verifier output and captured KMS request; no encryption context carries a principal name, e-mail address or prompt-derived value; offline `ledger verify` reads no key file and reports `tag verification: not performed` | A build that puts a destination display name holding a canary in the encryption context, or logs a request body at debug level, fails | W1-10 (decision records, logs); W1-14 (posture records); W1-21 (ledger); W2-01 (KMS requests) | G-SEC |
| Recovery | AT-16 | VK-02, VK-04, LD-01, LD-02 | vault 10; ledger 2, 4 | An interrupted credential write leaves the version record naming the old or the new version, never one that does not exist; an interrupted rewrap leaves the object openable under the old or the new recipient set, both inside the policy; an interrupted checkpoint commit and an interrupted egress recover to a state that the next checkpoint and the restart scan account for, without weakening any guarantee | A writer that updates the version record before the credential is stored, or releases a signature before committing signer state, leaves an unrecoverable or unaccounted state and fails | W2-01; W2-03; W1-21 | G-SEC, G-CRYPTO (C1, C12) |

## Tests for findings outside section 6

Section 6 does not cover every finding. These planned tests come from the
remediation's acceptance tests and close the gap, so that every finding has
at least one planned adversarial test.

| Test | Findings | Design tests | Acceptance criterion | Negative control | Work item | Gate |
|---|---|---|---|---|---|---|
| AT-17 | TLS-04 | arch 7, 8 | Every connection on every leg (client, provider, KMS, secret manager, MCP servers, policy service, ledger storage, taint store, kill-switch channel, SIEM export) produces exactly one posture record; an interop matrix like PLAN_1.0 workstream 04-06 runs per leg profile; a wording review of the gateway's reports finds no end-to-end or post-quantum-secure claim | A leg that bypasses the shared connection module produces no record and fails | W1-14 | G-SEC |
| AT-18 | PS-01 | dlp 1 | A policy with `pseudonymize` or `tokenize` in `restricted`'s `declassifiable_by` is refused by the parser, and with that check disabled in a test build the engine still keeps `restricted`; a `credentials` part is denied in every enforcing mode under any transform flow, with no mapping created; a part in which no detector fires keeps its provenance class | A build that honours the declassification list lowers the class and fails | W1-20 (with the data-policy parser and engine in `aegisq-policy`) | G-SEC |
| AT-19 | PS-05 | dlp 8 | Identifiers carry 128 bits from the OS CSPRNG; candidates equal to inputs, live surrogates or retired identifiers are redrawn; a colliding real input retires the mapping for good; a surrogate presented to another namespace is plain text even when the identifier exists there | A fixed-seed build fails the randomness test | W1-20 | G-CRYPTO (surrogate generation) |
| AT-20 | LD-04 | ledger 7 | The Rust, Python and JavaScript consumers reproduce every golden vector of vault-and-ledger.md 2.4.2, including the integer edges, and reject every negative vector with its failure class ([P0A_TEST_VECTORS.md](P0A_TEST_VECTORS.md)) | An encoder that sorts keys but emits JSON numbers fails the integer vectors | W1-21 | G-CRYPTO (C11) |
| AT-21 | LD-06 | ledger 9 | `ledger verify` runs with no network namespace and reads no key file; the online subcommand reaches only the configured KMS endpoint through a proxy that refuses every other host; a version 1 record carrying `content_tag` is rejected | A verifier that calls KMS from the offline subcommand fails under the network namespace | W1-21 | G-SEC (S11) |
| AT-22 | VK-05 | vault 7 | The default configuration produces only E4 objects; E1 needs the experimental setting and labels the manifest; an E2 or E3 configuration is refused | A build that accepts an E2 configuration fails | W2-02 | G-CRYPTO (C3, C4) |
| AT-23 | VK-07 | vault 9 | Evidence of the approved image launched in another account, with the victim's identifiers in its launch fields, is refused because no job approval record and workload identity match; a replayed release message is refused (P2 only) | A vault that checks only the measurement and launch fields releases the key and fails | W3-01 (design); W3-03 (implementation after approval) | G-CRYPTO (C8, C9) |

## Coverage by finding

| Finding | Planned tests |
|---|---|
| TLS-01 | AT-01 |
| TLS-02 | AT-03 |
| TLS-03 | AT-02 |
| TLS-04 | AT-15, AT-17 |
| PS-01 | AT-18 |
| PS-02 | AT-04, AT-07 |
| PS-03 | AT-06 |
| PS-04 | AT-05 |
| PS-05 | AT-04, AT-07, AT-19 |
| LD-01 | AT-09, AT-16 |
| LD-02 | AT-08, AT-16 |
| LD-03 | AT-10 |
| LD-04 | AT-09, AT-20 |
| LD-05 | AT-14 |
| LD-06 | AT-15, AT-21 |
| LD-07 | AT-10 |
| VK-01 | AT-11, AT-13 |
| VK-02 | AT-11, AT-12, AT-15, AT-16 |
| VK-03 | AT-14 |
| VK-04 | AT-11, AT-16 |
| VK-05 | AT-22 |
| VK-06 | AT-07 |
| VK-07 | AT-23 |

## Open points for the reviewers

- The planned tests specify behaviour; harnesses (TLS test servers, SSE
  splitters, KMS emulators, fault injectors) belong to the gateway repository
  and are G-SEC items of their own where they parse untrusted input.
- Interoperability peers and vector producers are named in
  [P0A_TEST_VECTORS.md](P0A_TEST_VECTORS.md); their availability at the
  versions the gateway pins is unverified.
- Latency costs of the tested behaviour (full handshakes, `buffer-full`,
  write-ahead intents, one KMS call per write) are not measured by this plan;
  privacy-architecture.md section 10 owns the budget.
