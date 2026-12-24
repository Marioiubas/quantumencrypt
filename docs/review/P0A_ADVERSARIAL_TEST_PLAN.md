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

Revised 2026-12-24 after the AI review of 2026-12-23 (not a human review;
this revision is not approved). That review judged AT-01 to AT-03, AT-05 to
AT-09, AT-11 to AT-13, AT-16, AT-18, AT-19 and AT-22 insufficient, mostly
because a negative control could not fail or a failure path was missing. Those
rows are extended, others have a stronger control, and AT-24 to AT-29 are new.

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
| TLS certificate validation | AT-01 | TLS-01 | arch 1, 2 | A wrong hostname, an untrusted root, an expired certificate and (with a supplied CRL) a revoked certificate are each rejected in every mode with zero application bytes at the server, on every leg and through every client library in use; an expired CRL is an error on every profile; the gateway repository's checks fail when an `aegisq-probe` dependency is planted (also behind a feature, for another target, or as a build or dev dependency) or a `dangerous()` call (also through a qualified path or an alias); a leg that neither uses the constructor nor stands on the exception list does not start | A gateway build that installs the probe's `RecordOnly` verifier, or any verifier returning `ServerCertVerified::assertion()`, sends the request and fails; a build with rustls' default expiration policy accepts the expired CRL and fails; an SDK client with verification switched off sends the request and fails | W1-10 (configuration module, dependency and source checks); W1-14 (every leg) | G-SEC |
| Hybrid enforcement | AT-02 | TLS-03 | arch 3, 4 | A `strict-hybrid` leg against a classical-only server is denied with zero application bytes, no prompt canary and no credential canary at the server; the captured ClientHello lists only approved groups in `supported_groups` and `key_share`; the same holds for a hybrid-capable server that presents an invalid certificate | A build whose leg wrongly offers a classical group too and writes the request before the group check delivers bytes to the server and fails. (An early write alone is no control: with only hybrid groups offered, the handshake with a classical-only server never completes and nothing is sent) | W1-14 | G-CRYPTO (group list), G-SEC |
| TLS resumption | AT-03 | TLS-02 | arch 5, 6 | With resumption disabled, a second connection performs a full handshake even when the server issues tickets, and early data is never sent; after a policy change that tightens a destination's profile the next request opens a new connection; a request under another tenant's credential never reuses a pooled connection; on the inbound leg no ticket is issued and no session resumed, and a client certificate revoked between two connections is refused at the second | A gateway whose `ServerConfig` keeps the rustls defaults issues tickets and admits the revoked client, and fails; a build with the default rustls resumption store, or a pool keyed by host alone, resumes or reuses and fails | W1-14 (handshake settings); W1-10 (pool partitioning and invalidation) | G-SEC |
| Pseudonym isolation | AT-04 | PS-02, PS-05 | dlp 2, 3, 8 | A surrogate minted in one namespace and presented in another tenant, project, session, principal, workload, effective user or uncleared sink is never restored (zero original-value bytes at the client); revocation, policy change, kill switch or session end between two stream events leaves later occurrences in surrogate form; the same when the taint rises, or a waiver, a `review_by` date or the mapping expires; clearing a kill switch restores no revoked mapping; a replica that cannot confirm the epoch restores nothing | A build that authorizes only at minting, or keys the table by session alone (tested with the same session id under two principals), restores across the boundary and fails; a build that keeps an epoch it could not confirm restores after the revocation and fails | W1-20 | G-CRYPTO (surrogates), G-SEC |
| Streaming boundaries | AT-05 | PS-04 | dlp 5, 6 | Surrogates, detector matches, URLs and markup split at every byte position across SSE events and TCP reads give the same released output as `buffer-full`; split code points are joined; invalid UTF-8, an over-long SSE line, too many streams, too deep JSON and an over-long unclosed construct each halt with zero held bytes released; a default `confidential` session receives nothing before the response is complete; a detector hit in the final check is not released in `transform` or `fail-closed`; an abort in each state of the release machine releases nothing more; with more buffered responses than a principal's reservation allows, its next request is denied before sending and other principals' responses complete | A build that releases on the 512-character window alone fails the split test for a URL longer than the window; a build that only reverts surrogates on a detector hit releases the text and fails; a build that counts memory when a buffer grows stops another principal's response and fails | W1-12 (bounded parser, release invariant); W1-20 (surrogate hold-back) | G-SEC |
| Output rendering | AT-06 | PS-03 | dlp 4 | For each supported renderer, a corpus of original values containing markup, URL schemes, `www.` prefixes, bidirectional controls and NUL, placed next to links, autolinks, images, HTML, code and table cells, yields no node, link, autolink, image or HTML element absent from the surrogate-form parse and no restored value inside a URL; nothing is restored for an unknown renderer; with the boundary rule and the encoding off, the reparse alone catches each case, and with the reparse off, the other two do, on a renderer with markup | A build with all layers off introduces active content and fails. (Switching off one layer is no control, because the others still catch the case) | W1-20 (restoration pipeline); W1-12 (link and image guardrails) | G-SEC |
| Concurrent sessions | AT-07 | PS-02, PS-05, VK-06 | dlp 7; vault 8 | Parallel requests carrying one value get one surrogate; concurrent draws never insert a duplicate identifier; a revocation concurrent with a restoration is never lost; after rotation, revocation, kill switch or policy change no injection uses an old cache entry once the replica confirmed the generation; tenant B never receives tenant A's cache entry; a fetch held while its version is revoked does not enter the cache; an entry that was stale is not used after the generation moved; a revoked version is refused after a restart and from `previous` | A cache that tags entries with the generation read after the fetch keeps the revoked version and fails; a mapping table without insert-if-absent, or a credential cache keyed by destination alone, produces a duplicate or a cross-tenant entry and fails | W1-20 (mappings); W1-10 (credential cache for brokering) | G-SEC |
| Ledger write failure | AT-08 | LD-02 | ledger 1, 2 | With the intent store unwritable, an enforcing request is denied with zero application bytes and no credential at the destination; killing the replica after the first byte and restarting yields an `unresolved` outcome before any new intent and a consistent open-intent count in the next checkpoint; the same with the replica and its disk lost (the stream is reported as orphaned and closed only by an authorised successor) and with the power cut right after the acknowledgement; an intent past its maximum age is aborted before it is closed, and a late result becomes a `late-outcome` event; every retry has its own intent | A build that writes the record after transmission, or skips the restart scan, fails; a build that acknowledges from the page cache or from a local disk loses the intent and fails | W1-10 (intent and outcome records); W1-21 (chain and checkpoints) | G-SEC |
| Ledger tampering | AT-09 | LD-01, LD-04 | ledger 3, 4, 7, 11 | Flipping one byte, removing a middle interval, reordering records or presenting a conflicting history for an anchored checkpoint makes `ledger verify` exit 1; the signer refuses skipped or repeated numbers, wrong previous hashes, non-extending heads, unretired stream removal, unauthorised genesis, inconsistent counts, a time that goes back, key and algorithm fields other than its own, and a second body for an accepted or reserved number; with a fault or a lost KMS reply at each step between reservation and release, no signature is released without state, and an instrumented KMS shows that no second body is ever submitted for a reserved number; the same body sent again returns the stored signature | A signer that checks only request authentication, or a verifier that checks signatures but not chain extension, accepts a tampered history and fails; a signer that signs first and stores second submits a second body after the fault and fails | W1-21 (verifier, signer service) | G-CRYPTO (C11, C12), G-SEC |
| Checkpoint rollback | AT-10 | LD-03, LD-07 | ledger 5, 6, 10 | An older, correctly signed ledger presented with a newer trusted head yields `verification failed` for freshness and exit 1; without a head it is `not verified` and exits 1 under `--profile strong`; a truncated ledger without retention evidence never uses its first retained checkpoint as a trust root; every summary lists every result class; a checkpoint whose `sig_alg` or key version is outside policy fails; a checkpoint signed with a retired key and dated back into its window fails when the evidence time lies outside the window, and is `not checked` without evidence | A verifier that trusts the first supplied checkpoint passes the truncated ledger and fails the test; one that ignores the head's age, one that reads `sig_alg` from outside the signed body, and one that compares the window with the checkpoint's own time each accept a prepared ledger and fail | W1-21 | G-CRYPTO (C13), G-SEC |
| Vault substitution | AT-11 | VK-01, VK-02, VK-04 | vault 1, 6 | A ciphertext or wrapped data key moved to another tenant's, credential's, version's, object's or purpose's record fails to decrypt; an object with a valid envelope is refused when its manifest is missing, rolled back, signed outside the allowed publishers, mixes parts of two versions names a recipient outside the policy, belongs to another tenant, or rests on a policy signed with the publisher's key; the KMS context and the associated data of the content are each tested with the other switched off | A store that omits the version from both the KMS context and the associated data, with ciphertext and wrapped key moved together, or a consumer that checks only AuthEnvelopedData authentication, opens the moved or substituted object and fails | W2-01 (credentials); W2-02 (objects and manifests) | G-CRYPTO (C1, C14), G-SEC |
| Credential rollback | AT-12 | VK-02 | vault 2 | Restoring an earlier store record, which decrypts, is refused before use because the authoritative version record (secret-manager version or rollback-resistant record) names a newer version; an unreadable version record denies; restoring the store and the version record together is refused because the freshness value outside them is ahead, and stays refused until the operators reconcile | A vault that trusts the store's own version field or the KMS encryption context uses the restored credential and fails; a vault without the freshness value passes the joint restore and fails; in W1, a gateway that keeps a pinned old `VersionId` of the secret manager uses it and fails | W1-10 (secret-manager references in W1); W2-01 (built-in store) | G-SEC, G-CRYPTO (C1, C2) |
| Nonce lifecycle | AT-13 | VK-01 | vault 3 | Under restarts, retries and many concurrent writers of one credential or object, an instrumented KMS and envelope library count one message per data key, inside the invocation budget that the implementation's IV construction allows; an object whose tag is not 16 octets, or whose `aes-ICVlen` is absent, is refused | A build with a shared per-tenant key and random IVs, and a build that reuses the data key when a write is retried, are flagged by the counter and fail | W2-01; W2-02 | G-CRYPTO (C1, C3) |
| Erasure | AT-14 | VK-03, LD-05 | vault 5; ledger 8 | For each granularity of vault-and-ledger.md 1.10.1, a deployment with a backup, a snapshot, a KMS replica and an E1 recipient reports `erasure incomplete` with each remaining path until destroyed or expired, and never reports `disabled (reversible)` or `pending deletion` as erased; a refused schedule, a deletion cancelled by another identity, an unreachable KMS, an imported key and a remaining MAC key of the tenant each give `erasure incomplete` with the reason; destroying one epoch key in the KMS leaves the neighbouring epochs verifiable and that epoch unverifiable; a wrapped epoch key restored from a backup makes its tags verifiable again, and the report says so | A reporter that inspects only the live store reports erased too early; a reporter that infers destruction from the scheduled date reports a cancelled deletion as erased; an HKDF-from-root epoch design recovers the destroyed key; both fail | W2-03 (crypto-shredding); W2-08 (ledger erasure keys) | G-CRYPTO (C7, C10), G-SEC |
| Secret leakage | AT-15 | TLS-04, LD-06, VK-02 | arch 7; dlp canary; vault 4, 11; ledger 9, 12 | The canary rule passes over every log, error, metric, trace, crash report, decision record, posture record, ledger record, entry of the shared enforcement store, verifier output and captured KMS request, and searches the canary also in base64, hexadecimal and percent-encoded form; no encryption context carries a principal name, e-mail address or prompt-derived value; offline `ledger verify` reads no key file and reports `tag verification: not performed` | A build that puts a destination display name holding a canary in the encryption context, or logs a request body at debug level, or writes it base64-encoded into an error, fails | W1-10 (decision records, logs); W1-14 (posture records); W1-21 (ledger); W2-01 (KMS requests) | G-SEC |
| Recovery | AT-16 | VK-02, VK-04, LD-01, LD-02 | vault 10; ledger 2, 4 | An interrupted credential write leaves the version record naming the old or the new version, never one that does not exist; an interrupted rewrap leaves the object openable under the old recipient only while a signed transition lists it, and under the new one after, in each state of the rewrap machine; an object whose recipient was removed for cause is refused at once; an interrupted checkpoint commit and an interrupted egress recover to a state that the next checkpoint and the restart scan account for, without weakening any guarantee | A writer that updates the version record before the credential is stored, or releases a signature before committing signer state, leaves an unrecoverable or unaccounted state and fails; a consumer that accepts the recipients of any earlier policy opens the object of the removed recipient and fails | W2-01; W2-03; W1-21 | G-SEC, G-CRYPTO (C1, C12) |

## Tests for findings outside section 6

Section 6 does not cover every finding. These planned tests come from the
remediation's acceptance tests and close the gap, so that every finding has
at least one planned adversarial test.

| Test | Findings | Design tests | Acceptance criterion | Negative control | Work item | Gate |
|---|---|---|---|---|---|---|
| AT-17 | TLS-04 | arch 7, 8 | Every connection on every leg (client, provider, KMS, secret manager, MCP servers, policy service, ledger storage, taint store, kill-switch channel, SIEM export) produces exactly one posture record, compared with a count of connections taken at the network and not from the gateway; an interop matrix like PLAN_1.0 workstream 04-06 runs per leg profile; a wording review of the gateway's reports finds no end-to-end or post-quantum-secure claim | A leg that bypasses the shared connection module produces no record and fails | W1-14 | G-SEC |
| AT-18 | PS-01 | dlp 1 | A policy with `pseudonymize` or `tokenize` in `restricted`'s `declassifiable_by` is refused by the parser, and with that check disabled in a test build the engine still keeps `restricted`; the same for `redact` and `drop-field` until the owner decides decision 6 of data-policy.md; a `credentials` part is denied in every mode, `observe` included, under any transform flow, with no mapping created; a part in which no detector fires keeps its provenance class | A build that honours the declassification list lowers the class and fails (the engine of the command-line tool does so for `redact` today, gap G75) | W1-20 (with the data-policy parser and engine in `aegisq-policy`) | G-SEC |
| AT-19 | PS-05 | dlp 8 | Identifiers carry 128 bits from the OS CSPRNG; candidates equal to inputs, live surrogates or retired identifiers are redrawn; two process starts give different identifiers; an error of the random source mints nothing; an issued tagged surrogate that comes back in the next turn is an echo and stays usable, a colliding format-shaped one retires its mapping for good; a surrogate presented to another namespace is plain text even when the identifier exists there | A fixed-seed build fails the randomness test; a generator that repeats its output has to stop the minting, and a build that redraws for ever or accepts the duplicate fails; a build that retires on an echo restores nothing from the second turn on and fails | W1-20 | G-CRYPTO (surrogate generation) |
| AT-20 | LD-04 | ledger 7 | The Rust, Python and JavaScript consumers reproduce every golden vector of vault-and-ledger.md 2.4.2, including the integer edges, and reject every negative vector with its failure class ([P0A_TEST_VECTORS.md](P0A_TEST_VECTORS.md)) | An encoder that sorts keys but emits JSON numbers fails the integer vectors; a parser that keeps the last of two equal property names, or ignores unknown ones, fails the negative vectors | W1-21 | G-CRYPTO (C11) |
| AT-21 | LD-06 | ledger 9 | `ledger verify` runs with no network namespace and reads no key file; the online subcommand reaches only the configured KMS endpoint through a proxy that refuses every other host; a version 1 record carrying `content_tag` is rejected | A verifier that calls KMS from the offline subcommand fails under the network namespace, and a network trace shows the attempt; a verifier that opens a planted key file, and one that accepts the `content_tag` record, fail | W1-21 | G-SEC (S11) |
| AT-22 | VK-05 | vault 7 | The default configuration produces only E4 objects; E1 needs the experimental setting and labels the manifest; an E2 or E3 configuration is refused, and so is any object with two recipients, whichever tool wrote it | A build that accepts an E2 configuration fails; a consumer that opens the first recipient it understands accepts the object with two and fails | W2-02 | G-CRYPTO (C3, C4) |
| AT-23 | VK-07 | vault 9 | Evidence of the approved image launched in another account, with the victim's identifiers in its launch fields, is refused because no job approval record and workload identity match; a replayed release message is refused; report data without the approval record's digest or job nonce is refused; Auth mode with a KEM that is not a DHKEM is refused at configuration (P2 only) | A vault that checks only the measurement and launch fields releases the key and fails; a workload that keeps no used nonces accepts the replayed release and fails | W3-01 (design); W3-03 (implementation after approval) | G-CRYPTO (C8, C9) |
| AT-24 | TLS-02, PS-02, VK-06 | none; privacy-architecture.md 4.4, 4.5, 9 and data-policy.md 8, 9 | With the shared store on several copies: a taint write confirmed before the primary is lost is still there after the failover; after an unclean failover or a restore, older sessions and floors are `restricted`; parallel requests over all replicas never pass a counter together; a user assertion is accepted once in the whole deployment; a replica cut off before a kill switch was set sends nothing once `T_kill` has passed, in every mode; a `declassify` is refused when the taint rose after the review or a request is in flight; an unreadable store denies as section 4.5 states | A store with asynchronous replication loses the taint and fails; counters and used token ids kept per replica are passed and fail; a gateway that denies only destinations last known as killed goes on sending and fails; a `declassify` without the version check removes the later taint and fails | W1-10 | G-SEC |
| AT-25 | PS-04 | none; privacy-architecture.md 5.1 | A request beyond each limit of section 5.1 (headers, slow headers, body as received, body after decoding, ratio, depth, elements, parts, requests in flight) is denied in every mode, `observe` included, without the rest being read and with memory inside the reservation; requests of other principals go on | A build that reads and decodes the whole body before it checks exceeds the reservation and fails | W1-10 (request limits); W1-12 (parser) | G-SEC |
| AT-26 | LD-01 | ledger 4 | A signer whose storage was restored to an earlier snapshot, or whose anchor store cannot be read or holds a hash it does not know, signs nothing until an operator reconciles forward; the first checkpoint is accepted only with the hash of the ledger's genesis object; checkpoints waiting for the anchor beyond the set number halt the signer | A signer without the reconciliation at start signs a second history from the snapshot and fails | W1-21 | G-CRYPTO (C12), G-SEC |
| AT-27 | LD-03 | ledger 6 | Retention evidence made after the period was shortened, used and set back is refused; a deleted interval is judged by the longest period in force while it existed; a ledger whose start is not verified exits 1 under both profiles | A verifier that uses the policy in force at the deletion accepts the early deletion and fails | W1-21 | G-CRYPTO (C13), G-SEC |
| AT-28 | VK-01, VK-04, VK-05 | vault 3, 6, 7 | An RSA or elliptic-curve wrapping key is refused when the configuration is loaded; an EnvelopedData object, also one made from an authenticated object, is refused before anything is decrypted; a consumer outside the deployment without a freshness input reports `freshness: not checked`; a recoverable ledger block moved to another record does not decrypt | A consumer that accepts EnvelopedData decrypts the converted object and fails; a build with one tenant key for all recoverable blocks is flagged by the counter and fails | W2-01; W2-02; W2-08 (recoverable blocks) | G-CRYPTO (C1, C2, C3, C14) |
| AT-29 | TLS-02 | arch 6 | After a reset, a time-out, a TLS alert, an end without `close_notify`, a cancelled request, a halted response, a framing error or left-over bytes, the connection is closed and never used again; a new CRL, the end of the leaf certificate and the maximum age retire a pooled connection, inbound mTLS included | A pool that takes every connection back gives the rest of a cancelled response to the next principal and fails | W1-10 (pool); W1-14 (every leg) | G-SEC |

## Coverage by finding

| Finding | Planned tests |
|---|---|
| TLS-01 | AT-01 |
| TLS-02 | AT-03, AT-24, AT-29 |
| TLS-03 | AT-02 |
| TLS-04 | AT-15, AT-17 |
| PS-01 | AT-18 |
| PS-02 | AT-04, AT-07, AT-24 |
| PS-03 | AT-06 |
| PS-04 | AT-05, AT-25 |
| PS-05 | AT-04, AT-07, AT-19 |
| LD-01 | AT-09, AT-16, AT-26 |
| LD-02 | AT-08, AT-16 |
| LD-03 | AT-10, AT-27 |
| LD-04 | AT-09, AT-20 |
| LD-05 | AT-14 |
| LD-06 | AT-15, AT-21 |
| LD-07 | AT-10 |
| VK-01 | AT-11, AT-13, AT-28 |
| VK-02 | AT-11, AT-12, AT-15, AT-16 |
| VK-03 | AT-14 |
| VK-04 | AT-11, AT-16, AT-28 |
| VK-05 | AT-22, AT-28 |
| VK-06 | AT-07, AT-24 |
| VK-07 | AT-23 |

The findings of the AI review of 2026-12-23 that ask for a test are covered as
follows. F1: AT-07. F2 to F5: AT-24. F6, F19: AT-09, AT-10. F7: AT-26. F8:
AT-12. F9, F28: AT-14. F10, F37: AT-08. F11, F40: AT-27. F12: AT-22. F13:
AT-16. F14: AT-03. F15: AT-05. F16: AT-02, AT-06, AT-11. F17, F24: AT-13. F18,
F22, F25, F27: AT-28. F21: AT-11. F26: AT-20. F29, F30: AT-19. F31: AT-23. F32,
s1-11: AT-29. F38: AT-07. F39: AT-04. F41: AT-01. F43: AT-18. F44, s1-10: AT-01.
F45: AT-25. F20 has no test until a mechanism is chosen, and F23, F33 to F36 and
F42 are about text or planning.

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
