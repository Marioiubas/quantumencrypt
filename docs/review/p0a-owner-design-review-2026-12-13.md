# P0a design review input, received 2026-12-13

Source: provided by the owner (Marios Xenos) in the development session on 2026-12-13. The reviewer's name and independence are **not recorded here**. Until the owner records a named, independent human reviewer and cryptographer in `docs/reviews/LEDGER.toml`, this document is review *input*, not a recorded P0a approval. Its disposition is **changes requested**: it approves nothing.

Review baseline named by the review: commit `bb412bc5e4c0b4b4bc38f4a4c151bbc0a58f97f9a8c422195830bb93ebc49dd3`. The designs changed after that commit (W1-18d and later); remediation work must check each finding against the current text.

Standards and section numbers cited below (including RFC 10024 and RFC 9954) are as the review states them and are **unverified** until the P0A remediation work checks them against primary sources.

## Summary

The selected primitives are generally sensible. The larger risks are composition, key and identity management, and whether guarantees hold during failures, concurrent requests and recovery.

| Component | Design assessment | Disposition |
|---|---|---|
| Hybrid TLS | Sound foundation using standardized hybrid key exchange | Changes required |
| Pseudonymization | Sensible random-token design; difficult rehydration boundary | Changes required |
| Signed ledger | Credible tamper-evidence architecture; incomplete anti-rollback guarantees | Changes required |
| Vault keys | Good use of customer-managed keys; unresolved lifecycle and nonce semantics | Changes required |

Proceed with design refinement and synthetic testing. Do not approve the current designs for processing production secrets, customer datasets or regulated financial information. Keep the existing G-CRYPTO and G-SEC gates; do not weaken them to accelerate other products.

## 1. Hybrid TLS (privacy-architecture.md section 11; crates/aegisq-probe/src/tls.rs)

Right: rustls with AWS-LC, X25519MLKEM768 preferred; no custom protocol; negotiated vs advertised distinguished; classical certificate authentication, gateway plaintext and provider plaintext acknowledged.

- **TLS-01 (Critical implementation hazard).** The probe's `RecordOnly` verifier returns `ServerCertVerified::assertion()` and is installed through `.dangerous().with_custom_certificate_verifier(..)`. Correct for the read-only discovery probe (documented; records certificates, sends no application data); never suitable for the gateway. Required: separate modules and configuration types for discovery TLS and authenticated gateway TLS; WebPKI or explicitly configured customer roots; hostname, chain, validity and applicable revocation checks; the gateway must be unable to construct the record-only verifier; authentication mandatory before credentials, prompts or artifacts are sent.
- **TLS-02 (High).** Resumption semantics underspecified: original handshake strength, current key exchange and ticket protection are distinct; 0-RTT has replay risk. First enforcing gateway: TLS 1.3 only for strict hybrid destinations; approved group on the actual connection; resumption disabled initially for strict scopes; 0-RTT disabled; session tickets only after a separate lifecycle review; pools partitioned by destination, security policy and credential context; connections that no longer satisfy policy invalidated. If resumption is enabled later, record original handshake, whether fresh hybrid key agreement occurred, ticket age and current policy decision.
- **TLS-03 (High).** `require` enforced before any application write. Offer only approved hybrid groups for strict destinations where practical; no classical fallback just because the result is inspected later. Test: a rejected connection transmits zero prompt bytes and zero provider credentials.
- **TLS-04 (Informational).** Hybrid transport is not end-to-end privacy; keep this in UI, marketing and audit reports. Separate posture records for every actual connection: KMS, secret managers, MCP servers, policy services, ledger storage.

## 2. Pseudonymization and rehydration (pseudonymization-dlp.md; data-policy.md)

Right: random session-scoped surrogates; local ephemeral mapping; session and principal binding; exact-match rehydration; CSPRNG identifiers; no pseudonymization of credentials; no originals in the ledger; original class and session taint kept; equality/frequency leakage acknowledged.

- **PS-01 (High).** Make "pseudonymization alone does not declassify restricted data" an invariant for the first release. Pseudonymization is not anonymization. Default: Public per destination policy; Internal approved destinations only; Confidential explicit transformation and destination policy; Restricted no conventional external inference; Credentials deny or remove, never reversible pseudonymization. A DLP pass alone never lowers classification.
- **PS-02 (High).** Bind mappings to tenant, project/workspace, session, workload identity, effective user, authorized sink and purpose, policy version and expiry. Re-evaluate authorization at rehydration time, not only at minting. A revocation during a streaming response must not leave the original authorization valid.
- **PS-03 (Critical design blocker).** The pipeline (parse on surrogate form, guardrails, rehydrate, output DLP, release) lacks a guarantee that substituting an original value cannot change surrounding syntax (HTML, Markdown, URL, structured data). Required pipeline: parse into a typed structure; inspect links, markup and proposed tool calls; reauthorize each replacement; restore with context-safe encoding; reparse and validate; final sink authorization and DLP; release only approved output. Safest first interface: structured plain text rendered by a client that does not execute HTML, load external images or activate tool calls.
- **PS-04 (High).** A 512-byte sliding window is no general guarantee for URLs, encoded content, contextual classifiers or late-closing markup. Specify: maximum decoded input and response size; maximum markup construct and URL length; behaviour on incomplete UTF-8, JSON or markup; stateful parsing across SSE events; maximum detector match lengths; concurrent streams; termination on exceeded bounds. Full buffering by default for confidential workflows until streaming passes adversarial testing.
- **PS-05 (Medium).** Prefer 128 random bits over the 64-bit minimum unless tokenization experiments justify less. Collision probability approx. n(n-1)/2^(b+1). Replace absolute wording ("never match across sessions") with negligible collision probability plus enforced namespace isolation. Surrogates are public identifiers, not authentication tokens.

Keep random session-scoped tagged surrogates; defer format-preserving encryption, persistent tokenization and fuzzy matching.

## 3. Signed audit ledger (vault-and-ledger.md part 2; privacy-threat-model.md)

Right: HMAC tags vs commitments, hash chains vs independently authenticated history, signed checkpoints vs truth, external anchoring vs local signatures, deletion request vs destruction evidence; recognition that a party able to request KMS signatures can sign a false history.

- **LD-01 (Critical design blocker).** A separate signer service must be mandatory for any deployment described as giving independently verifiable evidence. The signer keeps its own trusted checkpoint state and enforces monotonic checkpoint numbers, extension of the previously accepted checkpoint, authorized creation and retirement of replica streams, consistency of counts and heads, atomic acceptance, rejection of conflicting histories, independent anchoring and monitoring; separate credentials, storage and deployment identity from the gateway. It strengthens history consistency, not the truth of observations.
- **LD-02 (Critical design blocker).** privacy-architecture.md 4.1 places audit after transmission and response inspection, while vault-and-ledger.md 2.2 denies an enforcing request whose audit record cannot be written. Both cannot hold. Two-phase lifecycle: evaluate and resolve destination; durably record authorized transmission intent; transmit only after durable acknowledgement; record completion, rejection, cancellation or uncertain outcome; include both in signed checkpoints. A crash between transmission and completion yields an explicit unresolved outcome.
- **LD-03 (High).** A valid signature does not prevent rollback. Verifier results distinguish: chain valid; signature valid; anchor verified; freshness verified; completeness unknown; verification failed. Retention prefix deletion needs independently trusted retention evidence; the first supplied signed checkpoint never becomes a trust root because earlier records are missing.
- **LD-04 (High).** Sorted-key JSON is not a canonical encoding. Adopt RFC 8785 (JCS) with schema restrictions; exact integer representation across Rust, Python and JavaScript (e.g. decimal strings for full-width unsigned integers); cross-language golden vectors for record hashes, genesis, checkpoints and signature verification.
- **LD-05 (Medium).** Section 2.3 and P82 state the ratchet direction backwards. With K(e+1) = KDF(K(e), label), deleting an old key while keeping the new one makes earlier keys unrecoverable; keeping an earlier key may allow deriving later ones. Prefer independent random epoch keys.
- **LD-06 (Medium).** `aegisq ledger verify` is described as offline yet calls KMS for keyed tags. Separate: offline (chains, signatures, saved anchor evidence); authorized online (selected keyed tags through customer KMS); offline without tag access reports tag verification as not performed. KMS HMAC receives the candidate message, a new data-processing boundary; keep `content_tag` disabled in the first production profile.
- **LD-07 (Medium).** ECDSA P-256 checkpoints are classical. From the start: signature algorithm identifier, signing-key version, trusted timestamp evidence, migration support; later, independently witnessed post-quantum-signed archival checkpoints.

## 4. Vault and key management (vault-and-ledger.md part 1)

Right: separation of CMKs, DEKs, provider credentials, ledger MAC keys and signing keys; preference order federated workload identity > external secret manager > AegisQ's own store (deferred until reviewed). Never reuse a key across purposes.

- **VK-01 (Critical design blocker).** AES-256-GCM nonce choice (random 96-bit or counter) is left open. Random 96-bit collision probability grows quadratically; NIST SP 800-38D limits random-nonce invocations to 2^32 per key. Preferred: an independently generated data key per immutable object or credential version, using a reviewed envelope-encryption implementation, avoiding cross-replica nonce counters under a long-lived tenant DEK.
- **VK-02 (High).** KMS encryption context binds AAD; it is not an authoritative current-version store. Use authoritative secret-manager versions or separately protected rollback-resistant metadata. Encryption context can appear in plaintext in CloudTrail: no personal data, secrets or prompt-derived metadata in it.
- **VK-03 (Critical design blocker).** Selective erasure: a wrapped DEK surviving in a backup with the CMK still present remains decryptable. For each erasure granularity specify which independently destroyable key is deleted, which wrapped copies survive and which recipients can still recover plaintext. States: active; disabled (reversible); pending deletion; destruction confirmed by KMS; erasure incomplete because recovery paths remain.
- **VK-04 (High).** CMS AuthEnvelopedData with ML-KEM KEMRecipientInfo (RFC 9629, RFC 9936) is a reasonable direction, but content authentication is not authentication of the manifest, publisher or recipient configuration. Model weights and datasets need an independently authenticated manifest (object identity, version, content digests, encryption profile, authorized recipient policy); mutable recipient metadata needs its own integrity and authorization rules so legitimate rewrapping stays possible.
- **VK-05 (High).** Envelope options: E1 ML-KEM recipient = experimental export profile; E2 independent KMS + ML-KEM recipients = defer (two decryption paths is recovery redundancy, not hybrid hedging); E3 standardized composite hybrid KEM = after interoperability and independent review; E4 KMS-wrapped symmetric DEK = default for the first vault release.
- **VK-06 (High).** Cache identity includes tenant, destination, credential version and principal scope. Invalidate on rotation, emergency revocation, kill switch or relevant policy change; document in-flight behaviour; do not promise immediate global revocation the distributed gateway cannot enforce.
- **VK-07 (High).** A tenant or job identifier in an attested field does not establish ownership; launch fields may be set by the launcher. The vault needs an independently authenticated binding between the provisioned workload, its ephemeral key, customer identity, approved job and requested key. HPKE (RFC 9180) needs a reviewed suite and valid sender authentication and does not itself prevent replay. Keep design-only until P2.

## 5. Findings register

| ID | Severity | Required correction |
|---|---|---|
| TLS-01 | Critical | Separate authenticated gateway TLS from record-only probe TLS |
| TLS-02 | High | Formalize resumption and disable early data |
| TLS-03 | High | Enforce hybrid negotiation before application transmission |
| TLS-04 | Informational | Preserve per-leg plaintext and authentication limitations |
| PS-01 | High | Prohibit automatic restricted-data declassification |
| PS-02 | High | Extend identity bindings and reauthorize at rehydration |
| PS-03 | Critical | Prevent syntax changes and disclosure after rehydration |
| PS-04 | High | Establish bounded streaming release semantics |
| PS-05 | Medium | Strengthen identifier randomness and collision specification |
| LD-01 | Critical | Require an independent checkpoint signer for strong assurance |
| LD-02 | Critical | Durably log transmission intent before egress |
| LD-03 | High | Establish checkpoint freshness and anti-rollback verification |
| LD-04 | High | Standardize canonical encoding |
| LD-05 | Medium | Correct ratchet erasure semantics |
| LD-06 | Medium | Separate offline and KMS-assisted verification |
| LD-07 | Medium | Define long-term signature migration |
| VK-01 | Critical | Finalize nonce and DEK lifecycle |
| VK-02 | High | Use authoritative credential version state |
| VK-03 | Critical | Define independently destroyable keys for erasure |
| VK-04 | High | Authenticate object manifests and recipient policy |
| VK-05 | High | Adopt a simpler default envelope profile |
| VK-06 | High | Define cache invalidation and revocation semantics |
| VK-07 | High | Independently authorize attested workloads |

23 findings: 6 critical design blockers, 12 high, 4 medium, 1 informational. Severity is the potential consequence if implemented incorrectly, not confirmed exploitable defects in deployed code. (The review's own count; the table lists 7 items marked Critical.)

## 6. Required security testing

| Test | Acceptance |
|---|---|
| TLS certificate validation | Wrong hostname, untrusted or expired certificate rejected |
| Hybrid enforcement | Classical-only connection rejected without transmitting application data |
| TLS resumption | Cannot bypass a newly strengthened policy |
| Pseudonym isolation | No cross-tenant, cross-session or unauthorized rehydration |
| Streaming boundaries | Surrogates split across events processed safely |
| Output rendering | Rehydration cannot introduce active content |
| Concurrent sessions | No mapping races, unauthorized reuse or stale authorization |
| Ledger write failure | No external transmission without durable intent |
| Ledger tampering | Altered, deleted, reordered and conflicting records detected against trusted evidence |
| Checkpoint rollback | Older signed history cannot be presented as current |
| Vault substitution | Ciphertext cannot be moved between unauthorized contexts |
| Credential rollback | Superseded credential versions rejected |
| Nonce lifecycle | No reuse under the same key during restart, retry or concurrency |
| Erasure | All configured recovery paths accounted for |
| Secret leakage | Synthetic secret canaries absent from logs, errors and telemetry |
| Recovery | Interrupted writes and rotations recover without weakening guarantees |

Production cryptographic keys are never distributed to general-purpose test or compute worker pools.

## 7. Recommended owner decisions

| Decision | Recommendation |
|---|---|
| Credential custody | External secret manager or federation only for W1 |
| First KMS | AWS KMS, subject to customer requirements |
| KMS outage | Fail closed where an authorized unwrap is unavailable |
| Credential cache | Short, bounded and revocation-aware |
| Envelope encryption | E4 by default |
| Erasure granularity | Tenant-level initially; no unsupported per-subject guarantees |
| Ledger class visibility | Explicit class metadata, accessible only to cleared reviewers |
| Prompt content tags | Disabled |
| Observe-mode audit failure | Explicit degraded state and alert; no enforcement claim |
| Checkpoint signatures | Established format, classical initially, crypto-agile |
| External anchoring | Separate customer-controlled account with independent monitoring |
| Confidential computing | P2, independently reviewed |
| HSM integration | Out-of-process bridge as proposed |
| Tag verification | KMS-side verification where authorized; no raw key export |
| Checkpoint signer | Separate service mandatory for strong assurance |

## 8. Recommended implementation order

1. Authenticated gateway and hybrid TLS.
2. External secret-manager integration.
3. One-way redaction and egress enforcement.
4. Durable audit records and independent signing.
5. Reversible pseudonymization.
6. Envelope encryption and key lifecycle management.
7. Confidential computing and attested key release.

## Owner's remediation brief (2026-12-13, summarized)

Treat the designs as unapproved proposals. Resolve the findings above in design text before any security-sensitive gateway, pseudonymization, ledger or vault code. Preserve all G-CRYPTO and G-SEC human gates; an agent-generated review never counts. Verify standards and library support against primary sources (RFC 10024, RFC 9954, current TLS 1.3 specifications, RFC 8785, RFC 9629, RFC 9936, RFC 5083, RFC 9180, NIST SP 800-38D), recording exact sections, dependency versions, interoperability requirements and unresolved assumptions; invent no constructions. Deliverables: `docs/review/P0A_CRYPTO_SECURITY_REVIEW.md`, `docs/review/P0A_REMEDIATION_MATRIX.md`, updated privacy-architecture.md, pseudonymization-dlp.md, vault-and-ledger.md, data-policy.md, privacy-threat-model.md and PLAN_2.0.md, explicit protocol state machines and failure semantics, test-vector and interoperability specifications, an adversarial security test plan and a human reviewer handoff packet. Every finding has an evidence reference, proposed correction, acceptance test, remaining assumptions and review status. Do not mark findings independently approved; do not publish releases or deploy customer workloads without authorization.
