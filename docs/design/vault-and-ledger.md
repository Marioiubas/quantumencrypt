# Design: custody (aegisq-vault) and the audit ledger

Status: **UNREVIEWED design proposal (P0a)**. Nothing here is built. Date: 2026-12-08. Revised 2026-12-09 to answer findings of the W1 AI-assisted pre-review ([w1-ai-prereview.md](../review/w1-ai-prereview.md)): PR-crypto-design-2 (section 2.7), -3 (section 2.8), -6 (section 1.10) and PR-arch-3 (section 2.2). For the cryptographic items each revision records the concern and a proposed direction for the human cryptographic reviewer of P0a; it decides nothing, and the pre-review approves nothing. This document changes no code, schema or existing document. It is written for the owner and for the independent human reviewers of the P0a threat-model and architecture review, and of the later P0b implementation and crypto audit. Every cryptographic construction or composition below is marked **G-CRYPTO (proposal, not approved)**; every security-sensitive parsing or enforcement path is marked **G-SEC**. Both gates are defined in [REVIEW_GATES.md](../REVIEW_GATES.md). No item may become code before its gate is passed and recorded.

Revised 2026-12-13 (workstream P0A-R-ledger): part 2 answers findings LD-01 to LD-07 of the P0a design review input ([p0a-owner-design-review-2026-12-13.md](../review/p0a-owner-design-review-2026-12-13.md)); the revision note at the start of part 2 lists what changed. Part 1 was unchanged by that workstream. Every change is a proposal awaiting human review, and the review input approves nothing.

Revised 2026-12-13 (workstream P0A-R-vault): part 1 answers findings VK-01 to VK-07 of the same review input; the revision note at the start of part 1 lists what changed. Every change is a proposal awaiting human review; nothing here is approved.

Revised 2026-12-24 to answer the AI review of 2026-12-23 of the P0a packet (findings F1 to F45 and s1-1 to s1-17). That review is not a human review, and this revision is not approved either: every change is a proposal awaiting human review. The parts that changed name the finding. Part 1: emergency revocation in the version record and the cache race (1.3.2, 1.6.1), the restore check (1.3.2), the 16-octet tag (1.3.1), wrapping keys and vendors without a context (1.7), E1 with one recipient, the downgrade defence and the open key-commitment choice (1.8, 1.8.2), the recipient policy as its own signed object and the rewrap state machine (1.8.1), the erasure rows and failure states (1.10.1, 1.10.2), and one report-data encoding (1.11). Part 2: the start of part 2 lists them.

Revised again on 2026-12-24 to answer the second AI review, of 2026-12-24 (findings P0Ab-2, 9, 12, 13, 14 and 15, with the numbers of its reports, P0A-r1 and P0A-adv). It is not a human review either, and nothing here is approved. Part 1: after a restore every credential version is unusable until it is confirmed, by two operators (1.3.2, P0Ab-2); the order of writing the freshness counter and the version record, and that any difference denies (1.3.2, P0Ab-13); a deletion must survive a restore (1.10, P0Ab-9). Part 2: the start of part 2 lists them.

Sibling designs: [privacy-architecture.md](privacy-architecture.md) (component map, credential brokering rule, deployment model, repository split), [data-policy.md](data-policy.md) (classes, destinations, modes), [pseudonymization-dlp.md](pseudonymization-dlp.md) (transforms and session tables), [aibom.md](aibom.md) and the threat model [privacy-threat-model.md](privacy-threat-model.md) (rows P1 onward). The gateway and vault are customer-deployed; a "tenant" here is a business unit or customer of the operating organisation inside one deployment (privacy-architecture.md section 1). The existing report-signing design is [signing.md](signing.md). This document goes deeper on custody and evidence only.

Two rules from the 1.0 tool carry over unchanged:

- **No secret material in output.** AegisQ never emits private key material or secret values in reports, logs, metrics, traces, crash dumps or the ledger (threat-model T1). The vault holds secrets; it never prints them.
- **No invented cryptography.** The vault and the ledger compose only established primitives through reviewed libraries, and every composition is a proposal for human review.

---

## Part 1: Vault

Revised 2026-12-13 (workstream P0A-R-vault) for findings VK-01 to VK-07 of the P0a design review input ([p0a-owner-design-review-2026-12-13.md](../review/p0a-owner-design-review-2026-12-13.md)). New: a data key per immutable object or credential version with the NIST SP 800-38D limits recorded (1.3.1, VK-01); authoritative version state outside the KMS encryption context, and opaque identifiers only in that context (1.3.2, VK-02); cache identity, invalidation and in-flight semantics with a credential cache state machine (1.6.1, VK-06); an authenticated manifest and recipient policy with authorized rewrapping (1.8.1, VK-04); the envelope profiles E4 (default), E1 (experimental), E2 (deferred) and E3 (after review) (1.8.2, VK-05); an erasure hierarchy per granularity with five lifecycle states and an erasure lifecycle state machine (1.10.1, 1.10.2, VK-03); independently authenticated workload authorization and the RFC 9180 limits for attestation-bound key release, which stays design-only until P2 (1.11, VK-07); acceptance tests (1.13). Corrected: the open nonce choice under a long-lived per-tenant key (1.3), the encryption context as a version store (1.2 V8), and the recommendation to use E1 until a composite exists (1.8). The evidence, acceptance test and open assumptions of each finding are in [P0A_REMEDIATION_MATRIX.md](../review/P0A_REMEDIATION_MATRIX.md), section VK. Every construction stays **G-CRYPTO (proposal, not approved)**; nothing here is approved.

### 1.1 Purpose and non-goals

`aegisq-vault` is the custody component of the spine. It does four jobs:

1. **Credential brokering.** Hold or fetch provider API keys and MCP tool credentials so that workloads and agents never hold them. The gateway asks the vault for a credential by reference, per destination, and injects it.
2. **Customer-managed keys (CMK).** Use the customer's existing KMS (later HSM) as the root of every key the vault uses. The vault never owns a root key.
3. **Envelope encryption.** Encrypt datasets, model artefacts, backups and recoverable ledger fields under data keys wrapped to the CMK (profile E4, the proposed default) and, only in the experimental export profile E1, to a post-quantum KEM recipient (section 1.8.2).
4. **Attestation-bound key release (P2, research).** Release a data key only to a confidential-computing environment that proves what it runs.

Non-goals:

- The vault is not a general secret manager. If a customer already runs one (HashiCorp Vault, AWS Secrets Manager, Google Secret Manager, Azure Key Vault secrets), the vault reads from it by reference. A built-in store is a fallback, not the goal.
- The vault does not implement any primitive. It calls the KMS, an HSM or a reviewed library.
- The vault does not make a provider trustworthy. A credential injected into a request to a conventional provider still lets that provider read the plaintext it receives.

### 1.2 Threats specific to custody

| Threat | Example | Main mitigation |
|---|---|---|
| V1 Secret theft at rest | Disk or backup of the gateway host is copied | Secrets stored only wrapped under a KMS key; the vault holds no unwrapped root |
| V2 Secret theft in memory | Core dump, swap, debugger, memory-disclosure bug | Short lifetime, zeroization, no swap where the platform allows, dumps disabled, minimal process |
| V3 Secret leakage through output | Key logged in an error, trace span or panic message | Secret types with no `Debug`/`Display` of the value; log lint; tests that grep output for canaries |
| V4 Over-broad access | Any gateway replica can fetch any tenant's key | Per-destination, per-tenant policy on the KMS key and on the vault reference |
| V5 Confused deputy | A client causes the gateway to inject tenant A's key into tenant B's request | Credential choice depends only on the authenticated identity and the resolved destination, never on request fields |
| V6 Stale or compromised credential | Key leaked from a developer laptop | Rotation, provider-side scope and spend limits, kill switch, AIBOM detection of stray keys (provider and location only) |
| V7 Key loss | KMS key deleted by mistake | KMS deletion waiting periods, backup of wrapped keys, documented recovery |
| V8 Rollback | Attacker restores an old wrapped credential | Before use, the vault checks the version against an authoritative current-version record held outside the store: the secret manager's current version (option B) or a separately protected, rollback-resistant version record (option C), section 1.3.2. The KMS encryption context binds a ciphertext to its version; it does not say which version is current (VK-02). The ledger is read only after the fact and is not the check |

These are carried as P-rows in [privacy-threat-model.md](privacy-threat-model.md) and become T-rows in [THREAT_MODEL.md](../THREAT_MODEL.md) (or the gateway repository's threat model) in the commit that adds the feature, as REVIEW_GATES.md requires. This document does not edit the threat model.

### 1.3 Credential brokering: storage

Three storage options, in order of preference:

| Option | What the vault stores | Notes |
|---|---|---|
| A. Workload identity federation | Nothing long-lived | The gateway exchanges its own workload identity for a short-lived provider token. Works for cloud-hosted model endpoints that accept cloud IAM. Which providers support this is to be confirmed per provider |
| B. External secret manager by reference | A reference (name, version) | The customer's secret manager holds the value and its access policy. The vault reads it at use time |
| C. Built-in store | The secret, wrapped | Each credential version is encrypted under its own data key, which is wrapped by a CMK in the customer's KMS (section 1.3.1). Only for customers without a secret manager |

For option C:

- Each credential version is encrypted once, with an AEAD (AES-256-GCM), under a data encryption key (DEK) generated for that version alone, through a reviewed envelope-encryption implementation (section 1.3.1, VK-01). The associated data binds the tenant id, the credential reference id, the version and the destination id, so a ciphertext moved to another record fails to decrypt. The nonce is no longer an open choice: with one encryption per data key, the IV the implementation draws is used once under that key. **G-CRYPTO (proposal, not approved):** the envelope implementation and the associated-data layout (C1).
- The DEK is generated and wrapped by the KMS (AWS KMS `GenerateDataKey` returns a plaintext copy and a copy encrypted under the CMK; the vault never sees the CMK). The plaintext copy is used for the one encryption and zeroized. **G-CRYPTO (proposal, not approved):** the wrapping call and the encryption-context layout per KMS (C2, section 1.3.2).
- The store is a file or database table of `{tenant, credential_ref, version, destination, wrapped_dek, ciphertext, created, expires}`, where `ciphertext` carries the IV and tag as the envelope implementation encodes them. No plaintext field is a secret. The store is not the authority on which version is current (section 1.3.2).

#### 1.3.1 Data keys per immutable unit and AES-GCM limits (VK-01)

The earlier text left the nonce strategy for a long-lived per-tenant DEK open: random 96-bit nonces with a bounded count, or a counter. Both carry a lifecycle hazard. NIST SP 800-38D limits random-IV invocations under one key to 2^32 (section 8.3), and a counter shared by gateway replicas, restarts and retries must never repeat across any of them. The design removes the long-lived key instead of managing its nonces. Rules (proposal, **G-CRYPTO**, C1):

1. **One data key per immutable unit.** A data key encrypts exactly one immutable unit: one credential version (option C), one envelope object or one split part of an object (section 1.8), or one recoverable ledger block. A new credential version, a re-encryption, or a retried write gets a fresh data key, never the key of an earlier attempt.
2. **Fresh keys from the KMS or the reviewed implementation.** Data keys come from the KMS (`GenerateDataKey` or its equivalent) or from the key generation of the reviewed envelope implementation, never from a derivation of a long-lived key. RFC 5084 section 2 states the same condition for CMS: AES-GCM can be used safely with AuthEnvelopedData as long as a fresh content-authenticated-encryption key is used for each content.
3. **Invocation budget.** A data key performs one AES-GCM encryption in the built-in store and in non-chunked envelope objects. If a chunked construction (C5) with several invocations under one key passes its review later, its IVs follow one SP 800-38D construction for the life of the key (section 8.2) and C5 fixes a budget far below the 2^32 bound of section 8.3.
   **What "one encryption" means (F24).** The rule is *one message per data key, within a bounded invocation budget and the implementation's own IV construction*. A maintained envelope library may split a message into frames and so make several AES-GCM invocations under one key; that is allowed only if its documentation states the IV construction and the highest number of frames, both inside the limits below. The counter of test 3 counts messages per key, and the review of C1 checks the budget of the library.
4. **No nonce state across replicas.** No IV counter is shared between replicas, processes or restarts, and nothing is persisted to remember IVs, so restart, retry and concurrency cannot cause reuse.
5. **Plaintext per invocation.** One invocation accepts at most 2^39-256 bits of plaintext (SP 800-38D section 5.2.1.1, about 64 GiB); the split-object rule of section 1.8 keeps each part far below it.
6. **Short-lived plaintext keys.** The plaintext copy of a data key exists for the one encryption, or within the bounded decryption cache of section 1.6.1, typed and zeroized (section 1.5).

Recorded limits (NIST SP 800-38D, November 2007; the remediation matrix records the sections read):

| Limit | Value | SP 800-38D | How the design meets it |
|---|---|---|---|
| IV uniqueness | probability that one key is used with the same IV on two distinct inputs at most 2^-32 | section 8 | One invocation per key |
| Random-IV invocations | at most 2^32 per key, across all instances | section 8.3 | One per key; C5 sets a bounded budget if chunking passes review |
| Random field of the IV | at least 96 bits | section 8.2.2 | The 96-bit IV the implementation draws |
| Plaintext per invocation | at most 2^39-256 bits | section 5.2.1.1 | Split-object rule, section 1.8 |
| Tag length | fixed per key; 128, 120, 112, 104 or 96 bits for general use | section 5.2.1.2 | Exactly 128 bits (16 octets) everywhere; a shorter tag is refused |
| Key freshness | a key is fresh with high probability | section 8.1 | A KMS-generated data key per unit |

7. **Tag length (F17).** The tag is exactly 16 octets in every use of AES-GCM in this design. In CMS the `aes-ICVlen` field of `GCMParameters` is encoded explicitly as 16, because an absent field means 12 (RFC 5084 section 3.2). An object whose parameters are absent, or name another length, or whose `mac` field has another length, is refused before decryption.

NIST announced on 2024-03-06 that it will revise SP 800-38D. The AI review of 2026-12-23 read two later calls for comments before a first draft (2025-01-06 and 2026-06-01) and found no draft of the revision; the values above are those of November 2007, and the reviewer checks the status again.

Cost: one KMS call per credential-version write and per object or part, and unwraps cached under 1.6.1. The design accepts these KMS calls in exchange for having no nonce state. Candidate implementations are a reviewed envelope-encryption library (for example the AWS Encryption SDK, whose Rust status is to confirm) or the CMS profile of section 1.8; the choice is C1.

#### 1.3.2 Authoritative version state and encryption context (VK-02)

An AWS KMS encryption context (and the additional authenticated data of other KMS services) binds a ciphertext to the values given when it was made: decryption fails unless the same values are given again. It does not record which version is current, so a restored older wrapped credential still decrypts with its own, correct context. The current version comes from an authority outside both the context and the store:

| Storage option | Authority on the current version | Check before use |
|---|---|---|
| A. Federation | None needed: tokens are short-lived and minted per use | Token expiry |
| B. External secret manager | The secret manager's version record (AWS Secrets Manager: `VersionId` and the `AWSCURRENT` staging label; other managers to confirm) | The vault fetches by reference at the current version; a cached version that is no longer current is dropped at the next revalidation (1.6.1) |
| C. Built-in store | A separately protected, rollback-resistant version record: per credential reference, the current and previous version numbers and the digest of each store record, in a store with conditional (compare-and-set) writes that the vault's read path cannot rewrite; its integrity rests on that store's access control and, in addition, may carry a signature by a separate identity (G-CRYPTO C1, G-SEC S10). A signature is never a substitute for the access control: an old signed record still verifies (F8) | The vault refuses a store record whose version is not current or previous, or is listed as revoked, or whose digest differs, or when the freshness check below has not passed |

Rules:

- A superseded version is rejected even though it decrypts. The previous version stays usable only during the rotation overlap of section 1.6, as an explicit `previous` entry of the version record, never because it is found in the store.
- **Revoked versions are recorded (F1).** The version record holds, per credential reference, the current version, the previous version and the set of revoked versions, plus a generation counter that rises with every write. An emergency revocation adds the version to the revoked set and clears the `previous` entry if that is the version revoked; if the current version is revoked, the reference has no usable version until a rotation. A fetch denies a revoked version, whatever the caches and the store say. For option B, where the secret manager is the authority, the vault keeps the revoked set in its own version record and checks both.
- **Restore check (F8; threat rows P92, P118, P127).** Restoring the version record together with the store brings both back to an earlier, consistent state, and no check inside them can notice it. Each version record therefore also has a *freshness value* outside the restored store: a counter that only rises, kept in a store in a separate account with its own backups and never restored together with the version record. At start, after any restore, and at least once per `T_fresh` (proposed 5 minutes), the vault compares the generation it reads with that value. **Any difference, lower or higher,** or a freshness value that cannot be read, denies every credential the record covers until it is reconciled. The earlier text also offered the record's generation in the latest anchored ledger checkpoint as the freshness value. That option is withdrawn (P0Ab-13): the checkpoint has no field for it, and it would lag by a checkpoint interval and the anchoring, so a restore soon after a revocation would pass.
- **Order of the two writes (normative; P0Ab-13).** Every write of the version record takes these steps: (1) raise the counter from `g` to `g+1` with a conditional write; (2) write the record with generation `g+1`, with a write that fails unless the stored generation is `g`. A revocation, rotation or removal is **complete, and reported as complete, only when both are durable**. Between the steps, and after a crash between them, the counter is ahead and the reference is denied. The writer may repeat step 2 with the same record; otherwise the reference is reconciled. Written in the other order, a crash after a revocation leaves the counter one behind, and a restore of the record from before the revocation has exactly the generation that the counter shows. Every completed write is a custody event in the ledger that names the reference, the version and the generation. There is one record and one counter per credential reference, so the denial between the steps touches that reference only.
- **Reconciliation (normative; P0Ab-2).** A restored record lists versions as good that were revoked after the backup, so nothing it lists can be trusted, listed or not. Therefore:
  1. Every version of the reference, `current` and `previous` included, becomes `unconfirmed`. An `unconfirmed` version is refused like a revoked one.
  2. The revoked set becomes the union of the set in the restored record, every version for which the ledger holds a revocation, and every version that the provider or secret manager reports as revoked, disabled or deleted. No step ever takes a version out of the set.
  3. A version becomes usable again only if **both** hold: the ledger, verified up to a trusted latest head (2.7, check 5a), holds no revocation of it, and the provider or secret manager confirms that it exists and is valid. If one of the two can not be asked, or the ledger lacks the custody event of any generation between the restored record's and the counter's, the version stays `unconfirmed`. The way out is then a rotation to a new version, not a judgement.
  4. The same holds for the choice of `current`: the version that the last rotation event in the ledger names, if it is confirmed; the restored record does not decide.
  5. **Two operators** listed in the vault's configuration confirm the result (r1-13; the stricter of the two earlier texts). Neither can confirm alone.
  6. The record is written with a generation above the counter, in the order given above, and the reconciliation, with every version and its result, is a ledger event.

  Before this change only versions that the old record did *not* list were revoked. If version 5 was the `previous` one at the time of the backup and was revoked as leaked afterwards, the reconciliation made it usable again and revoked its good successor. The revocation at the provider is not replaced by any of this: a leaked key works everywhere until the provider has revoked it.
- A version record that cannot be read denies use of the credential (fail closed), as a KMS outage does (1.7).
- **Encryption context content.** The context is not secret and not encrypted: AWS documents that it appears in plaintext in AWS CloudTrail logs and should not contain sensitive information (remediation matrix, standards table). It therefore carries only opaque identifiers: a tenant id that is an opaque key, not a customer name; a purpose label from a fixed list (`credential`, `object`, `ledger-block`); the credential reference or object id as a random identifier the vault assigns, not an operator-chosen name; and the version number. It never carries personal data, principal or user names, e-mail addresses, secret values or any part or digest of them, prompt- or response-derived values, the class of specific content, or file paths that name people. The same rule applies to Google Cloud KMS additional authenticated data and to Azure equivalents; what each logs is to confirm per vendor.
- The context still binds: decrypting a data key under another tenant's, purpose's, object's or version's context fails (test 1 of section 1.13).

### 1.4 Credential brokering: access

- **Who can read.** Only the gateway's injection path, running as a distinct workload identity, can ask for an unwrapped credential. Operators, the admin API and the CLI can list references and metadata (name, version, destination, expiry, last rotation), never values. There is no "show secret" operation.
- **Request binding.** A credential request carries `(tenant, destination_id, principal)` resolved by the gateway from the authenticated principal and the routing decision. It never carries a name taken from the client request (V5). For provider credentials the principal selects among credentials only where the policy defines per-principal credentials. For tool credentials it always matters: an agent acting for a user must not receive a service-account credential broader than the user's rights, so per-user delegated tokens (RFC 8693 token exchange) are used where the tool supports them (threat rows P9, G5). A brokered credential is never released for an unauthenticated request.
- **KMS policy.** The KMS key policy names the gateway's identity as the only principal allowed to decrypt, with an encryption context (AWS) or equivalent binding to the tenant where the KMS supports it, holding opaque identifiers only (section 1.3.2). Administrators who can change the key policy are a trust anchor; this is stated, not solved.
- **Every unwrap is a ledger event** (Part 2): who, which reference, which version, for which decision id. The value is never recorded.
- **G-SEC:** the injection path (header removal, header insertion, per-destination selection) and the admin API.

### 1.5 Memory handling and zeroization

| Measure | How | Limit |
|---|---|---|
| Typed secrets | Wrap values in `secrecy::SecretBox` (or equivalent) so they have no `Debug`/`Display` of the value and are zeroized on drop | Copies made by HTTP or TLS libraries (header buffers) are outside the wrapper |
| Zeroize on drop | `zeroize` crate | The compiler and allocator may leave copies after reallocation; pre-size buffers and avoid growth |
| Short lifetime | Cache an unwrapped credential for a bounded time under its full cache identity (section 1.6.1, VK-06); drop on rotation, revocation, kill switch or relevant policy change | A bounded window is still a window |
| No swap | `mlock` on the pages holding secrets where the platform allows, or run with swap disabled | `mlock` limits vary; not available in every container runtime |
| No core dumps | `prctl(PR_SET_DUMPABLE, 0)` on Linux; container settings | Platform-specific |
| No panic payloads with secrets | `panic = "abort"` in the gateway profile is an option; panic messages never format a secret type | Review item |
| Minimal process | No shell, no debug endpoints in release builds, read-only filesystem | Deployment guidance, not enforceable by code |

The honest limit: the gateway must hold the credential in plaintext in memory to send it to the provider, and must hold prompts in plaintext to inspect them. A process-memory compromise of the gateway is a compromise of both. Zeroization reduces the window; it does not remove it.

### 1.6 Rotation of credentials

- Every credential has a version. The vault supports two live versions per reference (current and previous) so rotation does not cause an outage.
- Rotation flow: create new provider key (outside AegisQ, or through a provider API where available, to confirm per provider), store as version n+1, switch the gateway to n+1, observe, revoke version n at the provider, delete n from the vault.
- Maximum age is a policy attribute per destination (for example 90 days). A credential past its maximum age is a policy finding; in `fail-closed` scopes it stops routing to that destination.
- The kill switch revokes routing to a destination in one operation and, where the provider allows, revokes the key.
- Rotation updates the authoritative version record (section 1.3.2) and invalidates every cache entry of the old version (section 1.6.1).

#### 1.6.1 Credential cache: identity, invalidation and in-flight semantics (VK-06)

**Cache identity.** An unwrapped credential, and an unwrapped data key, is cached under `(tenant, destination_id, credential_ref, credential_version, principal_scope)`. `principal_scope` is the per-principal or per-delegation scope that selected the credential (section 1.4); for an RFC 8693 delegated token it is the subject and the actor. Two requests share an entry only if every field matches. There is no lookup by destination alone, so a credential cached for one tenant or principal scope is never served to another.

**Invalidation triggers.** Each removes every matching entry and raises the replica's invalidation generation for that reference:

1. Rotation: the version record names a new current version.
2. Emergency revocation of a credential or a version by an operator. The revocation is written to the version record first (1.3.2) and pushed to the replicas second, so a replica that misses the push still cannot fetch the revoked version again.
3. The kill switch on the destination, the tenant or the credential.
4. A relevant policy change: a new policy version that changes the destination, the credential selected for a principal scope, or the scope's rights.
5. A failed version check or an unreadable version record.
   A version check that names the version as revoked is a failed check.
6. Expiry: the maximum cache lifetime (owner decision 3; proposed default from the review input: short and bounded, for example 5 minutes) or the credential's own expiry, whichever comes first.

**Generation of an entry (F1).** A fetch and an invalidation can cross: the replica reads version n, the invalidation of n lands and finds no entry, and the fetch then stores n. So the replica reads the invalidation generation `g` of the reference *before* it asks the authority, and tags the entry with `g`. It inserts the entry only if the generation is still `g`; otherwise it discards the value, zeroizes it and fetches again, a bounded number of times, then denies. At injection the entry's generation must equal the replica's confirmed generation. An entry with an older generation is never used, also after the replica was stale.

**In-flight semantics.** Section 11.6 of [privacy-architecture.md](privacy-architecture.md) is the one normative rule for a request already being written (F38); this list applies it to credentials.

- The entry is checked at the moment of injection, not when the request arrives: a request that has not had its credential injected when an invalidation lands fetches again or is denied.
- A request whose credential was injected and whose first application byte was sent is not recalled, because the bytes have left. It is allowed to finish only when the invalidation is a rotation, or a policy change that its connection still satisfies. It is aborted under the kill switch, on an emergency revocation of the credential it carries, and on a policy change that the connection no longer satisfies (a stream ends as privacy-architecture.md section 9 describes). Its intent and outcome records name the credential version used (section 2.2.1).
- A retry after an invalidation fetches again; it never reuses the header injected into the earlier attempt.

**Propagation bound.** Invalidations reach every replica through a push channel with a pull fallback. A replica that has not confirmed the current invalidation generation within `T_inv` (proposed default 30 seconds, to measure) stops using its cache and fetches from the authority for each request until it catches up; a replica that cannot reach the authority denies. The kill-switch state has its own maximum confirmed age, after which the replica denies in every mode (data-policy.md section 9.2). The design does not promise immediate global revocation: between an invalidation and its confirmation by every replica, a revoked credential can still be used for up to `T_inv`, plus the time a replica needs to abort the requests it already sends. Revocation at the provider (section 1.6) is the only control that stops a leaked key used outside the gateway.

**Credential cache state machine** (per entry, per replica):

| State | Entered when | Injection | Leaves to |
|---|---|---|---|
| `absent` | Start; eviction; zeroization after invalidation | No; fetch first | `fetching` when a request needs it |
| `fetching` | The generation `g` was read and the authority was asked | No | `valid` if the version check passes, the version is not revoked and the generation is still `g`; `absent` (value zeroized, request denied) if the authority or the KMS is unavailable, the check fails, or the generation moved more often than the bounded number of retries |
| `valid` | A fetch passed all checks | Yes, while the entry's generation equals the replica's confirmed generation | `invalidated` on triggers 1 to 6; `stale` if the generation is not confirmed within `T_inv` |
| `stale` | The replica cannot confirm the current generation within `T_inv` | No; each request fetches from the authority | `valid` only if the generation, once confirmed, is the entry's own and the entry has not expired; `invalidated` if it is not, or on expiry; `absent` on eviction |
| `invalidated` | A trigger matched, or the entry's generation is no longer current | No | `absent` once zeroized; requests already transmitting follow the in-flight rule |

```
 absent ──read g, ask authority──► fetching ──check ok, still g──► valid ──trigger 1-6──► invalidated ──zeroize──► absent
   ▲  ▲                               │                            │ ▲                        ▲
   │  └──── failed / g moved ─────────┘               T_inv missed │ │ confirmed, still g     │
   │                                                               ▼ │ and unexpired          │
   └──────────────────────────evict─────────────────────────────  stale ──g moved / expired───┘
```

**G-SEC (S13):** the invalidation channel, the generation check at injection and the stale-replica rule.

### 1.7 Customer-managed keys through existing KMS services

The vault uses each KMS as an oracle for wrap/unwrap and, where needed, sign. It never exports a CMK.

| KMS | Operations used | Rust client (status to confirm at implementation time) |
|---|---|---|
| AWS KMS | `Encrypt`/`Decrypt` or `GenerateDataKey` with encryption context; `Sign` for ledger checkpoints | `aws-sdk-kms` (official AWS SDK for Rust, 1.x) |
| Google Cloud KMS | `Encrypt`/`Decrypt` with additional authenticated data; `AsymmetricSign` | Official Google Cloud Rust client libraries exist; crate name and maturity to confirm (reference to confirm). REST through a reviewed HTTP client is the fallback |
| Azure Key Vault | `wrapKey`/`unwrapKey`; `sign` | Azure SDK for Rust crates exist but were pre-1.0 when last checked (reference to confirm). REST fallback |
| HSM (later) | PKCS#11 `C_WrapKey`/`C_UnwrapKey`/`C_Sign` | Through an **out-of-process bridge**: a small separate process that loads the vendor's PKCS#11 C library (for example through `cryptoki`) and talks to the vault over a bounded local protocol, as the 1.0 OpenSSL harness does. Loading a PKCS#11 C library in the vault process would be Rust FFI to C, which PLAN_1.0 "Never" forbids; an in-process exception is an explicit owner decision (Decision 11), not a default |

Design rules:

- **Per-tenant CMK or per-tenant key ring.** A tenant's data keys are wrapped only by that tenant's CMK. Deleting or disabling the CMK makes the tenant's wrapped data unrecoverable (crypto-shredding, section 1.10).
- **Symmetric wrapping keys only (F18).** E4 requires a symmetric AES-256 key in the KMS or HSM as the wrapping key. An RSA or elliptic-curve wrapping key is refused when the configuration is loaded: it would add a classical asymmetric step that recorded data does not survive, and would make the statement below about post-quantum exposure false. Azure Key Vault offers symmetric keys (`oct-HSM`) in the Premium tier and in Managed HSM only; a Standard vault holds RSA and EC keys and cannot be used for E4 (Microsoft, "About keys", read 2026-12-24).
- **Vendors without a context (F18).** Where the wrap operation takes no context or associated data (AES key wrap, for example), nothing in the wrapped key names its tenant or object. There the content encryption carries the binding: its associated data holds the tenant, purpose, object or credential reference and version, and in CMS the authenticated attributes do (1.8). The content is bound this way under every vendor, so the KMS context is a second layer and never the only one.
- **Context binding.** Every wrap carries a context of opaque identifiers (tenant, purpose, object or credential reference, version) where the KMS supports one, under the content rule of section 1.3.2. The context binds a ciphertext; it is not a version authority (VK-02). **G-CRYPTO (proposal, not approved):** the context layout per KMS.
- **Post-quantum note.** A cloud KMS wraps DEKs with its own symmetric keys (AES-256 in the KMS, as documented by each vendor; to confirm per vendor, and enforced by the rule on wrapping keys above). Symmetric wrapping with 256-bit keys is not the part threatened by a quantum computer. The quantum exposure is in transport (TLS to the KMS endpoint) and in any asymmetric wrapping. This is why the PQ envelope in section 1.8 adds a KEM recipient for data that leaves the KMS trust domain.
- **Availability.** KMS calls are on the hot path only for cache misses. A KMS outage is a fail-closed condition for operations that need an unwrap, by design (proposed default from the review input: fail closed where an authorized unwrap is unavailable). The owner decides the DEK and credential cache lifetimes (Decision 3, section 1.6.1).

### 1.8 Envelope encryption for datasets, model artefacts and backups

Target objects: training datasets, evaluation sets, model weights and adapters, vector-database snapshots, gateway configuration backups, and recoverable ledger fields.

Format: **CMS AuthEnvelopedData** (RFC 5083), with a KMS recipient in the default profile E4 or, in the experimental export profile E1 only, a **KEMRecipientInfo** recipient instead of it, as named in [ROADMAP.md](../ROADMAP.md) (section 1.8.2, VK-05). KEMRecipientInfo is specified in RFC 9629 (section 3) and is carried as an `OtherRecipientInfo`. The use of ML-KEM in CMS is specified in RFC 9936 ("Use of ML-KEM in the Cryptographic Message Syntax (CMS)", March 2026). The KDF and key-wrap algorithms for each ML-KEM parameter set are taken exactly as RFC 9936 specifies them, not paraphrased here: RFC 9936 section 2.1 requires implementations to support HKDF with SHA-256 and, for ML-KEM-768 and ML-KEM-1024, AES-Wrap-256. AES-GCM content encryption in CMS is defined for AuthEnvelopedData (RFC 5083 section 2; RFC 5084 section 3.2, verified). EnvelopedData without separate authentication is **forbidden**: unauthenticated modes give no integrity for model weights or datasets. Content authentication is still not authentication of the publisher, the version or the recipient configuration; the authenticated manifest of section 1.8.1 supplies those (VK-04).

Reasons to use CMS rather than a new format: it is an existing, reviewed IETF format and it supports several recipients per object. The interoperability claim is limited: other tools (OpenSSL 3.5 CMS support for KEMRecipientInfo, to confirm) can open an object only through its standard ML-KEM KEMRecipientInfo recipient, which only E1 objects have. E1 objects have no KMS recipient, so the customer cannot open them through the KMS (F12). The KMS recipient is not standard (see below), so E4 objects, the default, open only with KMS-aware tooling.

Structure (proposal):

```
ContentInfo
  AuthEnvelopedData                              -- RFC 5083
    recipientInfos:
      exactly one entry, one of:
        KMS recipient                          -- E4 (default); AegisQ-specific profile
        KEMRecipientInfo (ML-KEM-768 or -1024) -- E1 (experimental export profile); RFC 9629, RFC 9936
      (two recipients are E2, which is deferred: refused, section 1.8.2)
    authEncryptedContentInfo: AES-256-GCM over one object or split part of bounded size, under a fresh data key,
                              aes-ICVlen = 16 (1.3.1)
    authAttrs: tenant id (opaque), object id, object version, part index, part count, manifest id
                                                -- binding to the manifest (1.8.1)
```

**Downgrade to EnvelopedData (F27; threat row P131).** RFC 9709 section 1 describes an attack in which the content of an authenticated object is presented again as unauthenticated EnvelopedData, in AES-CBC, and the recipient's answer reveals plaintext. Two defences apply: a consumer refuses EnvelopedData altogether and opens an object only after its signed manifest verified (1.8.1 rule 2); and E1 objects, whose recipients may use other tools, use the published mitigation, the `id-alg-cek-hkdf-sha256` identifier with a derived content key (RFC 9709 section 3), once a reviewed library supports it. Until one does, E1 stays limited to recipients that apply the first defence, and the export documentation says so. Part of C3.

**Key commitment (F20; threat row P130).** AES-GCM does not commit to its key: someone who chooses the keys can build one ciphertext that opens to different content under two keys. A malicious publisher could so show one content to a scanner and another to a consumer. The manifest signature does not stop this, because the publisher signs the ciphertext. **Undecided: needs a reviewed choice (C3).** Until it is made, this is a stated residual risk, and a scan result counts only for the content the same data key opened. Options:

| Option | Mechanism | What it needs |
|---|---|---|
| KC1 | A committing algorithm suite of the AWS Encryption SDK message format version 2 (algorithm suites with key commitment, HKDF and an optional signature) | Its Rust status and licence confirmed, a replacement for CMS as the format of E4, a review of the suite |
| KC2 | The derived content key of RFC 9709 in CMS, with a commitment to the key in the signed manifest | A published definition of the commitment; RFC 9709 itself does not claim key commitment, so this is not usable as it stands |
| KC3 | No commitment; the residual risk is accepted for publishers inside the organisation | An owner decision, recorded with the manifest publishers of decision 15 |

**The KMS recipient.** A cloud KMS `Encrypt` or `GenerateDataKey` output is a vendor-specific ciphertext blob. It is not an RFC 3394 key-wrap output under a KEK the recipient holds, so it does not fit `KEKRecipientInfo`. Two options, both **G-CRYPTO (proposal, not approved)**:

- (K1) An AegisQ-specific profile: an `OtherRecipientInfo` with a private OID (or a sidecar file) that carries the KMS blob and key id. Only KMS-aware tooling can open it. Stated plainly as lock-in for the CMK path.
- (K2) Use the KMS to obtain or unwrap a KEK, and wrap the content-encryption key with a standard RFC 3394 `KEKRecipientInfo`. Standard on the wire, but a composition that needs review, and the KEK is then outside the KMS for the duration of the operation.

**Object size.** A single AES-GCM invocation has a length limit (2^39-256 bits, about 64 GiB, NIST SP 800-38D section 5.2.1.1) and forces buffering for authentication. Until a chunked construction (C5) is approved, objects above a set size (for example 1 GiB, to decide) MUST be split into independent AuthEnvelopedData objects, each under its own data key (1.3.1), plus the authenticated manifest of section 1.8.1. The manifest format is **G-CRYPTO (proposal, not approved)**, C14.

The envelope profiles are in section 1.8.2.

Further G-CRYPTO items:

- Chunked streaming encryption for large model files (tens to hundreds of GB). A chunked construction (for example, STREAM-style segments) is a composition and needs review. Until then, the split-object rule above applies. **G-CRYPTO (proposal, not approved).**
- Integrity binding of the manifest (object id, chunk count, chunk hashes, model or dataset version): section 1.8.1. **G-CRYPTO (proposal, not approved)**, C14.
- Parsing CMS and manifests from untrusted storage is a **G-SEC** path: a fuzz target is required.

Candidate libraries (status at time of writing, to confirm):

| Need | Crate | Status |
|---|---|---|
| AEAD, HKDF, AES key wrap, ML-KEM | `aws-lc-rs` | 1.x, maintained by AWS; ML-KEM available (feature status to confirm) |
| CMS encode/decode | `cms` (RustCrypto formats) | Pre-1.0; KEMRecipientInfo support to confirm |
| CMS (alternative) | OpenSSL 3.5 through a separate process | Mature CMS; a subprocess is G-SEC. No FFI: PLAN_1.0 "Never" forbids Rust FFI to C providers |
| Zeroization | `zeroize` | 1.x, maintained |
| Secret wrapper | `secrecy` | Pre-1.0 (0.10), maintained |

RustCrypto `ml-kem` is not a candidate for the vault: PLAN_1.0 "Never" forbids RustCrypto ml-kem, ml-dsa and slh-dsa outside `aegisq-bench`. ML-KEM in the vault comes from `aws-lc-rs` only.

#### 1.8.1 Authenticated manifest and recipient policy (VK-04)

AuthEnvelopedData authenticates the content and the authenticated attributes under the content-authenticated-encryption key (RFC 5083 section 2.2). Anyone who can wrap such a key to a recipient can make an object that authenticates correctly, and RFC 9629 section 7 states that KEM algorithms do not provide data origin authentication. So the envelope shows that the content was not changed by someone without the key; it does not show who published it, which version is current, whether a part was swapped for a part of another version, or that its recipients are the ones the customer authorised. Model weights and datasets need all of these. The manifest supplies them (proposal, **G-CRYPTO**, C14):

| Field | Meaning |
|---|---|
| `manifest_id`, `manifest_version` | Stable identity of the manifest; the version strictly increases |
| `tenant` | The opaque tenant identifier, the same value as in the authenticated attributes and the KMS context (F21) |
| `algorithms` | Identifiers of the part-digest algorithm, the content encryption, the tag length and the manifest's signature algorithm, from a closed list per profile version (F21) |
| `object_id`, `object_version` | The model, adapter, dataset or backup and its version |
| `parts` | The part count and, per part, a digest of the part's authenticated portion: the DER encoding of its `authEncryptedContentInfo`, `authAttrs` and `mac` fields, not of its `recipientInfos`, so that an authorized rewrap does not change it (the exact digest input is part of C14) |
| `encryption_profile` | `E4` or `E1`, from a closed list, with its profile version |
| `recipient_policy` | Policy id, policy version and digest of the recipient-policy object described below. The manifest names the policy; it does not contain or authorise it (F21) |
| `publisher` | The publishing identity and its signing-key id and version |
| `created`, `not_after` | Times |

**The recipient-policy object (F21; threat row P120).** In the reviewed text the publisher's signature covered the policy, so the publisher could write the policy the administrator was supposed to control. The policy is now an object of its own, signed by the recipient-policy administrator through a key that the publisher and the rewrap service cannot use. It holds: tenant, policy id, policy version (strictly increasing), the authorised recipients, at most one transition (rule 5), validity window, and the administrator's key id and version. A KMS recipient is named by its key id; an ML-KEM recipient by the SHA-256 of its public key in SubjectPublicKeyInfo form, never by a certificate name or serial number. A consumer verifies the policy signature against a list of administrator keys that is separate from the list of publisher keys; a key in both lists is a configuration error and refuses both.

No plaintext digest of the content appears anywhere: RFC 5083 section 3 warns that a digest of the plaintext lets anyone confirm candidate contents.

Rules:

1. **Publisher signature.** The manifest is signed by the publisher identity through the customer's KMS or HSM, in an established signature format (SSHSIG with its own namespace, DSSE, or CMS SignedData; the same choice as decision 8 for the ledger). The publisher identity is not the identity allowed to rewrap. **G-CRYPTO**, C14.
2. **What a consumer checks before opening an object.** The manifest signature verifies against an allowed publisher; `manifest_version` is the current version for the object, read from a rollback-resistant record as in section 1.3.2; the object's authenticated attributes name the same object id, version, part index and manifest id; the part's digest matches its entry and every part is present; the tenant is the consumer's own; the algorithm identifiers are in the closed list; the object's profile matches and it has exactly one recipient; the recipient-policy object verifies against the administrator keys, has the digest the manifest names, and is the current version or inside a transition (rule 5); and the recipient in the object's `recipientInfos` is in that policy. Any failure refuses the object; there is no partial open.
   **Consumers outside the deployment (F25).** The recipient of an export has no access to the version record. It needs its own freshness input: the expected manifest version, given over a separate channel, or a signed statement by the publisher that names the current version and a date, no older than a set age. Without either, the tool reports `freshness: not checked`, and the export documentation says that an older, correctly signed export cannot be told from the current one.
3. **Recipient policy changes are authorised separately.** A recipient-policy administrator, who is neither the publisher nor the rewrap service, authorises a new recipient policy version; the administrator signs the new policy object (above); the change is a ledger event; the publisher identity then signs a new manifest version that names the new policy's digest. Neither signature replaces the other. Mutable storage metadata (tags, labels, object-store attributes) is never trusted for any decision.
4. **Authorized rewrapping.** The rewrap service, a separate identity, may replace an object's `recipientInfos` only to match the current signed recipient policy. It cannot change the content, the authenticated attributes or the `mac`, because the part digest covers them. Each rewrap is a ledger event naming the object, the policy version and the recipients added and removed. A rewrap that adds a recipient outside the policy makes the object fail rule 2. Removing a recipient does not revoke anyone who already holds the key, nor backups made earlier (section 1.9); erasure is section 1.10.
5. **Transitions (F13).** Between a new policy version and the last rewritten object, some objects still carry the old recipient. The policy object may therefore carry one *transition*: the previous policy version, the recipients that are still accepted because of it, and an end date (proposed: at most 30 days). A recipient that was **added** is accepted from the new version on. A recipient that was **replaced** is accepted until the transition ends. A recipient that was **removed for cause** (a compromised key) is never listed in a transition: objects that carry it are refused at once until they are rewrapped. When the end date has passed, an object with an old recipient is refused, whatever the state of the rewrap. A second change waits until the transition is closed, except a removal for cause, which closes it.

**Rewrap state machine (F13)**, per object:

| State | Meaning | Object opens under | Leaves to |
|---|---|---|---|
| `current` | The recipient matches the current policy | The current policy | `planned` when a new policy version no longer lists the recipient |
| `planned` | A rewrap job recorded the object, its old header digest and the policy version, durably, before any write | The transition, until it ends | `written`; `rewrap failed` if the unwrap or the wrap is refused |
| `written` | The new header is written beside the old one, not yet referenced | The transition (old header) | `verified` after the job read the new header back, checked the recipient against the policy, unwrapped the same data key and checked the part's `mac`; `rewrap failed` otherwise |
| `verified` | One conditional write switches the object to the new header | The current policy | `current` once the old header is deleted from the live store and the ledger event is durable |
| `rewrap failed` | An error, or the transition ended before `verified` | The transition until it ends, then nothing | `planned` on a retry by an operator; the failure is an alert and is listed by object |

After a crash, the job reads its durable records: a `planned` object starts again, a `written` header is verified or deleted, a `verified` object finishes the deletion. No crash leaves an object with two recipients or with none. An old header in a backup stays a recovery path (1.10.1).

#### 1.8.2 Envelope profiles (VK-05)

Every profile is **G-CRYPTO (proposal, not approved)**. The status column is the proposed default from the review input; the owner decides (decision 4).

| ID | Profile | Description | Status (proposal) |
|---|---|---|---|
| E4 | KMS-wrapped data key | One KMS recipient whose wrapping key is a symmetric AES-256 key (1.7); AES-256-GCM content with a 16-octet tag under a fresh data key per object or part (1.3.1) | **Default** for the first vault release. Adequate where no asymmetric step exists: a cloud KMS wraps with its own symmetric keys (section 1.7), so no post-quantum recipient is needed while the object stays in the customer's KMS domain |
| E1 | ML-KEM recipient | One KEMRecipientInfo with ML-KEM-768 or ML-KEM-1024, with the KDF and key wrap RFC 9936 section 2.1 specifies, as the only recipient. A KMS recipient beside it would be E2, so an object with two recipients is refused by the writer and by the consumer (F12) | **Experimental** export profile, for objects that must leave the KMS domain: behind an experimental setting, never the default, objects labelled with the profile in the manifest. The private key of the recipient is an erasure path (section 1.10.1) |
| E2 | Two independent recipients | One KMS recipient and one ML-KEM recipient for the same content-encryption key | **Deferred.** Either recipient alone can decrypt, so this gives two ways in: recovery redundancy, not hybrid hedging; security is the weaker of the two. The second key survives destruction of the CMK, defeats crypto-shredding unless scoped to the same tenant and destroyed with it, and decrypts outside the KMS access policy and its logs |
| E3 | Composite (hybrid) KEM recipient | One KEMRecipientInfo whose KEM is a composite of ML-KEM and a classical KEM, as defined by the IETF LAMPS composite ML-KEM work (draft, reference to confirm) | **After interoperability and independent review.** The only option here that hedges against a break of either component; it needs a published composite definition, an implementation in a reviewed library, interoperability tests with an independent implementation, and its own G-CRYPTO review. Never a home-made combiner |

The earlier recommendation (E1 until a composite KEM is stable) is withdrawn: E1 relies on ML-KEM alone for the asymmetric step and adds a recipient whose private key must be accounted for in every erasure, so it is not a default.

### 1.9 Key rotation lifecycles

| Key | Holder | Lifetime (proposal) | Rotation | Old versions |
|---|---|---|---|---|
| CMK | Customer KMS/HSM | Per customer policy; KMS automatic rotation where offered | KMS-managed; old versions kept by the KMS for unwrap | Disabled, then scheduled for deletion only on crypto-shred |
| Data key per credential version (secrets store) | Wrapped in the vault store | One per credential version, one encryption (1.3.1, VK-01) | A new version gets a new key; CMK rotation re-wraps the wrapped key, not the ciphertext | Deleted with the version; erasure as section 1.10.1 |
| Object DEK (envelopes) | Wrapped inside each object | One per object or split part | Rotating the CMK re-wraps the DEK (rewrite recipientInfos) through the authorized rewrap of section 1.8.1, not the content | Wrapped copies in backups stay until their backups expire (1.10.1) |
| PQ recipient key (ML-KEM, E1 only) | Customer, offline or in HSM | 1 to 2 years | New objects use new key; old objects re-wrapped on schedule | Private key retained until all objects re-wrapped. Re-wrapping does not revoke anyone who already obtained a CEK, and backups made before the re-wrap still hold the old recipientInfos, so the old private key protects those backups until it is destroyed |
| Provider credentials | Provider / secret manager | Per destination policy | Section 1.6 | Two live versions |
| Ledger tag key | Vault (wrapped), or held in the KMS as a MAC key | Per epoch (for example monthly) | A new, independent random key per epoch, never derived from a long-lived root (section 2.3); epoch id in each record | Retained for verification while records are retained; destroyed on erasure (section 2.8) |
| Ledger checkpoint signing key | KMS/HSM | 1 year | New key announced in a signed checkpoint by the old key and in the allowed-signers file | Public key kept forever for verification |

A key announcement is a field of the checkpoint body (2.5.1), and it is valid only if the allowed-signers file lists the new key too (F19).

Re-wrapping changes only the recipient information, so rotating a CMK does not require decrypting gigabytes of content. **G-CRYPTO (proposal, not approved):** the re-wrap procedure and its atomicity.

### 1.10 Crypto-shredding bound to retention

Erasure by key destruction: if every copy of a datum is encrypted under a key, destroying that key makes the datum unrecoverable, including in backups and append-only logs.

- **Granularity.** Tenant-level initially (proposed default from the review input): no per-subject erasure guarantee is offered until per-subject keys are reviewed (decision 5). Per subject (data subject or end user) only where a recoverable field is tied to an identifiable person, because per-subject keys multiply key count and KMS calls. Section 1.10.1 states, per granularity, which key is destroyed and which copies survive.
- **Binding to retention.** Each key carries a `retain_until` attribute derived from the data policy's retention rule for the class it protects. A scheduler disables the key at `retain_until` and schedules deletion (AWS KMS and Google Cloud KMS have deletion waiting periods; Azure has soft delete and purge protection; exact periods to confirm per vendor).
- **Concern: one `retain_until` does not fit a per-tenant key (PR-crypto-design-6; threat row P100).** A per-tenant key is written to over the tenant's whole life, so no single `retain_until` derived from a retention period fits it: set early, it destroys data still inside its retention; set late, it keeps data past it. **Proposed direction, for the cryptographic reviewer (G-CRYPTO, C7):** time-bucketed keys per (tenant, class, period), for example one data key per month, each with `retain_until` = end of its period plus the class's retention, so whole buckets are shredded as they expire. This document then claims shredding per bucket, not per record or per document: deleting one document by key destruction needs a key per source (pseudonymization-dlp.md section 10.4), and without one the document is deleted, not shredded. Snapshots and backups of a store (vector-store snapshots included) taken before a deletion are copies the C7 "no surviving copy" claim must cover: they are either encrypted under the same bucket or source keys, or kept no longer than the deletion deadline. The bucket length, how a key is chosen for data whose class changes, and whether per-source keys are offered are for the reviewer and the owner (Decision 5).
- **What is shredded.** Wrapped DEKs and the CMK or KEK that wraps them. Destroying only a cached copy proves nothing.
- **Every recipient (normative; threat rows P68, G26).** An object can be shredded only if the private or secret key of **every** recipient in its recipientInfos is destroyed. The vault records which recipients each object has. Destroying the CMK alone does not shred an object that also has an ML-KEM or recovery recipient. E2 and recovery recipients are therefore incompatible with per-tenant or per-subject shredding unless the recovery key is scoped to the same tenant or subject and destroyed with it.
- **Backups and re-wraps.** Backups made before a re-wrap keep the old recipientInfos; the old keys must be destroyed too, or the backups are not shredded.
- **Evidence.** A shred event is a ledger record naming the key id and the KMS deletion request id. It is evidence that a deletion was requested, not proof that the KMS vendor destroyed the material; that rests on the vendor's controls.
- **A restore must not undo a deletion (P0Ab-9; threat row P138).** Where data is deleted and not shredded, a snapshot from before the deletion brings it back when it is restored, also within its permitted retention. The rule of [pseudonymization-dlp.md](pseudonymization-dlp.md) section 10.3 applies to every store whose content this section claims to erase: a deletion journal outside the store, written before the deletion is confirmed, and replayed completely before a restored store serves anything. The erasure report (1.10.2) lists a snapshot from before the deletion as a remaining path until it has expired.
- **Limits.** Crypto-shredding does not reach plaintext that was already sent to a provider, copied out of the system, or kept by the provider. It does not reach data that was never encrypted under the shredded key.
- **G-CRYPTO (proposal, not approved):** the key hierarchy for shredding and the claim that no other copy of the key survives (caches, HSM backups, KMS multi-region replicas, other recipients, keys from which a shredded key could be derived again).

#### 1.10.1 Erasure hierarchy per granularity (VK-03)

A wrapped data key that survives in a backup while the key that wraps it still exists is decryptable. Deleting a wrapped data key from the live store is therefore deletion, not erasure: erasure at a granularity finer than the CMK needs a key at that granularity, and that key itself destroyed. For each granularity the erasure hierarchy is:

| Granularity | Independently destroyable key that is deleted | Wrapped copies that survive | Recipients that can still recover plaintext | Claim allowed once every path is accounted for |
|---|---|---|---|---|
| Tenant (default) | The tenant's CMK in the customer's KMS, every key version | Every data key wrapped under it (store, objects, backups, snapshots, caches), undecryptable once the CMK is gone; the CMK itself stays usable in each KMS multi-Region replica until that replica is deleted, and in any HSM backup of it | E1 recipients of the tenant's objects while their private keys exist; unwrapped data keys in vault caches until expiry (1.6.1); plaintext already sent to a provider (never recoverable by AegisQ) | "Data protected under this CMK is erased" |
| Class-and-period bucket (C7, proposal) | The bucket's own KMS key, or a bucket key-encryption key held only in the KMS | Data keys wrapped under the bucket key in backups and snapshots, undecryptable after; any copy of the bucket key wrapped elsewhere | As for the tenant, for the bucket's objects | "Bucket erased" |
| Object or dataset version | Only a per-object KMS key, if the object has one. Under E4 with a tenant CMK, deleting the object's wrapped data key from live storage erases nothing while the CMK exists | Every backup or replica that holds the object's `recipientInfos` | The CMK holder, for as long as the CMK exists; the object's E1 recipients | "Object deleted", never "erased", unless the object had its own key and that key reached `destruction confirmed by KMS` |
| Credential version | The version in the secret manager (option B), or the version's wrapped data key in the store (option C) | Store backups holding the wrapped data key, decryptable while the CMK exists; secret-manager version history and backups | The CMK holder; the provider still accepts the key until it is revoked at the provider | "Version deleted"; revocation at the provider, not erasure, is what stops its use |
| Ledger tag epoch, key held in the KMS (F9) | The epoch's own KMS MAC key, destroyed in the KMS | None: the key never left the KMS. KMS replicas and HSM backups of that key | Holders of `VerifyMac` permission until the key is destroyed | "Tags of this epoch can no longer be tested" |
| Ledger tag epoch, wrapped key (F9) | None. The epoch key is wrapped under the tenant's CMK, so every backup of the wrapped key can still be opened while the CMK exists | Every backup and export of the wrapped key | The CMK holder; every auditor who was given the key | "Epoch key deleted", never "erased", until the CMK itself reached `destruction confirmed by KMS` and every auditor copy is accounted for |
| Recoverable ledger block (F9, F22) | None of its own: its data key is wrapped under the tenant's CMK, or under a per-bucket KMS key where C7 gives one | The sidecar with the wrapped key, in the ledger store and its backups (2.8.1) | The CMK holder, or the holder of the bucket key | "Block deleted", or "erased" once the CMK or the bucket key reached `destruction confirmed by KMS` |
| Secret held in an external manager, option B (F9) | The key the secret manager encrypts with, if the customer gave it one per tenant; otherwise none | The manager's own version history, replicas and backups | The manager's administrators | "Version deleted in the secret manager"; what the manager keeps is to confirm per product |
| Subject | Not offered in the first vault release; per-subject keys (section 2.8; pseudonymization-dlp.md 10.4) are a later G-CRYPTO decision | n/a | n/a | None |

**A tenant is erased only when every key above that belongs to it is (F9).** The tenant's CMK is not the only one: MAC keys held in the KMS are keys of their own, and so are bucket keys, the PQ recipient keys of E1 objects and the secret manager's keys. The tenant's erasure report lists them all, and "tenant erased" needs `destruction confirmed by KMS` for each, with an empty inventory. The public checkpoint signing keys are not part of it, because they protect no content.

**Imported key material (F28).** For a KMS key whose material the customer imported, a copy may exist outside the KMS. AWS documents that deleting only the imported material is temporary and reversible, because the same material can be imported again ("Deleting KMS keys with imported key material", read 2026-12-24). The inventory therefore records the origin of every key (KMS-generated, imported, or in an external key store) and every known escrow copy. An imported key keeps the state `erasure incomplete` until its owner has recorded what happened to the outside copies. Whether a destroyed Google Cloud KMS version can return by a new import is as the AI reviewer read it, and unverified here.

The vault keeps a **recovery-path inventory** per key: where wrapped copies are (store, each backup with its retention end, snapshots, KMS replicas, exported copies) and which recipients each object has. Erasure reports list the remaining paths; a backup whose retention ends after the deletion leaves the erasure incomplete until that date. **G-SEC (S14):** the inventory and the erasure report.

#### 1.10.2 Erasure lifecycle states (VK-03)

Each erasure request moves through five lifecycle states, recorded as ledger events. Two more states record failure (F28): without them, a refused or cancelled deletion had no place in the machine and could be read as progress.

| State | Meaning | Reversible | What may be claimed |
|---|---|---|---|
| `active` | The key is usable | n/a | Nothing |
| `disabled (reversible)` | The KMS key is disabled (AWS `DisableKey`), or the vault refuses its use; the key material still exists | Yes | "Use suspended", never "erased" |
| `pending deletion` | Deletion is scheduled in the KMS waiting period (AWS KMS: 7 to 30 days, key state `PendingDeletion`; a multi-Region primary with replicas stays `PendingReplicaDeletion` until every replica is deleted) | Yes, by cancelling the deletion | "Deletion scheduled" |
| `destruction confirmed by KMS` | The KMS reports the key deleted; how each vendor reports it is to confirm | No | "The KMS reports the key destroyed", resting on the vendor's controls (threat row P69) |
| `erasure incomplete` | The key is scheduled or destroyed, but the recovery-path inventory for the granularity is not empty: a replica, an HSM backup, an E1 or E2 recipient whose private key exists, an exported copy, an unexpired cache or a backup still holding a wrapped copy under a live key | n/a | "Erasure incomplete", with the list of remaining paths |
| `deletion failed` | The KMS refused to disable or schedule, or a scheduled deletion was cancelled by someone else, or the key was enabled again. A cancellation or an enable that the vault did not request is an alarm to the tenant's security owner | Yes | Reported as "erasure incomplete", with the reason |
| `state unknown` | The KMS cannot be reached, answers with an error, or no longer lists the key without a recorded deletion | n/a | Reported as "erasure incomplete: state unknown", never as destroyed |

A granularity is reported as erased only in `destruction confirmed by KMS` with an empty recovery-path inventory.

**Erasure lifecycle state machine:**

```
 active ──disable──► disabled (reversible) ──schedule──► pending deletion ──KMS deletes──► destruction confirmed by KMS
   ▲                    │    ▲                                 │                                 │
   └──────enable────────┘    └────────cancel deletion──────────┘                                 │
                                                                                                 ▼
                       inventory empty? ── yes ──► reported erased (granularity X)
                              │
                              no ──► erasure incomplete ──last remaining path destroyed or expired──► reported erased

 disabled (reversible) ──schedule refused──► deletion failed
 pending deletion ──cancelled or enabled by someone else──► deletion failed (alarm)
 deletion failed ──operator retries──► disabled (reversible)
 any state ──KMS unreachable or answer unclear──► state unknown ──KMS answers──► the state it reports
```

Only `destruction confirmed by KMS` leads to the inventory question. "Last remaining path destroyed or expired" ends in "reported erased" only if the key itself is already in `destruction confirmed by KMS`; an empty inventory with a key still in `pending deletion` is not erased. The vault reads the state from the KMS and never infers it from the date. On AWS the confirmation is the CloudTrail entry that KMS writes when the key is actually deleted ("Delete an AWS KMS key", read 2026-12-24), together with a `DescribeKey` that no longer finds the key; the date alone is not enough, because AWS documents that deletion may take up to 24 hours longer than scheduled. For other vendors the confirming record is to confirm; until it is, their keys stop at `pending deletion`.

A request in `pending deletion` whose inventory is not empty is also reported `erasure incomplete` at each status query; the inventory is evaluated again on each change.

### 1.11 Attestation-bound key release (P2, research, G-CRYPTO)

Goal: release a data key (for a dataset, model weights or a session) only to a confidential VM or GPU that proves, through hardware attestation, that it runs an approved image, so the operator of the inference host cannot read the plaintext.

This entire section is **G-CRYPTO (proposal, not approved)** and P2, and stays design-only until P2: no key-release code before its review (VK-07). It needs independent human cryptographic review before any code. It relies on vendor attestation infrastructure (signing keys, certificate chains, revocation, TCB version numbers) that AegisQ does not control.

Attestation shows which code was loaded, not what that code does. If the approved image logs or forwards plaintext, attestation releases the key to it all the same. So approved images MUST be reproducibly built and reviewed for egress and logging, and reference values MUST come from the customer's own build or an independent reproduction. Measurements published only by the inference provider, which the customer cannot reproduce, reduce the guarantee to trust in that provider (threat rows P73, G27).

**Platforms.**

| Platform | Evidence | User-data field | Verification root | Notes |
|---|---|---|---|---|
| Intel TDX | TD quote (via the quoting enclave) | `REPORTDATA`, 64 bytes | Intel provisioning certificates and collateral (PCS) | Measurements MRTD and RTMRs; TCB status from collateral |
| AMD SEV-SNP | Attestation report signed by VCEK (or VLEK) | `REPORT_DATA`, 64 bytes | AMD ARK/ASK chain via the AMD key distribution service | Measurement, policy, TCB version fields |
| NVIDIA confidential GPU (Hopper and later) | GPU attestation report and certificate chain | A nonce field (size and binding to confirm) | NVIDIA device identity chain; NVIDIA remote attestation service or local verifier (reference to confirm) | Must be combined with CPU TEE evidence; the GPU attests the GPU, the CPU TEE attests the VM that talks to it |

The architecture follows the IETF RATS roles (RFC 9334): the enclave is the Attester, a verifier appraises evidence against reference values, and the vault is the Relying Party that releases the key.

**Binding (proposal).**

1. The enclave generates an ephemeral key pair inside the TEE, for a KEM from a fixed list: X25519, ML-KEM-768, or a **published** hybrid KEM (for example X-Wing or the HPKE ML-KEM hybrid drafts, references to confirm). Never a home-made combination.
2. It places a digest of an unambiguous encoding in the 64-byte report data field: `SHA-512(encode(version, domain_separator, kem_algorithm_id, ephemeral_public_key, vault_nonce, tenant_id, job_id, requested_key_id, job_approval_record_digest, job_nonce))`, where `encode` length-prefixes every field with a fixed-width length. This is the only formula for the report data (F31); the job approval record and its nonce are defined below. SHA-512 fills exactly 64 bytes, so no part of the field is left unspecified.
3. It obtains a quote/report and sends evidence plus the public key to the vault.
4. The vault (or a verifier it trusts) checks:
   - the certificate chain, and collateral freshness (CRLs and TCB information within their `nextUpdate`);
   - the TCB status against policy (which statuses are accepted, for example whether `SWHardeningNeeded` or `OutOfDate` are accepted, is an explicit policy setting);
   - the measurement against an allow-list of approved images, **and** a replayed event log matched against RTMR reference values for TDX (MRTD covers only the initial image and firmware; kernel, initrd and command line are in the RTMRs);
   - a launch-configuration or owner field that carries the tenant and job identity (TDX `MRCONFIGID` or `MROWNER`, SEV-SNP `HOST_DATA` or the ID block; field names to confirm). The launcher sets these fields, so they are a consistency check, not proof of ownership; ownership comes from the independently authenticated job approval record and workload identity below (VK-07);
   - SEV-SNP policy fields (debug, migration, SMT, VMPL) and TDX TD attributes (debug off);
   - that report data matches the encoding above with its own fresh nonce;
   - an authorisation that this job may receive this key, from the job approval record below.
   A measurement allow-list alone is not sufficient: it authorises any instance of the approved image. Nor is a tenant or job identifier inside the evidence.
5. The nonce is at least 128 bits, single-use, and valid for a short window that the vault records.
6. Only then does the vault release the DEK, encrypted to the ephemeral public key.

**Transport options to the enclave.**

| Option | How | For | Against |
|---|---|---|---|
| RA-TLS | Evidence embedded in an X.509 extension of the enclave's TLS certificate; the TLS key is the bound key (Intel RA-TLS paper and implementations, reference to confirm) | One channel for key release and for inference traffic; works with existing TLS stacks if the verifier is plugged into certificate checking | Custom certificate verification is a **G-SEC** path; binding is to the TLS key, so the TLS stack inside the TEE must keep that key private; hybrid PQ groups apply only to the key exchange |
| HPKE to the enclave | Vault seals the DEK with HPKE (RFC 9180) to the attested ephemeral public key | Simple, message-oriented; no TLS changes; PQ or hybrid KEMs for HPKE are under IETF work (reference to confirm) | Separate from the inference channel; needs its own replay protection (the nonce) and vault authentication (below) |

HPKE Base mode does not authenticate the sender: anyone who sees the attested public key can send the enclave a key of their choosing, and if that key later protects outputs or a session channel, the attacker can read them. So, in C9: the release MUST authenticate the vault in the way the KEM allows (F31): HPKE Auth mode only with a DHKEM suite (RFC 9180 sections 5.1.3 and 7.1, whose table lists `Auth` support for the DHKEMs it registers), and with any post-quantum or hybrid KEM a vault signature over `(enc, ct, info, aad)`, since such a KEM may define no authenticated encapsulation. A suite with neither is refused; the HPKE `info` and `aad` MUST bind the nonce, job id, key id and evidence digest; and the enclave MUST reject unauthenticated release messages. If a remote verifier service is used (for example Intel Trust Authority or NVIDIA NRAS, names to confirm), its result token MUST carry the vault's nonce, and the service is a trust anchor listed in the threat model.

Recommendation for review: **HPKE for key release** (dataset and model keys are released once per job), **RA-TLS later for per-request confidential inference**, both after review.

**Independently authenticated workload authorization (VK-07).** A tenant or job identifier in an attested field shows only what the launcher wrote there: whoever launches the instance chooses `MRCONFIGID`, `MROWNER` or `HOST_DATA`, so an attacker able to launch the approved image can write the victim's tenant and job identifiers. The vault therefore needs a binding that does not come from the evidence itself (proposal, **G-CRYPTO** C8, **G-SEC** S6):

1. **Job approval record.** Before launch, the customer's own control plane creates a job approval record: tenant, job id, the approved image's reference values, the requested key ids, the expected launch-configuration digest, the account and platform identity the instance must run under, a validity window and a single-use job nonce. The control plane is an identity the vault authenticates independently; it is neither the launcher of the instance nor the inference provider. The record is signed by that identity in an established format, and the vault stores it.
2. **Provisioned workload identity.** A release request is accepted only over a channel authenticated as the provisioned workload, and the request on that channel carries the evidence whose report data names the attested ephemeral key, so that the identity and the key cannot be combined from two different machines (F31): the platform's identity for that instance (an instance identity document or workload identity token issued to it; names to confirm per platform) must name the account and instance the job record allows. This binds the attested environment to the provisioning the customer authorised, not merely to an approved image.
3. **Binding the ephemeral key.** The report-data digest of step 2 of the binding covers the job approval record's digest and job nonce. The vault checks that the evidence, the workload identity and the job approval record name the same job, and that the requested key id is listed in the record.
4. **Single use.** The job nonce and the vault nonce are each accepted once; another release for the same job needs a new approval record.

**HPKE limits (RFC 9180).** The HPKE option is bounded by what RFC 9180 provides, as read for the remediation matrix:

- Base mode does not authenticate the sender (section 5.1.1). Auth mode authenticates only the sender's key pair, not any other identifier, which belongs in `info` to avoid misbinding (section 5.1.3).
- HPKE provides no replay protection beyond ordering within one context (section 9.7.3) and no downgrade prevention (section 9.7.2): the single-use nonces above and one fixed suite per profile supply them.
- The DHKEM variants are vulnerable to key-compromise impersonation in Auth mode (section 9.1.1); the RFC suggests a signature over `(enc, ct)` where that matters, which is the vault-signature alternative of C9.
- The KEMs RFC 9180 registers are classical DHKEMs (section 7.1); a post-quantum or hybrid KEM for HPKE comes from a later specification and needs its own review (section 9.1.3).
- HPKE ciphertexts are not forward secret with respect to recipient compromise (section 9.7.4): the enclave's ephemeral private key is destroyed after the release.

The suite (KEM, KDF, AEAD), the mode, the `info` and `aad` contents and the sender authentication are C9 items for a reviewed suite. Everything in this section remains design-only until P2.

Open problems to state plainly:

- Vendor PKI and revocation: AegisQ trusts Intel, AMD and NVIDIA roots. A compromised vendor key or an unpatched TCB breaks the guarantee. TCB minimums must be policy, updated as vendors publish advisories.
- Reference values: who builds the approved image and publishes its measurement. Reproducible builds of the inference image are a prerequisite (this is where an interface to CodeProof or ComputeMesh, as formats only, could fit).
- Side channels and TEE vulnerabilities are outside what attestation proves.
- A GPU and a CPU TEE must both be attested and bound to each other; how the binding is expressed differs by vendor (reference to confirm).
- Candidate crates for quote parsing and verification exist (for example `sev` from the VirTEE project; TDX DCAP verification libraries, names and maturity to confirm). All are G-SEC parsers of untrusted input.

### 1.12 Vault MVP and deferrals

| Wave | MVP | Deferred |
|---|---|---|
| W1 (P0) | No built-in store. Credential brokering by reference to an external secret manager or workload identity federation; typed secrets with zeroize; no secret in any output; unwrap events in the decision log | Built-in store (option C); HSM; envelopes; attestation |
| W2 (P1) | CMK via AWS KMS first, then Google Cloud KMS and Azure Key Vault; built-in store option C with a data key per credential version and a rollback-resistant version record; envelope encryption E4 by default with the authenticated manifest; E1 only as an experimental export profile; rotation; tenant-level crypto-shredding with the erasure states of 1.10.2 | E2 (deferred); E3 until interoperability and independent review; per-subject keys; chunked streaming format beyond a reviewed design; HSM |
| W3 (P2/P3) | Design and research only for attestation-bound key release; HSM via PKCS#11 | Any key-release code before review; RA-TLS |

### 1.13 Acceptance tests (P0A-R-vault)

Each test names its negative control: a build or input that must fail it. They are tests the later vault implementation must pass; none exists yet, and none may be written before the design it tests passes its gate. Rows of the review input's section 6 that they cover are named.

1. **Vault substitution (VK-01, VK-02; section 6 "Vault substitution").** A ciphertext or wrapped data key moved to another tenant's, credential's, version's, object's or purpose's record fails to decrypt. Each layer is tested alone, with the other one switched off: the KMS context and the associated data of the content (F16). Negative control: a store that omits the version from both the KMS context and the associated data, with ciphertext and wrapped data key moved together, decrypts the moved record. Omitting it from one layer only is not a control, because the other layer still refuses.
2. **Credential rollback (VK-02; "Credential rollback").** Restoring an earlier store record, which decrypts, is refused before use because the version record names a newer version; an unreadable version record denies. A revoked version is refused after a restart, from a fresh cache and from a restored `previous` entry (F1). Restoring the store **and** the version record together is refused by the restore check of 1.3.2 (F8). The test goes on through the reconciliation (P0Ab-2): a version that was `previous` or `current` at the time of the backup and revoked afterwards is still refused after it, the version of the last rotation is usable, and with the ledger or the provider out of reach every version stays refused. A crash between the two writes of a revocation, followed by a restore of the earlier record, is refused (P0Ab-13); so is a record whose generation is above the counter. Negative controls: a vault that trusts the store's own version field or the encryption context uses the restored credential; a vault without the freshness value passes the joint restore; a reconciliation that revokes only unlisted versions brings the leaked version back; a writer that writes the record first passes the restore after the crash.
3. **Nonce lifecycle (VK-01; "Nonce lifecycle").** Under restarts, retries and many concurrent writers of one credential, no data key is used for more than one message: an instrumented KMS and envelope library count messages per data key and check the invocation budget of rule 3. A retried write uses a new data key. An object with a 12-octet tag, or with no `aes-ICVlen`, is refused (F17). Negative controls: a build with a shared per-tenant key and random IVs, and a build that reuses the data key on a retry, are flagged by the counter.
4. **Encryption context content (VK-02; "Secret leakage").** A capture of every KMS request of the test suite (the CloudTrail equivalent of a local KMS emulator) contains no canary marker, principal name, e-mail address or prompt-derived value, nor any 8-character substring of a canary. Negative control: a context carrying a destination display name that holds a canary fails.
5. **Erasure accounting (VK-03; "Erasure").** For each granularity of 1.10.1, a test deployment with a backup, a snapshot, a KMS replica and an E1 recipient reports `erasure incomplete` and lists each remaining path until it is destroyed or expires, and reports erased only after; `disabled (reversible)` and `pending deletion` are never reported as erased. A refused schedule, a deletion cancelled by another identity, an unreachable KMS and an imported key each give `erasure incomplete` with the reason (F28). A tenant erasure with one MAC key left in the KMS is incomplete (F9). Negative controls: a reporter that inspects only the live store reports erased too early; a reporter that infers destruction from the scheduled date reports a cancelled deletion as erased.
6. **Manifest and recipient policy (VK-04).** An object with a valid envelope is refused when its manifest is missing or signed by a key outside the allowed publishers, when the manifest is an earlier version, when a part belongs to another object version, when a part is missing, or when a recipient is outside the recipient policy; an authorized rewrap to the current policy is accepted and leaves every part digest unchanged. A policy signed by the publisher's key, an object of another tenant and an unknown algorithm identifier are refused (F21). An export opened without a freshness input reports `freshness: not checked` (F25). Negative control: a consumer that checks only the AuthEnvelopedData authentication opens the substituted object.
7. **Profiles (VK-05).** The default configuration produces only E4 objects; producing E1 needs the experimental setting and labels the manifest; an E2 or E3 configuration is refused, and so is any object with two recipients (F12), any EnvelopedData object (F27) and any RSA or elliptic-curve wrapping key at configuration time (F18). Negative control: a consumer that opens the first recipient it understands accepts the object with two recipients.
8. **Cache identity and invalidation (VK-06; "Concurrent sessions").** After rotation, revocation, the kill switch or a relevant policy change, no injection uses the old entry once the replica has confirmed the generation; a replica cut off from the invalidation channel stops using its cache within `T_inv`; a request for tenant B never receives tenant A's entry for the same destination; a request already transmitting follows the rule of privacy-architecture.md 11.6 and its records name the old version. With the fetch held between reading version n and inserting it while n is revoked, the entry is discarded and the request is denied; an entry that was stale is not used again after the generation moved (F1). Negative controls: a cache keyed by destination alone serves the cross-tenant entry; a cache that tags the entry with the generation read after the fetch keeps the revoked version.
9. **Workload authorization (VK-07; P2 only).** Evidence of the approved image launched in another account, with the victim's tenant and job identifiers in its launch fields, is refused because no job approval record and workload identity match; a replayed release message is refused; report data without the approval record's digest is refused; an Auth-mode release with a KEM that is not a DHKEM is refused at configuration (F31). Negative control: a vault that checks only the measurement and the launch fields releases the key.
10. **Recovery (section 6 "Recovery").** An interrupted credential write leaves the version record naming either the old or the new version, never a record that does not exist; an interrupted rewrap, stopped in each state of the rewrap state machine, leaves the object openable under the old recipient only while a signed transition lists it, and under the new one after (F13). An object whose old recipient was removed for cause is refused at once, whatever the state of the rewrap. Negative control: a consumer that accepts any recipient of any earlier policy opens it.
11. **No secret canary.** The canary rule of PLAN_2.0 "Development workflow" runs over every vault output, error, log line, ledger event and KMS context.

---

## Part 2: Audit ledger

Revised 2026-12-13 (workstream P0A-R-ledger) for findings LD-01 to LD-07 of the P0a design review input ([p0a-owner-design-review-2026-12-13.md](../review/p0a-owner-design-review-2026-12-13.md)). New: assurance profiles (2.1.1), the two-phase intent and outcome lifecycle with its state machine (2.2.1, 2.2.2), RFC 8785 canonical encoding with exact integer rules (2.4.1), the golden-vector specification (2.4.2), the independent signer with its invariants and the checkpoint acceptance state machine (2.5.2, 2.5.3), signature agility and archival migration (2.5.4), verifier result classes and trust roots (2.7.1, 2.7.2), the offline and authorized online split (2.7.3), retention roots (2.8) and acceptance tests (2.11). Corrected: the ratchet direction (2.3), the trust root after prefix deletion (2.8) and `content_tag`, which is disabled in the first profile (2.2). Each change is a proposal awaiting human review; the evidence, acceptance test and open assumptions of each finding are in [P0A_REMEDIATION_MATRIX.md](../review/P0A_REMEDIATION_MATRIX.md), section LD. Every construction stays **G-CRYPTO (proposal, not approved)**; nothing here is approved.

Revised 2026-12-24 for the AI review of 2026-12-23 (findings F6, F7, F9, F10, F11, F19, F22, F23, F26, F34, F35, F37, F40, s1-3, s1-4, s1-8, s1-9; the review is not a human review and this revision is not approved). New: durable acknowledgement outside the replica and the closing of orphaned streams (2.2.1), time-outs and late outcomes in the intent machine (2.2.1), the reservation before signing and the start-up reconciliation of the signer (2.5.2, 2.5.3), checks of time, key and algorithm fields by signer and verifier (2.5.2, 2.7), the result class for the start of the history (2.7.1), retention history (2.8) and the format of recoverable blocks (2.8.1).

Revised again on 2026-12-24 for the second AI review, of 2026-12-24 (not a human review; not approved). Changed: the record table is complete, with the presence of each field per phase (2.2, P0Ab-12); `field_path` holds names of the typed model only (2.2, P0Ab-14); `policy_hash` is over the bytes of the file (2.2); the order of every list, the first `seq`, the counts and the genesis objects are defined, and `stream_set_hash` is gone (2.4, 2.5.1); streams carry their epochs and can be `orphaned` in a checkpoint (2.5.1, r1-5, r1-8); the signer keeps the open intents themselves, releases a signature only after the anchor has it, and rejects records from the future but not old ones (2.5.2, r1-4, r1-6, r1-15); a stream retires only with no open intent (adv-18); and the verifier reports the records that no checkpoint covers yet (2.7, r1-7).

### 2.1 Purpose and what it is not

The ledger records every enforcement decision of the gateway (and custody events of the vault) so that an auditor can later answer: which identity sent which class of data to which destination, under which policy version, with which transform, and what was the outcome. It does this with **zero prompt or response plaintext** and no secret values.

The ledger is evidence. It is not proof that the gateway behaved correctly. Section 2.9 is exact about this.

#### 2.1.1 Assurance profiles (LD-01)

A deployment declares one of two profiles, and the profile is recorded in every genesis object and checkpoint, so a verifier knows what it may claim:

| Profile | Who requests checkpoint signatures | What it may be described as | What it must not be described as |
|---|---|---|---|
| `basic` | The ledger writer identity of the gateway, directly through the customer's KMS (section 2.5), or no signatures at all in the W1 MVP | Tamper-evident against parties who can neither write records nor request signatures | Independently verifiable evidence; evidence against a compromised gateway |
| `strong` | Only the independent signer service of section 2.5.2; the gateway's identity holds no permission to use the checkpoint signing key | Evidence of history consistency that a compromised gateway alone cannot fork, rewrite or roll back after the signer accepted a checkpoint, provided the signer and the anchor store are not also compromised | Evidence that the records are true, complete, or that the gateway logged every request (section 2.9) |

The strong assurance profile is the only profile any document, report or user interface may call "independently verifiable". A deployment without the independent signer is `basic` whatever its configuration says otherwise, and `ledger verify` reports the profile it could establish (section 2.7.1), not the profile a record claims.

### 2.2 Decision record

One record per decision (request, response, tool call, rehydration, unwrap, policy change, shred). The table is meant to be complete (P0Ab-12): the schema is closed (2.4.1), so a field that another section needs and this table does not have would make a correct record invalid. Proposed fields:

| Field | Content | Plaintext? | Notes |
|---|---|---|---|
| `schema_version` | Version of the record schema, `"1"` | Yes | All records |
| `stream_id` | The stream the record belongs to | Yes | All records. A random id, not a host name |
| `seq` | Sequence number in the stream: the first record has `"1"`, each next one is one higher | Yes | Gaps detectable. A canonical decimal string (section 2.4.1). The genesis object of the stream is not a record and has no `seq` (2.4) |
| `ts` | Gateway time (UTC), cut to whole seconds: the six fractional digits are zeros | Yes | Not a trusted time; see anchoring. Finer times of an intent and its outcome would approximate the length of the response (adv-11). Whole seconds still tell a short answer from a long one; that remains |
| `epoch` | Tag-key epoch id | Yes | Which key the keyed tags use |
| `decision_id` | Random id | Yes | Correlates with operator logs, and the intent record with its outcome (2.2.1) |
| `phase` | `intent`, `outcome` or `event` | Yes | Section 2.2.1 (LD-02) |
| `event_kind` | One of a closed list: `deny`, `unwrap`, `shred`, `deletion`, `policy-change`, `mode-change`, `kill-switch-set`, `kill-switch-lift`, `declassify`, `declassify-floor`, `credential-rotation`, `credential-revocation`, `reconciliation`, `rewrap`, `degraded`, `late-outcome`, `stream-retirement`, `ledger-closing` | Yes | Event records only |
| `retry_of` | The `decision_id` of the first attempt | Yes | Intent records of a retry or a reroute only (2.2.1, F37) |
| `intent_hash` | Record hash of the intent this outcome closes | Yes | Outcome records, and events of kind `late-outcome` |
| `reason` | For the result `unresolved`: `writer-restart`, `timeout`, `replica-lost`. For an event: a code from the closed list of its kind | Yes | Never free text |
| `partial_delivery` | `true` if response bytes were released before the exchange ended early | Yes | Outcome records only. A flag, no amount |
| `closing_hash` | Record hash of the closure that a late outcome follows | Yes | Events of kind `late-outcome` only |
| `operator` | Identity of the person or the two persons who authorised the action, ascending | As `principal` | Events that need an authorisation |
| `final_seq`, `final_hash` | `seq` and record hash of the record directly before a retirement | Yes | Events of kind `stream-retirement` only |
| `subject_ref`, `generation` | The object of a custody event (credential reference and version, key id, switch id, source document id) and its generation | Yes | Opaque ids only, never a name or a path |
| `result` | For an outcome: `completed`, `halted`, `upstream-error`, `not-sent`, `cancelled`, `unresolved` | Yes | Outcome records, and events of kind `late-outcome` (2.2.1). An `event` record of that kind carries the result that became known after an `unresolved` closure |
| `principal` | Workload or user identity (SPIFFE id, OIDC subject) | Configurable: plaintext, or keyed tag | Identity is often personal data; per-tenant choice. A deterministic tag over an enumerable principal space does not survive subject erasure (section 2.8) |
| `tenant`, `project` | Scope ids | Yes | Needed for inheritance and erasure |
| `destination_id` | Configured destination id | Yes (low sensitivity) or keyed tag | It is the operator's own config id, not a URL with parameters |
| `policy_hash` | SHA-256 over the exact bytes of the effective policy file that the gateway loaded | Yes | The same value that `aegisq policy resolve` prints and the pin holds. No canonical form of TOML is needed and none is defined (P0Ab-12): two files that differ in a space are two policies |
| `mode` | `observe`, `warn`, `transform`, `fail-closed` (data-policy.md section 7) | Yes | |
| `outcome` | allow, warn, transform, reroute, deny, error | Yes | The decision; `result` is what happened after it |
| `rule_ids` | Ids of rules that matched | Yes | Rule ids, never matched content. The deciding rule first, the others after it in ascending order |
| `waiver_ids` | Ids of the waivers applied | Yes | |
| `class_tag` | Keyed tag of the data class(es), or the class in plaintext | Per owner decision | See 2.3 and the class-hiding rule below: the class has four values, so a plain hash hides nothing |
| `detector_summary` | List of `{detector, count}` | Counts only | Never spans, never matched text |
| `transform_manifest` | List of `{transform, field_path, count}` | Paths and counts only | No surrogates, no originals. `field_path` holds names of the typed model and list indexes only, see the rule below (P0Ab-14) |
| `content_tag` | Not in the first profile | Not applicable | `content_tag` is disabled in the first profile (LD-06): the field does not exist in record schema version 1, a writer cannot emit it and `ledger verify` rejects a version 1 record that carries it. Section 2.2.3 records why and what a later profile would need |
| `taint` | Session taint level | Per the class-hiding rule | Reveals the class |
| `credential_ref` | Secret reference and version used | Yes | Never the value |
| `tls_posture` | Negotiated version, group and handshake kind of the connection used, or its failure class | Yes | Outcome records; privacy-architecture.md section 11.9 |
| `prev_hash` | Hash of the previous record | Yes | Chain, section 2.4 |
| `recoverable` | Encrypted block for fields a tenant wants to recover later; empty if there is none | A block reference and the SHA-256 of the ciphertext | The block has its own data key and lives beside the record (2.8.1) |

Rules:

- **MUST NOT** appear in any field: prompt text, response text, tool arguments or results, surrogate tokens, pseudonymization table entries, secret values, full URLs with query strings, client IP addresses unless the tenant opts in.
- **MUST NOT** appear in any field either: a byte, character or token count, or any other length, of a prompt, a response, a tool argument or result, or a detected value. A request that holds one value would record that value's length, and the PLAN "Never" list forbids recording any part, length or hash of a detected credential (PR-arch-3; threat row P64). `detector_summary` counts detections, never their sizes. Coarse size buckets for spend reconciliation are allowed only if the owner approves them (privacy-architecture.md section 15, decision 12).
- **A path holds no key that a caller chose (normative; P0Ab-14).** `field_path` is built from the member names of the typed API model and from list indexes. Wherever the model allows members with free names (tool arguments, metadata, a JSON schema, a JSON result), the member is written as `*`, and so is everything below it. The members of a pinned tool schema count as free names too: their author is not the operator. Two redactions under different free names of one object therefore become one entry with the sum of the counts. An object key can be an e-mail address or a customer number; in an append-only, hash-chained record it could never be erased. The same rule holds for operator logs, metrics, traces and error messages.
- **When a field is present (normative; P0Ab-12).** A field is present exactly in the phases that the table names; without a note, in every record. A field that is present and has nothing to say holds the empty list, the empty string or, for a number, `"0"`; it is never left out and never `null`. So a policy change has an empty `destination_id`, a record without a recoverable block an empty `recoverable`, and an outcome other than `unresolved` an empty `reason`. A field that a deployment replaces by a tag (class hiding, below) is replaced in every record of the ledger.
- **Order of lists (normative; P0Ab-12).** RFC 8785 sorts members of objects and leaves arrays as they are, so each list has a stated order. "Ascending" means by the bytes of the ASCII string, or by value for decimal strings; no list holds an entry twice. `rule_ids`: the deciding rule, then ascending. `waiver_ids`, `operator`: ascending. `detector_summary`: ascending by `detector`, one entry per detector. `transform_manifest`: in the order in which the transforms were applied, and within one transform ascending by `field_path`, one entry per pair with the counts added. A verifier rejects any other order (`bad-order`).
- **Class hiding is all or nothing (threat rows P61, G22).** Hiding the class in `class_tag` protects nothing if other plaintext fields reveal it: `taint`, `rule_ids` (for example `restricted-stays-internal`), `outcome = reroute`, `transform_manifest` paths, `detector_summary` names and counts, and `credential_ref`. The owner chooses per deployment, and the choice is recorded (Decision 6): (a) the class is not secret from ledger readers; `class_tag` is dropped and the class is written in plaintext; or (b) the class is secret; then every class-revealing field above is tagged or moved into the encrypted `recoverable` block. The W1 MVP uses (a) and limits who can read the ledger.
- A record is serialised with RFC 8785 under the schema restrictions of section 2.4.1 before it is hashed (LD-04). **G-CRYPTO (proposal, not approved):** the hash input built from that encoding (section 2.4).
- Writing the record is on the decision path, in two phases for anything that leaves the gateway (section 2.2.1). In both enforcing modes (`transform` and `fail-closed`), a request whose intent record cannot be made durable is denied before any byte of it is transmitted (privacy-architecture.md sections 4.1 and 9). In `observe` and `warn` scopes, the owner decides (Decision 7); the proposed default is in section 2.2.2.

#### 2.2.1 Two-phase intent and outcome lifecycle (LD-02)

Before this revision, privacy-architecture.md 4.1 wrote the audit record after transmission and response inspection, while this section denied an enforcing request whose record could not be written. Both cannot hold: a record written after the response cannot be the condition for sending the request. The lifecycle below replaces both.

An **egress action** is anything that sends request-derived data or a brokered credential to a party outside the gateway: an LLM request, a tool call to an MCP server, a reroute, and (if it is ever enabled) a KMS MAC computed over prompt- or response-derived input. The keyed tags of the intent record itself (class, destination, principal) are not egress actions (F35): they are fields of the intent, so they are computed before it, by the customer's own KMS, over values from the fixed lists of the policy and the authenticated identity. No tag input is derived from the prompt or the response.

**One intent per attempt (F37).** Every attempt that may write application bytes has its own intent and its own outcome. A retry after a failed connection, a second provider after a reroute and a re-sent request each start with a new intent that names the `decision_id` of the first. An attempt that never reached `Verified` is closed as `not-sent` before the next one starts.

Each egress action has two records with the same `decision_id`:

1. **Evaluate and resolve.** Authentication, parsing, classification, the policy decision, transforms and destination resolution complete (privacy-architecture.md 4.1 steps 1 to 6). Nothing has been sent.
2. **Record the intent.** The writer appends an `intent` record: the decision fields of 2.2 (principal, scope, destination, policy hash, mode, outcome, rule ids, class or its tag, detector summary, transform manifest, credential reference) and no field that depends on the response.
3. **Durable acknowledgement.** The intent is durable when the stream's write-ahead store reports it committed: written and flushed (`fsync` or the storage service's commit acknowledgement) on storage that outlives the replica (F10): a replicated log or database, or a volume that is attached to a new replica after a loss, with the write flushed through every cache to stable media. A file on the replica's own disk is not enough, because a lost replica takes its open intents with it and nothing then shows that data left. A record in an in-memory buffer, a page cache or a log pipeline that has not acknowledged is not durable, and neither is one on storage that acknowledges writes it has not persisted; the deployment test cuts the power (2.11, test 2).
4. **Transmit.** Only after the acknowledgement may the gateway write the first application byte to the destination (privacy-architecture.md 11.8: between `Verified` and the first write). A TLS handshake may precede the acknowledgement because it carries no request data.
5. **Record the outcome.** When the exchange ends, the writer appends an `outcome` record with `intent_hash`, `result`, the response-side decisions (response DLP, guardrails, rehydration counts), the partial-delivery flag of privacy-architecture.md section 9 and `tls_posture`. `result` is one of:
   - `completed`: the response was received and released or blocked by the response pipeline as recorded;
   - `halted`: a streaming response was ended mid-way by inspection, with partial delivery recorded;
   - `upstream-error`: the destination answered with an error or the connection failed after the first write;
   - `not-sent`: the action stopped after the intent and before the first application byte (connection or TLS check failure, kill switch, policy change, cancellation before write); the destination received nothing;
   - `cancelled`: the client cancelled after the first write;
   - `unresolved`: the writer cannot know whether the destination received data (crash, restart or timeout between transmission and completion).
6. **Checkpoint.** Checkpoints (2.5) cover intent and outcome records alike, and carry the number of intents that are still open per stream, so an open intent cannot vanish between checkpoints.

Decisions that send nothing (a deny, a kill-switch refusal, a policy change, a shred request, a vault unwrap inside the KMS boundary) are single `event` records. A deny that cannot be recorded is still a deny; the write failure is counted and alerted.

**Crash and restart.** A writer that restarts scans its stream for intents without an outcome and appends `unresolved` outcomes for each (reason `writer-restart`) before it accepts new intents on that stream. An intent open longer than a maximum age is closed as `unresolved` (reason `timeout`) by the writer. The maximum age is longer than any response the gateway allows: the response time cap of pseudonymization-dlp.md section 7.4 (10 minutes) plus 60 seconds, or the destination's own time-out plus 60 seconds if that is longer (F37). When it is reached, the writer aborts the connection first and closes the intent second, so that no closed intent still transmits.

**Late outcomes (F37).** If the result of a closed intent becomes known afterwards, the writer appends an `event` record of kind `late-outcome` with the `intent_hash`, the hash of the closing record and the result. It never changes the closure, and the verifier reports both. A refused intent can also turn out to be durable, because the acknowledgement was lost and not the write. The request was denied then and nothing was sent; the restart scan finds that intent without an outcome and closes it as `unresolved` unless the writer recorded `not-sent` for it, which it does as soon as the store accepts writes.

**Orphaned streams (F10).** A stream whose replica does not come back has no writer that could close its intents. A successor may do so only with an authorisation: an operator listed in the signer's configuration (strong profile) or in the ledger configuration (`basic`) names the stream and the replica's end. The successor then appends `unresolved` outcomes (reason `replica-lost`) and a retirement record that names the operator action. The old replica's credentials for the ledger store are revoked first, so that a replica that was only cut off cannot write again. Until this is done, checkpoints and the verifier report the stream as `orphaned` with its open intents; under `basic`, `ledger verify` reports it from the records themselves, as an open stream whose last record is older than the maximum age. A crash between transmission and completion therefore always yields an explicit unresolved outcome, never a silent gap, and the verifier counts unresolved outcomes (section 2.7). An outcome record that cannot be written leaves the intent open; the stream stops accepting new intents (the spool is unwritable, so the next intent fails anyway) until the outcome or an `unresolved` closure is durable.

**Intent and outcome state machine**, per egress action:

```
 Evaluated ──egress decision──► IntentPending
 Evaluated ──deny / no egress──► EventRecorded ──► Done
 IntentPending ──append + durable ack──► IntentDurable
 IntentPending ──write error / spool full / timeout──► Refused ──► Done (deny in enforcing modes; 2.2.2 otherwise)
 Refused ──the intent is found durable after all──► OutcomePending(not-sent; unresolved after a restart)
 IntentDurable ──first application byte written──► Transmitting
 IntentDurable ──stopped before any write, or max age──► OutcomePending(not-sent)
 IntentDurable ──crash──► (restart) ──► OutcomePending(unresolved)
 Transmitting ──exchange ended──► OutcomePending(completed | halted | upstream-error | cancelled)
 Transmitting ──max age──► connection aborted ──► OutcomePending(unresolved)
 Transmitting ──crash──► (restart) ──► OutcomePending(unresolved)
 OutcomePending(r) ──append + durable ack──► Closed(r) ──► Done
 OutcomePending(r) ──write error──► Open (stream refuses new intents)
 Open ──store writable again──► OutcomePending(r)
 Open ──writer restart or max age──► OutcomePending(unresolved)
 IntentDurable / Transmitting / Open ──replica lost──► Orphaned ──authorised successor──► OutcomePending(unresolved)
 Closed(unresolved) ──result known later──► late-outcome event (the closure stands)
```

| State | Bytes to the destination allowed | Leaves on | On failure |
|---|---|---|---|
| `Evaluated` | No | Decision | Internal error: deny in enforcing modes |
| `IntentPending` | No | Durable acknowledgement | Deny in enforcing modes; no byte written |
| `Refused` | No | Denied (or 2.2.2) | An intent that is durable after all is closed, never left open |
| `IntentDurable` | Yes, once | First write or stop | Stop before write: `not-sent`. Crash: `unresolved`, because the first write may have happened |
| `Transmitting` | Yes | Exchange end, maximum age, crash | Maximum age: abort, then `unresolved`. Crash: `unresolved` after restart |
| `OutcomePending` | No new request bytes | Durable acknowledgement | `Open` |
| `Open` | No | The store accepts writes again; writer restart; maximum age | The stream refuses new intents until closed |
| `Orphaned` | No | Authorised closure by a successor | Stays reported as orphaned; no automatic closure |
| `Closed` | No | Terminal | none; a late outcome is a separate event |

#### 2.2.2 Failure semantics per mode

| Mode | Intent cannot be made durable | Outcome cannot be made durable |
|---|---|---|
| `fail-closed` | Deny; nothing transmitted | Intent stays open; the stream refuses new intents; `unresolved` closure on restart or max age |
| `transform` | Deny; nothing transmitted | As `fail-closed` |
| `warn`, `observe` | Owner decision 7. Proposed default (review input section 7): the scope enters an explicit degraded state, raises an alert, forwards the request and records the degraded interval as soon as the store accepts writes; no report or dashboard describes the scope as enforced or as recorded while degraded | As the intent column |

#### 2.2.3 Why `content_tag` is disabled in the first profile (LD-06)

A `content_tag` lets anyone holding the tag key confirm a guessed prompt, and short or templated prompts are easy to guess (threat rows P62, G23). With KMS-held MAC keys (2.3), computing or verifying the tag sends the candidate message itself to the KMS (the `Message` parameter of AWS KMS `GenerateMac` and `VerifyMac`), which makes the KMS a new processor of prompt-derived data and its request logs a new place where that data may appear (unverified: whether the KMS logs the message). The first production profile therefore has no content tag at all. A later profile that adds one needs, as separate decisions: an owner decision on the data-processing boundary, salted tags under per-subject erasure keys (2.8), a statement of what the KMS logs, and a G-CRYPTO review. Until then `content_tag` is not a configurable option.

### 2.3 Keyed tags

A plain SHA-256 of a low-entropy value is not hiding: the data class has four values and destinations are few, so anyone can hash all candidates and compare. A plain hash of a short prompt can also be brute-forced from guesses.

The construction below is a **keyed tag** (a deterministic PRF output under HMAC), not a commitment scheme in the formal sense. Against the party that holds the key, which includes the gateway that computes it, it is not hiding, and that party can tag any value it likes. What it provides is equality testing for key holders and nothing for others. Earlier drafts called it a "commitment"; this document uses "keyed tag" throughout to avoid stronger claims.

Proposal, **G-CRYPTO (proposal, not approved)**:

- `tag(field, value) = HMAC-SHA256(K_{tenant,epoch}, encode(label_version, field_label, tenant_id, epoch, value))`, where `encode` is injective: every component is length-prefixed with a fixed-width length (u64 big-endian), the field label included.
- **Independent random epoch keys are preferred (LD-05).** Each `K_{tenant,epoch}` is an independent random key generated by the KMS (or a MAC key held in the KMS, below) and wrapped by the tenant's CMK. It is **never** derived from a long-lived tenant root (for example by HKDF): while such a root exists, a "destroyed" epoch key can be derived again, so per-epoch shredding would do nothing. With independent keys that are held in the KMS, any epoch can be shredded on its own, in any order; with independent keys wrapped by the CMK, deletion of one is not shredding while a backup and the CMK exist (F9). In both cases auditors can be given access to exactly the epochs they review.
- **The ratchet alternative, stated in the right direction (LD-05).** Under a forward-secure ratchet `K_{e+1} = KDF(K_e, label)`, each key can be computed from any earlier key, and no key can be computed from a later one (assuming the KDF is one-way). Consequences: deleting `K_e` while keeping `K_{e+1}` leaves epoch `e` and every earlier deleted epoch unrecoverable, so old epochs can be shredded oldest first while newer ones are kept; keeping any earlier key lets its holder derive every later key, so a newer epoch cannot be shredded while an older key is kept anywhere, auditors' copies included; and an auditor given `K_e` can compute all later epochs' keys, which grants more than the epochs under review. Before this revision, section 2.3 and threat row P82 stated the restriction the wrong way round, as if keeping a newer key blocked shredding an older epoch. The ratchet stays an alternative only if the reviewers find a reason to prefer it; this revision recommends independent keys. A recoverable root is not an option under either.
- **Prefer KMS-held MAC keys.** Where the KMS can compute and verify MACs itself (AWS KMS `GenerateMac`/`VerifyMac`, verified in the matrix standards table; other vendors to confirm), the raw key never leaves the KMS, so neither the gateway's cache nor `ledger verify` holds it (section 2.7.3). The message is sent to the KMS, so only low-sensitivity tag inputs (class, destination id, principal) are tagged this way; `content_tag` does not exist in the first profile (2.2.3).
- Holders of `K` (the tenant's auditor) can recompute a tag for a candidate value and check equality. Others learn equality within an epoch, and with it more than the word suggests (F34): the class has four values, so the frequency of each tag, or one record whose class is known from elsewhere, reveals the class of every record with the same tag, without the key. A deterministic tag over a short list therefore does not hide the value from a reader who sees many records. It hides it only in single records with no context.
- **Equality leaks within an epoch**: two records with the same class tag have the same class. This is inherent in a deterministic tag. If unlinkability is needed, use a salted tag `HMAC(K, encode(salt, value))` with a fresh random salt stored only in the encrypted `recoverable` block; then verification needs the tenant's decryption key. The trade-off between auditability and unlinkability is for the owner (Decision 6).
- Destroying `K` for an epoch (crypto-shredding) makes those tags unverifiable and not brute-forceable for everyone, which supports erasure (2.8), provided no copy or derivation path survives. For a key held in the KMS that means destroying that key in the KMS. A wrapped epoch key is not erased while the tenant's CMK exists, because a backup of the wrapped key can still be opened (F9; 1.10.1).
- The security of the tags rests on HMAC as a PRF and the secrecy of `K`. Reviewers should decide whether that is sufficient for each field.

Candidate crates: `hmac` and `sha2` (RustCrypto, pre-1.0 but widely used; `sha2` already a dependency of AegisQ), or `aws-lc-rs` HMAC (1.x). No KDF crate is needed with independent epoch keys.

### 2.4 Hash chaining

- Each record contains `prev_hash = H("aegisq-ledger/v1/record", previous record)`. The first record of a stream contains `H("aegisq-ledger/v1/genesis", genesis)`, where the stream's genesis object is `{ schema_version, ledger_id, stream_id, tenant, profile, epoch, policy_hash }`: it names the ledger, the stream, the tenant, the first epoch, the policy in force, the assurance profile (2.1.1) and the record schema version. Without `ledger_id` a stream could be shown as part of another ledger of the same tenant, and under `basic` no signer would notice (P0Ab-12). The genesis object is no record: it has no `seq` and is in no count. The first record has `seq` `"1"`. Checkpoint hashes use `"aegisq-ledger/v1/checkpoint"`, retention evidence `"aegisq-ledger/v1/retention"`, a signer state export `"aegisq-ledger/v1/signer-state"` and the ledger's own genesis object `"aegisq-ledger/v1/ledger-genesis"` (F26). `H(tag, object) = SHA-256(u64be(len(tag)) || tag || canonical(object))`, where `tag` is one of these six literal ASCII strings and `len` its length in bytes; the list is closed per schema version. The signed bytes of a checkpoint or of retention evidence are the same byte string as the hash input, signed in the format of 2.5.1; retention evidence uses its own SSHSIG namespace `aegisq-ledger-retention`, so neither signature can stand for the other. The tags keep the hashes of the six kinds from being confused with each other. `canonical` is the RFC 8785 encoding of section 2.4.1.
- One stream per gateway replica, to avoid a global lock; a stream id is part of every record. Checkpoints (2.5) cover all streams. A stream is created by its genesis object and ends with a retirement record (`stream-retirement`). That record is the last record of the stream and names the `seq` and hash of the record before it, since it can not name its own hash; both are accepted only through the signer's stream lifecycle rule (2.5.2, invariant 4).
- Alternatively, a Merkle tree per checkpoint interval allows compact inclusion proofs for single records. The model is the Merkle hashing of RFC 6962 section 2.1 (with `0x00` leaf and `0x01` node prefixes), which deployed Certificate Transparency and Sigstore Rekor use; RFC 9162 is Certificate Transparency 2.0, an Experimental RFC that obsoletes RFC 6962. This is a later option; a linear chain is simpler to review. **G-CRYPTO (proposal, not approved):** chain format, domain separation between leaf and node hashes if a tree is used.

What a chain gives: after a record has been included in an anchored checkpoint, changing, deleting or reordering it is detectable. Before anchoring, whoever controls the gateway can rewrite the tail.

#### 2.4.1 Canonical encoding: RFC 8785 with schema restrictions (LD-04)

Sorted-key JSON is not a canonical encoding: it leaves number formatting, string escaping, Unicode handling and duplicate keys to each implementation, so a Rust writer and a Python or JavaScript verifier can hash different bytes for the same record. Every hashed or signed object (record, genesis, checkpoint, retention evidence, signer state export) is encoded with the JSON Canonicalization Scheme, RFC 8785, under these restrictions, which a writer enforces before encoding and a verifier enforces after parsing:

1. **I-JSON input (RFC 8785 section 3.1; RFC 7493).** No duplicate property names; strings are valid Unicode. A parser that sees a duplicate name or a lone surrogate rejects the object; it never keeps the first or last value. RFC 8785 section 3.2.2.2 requires a lone surrogate to terminate the encoder with an error.
2. **No JSON numbers in hashed objects.** RFC 8785 section 3.2.2.3 serialises numbers as ECMAScript does, as IEEE 754 doubles, and I-JSON (RFC 7493 section 2.2) only promises exact integers in [-(2^53)+1, (2^53)-1]. `seq`, counts, checkpoint numbers, epochs and key versions can exceed that range in principle, and a value that a Rust `u64` holds exactly would be rounded by a JavaScript or Python float parser. So every integer is a JSON string holding its canonical decimal form, as RFC 8785 Appendix D recommends: the pattern `0|[1-9][0-9]*`, no sign, no leading zero, no exponent, at most 20 digits, value at most 2^64-1 (18446744073709551615). A verifier rejects `"01"`, `"+1"`, `"1e3"`, `" 1"`, an empty string and any value above 2^64-1, and rejects an integer field that holds a JSON number. A signed integer field, if one is ever needed, uses `-?(0|[1-9][0-9]*)` with no `-0`, within the i64 range. The vectors include `-0` as a refused value: RFC 8785 erratum 7920 concerns its serialisation (as read by the AI reviewer).
3. **Other types.** `true` and `false` only where the schema says boolean; `null` never (a field is present with a value or absent, so "absent" and "null" cannot hash differently for the same meaning); binary values (hashes, signatures in records) as lowercase hexadecimal of the exact length of their type; timestamps as RFC 3339 UTC strings in one fixed form, `YYYY-MM-DDTHH:MM:SS.ssssssZ` (six fractional digits, `Z`); enumerations as their exact ASCII identifiers.
4. **Property names** are ASCII, so the UTF-16 code-unit ordering of RFC 8785 section 3.2.3 equals byte order, and an implementation that sorts UTF-8 bytes gives the same result for the schema's names. String values may hold non-ASCII text only where the schema allows (none in version 1); they are kept as is, without Unicode normalisation (RFC 8785 section 3.1).
5. **Closed schema.** Unknown properties are rejected, so two implementations cannot disagree about whether an extra property is hashed. The schema version is a field of every object; a new field means a new version.
6. **Bounds.** Maximum object size, nesting depth, string length and array length are fixed per schema version (proposed starting values: 64 KiB per record, depth 8, 4,096 characters per string, 1,024 elements per array; checkpoints larger by the number of streams). The parser applies them before canonicalising, as RFC 8785 section 5 asks for input sanity checks.
7. **Verification order (RFC 8785 section 5).** Parse and check I-JSON, check the schema and bounds, then recompute hashes and verify signatures; any failure aborts the check of that object.
8. **Output** is the UTF-8 encoding of the canonical form (RFC 8785 section 3.2.4), with no whitespace between tokens (section 3.2.1). These bytes are the `canonical(...)` of section 2.4.

An implementation is accepted only if it reproduces every golden vector of section 2.4.2 byte for byte. The JCS implementation is a dependency chosen at implementation time from maintained libraries (RFC 8785 Appendix G lists some); the restrictions above keep number serialisation out of the hashed data, so the hardest part of JCS (ECMAScript number formatting) is never exercised. **G-CRYPTO (proposal, not approved)** as part of C11.

#### 2.4.2 Cross-language golden-vector specification (LD-04)

This section specifies the format and coverage of the golden vectors. It does not compute them: the vectors are produced at implementation time by existing implementations (at least two independent JCS implementations in different languages must agree on each canonical form, and SHA-256 and signature values come from maintained libraries and the signing tool of 2.5), never by a construction written for this purpose.

Layout: a directory `ledger-vectors/v1/` with one JSON file per vector and a `MANIFEST.json` listing every file with its SHA-256. Each vector file holds:

| Key | Content |
|---|---|
| `id` | Stable vector id, for example `record-001` |
| `kind` | `record`, `genesis` (of a stream), `ledger-genesis`, `checkpoint`, `retention`, `signer-state`, `signature`, `chain`, `negative` (r1-9: one value for each of the six domain tags, and the three kinds without one) |
| `input` | The object as a JSON value, or `input_text` (a string) for inputs that a JSON value cannot express, such as duplicate names, lone surrogates and non-canonical integer strings |
| `canonical_hex` | The RFC 8785 output bytes in lowercase hexadecimal (absent for negative vectors) |
| `domain_tag` | The domain tag of section 2.4 used for the hash |
| `sha256_hex` | SHA-256 over the hash input of section 2.4 |
| `chain` | For chain vectors: the ordered list of vector ids and the expected `prev_hash` of each |
| `signature` | For signature vectors: the signed bytes' vector id, `sig_alg`, the public key (OpenSSH or SPKI form), the signature blob, the allowed-signers line, the namespace, and `expect` (`valid` or the failure class) |
| `expect` | For negative vectors: the failure class a verifier must report (`duplicate-name`, `lone-surrogate`, `number-in-hashed-object`, `non-canonical-integer`, `integer-out-of-range`, `unknown-field`, `null-value`, `bad-timestamp`, `bad-hex` for an upper-case or wrong-length hexadecimal value, `bad-enum` for an unknown enumeration value, `bad-order` for a list out of order or with an entry twice, `missing-field` and `unexpected-field` for a field that the phase requires or excludes, `bound-exceeded`) |
| `produced_by` | The implementations and versions that produced and cross-checked the vector |

Coverage, at least: a minimal and a maximal record of each phase (`intent`, `outcome` of every `result`, `event`); a stream genesis and a ledger genesis for each profile; the first record of a stream; a checkpoint with one stream and one with several, a stream without a new record, a stream whose interval spans two epochs, an orphaned stream, a stream retirement and an open-intent count; every list with several entries, in order and out of order; a retention evidence object; integer edge values `"0"`, `"9007199254740991"`, `"9007199254740992"` (beyond the I-JSON exact range, which a float parser would round) and `"18446744073709551615"`; a property-order case with names that differ in their last character and by length; a chain of five records with a broken link variant; signature vectors for every `sig_alg` the profile allows, including a valid signature, a signature under the wrong namespace, a signature by a key outside its validity window and a signature over a checkpoint that differs in one byte; and every negative class above.

Consumers: the Rust writer and verifier, a Python checker and a JavaScript checker each run the full set in CI of the repository that holds them, and each must reproduce every `canonical_hex` and `sha256_hex` and every `expect`. The signature vectors use a test-only key generated by the maintained signing tool for the vector set; the vector files hold public keys and signatures only, no private key is committed, and no production key ever signs a vector (review input section 6). Negative control: a deliberately non-conforming encoder (sorted keys with JSON numbers) must fail the integer vectors; the test suite checks that it does.

### 2.5 Signed checkpoints, the independent signer and signature agility

Every N records or T seconds (for example 10,000 records or 5 minutes), a checkpoint is produced and signed.

#### 2.5.1 Checkpoint body

```
{ schema_version, ledger_id, tenant, profile, checkpoint_number,
  prev_checkpoint_hash,
  streams: [ { stream_id, first_seq, last_seq, head_hash, record_count,
               open_intents, first_epoch, last_epoch,
               state: active | orphaned | retired } ],
  record_count, policy_hashes,
  wall_time, sig_alg, signing_key_id, signing_key_version,
  hash_alg, timestamp_evidence_ref, next_key (optional) }
```

**What each field holds (normative; P0Ab-12).** Two correct programs must build the same body from the same records.

| Field | Definition |
|---|---|
| `streams` | Every stream that is not retired in an earlier checkpoint, ascending by `stream_id`, each once. A stream that got no new record is listed too |
| `first_seq` | `seq` of the first record of this interval in the stream: the `last_seq` of the previous checkpoint plus one, or `"1"` in the stream's first checkpoint |
| `last_seq` | `seq` of the last record covered. Without a new record it is `first_seq` minus one; for a stream that has only its genesis, `"0"` |
| `head_hash` | Record hash of the record `last_seq`; for `"0"`, the hash of the stream's genesis object |
| `record_count` in a stream | Records of the stream in this interval: `last_seq` minus `first_seq` plus one |
| `record_count` of the body | All records of the ledger since its genesis, over all streams, retired ones and deleted intervals included: the value of the previous checkpoint plus the sum over `streams`. Genesis objects do not count |
| `open_intents` | Intents of the stream up to `last_seq` without an outcome up to `last_seq`, from any interval |
| `first_epoch`, `last_epoch` | `epoch` of the first and last record of the interval in the stream; without a new record both repeat the previous `last_epoch`, or the genesis epoch. An epoch never goes back within a stream. An interval may span an epoch change, and two streams may change at different times (r1-8) |
| `state` | `retired` if the last record is the retirement record; `orphaned` if the stream has open intents and its newest record is older, at the checkpoint's `wall_time`, than the maximum age of 2.2.1, which the ledger's configuration states (F10; r1-5); otherwise `active`. A live writer would have closed the intent by then |
| `policy_hashes` | The distinct `policy_hash` values of the records of this interval, ascending; empty if there is no record |

The body has no `stream_set_hash` any more. It had no formula and no domain tag, and it protected nothing: `streams` is part of the signed body. A checkpoint is due after T seconds also when no record was written, with empty intervals; otherwise the freshness of a quiet ledger could not be shown (2.7.2).

The first checkpoint has `checkpoint_number` `"1"`, and its `prev_checkpoint_hash` is `H("aegisq-ledger/v1/ledger-genesis", ledger genesis)` (2.4), where the ledger genesis object is `{ schema_version, ledger_id, tenant, profile, hash_alg }` (F7) and `ledger_id` is a random id of 128 bits. No other checkpoint may carry that value. `next_key` announces a new signing key by its id, version, algorithm and public key; it counts only if the allowed-signers file lists the key too (F19).

Every integer is a canonical decimal string (2.4.1). `sig_alg`, `signing_key_id`, `signing_key_version` and `hash_alg` are inside the signed body, so an attacker cannot relabel a signature as another algorithm or key (LD-07). `timestamp_evidence_ref` names the RFC 3161 token or transparency-log entry obtained for the previous checkpoint, where the profile uses one (2.5.4).

Relation to [signing.md](signing.md): the 1.0 rule is that **AegisQ never signs**; signing is done by tools built for it (ssh-keygen, cosign, an HSM) and AegisQ only verifies SSHSIG signatures with namespace `aegisq-report`. The ledger keeps that separation as far as possible:

- The checkpoint is signed by the customer's KMS or HSM (`Sign` operation on an asymmetric KMS key). The private key never leaves the KMS; AegisQ code never holds it. In the `basic` profile the gateway's ledger writer identity requests the signature; in the `strong` profile only the signer service of 2.5.2 may. This is still a change from 1.0: AegisQ components *request* signatures. That request path is **G-CRYPTO** and **G-SEC**.
- Proposed signature format: SSHSIG with a new namespace `aegisq-ledger` so that `aegisq verify`'s existing verifier and allowed-signers handling can be reused, and a report signature cannot be replayed as a ledger signature. Ed25519 is not offered by every cloud KMS; ECDSA P-256 is widely offered (AWS KMS lists `ECDSA_SHA_256`, `ED25519_SHA_512` and `ML_DSA_SHAKE_256` among its signing algorithms; other vendors to confirm). Building an SSHSIG blob around a KMS signature is a composition. **G-CRYPTO (proposal, not approved).**
- Alternative: in-toto statement plus DSSE (whose pre-authentication encoding binds the payload type), signed with cosign's KMS support, matching the attestation path in signing.md.
- **Key holder.** The tenant's security team owns the checkpoint signing key (in the tenant's KMS), not the gateway's operators. A separate key per tenant lets a tenant verify its own ledger without trusting other tenants or the operator's key.
- **What a signature attests.** A checkpoint signature attests only that a principal authorised to use the checkpoint signing key requested it. In the `basic` profile that principal is the gateway, so a compromised gateway can have any forged checkpoint or forked history signed without touching the key. In the `strong` profile it is the signer, which signs only a checkpoint that passes the invariants of 2.5.2; a compromised gateway then cannot obtain a signature on a history that contradicts the signer's accepted state. Neither profile makes the records true.

#### 2.5.2 The independent signer (LD-01)

The signer is a separate service, mandatory for the strong assurance profile. It keeps its own trusted checkpoint state and signs a checkpoint only if every invariant below holds. **G-CRYPTO (proposal, not approved)** as part of C12, and **G-SEC** (S12).

Separation:

- Its own deployment identity, credentials and storage, in a different account or project from the gateway where the platform allows; the gateway's identities cannot write the signer's state or configuration.
- The KMS key policy of the checkpoint signing key grants `Sign` to the signer's identity only. The gateway's identities hold no `Sign` permission on it (a check of the key policy is part of the deployment readiness test).
- It reads interval records from the write-once ledger store (2.6, A1), not from a submission by the gateway, so a gateway cannot show it one history and store another.

Invariants, each enforced on every checkpoint request:

1. **Trusted state.** The signer holds the last accepted checkpoint: number, hash, the stream set with each stream's `last_seq`, `head_hash`, `last_epoch`, the **record hashes of its open intents** and its state, and the ledger's `record_count`. Nothing else is a source of truth for it.
   **Reconciliation at start (F7).** Before it accepts a request, at every start and after every restore, the signer compares its state with the newest checkpoint in the anchor store. If the anchor is ahead of the state, or names a hash the state does not know, or cannot be read, the signer signs nothing and alarms. An operator listed in its configuration reconciles: the state is brought forward from the anchored checkpoints and the write-once store, never by accepting what the gateway says. A state that is ahead of the anchor by the checkpoints in `AnchorPending` is normal at an ordinary restart; those are anchored first. **After a restore of its storage the signer always waits for an operator, also when the anchor is not ahead (r1-15).** Because a signature is released only when the anchor has the checkpoint (invariant 6), a checkpoint that was signed and is missing from both the restored state and the anchor has never left the signer.
2. **Monotonic number.** `checkpoint_number` equals the last accepted number plus one. Invariant 7 is checked before this one, because a second body for an accepted number would otherwise be reported as a wrong number and not as a conflict (F6).
3. **Extension.** `prev_checkpoint_hash` equals the hash of the last accepted checkpoint. For each active stream, the signer recomputes the chain from the last accepted `head_hash` over the interval's records and accepts only if it reaches the new `head_hash` with `seq` contiguous from `last_seq + 1` to the new `last_seq`.
4. **Stream lifecycle.** A new stream id is accepted only with a genesis object that names this ledger and profile and is authorised by a stream-creation entry from an operator identity listed in the signer's own configuration. A stream leaves the set only through a retirement record naming its final `seq` and head, **and only with no open intent** (adv-18): a stream with open intents that retired would take them out of every later count. A stream that is missing from a checkpoint without retirement is a rejection. A retired stream id is never reused.
5. **Counts and heads consistent.** Every field of the body has the value that 2.5.1 defines, recomputed by the signer from its state and the records. The signer follows the open intents by their hashes, not by their number (r1-6): each outcome names exactly one intent that is open in the same stream and closes it. An outcome for an unknown intent, or for one that is closed, is a rejection. From the number alone, a false outcome and a hidden intent would cancel out.
6. **Reserve before signing (F6, s1-3).** A KMS call and a write to the signer's storage cannot be one transaction, so the order is fixed. (a) The signer durably reserves the number with the hash of the exact body, by a conditional write that fails if the number is reserved or accepted. (b) It asks the KMS to sign that body. (c) It durably stores the signature and the acceptance. (d) It publishes the checkpoint to the anchor store (invariant 8). (e) Only when the anchor store has confirmed the write does it release the signature to anybody (r1-15). Released earlier, a signature on number N+1 could be in someone's hands while a restore takes both the state and the knowledge of it away, and the signer would sign another N+1. After a crash or a lost KMS reply the reservation stands: the signer may ask the KMS again for the **same** body, and for no other. For a randomised algorithm (ECDSA) the KMS may then have made two signatures over one body, which is harmless; what must never exist is a signature over a second body. No second body is ever submitted to the KMS for a reserved number.
7. **Conflicting histories rejected.** A request for a checkpoint number that is already accepted, or reserved, with a different body, is a conflict: the signer refuses, raises an alarm and stops signing for that ledger until an operator listed in its configuration resolves it (2.5.3). It never signs two different checkpoints with the same number. A request that repeats the accepted body, byte for byte, is not a conflict: the signer returns the stored signature once it is anchored, and until then the state `AnchorPending` without the signature, so that a writer that lost the reply can continue. A read operation returns the last anchored checkpoint and its number.
8. **Independent anchoring and monitoring.** The signer publishes each accepted checkpoint hash to the anchor store (2.6) itself, and monitors the anchor store for checkpoint hashes it did not sign; any such hash is an alarm and stops signing for that ledger, like a conflict (F7).
9. **Rate and age limits.** A maximum checkpoint rate, and a maximum interval age after which the signer alarms on a stream that stops producing checkpoints.
10. **Fields the signer sets or checks (F19).** `sig_alg`, `signing_key_id`, `signing_key_version` and `hash_alg` are written by the signer from its own configuration; a request that names others is rejected. `wall_time` is the signer's own clock: it never goes back from one checkpoint to the next, and a request with a record whose `ts` lies more than a set skew (proposed 5 minutes) **ahead** of that clock is rejected with an alarm. An old record is no reason to reject (r1-4, adv-17): after an outage of the signer, or on a ledger without traffic, the newest record is older than any skew, and its interval could never be signed. It is signed, and the age of the interval is an alarm under invariant 9. `epoch` never goes back within a stream. The signer sets `state` itself, because it depends on `wall_time` (2.5.1).

What the signer gives: consistency of the history it accepted (no fork, rewrite, rollback or silent stream removal after acceptance, unless the signer and the anchor store are also compromised). "It never signs two different checkpoints with the same number" holds for signatures that leave the signer. After a restore of its storage, the KMS may have made a signature on a body that nobody ever received; that body is then not in the anchor, and it is not part of any history. What it does not give: truth of the records, completeness of what the gateway chose to record, or protection of records written but not yet covered by an accepted checkpoint.

#### 2.5.3 Checkpoint acceptance state machine

```
 Received ──bounds and schema ok──► Parsed
 Received ──malformed / bound exceeded──► Rejected
 Parsed ──number accepted or reserved, different body (invariant 7, checked first)──► Conflict
 Parsed ──number accepted, same body──► stored signature returned if anchored (no state change)
 Parsed ──invariants 2 to 5 and 10 hold──► Checked
 Parsed ──any of them fails──► Rejected
 Checked ──durable reservation (number, body hash)──► Reserved
 Checked ──storage failure──► Rejected (nothing reserved, nothing signed)
 Reserved ──KMS Sign ok, signature and acceptance stored──► Signed
 Reserved ──KMS failure, lost reply, crash, storage failure──► Reserved (same body only; alarm after max age)
 Signed ──anchor write confirmed──► Anchored ──► signature released
 Signed ──anchor write fails or times out──► AnchorPending ──retry ok──► Anchored
 AnchorPending ──max age──► Alarm (acceptance stands; signature still not released)
 Alarm ──anchor write confirmed──► Anchored
 any state ──anchor holds a hash the signer did not sign, or is ahead of the state──► Halted
 Conflict / Halted ──operator resolution recorded──► Received (signing resumes)
```

| State | Signer state changed | Signature released | Leaves on | On failure |
|---|---|---|---|---|
| `Received` | No | No | Parse | `Rejected`, logged with the failure class and no record content |
| `Parsed` | No | No | Invariant checks | `Rejected` or `Conflict` |
| `Checked` | No | No | Reservation | `Rejected`; nothing reserved or signed |
| `Reserved` | Yes: number and body hash | No | KMS signature stored | Stays reserved; the same body is tried again; no other body is accepted for the number |
| `Signed` | Yes: acceptance and signature | No | Anchor write | `AnchorPending` |
| `AnchorPending` | Yes | No (r1-15) | Anchor write confirmed | Retry; `Alarm` after the maximum age. New checkpoints are still accepted, up to a set number that is not yet anchored, then `Halted` |
| `Alarm` | Yes | No | Anchor write confirmed | The verifier reports `anchor verified` only for the anchored part |
| `Anchored` | Yes | Yes, once the anchor write is confirmed | Terminal | none |
| `Rejected` | No | No | Terminal for this request | Alert; the writer retries with a corrected checkpoint |
| `Conflict` | No | No | Operator resolution | Signing halted for the ledger |
| `Halted` | No | No | Operator reconciliation (invariant 1) | Signing halted for the ledger |

**What an operator may resolve a conflict to (F6).** Never to a second signature for the same number. The accepted body stands. The operator may reject the new body, and let the writer continue from the accepted checkpoint with a next one that extends it; or, if the accepted history itself is the wrong one, retire the ledger with a closing event and start a new ledger with its own genesis. If only a reservation exists and no signature was released, the operator may confirm that body, not replace it. Each resolution is a record in the signer's own log and an `event` in the ledger.

**During a halt.** Enforcing scopes continue while their intents are durable: the intent, not the checkpoint, is the condition for sending (2.2.1). The records of that time are unsigned and are reported so. After a maximum halt (proposed 24 hours; owner decision 16) a `strong` deployment denies new egress in enforcing scopes, because its claim would otherwise be false for an unlimited time.

#### 2.5.4 Signature agility and archival migration (LD-07)

ECDSA P-256 checkpoint signatures are classical, and checkpoints are verified years after they are made. From the first profile:

- **Algorithm and key identifiers in the signed body:** `sig_alg` (one of a closed list per profile, for example `ecdsa-p256-sha256`), `signing_key_id` and `signing_key_version`. A verifier refuses an algorithm not in its policy and a key version outside its validity window.
- **Allowed signers with validity windows.** The allowed-signers file names each key with `valid-after` and `valid-before` (options `ssh-keygen` already supports for allowed signers), so a rotated or retired key cannot sign checkpoints dated after its window. The date in the checkpoint is written by whoever signs, and a stolen key can write any date. The verifier therefore compares the window with the time of the anchor or time-stamp evidence, not with `wall_time`; without such evidence the result for the window is `not checked`, and that is not a pass under `strong` (F19). A key that was compromised gets a `compromised-since` date in the verifier's policy, and its checkpoints count only with evidence older than that date. The key that verified the signature must be the one that `signing_key_id` and `signing_key_version` name.
- **Trusted timestamp evidence.** The strong profile obtains an RFC 3161 time-stamp token (or a transparency-log entry) over each checkpoint hash and stores it; the next checkpoint references it (`timestamp_evidence_ref`). The token shows that the checkpoint existed before a later key compromise, independently of the gateway's clock. It outlives a break of an algorithm only if it is renewed before the break (F23): the token rests on the TSA's own classical signature and on a hash, and RFC 4998 section 1.1 requires a new time-stamp before the old algorithms weaken, and a new hash tree when it is the hash that weakens. So renewal is a scheduled duty with an owner (the ledger's key holder): at the latest when a named algorithm gets a deprecation date from its standards body, when the TSA certificate comes within one year of its end, or every five years. Evidence that was not renewed in time is reported as `not checked` for the time after the break. The two other ways are a post-quantum archival witness (below) and a write-once store whose own time and integrity the verifier trusts. The TSA response parser is G-SEC.
- **Hash agility.** `hash_alg` is in the checkpoint and the record schema version fixes the chain hash; changing either is a new schema version, never a silent change.
- **Archival migration (later).** When a post-quantum signature profile exists and is reviewed (an SSHSIG or DSSE profile for ML-DSA, and KMS support), an independent witness signs archival checkpoints that list the hashes of the classical checkpoints they cover, with a post-quantum algorithm and fresh timestamp evidence. The classical signatures are kept, not replaced. The verifier's policy then states from which date classical-only evidence counts only together with timestamp evidence that predates that date. Until then, post-quantum checkpoint signatures stay deferred (Decision 8).

### 2.6 External anchoring

Signing alone does not stop the key holder from signing a second, different history. Anchoring publishes checkpoint hashes outside the operator's control so that forks become detectable.

| Option | What it gives | Cost and limits |
|---|---|---|
| A1 Write-once object storage (S3 Object Lock in compliance mode, Azure immutable blob storage, GCS bucket lock) in a separate account | Retention lock against deletion by the operator account | The cloud provider and the account root remain trusted; "compliance mode" is a vendor term, not a claim about this design |
| A2 RFC 3161 time-stamp authority | Third-party evidence that the checkpoint existed at a time | Trust in the TSA; a TSA response parser is G-SEC |
| A3 Transparency log (Sigstore Rekor, public or private instance) | Public, append-only, with inclusion proofs; fork detection by monitors | Public log reveals checkpoint hashes and timing (hashes only; acceptable if records leak nothing) |
| A4 Customer SIEM or IntelligenceOS | Independent copy held by another team | Interface only: checkpoint JSON plus signature over a documented API; AegisQ assumes nothing about the receiver's internals |
| A5 Public blockchain timestamp (for example OpenTimestamps) | Wide witness set | Operational complexity; not recommended for MVP |

Recommendation: A1 for W1-late, A1 plus A4 for W2, A3 as an option. The strong profile requires A1 in an account the gateway's operators do not control, plus A2 or A3 for timestamp evidence (2.5.4). Anchoring frequency bounds the window in which history can be rewritten undetected.

### 2.7 Verification tooling in aegisq-report

A new subcommand (name to decide, for example `aegisq ledger verify`) in the existing CLI, behind a non-default `experimental-ledger` feature, outputs labelled `UNREVIEWED` until the G-CRYPTO ledger entry exists. `ledger verify` reads files only; no network (2.7.3 separates the online tag check).

Checks:

1. Parse records with strict bounds (size caps, depth caps, unknown fields rejected) and the canonical-encoding rules of 2.4.1. **G-SEC:** new parser of untrusted input; fuzz target required.
2. Recompute the chain per stream; report the first broken link, gaps in `seq`, duplicates and reorderings. A gap that is not a prefix (a missing interval with retained intervals before it) is a verification failure, whatever its retention label (section 2.8). Pair each `outcome` with its `intent`; count open intents and `unresolved` outcomes and report both.
3. Verify each checkpoint signature against an allowed-signers file with namespace `aegisq-ledger` (reusing the `ssh-key` verification path from signing.md), checking `sig_alg` against the verifier's policy and `signing_key_version` against the key's validity window.
4. Check that each checkpoint links to the previous one, that checkpoint numbers are contiguous, that every record up to a stream's last covered `seq` lies in exactly one interval, and that all fields of the body have the values that 2.5.1 defines (the signer's invariants 2 to 5, re-checked offline). Records after the last covered `seq` of a stream are the **uncovered tail**. Every ledger in use has one; it is no failure and it is never silent: it has a result class of its own (2.7.1, r1-7).
5. Optionally check anchors: inclusion in a provided Rekor bundle or an RFC 3161 token, offline from saved files.
   **Check 5a. Freshness against a trusted head (PR-crypto-design-2; threat row P96; LD-03).** Checks 2 to 5 cannot see records cut off at the end: an insider who deletes the newest intervals with their checkpoints leaves a prefix that verifies. The verifier therefore takes, as a separate input, the latest anchored checkpoint head that the auditor obtained independently from the anchor store, with its anchor evidence (2.7.2), and fails if the ledger does not reach that head. Without that input, freshness is reported as not verified (2.7.1).
   Checks 3 and 5 together compare validity windows with evidence time, `compromised-since` dates and the named key (2.5.4), and report which checkpoints the anchor evidence covers.
6. Keyed tags: offline, tag verification is not performed and is reported so; the authorized online check is separate (2.7.3).
7. With policy files, check that `policy_hash` values match known policy bundles.
8. Produce a summary report (JSON and Markdown) with counts by outcome, result, mode, destination and rule id. This is the "compliance evidence export" input for P2, phrased as evidence that supports an assessment, never as a verdict.

#### 2.7.1 Verifier result classes (LD-03)

A valid signature does not prevent rollback, and a verified prefix does not show completeness. The verifier never collapses its findings into one "valid": the JSON and Markdown summaries list each class with its state, and the exit status follows from them.

| Class | States | Established by |
|---|---|---|
| Start of the history | `starts at genesis`, `starts at retention evidence` (verified, 2.8), or `start not verified` | Checks 1 and 4, 2.7.2 (F40) |
| Chain valid | `chain valid` or `verification failed` | Checks 1, 2 and 4 |
| Signature valid | `signature valid`, `not checked` (no allowed-signers file), or `verification failed` | Check 3 |
| Anchor verified | `anchor verified` with the numbers of the checkpoints it covers (`all`, or `up to N of M`), `not checked` (no anchor evidence), or `verification failed` | Check 5. A single anchored checkpoint covers its predecessors through `prev_checkpoint_hash` and nothing after it (F42) |
| Covered by checkpoints | `all records covered`; `uncovered tail` with the number of records, the streams and the `ts` of the oldest one; `no checkpoints`; or `verification failed` (a hole that is not at the end) | Check 4. Nothing protects a record of the tail against whoever controls the writer (2.4) |
| Freshness verified | `freshness verified`, `not verified` (no trusted head, or the head is older than the freshness window), or `verification failed` (the ledger does not reach the head) | Check 5a |
| Completeness | Always `completeness unknown` | Nothing in the ledger can show that every request was recorded (2.9); the class is printed so that no reader infers completeness from the others |
| Tags | `tag verification: not performed` offline; `verified` or `verification failed` for the records and candidates checked online | 2.7.3 |
| Profile established | `strong`, `basic` or `none` | `strong` only if signatures verify against a key listed as the independent signer's and anchor evidence verifies |

`verification failed` in any class is exit 1. Otherwise the exit status depends on the profile the verifier is asked to establish (`--profile`, proposed default `strong`): under `strong`, exit 0 requires a verified start, `chain valid`, `signature valid`, `anchor verified` and `freshness verified`, and every checkpoint the anchor evidence does not cover yet, and every record of the uncovered tail, is younger than the freshness window at the time of the check, which the output names; exit 0 then says that the tail is not verified. An older tail, or `no checkpoints`, is `not verified` and exit 1 under `strong`. A class that is `not checked` or `not verified` is exit 1 with that reason, never a pass. Under `basic`, exit 0 requires `chain valid`, a verified start and, where signatures exist, `signature valid`; the summary then says "prefix-consistent; freshness not verified" when it was not, and names the uncovered tail. `start not verified` is exit 1 under both profiles: a ledger whose beginning is missing without evidence looks the same as one whose beginning was cut off (F40). Exit 2 stays usage or configuration error.

#### 2.7.2 Trust roots and freshness roots (LD-03)

The verifier trusts only inputs given to it separately from the ledger under test:

- **Signer keys:** the allowed-signers file, with each key's algorithm, version and validity window (2.5.4).
- **Trusted head (freshness root):** the latest anchored checkpoint, obtained by the auditor from the anchor store, not from the ledger's holder, together with its anchor evidence (inclusion proof or RFC 3161 token) and the time it was obtained. A freshness window (proposed starting value: twice the checkpoint interval plus the anchoring delay) bounds how old the head may be; an older head gives `not verified`, not a pass.
- **Retention root:** for a ledger whose oldest intervals were deleted, retention evidence as section 2.8 defines it.

The first signed checkpoint supplied in the ledger never becomes a trust root because the records before it are missing. A checkpoint is a starting point only if it is genesis (its `prev_checkpoint_hash` is the genesis value) or it is named in verified retention evidence.

#### 2.7.3 Offline and authorized online verification (LD-06)

| Mode | Command (names to decide) | Network | What it checks | Data it sends |
|---|---|---|---|---|
| Offline | `ledger verify` | None | Chains, canonical encoding, signatures, saved anchor evidence, freshness against a supplied head, retention evidence; reports `tag verification: not performed` | Nothing |
| Authorized online | A separate subcommand, for example `ledger verify-tags`, run only by an operator who holds KMS permission for the tenant's MAC key | The customer's KMS only, through the caller's own credentials | Selected records' keyed tags against candidate values the operator names (for example `class = restricted`), through KMS `VerifyMac` | The encoded candidate input of 2.3 for each selected record. The KMS receives the message, which is a new data-processing boundary; with `content_tag` absent from the first profile (2.2.3), no candidate is prompt-derived |

Rules: the offline command never contacts a network and never reads key material. The online subcommand is a new network path in the CLI, **G-SEC** (S11): it is explicit and separate from `ledger verify`, takes no keys from files, contacts only the configured KMS endpoint, never runs as part of `scan` or of any other command, and writes the candidate values it was given to no output beyond the per-record result. Reading a raw tag key into the CLI (used, zeroized, never printed) brings secret key material into a tool whose invariant is never to handle it; it is offered only if the owner records it as an explicit exception to that invariant (Decision 12; threat rows P67, G25).

Exit codes follow `aegisq verify`: 0 verified, 1 verification failure, 2 usage or configuration error, with the profile rule of 2.7.1.

### 2.8 Retention and erasure

Append-only and erasure conflict. The design resolves it by keeping the chain over non-personal, low-risk fields and putting anything recoverable or personal behind a key that can be destroyed.

- Hashes in the chain cover the record as written, including keyed tags and ciphertext. Destroying the keys that protect `recoverable` blocks and the tag keys does not break the chain: the bytes remain, and nobody without a key can read them. Which key must be destroyed for that is stated per granularity in 1.10.1.
- **Per-tenant keys** are the default; **per-subject keys** for `recoverable` blocks that name a person, if the tenant enables recoverable principal fields.
- Retention per tenant: records older than the retention period can be deleted in whole checkpoint intervals, **oldest first only** (prefix deletion). Deleting a middle interval is refused by the writer and reported as a failure by `ledger verify`, so an insider cannot remove an inconvenient interval under a retention label (threat rows P65, G24).
- **Retention roots (LD-03; PR-crypto-design-3; threat row P97).** After a prefix deletion, the verifier starts from the first retained checkpoint only if it is given **retention evidence**: a retention object, signed by the signer (strong profile) and anchored, that names the ledger, the first retained checkpoint's number and hash, the retention policy hash in force and the time of deletion. The verifier accepts it only if (a) the object and the named checkpoint's hash appear in the anchor store given to the verifier, and (b) every deleted interval was older than the **longest** retention period in force at any time between the interval's anchored time and its deletion, measured against the trusted head of check 5a (F11). Judged by the policy in force at the deletion alone, an insider could shorten the period, delete, and restore it. The evidence therefore also carries the *retention history*: for each change, the policy hash, the retention period and the anchored checkpoint from which it applied; and, for the deleted intervals, the list of `{ checkpoint_number, checkpoint_hash, policy_hashes }`, ascending by number (a list and not a digest over one, so that nothing about its input is left open, P0Ab-12). A deletion that would exceed the size bound of 2.4.1 is split into several, each with its own evidence. A shorter period takes effect for deletion only after the old period has run once from the change. The history is signed and anchored with the object, and each new retention object repeats the earlier history and names the hash of the previous retention object. The writer and the signer refuse a prefix deletion that would fail (a) or (b). Without retention evidence, the verifier reports `start not verified`, which is exit 1 under either profile (2.7.1); the first retained checkpoint never becomes a trust root on its own. **G-CRYPTO (proposal, not approved)** as part of C13.
- **Subject erasure and tagged principals.** Per-subject keys on `recoverable` blocks do not erase a `principal` field written as a deterministic tag under the tenant epoch key: the principal space is enumerable, so any holder of that key (auditors, the gateway) can still re-identify the subject. Subject erasure for tagged principals needs one of: salted tags whose salt sits only in the per-subject encrypted block; a per-subject tag key; or destruction of the whole tenant-epoch key. With independent epoch keys (2.3), destroying one epoch's key does not affect other epochs; for wrapped epoch keys, see the limit in 1.10.1 (F9).
- A deletion inside an interval is not possible without breaking the chain. That is intended: erasure inside an interval uses key destruction.
- **G-CRYPTO (proposal, not approved):** the key hierarchy for ledger erasure, and the claim that destroyed tag keys make the tags not brute-forceable.

#### 2.8.1 Recoverable blocks (F22)

A `recoverable` block holds fields a tenant wants to read again later. Proposal, **G-CRYPTO (proposal, not approved)**, part of C1 and C7:

- **One data key per block**, from the KMS, used for one AES-256-GCM encryption with a 16-octet tag (1.3.1). The key is wrapped by the tenant's CMK, or by the bucket key where C7 gives one. The reviewed text said "a per-tenant key", which would have been many encryptions under one long-lived key.
- **Associated data:** `encode("aegisq-ledger/v1/recoverable", tenant_id, stream_id, seq, decision_id, schema_version)`, with `encode` as in 2.3. A block moved to another record, stream or tenant does not decrypt.
- **The wrapped key is not in the record.** The record holds the block's reference and the SHA-256 of its ciphertext, IV and tag. The wrapped key lives in a sidecar entry `{stream_id, seq, wrapped_key, kms_key_id, kms_key_version}`. A rotation of the CMK re-wraps the sidecar without touching a hashed record. Each replacement of a sidecar entry is a ledger event; a missing or changed sidecar makes the block unreadable and is reported, and the chain stays valid.
- **States of a block:** `readable`; `rewrap pending` (new wrapped key written and checked, old one still referenced); `unreadable` (sidecar missing, KMS refuses or the tag fails), reported by block and never retried with another key; `shredded` (the wrapping key reached `destruction confirmed by KMS`, 1.10.2).
- A writer that cannot get a data key writes no block and denies in enforcing modes if the tenant marked the field as required; it never writes the field in plaintext.

### 2.9 What the ledger does and does not prove

| The ledger supports evidence that | It does not show that |
|---|---|
| A record, once included in an anchored, signed checkpoint, has not been changed, removed or reordered since, and the ledger reaches the latest anchored head, when the verifier is given that head (check 5a) | The gateway wrote a record for every request (`completeness unknown`, 2.7.1). Traffic that bypassed the gateway, or a gateway that was compromised or misconfigured, leaves no record. Without a trusted latest anchored head, that the newest records were not cut off (PR-crypto-design-2) |
| In the strong profile, the history was accepted by an independent signer that refuses forks, rollbacks and silent stream removal (2.5.2) | The record contents are true. The gateway decides what to write; in the basic profile it can also request signatures, so a compromised gateway can write false records and have false histories signed up to the next independently monitored anchor |
| An egress action had a durable intent before transmission and an outcome after it, or an explicit `unresolved` outcome (2.2.1) | What the destination did with the data, or that an `unresolved` action did or did not reach it |
| A given policy hash (the SHA-256 of the effective policy file) was declared in force for a decision | The policy was correct, complete or applied correctly by the evaluator |
| A holder of the tenant tag key can confirm a candidate class or destination for a record | Anyone without the key can learn the class or destination from the tag (they cannot, which is the purpose), provided no other plaintext field reveals it (section 2.2) and the reader does not have many records of one epoch, whose tag frequencies or one known record give the class away (F34, 2.3) |
| A deletion of a key was requested and recorded | The KMS or HSM vendor destroyed all copies of the key |
| No two conflicting histories were both anchored in a public log (if A3 is used and monitored) | The ledger is complete before the first anchor, or that the time in `ts` is accurate beyond what anchors and timestamp evidence bound |

The ledger is not a "mathematical proof of compliance" and must never be described that way. It helps an organisation show what its control point decided; it does not show that the organisation met any regulation.

### 2.10 Ledger MVP and deferrals

| Wave | MVP | Deferred |
|---|---|---|
| W1 (P0) | Decision records with zero prompt or response plaintext, fixed fields, no keyed tags (class and destination as plaintext ids where the owner accepts it under the class-hiding rule, otherwise omitted), intent and outcome records with the durable-acknowledgement rule (2.2.1); written to a durable store that outlives the replica (2.2.1) and forwarded to the operator's log pipeline; profile `basic` | Keyed tags, chain, signatures, anchoring, independent signer |
| W1 late (after G-CRYPTO review) | RFC 8785 encoding with the 2.4.1 restrictions and the golden vectors; keyed tags with independent epoch keys held in the KMS; hash chain per stream with domain separation; KMS-signed checkpoints with `aegisq-ledger` namespace and agility fields; the independent signer and write-once storage anchoring for the strong profile; offline `ledger verify` behind `experimental-ledger` | Merkle inclusion proofs; transparency-log anchoring; the online tag check (S11) until its own review |
| W2 (P1) | Per-tenant keys and erasure by interval and by key; recoverable blocks; IntelligenceOS/SIEM export interface | Per-subject keys at scale; post-quantum archival checkpoints (2.5.4) |
| W3 | Evidence export for compliance assessments (formats only) | Any statement of conformity |

### 2.11 Acceptance tests (P0A-R-ledger)

Each test names its negative control: a build or input that must fail it. These are tests the later ledger implementation (W1-10 for the records, W1-21 for the chain and `ledger verify`, the signer's own repository for 2.5.2) must pass; none exists yet.

1. **No egress without durable intent (LD-02).** With the intent store made unwritable (full disk, injected write error, acknowledgement withheld), an enforcing request is denied and a network capture on the destination side shows zero application bytes and no credential. Negative control: a build that writes the record after transmission fails.
2. **Crash between transmission and completion (LD-02).** Killing the replica after the first application byte and restarting it yields an `unresolved` outcome for that intent before any new intent on the stream is accepted; the next checkpoint's open-intent count is consistent. The same with the replica and its disk destroyed: the stream is reported as orphaned and is closed only by an authorised successor (F10). The same with the power cut right after the acknowledgement: the intent is still there. A response longer than the destination's time-out but within the 10-minute cap is not closed early; one past the maximum age is aborted first and closed second; a result that arrives later is a `late-outcome` event (F37). A retry has its own intent. Negative controls: a writer that skips the restart scan leaves an open intent that check 2 reports; a writer that acknowledges from the page cache or from a local disk loses the intent.
3. **Signer invariants (LD-01).** The signer refuses: a checkpoint number that skips or repeats; a wrong `prev_checkpoint_hash`; a stream head that does not extend the accepted head; a stream that disappears without retirement; a new stream without an authorised genesis; inconsistent counts; an outcome for an intent that is unknown or already closed, also when the number of open intents would fit (r1-6); the retirement of a stream with an open intent (adv-18); a second body for an accepted or reserved number, reported as a conflict and not as a wrong number (signing then halts); a `wall_time` that goes back; a record from the future beyond the skew; a key id, key version or algorithm other than its own; an epoch that goes back within a stream (F6, F19). It accepts an interval whose newest record is an hour old, after an outage and on a quiet ledger (r1-4). The same body sent again returns the stored signature. The gateway's identity is refused by the KMS when it calls `Sign` on the checkpoint key. Negative control: a signer that checks only the signature request's authentication signs at least one of these and fails.
4. **Reserve, sign, store, release (LD-01, F6).** Fault injection at each of the four steps, and a lost KMS reply, never leaves a released signature for a checkpoint the state does not name, and no second body is ever submitted to the KMS for a reserved number (counted at an instrumented KMS). After recovery the signer finishes the reserved body or stays halted. Restoring the signer's storage to an earlier snapshot makes it refuse to sign until an operator has reconciled, because the anchor is ahead, and also when the anchor is not ahead because the last checkpoint was still `AnchorPending`; that checkpoint's signature was never released (r1-15). The same with the anchor store unreachable (F7). Negative controls: a signer that signs first and stores second submits a second body after the fault; a signer without the start-up reconciliation signs a fork after the restore.
5. **Rollback and freshness (LD-03).** An older, correctly signed ledger presented with a newer trusted head yields `verification failed` for freshness and exit 1; the same ledger with no head yields `not verified` and exit 1 under `--profile strong`. A ledger whose prefix was deleted, presented without retention evidence, never treats the first retained checkpoint as a trust root and reports `start not verified`, exit 1 under both profiles (F40). A live ledger with a young uncovered tail exits 0 under `strong` and names the tail; with a tail older than the freshness window it exits 1 (r1-7). Retention evidence made after the retention period was shortened, used and restored is refused (F11). Negative control: a verifier that trusts the first supplied checkpoint passes the truncated ledger and fails the test.
6. **Result classes (LD-03).** Every summary lists all classes of 2.7.1, `completeness unknown` included, in JSON and Markdown.
7. **Canonical encoding (LD-04).** The Rust, Python and JavaScript consumers reproduce every golden vector of 2.4.2, including `"9007199254740992"` and `"18446744073709551615"`, and reject every negative vector with its failure class. Two independent programs that get the same records, and not only the same objects, build the same checkpoint body, for a new stream, a quiet stream, an epoch change, a retirement and an orphaned stream (P0Ab-12). Negative control: the sorted-keys-with-numbers encoder fails the integer vectors; a builder that keeps lists in the order of arrival fails the body test.
8. **Independent epoch keys (LD-05).** Destroying the key of epoch `e` leaves the tags of epochs `e-1` and `e+1` verifiable and epoch `e`'s tags unverifiable; no key in the deployment derives another. The test holds for keys in the KMS. For a wrapped epoch key the test restores the wrapped key from a backup and shows that the tags are verifiable again, so the erasure report must say `erasure incomplete` (F9). Negative control: an HKDF-from-root design recovers the destroyed key and fails.
9. **Offline means offline (LD-06).** `ledger verify` runs with networking disabled (no network namespace) and reports `tag verification: not performed`; it reads no key file. The online subcommand contacts only the configured KMS endpoint (checked with a proxy that refuses every other host). A version 1 record carrying `content_tag` is rejected.
10. **Agility (LD-07).** A checkpoint whose `sig_alg` is not in the verifier's policy, or whose key version is outside its validity window, fails check 3; relabelling `sig_alg` on a valid checkpoint fails because the field is signed. A checkpoint signed with a retired key and dated back into its window fails when the evidence time lies outside the window, and is `not checked` without evidence (F19). A checkpoint that verifies under a key other than the one it names fails. Negative control: a verifier that compares the window with `wall_time` accepts the backdated checkpoint.
11. **Tampering against trusted evidence (review input section 6).** Flipping one byte in a record, removing a middle interval, reordering records, or presenting a conflicting history for an anchored checkpoint makes `ledger verify` exit 1.
12. **Recoverable blocks (F22).** A block copied to another record, stream or tenant fails to decrypt; a CMK rotation re-wraps sidecars and changes no record hash; an instrumented KMS counts one encryption per data key. Negative control: a build that uses one per-tenant key for all blocks is flagged by the counter.
13. **No plaintext canary.** The existing canary rule (PLAN_2.0 "Development workflow") runs over intent, outcome and event records, checkpoints, retention evidence and every verifier output. The canary is also used as an object key, in tool arguments, metadata and a tool result (P0Ab-14). Negative control: a writer that copies the JSON path of a redaction into `field_path` records the key.

---

## Decisions for the owner

1. **Brokering source in W1.** Approve "reference only" in W1 (external secret manager or workload identity), with the built-in store deferred to W2. Proposed default (review input section 7): external secret manager or federation only for W1.
2. **First KMS.** Choose the order of KMS integrations (recommendation: AWS KMS, then Google Cloud KMS, then Azure Key Vault; HSM in W3). Proposed default (review input section 7): AWS KMS first, subject to customer requirements.
3. **Fail-closed on KMS outage.** Approve that an unavailable KMS denies operations that need an unwrap, and set the DEK and credential cache lifetimes and the invalidation bound `T_inv` (section 1.6.1, VK-06). Proposed defaults (review input section 7): fail closed where an authorized unwrap is unavailable; a short, bounded and revocation-aware credential cache.
4. **Envelope option.** Confirm the profiles of section 1.8.2 (VK-05): E4 as the default for the first vault release, E1 as an experimental export profile, E2 deferred, E3 after interoperability and independent review. Proposed default (review input section 7): E4 by default.
5. **Erasure granularity.** Per tenant by default; decide whether per-subject keys are offered in W2, and confirm the erasure hierarchy and states of sections 1.10.1 and 1.10.2 (VK-03). Proposed default (review input section 7): tenant-level initially, with no unsupported per-subject guarantees.
6. **Class hiding and tag style.** Whether the data class is secret from ledger readers (if so, every class-revealing field is tagged or encrypted, section 2.2), and per field whether tags are deterministic (auditable, leak equality within an epoch) or salted (unlinkable, need decryption to verify). `content_tag` does not exist in the first profile (section 2.2.3, LD-06); enabling it in a later profile is a separate decision with the conditions listed there. Proposed default (review input section 7): explicit class metadata, readable only by cleared reviewers; prompt content tags disabled.
7. **Ledger write failure in observe mode.** Deny, or allow and alert. Proposed default (review input section 7; section 2.2.2): an explicit degraded state and an alert, with no enforcement or recording claim for the scope while degraded. Enforcing modes deny without a durable intent in any case (section 2.2.1, LD-02).
8. **Checkpoint signature format and algorithm.** SSHSIG with namespace `aegisq-ledger` (reuses the 1.0 verifier) or in-toto/DSSE via cosign; ECDSA P-256 now, a post-quantum algorithm when an SSHSIG or DSSE profile and KMS support exist and are reviewed, through the agility fields and archival migration of section 2.5.4 (LD-07). Proposed default (review input section 7): an established format, classical initially, crypto-agile. Confirm that the "AegisQ never signs" rule becomes "AegisQ requests signatures from a customer KMS or HSM and never holds the key" for the ledger only.
9. **Anchoring.** Write-once storage only, or also a transparency log or an IntelligenceOS interface. Proposed default (review input section 7): a separate customer-controlled account with independent monitoring.
10. **Attestation research.** Approve that attestation-bound key release stays design-only until P2 and a named cryptographic reviewer is engaged, with the independently authenticated workload authorization of section 1.11 (VK-07). Proposed default (review input section 7): P2, independently reviewed.
11. **HSM access.** Approve the out-of-process PKCS#11 bridge (recommended), or grant an explicit exception to PLAN_1.0 "Never: Rust FFI to C providers" for in-process `cryptoki`. Proposed default (review input section 7): the out-of-process bridge as proposed.
12. **Tag keys in the CLI.** Approve KMS-side MAC verification only (recommended), in the separate authorized online subcommand of section 2.7.3 (LD-06), or record reading a raw tag key into the CLI as an exception to the no-secret-material invariant. Proposed default (review input section 7): KMS-side verification where authorized; no raw key export.
13. **Checkpoint signer.** The independent signer of section 2.5.2 is mandatory for the strong assurance profile (LD-01; review input section 7, proposed default); the decision left is whether a deployment may run the `basic` profile at all outside W1, and which profile is the default. A deployment that signs directly with the ledger writer identity is `basic` and is never described as independently verifiable (section 2.1.1).
14. **Assurance profile names and claims.** Confirm the two profiles of section 2.1.1 and the wording each may use.
15. **Manifest publisher and recipient-policy administrator.** Name the identities that publish manifests and authorise recipient policies (section 1.8.1, VK-04), and confirm they are separate from the rewrap service and from each other.
16. **Long signer halt.** How long enforcing scopes of a `strong` deployment may continue while no checkpoint can be signed (section 2.5.3). Proposed: 24 hours, then deny.
17. **Operators for reconciliation.** Name the operators who may reconcile a restored version record (1.3.2), a halted signer (2.5.2) and an orphaned stream (2.2.1). Proposed: two people for each action. For the version record the text of 1.3.2 requires two (P0Ab-2).
18. **Key commitment.** After the reviewed choice of 1.8 (KC1 or KC2), or in its absence, whether the residual risk is accepted (KC3).

## Review gates

### G-CRYPTO (proposal, not approved)

| # | Item | Section |
|---|---|---|
| C1 | Envelope implementation for the built-in secret store: a data key per credential version and one AES-GCM encryption per key, the NIST SP 800-38D limits of 1.3.1, the 16-octet tag, the associated-data layout, the rollback-resistant version record with revoked versions, the freshness value outside the restored store, the order of the two writes and the reconciliation (P0Ab-2, P0Ab-13), and the recoverable ledger block (VK-01, VK-02; F1, F8, F17, F22) | 1.3, 1.3.1, 1.3.2, 2.8.1 |
| C2 | DEK generation and wrapping and the encryption-context layout per KMS (AWS, Google Cloud, Azure) and per HSM, with opaque identifiers only in the context (VK-02); symmetric AES-256 wrapping keys only, and the binding in the content where the KMS has no context (F18). The AI review saw no open point for AWS KMS alone | 1.3, 1.3.2, 1.7 |
| C3 | Envelope encryption profile: CMS AuthEnvelopedData with AES-256-GCM only (EnvelopedData forbidden), KEMRecipientInfo (RFC 9629) with ML-KEM (RFC 9936) and its KDF and key wrap exactly as specified; the KMS recipient profile (K1 private-OID `OtherRecipientInfo` or K2 standard `KEKRecipientInfo`); the size limit and split-object rule; E4 as the default and E1 as an experimental export profile with one recipient (VK-05, F12); `aes-ICVlen` 16 (F17); the downgrade defence of RFC 9709 (F27); the open choice on key commitment (F20). The AI review preferred K1 | 1.8, 1.8.2 |
| C4 | Hybrid option E3: composite ML-KEM plus classical KEM recipient from a published definition, after interoperability tests and independent review; rejection of home-made combiners; E2 deferred and its security statement (VK-05) | 1.8.2 |
| C5 | Chunked streaming encryption for large objects. **Undecided: needs a reviewed choice.** This text describes no construction that could be reviewed. A proposal must name a published construction and state: the IV layout per segment and its SP 800-38D construction, the final-segment flag, how order and count are bound, the invocation budget per key, and what a reader does with a truncated object before it releases any plaintext. Until then the split-object rule applies | 1.8 |
| C6 | Re-wrap procedure on CMK rotation: the rewrap state machine, signed time-limited transitions and removal for cause (F13) | 1.8.1, 1.9 |
| C7 | Crypto-shredding key hierarchy (per tenant, per subject, time-bucketed per class and period, per source) and the no-surviving-copy claim, including every recipient of an object, old recipientInfos in backups, store and vector-store snapshots, and no root from which a shredded key can be derived again; the granularity the shredding claim states (PR-crypto-design-6); the erasure hierarchy and the five lifecycle states (VK-03); per-epoch shredding only for keys held in the KMS, recoverable blocks, imported key material and the two failure states (F9, F22, F28) | 1.10, 1.10.1, 1.10.2, 2.8, 2.8.1 |
| C8 | Attestation-bound key release: the injective report-data encoding (version, KEM id, public key, nonce, tenant, job, key id) under SHA-512; nonce size, single use and window; launch-configuration or owner binding; RTMR event-log replay; SNP policy and TDX attributes; accepted TCB statuses and collateral freshness; vendor PKI and revocation; CPU-GPU binding; published hybrid KEMs only; the job approval record, the provisioned workload identity and their binding to the ephemeral key, in the one report-data formula of 1.11 (VK-07, F31). The platform fields stay undecided until P2 | 1.11 |
| C9 | HPKE key release to the enclave: suite choice (including any PQ or hybrid KEM), Auth mode for DHKEM suites only or a vault signature over `(enc, ct, info, aad)` (F31), `info`/`aad` binding, replay and downgrade protection outside HPKE, key-compromise impersonation, remote-verifier result tokens (RFC 9180 limits, VK-07); RA-TLS binding | 1.11 |
| C10 | Ledger keyed tags (HMAC construction, injective encoding with fixed-width lengths, tenant and epoch in the input, independent random per-epoch keys preferred over a forward-secure ratchet whose direction section 2.3 states (LD-05), KMS-held MAC keys) and the salted alternative | 2.3 |
| C11 | Canonical record encoding: RFC 8785 with the schema restrictions of 2.4.1 (no JSON numbers, canonical decimal strings up to 2^64-1, closed schema, bounds) and the golden-vector specification of 2.4.2 (LD-04); hash-chain format with the six literal domain tags and the exact hash input (F26); the record table, the presence of fields, the order of lists and the genesis objects (P0Ab-12); RFC 6962-style Merkle hashing if adopted | 2.2, 2.4 |
| C12 | Checkpoint signing via KMS/HSM, SSHSIG namespace `aegisq-ledger` or DSSE profile, algorithm choice and key rollover; signature agility fields, validity windows, timestamp evidence and archival migration (LD-07); the independent signer, its invariants and its acceptance state machine (LD-01), with the reservation before signing, the start-up reconciliation, the first checkpoint, the signer-set fields and the renewal of time-stamp evidence (F6, F7, F19, F23); the definition of every field of the body (P0Ab-12), the open intents by hash, the release after anchoring and the clock rule (r1-4, r1-6, r1-15) | 2.5 |
| C13 | Anchoring evidence (RFC 3161 tokens, transparency-log inclusion proofs) and how the verifier trusts them, including the trusted latest anchored head of check 5a, the freshness window, the result classes and the retention evidence that alone makes a retained checkpoint a starting point after prefix deletion (PR-crypto-design-2, -3; LD-03), with the retention history (F11) and the result class for the start (F40) | 2.6, 2.7, 2.8 |
| C14 | The authenticated manifest: fields, digest input (the authenticated portion of each part), publisher signature format, rollback-resistant current version, recipient-policy integrity and authorized rewrapping (VK-04): the policy object signed by the administrator, the tenant and algorithm fields, the freshness input of an outside consumer (F13, F21, F25) | 1.8.1 |

### G-SEC

| # | Item | Section |
|---|---|---|
| S1 | Credential injection path in the gateway: header removal and insertion, selection by identity and destination only | 1.4 |
| S2 | Vault admin API and metadata listing (no value disclosure path) | 1.4 |
| S3 | Memory handling: secret types, zeroization, mlock, dump settings, panic behaviour | 1.5 |
| S4 | KMS, secret-manager and HSM client calls (response parsing, error paths that must not echo secrets) | 1.7 |
| S5 | CMS parsing of envelopes from untrusted storage (fuzz target required); the OpenSSL subprocess and the PKCS#11 bridge process (no FFI) | 1.8, 1.7 |
| S6 | Attestation evidence parsers (TDX quotes, SEV-SNP reports, GPU reports, certificate chains) and RA-TLS certificate verification | 1.11 |
| S7 | Ledger record writer on the decision path: the durable-acknowledgement rule before egress, the restart scan that closes open intents as `unresolved`, time-outs, late outcomes, the authorised closure of orphaned streams, and fail-closed on write failure (LD-02, F10, F37) | 2.2, 2.2.1 |
| S8 | `ledger verify` parser of records, checkpoints, anchors, retention evidence and allowed-signers files (fuzz target required), including the canonical-encoding rules, the prefix-only gap rule, the freshness check against a trusted head, the result classes and the trust-root rule after prefix deletion | 2.4.1, 2.7, 2.8 |
| S10 | Current-version check before using a stored credential against the authoritative version record, fail closed when it is unreadable (rollback, V8, VK-02) | 1.2, 1.3.2 |
| S9 | Output lint and tests proving that no secret value, surrogate, prompt or response text reaches any ledger field, log or report | 2.2 |
| S11 | The authorized online tag check: a separate subcommand, the only network path of the ledger tooling, KMS endpoint only, no key files, no candidate values in output (LD-06) | 2.7.3 |
| S12 | The independent signer service: request parsing, state storage, reservation before signing, start-up reconciliation with the anchor store, stream lifecycle authorisation, anchor publication and monitoring, KMS key-policy separation from the gateway (LD-01) | 2.5.2, 2.5.3 |
| S13 | Credential cache: full cache identity, invalidation channel, generation check at injection, the stale-replica rule and in-flight behaviour (VK-06) | 1.6.1 |
| S14 | Recovery-path inventory and erasure state reporting (VK-03); manifest and recipient-policy checks before opening an object, and the rewrap service's limits (VK-04) | 1.8.1, 1.10.1, 1.10.2 |

## Candidate crates summary

Status is as known at the time of writing and must be confirmed at implementation time; "pre-1.0" means the API may change, not that the crate is unmaintained.

| Crate | Use | Status |
|---|---|---|
| `aws-lc-rs` | AEAD, HKDF, HMAC, AES key wrap, ML-KEM (the only ML-KEM source for the vault) | 1.x, maintained (AWS) |
| `cms`, `der`, `x509-cert` (RustCrypto formats) | CMS and X.509 encoding | Pre-1.0; KEMRecipientInfo support to confirm |
| `hmac`, `sha2`, `hkdf` (RustCrypto) | Keyed tags, chain, KDF | Pre-1.0, widely used; `sha2` already used by AegisQ |
| `ssh-key` (RustCrypto) | SSHSIG verification (reused from signing.md) | Pre-1.0; already used by AegisQ |
| `zeroize` | Zeroization | 1.x |
| `secrecy` | Secret wrapper types | Pre-1.0 |
| `aws-sdk-kms` | AWS KMS client | 1.x (official) |
| Google Cloud KMS client | GCP KMS | Crate name and maturity to confirm |
| Azure Key Vault client | Azure | Pre-1.0 when last checked; to confirm |
| `cryptoki` | PKCS#11 for HSM, only inside the out-of-process bridge (section 1.7) | Pre-1.0 |
| `hpke` (rust-hpke) | HPKE for key release | Pre-1.0; review status to confirm |
| `sev` (VirTEE) | SEV-SNP report parsing | Version and maturity to confirm |
| TDX DCAP quote verification crate | TDX quotes | Name and maturity to confirm |
| `rustls` | TLS, RA-TLS integration | 0.23.x, maintained |

No crate in this list is approved for use by this document; each enters through the normal dependency review and the gates above.
