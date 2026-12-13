# Design: custody (aegisq-vault) and the audit ledger

Status: **UNREVIEWED design proposal (P0a)**. Nothing here is built. Date: 2026-12-08. Revised 2026-12-09 to answer findings of the W1 AI-assisted pre-review ([w1-ai-prereview.md](../review/w1-ai-prereview.md)): PR-crypto-design-2 (section 2.7), -3 (section 2.8), -6 (section 1.10) and PR-arch-3 (section 2.2). For the cryptographic items each revision records the concern and a proposed direction for the human cryptographic reviewer of P0a; it decides nothing, and the pre-review approves nothing. This document changes no code, schema or existing document. It is written for the owner and for the independent human reviewers of the P0a threat-model and architecture review, and of the later P0b implementation and crypto audit. Every cryptographic construction or composition below is marked **G-CRYPTO (proposal, not approved)**; every security-sensitive parsing or enforcement path is marked **G-SEC**. Both gates are defined in [REVIEW_GATES.md](../REVIEW_GATES.md). No item may become code before its gate is passed and recorded.

Revised 2026-12-13 (workstream P0A-R-ledger): part 2 answers findings LD-01 to LD-07 of the P0a design review input ([p0a-owner-design-review-2026-12-13.md](../review/p0a-owner-design-review-2026-12-13.md)); the revision note at the start of part 2 lists what changed. Part 1 was unchanged by that workstream. Every change is a proposal awaiting human review, and the review input approves nothing.

Revised 2026-12-13 (workstream P0A-R-vault): part 1 answers findings VK-01 to VK-07 of the same review input; the revision note at the start of part 1 lists what changed. Every change is a proposal awaiting human review; nothing here is approved.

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
| Key freshness | a key is fresh with high probability | section 8.1 | A KMS-generated data key per unit |

NIST announced on 2024-03-06 that it will revise SP 800-38D; a revision may change these values, and the reviewer checks its status.

Cost: one KMS call per credential-version write and per object or part, and unwraps cached under 1.6.1. The design accepts these KMS calls in exchange for having no nonce state. Candidate implementations are a reviewed envelope-encryption library (for example the AWS Encryption SDK, whose Rust status is to confirm) or the CMS profile of section 1.8; the choice is C1.

#### 1.3.2 Authoritative version state and encryption context (VK-02)

An AWS KMS encryption context (and the additional authenticated data of other KMS services) binds a ciphertext to the values given when it was made: decryption fails unless the same values are given again. It does not record which version is current, so a restored older wrapped credential still decrypts with its own, correct context. The current version comes from an authority outside both the context and the store:

| Storage option | Authority on the current version | Check before use |
|---|---|---|
| A. Federation | None needed: tokens are short-lived and minted per use | Token expiry |
| B. External secret manager | The secret manager's version record (AWS Secrets Manager: `VersionId` and the `AWSCURRENT` staging label; other managers to confirm) | The vault fetches by reference at the current version; a cached version that is no longer current is dropped at the next revalidation (1.6.1) |
| C. Built-in store | A separately protected, rollback-resistant version record: per credential reference, the current and previous version numbers and the digest of each store record, in a store with conditional (compare-and-set) writes that the vault's read path cannot rewrite; its integrity rests on that store's access control or on a signature by a separate identity (G-CRYPTO C1, G-SEC S10) | The vault refuses a store record whose version is not current or previous, or whose digest differs |

Rules:

- A superseded version is rejected even though it decrypts. The previous version stays usable only during the rotation overlap of section 1.6, as an explicit `previous` entry of the version record, never because it is found in the store.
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
2. Emergency revocation of a credential or a version by an operator.
3. The kill switch on the destination, the tenant or the credential.
4. A relevant policy change: a new policy version that changes the destination, the credential selected for a principal scope, or the scope's rights.
5. A failed version check or an unreadable version record.
6. Expiry: the maximum cache lifetime (owner decision 3; proposed default from the review input: short and bounded, for example 5 minutes) or the credential's own expiry, whichever comes first.

**In-flight semantics.**

- The entry is checked at the moment of injection, not when the request arrives: a request that has not had its credential injected when an invalidation lands fetches again or is denied.
- A request whose credential was injected and whose first application byte was sent is not recalled, because the bytes have left. It is allowed to finish, except under the kill switch, which also terminates open upstream streams (the kill switch of data-policy.md; a stream ends as privacy-architecture.md section 9 describes). Its intent and outcome records name the credential version used (section 2.2.1).
- A retry after an invalidation fetches again; it never reuses the header injected into the earlier attempt.

**Propagation bound.** Invalidations reach every replica through a push channel with a pull fallback. A replica that has not confirmed the current invalidation generation within `T_inv` (proposed default 30 seconds, to measure) stops using its cache and fetches from the authority for each request until it catches up; a replica that cannot reach the authority denies. The design does not promise immediate global revocation: between an invalidation and its confirmation by every replica, up to `T_inv` plus the duration of requests already transmitting, a revoked credential can still be used. Revocation at the provider (section 1.6) is the only control that stops a leaked key used outside the gateway.

**Credential cache state machine** (per entry, per replica):

| State | Entered when | Injection | Leaves to |
|---|---|---|---|
| `absent` | Start; eviction; zeroization after invalidation | No; fetch first | `valid` after a fetch with a passing version check; the request is denied if the authority or the KMS is unavailable |
| `valid` | Fetch with a passing version check | Yes, while the replica's generation is confirmed | `invalidated` on triggers 1 to 6; `stale` if the generation is not confirmed within `T_inv` |
| `stale` | The replica cannot confirm the current generation within `T_inv` | No; each request fetches from the authority | `valid` after confirmation; `absent` on eviction |
| `invalidated` | A trigger matched | No | `absent` once zeroized; requests already transmitting finish, or are terminated under the kill switch |

```
 absent ──fetch + version check──► valid ──trigger 1-6──► invalidated ──zeroize──► absent
   ▲                                 │ ▲
   │                    T_inv missed │ │ generation confirmed
   └───────────evict──────────────── stale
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
- **Context binding.** Every wrap carries a context of opaque identifiers (tenant, purpose, object or credential reference, version) where the KMS supports one, under the content rule of section 1.3.2. The context binds a ciphertext; it is not a version authority (VK-02). **G-CRYPTO (proposal, not approved):** the context layout per KMS.
- **Post-quantum note.** A cloud KMS wraps DEKs with its own symmetric keys (AES-256 in the KMS, as documented by each vendor; to confirm per vendor). Symmetric wrapping with 256-bit keys is not the part threatened by a quantum computer. The quantum exposure is in transport (TLS to the KMS endpoint) and in any asymmetric wrapping. This is why the PQ envelope in section 1.8 adds a KEM recipient for data that leaves the KMS trust domain.
- **Availability.** KMS calls are on the hot path only for cache misses. A KMS outage is a fail-closed condition for operations that need an unwrap, by design (proposed default from the review input: fail closed where an authorized unwrap is unavailable). The owner decides the DEK and credential cache lifetimes (Decision 3, section 1.6.1).

### 1.8 Envelope encryption for datasets, model artefacts and backups

Target objects: training datasets, evaluation sets, model weights and adapters, vector-database snapshots, gateway configuration backups, and recoverable ledger fields.

Format: **CMS AuthEnvelopedData** (RFC 5083), with a KMS recipient in the default profile E4 and, in the experimental export profile E1 only, a **KEMRecipientInfo** recipient as named in [ROADMAP.md](../ROADMAP.md) (section 1.8.2, VK-05). KEMRecipientInfo is specified in RFC 9629 (section 3) and is carried as an `OtherRecipientInfo`. The use of ML-KEM in CMS is specified in RFC 9936 ("Use of ML-KEM in the Cryptographic Message Syntax (CMS)", March 2026). The KDF and key-wrap algorithms for each ML-KEM parameter set are taken exactly as RFC 9936 specifies them, not paraphrased here: RFC 9936 section 2.1 requires implementations to support HKDF with SHA-256 and, for ML-KEM-768 and ML-KEM-1024, AES-Wrap-256. AES-GCM content encryption in CMS is defined for AuthEnvelopedData (RFC 5083 section 2; RFC 5084 section 3.2, verified). EnvelopedData without separate authentication is **forbidden**: unauthenticated modes give no integrity for model weights or datasets. Content authentication is still not authentication of the publisher, the version or the recipient configuration; the authenticated manifest of section 1.8.1 supplies those (VK-04).

Reasons to use CMS rather than a new format: it is an existing, reviewed IETF format and it supports several recipients per object. The interoperability claim is limited: other tools (OpenSSL 3.5 CMS support for KEMRecipientInfo, to confirm) can open an object only through its standard ML-KEM KEMRecipientInfo recipient, which only E1 objects have. The KMS recipient is not standard (see below), so E4 objects, the default, open only with KMS-aware tooling.

Structure (proposal):

```
ContentInfo
  AuthEnvelopedData                              -- RFC 5083
    recipientInfos:
      [1] KMS recipient                          -- E4 (default): the only recipient; AegisQ-specific profile
      [2] KEMRecipientInfo (ML-KEM-768 or -1024) -- E1 (experimental export profile) only; RFC 9629, RFC 9936
      (no recovery recipient: E2 is deferred, section 1.8.2)
    authEncryptedContentInfo: AES-256-GCM over one object or split part of bounded size, under a fresh data key (1.3.1)
    authAttrs: object id, object version, part index, manifest id   -- binding to the manifest (1.8.1)
```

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
| `object_id`, `object_version` | The model, adapter, dataset or backup and its version |
| `parts` | The part count and, per part, a digest of the part's authenticated portion: the DER encoding of its `authEncryptedContentInfo`, `authAttrs` and `mac` fields, not of its `recipientInfos`, so that an authorized rewrap does not change it (the exact digest input is part of C14) |
| `encryption_profile` | `E4` or `E1`, from a closed list, with its profile version |
| `recipient_policy` | The authorised recipients (KMS key ids and, for E1, recipient certificate identifiers), the policy id and the policy version |
| `publisher` | The publishing identity and its signing-key id and version |
| `created`, `not_after` | Times |

No plaintext digest of the content appears anywhere: RFC 5083 section 3 warns that a digest of the plaintext lets anyone confirm candidate contents.

Rules:

1. **Publisher signature.** The manifest is signed by the publisher identity through the customer's KMS or HSM, in an established signature format (SSHSIG with its own namespace, DSSE, or CMS SignedData; the same choice as decision 8 for the ledger). The publisher identity is not the identity allowed to rewrap. **G-CRYPTO**, C14.
2. **What a consumer checks before opening an object.** The manifest signature verifies against an allowed publisher; `manifest_version` is the current version for the object, read from a rollback-resistant record as in section 1.3.2; the object's authenticated attributes name the same object id, version, part index and manifest id; the part's digest matches its entry and every part is present; the object's profile matches; and every recipient in the object's `recipientInfos` is in the manifest's recipient policy. Any failure refuses the object; there is no partial open.
3. **Recipient policy changes are authorised separately.** A recipient-policy administrator, who is neither the publisher nor the rewrap service, authorises a new recipient policy version; the change is a ledger event; the publisher identity then signs a new manifest version that carries it. Mutable storage metadata (tags, labels, object-store attributes) is never trusted for any decision.
4. **Authorized rewrapping.** The rewrap service, a separate identity, may replace an object's `recipientInfos` only to match the current signed recipient policy. It cannot change the content, the authenticated attributes or the `mac`, because the part digest covers them. Each rewrap is a ledger event naming the object, the policy version and the recipients added and removed. A rewrap that adds a recipient outside the policy makes the object fail rule 2. Removing a recipient does not revoke anyone who already holds the key, nor backups made earlier (section 1.9); erasure is section 1.10.

#### 1.8.2 Envelope profiles (VK-05)

Every profile is **G-CRYPTO (proposal, not approved)**. The status column is the proposed default from the review input; the owner decides (decision 4).

| ID | Profile | Description | Status (proposal) |
|---|---|---|---|
| E4 | KMS-wrapped data key | One KMS recipient; AES-256-GCM content under a fresh data key per object or part (1.3.1) | **Default** for the first vault release. Adequate where no asymmetric step exists: a cloud KMS wraps with its own symmetric keys (section 1.7), so no post-quantum recipient is needed while the object stays in the customer's KMS domain |
| E1 | ML-KEM recipient | One KEMRecipientInfo with ML-KEM-768 or ML-KEM-1024, with the KDF and key wrap RFC 9936 section 2.1 specifies, beside or instead of the KMS recipient | **Experimental** export profile, for objects that must leave the KMS domain: behind an experimental setting, never the default, objects labelled with the profile in the manifest. The private key of the recipient is an erasure path (section 1.10.1) |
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
| Subject | Not offered in the first vault release; per-subject keys (section 2.8; pseudonymization-dlp.md 10.4) are a later G-CRYPTO decision | n/a | n/a | None |

The vault keeps a **recovery-path inventory** per key: where wrapped copies are (store, each backup with its retention end, snapshots, KMS replicas, exported copies) and which recipients each object has. Erasure reports list the remaining paths; a backup whose retention ends after the deletion leaves the erasure incomplete until that date. **G-SEC (S14):** the inventory and the erasure report.

#### 1.10.2 Erasure lifecycle states (VK-03)

Each erasure request moves through five states, recorded as ledger events:

| State | Meaning | Reversible | What may be claimed |
|---|---|---|---|
| `active` | The key is usable | n/a | Nothing |
| `disabled (reversible)` | The KMS key is disabled (AWS `DisableKey`), or the vault refuses its use; the key material still exists | Yes | "Use suspended", never "erased" |
| `pending deletion` | Deletion is scheduled in the KMS waiting period (AWS KMS: 7 to 30 days, key state `PendingDeletion`; a multi-Region primary with replicas stays `PendingReplicaDeletion` until every replica is deleted) | Yes, by cancelling the deletion | "Deletion scheduled" |
| `destruction confirmed by KMS` | The KMS reports the key deleted; how each vendor reports it is to confirm | No | "The KMS reports the key destroyed", resting on the vendor's controls (threat row P69) |
| `erasure incomplete` | The key is scheduled or destroyed, but the recovery-path inventory for the granularity is not empty: a replica, an HSM backup, an E1 or E2 recipient whose private key exists, an exported copy, an unexpired cache or a backup still holding a wrapped copy under a live key | n/a | "Erasure incomplete", with the list of remaining paths |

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
```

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
2. It places a digest of an unambiguous encoding in the 64-byte report data field: `SHA-512(encode(version, domain_separator, kem_algorithm_id, ephemeral_public_key, vault_nonce, tenant_id, job_id, requested_key_id))`, where `encode` length-prefixes every field with a fixed-width length. SHA-512 fills exactly 64 bytes, so no part of the field is left unspecified.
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

HPKE Base mode does not authenticate the sender: anyone who sees the attested public key can send the enclave a key of their choosing, and if that key later protects outputs or a session channel, the attacker can read them. So, in C9: the release MUST use HPKE Auth mode or carry a vault signature over the release message; the HPKE `info` and `aad` MUST bind the nonce, job id, key id and evidence digest; and the enclave MUST reject unauthenticated release messages. If a remote verifier service is used (for example Intel Trust Authority or NVIDIA NRAS, names to confirm), its result token MUST carry the vault's nonce, and the service is a trust anchor listed in the threat model.

Recommendation for review: **HPKE for key release** (dataset and model keys are released once per job), **RA-TLS later for per-request confidential inference**, both after review.

**Independently authenticated workload authorization (VK-07).** A tenant or job identifier in an attested field shows only what the launcher wrote there: whoever launches the instance chooses `MRCONFIGID`, `MROWNER` or `HOST_DATA`, so an attacker able to launch the approved image can write the victim's tenant and job identifiers. The vault therefore needs a binding that does not come from the evidence itself (proposal, **G-CRYPTO** C8, **G-SEC** S6):

1. **Job approval record.** Before launch, the customer's own control plane creates a job approval record: tenant, job id, the approved image's reference values, the requested key ids, the expected launch-configuration digest, the account and platform identity the instance must run under, a validity window and a single-use job nonce. The control plane is an identity the vault authenticates independently; it is neither the launcher of the instance nor the inference provider. The record is signed by that identity in an established format, and the vault stores it.
2. **Provisioned workload identity.** A release request is accepted only over a channel authenticated as the provisioned workload: the platform's identity for that instance (an instance identity document or workload identity token issued to it; names to confirm per platform) must name the account and instance the job record allows. This binds the attested environment to the provisioning the customer authorised, not merely to an approved image.
3. **Binding the ephemeral key.** The report-data digest of step 2 above also covers the job approval record's digest and job nonce. The vault checks that the evidence, the workload identity and the job approval record name the same job, and that the requested key id is listed in the record.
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

1. **Vault substitution (VK-01, VK-02; section 6 "Vault substitution").** A ciphertext or wrapped data key moved to another tenant's, credential's, version's, object's or purpose's record fails to decrypt. Negative control: a store whose associated data omits the version decrypts a record moved between versions.
2. **Credential rollback (VK-02; "Credential rollback").** Restoring an earlier store record, which decrypts, is refused before use because the version record names a newer version; an unreadable version record denies. Negative control: a vault that trusts the store's own version field or the encryption context uses the restored credential.
3. **Nonce lifecycle (VK-01; "Nonce lifecycle").** Under restarts, retries and many concurrent writers of one credential, no data key is used for more than one encryption: an instrumented KMS and envelope library count encryptions per data key. Negative control: a build with a shared per-tenant key and random IVs is flagged by the counter.
4. **Encryption context content (VK-02; "Secret leakage").** A capture of every KMS request of the test suite (the CloudTrail equivalent of a local KMS emulator) contains no canary marker, principal name, e-mail address or prompt-derived value, nor any 8-character substring of a canary. Negative control: a context carrying a destination display name that holds a canary fails.
5. **Erasure accounting (VK-03; "Erasure").** For each granularity of 1.10.1, a test deployment with a backup, a snapshot, a KMS replica and an E1 recipient reports `erasure incomplete` and lists each remaining path until it is destroyed or expires, and reports erased only after; `disabled (reversible)` and `pending deletion` are never reported as erased. Negative control: a reporter that inspects only the live store reports erased too early.
6. **Manifest and recipient policy (VK-04).** An object with a valid envelope is refused when its manifest is missing or signed by a key outside the allowed publishers, when the manifest is an earlier version, when a part belongs to another object version, when a part is missing, or when a recipient is outside the recipient policy; an authorized rewrap to the current policy is accepted and leaves every part digest unchanged. Negative control: a consumer that checks only the AuthEnvelopedData authentication opens the substituted object.
7. **Profiles (VK-05).** The default configuration produces only E4 objects; producing E1 needs the experimental setting and labels the manifest; an E2 or E3 configuration is refused.
8. **Cache identity and invalidation (VK-06; "Concurrent sessions").** After rotation, revocation, the kill switch or a relevant policy change, no injection uses the old entry once the replica has confirmed the generation; a replica cut off from the invalidation channel stops using its cache within `T_inv`; a request for tenant B never receives tenant A's entry for the same destination; a request already transmitting finishes and its records name the old version. Negative control: a cache keyed by destination alone serves the cross-tenant entry.
9. **Workload authorization (VK-07; P2 only).** Evidence of the approved image launched in another account, with the victim's tenant and job identifiers in its launch fields, is refused because no job approval record and workload identity match; a replayed release message is refused. Negative control: a vault that checks only the measurement and the launch fields releases the key.
10. **Recovery (section 6 "Recovery").** An interrupted credential write leaves the version record naming either the old or the new version, never a record that does not exist; an interrupted rewrap leaves the object openable under the old or the new recipient set, both inside the policy.
11. **No secret canary.** The canary rule of PLAN_2.0 "Development workflow" runs over every vault output, error, log line, ledger event and KMS context.

---

## Part 2: Audit ledger

Revised 2026-12-13 (workstream P0A-R-ledger) for findings LD-01 to LD-07 of the P0a design review input ([p0a-owner-design-review-2026-12-13.md](../review/p0a-owner-design-review-2026-12-13.md)). New: assurance profiles (2.1.1), the two-phase intent and outcome lifecycle with its state machine (2.2.1, 2.2.2), RFC 8785 canonical encoding with exact integer rules (2.4.1), the golden-vector specification (2.4.2), the independent signer with its invariants and the checkpoint acceptance state machine (2.5.2, 2.5.3), signature agility and archival migration (2.5.4), verifier result classes and trust roots (2.7.1, 2.7.2), the offline and authorized online split (2.7.3), retention roots (2.8) and acceptance tests (2.11). Corrected: the ratchet direction (2.3), the trust root after prefix deletion (2.8) and `content_tag`, which is disabled in the first profile (2.2). Each change is a proposal awaiting human review; the evidence, acceptance test and open assumptions of each finding are in [P0A_REMEDIATION_MATRIX.md](../review/P0A_REMEDIATION_MATRIX.md), section LD. Every construction stays **G-CRYPTO (proposal, not approved)**; nothing here is approved.

### 2.1 Purpose and what it is not

The ledger records every enforcement decision of the gateway (and custody events of the vault) so that an auditor can later answer: which identity sent which class of data to which destination, under which policy version, with which transform, and what was the outcome. It does this with **zero prompt or response plaintext** and no secret values.

The ledger is evidence. It is not proof that the gateway behaved correctly. Section 2.9 is exact about this.

#### 2.1.1 Assurance profiles (LD-01)

A deployment declares one of two profiles, and the profile is recorded in every genesis record and checkpoint, so a verifier knows what it may claim:

| Profile | Who requests checkpoint signatures | What it may be described as | What it must not be described as |
|---|---|---|---|
| `basic` | The ledger writer identity of the gateway, directly through the customer's KMS (section 2.5), or no signatures at all in the W1 MVP | Tamper-evident against parties who can neither write records nor request signatures | Independently verifiable evidence; evidence against a compromised gateway |
| `strong` | Only the independent signer service of section 2.5.2; the gateway's identity holds no permission to use the checkpoint signing key | Evidence of history consistency that a compromised gateway alone cannot fork, rewrite or roll back after the signer accepted a checkpoint, provided the signer and the anchor store are not also compromised | Evidence that the records are true, complete, or that the gateway logged every request (section 2.9) |

The strong assurance profile is the only profile any document, report or user interface may call "independently verifiable". A deployment without the independent signer is `basic` whatever its configuration says otherwise, and `ledger verify` reports the profile it could establish (section 2.7.1), not the profile a record claims.

### 2.2 Decision record

One record per decision (request, response, tool call, rehydration, unwrap, policy change, shred). Proposed fields:

| Field | Content | Plaintext? | Notes |
|---|---|---|---|
| `seq` | Monotonic sequence number per ledger stream | Yes | Gaps detectable. A canonical decimal string (section 2.4.1) |
| `ts` | Gateway time (UTC) | Yes | Not a trusted time; see anchoring |
| `epoch` | Tag-key epoch id | Yes | Which key the keyed tags use |
| `decision_id` | Random id | Yes | Correlates with operator logs, and the intent record with its outcome (2.2.1) |
| `phase` | `intent`, `outcome` or `event` | Yes | Section 2.2.1 (LD-02) |
| `intent_hash` | Record hash of the intent this outcome closes | Yes | Outcome records only |
| `result` | For an outcome: `completed`, `halted`, `upstream-error`, `not-sent`, `cancelled`, `unresolved` | Yes | Section 2.2.1 |
| `principal` | Workload or user identity (SPIFFE id, OIDC subject) | Configurable: plaintext, or keyed tag | Identity is often personal data; per-tenant choice. A deterministic tag over an enumerable principal space does not survive subject erasure (section 2.8) |
| `tenant`, `project` | Scope ids | Yes | Needed for inheritance and erasure |
| `destination_id` | Configured destination id | Yes (low sensitivity) or keyed tag | It is the operator's own config id, not a URL with parameters |
| `policy_hash` | SHA-256 of the resolved, canonical policy bundle | Yes | Lets a verifier check which policy text was in force |
| `mode` | `observe`, `warn`, `transform`, `fail-closed` (data-policy.md section 7) | Yes | |
| `outcome` | allow, warn, transform, reroute, deny, error | Yes | The decision; `result` is what happened after it |
| `rule_ids` | Ids of rules that matched | Yes | Rule ids, never matched content |
| `class_tag` | Keyed tag of the data class(es), or the class in plaintext | Per owner decision | See 2.3 and the class-hiding rule below: the class has four values, so a plain hash hides nothing |
| `detector_summary` | Detector ids and counts | Counts only | Never spans, never matched text |
| `transform_manifest` | List of `{transform, field_path, count}` | Paths and counts only | No surrogates, no originals |
| `content_tag` | Not in the first profile | Not applicable | `content_tag` is disabled in the first profile (LD-06): the field does not exist in record schema version 1, a writer cannot emit it and `ledger verify` rejects a version 1 record that carries it. Section 2.2.3 records why and what a later profile would need |
| `taint` | Session taint level | Per the class-hiding rule | Reveals the class |
| `credential_ref` | Secret reference and version used | Yes | Never the value |
| `tls_posture` | Negotiated version, group and handshake kind of the connection used, or its failure class | Yes | Outcome records; privacy-architecture.md section 11.9 |
| `prev_hash` | Hash of the previous record | Yes | Chain, section 2.4 |
| `recoverable` | Optional encrypted block for fields a tenant wants to recover later | Ciphertext | Encrypted under a per-tenant key (2.8) |

Rules:

- **MUST NOT** appear in any field: prompt text, response text, tool arguments or results, surrogate tokens, pseudonymization table entries, secret values, full URLs with query strings, client IP addresses unless the tenant opts in.
- **MUST NOT** appear in any field either: a byte, character or token count, or any other length, of a prompt, a response, a tool argument or result, or a detected value. A request that holds one value would record that value's length, and the PLAN "Never" list forbids recording any part, length or hash of a detected credential (PR-arch-3; threat row P64). `detector_summary` counts detections, never their sizes. Coarse size buckets for spend reconciliation are allowed only if the owner approves them (privacy-architecture.md section 15, decision 12).
- **Class hiding is all or nothing (threat rows P61, G22).** Hiding the class in `class_tag` protects nothing if other plaintext fields reveal it: `taint`, `rule_ids` (for example `restricted-stays-internal`), `outcome = reroute`, `transform_manifest` paths, `detector_summary` names and counts, and `credential_ref`. The owner chooses per deployment, and the choice is recorded (Decision 6): (a) the class is not secret from ledger readers; `class_tag` is dropped and the class is written in plaintext; or (b) the class is secret; then every class-revealing field above is tagged or moved into the encrypted `recoverable` block. The W1 MVP uses (a) and limits who can read the ledger.
- A record is serialised with RFC 8785 under the schema restrictions of section 2.4.1 before it is hashed (LD-04). **G-CRYPTO (proposal, not approved):** the hash input built from that encoding (section 2.4).
- Writing the record is on the decision path, in two phases for anything that leaves the gateway (section 2.2.1). In both enforcing modes (`transform` and `fail-closed`), a request whose intent record cannot be made durable is denied before any byte of it is transmitted (privacy-architecture.md sections 4.1 and 9). In `observe` and `warn` scopes, the owner decides (Decision 7); the proposed default is in section 2.2.2.

#### 2.2.1 Two-phase intent and outcome lifecycle (LD-02)

Before this revision, privacy-architecture.md 4.1 wrote the audit record after transmission and response inspection, while this section denied an enforcing request whose record could not be written. Both cannot hold: a record written after the response cannot be the condition for sending the request. The lifecycle below replaces both.

An **egress action** is anything that sends request-derived data or a brokered credential to a party outside the gateway: an LLM request, a tool call to an MCP server, a reroute, and (if it is ever enabled) a KMS MAC computed over request-derived input. Each egress action has two records with the same `decision_id`:

1. **Evaluate and resolve.** Authentication, parsing, classification, the policy decision, transforms and destination resolution complete (privacy-architecture.md 4.1 steps 1 to 6). Nothing has been sent.
2. **Record the intent.** The writer appends an `intent` record: the decision fields of 2.2 (principal, scope, destination, policy hash, mode, outcome, rule ids, class or its tag, detector summary, transform manifest, credential reference) and no field that depends on the response.
3. **Durable acknowledgement.** The intent is durable when the stream's write-ahead store reports it committed: written and flushed (`fsync` or the storage service's commit acknowledgement) on storage that survives a restart of the replica. A record in an in-memory buffer, a page cache or a log pipeline that has not acknowledged is not durable.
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

**Crash and restart.** A writer that restarts scans its stream for intents without an outcome and appends `unresolved` outcomes for each (reason `writer-restart`) before it accepts new intents on that stream. An intent open longer than a maximum age (proposed starting value: the destination's request timeout plus 60 seconds) is closed as `unresolved` (reason `timeout`) by the writer. A crash between transmission and completion therefore always yields an explicit unresolved outcome, never a silent gap, and the verifier counts unresolved outcomes (section 2.7). An outcome record that cannot be written leaves the intent open; the stream stops accepting new intents (the spool is unwritable, so the next intent fails anyway) until the outcome or an `unresolved` closure is durable.

**Intent and outcome state machine**, per egress action:

```
 Evaluated ──egress decision──► IntentPending
 Evaluated ──deny / no egress──► EventRecorded ──► Done
 IntentPending ──append + durable ack──► IntentDurable
 IntentPending ──write error / spool full / timeout──► Refused ──► Done (deny in enforcing modes; 2.2.2 otherwise)
 IntentDurable ──first application byte written──► Transmitting
 IntentDurable ──stopped before any write──► OutcomePending(not-sent)
 Transmitting ──exchange ended──► OutcomePending(completed | halted | upstream-error | cancelled)
 OutcomePending(r) ──append + durable ack──► Closed(r) ──► Done
 OutcomePending(r) ──write error──► Open (stream refuses new intents)
 Open ──writer restart or max age──► OutcomePending(unresolved)
 Transmitting ──crash──► (restart) ──► OutcomePending(unresolved)
```

| State | Bytes to the destination allowed | Leaves on | On failure |
|---|---|---|---|
| `Evaluated` | No | Decision | Internal error: deny in enforcing modes |
| `IntentPending` | No | Durable acknowledgement | Deny in enforcing modes; no byte written |
| `IntentDurable` | Yes, once | First write or stop | Stop before write: `not-sent` |
| `Transmitting` | Yes | Exchange end, crash | Crash: `unresolved` after restart |
| `OutcomePending` | No new request bytes | Durable acknowledgement | Stream refuses new intents until closed |
| `Closed` | No | Terminal | none |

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
- **Independent random epoch keys are preferred (LD-05).** Each `K_{tenant,epoch}` is an independent random key generated by the KMS (or a MAC key held in the KMS, below) and wrapped by the tenant's CMK. It is **never** derived from a long-lived tenant root (for example by HKDF): while such a root exists, a "destroyed" epoch key can be derived again, so per-epoch shredding would do nothing. With independent keys, any epoch can be shredded on its own, in any order, and auditors can be given the keys of exactly the epochs they review.
- **The ratchet alternative, stated in the right direction (LD-05).** Under a forward-secure ratchet `K_{e+1} = KDF(K_e, label)`, each key can be computed from any earlier key, and no key can be computed from a later one (assuming the KDF is one-way). Consequences: deleting `K_e` while keeping `K_{e+1}` leaves epoch `e` and every earlier deleted epoch unrecoverable, so old epochs can be shredded oldest first while newer ones are kept; keeping any earlier key lets its holder derive every later key, so a newer epoch cannot be shredded while an older key is kept anywhere, auditors' copies included; and an auditor given `K_e` can compute all later epochs' keys, which grants more than the epochs under review. Before this revision, section 2.3 and threat row P82 stated the restriction the wrong way round, as if keeping a newer key blocked shredding an older epoch. The ratchet stays an alternative only if the reviewers find a reason to prefer it; this revision recommends independent keys. A recoverable root is not an option under either.
- **Prefer KMS-held MAC keys.** Where the KMS can compute and verify MACs itself (AWS KMS `GenerateMac`/`VerifyMac`, verified in the matrix standards table; other vendors to confirm), the raw key never leaves the KMS, so neither the gateway's cache nor `ledger verify` holds it (section 2.7.3). The message is sent to the KMS, so only low-sensitivity tag inputs (class, destination id, principal) are tagged this way; `content_tag` does not exist in the first profile (2.2.3).
- Holders of `K` (the tenant's auditor) can recompute a tag for a candidate value and check equality. Others learn nothing beyond equality within an epoch.
- **Equality leaks within an epoch**: two records with the same class tag have the same class. This is inherent in a deterministic tag. If unlinkability is needed, use a salted tag `HMAC(K, encode(salt, value))` with a fresh random salt stored only in the encrypted `recoverable` block; then verification needs the tenant's decryption key. The trade-off between auditability and unlinkability is for the owner (Decision 6).
- Destroying `K` for an epoch (crypto-shredding) makes those tags unverifiable and not brute-forceable for everyone, which supports erasure (2.8), provided no copy or derivation path survives.
- The security of the tags rests on HMAC as a PRF and the secrecy of `K`. Reviewers should decide whether that is sufficient for each field.

Candidate crates: `hmac` and `sha2` (RustCrypto, pre-1.0 but widely used; `sha2` already a dependency of AegisQ), or `aws-lc-rs` HMAC (1.x). No KDF crate is needed with independent epoch keys.

### 2.4 Hash chaining

- Each record contains `prev_hash = SHA-256("aegisq-ledger/v1/record" || canonical(previous record))`. The first record of a stream contains `SHA-256("aegisq-ledger/v1/genesis" || canonical(genesis))`, where the genesis record names the stream, tenant, epoch, policy hash, assurance profile (2.1.1) and record schema version. Checkpoint hashes use `"aegisq-ledger/v1/checkpoint"`. The domain tags (fixed-length or length-prefixed) keep record, genesis and checkpoint hashes from being confused with each other. `canonical` is the RFC 8785 encoding of section 2.4.1.
- One stream per gateway replica, to avoid a global lock; a stream id is part of every record. Checkpoints (2.5) cover all streams. A stream is created by a genesis record and ends with a retirement record naming its final `seq` and head; both are accepted only through the signer's stream lifecycle rule (2.5.2, invariant 4).
- Alternatively, a Merkle tree per checkpoint interval allows compact inclusion proofs for single records. The model is the Merkle hashing of RFC 6962 section 2.1 (with `0x00` leaf and `0x01` node prefixes), which deployed Certificate Transparency and Sigstore Rekor use; RFC 9162 is Certificate Transparency 2.0, an Experimental RFC that obsoletes RFC 6962. This is a later option; a linear chain is simpler to review. **G-CRYPTO (proposal, not approved):** chain format, domain separation between leaf and node hashes if a tree is used.

What a chain gives: after a record has been included in an anchored checkpoint, changing, deleting or reordering it is detectable. Before anchoring, whoever controls the gateway can rewrite the tail.

#### 2.4.1 Canonical encoding: RFC 8785 with schema restrictions (LD-04)

Sorted-key JSON is not a canonical encoding: it leaves number formatting, string escaping, Unicode handling and duplicate keys to each implementation, so a Rust writer and a Python or JavaScript verifier can hash different bytes for the same record. Every hashed or signed object (record, genesis, checkpoint, retention evidence, signer state export) is encoded with the JSON Canonicalization Scheme, RFC 8785, under these restrictions, which a writer enforces before encoding and a verifier enforces after parsing:

1. **I-JSON input (RFC 8785 section 3.1; RFC 7493).** No duplicate property names; strings are valid Unicode. A parser that sees a duplicate name or a lone surrogate rejects the object; it never keeps the first or last value. RFC 8785 section 3.2.2.2 requires a lone surrogate to terminate the encoder with an error.
2. **No JSON numbers in hashed objects.** RFC 8785 section 3.2.2.3 serialises numbers as ECMAScript does, as IEEE 754 doubles, and I-JSON (RFC 7493 section 2.2) only promises exact integers in [-(2^53)+1, (2^53)-1]. `seq`, counts, checkpoint numbers, epochs and key versions can exceed that range in principle, and a value that a Rust `u64` holds exactly would be rounded by a JavaScript or Python float parser. So every integer is a JSON string holding its canonical decimal form, as RFC 8785 Appendix D recommends: the pattern `0|[1-9][0-9]*`, no sign, no leading zero, no exponent, at most 20 digits, value at most 2^64-1 (18446744073709551615). A verifier rejects `"01"`, `"+1"`, `"1e3"`, `" 1"`, an empty string and any value above 2^64-1, and rejects an integer field that holds a JSON number. A signed integer field, if one is ever needed, uses `-?(0|[1-9][0-9]*)` with no `-0`, within the i64 range.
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
| `kind` | `record`, `genesis`, `checkpoint`, `retention`, `signature`, `negative` |
| `input` | The object as a JSON value, or `input_text` (a string) for inputs that a JSON value cannot express, such as duplicate names, lone surrogates and non-canonical integer strings |
| `canonical_hex` | The RFC 8785 output bytes in lowercase hexadecimal (absent for negative vectors) |
| `domain_tag` | The domain tag of section 2.4 used for the hash |
| `sha256_hex` | SHA-256 over the hash input of section 2.4 |
| `chain` | For chain vectors: the ordered list of vector ids and the expected `prev_hash` of each |
| `signature` | For signature vectors: the signed bytes' vector id, `sig_alg`, the public key (OpenSSH or SPKI form), the signature blob, the allowed-signers line, the namespace, and `expect` (`valid` or the failure class) |
| `expect` | For negative vectors: the failure class a verifier must report (`duplicate-name`, `lone-surrogate`, `number-in-hashed-object`, `non-canonical-integer`, `integer-out-of-range`, `unknown-field`, `null-value`, `bad-timestamp`, `bound-exceeded`) |
| `produced_by` | The implementations and versions that produced and cross-checked the vector |

Coverage, at least: a minimal and a maximal record of each phase (`intent`, `outcome` of every `result`, `event`); a genesis record for each profile; a checkpoint with one stream and one with several, a stream retirement and an open-intent count; a retention evidence object; integer edge values `"0"`, `"9007199254740991"`, `"9007199254740992"` (beyond the I-JSON exact range, which a float parser would round) and `"18446744073709551615"`; a property-order case with names that differ in their last character and by length; a chain of five records with a broken link variant; signature vectors for every `sig_alg` the profile allows, including a valid signature, a signature under the wrong namespace, a signature by a key outside its validity window and a signature over a checkpoint that differs in one byte; and every negative class above.

Consumers: the Rust writer and verifier, a Python checker and a JavaScript checker each run the full set in CI of the repository that holds them, and each must reproduce every `canonical_hex` and `sha256_hex` and every `expect`. The signature vectors use a test-only key generated by the maintained signing tool for the vector set; the vector files hold public keys and signatures only, no private key is committed, and no production key ever signs a vector (review input section 6). Negative control: a deliberately non-conforming encoder (sorted keys with JSON numbers) must fail the integer vectors; the test suite checks that it does.

### 2.5 Signed checkpoints, the independent signer and signature agility

Every N records or T seconds (for example 10,000 records or 5 minutes), a checkpoint is produced and signed.

#### 2.5.1 Checkpoint body

```
{ schema_version, ledger_id, tenant, profile, checkpoint_number,
  prev_checkpoint_hash,
  streams: [ { stream_id, first_seq, last_seq, head_hash, record_count,
               open_intents, state: active | retired } ],
  stream_set_hash, record_count, policy_hash set in force, epoch,
  wall_time, sig_alg, signing_key_id, signing_key_version,
  hash_alg, timestamp_evidence_ref }
```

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

1. **Trusted state.** The signer holds the last accepted checkpoint: number, hash, the stream set with each stream's `last_seq`, `head_hash`, `record_count`, `open_intents` and state. Nothing else is a source of truth for it.
2. **Monotonic number.** `checkpoint_number` equals the last accepted number plus one.
3. **Extension.** `prev_checkpoint_hash` equals the hash of the last accepted checkpoint. For each active stream, the signer recomputes the chain from the last accepted `head_hash` over the interval's records and accepts only if it reaches the new `head_hash` with `seq` contiguous from `last_seq + 1` to the new `last_seq`.
4. **Stream lifecycle.** A new stream id is accepted only with a genesis record that names this ledger and profile and is authorised by a stream-creation entry from an operator identity listed in the signer's own configuration. A stream leaves the set only through a retirement record naming its final `seq` and head; a stream that is missing from a checkpoint without retirement is a rejection. A retired stream id is never reused.
5. **Counts and heads consistent.** `record_count` equals the previous count plus the sum of per-stream deltas; `open_intents` per stream equals the intents in the stream without an outcome; `stream_set_hash` matches the stream list.
6. **Atomic acceptance.** Recording the new checkpoint as accepted and releasing its signature happen as one atomic transaction on the signer's storage: after a crash either the state names the new checkpoint and the signature exists, or neither does. The signer records the hash of every checkpoint it signs before it returns the signature.
7. **Conflicting histories rejected.** A request for a checkpoint number that is already accepted, with a different body, is a conflict: the signer refuses, raises an alarm and stops signing for that ledger until an operator listed in its configuration resolves it (2.5.3). It never signs two different checkpoints with the same number.
8. **Independent anchoring and monitoring.** The signer publishes each accepted checkpoint hash to the anchor store (2.6) itself, and monitors the anchor store for checkpoint hashes it did not sign; any such hash is an alarm.
9. **Rate and age limits.** A maximum checkpoint rate, and a maximum interval age after which the signer alarms on a stream that stops producing checkpoints.

What the signer gives: consistency of the history it accepted (no fork, rewrite, rollback or silent stream removal after acceptance, unless the signer and the anchor store are also compromised). What it does not give: truth of the records, completeness of what the gateway chose to record, or protection of records written but not yet covered by an accepted checkpoint.

#### 2.5.3 Checkpoint acceptance state machine

```
 Received ──bounds and schema ok──► Parsed
 Received ──malformed / bound exceeded──► Rejected
 Parsed ──invariants 2 to 5 hold──► Checked
 Parsed ──any invariant fails──► Rejected
 Parsed ──same number, different body (invariant 7)──► Conflict
 Checked ──atomic commit + KMS Sign──► Signed
 Checked ──KMS or storage failure──► Rejected (state unchanged)
 Signed ──anchor write confirmed──► Anchored
 Signed ──anchor write fails or times out──► AnchorPending ──retry ok──► Anchored
 AnchorPending ──max age──► Alarm (signature stands; not withdrawn)
 Conflict ──operator resolution recorded──► Received (signing resumes)
```

| State | Signer state changed | Signature released | Leaves on | On failure |
|---|---|---|---|---|
| `Received` | No | No | Parse | `Rejected`, logged with the failure class and no record content |
| `Parsed` | No | No | Invariant checks | `Rejected` or `Conflict` |
| `Checked` | No | No | Commit | `Rejected`; nothing signed |
| `Signed` | Yes (atomic) | Yes | Anchor write | `AnchorPending` |
| `Anchored` | Yes | Yes | Terminal | none |
| `Rejected` | No | No | Terminal for this request | Alert; the writer retries with a corrected checkpoint |
| `Conflict` | No | No | Operator resolution | Signing halted for the ledger |

#### 2.5.4 Signature agility and archival migration (LD-07)

ECDSA P-256 checkpoint signatures are classical, and checkpoints are verified years after they are made. From the first profile:

- **Algorithm and key identifiers in the signed body:** `sig_alg` (one of a closed list per profile, for example `ecdsa-p256-sha256`), `signing_key_id` and `signing_key_version`. A verifier refuses an algorithm not in its policy and a key version outside its validity window.
- **Allowed signers with validity windows.** The allowed-signers file names each key with `valid-after` and `valid-before` (options `ssh-keygen` already supports for allowed signers), so a rotated or retired key cannot sign checkpoints dated after its window.
- **Trusted timestamp evidence.** The strong profile obtains an RFC 3161 time-stamp token (or a transparency-log entry) over each checkpoint hash and stores it; the next checkpoint references it (`timestamp_evidence_ref`). The token shows that the checkpoint existed before a later key compromise or algorithm break, independently of the gateway's clock. The TSA response parser is G-SEC.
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
4. Check that checkpoints cover all records, that each checkpoint links to the previous one, that checkpoint numbers are contiguous and that counts, open intents and the stream set are consistent (the signer's invariants 2 to 5, re-checked offline).
5. Optionally check anchors: inclusion in a provided Rekor bundle or an RFC 3161 token, offline from saved files.
   **Check 5a. Freshness against a trusted head (PR-crypto-design-2; threat row P96; LD-03).** Checks 2 to 5 cannot see records cut off at the end: an insider who deletes the newest intervals with their checkpoints leaves a prefix that verifies. The verifier therefore takes, as a separate input, the latest anchored checkpoint head that the auditor obtained independently from the anchor store, with its anchor evidence (2.7.2), and fails if the ledger does not reach that head. Without that input, freshness is reported as not verified (2.7.1).
6. Keyed tags: offline, tag verification is not performed and is reported so; the authorized online check is separate (2.7.3).
7. With policy files, check that `policy_hash` values match known policy bundles.
8. Produce a summary report (JSON and Markdown) with counts by outcome, result, mode, destination and rule id. This is the "compliance evidence export" input for P2, phrased as evidence that supports an assessment, never as a verdict.

#### 2.7.1 Verifier result classes (LD-03)

A valid signature does not prevent rollback, and a verified prefix does not show completeness. The verifier never collapses its findings into one "valid": the JSON and Markdown summaries list each class with its state, and the exit status follows from them.

| Class | States | Established by |
|---|---|---|
| Chain valid | `chain valid` or `verification failed` | Checks 1, 2 and 4 |
| Signature valid | `signature valid`, `not checked` (no allowed-signers file), or `verification failed` | Check 3 |
| Anchor verified | `anchor verified`, `not checked` (no anchor evidence), or `verification failed` | Check 5 |
| Freshness verified | `freshness verified`, `not verified` (no trusted head, or the head is older than the freshness window), or `verification failed` (the ledger does not reach the head) | Check 5a |
| Completeness | Always `completeness unknown` | Nothing in the ledger can show that every request was recorded (2.9); the class is printed so that no reader infers completeness from the others |
| Tags | `tag verification: not performed` offline; `verified` or `verification failed` for the records and candidates checked online | 2.7.3 |
| Profile established | `strong`, `basic` or `none` | `strong` only if signatures verify against a key listed as the independent signer's and anchor evidence verifies |

`verification failed` in any class is exit 1. Otherwise the exit status depends on the profile the verifier is asked to establish (`--profile`, proposed default `strong`): under `strong`, exit 0 requires `chain valid`, `signature valid`, `anchor verified` and `freshness verified`; a class that is `not checked` or `not verified` is exit 1 with that reason, never a pass. Under `basic`, exit 0 requires `chain valid` and, where signatures exist, `signature valid`; the summary then says "prefix-consistent; freshness not verified" when it was not. Exit 2 stays usage or configuration error.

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

- Hashes in the chain cover the record as written, including keyed tags and ciphertext. Destroying the key that protects `recoverable` blocks and the tag keys does not break the chain: the bytes remain, they become meaningless.
- **Per-tenant keys** are the default; **per-subject keys** for `recoverable` blocks that name a person, if the tenant enables recoverable principal fields.
- Retention per tenant: records older than the retention period can be deleted in whole checkpoint intervals, **oldest first only** (prefix deletion). Deleting a middle interval is refused by the writer and reported as a failure by `ledger verify`, so an insider cannot remove an inconvenient interval under a retention label (threat rows P65, G24).
- **Retention roots (LD-03; PR-crypto-design-3; threat row P97).** After a prefix deletion, the verifier starts from the first retained checkpoint only if it is given **retention evidence**: a retention object, signed by the signer (strong profile) and anchored, that names the ledger, the first retained checkpoint's number and hash, the retention policy hash in force and the time of deletion. The verifier accepts it only if (a) the object and the named checkpoint's hash appear in the anchor store given to the verifier, and (b) the named checkpoint's anchored time is older than the retention period of the policy named by `policy_hash`, measured against the trusted head of check 5a. The retention period comes from that policy, so shortening it is a recorded policy change, not a silent one. The writer and the signer refuse a prefix deletion that would fail (a) or (b). Without retention evidence, the verifier reports the start as unverified and the result as `verification failed` under the strong profile; the first retained checkpoint never becomes a trust root on its own. **G-CRYPTO (proposal, not approved)** as part of C13.
- **Subject erasure and tagged principals.** Per-subject keys on `recoverable` blocks do not erase a `principal` field written as a deterministic tag under the tenant epoch key: the principal space is enumerable, so any holder of that key (auditors, the gateway) can still re-identify the subject. Subject erasure for tagged principals needs one of: salted tags whose salt sits only in the per-subject encrypted block; a per-subject tag key; or destruction of the whole tenant-epoch key. With independent epoch keys (2.3), destroying one epoch's key does not affect other epochs.
- A deletion inside an interval is not possible without breaking the chain. That is intended: erasure inside an interval uses key destruction.
- **G-CRYPTO (proposal, not approved):** the key hierarchy for ledger erasure, and the claim that destroyed tag keys make the tags not brute-forceable.

### 2.9 What the ledger does and does not prove

| The ledger supports evidence that | It does not show that |
|---|---|
| A record, once included in an anchored, signed checkpoint, has not been changed, removed or reordered since, and the ledger reaches the latest anchored head, when the verifier is given that head (check 5a) | The gateway wrote a record for every request (`completeness unknown`, 2.7.1). Traffic that bypassed the gateway, or a gateway that was compromised or misconfigured, leaves no record. Without a trusted latest anchored head, that the newest records were not cut off (PR-crypto-design-2) |
| In the strong profile, the history was accepted by an independent signer that refuses forks, rollbacks and silent stream removal (2.5.2) | The record contents are true. The gateway decides what to write; in the basic profile it can also request signatures, so a compromised gateway can write false records and have false histories signed up to the next independently monitored anchor |
| An egress action had a durable intent before transmission and an outcome after it, or an explicit `unresolved` outcome (2.2.1) | What the destination did with the data, or that an `unresolved` action did or did not reach it |
| A given policy bundle hash was declared in force for a decision | The policy was correct, complete or applied correctly by the evaluator |
| A holder of the tenant tag key can confirm a candidate class or destination for a record | Anyone without the key can learn the class or destination from the tag (they cannot, which is the purpose), provided no other plaintext field reveals it (section 2.2) |
| A deletion of a key was requested and recorded | The KMS or HSM vendor destroyed all copies of the key |
| No two conflicting histories were both anchored in a public log (if A3 is used and monitored) | The ledger is complete before the first anchor, or that the time in `ts` is accurate beyond what anchors and timestamp evidence bound |

The ledger is not a "mathematical proof of compliance" and must never be described that way. It helps an organisation show what its control point decided; it does not show that the organisation met any regulation.

### 2.10 Ledger MVP and deferrals

| Wave | MVP | Deferred |
|---|---|---|
| W1 (P0) | Decision records with zero prompt or response plaintext, fixed fields, no keyed tags (class and destination as plaintext ids where the owner accepts it under the class-hiding rule, otherwise omitted), intent and outcome records with the durable-acknowledgement rule (2.2.1); written to a durable spool and forwarded to the operator's log pipeline; profile `basic` | Keyed tags, chain, signatures, anchoring, independent signer |
| W1 late (after G-CRYPTO review) | RFC 8785 encoding with the 2.4.1 restrictions and the golden vectors; keyed tags with independent epoch keys held in the KMS; hash chain per stream with domain separation; KMS-signed checkpoints with `aegisq-ledger` namespace and agility fields; the independent signer and write-once storage anchoring for the strong profile; offline `ledger verify` behind `experimental-ledger` | Merkle inclusion proofs; transparency-log anchoring; the online tag check (S11) until its own review |
| W2 (P1) | Per-tenant keys and erasure by interval and by key; recoverable blocks; IntelligenceOS/SIEM export interface | Per-subject keys at scale; post-quantum archival checkpoints (2.5.4) |
| W3 | Evidence export for compliance assessments (formats only) | Any statement of conformity |

### 2.11 Acceptance tests (P0A-R-ledger)

Each test names its negative control: a build or input that must fail it. These are tests the later ledger implementation (W1-10 for the records, W1-21 for the chain and `ledger verify`, the signer's own repository for 2.5.2) must pass; none exists yet.

1. **No egress without durable intent (LD-02).** With the intent store made unwritable (full disk, injected write error, acknowledgement withheld), an enforcing request is denied and a network capture on the destination side shows zero application bytes and no credential. Negative control: a build that writes the record after transmission fails.
2. **Crash between transmission and completion (LD-02).** Killing the replica after the first application byte and restarting it yields an `unresolved` outcome for that intent before any new intent on the stream is accepted; the next checkpoint's open-intent count is consistent. Negative control: a writer that skips the restart scan leaves an open intent that check 2 reports.
3. **Signer invariants (LD-01).** The signer refuses: a checkpoint number that skips or repeats; a wrong `prev_checkpoint_hash`; a stream head that does not extend the accepted head; a stream that disappears without retirement; a new stream without an authorised genesis; inconsistent counts; a second body for an accepted number (signing then halts). The gateway's identity is refused by the KMS when it calls `Sign` on the checkpoint key. Negative control: a signer that checks only the signature request's authentication signs at least one of these and fails.
4. **Atomic acceptance (LD-01).** Fault injection between the state commit and the signature release, and between the KMS call and the commit, never leaves a released signature for a checkpoint the state does not name, nor a state naming a checkpoint without its signature after recovery.
5. **Rollback and freshness (LD-03).** An older, correctly signed ledger presented with a newer trusted head yields `verification failed` for freshness and exit 1; the same ledger with no head yields `not verified` and exit 1 under `--profile strong`. A ledger whose prefix was deleted, presented without retention evidence, never treats the first retained checkpoint as a trust root. Negative control: a verifier that trusts the first supplied checkpoint passes the truncated ledger and fails the test.
6. **Result classes (LD-03).** Every summary lists all classes of 2.7.1, `completeness unknown` included, in JSON and Markdown.
7. **Canonical encoding (LD-04).** The Rust, Python and JavaScript consumers reproduce every golden vector of 2.4.2, including `"9007199254740992"` and `"18446744073709551615"`, and reject every negative vector with its failure class. Negative control: the sorted-keys-with-numbers encoder fails the integer vectors.
8. **Independent epoch keys (LD-05).** Destroying the key of epoch `e` leaves the tags of epochs `e-1` and `e+1` verifiable and epoch `e`'s tags unverifiable; no key in the deployment derives another. Negative control: an HKDF-from-root design recovers the destroyed key and fails.
9. **Offline means offline (LD-06).** `ledger verify` runs with networking disabled (no network namespace) and reports `tag verification: not performed`; it reads no key file. The online subcommand contacts only the configured KMS endpoint (checked with a proxy that refuses every other host). A version 1 record carrying `content_tag` is rejected.
10. **Agility (LD-07).** A checkpoint whose `sig_alg` is not in the verifier's policy, or whose key version is outside its validity window, fails check 3; relabelling `sig_alg` on a valid checkpoint fails because the field is signed.
11. **Tampering against trusted evidence (review input section 6).** Flipping one byte in a record, removing a middle interval, reordering records, or presenting a conflicting history for an anchored checkpoint makes `ledger verify` exit 1.
12. **No plaintext canary.** The existing canary rule (PLAN_2.0 "Development workflow") runs over intent, outcome and event records, checkpoints, retention evidence and every verifier output.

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
15. **Manifest publisher and recipient-policy administrator.** Name the identities that publish manifests and authorise recipient policies (section 1.8.1, VK-04), and confirm they are separate from the rewrap service.

## Review gates

### G-CRYPTO (proposal, not approved)

| # | Item | Section |
|---|---|---|
| C1 | Envelope implementation for the built-in secret store: a data key per credential version and one AES-GCM encryption per key, the NIST SP 800-38D limits of 1.3.1, the associated-data layout, and the rollback-resistant version record (VK-01, VK-02) | 1.3, 1.3.1, 1.3.2 |
| C2 | DEK generation and wrapping and the encryption-context layout per KMS (AWS, Google Cloud, Azure) and per HSM, with opaque identifiers only in the context (VK-02) | 1.3, 1.3.2, 1.7 |
| C3 | Envelope encryption profile: CMS AuthEnvelopedData with AES-256-GCM only (EnvelopedData forbidden), KEMRecipientInfo (RFC 9629) with ML-KEM (RFC 9936) and its KDF and key wrap exactly as specified; the KMS recipient profile (K1 private-OID `OtherRecipientInfo` or K2 standard `KEKRecipientInfo`); the size limit and split-object rule; E4 as the default and E1 as an experimental export profile (VK-05) | 1.8, 1.8.2 |
| C4 | Hybrid option E3: composite ML-KEM plus classical KEM recipient from a published definition, after interoperability tests and independent review; rejection of home-made combiners; E2 deferred and its security statement (VK-05) | 1.8.2 |
| C5 | Chunked streaming encryption and manifest integrity for large objects | 1.8 |
| C6 | Re-wrap procedure on CMK rotation and its atomicity | 1.9 |
| C7 | Crypto-shredding key hierarchy (per tenant, per subject, time-bucketed per class and period, per source) and the no-surviving-copy claim, including every recipient of an object, old recipientInfos in backups, store and vector-store snapshots, and no root from which a shredded key can be derived again; the granularity the shredding claim states (PR-crypto-design-6); the erasure hierarchy and the five lifecycle states (VK-03) | 1.10, 1.10.1, 1.10.2, 2.8 |
| C8 | Attestation-bound key release: the injective report-data encoding (version, KEM id, public key, nonce, tenant, job, key id) under SHA-512; nonce size, single use and window; launch-configuration or owner binding; RTMR event-log replay; SNP policy and TDX attributes; accepted TCB statuses and collateral freshness; vendor PKI and revocation; CPU-GPU binding; published hybrid KEMs only; the job approval record, the provisioned workload identity and their binding to the ephemeral key (VK-07) | 1.11 |
| C9 | HPKE key release to the enclave: suite choice (including any PQ or hybrid KEM), Auth mode or a vault signature, `info`/`aad` binding, replay and downgrade protection outside HPKE, key-compromise impersonation, remote-verifier result tokens (RFC 9180 limits, VK-07); RA-TLS binding | 1.11 |
| C10 | Ledger keyed tags (HMAC construction, injective encoding with fixed-width lengths, tenant and epoch in the input, independent random per-epoch keys preferred over a forward-secure ratchet whose direction section 2.3 states (LD-05), KMS-held MAC keys) and the salted alternative | 2.3 |
| C11 | Canonical record encoding: RFC 8785 with the schema restrictions of 2.4.1 (no JSON numbers, canonical decimal strings up to 2^64-1, closed schema, bounds) and the golden-vector specification of 2.4.2 (LD-04); hash-chain format with domain tags for record, genesis and checkpoint; RFC 6962-style Merkle hashing if adopted | 2.2, 2.4 |
| C12 | Checkpoint signing via KMS/HSM, SSHSIG namespace `aegisq-ledger` or DSSE profile, algorithm choice and key rollover; signature agility fields, validity windows, timestamp evidence and archival migration (LD-07); the independent signer, its invariants and its acceptance state machine (LD-01) | 2.5 |
| C13 | Anchoring evidence (RFC 3161 tokens, transparency-log inclusion proofs) and how the verifier trusts them, including the trusted latest anchored head of check 5a, the freshness window, the result classes and the retention evidence that alone makes a retained checkpoint a starting point after prefix deletion (PR-crypto-design-2, -3; LD-03) | 2.6, 2.7, 2.8 |
| C14 | The authenticated manifest: fields, digest input (the authenticated portion of each part), publisher signature format, rollback-resistant current version, recipient-policy integrity and authorized rewrapping (VK-04) | 1.8.1 |

### G-SEC

| # | Item | Section |
|---|---|---|
| S1 | Credential injection path in the gateway: header removal and insertion, selection by identity and destination only | 1.4 |
| S2 | Vault admin API and metadata listing (no value disclosure path) | 1.4 |
| S3 | Memory handling: secret types, zeroization, mlock, dump settings, panic behaviour | 1.5 |
| S4 | KMS, secret-manager and HSM client calls (response parsing, error paths that must not echo secrets) | 1.7 |
| S5 | CMS parsing of envelopes from untrusted storage (fuzz target required); the OpenSSL subprocess and the PKCS#11 bridge process (no FFI) | 1.8, 1.7 |
| S6 | Attestation evidence parsers (TDX quotes, SEV-SNP reports, GPU reports, certificate chains) and RA-TLS certificate verification | 1.11 |
| S7 | Ledger record writer on the decision path: the durable-acknowledgement rule before egress, the restart scan that closes open intents as `unresolved`, and fail-closed on write failure (LD-02) | 2.2, 2.2.1 |
| S8 | `ledger verify` parser of records, checkpoints, anchors, retention evidence and allowed-signers files (fuzz target required), including the canonical-encoding rules, the prefix-only gap rule, the freshness check against a trusted head, the result classes and the trust-root rule after prefix deletion | 2.4.1, 2.7, 2.8 |
| S10 | Current-version check before using a stored credential against the authoritative version record, fail closed when it is unreadable (rollback, V8, VK-02) | 1.2, 1.3.2 |
| S9 | Output lint and tests proving that no secret value, surrogate, prompt or response text reaches any ledger field, log or report | 2.2 |
| S11 | The authorized online tag check: a separate subcommand, the only network path of the ledger tooling, KMS endpoint only, no key files, no candidate values in output (LD-06) | 2.7.3 |
| S12 | The independent signer service: request parsing, state storage and atomic acceptance, stream lifecycle authorisation, anchor publication and monitoring, KMS key-policy separation from the gateway (LD-01) | 2.5.2, 2.5.3 |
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
