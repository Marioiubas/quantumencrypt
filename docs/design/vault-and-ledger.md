# Design: custody (aegisq-vault) and the audit ledger

Status: **UNREVIEWED design proposal (P0a)**. Nothing here is built. Date: 2026-12-08. Revised 2026-12-09 to answer findings of the W1 AI-assisted pre-review ([w1-ai-prereview.md](../review/w1-ai-prereview.md)): PR-crypto-design-2 (section 2.7), -3 (section 2.8), -6 (section 1.10) and PR-arch-3 (section 2.2). For the cryptographic items each revision records the concern and a proposed direction for the human cryptographic reviewer of P0a; it decides nothing, and the pre-review approves nothing. This document changes no code, schema or existing document. It is written for the owner and for the independent human reviewers of the P0a threat-model and architecture review, and of the later P0b implementation and crypto audit. Every cryptographic construction or composition below is marked **G-CRYPTO (proposal, not approved)**; every security-sensitive parsing or enforcement path is marked **G-SEC**. Both gates are defined in [REVIEW_GATES.md](../REVIEW_GATES.md). No item may become code before its gate is passed and recorded.

Sibling designs: [privacy-architecture.md](privacy-architecture.md) (component map, credential brokering rule, deployment model, repository split), [data-policy.md](data-policy.md) (classes, destinations, modes), [pseudonymization-dlp.md](pseudonymization-dlp.md) (transforms and session tables), [aibom.md](aibom.md) and the threat model [privacy-threat-model.md](privacy-threat-model.md) (rows P1 onward). The gateway and vault are customer-deployed; a "tenant" here is a business unit or customer of the operating organisation inside one deployment (privacy-architecture.md section 1). The existing report-signing design is [signing.md](signing.md). This document goes deeper on custody and evidence only.

Two rules from the 1.0 tool carry over unchanged:

- **No secret material in output.** AegisQ never emits private key material or secret values in reports, logs, metrics, traces, crash dumps or the ledger (threat-model T1). The vault holds secrets; it never prints them.
- **No invented cryptography.** The vault and the ledger compose only established primitives through reviewed libraries, and every composition is a proposal for human review.

---

## Part 1: Vault

### 1.1 Purpose and non-goals

`aegisq-vault` is the custody component of the spine. It does four jobs:

1. **Credential brokering.** Hold or fetch provider API keys and MCP tool credentials so that workloads and agents never hold them. The gateway asks the vault for a credential by reference, per destination, and injects it.
2. **Customer-managed keys (CMK).** Use the customer's existing KMS (later HSM) as the root of every key the vault uses. The vault never owns a root key.
3. **Envelope encryption.** Encrypt datasets, model artefacts, backups and recoverable ledger fields under data keys wrapped to the CMK and, optionally, to a post-quantum KEM recipient.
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
| V8 Rollback | Attacker restores an old wrapped credential | Before use, the vault checks the version against an authoritative current-version record held outside the store (in the KMS encryption context or the secret manager). The ledger is read only after the fact and is not the check |

These are carried as P-rows in [privacy-threat-model.md](privacy-threat-model.md) and become T-rows in [THREAT_MODEL.md](../THREAT_MODEL.md) (or the gateway repository's threat model) in the commit that adds the feature, as REVIEW_GATES.md requires. This document does not edit the threat model.

### 1.3 Credential brokering: storage

Three storage options, in order of preference:

| Option | What the vault stores | Notes |
|---|---|---|
| A. Workload identity federation | Nothing long-lived | The gateway exchanges its own workload identity for a short-lived provider token. Works for cloud-hosted model endpoints that accept cloud IAM. Which providers support this is to be confirmed per provider |
| B. External secret manager by reference | A reference (name, version) | The customer's secret manager holds the value and its access policy. The vault reads it at use time |
| C. Built-in store | The secret, wrapped | Each secret is encrypted under a per-tenant data key, which is wrapped by a CMK in the customer's KMS. Only for customers without a secret manager |

For option C:

- Each secret is encrypted with an AEAD (AES-256-GCM through `aws-lc-rs`) under a per-tenant data encryption key (DEK). The associated data binds the tenant id, secret name, secret version and destination id, so a ciphertext moved to another record fails to decrypt. **G-CRYPTO (proposal, not approved):** the AEAD choice, nonce strategy (random 96-bit nonces with a bounded number of encryptions per DEK, or a counter) and the associated-data layout.
- The DEK is wrapped by the CMK using the KMS's own encrypt call (the KMS does the wrapping; the vault never sees the CMK). **G-CRYPTO (proposal, not approved):** the wrapping scheme per KMS.
- The store is a file or database table of `{tenant, name, version, destination, wrapped_dek_ref, nonce, ciphertext, created, expires}`. No plaintext field is a secret.

### 1.4 Credential brokering: access

- **Who can read.** Only the gateway's injection path, running as a distinct workload identity, can ask for an unwrapped credential. Operators, the admin API and the CLI can list references and metadata (name, version, destination, expiry, last rotation), never values. There is no "show secret" operation.
- **Request binding.** A credential request carries `(tenant, destination_id, principal)` resolved by the gateway from the authenticated principal and the routing decision. It never carries a name taken from the client request (V5). For provider credentials the principal selects among credentials only where the policy defines per-principal credentials. For tool credentials it always matters: an agent acting for a user must not receive a service-account credential broader than the user's rights, so per-user delegated tokens (RFC 8693 token exchange) are used where the tool supports them (threat rows P9, G5). A brokered credential is never released for an unauthenticated request.
- **KMS policy.** The KMS key policy names the gateway's identity as the only principal allowed to decrypt, with an encryption context (AWS) or equivalent binding to the tenant where the KMS supports it. Administrators who can change the key policy are a trust anchor; this is stated, not solved.
- **Every unwrap is a ledger event** (Part 2): who, which reference, which version, for which decision id. The value is never recorded.
- **G-SEC:** the injection path (header removal, header insertion, per-destination selection) and the admin API.

### 1.5 Memory handling and zeroization

| Measure | How | Limit |
|---|---|---|
| Typed secrets | Wrap values in `secrecy::SecretBox` (or equivalent) so they have no `Debug`/`Display` of the value and are zeroized on drop | Copies made by HTTP or TLS libraries (header buffers) are outside the wrapper |
| Zeroize on drop | `zeroize` crate | The compiler and allocator may leave copies after reallocation; pre-size buffers and avoid growth |
| Short lifetime | Cache an unwrapped credential for a bounded time (default to decide, for example 5 minutes) per destination; drop on rotation or kill switch | A bounded window is still a window |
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
- **Context binding.** Every wrap carries a context (tenant, purpose, object id) where the KMS supports one. **G-CRYPTO (proposal, not approved):** the context layout per KMS.
- **Post-quantum note.** A cloud KMS wraps DEKs with its own symmetric keys (AES-256 in the KMS, as documented by each vendor; to confirm per vendor). Symmetric wrapping with 256-bit keys is not the part threatened by a quantum computer. The quantum exposure is in transport (TLS to the KMS endpoint) and in any asymmetric wrapping. This is why the PQ envelope in section 1.8 adds a KEM recipient for data that leaves the KMS trust domain.
- **Availability.** KMS calls are on the hot path only for cache misses. A KMS outage is a fail-closed condition for operations that need an unwrap, by design. The owner decides the DEK cache lifetime (Decision 3).

### 1.8 Envelope encryption for datasets, model artefacts and backups

Target objects: training datasets, evaluation sets, model weights and adapters, vector-database snapshots, gateway configuration backups, and recoverable ledger fields.

Format: **CMS AuthEnvelopedData with a KEMRecipientInfo recipient**, as already named in [ROADMAP.md](../ROADMAP.md). KEMRecipientInfo is specified in RFC 9629 and is carried as an `OtherRecipientInfo`. The use of ML-KEM in CMS is specified in RFC 9936 ("Use of ML-KEM in the Cryptographic Message Syntax (CMS)", March 2026). The KDF and key-wrap algorithms for each ML-KEM parameter set are taken exactly as RFC 9936 specifies them, not paraphrased here (the crypto review reports that it requires AES-Wrap-256 support for ML-KEM-768 and ML-KEM-1024). AES-GCM content encryption in CMS is defined only for AuthEnvelopedData (RFC 5083 and RFC 5084, numbers to confirm). EnvelopedData without separate authentication is **forbidden**: unauthenticated modes give no integrity for model weights or datasets.

Reasons to use CMS rather than a new format: it is an existing, reviewed IETF format and it supports several recipients per object. The interoperability claim is limited: other tools (OpenSSL 3.5 CMS support for KEMRecipientInfo, to confirm) can open an object only through its standard ML-KEM KEMRecipientInfo recipient. The KMS recipient is not standard (see below).

Structure (proposal):

```
ContentInfo
  AuthEnvelopedData
    recipientInfos:
      [1] KMS recipient                          -- CMK path (customer KMS); AegisQ-specific profile
      [2] KEMRecipientInfo (ML-KEM-768 or -1024) -- PQ path; only where the policy names a PQ recipient
      (an offline recovery recipient is NOT part of the default; opt-in only, see E2)
    authEncryptedContentInfo: AES-256-GCM over one object of bounded size
```

**The KMS recipient.** A cloud KMS `Encrypt` or `GenerateDataKey` output is a vendor-specific ciphertext blob. It is not an RFC 3394 key-wrap output under a KEK the recipient holds, so it does not fit `KEKRecipientInfo`. Two options, both **G-CRYPTO (proposal, not approved)**:

- (K1) An AegisQ-specific profile: an `OtherRecipientInfo` with a private OID (or a sidecar file) that carries the KMS blob and key id. Only KMS-aware tooling can open it. Stated plainly as lock-in for the CMK path.
- (K2) Use the KMS to obtain or unwrap a KEK, and wrap the content-encryption key with a standard RFC 3394 `KEKRecipientInfo`. Standard on the wire, but a composition that needs review, and the KEK is then outside the KMS for the duration of the operation.

**Object size.** A single AES-GCM invocation has a length limit (about 64 GiB per invocation) and forces buffering for authentication. Until a chunked construction (C5) is approved, objects above a set size (for example 1 GiB, to decide) MUST be split into independent AuthEnvelopedData objects plus an integrity-protected manifest. The manifest format is **G-CRYPTO (proposal, not approved)**.

Options, every one **G-CRYPTO (proposal, not approved)**:

| ID | Option | Description | Comment |
|---|---|---|---|
| E1 | ML-KEM only | One KEMRecipientInfo with ML-KEM-768 (or -1024), with the KDF and key wrap that RFC 9936 specifies | Simplest PQ path; relies on ML-KEM alone for the asymmetric part |
| E2 | Two independent recipients | One KMS recipient (classical or symmetric) and one ML-KEM recipient for the same content-encryption key | Either recipient alone can decrypt. This is not a hybrid: it gives two ways in, so security is the weaker of the two, not the stronger. The second key survives destruction of the CMK, so it defeats crypto-shredding unless it is scoped to the same tenant or subject and destroyed with it (section 1.10). It also decrypts outside the KMS access policy and its logs. Opt-in only, for recovery, never for hedging |
| E3 | Composite (hybrid) KEM recipient | One KEMRecipientInfo whose KEM is a composite of ML-KEM and X25519 or ECDH P-256/P-384, as defined by the IETF LAMPS composite ML-KEM work (draft, reference to confirm) | The only option here that hedges against a break of either component. Must use a published composite definition, never a home-made combiner |
| E4 | Symmetric-only for at-rest objects that never leave the KMS domain | KMS-wrapped DEK, AES-256-GCM content | Adequate where no asymmetric step exists; no PQ recipient needed |

Recommendation for review: **E4 for data that stays in one KMS domain, E3 when a published composite KEM for CMS is stable and implemented in a reviewed library, E1 until then**, with E2 only as an explicit, opt-in recovery-key feature that is included in the shred procedure. The owner decides (Decision 4).

Further G-CRYPTO items:

- Chunked streaming encryption for large model files (tens to hundreds of GB). A chunked construction (for example, STREAM-style segments) is a composition and needs review. Until then, the split-object rule above applies. **G-CRYPTO (proposal, not approved).**
- Integrity binding of the manifest (object id, chunk count, chunk hashes, model or dataset version). **G-CRYPTO (proposal, not approved).**
- Parsing CMS from untrusted storage is a **G-SEC** path: a fuzz target is required.

Candidate libraries (status at time of writing, to confirm):

| Need | Crate | Status |
|---|---|---|
| AEAD, HKDF, AES key wrap, ML-KEM | `aws-lc-rs` | 1.x, maintained by AWS; ML-KEM available (feature status to confirm) |
| CMS encode/decode | `cms` (RustCrypto formats) | Pre-1.0; KEMRecipientInfo support to confirm |
| CMS (alternative) | OpenSSL 3.5 through a separate process | Mature CMS; a subprocess is G-SEC. No FFI: PLAN_1.0 "Never" forbids Rust FFI to C providers |

RustCrypto `ml-kem` is not a candidate for the vault: PLAN_1.0 "Never" forbids RustCrypto ml-kem, ml-dsa and slh-dsa outside `aegisq-bench`. ML-KEM in the vault comes from `aws-lc-rs` only.
| Zeroization | `zeroize` | 1.x, maintained |
| Secret wrapper | `secrecy` | Pre-1.0 (0.10), maintained |

### 1.9 Key rotation lifecycles

| Key | Holder | Lifetime (proposal) | Rotation | Old versions |
|---|---|---|---|---|
| CMK | Customer KMS/HSM | Per customer policy; KMS automatic rotation where offered | KMS-managed; old versions kept by the KMS for unwrap | Disabled, then scheduled for deletion only on crypto-shred |
| Tenant DEK (secrets store) | Wrapped in vault store | 90 days or N encryptions | Re-encrypt secrets under new DEK lazily on next write; background re-wrap | Kept until no record references it |
| Object DEK (envelopes) | Wrapped inside each object | One per object | Rotating the CMK re-wraps the DEK (rewrite recipientInfos), not the content | n/a |
| PQ recipient key (ML-KEM) | Customer, offline or in HSM | 1 to 2 years | New objects use new key; old objects re-wrapped on schedule | Private key retained until all objects re-wrapped. Re-wrapping does not revoke anyone who already obtained a CEK, and backups made before the re-wrap still hold the old recipientInfos, so the old private key protects those backups until it is destroyed |
| Provider credentials | Provider / secret manager | Per destination policy | Section 1.6 | Two live versions |
| Ledger tag key | Vault (wrapped), or held in the KMS as a MAC key | Per epoch (for example monthly) | A new, independent random key per epoch, never derived from a long-lived root (section 2.3); epoch id in each record | Retained for verification while records are retained; destroyed on erasure (section 2.8) |
| Ledger checkpoint signing key | KMS/HSM | 1 year | New key announced in a signed checkpoint by the old key and in the allowed-signers file | Public key kept forever for verification |

Re-wrapping changes only the recipient information, so rotating a CMK does not require decrypting gigabytes of content. **G-CRYPTO (proposal, not approved):** the re-wrap procedure and its atomicity.

### 1.10 Crypto-shredding bound to retention

Erasure by key destruction: if every copy of a datum is encrypted under a key, destroying that key makes the datum unrecoverable, including in backups and append-only logs.

- **Granularity.** Per tenant by default. Per subject (data subject or end user) only where a recoverable field is tied to an identifiable person, because per-subject keys multiply key count and KMS calls.
- **Binding to retention.** Each key carries a `retain_until` attribute derived from the data policy's retention rule for the class it protects. A scheduler disables the key at `retain_until` and schedules deletion (AWS KMS and Google Cloud KMS have deletion waiting periods; Azure has soft delete and purge protection; exact periods to confirm per vendor).
- **Concern: one `retain_until` does not fit a per-tenant key (PR-crypto-design-6; threat row P100).** A per-tenant key is written to over the tenant's whole life, so no single `retain_until` derived from a retention period fits it: set early, it destroys data still inside its retention; set late, it keeps data past it. **Proposed direction, for the cryptographic reviewer (G-CRYPTO, C7):** time-bucketed keys per (tenant, class, period), for example one data key per month, each with `retain_until` = end of its period plus the class's retention, so whole buckets are shredded as they expire. This document then claims shredding per bucket, not per record or per document: deleting one document by key destruction needs a key per source (pseudonymization-dlp.md section 10.4), and without one the document is deleted, not shredded. Snapshots and backups of a store (vector-store snapshots included) taken before a deletion are copies the C7 "no surviving copy" claim must cover: they are either encrypted under the same bucket or source keys, or kept no longer than the deletion deadline. The bucket length, how a key is chosen for data whose class changes, and whether per-source keys are offered are for the reviewer and the owner (Decision 5).
- **What is shredded.** Wrapped DEKs and the CMK or KEK that wraps them. Destroying only a cached copy proves nothing.
- **Every recipient (normative; threat rows P68, G26).** An object can be shredded only if the private or secret key of **every** recipient in its recipientInfos is destroyed. The vault records which recipients each object has. Destroying the CMK alone does not shred an object that also has an ML-KEM or recovery recipient. E2 and recovery recipients are therefore incompatible with per-tenant or per-subject shredding unless the recovery key is scoped to the same tenant or subject and destroyed with it.
- **Backups and re-wraps.** Backups made before a re-wrap keep the old recipientInfos; the old keys must be destroyed too, or the backups are not shredded.
- **Evidence.** A shred event is a ledger record naming the key id and the KMS deletion request id. It is evidence that a deletion was requested, not proof that the KMS vendor destroyed the material; that rests on the vendor's controls.
- **Limits.** Crypto-shredding does not reach plaintext that was already sent to a provider, copied out of the system, or kept by the provider. It does not reach data that was never encrypted under the shredded key.
- **G-CRYPTO (proposal, not approved):** the key hierarchy for shredding and the claim that no other copy of the key survives (caches, HSM backups, KMS multi-region replicas, other recipients, keys from which a shredded key could be derived again).

### 1.11 Attestation-bound key release (P2, research, G-CRYPTO)

Goal: release a data key (for a dataset, model weights or a session) only to a confidential VM or GPU that proves, through hardware attestation, that it runs an approved image, so the operator of the inference host cannot read the plaintext.

This entire section is **G-CRYPTO (proposal, not approved)** and P2. It needs independent human cryptographic review before any code. It relies on vendor attestation infrastructure (signing keys, certificate chains, revocation, TCB version numbers) that AegisQ does not control.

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
   - a launch-configuration or owner field that carries the tenant and job identity (TDX `MRCONFIGID` or `MROWNER`, SEV-SNP `HOST_DATA` or the ID block; field names to confirm), so that an instance of the approved image launched in an attacker's own account does not pass;
   - SEV-SNP policy fields (debug, migration, SMT, VMPL) and TDX TD attributes (debug off);
   - that report data matches the encoding above with its own fresh nonce;
   - an authorisation that this job may receive this key.
   A measurement allow-list alone is not sufficient: it authorises any instance of the approved image.
5. The nonce is at least 128 bits, single-use, and valid for a short window that the vault records.
6. Only then does the vault release the DEK, encrypted to the ephemeral public key.

**Transport options to the enclave.**

| Option | How | For | Against |
|---|---|---|---|
| RA-TLS | Evidence embedded in an X.509 extension of the enclave's TLS certificate; the TLS key is the bound key (Intel RA-TLS paper and implementations, reference to confirm) | One channel for key release and for inference traffic; works with existing TLS stacks if the verifier is plugged into certificate checking | Custom certificate verification is a **G-SEC** path; binding is to the TLS key, so the TLS stack inside the TEE must keep that key private; hybrid PQ groups apply only to the key exchange |
| HPKE to the enclave | Vault seals the DEK with HPKE (RFC 9180) to the attested ephemeral public key | Simple, message-oriented; no TLS changes; PQ or hybrid KEMs for HPKE are under IETF work (reference to confirm) | Separate from the inference channel; needs its own replay protection (the nonce) and vault authentication (below) |

HPKE Base mode does not authenticate the sender: anyone who sees the attested public key can send the enclave a key of their choosing, and if that key later protects outputs or a session channel, the attacker can read them. So, in C9: the release MUST use HPKE Auth mode or carry a vault signature over the release message; the HPKE `info` and `aad` MUST bind the nonce, job id, key id and evidence digest; and the enclave MUST reject unauthenticated release messages. If a remote verifier service is used (for example Intel Trust Authority or NVIDIA NRAS, names to confirm), its result token MUST carry the vault's nonce, and the service is a trust anchor listed in the threat model.

Recommendation for review: **HPKE for key release** (dataset and model keys are released once per job), **RA-TLS later for per-request confidential inference**, both after review.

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
| W2 (P1) | CMK via AWS KMS first, then Google Cloud KMS and Azure Key Vault; built-in store option C; envelope encryption E4 and E1 (or E3 if a reviewed composite exists); rotation; per-tenant crypto-shredding | Per-subject keys at scale; chunked streaming format beyond a reviewed design; HSM |
| W3 (P2/P3) | Design and research only for attestation-bound key release; HSM via PKCS#11 | Any key-release code before review; RA-TLS |

---

## Part 2: Audit ledger

### 2.1 Purpose and what it is not

The ledger records every enforcement decision of the gateway (and custody events of the vault) so that an auditor can later answer: which identity sent which class of data to which destination, under which policy version, with which transform, and what was the outcome. It does this with **zero prompt or response plaintext** and no secret values.

The ledger is evidence. It is not proof that the gateway behaved correctly. Section 2.9 is exact about this.

### 2.2 Decision record

One record per decision (request, response, tool call, rehydration, unwrap, policy change, shred). Proposed fields:

| Field | Content | Plaintext? | Notes |
|---|---|---|---|
| `seq` | Monotonic sequence number per ledger stream | Yes | Gaps detectable |
| `ts` | Gateway time (UTC) | Yes | Not a trusted time; see anchoring |
| `epoch` | Tag-key epoch id | Yes | Which key the keyed tags use |
| `decision_id` | Random id | Yes | Correlates with operator logs |
| `principal` | Workload or user identity (SPIFFE id, OIDC subject) | Configurable: plaintext, or keyed tag | Identity is often personal data; per-tenant choice. A deterministic tag over an enumerable principal space does not survive subject erasure (section 2.8) |
| `tenant`, `project` | Scope ids | Yes | Needed for inheritance and erasure |
| `destination_id` | Configured destination id | Yes (low sensitivity) or keyed tag | It is the operator's own config id, not a URL with parameters |
| `policy_hash` | SHA-256 of the resolved, canonical policy bundle | Yes | Lets a verifier check which policy text was in force |
| `mode` | `observe`, `warn`, `transform`, `fail-closed` (data-policy.md section 7) | Yes | |
| `outcome` | allow, warn, transform, reroute, deny, error | Yes | |
| `rule_ids` | Ids of rules that matched | Yes | Rule ids, never matched content |
| `class_tag` | Keyed tag of the data class(es), or the class in plaintext | Per owner decision | See 2.3 and the class-hiding rule below: the class has four values, so a plain hash hides nothing |
| `detector_summary` | Detector ids and counts | Counts only | Never spans, never matched text |
| `transform_manifest` | List of `{transform, field_path, count}` | Paths and counts only | No surrogates, no originals |
| `content_tag` | Salted keyed tag of the request body. **Off by default** | No | Lets an auditor holding the original later confirm it matches. Anyone holding the key, including the gateway that computes it, can confirm guessed prompts, and short or templated prompts are easy to guess. So it is derived prompt content: when enabled, it is salted, treated as personal data, and kept under per-subject erasure keys (threat rows P62, G23) |
| `taint` | Session taint level | Per the class-hiding rule | Reveals the class |
| `credential_ref` | Secret reference and version used | Yes | Never the value |
| `prev_hash` | Hash of the previous record | Yes | Chain, section 2.4 |
| `recoverable` | Optional encrypted block for fields a tenant wants to recover later | Ciphertext | Encrypted under a per-tenant key (2.8) |

Rules:

- **MUST NOT** appear in any field: prompt text, response text, tool arguments or results, surrogate tokens, pseudonymization table entries, secret values, full URLs with query strings, client IP addresses unless the tenant opts in.
- **MUST NOT** appear in any field either: a byte, character or token count, or any other length, of a prompt, a response, a tool argument or result, or a detected value. A request that holds one value would record that value's length, and the PLAN "Never" list forbids recording any part, length or hash of a detected credential (PR-arch-3; threat row P64). `detector_summary` counts detections, never their sizes. Coarse size buckets for spend reconciliation are allowed only if the owner approves them (privacy-architecture.md section 15, decision 12).
- **Class hiding is all or nothing (threat rows P61, G22).** Hiding the class in `class_tag` protects nothing if other plaintext fields reveal it: `taint`, `rule_ids` (for example `restricted-stays-internal`), `outcome = reroute`, `transform_manifest` paths, `detector_summary` names and counts, and `credential_ref`. The owner chooses per deployment, and the choice is recorded (Decision 6): (a) the class is not secret from ledger readers; `class_tag` is dropped and the class is written in plaintext; or (b) the class is secret; then every class-revealing field above is tagged or moved into the encrypted `recoverable` block. The W1 MVP uses (a) and limits who can read the ledger.
- A record is serialised in a canonical form (deterministic JSON with sorted keys, or a fixed binary layout). **G-CRYPTO (proposal, not approved):** the canonical encoding that is hashed.
- Writing the record is on the decision path. In both enforcing modes (`transform` and `fail-closed`), a request whose record cannot be written is denied (privacy-architecture.md section 9). In `observe` scopes, the owner decides (Decision 7).

### 2.3 Keyed tags

A plain SHA-256 of a low-entropy value is not hiding: the data class has four values and destinations are few, so anyone can hash all candidates and compare. A plain hash of a short prompt can also be brute-forced from guesses.

The construction below is a **keyed tag** (a deterministic PRF output under HMAC), not a commitment scheme in the formal sense. Against the party that holds the key, which includes the gateway that computes it, it is not hiding, and that party can tag any value it likes. What it provides is equality testing for key holders and nothing for others. Earlier drafts called it a "commitment"; this document uses "keyed tag" throughout to avoid stronger claims.

Proposal, **G-CRYPTO (proposal, not approved)**:

- `tag(field, value) = HMAC-SHA256(K_{tenant,epoch}, encode(label_version, field_label, tenant_id, epoch, value))`, where `encode` is injective: every component is length-prefixed with a fixed-width length (u64 big-endian), the field label included.
- **Epoch keys are independent.** Each `K_{tenant,epoch}` is an independent random key, wrapped by the tenant's CMK (or a MAC key held in the KMS, below). It is **never** derived from a long-lived tenant root (for example by HKDF): while such a root exists, a "destroyed" epoch key can be derived again, so per-epoch shredding would do nothing. A forward-secure ratchet (`K_{e+1} = KDF(K_e, label)`, deleting `K_e` when epoch `e` closes) is the alternative; under it, auditors must receive `K_e` before it is deleted, and an old epoch cannot be shredded while a newer one is kept. The reviewers choose one; a recoverable root is not an option.
- **Prefer KMS-held MAC keys.** Where the KMS can compute and verify MACs itself (AWS KMS `GenerateMac`/`VerifyMac`; other vendors to confirm), the raw key never leaves the KMS, so neither the gateway's cache nor `ledger verify` holds it (section 2.7, check 6).
- Holders of `K` (the tenant's auditor) can recompute a tag for a candidate value and check equality. Others learn nothing beyond equality within an epoch.
- **Equality leaks within an epoch**: two records with the same class tag have the same class. This is inherent in a deterministic tag. If unlinkability is needed, use a salted tag `HMAC(K, encode(salt, value))` with a fresh random salt stored only in the encrypted `recoverable` block; then verification needs the tenant's decryption key. The trade-off between auditability and unlinkability is for the owner (Decision 6).
- Destroying `K` for an epoch (crypto-shredding) makes those tags unverifiable and not brute-forceable for everyone, which supports erasure (2.8), provided no copy or derivation path survives.
- The security of the tags rests on HMAC as a PRF and the secrecy of `K`. Reviewers should decide whether that is sufficient for each field.

Candidate crates: `hmac` and `sha2` (RustCrypto, pre-1.0 but widely used; `sha2` already a dependency of AegisQ), or `aws-lc-rs` HMAC (1.x). `hkdf` (RustCrypto) or `aws-lc-rs` HKDF.

### 2.4 Hash chaining

- Each record contains `prev_hash = SHA-256("aegisq-ledger/v1/record" || canonical(previous record))`. The first record of a stream contains `SHA-256("aegisq-ledger/v1/genesis" || canonical(genesis))`, where the genesis record names the stream, tenant, epoch and policy hash. Checkpoint hashes use `"aegisq-ledger/v1/checkpoint"`. The domain tags (fixed-length or length-prefixed) keep record, genesis and checkpoint hashes from being confused with each other.
- One stream per gateway replica, to avoid a global lock; a stream id is part of every record. Checkpoints (2.5) cover all streams.
- Alternatively, a Merkle tree per checkpoint interval allows compact inclusion proofs for single records. The model is the Merkle hashing of RFC 6962 (with `0x00` leaf and `0x01` node prefixes), which deployed Certificate Transparency and Sigstore Rekor use; RFC 9162 is Certificate Transparency 2.0, an Experimental RFC. This is a later option; a linear chain is simpler to review. **G-CRYPTO (proposal, not approved):** chain format, domain separation between leaf and node hashes if a tree is used.

What a chain gives: after a record has been included in an anchored checkpoint, changing, deleting or reordering it is detectable. Before anchoring, whoever controls the gateway can rewrite the tail.

### 2.5 Signed checkpoints and who holds the key

Every N records or T seconds (for example 10,000 records or 5 minutes), the ledger writer emits a checkpoint:

```
{ stream ids and last seq per stream, head hashes, record count,
  policy_hash set in force, epoch, wall time, previous checkpoint hash }
```

and has it signed.

Relation to [signing.md](signing.md): the 1.0 rule is that **AegisQ never signs**; signing is done by tools built for it (ssh-keygen, cosign, an HSM) and AegisQ only verifies SSHSIG signatures with namespace `aegisq-report`. The ledger keeps that separation as far as possible:

- The checkpoint is signed by the customer's KMS or HSM (`Sign` operation on an asymmetric KMS key), invoked by the gateway's ledger writer identity. The private key never leaves the KMS; AegisQ code never holds it. This is still a change from 1.0: the gateway *requests* signatures. That request path is **G-CRYPTO** and **G-SEC**.
- Proposed signature format: SSHSIG with a new namespace `aegisq-ledger` so that `aegisq verify`'s existing verifier and allowed-signers handling can be reused, and a report signature cannot be replayed as a ledger signature. Ed25519 is not offered by every cloud KMS; ECDSA P-256 is (to confirm per vendor). Building an SSHSIG blob around a KMS signature is a composition. **G-CRYPTO (proposal, not approved).**
- Alternative: in-toto statement plus DSSE, signed with cosign's KMS support, matching the attestation path in signing.md.
- Post-quantum signatures (ML-DSA) for checkpoints: deferred until KMS support and an SSHSIG or DSSE profile for ML-DSA exist and are reviewed. Checkpoint signatures are verified long after they are made, so this matters; it is listed as an owner decision (Decision 8).
- **Key holder.** The tenant's security team owns the checkpoint signing key (in the tenant's KMS), not the gateway's operators. A separate key per tenant lets a tenant verify its own ledger without trusting other tenants or the operator's key.
- **What a signature attests.** The ledger writer identity has permission to call `Sign`. A compromised gateway can therefore have any forged checkpoint or forked history signed without touching the key. A checkpoint signature attests only that a principal authorised to use the checkpoint signing key requested it. Only external anchoring with independent monitoring (A3, A4) limits forks. The design SHOULD use a separate signer service with its own identity and rate limits, which signs a checkpoint only if it extends the previous anchored head.

### 2.6 External anchoring

Signing alone does not stop the key holder from signing a second, different history. Anchoring publishes checkpoint hashes outside the operator's control so that forks become detectable.

| Option | What it gives | Cost and limits |
|---|---|---|
| A1 Write-once object storage (S3 Object Lock in compliance mode, Azure immutable blob storage, GCS bucket lock) in a separate account | Retention lock against deletion by the operator account | The cloud provider and the account root remain trusted; "compliance mode" is a vendor term, not a claim about this design |
| A2 RFC 3161 time-stamp authority | Third-party evidence that the checkpoint existed at a time | Trust in the TSA; a TSA response parser is G-SEC |
| A3 Transparency log (Sigstore Rekor, public or private instance) | Public, append-only, with inclusion proofs; fork detection by monitors | Public log reveals checkpoint hashes and timing (hashes only; acceptable if records leak nothing) |
| A4 Customer SIEM or IntelligenceOS | Independent copy held by another team | Interface only: checkpoint JSON plus signature over a documented API; AegisQ assumes nothing about the receiver's internals |
| A5 Public blockchain timestamp (for example OpenTimestamps) | Wide witness set | Operational complexity; not recommended for MVP |

Recommendation: A1 for W1-late, A1 plus A4 for W2, A3 as an option. Anchoring frequency bounds the window in which history can be rewritten undetected.

### 2.7 Verification tooling in aegisq-report

A new, offline subcommand (name to decide, for example `aegisq ledger verify`) in the existing CLI, behind a non-default `experimental-ledger` feature, outputs labelled `UNREVIEWED` until the G-CRYPTO ledger entry exists. It reads files only; no network.

Checks:

1. Parse records with strict bounds (size caps, depth caps, unknown fields rejected). **G-SEC:** new parser of untrusted input; fuzz target required.
2. Recompute the chain per stream; report the first broken link, gaps in `seq`, duplicates and reorderings. A gap that is not a prefix (a missing interval with retained intervals before it) is a verification failure, whatever its retention label (section 2.8).
3. Verify each checkpoint signature against an allowed-signers file with namespace `aegisq-ledger` (reusing the `ssh-key` verification path from signing.md).
4. Check that checkpoints cover all records and that each checkpoint links to the previous one.
5. Optionally check anchors: inclusion in a provided Rekor bundle or an RFC 3161 token, offline from saved files.
   **Check 5a. Freshness against a trusted head (proposal answering PR-crypto-design-2; threat row P96).** Checks 2 to 5 cannot see records cut off at the end: an insider who deletes the newest intervals with their checkpoints leaves a prefix that verifies. The verifier therefore takes, as a separate input, the latest anchored checkpoint head that the auditor obtained independently from the anchor store (a file; the option name is to decide), and fails if the ledger does not reach that head. Without that input, the result is reported as "prefix-consistent; freshness not verified", in the summary and in a distinct exit status or field (which one is for the reviewer: exit 0 with the label, or exit 1 unless an explicit `--no-freshness` is given). How the verifier trusts the anchored head (signature, anchor inclusion proof, RFC 3161 token) is part of review item C13 and is for the cryptographic reviewer.
6. Check that a candidate value (for example "class = restricted") matches a record's keyed tag. Preferred: ask the tenant's KMS to verify the MAC (section 2.3), so the CLI never holds the key. Reading a raw tag key into the CLI (used, zeroized, never printed) brings secret key material into a tool whose invariant is never to handle it; it is offered only if the owner records it as an explicit exception to that invariant (Decision 12; threat rows P67, G25).
7. With policy files, check that `policy_hash` values match known policy bundles.
8. Produce a summary report (JSON and Markdown) with counts by outcome, mode, destination and rule id. This is the "compliance evidence export" input for P2, phrased as evidence that supports an assessment, never as a verdict.

Exit codes follow `aegisq verify`: 0 verified, 1 verification failure, 2 usage or configuration error.

### 2.8 Retention and erasure

Append-only and erasure conflict. The design resolves it by keeping the chain over non-personal, low-risk fields and putting anything recoverable or personal behind a key that can be destroyed.

- Hashes in the chain cover the record as written, including keyed tags and ciphertext. Destroying the key that protects `recoverable` blocks and the tag keys does not break the chain: the bytes remain, they become meaningless.
- **Per-tenant keys** are the default; **per-subject keys** for `recoverable` blocks that name a person, if the tenant enables recoverable principal fields.
- Retention per tenant: records older than the retention period can be deleted in whole checkpoint intervals, **oldest first only** (prefix deletion). The verifier then starts from the first retained signed checkpoint, which acts as a new trust root. Deleting a whole interval is visible (the next retained checkpoint links to a missing one), and the deletion itself is recorded as an event in the current stream. Deleting a middle interval is refused by the writer and reported as a failure by `ledger verify`, so an insider cannot remove an inconvenient interval under a retention label (threat rows P65, G24).
- **Concern: prefix deletion is not tied to the retention period (PR-crypto-design-3; threat row P97).** As written, any first retained checkpoint becomes the new trust root, with no age check, no required deletion event and no anchor match, so an insider can delete everything up to last week and the rest verifies. **Proposed direction, for the cryptographic reviewer (C11 to C13):** the verifier accepts a new trust root only if (a) its hash appears in the anchor store given to the verifier, and (b) either its anchored time is older than the retention period in force, measured against the trusted head of check 5a, or it is named in an anchored deletion event recorded in the retained ledger. The retention period is taken from the policy named by `policy_hash`, so shortening it is a recorded policy change, not a silent one. The writer refuses a prefix deletion that would fail (a) or (b). Without an anchored head or anchor store, the verifier reports the trust root as unverified rather than as a pass.
- **Subject erasure and tagged principals.** Per-subject keys on `recoverable` blocks do not erase a `principal` field written as a deterministic tag under the tenant epoch key: the principal space is enumerable, so any holder of that key (auditors, the gateway) can still re-identify the subject. Subject erasure for tagged principals needs one of: salted tags whose salt sits only in the per-subject encrypted block; a per-subject tag key; or destruction of the whole tenant-epoch key.
- A deletion inside an interval is not possible without breaking the chain. That is intended: erasure inside an interval uses key destruction.
- **G-CRYPTO (proposal, not approved):** the key hierarchy for ledger erasure, and the claim that destroyed tag keys make the tags not brute-forceable.

### 2.9 What the ledger does and does not prove

| The ledger supports evidence that | It does not show that |
|---|---|
| A record, once included in an anchored, signed checkpoint, has not been changed, removed or reordered since, and the ledger reaches the latest anchored head, when the verifier is given that head (check 5a) | The gateway wrote a record for every request. Traffic that bypassed the gateway, or a gateway that was compromised or misconfigured, leaves no record. Without a trusted latest anchored head, that the newest records were not cut off (PR-crypto-design-2) |
| A principal authorised to use the checkpoint signing key had that checkpoint signed at that time | The record contents are true, or that the history is the only one. The gateway decides what to write, and the ledger writer can request signatures: a compromised gateway can write false records and have false histories signed up to the next independently monitored anchor |
| A given policy bundle hash was declared in force for a decision | The policy was correct, complete or applied correctly by the evaluator |
| A holder of the tenant tag key can confirm a candidate class or destination for a record | Anyone without the key can learn the class or destination from the tag (they cannot, which is the purpose), provided no other plaintext field reveals it (section 2.2) |
| A deletion of a key was requested and recorded | The KMS or HSM vendor destroyed all copies of the key |
| No two conflicting histories were both anchored in a public log (if A3 is used and monitored) | The ledger is complete before the first anchor, or that the time in `ts` is accurate beyond what anchors bound |

The ledger is not a "mathematical proof of compliance" and must never be described that way. It helps an organisation show what its control point decided; it does not show that the organisation met any regulation.

### 2.10 Ledger MVP and deferrals

| Wave | MVP | Deferred |
|---|---|---|
| W1 (P0) | Decision records with zero prompt or response plaintext, fixed fields, no keyed tags (class and destination as plaintext ids where the owner accepts it under the class-hiding rule, otherwise omitted); written to the operator's log pipeline | Keyed tags, chain, signatures, anchoring |
| W1 late (after G-CRYPTO review) | Keyed tags, hash chain per stream with domain separation, KMS-signed checkpoints with `aegisq-ledger` namespace, write-once storage anchoring, offline `ledger verify` behind `experimental-ledger` | Merkle inclusion proofs; transparency-log anchoring |
| W2 (P1) | Per-tenant keys and erasure by interval and by key; recoverable blocks; IntelligenceOS/SIEM export interface | Per-subject keys at scale; ML-DSA checkpoint signatures |
| W3 | Evidence export for compliance assessments (formats only) | Any statement of conformity |

---

## Decisions for the owner

1. **Brokering source in W1.** Approve "reference only" in W1 (external secret manager or workload identity), with the built-in store deferred to W2.
2. **First KMS.** Choose the order of KMS integrations (recommendation: AWS KMS, then Google Cloud KMS, then Azure Key Vault; HSM in W3).
3. **Fail-closed on KMS outage.** Approve that an unavailable KMS denies operations that need an unwrap, and set the DEK and credential cache lifetimes.
4. **Envelope option.** Choose among E1 (ML-KEM only), E3 (composite hybrid when a reviewed definition and library exist) and E4 (symmetric only within a KMS domain), and whether E2 recovery keys are offered.
5. **Erasure granularity.** Per tenant by default; decide whether per-subject keys are offered in W2.
6. **Class hiding and tag style.** Whether the data class is secret from ledger readers (if so, every class-revealing field is tagged or encrypted, section 2.2), and per field whether tags are deterministic (auditable, leak equality within an epoch) or salted (unlinkable, need decryption to verify). Whether `content_tag` is ever enabled (default off).
7. **Ledger write failure in observe mode.** Deny, or allow and alert.
8. **Checkpoint signature format and algorithm.** SSHSIG with namespace `aegisq-ledger` (reuses the 1.0 verifier) or in-toto/DSSE via cosign; ECDSA P-256 now, ML-DSA when supported and reviewed. Confirm that the "AegisQ never signs" rule becomes "AegisQ requests signatures from a customer KMS or HSM and never holds the key" for the ledger only.
9. **Anchoring.** Write-once storage only, or also a transparency log or an IntelligenceOS interface.
10. **Attestation research.** Approve that attestation-bound key release stays design-only until P2 and a named cryptographic reviewer is engaged.
11. **HSM access.** Approve the out-of-process PKCS#11 bridge (recommended), or grant an explicit exception to PLAN_1.0 "Never: Rust FFI to C providers" for in-process `cryptoki`.
12. **Tag keys in the CLI.** Approve KMS-side MAC verification only (recommended), or record reading a raw tag key into `ledger verify` as an exception to the no-secret-material invariant.
13. **Checkpoint signer.** Whether checkpoints are signed through a separate signer service that checks each checkpoint extends the last anchored head (recommended), or directly by the ledger writer identity.

## Review gates

### G-CRYPTO (proposal, not approved)

| # | Item | Section |
|---|---|---|
| C1 | AEAD choice, nonce strategy and associated-data layout for the built-in secret store | 1.3 |
| C2 | DEK wrapping and encryption-context layout per KMS (AWS, Google Cloud, Azure) and per HSM | 1.3, 1.7 |
| C3 | Envelope encryption profile: CMS AuthEnvelopedData with AES-256-GCM only (EnvelopedData forbidden), KEMRecipientInfo (RFC 9629) with ML-KEM (RFC 9936) and its KDF and key wrap exactly as specified; the KMS recipient profile (K1 private-OID `OtherRecipientInfo` or K2 standard `KEKRecipientInfo`); the size limit and split-object manifest | 1.8 |
| C4 | Hybrid option: composite ML-KEM plus classical KEM recipient from a published definition; rejection of home-made combiners; E2 security statement | 1.8 |
| C5 | Chunked streaming encryption and manifest integrity for large objects | 1.8 |
| C6 | Re-wrap procedure on CMK rotation and its atomicity | 1.9 |
| C7 | Crypto-shredding key hierarchy (per tenant, per subject, time-bucketed per class and period, per source) and the no-surviving-copy claim, including every recipient of an object, old recipientInfos in backups, store and vector-store snapshots, and no root from which a shredded key can be derived again; the granularity the shredding claim states (PR-crypto-design-6) | 1.10, 2.8 |
| C8 | Attestation-bound key release: the injective report-data encoding (version, KEM id, public key, nonce, tenant, job, key id) under SHA-512; nonce size, single use and window; launch-configuration or owner binding; RTMR event-log replay; SNP policy and TDX attributes; accepted TCB statuses and collateral freshness; vendor PKI and revocation; CPU-GPU binding; published hybrid KEMs only | 1.11 |
| C9 | HPKE key release to the enclave: suite choice (including any PQ or hybrid KEM), Auth mode or a vault signature, `info`/`aad` binding, remote-verifier result tokens; RA-TLS binding | 1.11 |
| C10 | Ledger keyed tags (HMAC construction, injective encoding with fixed-width lengths, tenant and epoch in the input, independent per-epoch keys or a forward-secure ratchet, KMS-held MAC keys) and the salted alternative | 2.3 |
| C11 | Canonical record encoding and hash-chain format with domain tags for record, genesis and checkpoint; RFC 6962-style Merkle hashing if adopted | 2.2, 2.4 |
| C12 | Checkpoint signing via KMS/HSM, SSHSIG namespace `aegisq-ledger` or DSSE profile, algorithm choice and key rollover; the separate signer service and its extends-the-anchored-head check | 2.5 |
| C13 | Anchoring evidence (RFC 3161 tokens, transparency-log inclusion proofs) and how the verifier trusts them, including the trusted latest anchored head of check 5a and the anchor match and age or deletion-event rule for a new trust root after prefix deletion (PR-crypto-design-2, -3) | 2.6, 2.7, 2.8 |

### G-SEC

| # | Item | Section |
|---|---|---|
| S1 | Credential injection path in the gateway: header removal and insertion, selection by identity and destination only | 1.4 |
| S2 | Vault admin API and metadata listing (no value disclosure path) | 1.4 |
| S3 | Memory handling: secret types, zeroization, mlock, dump settings, panic behaviour | 1.5 |
| S4 | KMS, secret-manager and HSM client calls (response parsing, error paths that must not echo secrets) | 1.7 |
| S5 | CMS parsing of envelopes from untrusted storage (fuzz target required); the OpenSSL subprocess and the PKCS#11 bridge process (no FFI) | 1.8, 1.7 |
| S6 | Attestation evidence parsers (TDX quotes, SEV-SNP reports, GPU reports, certificate chains) and RA-TLS certificate verification | 1.11 |
| S7 | Ledger record writer on the decision path, including fail-closed on write failure | 2.2 |
| S8 | `ledger verify` parser of records, checkpoints, anchors and allowed-signers files (fuzz target required), including the prefix-only gap rule, the freshness check against a trusted head and the trust-root rule after prefix deletion | 2.7, 2.8 |
| S10 | Current-version check before using a stored credential (rollback, V8) | 1.2 |
| S9 | Output lint and tests proving that no secret value, surrogate, prompt or response text reaches any ledger field, log or report | 2.2 |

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
