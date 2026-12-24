# P0a test-vector and interoperability specification

Status: **agent-written specification; nothing is approved and no vector is
computed here.** Plan: [PLAN_2.0.md](../PLAN_2.0.md) workstream P0A-R-packet.
Inputs: the acceptance tests of the remediated designs and
[P0A_ADVERSARIAL_TEST_PLAN.md](P0A_ADVERSARIAL_TEST_PLAN.md).

This document specifies **formats, coverage and producers**. It contains no
digest, key, ciphertext or signature value. Vectors are produced later, in the
gateway repository, by existing maintained implementations, never by a new
construction and never by code written to compute them from first principles.
Every family whose subject is a G-CRYPTO item (C1 to C14, the surrogate
randomness source) is produced only after that item's approval is recorded.

Revised 2026-12-24 after the AI review of 2026-12-23 (findings F17, F19, F21,
F24, F26, F27, F36; not a human review, and this revision is not approved).
Revised again the same day after the second AI review, of 2026-12-24 (findings
P0Ab-1 to P0Ab-6, P0Ab-12 and P0Ab-13; likewise not a human review and not
approved): `ps-render-corpus`, `ps-classification`, `ld-jcs-records`,
`ld-jcs-negative`, `ld-chains` and `vk-versions` are extended, and
`ps-normalisation` and `ps-final-check` are new.

## Common format

Every vector family lives in its own directory of the gateway repository:

```
vectors/<family>/
  MANIFEST.toml        family metadata and one entry per vector
  <vector-id>.json     inputs and expected outputs (or expected failure)
```

`MANIFEST.toml` keys (all required unless marked optional):

| Key | Meaning |
|---|---|
| `family` | The family id of this document (for example `ld-jcs-records`) |
| `spec` | The design section the family tests (for example `vault-and-ledger.md 2.4.2`) |
| `findings` | The finding ids the family serves |
| `producers` | Each producing implementation with name, exact version and source URL; at least two independent producers where the family says so |
| `generated` | Date of generation |
| `sha256` | Per vector file, the SHA-256 of the file as committed (so a reviewer can pin the set) |
| `negative` | For each negative vector, its failure class |
| `notes` (optional) | What the family does not cover |

Rules for every family:

1. **Synthetic only.** No vector carries real customer data, a real
   credential or a production key. Keys used to produce vectors are generated
   for the purpose, are labelled test keys, and their private halves are never
   committed to the CLI repository (this repository never reads or emits
   private-key material).
2. **Agreement.** Where the output is determined by the input (canonical forms,
   hashes, MACs, Ed25519 signatures), a positive vector is accepted into a
   family only when the producers listed for it agree byte for byte. Where it is
   randomised (encryption with a fresh key and IV, KEM encapsulation, ECDSA or
   hedged ML-DSA signatures), equal bytes are neither possible nor asked for
   (F36): each producer's output must open or verify in every other listed
   implementation, and the negative variants must fail in all of them. The
   manifest states which rule applies. A disagreement is recorded as
   an open question, not resolved by choosing one output.
3. **Negative vectors.** Each family has negative vectors, each with a named
   failure class that every consumer must report; a consumer that accepts a
   negative vector fails.
4. **Negative control.** Each family names a deliberately wrong consumer (for
   example an encoder that sorts keys but emits JSON numbers) that the vectors
   must reject; the family is incomplete until that control fails.
5. **Bounds.** Vector files are parsed with the same bounded parsers as
   production input; a vector larger than the family's stated bound is itself
   a negative vector.
6. **Pinning.** The handoff packet or the gateway repository's own review
   ledger pins the manifest hash that a reviewer saw.

## TLS families (TLS-01 to TLS-04)

TLS has no static vectors: the subjects are handshakes against live peers. The
specification is an interoperability matrix plus captured-transcript checks,
modelled on PLAN_1.0 workstream 04-06.

| Family | Findings | Subject | Peers | Pass condition |
|---|---|---|---|---|
| `tls-interop-hybrid` | TLS-03 | `strict-hybrid` leg negotiates X25519MLKEM768 (RFC 10024 section 7.1, codepoint 0x11EC) over TLS 1.3 | Candidate peers: OpenSSL 3.5 `s_server`, Go `crypto/tls` (the existing `tools/interop/go-tls` helper pattern), a rustls server with the aws-lc-rs provider; each at a pinned version | Handshake completes, the posture record names the group, and a captured ClientHello lists only approved groups in `supported_groups` and `key_share` |
| `tls-negative-classical` | TLS-03 | `strict-hybrid` leg against a classical-only server | The same peers configured with classical groups only | Connection denied, zero application-data records captured at the peer |
| `tls-negative-certs` | TLS-01 | Certificate validation | A local test CA issuing: wrong-hostname, untrusted-root, expired and CRL-revoked leaf certificates | Each rejected in every mode with zero application bytes; the test CA's private key stays in the test harness |
| `tls-resumption` | TLS-02 | Resumption and early data disabled | Peers that issue session tickets and accept early data | Every connection is a full handshake (`HandshakeKind::Full` or `FullWithHelloRetryRequest`), no early data, no ticket stored |
| `tls-inbound-server` | TLS-02 | The gateway as server: no ticket, no stored session, no early data, group list of the leg | A client that keeps tickets and session ids | No ticket is received and no resumption accepted; a client certificate revoked between two connections is refused |
| `tls-hrr` | TLS-03 | HelloRetryRequest path | A peer that answers the first ClientHello with a HelloRetryRequest for an approved group, and one that asks for a classical group | The first completes with the approved group; the second is denied |
| `tls-posture-legs` | TLS-04 | One posture record per actual connection | Each gateway leg's real or emulated endpoint | Exactly one record per connection, no content or credential canary |

Unverified: the exact peer versions that support X25519MLKEM768 at the time
the gateway repository pins them. That rustls 0.23.48 sends no classical key
share with a hybrid-only list was read in its source (matrix, TLS); the
`tls-interop-hybrid` capture repeats it for the pinned version.

## PS families (PS-01 to PS-05)

Surrogate identifiers are random, so no family fixes identifier values. The
families fix grammars, corpora and expected structural outcomes.

| Family | Findings | Content | Expected outcome |
|---|---|---|---|
| `ps-surrogate-grammar` | PS-05 | The tagged surrogate grammar of pseudonymization-dlp.md 2.2.1 as a formal grammar, with well-formed and malformed examples whose identifier part is a fixed placeholder pattern, not a drawn value | Consumers accept exactly the well-formed examples; malformed examples (wrong delimiter, short identifier, wrong alphabet) are plain text |
| `ps-render-corpus` | PS-03 | Original values with markup (`](`, `<img`, backticks, `*`, the pipe character, line breaks), URL schemes, `www.` prefixes, bidirectional controls and NUL, each placed next to links, autolinks, images, HTML, code and table cells, per supported renderer; includes the P98 autolink case | The typed parse after restoration has the same node structure as the surrogate-form parse; values that cannot be represented safely are refused; nothing is restored for an unknown renderer |
| `ps-stream-splits` | PS-04 | Responses as SSE event sequences, each split at every byte position, with surrogates, detector matches, URLs and constructs crossing the split; malformed streams (invalid UTF-8, over-long line, too many streams, too deep JSON, unclosed construct beyond its bound) | Released output equals the `buffer-full` output; malformed streams halt with zero held bytes released and record the limit's name only |
| `ps-binding-matrix` | PS-02 | Pairs of (minting binding set, presenting binding set) differing in one field at a time: tenant, project, session, workload, effective user, sink, purpose, policy bundle, expiry | Restoration only when every field matches and the current policy authorizes it |
| `ps-classification` | PS-01 | Policies that place `pseudonymize` or `tokenize` in `restricted`'s `declassifiable_by`, transform flows naming `credentials`, parts without detector hits, and `confidential` parts under a lowering flow whose categories are all covered, partly covered, unknown, or covered by a detector that did not finish (P0Ab-1) | Parser refuses the policies; the engine keeps `restricted`; `credentials` parts are denied; a silent detector never lowers a class; the class is lowered only in the case where every category is covered |
| `ps-normalisation` | PS-04, PS-05 | For each row of the normalisation table of pseudonymization-dlp.md 4.1, one text with the characters at the start, inside and at the end of a synthetic value; pairs of values that differ in one code point (lookalike letter, zero-width character, case, normal form) | The text for the comparison and the text that is released are each what the table says; the two values of a pair have two mappings |
| `ps-final-check` | PS-03, PS-04 | Responses with restored values and detector hits: wholly inside one restored span with the category of its mapping, inside with another category, inside with a credential category, touching an edge, and across the border to the model's text (P0Ab-3) | Only the first is an expected hit; each of the others halts with zero held bytes released |

The PS-01 family can be built today as `aegisq policy test` fixtures in this
repository's synthetic fixture format, because the parser and engine exist;
the rest wait for W1-12 and W1-20.

## LD families (LD-01 to LD-07)

| Family | Findings | Content | Producers | Expected outcome |
|---|---|---|---|---|
| `ld-jcs-records` | LD-04 | Intent, outcome and event records of every phase and of every event kind of vault-and-ledger.md 2.2; the genesis object of a stream and of the ledger (kinds `genesis` and `ledger-genesis`); the first record of a stream; every list with several entries in its stated order; the same policy file with one more space, whose `policy_hash` differs; checkpoint bodies built from given records, with a new, a quiet, an orphaned and a retired stream and an epoch change inside an interval (P0Ab-12); retention evidence; property-order cases with non-ASCII keys rejected by the schema; integer edges as decimal strings including `"0"`, `"9007199254740992"` and `"18446744073709551615"`; timestamps in the one RFC 3339 form; signer state exports and the ledger's genesis object; the exact hash input with each of the six domain tags of vault-and-ledger.md 2.4, and one object body hashed under two tags | At least two independent RFC 8785 implementations that agree, plus the record hash computed with an existing SHA-256 library | Consumers in Rust, Python and JavaScript reproduce each canonical form and hash |
| `ld-jcs-negative` | LD-04 | Duplicate property names, lone surrogates, JSON numbers in hashed objects, `null`, non-canonical integers (`"01"`, `"-1"`, 21 digits, above 2^64-1), a negative zero (`-0`, RFC 8785 erratum 7920), uppercase or wrong-length hexadecimal (`bad-hex`), unknown enumeration values (`bad-enum`), other timestamp forms, unknown properties, oversize objects, a list out of order or with an entry twice (`bad-order`), a field that the phase requires and that is missing (`missing-field`) or that it excludes (`unexpected-field`), a `field_path` with a member name that is not in the typed model, a `ts` with a fraction other than zero | Hand-written inputs (no computation needed) | Each rejected with its failure class; the negative control (sorted keys with JSON numbers) fails the integer vectors |
| `ld-chains` | LD-01, LD-03 | Valid chains and checkpoints, and tampered variants: one flipped byte, a removed middle interval, reordered records, a conflicting history for an anchored checkpoint, an older checkpoint presented with a newer trusted head, a truncated ledger with and without retention evidence, a ledger with a young and one with an old uncovered tail, one without checkpoints, a retirement with an open intent, an outcome for an intent that is not open while the number fits, and a stream of another ledger | Produced by the reviewed ledger writer and signer using the customer KMS emulator's existing signing operation | `ledger verify` result classes and exit status as vault-and-ledger.md 2.7.1 states for each |
| `ld-signatures` | LD-07 | Checkpoints signed with each algorithm of the strong profile's closed list, a checkpoint with a relabelled `sig_alg`, one whose key version is outside its validity window, one signed with a retired key and dated back into its window (with and without evidence time), one that verifies under a key other than the one it names, and retention evidence signed in the checkpoint namespace | Existing SSHSIG or DSSE tooling and the KMS emulator | Valid ones verify; the relabelled, out-of-window, wrongly named and wrong-namespace ones fail check 3; the backdated one fails with evidence and is `not checked` without |
| `ld-epochs` | LD-05 | Tag sets over several epochs with independent random epoch keys, with one epoch key destroyed | KMS emulator MAC operations | The destroyed epoch's tags are unverifiable, its neighbours verifiable |
| `ld-offline` | LD-06 | A ledger directory with no key files and records of schema version 1, one carrying `content_tag` | Hand-written | Offline verification reports `tag verification: not performed`; the `content_tag` record is rejected |

The JCS families come first: they need no G-CRYPTO approval of a new
construction, only of the record schema (C11), and they let the Rust, Python
and JavaScript consumers agree before any signer exists.

## VK families (VK-01 to VK-07)

| Family | Findings | Content | Producers | Expected outcome |
|---|---|---|---|---|
| `vk-envelope-e4` | VK-01, VK-05 | E4 objects: a KMS-wrapped data key per object or credential version, AES-256-GCM content with a 16-octet tag, with associated data naming tenant key, purpose, reference id and version; negative: a 12-octet tag, `aes-ICVlen` absent, a context and associated data that disagree | The reviewed envelope implementation (candidate: the AWS Encryption SDK, unverified) against a KMS emulator | Opens only with the matching associated data; moved ciphertexts fail (substitution negative vectors) |
| `vk-cms-kem` | VK-04, VK-05 | E1 objects as CMS AuthEnvelopedData (RFC 5083) with KEMRecipientInfo (RFC 9629) for ML-KEM (RFC 9936); experimental profile only, one recipient; negative: an object with a KMS recipient beside it, and an authenticated object presented as EnvelopedData (RFC 9709) | Two independent CMS implementations with RFC 9936 support (candidates: OpenSSL 3.5 `cms`, Bouncy Castle; support at pinned versions unverified) | Both producers' objects open in both consumers (encapsulation is randomised, so the bytes differ); the manifest labels the profile experimental; the negative objects are refused before decryption |
| `vk-manifests` | VK-04 | Authenticated manifests and their tampered variants: missing manifest, signer outside the allowed publishers, rolled-back version, part from another object version, missing part, recipient outside the policy, a policy signed by the publisher, another tenant's object, an unknown algorithm identifier, an old recipient inside and after a transition, a recipient removed for cause, an authorized rewrap | The reviewed manifest signer (C14) | Tampered variants refused; the rewrap accepted with every part digest unchanged |
| `vk-versions` | VK-02 | Credential version histories with an earlier record restored, store and version record restored together, a revoked version, an unreadable version record or freshness value, a counter one ahead of and one behind the record (P0Ab-13), and the state after a reconciliation in which the restored record lists as `previous` a version that the ledger shows as revoked (P0Ab-2) | Secret-manager emulator and the version record store | The restored records and the revoked version refused before use; the unreadable ones and every difference deny; after the reconciliation the revoked version is still refused and only versions confirmed by ledger and provider are usable |
| `vk-erasure` | VK-03 | Deployment inventories per granularity with backups, snapshots, KMS replicas and E1 recipients in each lifecycle state and in `deletion failed` and `state unknown`; imported key material and MAC keys of the tenant | Hand-written inventories | The reporter's state per inventory matches vault-and-ledger.md 1.10.2; never "erased" while a path remains |
| `vk-context-canary` | VK-02 | KMS request captures from the test suite | KMS emulator logs | No canary, principal name, e-mail address or prompt-derived value in any encryption context |
| `vk-release` | VK-07 | Attestation evidence and job approval records, including the approved image in another account with copied launch fields, and a replayed release | Vendor attestation test material only (P2) | Release refused in both cases; design-only until P2 |

The NIST SP 800-38D limits are tested by counting (AT-13), not by vectors: no
family fixes nonces. What is counted is one message per data key, inside the
invocation budget of the implementation's IV construction; an implementation
that splits a message into frames makes several AES-GCM invocations under one
key (F24).

## What the reviewer checks

- Each family's producers are maintained implementations at pinned versions,
  and at least two agree where the family requires it.
- No family's generation step implements a primitive, a KDF, a combiner or a
  wrap; it calls the producers' public interfaces only.
- Every finding has at least one family or, for TLS, a matrix entry; every
  family has negative vectors and a negative control.
