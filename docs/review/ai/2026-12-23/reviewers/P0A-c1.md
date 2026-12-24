# P0A-c1: cryptographer, first independent reviewer (AI review) of the P0a design documents

Nothing here is an audit or a certification. It is a design-text review; no gateway, vault or ledger code exists to test.
Abbreviations: V = docs/design/vault-and-ledger.md, ARCH = privacy-architecture.md, DLP = pseudonymization-dlp.md, TM = privacy-threat-model.md, MX = P0A_REMEDIATION_MATRIX.md, ATP = P0A_ADVERSARIAL_TEST_PLAN.md, TV = P0A_TEST_VECTORS.md.

## Read

All 11 hashes in docs/review/P0A_HANDOFF.md match (`sha256sum -c`: 11 of 11 OK). Handoff itself: b615f7686a034d82f242a289fef09f73b1d6329d436f117bf6b1d99e5a543a8e.

| File | SHA-256 | Lines read |
|---|---|---|
| docs/design/vault-and-ledger.md | c2e06665b0cdc649a3801ea6dee7deb11746694ed384e6dfbc5be8e18dfb9652 | all 918 |
| docs/design/privacy-architecture.md | 4c9457da5dd21905adc9ea7c119cfc0ec87a546737d4e9cc0dc7d67f425be83e | 590-911 of 1043 (section 11) |
| docs/design/pseudonymization-dlp.md | 83fe0831105c1974b097c70c32742a6976aa276aaf0c37ec3604ba567ae6a8e5 | 68-339, 440-500, 593-636, 1198-1302 of 1302 |
| docs/design/privacy-threat-model.md | 1577bc7331361ebb7bc5f6159c6070c038cd1df912a80a3896c908d881256c63 | rows P12, P61-P66, P68, P69, P82, P83, P85, P91-P93, P96, P97, P100, P110-P123 only |
| docs/review/P0A_REMEDIATION_MATRIX.md | 729556c04a5f786a5fbc97696d8b73dc0af76266294d14803ee367ad0f02c332 | 1-283, 471-1111 of 1111 |
| docs/review/P0A_CRYPTO_SECURITY_REVIEW.md | 5b5c27f1d0525aae984ee8bb97e7811644a79884ce490dd182c5d101d90c09f4 | all 139 |
| docs/review/P0A_TEST_VECTORS.md | b05e4b62ea925f1a18154ad799258a18ce0b3a4e292c5a75b2850d625c8f7d5c | all 133 |
| docs/review/P0A_ADVERSARIAL_TEST_PLAN.md | e20613c47e6a7683d86f14d6799cb39692a2b46d59fe58ea4c83ec3d6c5ae112 | all 116 |
| docs/PLAN_2.0.md (context, not in the hash table) | 4c1208fc36a42f8bdec917f6cd2bba40d165a176df70081e1a6b6aba839f405a | headings, 527-565, 597-617, W2/W3 tables |
| docs/design/data-policy.md, docs/design/aibom.md, docs/review/p0a-owner-design-review-2026-12-13.md | hashes match the handoff | not read |

### Standards opened, and what they say about the load-bearing claims

| Source | Result |
|---|---|
| RFC 10024 | Exists (August 2026, Standards Track). Section 7.1: X25519MLKEM768 = 4588 (0x11EC), Recommended Y. 7.2 SecP256r1MLKEM768 = 4587 and 7.3 SecP384r1MLKEM1024 = 4589, both Recommended N. Verified |
| RFC 9954 | Informational. Key shares of *different* algorithms "MUST be generated independently"; same-algorithm reuse across entries allowed; downgrade only if a party "is willing to downgrade". Verified |
| RFC 9846 (obsoletes RFC 8446) | 4.3.9: with `psk_ke` the server MUST NOT supply a key_share, with `psk_dhe_ke` both must. 4.2.3: a client that receives TLS 1.2 or below must check the last 8 bytes of ServerHello.random and abort with illegal_parameter. Verified; closes MX:84 |
| rustls 0.23.48 source (local crate) | `client/hs.rs` near line 300: the second (classical) key share is added only if `find_kx_group` finds that group in the provider. A hybrid-only provider therefore sends one hybrid share. `client/tls12.rs` near line 65 checks the downgrade sentinel. Read, not executed; closes MX:94 on paper, the planned test should stay |
| NIST SP 800-38D (2007) | 5.2.1.1 (2^39-256 bits), 5.2.1.2 (tags of 128, 120, 112, 104, 96 bits; one fixed tag length per key), 8 (2^-32), 8.1 (fresh key), 8.2.2 (random field at least 96 bits), 8.3 (at most 2^32 invocations over all instances). As cited |
| SP 800-38D revision status | First pre-draft call 2025-01-06; second pre-draft call 2026-06-01 ("there is no actual draft document available"). It will remove tags under 96 bits and asks which sizes to keep. No changed invocation limit is published. Closes MX:844 |
| RFC 5083, 5084, 9629, 9936 | As cited. RFC 5084 3.2: `aes-ICVlen ... DEFAULT 12`, "A length of 12 octets is RECOMMENDED". RFC 9629 section 7: "KEM algorithms do not provide data origin authentication" |
| RFC 9709 (not cited by the design) | Section 1: an AES-GCM or AES-CCM AuthEnvelopedData object can be turned into an AES-CBC EnvelopedData object that a victim decrypts as an oracle; the mitigation is id-alg-cek-hkdf-sha256 |
| RFC 9180 | 5.1.1, 5.1.3, 7.1, 9.1.1, 9.1.3, 9.7.2, 9.7.3, 9.7.4 as cited, with the nuance in P0A-c1-14 |
| RFC 8785 and errata; RFC 7493 2.2 | 3.1, 3.2.2.2, 3.2.2.3, 3.2.3, 3.2.4, 5, App. D and G as cited. Errata 7920 (-0) and 6292 (editorial reference) do not affect a schema without JSON numbers; closes MX:538 |
| RFC 6962 2.1; RFC 9162 | 0x00 leaf and 0x01 node prefixes confirmed; RFC 9162 is Experimental and obsoletes 6962. Verified |
| RFC 5869 3.1-3.2; RFC 9794 (Informational, June 2025) | Opened; the design does not depend on them. HKDF-from-root is correctly rejected (V:576) |
| SP 800-88r2 (Sept 2025) 3.2.2-3.2.5 | CE "should not be trusted on ISM that have been backed up or escrowed" without high confidence in how keys were handled outside; "all copies of the target cryptographic keys must be able to be sanitized"; error conditions must be reported. Not cited by the design; its recovery-path inventory points the same way |
| SP 800-57pt1r5 5.3.6 | Symmetric authentication key: originator-usage period of no more than two years recommended. Monthly epochs fit. Not cited by the design |
| SP 800-227 4.6.2; SP 800-56Cr2 (revision appendix) | Combiners approved if at least one input secret comes from an approved KEM or 56A/56B scheme; Z' = Z \|\| T allowed. Not cited by the design; relevant to E3 |
| SP 800-108r1, FIPS 203, FIPS 204 | Opened and searched, not read in full. Not cited by the design |
| LAMPS composite ML-KEM | draft-ietf-lamps-pq-composite-kem-24 is with the RFC Editor (final review); draft-ietf-lamps-cms-composite-kem-04 is in the RFC Editor queue. No RFC yet, so E3 "after publication" stands. Updates MX:855 |
| AWS KMS, deleting keys | Deletion is irreversible, also for a symmetric key with imported material; deleting only imported *material* is reversible; replicas survive; CloudTrail records an entry when the key is actually deleted. Closes the AWS part of MX:853 |
| AWS KMS, GenerateMac CloudTrail example | The logged request parameters are `macAlgorithm` and `keyId`; no message. Example only; narrows MX:551 and V:565 for AWS |
| Azure Key Vault key types | Standard vaults have RSA and EC keys only, so wrapKey is RSA; AES (oct-HSM) wrap needs Premium or Managed HSM |
| AWS Encryption SDK format and suites | See P0A-c1-2 |

Not verified (not opened): RFC 9334, 5280, 9525, 3161; the X-Wing and HPKE ML-KEM drafts; TDX, SEV-SNP and NVIDIA field semantics; Google Cloud KMS and Azure logging of AAD and destruction reporting; AWS Encryption SDK for Rust version; OpenSSL 3.5 and Bouncy Castle RFC 9936 support; SSHSIG with ML-DSA.

### Numeric checks (run in Python)

n(n-1)/2^(b+1), b = 128: n = 2^32 gives 2.71e-20 = 2^-65.0; n = 10,000 gives 1.469e-31. Both match DLP:208-209. At 64 bits, n = 2^32 gives about 0.5, so the move from 64 bits matters. 26 base32 characters carry 130 bits. 2^39-256 bits is about 64 GiB. The largest u64 has 20 digits. All correct.

## Verdicts

| Path | Verdict (crypto role) | Reason |
|---|---|---|
| docs/design/vault-and-ledger.md | changes requested | Medium findings 1, 3-7 |
| docs/design/privacy-architecture.md, section 11 only | accept as design | Group list, no-fallback rule and resumption-off are right; one low state-machine gap (15) |
| docs/design/pseudonymization-dlp.md, section 2.2 only | accept as design | 128-bit CSPRNG ids and the bound are right; low items 12, 13 |
| docs/design/privacy-threat-model.md, listed rows only | changes requested | P116 claims retired keys are handled; that is false until finding 6 is fixed. The other rows are fair |
| docs/review/P0A_ADVERSARIAL_TEST_PLAN.md | changes requested | AT-09 has a criterion no external-KMS signer can meet (5); gaps in 16 |
| docs/review/P0A_TEST_VECTORS.md | accept as design | Low follow-ups from 8 and 2 |
| docs/review/P0A_REMEDIATION_MATRIX.md | accept as design, for the lines read | Corrections match the design text; honest about unverified rows |
| docs/review/P0A_CRYPTO_SECURITY_REVIEW.md | accept as design | One wrong count (18) |
| data-policy.md, aibom.md, p0a-owner-design-review-2026-12-13.md | not reviewed | Not read |

### G-CRYPTO items, each decided separately

| Item | Decision | Why, or what is missing |
|---|---|---|
| C1 | changes requested | One key per immutable unit is the right direction. Missing: tag length (1), the per-implementation invocation rule (2), a version record that really resists rollback (4). Recommended: the CMS profile or a plain single-shot AEAD for the built-in store; the AWS Encryption SDK (committing suite) is acceptable if rule 3 is reworded |
| C2 | changes requested | AWS layout acceptable. Azure `wrapKey` is RSA on Standard vaults and binds no context (3b). Google and Azure AAD and logging unverified |
| C3 | changes requested | Tag length (1), "beside" in E1 (3a), CMS downgrade attack (9). K1 or K2 is still open; K1 recommended, because K2 takes a KEK out of the KMS |
| C4 | accept as design direction | E3 only from a published composite; E2 deferred with a correct security statement. The definition is not an RFC yet |
| C5 | undecidable from the text | No construction is given. Needs segment IV layout, final-segment flag, segment order binding, budget and truncation handling. The interim split-object rule is acceptable |
| C6 | undecidable from the text | V:293 only names the procedure. Needs ordering of manifest and object updates, an overlap rule and crash states (10) |
| C7 | accept as design direction | Recipient rule, no-root rule, tenant default and inventory are right. Before implementation: failure transitions and imported keys (11) |
| C8 | changes requested (P2) | Two different report-data definitions (14). The approval record is independent of the launcher if its signing identity is |
| C9 | changes requested (P2) | Sender-authentication rule is right, but Auth mode cannot be combined with the ML-KEM KEMs listed (14). No suite is given, so the suite is undecidable |
| C10 | accept as design direction | HMAC-SHA256, injective length-prefixed encoding, independent random epoch keys and the corrected ratchet direction are right. Wording fix 17 |
| C11 | changes requested (small) | JCS restrictions accepted. The exact hash input and domain tags are not fixed (8), and golden vectors need exact bytes |
| C12 | changes requested | Signing order and crash recovery (5); unchecked time, epoch and key fields (6); bootstrap and restore (7) |
| C13 | accept as design direction | Trusted head, freshness window, never trusting the first checkpoint, and retention evidence are right. Depends on 6 for the time used and on the clarification in 18 |
| C14 | changes requested | Current-version record (4); no algorithm identifiers and no consumer-visible administrator authorisation (10b) |
| Surrogate randomness source | accept as design direction | 128 bits from the OS CSPRNG, uniqueness enforced in the namespace. Items 12 and 13 are low |

## Findings

### P0A-c1-1: AES-GCM tag length is never fixed, and the cited CMS standard defaults to 96 bits
Severity: medium. V:64, V:79-87, V:205-216, V:863-865.
- Scenario: an implementer follows V:201 and RFC 5084. Section 3.2 there says `aes-ICVlen DEFAULT 12` and recommends 12 octets, so objects get 96-bit tags; another producer uses 16. The limits table omits tag length, although SP 800-38D 5.2.1.2 requires one fixed tag length per key.
- Observed: no tag length anywhere in the designs, matrix or vectors (searched). Expected: a stated value and rejection of others.
- With 1 GiB parts the GCM forgery bound per attempt is about 2^-70 at 96 bits and 2^-102 at 128 bits (computed). This is a loss of margin, not a break.
- Verified: text search, standard read, arithmetic.
- Fix: require a 16-octet tag, encoded explicitly (`aes-ICVlen` 16), reject every other value on open, and add a golden and a negative vector.

### P0A-c1-2: The named candidate library cannot satisfy "one AES-GCM encryption per data key"
Severity: low. V:74, V:91, V:436, ATP:57, TV:115.
- Scenario: C1 picks the AWS Encryption SDK. Its format computes a header authentication tag and encrypts each frame separately under the same derived key, with deterministic IVs; AWS says to use framed data whenever possible and keeps non-framed for legacy use. AT-13, which counts exactly one encryption per data key, then fails a correct build.
- This use is safe under SP 800-38D 8.2.1; the rule and the test are what is wrong for this candidate.
- Verified: AWS format and suite pages read.
- Fix: state the rule as "one message per data key, with the invocation budget and IV construction of the chosen implementation". If this SDK is chosen, require a key-committing suite.

### P0A-c1-3: Envelope profiles contradict their own security statements
Severity: medium.
- (a) V:275 lets E1 stand "beside or instead of the KMS recipient". Beside it, the object has one KMS and one ML-KEM recipient for one content key, which is exactly E2 (V:276), deferred because it bypasses the KMS policy and defeats shredding. Test 7 (V:440) must refuse E2 and accept E1, so the same object is both. V:211-212 is ambiguous too.
- (b) V:274 and V:194 say E4 has no asymmetric step. V:187 allows Azure `wrapKey`. Azure Key Vault Standard has only RSA and EC keys, so that wrap is RSA-OAEP: recorded wrapped keys are exposed to a later quantum attack, and there is no AAD, so the context binding of V:193 and test 1 fails. The text says "to confirm per vendor"; for Azure Standard the answer is no.
- Verified: reasoned from the text; Azure documentation read.
- Fix: define E1 as the ML-KEM recipient only. Define E4 as requiring a symmetric AES-256 KMS key, refuse RSA wrapping keys at configuration, and bind tenant, purpose, object and version in the content AAD where the KMS has no context.

### P0A-c1-4: A signature is offered as a basis for a "rollback-resistant" version record
Severity: medium. V:101 ("or on a signature by a separate identity"), used again at V:264.
- Scenario: an attacker with write access to the store restores last month's credential record together with last month's signed version record. The signature verifies, versions and digests agree, and the revoked credential or old model is used. That is the attack VK-02 and test 2 are meant to stop.
- Observed: signature given as an alternative to access control. Expected: a freshness source.
- Verified: reasoned. The compare-and-set store with access control does resist this; the signature alternative alone does not.
- Fix: require a store the attacker cannot rewrite, or a signature plus a freshness anchor (a monotonic counter, or the head in a separate account). Add a negative control that restores both records together.

### P0A-c1-5: The signer's atomic commit cannot be achieved with an external KMS, and recovery is undefined
Severity: medium. V:675, V:690-691, V:703, V:705; ATP:53.
- Scenario A: KMS `Sign` succeeds, then the signer crashes or the KMS response is lost before the state commit. State is unchanged, yet a signature was made. The writer "retries with a corrected checkpoint" (V:705), and a second body is signed for the same number, against V:676.
- Scenario B: state is committed first and `Sign` then fails. The state names a checkpoint that has no signature.
- Scenario C: the response to the writer is lost. The same number with the *same* body fails invariant 2 (V:671) and gives `Rejected`, so the writer never gets the stored signature.
- The first signature in A was not released, so exploitation needs a leak of it. The stated invariant and the AT-09 criterion ("never leaves a signature without state") are still false as written.
- Verified: reasoned through each ordering.
- Fix: add a `Prepared` state. Durably record (number, body hash) first, then call KMS for that body only, then commit the signature, then release. On restart resume that body only. Return the stored signature for an identical resubmission. Reword AT-09 to "no second body is ever submitted to KMS for a prepared number".

### P0A-c1-6: Nobody checks the checkpoint's time, epoch or key fields, so validity windows can be avoided
Severity: medium. V:638-646, V:668-678, V:712-713, V:740; TM P116.
- Scenario: a retired P-256 key is compromised. The attacker signs a checkpoint with `wall_time` inside the old window. V:713 says a retired key "cannot sign checkpoints dated after its window", but the date is the attacker's choice. The verifier text does not say which time the window is compared with.
- Also: the nine signer invariants do not cover `wall_time`, `epoch`, the policy-hash set, `sig_alg`, `signing_key_id`, `signing_key_version` or `hash_alg`, so a compromised gateway chooses them. The newest checkpoint has no referenced timestamp evidence yet (V:648). V:291 says a new key is "announced in a signed checkpoint", but the body has no field for that.
- Anchoring and the trusted head limit this under `strong`; `basic` has no such limit.
- Verified: reasoned from the field and invariant lists.
- Fix: the signer sets or checks these fields (time monotonic with bounded skew; key and algorithm equal to its configuration). The verifier compares the window with the timestamp-evidence time, and reports `not checked` without evidence. Add a key-announcement field, and a backdated-checkpoint vector.

### P0A-c1-7: Signer bootstrap and restore from backup are undefined
Severity: medium. V:670-678, V:772.
- Scenario: the signer's storage is restored from a backup taken at checkpoint 100 while 120 is anchored. All invariants hold for a new 101, so the signer signs a fork of its own history. Invariant 8 looks only for anchored hashes it did not sign, and runs as monitoring, not as a precondition.
- Also undefined: how the first checkpoint is accepted, and "the genesis value" of `prev_checkpoint_hash` (V:772).
- Verified: reasoned.
- Fix: before signing after any start, reconcile with the anchor store and halt if it is ahead or unreachable. Define checkpoint 1 and the exact genesis value. Add a restore test.

### P0A-c1-8: Hash and signature inputs are not fixed to exact bytes
Severity: low. V:588, V:596, V:617-625; TV:100-101.
- V:588 leaves the tags "(fixed-length or length-prefixed)". No tag is given for retention evidence or the signer state export, although V:596 says both are hashed or signed. The bytes signed for a checkpoint (canonical body or its hash) are not stated, and retention evidence shares the `aegisq-ledger` namespace with checkpoints. Vector negatives include uppercase hexadecimal, but the failure-class list (V:625) has no class for it.
- The three existing tags followed by `{` cannot collide, so this is missing definition, not a found collision.
- Verified: reasoned.
- Fix: list one literal tag per object kind with its terminator, state the signed bytes, use a separate namespace or a `kind` field for retention evidence, and add the failure class.

### P0A-c1-9: E1 objects are open to the CMS AEAD-to-CBC conversion attack
Severity: low (experimental profile). V:201-203, V:275, V:865.
- Scenario: RFC 9709 section 1. An attacker turns an intercepted AES-GCM AuthEnvelopedData object into an AES-CBC EnvelopedData object for the same recipient. The vault forbids EnvelopedData, but E1 is meant for recipients outside the KMS domain using general CMS tools, which may accept it and reveal the result.
- Verified: RFC 9709 read; not reproduced against a CMS tool.
- Fix: use id-alg-cek-hkdf-sha256 (RFC 9709) for E1 if library support exists, or require recipients to verify the manifest and refuse EnvelopedData. Record it under C3.

### P0A-c1-10: Rewrap and manifest gaps
Severity: low. V:253-266, V:293, V:443; ATP:60.
- (a) Test 10 requires an interrupted rewrap to open "under the old or the new recipient set, both inside the policy". When the new policy removes a recipient, rule 2 (V:264) refuses the old set, so the object cannot be opened until the rewrap finishes.
- (b) The manifest has no signature, hash or digest algorithm identifier, although model artefacts are long-lived and the ledger has these fields. Rule 3's administrator authorisation is a ledger event the consumer never checks, so a compromised publisher key can widen recipients alone (TM P120 admits the publisher residual).
- Verified: reasoned.
- Fix: define an overlap (previous policy version accepted until the rewrap is confirmed) and crash states; add algorithm fields; carry the administrator's signature on the policy inside the manifest.

### P0A-c1-11: Erasure lacks failure transitions and omits key material held outside the KMS
Severity: low. V:313-319, V:325-347.
- No transition covers: scheduling refused, KMS unreachable, key state unknown, or a deletion that never completes.
- The recovery paths omit imported or escrowed key material. An RSA-OAEP wrap under an imported Azure key (3b) can be opened by anyone who kept the original private key. In AWS, deleting only the imported material is reversible and must not count as `destruction confirmed by KMS`. AWS symmetric KMS keys that are fully deleted are not affected.
- Verified: AWS page read; the Azure case is reasoned.
- Fix: add `deletion failed` and `state unknown`, both reported as `erasure incomplete`. Add "key material imported from or escrowed outside the KMS" to the inventory. For AWS, take the CloudTrail deletion entry as the confirmation.

### P0A-c1-12: The retire-on-match rule treats every echo of a surrogate as a collision
Severity: low. DLP:196-202, DLP:330, DLP:489.
- Scenario: a surrogate that was not restored (uncleared sink, inside a URL) comes back in the next turn's history, or a tool that got it as an opaque id returns it. With 128-bit ids a match is an echo, not chance. The mapping is retired and later mentions stay as tokens; injected content that repeats surrogates can do this on purpose.
- Confidentiality is not affected. The effect is lost restoration.
- Verified: reasoned.
- Fix: for tagged 128-bit surrogates treat a match as an echo and keep the mapping (authorisation still decides restoration). Keep retirement for format-shaped surrogates.

### P0A-c1-13: Surrogate encoding and RNG failure are not specified
Severity: low. DLP:122-141, DLP:192-197.
- "A lower-case base32 alphabet" is not named. The example `k7f3q2m9` contains `9`, which RFC 4648 base32 lacks, and "about 41 bits" is base-36 arithmetic (8 base32 characters are 40 bits). 26 characters carry 130 bits, so the 2 spare bits need a rule. Nothing says what happens if the CSPRNG fails or if redraws repeat.
- Verified: computed.
- Fix: name the alphabet, require zero spare bits, deny or redact on an RNG error, and treat more than one consecutive collision with a live or retired identifier as an RNG failure.

### P0A-c1-14: Attested key release has inconsistent bindings (P2, design-only)
Severity: low. V:371-372, V:393, V:401, V:408, V:870.
- The report-data formula in V:372 and in the C8 row omits the approval-record digest and job nonce that V:401 says it covers.
- V:393 offers HPKE Auth mode, but V:371 lists ML-KEM-768 and hybrid KEMs. RFC 9180 5.1.3 limits Auth mode to KEMs with AuthEncap and AuthDecap, and 7.1 registers only DHKEMs. V:408 also reads as if key-compromise impersonation were limited to DHKEM; 9.1.1 says some forms remain even with a resistant KEM.
- Verified: standard read.
- Fix: one normative formula with all fields. Require the vault signature over (enc, ct, info, aad), and allow Auth mode only with a DHKEM suite.

### P0A-c1-15: The TLS state machine has no transition for a connection that fails while in use
Severity: low. ARCH:822, ARCH:834.
- `InUse` leaves only on "response complete" or invalidation. A reset, a TLS alert, a bad record or an EOF without close_notify in mid-response has no state, so nothing forbids returning the connection to the pool or treating a truncated response as complete.
- Verified: reasoned from the diagram and table.
- Fix: `InUse ──I/O error, alert, or EOF without close_notify──► Failed ──► Closed`, never pooled, outcome `upstream-error`.

### P0A-c1-16: Test-plan and plan-order gaps
Severity: low. ATP:53-54, 57-58, 75; docs/PLAN_2.0.md:529-546, 601-604.
- AT-10's negative control exercises only truncation; it needs one that ignores the freshness window and one that accepts a backdated checkpoint.
- AT-14 has no failed-deletion or imported-key case. AT-22 has no "E1 with KMS recipient" case. AT-19's fixed-seed control does not exercise redraw or retirement; inject a colliding generator. AT-12 needs the joint-restore control of P0A-c1-4. AT-09 as in P0A-c1-5, AT-13 as in P0A-c1-2.
- Order: W1-10 implements the intent and outcome records of V 2.2.1 (part 2), but its "Depends on" names only part 1. AT-08, listed as W1-10 acceptance, checks the next checkpoint, which exists only after W1-21. If tag keys are vault-wrapped rather than KMS-held, W1-21 also needs custody that arrives with W2-01.
- Verified: read.
- Fix: add part 2 to W1-10's dependencies, split AT-08, and require KMS-held MAC keys for W1-21.

### P0A-c1-17: Keyed-tag secrecy is overstated
Severity: low. V:579, V:805, also V:571.
- "Others learn nothing beyond equality within an epoch" and "they cannot" are too strong. The class has four values: tag frequencies, or one record whose class is known from context, reveal the class of every record in that epoch without the key. V:580 states the equality leak but not this consequence.
- Verified: reasoned.
- Fix: say that non-holders cannot test a guess directly, but that frequencies and known records can reveal low-entropy values within an epoch.

### P0A-c1-18: Stale or inconsistent statements
Severity: info.
- V:89 cites only the 2024 SP 800-38D notice; the current step is the second pre-draft call of 2026-06-01.
- P0A_CRYPTO_SECURITY_REVIEW.md:103 and docs/PLAN_2.0.md:601 say six verifier result classes; V:752-760 lists seven.
- V:756 does not say whether `anchor verified` covers every checkpoint or only the newest. For timestamp evidence this matters.

## Questions answered

1. **Group list and no classical fallback (ARCH 11.3, 11.4): correct.** X25519MLKEM768 is 0x11EC and Recommended Y in RFC 10024 7.1. Keep SecP256r1MLKEM768 out unless a peer needs it (Recommended N; not weaker for that reason alone). A server cannot select a group never offered (ARCH:695-698). In rustls 0.23.48 source a hybrid-only provider sends no classical share.
2. **Does turning off resumption, tickets and 0-RTT remove TLS-02? Yes, for the PSK and replay concerns**; pool reuse is handled separately by 11.6. A later `psk_dhe_ke` proposal needs the list at ARCH:746-755 plus: a maximum PSK age, a record of the original authentication and a re-check of certificate validity and revocation, single-use tickets, and a statement that the server's ticket-key handling is outside the client's control.
3. **PS-05, 128 bits: acceptable** (DLP:128-141, 192-213; numbers above). A shorter id would need a stated per-namespace and lifetime count, a target probability, the chance of a match with model output, and proof that no code treats the id as a secret. 64 bits reaches about 0.5 at 2^32 ids overall, though namespace isolation makes cross-session collisions harmless.
4. **VK-01, 1.3.1: yes, one key per immutable unit removes the nonce hazard**; the limits are quoted correctly. Implementation choice under C1 above; findings 1 and 2.
5. **VK-03, 1.10.1-1.10.2: mostly.** The five states and their claims are right. Missing paths and failure transitions: finding 11. Caches, replicas, HSM backups and E1 recipients are named (V:315, V:333).
6. **VK-04, VK-05, 1.8.1-1.8.2: right structure**, E4 as default and E2 deferred are right. Findings 3, 4, 9, 10.
7. **VK-07, 1.11: the approval record is independent evidence** if its signer is neither launcher nor provider (V:399). RFC 9180 limits are recorded correctly except the nuances in 14. It should stay design-only.
8. **LD-03, 2.7-2.8: yes, a rolled-back or truncated ledger cannot pass `strong`** when the head comes from the anchor store within the window (V:757, 762, 769, 772). Finding 6 affects the time used.
9. **LD-04, 2.4.1-2.4.2: the restrictions are sufficient**, and the integer rule is right (RFC 7493 2.2, RFC 8785 App. D). Finding 8 for the hash input.
10. **LD-05, 2.3: the ratchet text is now right.** Keeping a newer key does not block shredding an older epoch; keeping an older key does block shredding a newer one. Independent keys are the better choice.
11. **LD-07, 2.5.1-2.5.4: signed identifiers are right but not sufficient** until someone checks them against a trusted time (finding 6). The migration plan (keep classical, add a witness) is sound.
12. **Threat rows:** P12, P63, P68, P69, P82, P83, P85, P91-P93, P96, P97, P110-P115, P117-P123 describe the constructions fairly. P116 overclaims (finding 6). P92 and P118 inherit finding 4 if the signature option is used, P111 inherits findings 5 and 7, and P121 inherits finding 3a.
13. **Both reviewers, matrix against design:** corrections match for the lines read. **Unverified rows:** settled here: MX:84, 94 (by source reading), 281, 538, 543, 844, the AWS part of 853, the status in 855, and 551 for AWS by example. Still to verify before acceptance: Google and Azure in 853 (C2, C7), and 856 if that library is chosen (C1). Row 857 only before P2. MX:93, 279 and 280 are not load-bearing.
14. **Both, state machines:** missing failure transitions in the TLS connection (15), checkpoint acceptance (5, 7) and erasure (11). Mapping lifecycle, response release, intent/outcome and credential cache: none found missing. The intent diagram omits a crash in `IntentDurable`, but V:528 covers it.
15. **Both, tests and order:** finding 16. Otherwise the negative controls exercise the failure they name.

## Considered and rejected

- Random IV under a fresh key: no collision risk with one message per key.
- Hybrid secret order (ML-KEM first) against SP 800-56C "Z || T": SP 800-227 4.6.2 approves the combiner if any one input is approved, and the design makes no FIPS claim.
- rustls reusing its X25519 share in both entries under `prefer-hybrid`: RFC 9954 allows reuse for the same algorithm.
- Domain-tag collisions between record, genesis and checkpoint: impossible with the current literals.
- GCM not being key-committing as a separate finding: the publisher is already trusted to choose content, so only a malicious publisher benefits. Noted under finding 2.
- Imported AWS symmetric key re-creating a deleted key: AWS documents that it cannot decrypt the old ciphertexts.
- Predictable surrogates as a confidentiality break: possession grants nothing (DLP:131-136).
- HMAC as PRF for tags, SHA-256 chains and P-256 for now: appropriate, with the migration path stated.

## Not checked

- data-policy.md, aibom.md, the owner's review input, MX:284-470 (PS-01 to PS-04), and the parts of ARCH, DLP and TM outside the ranges above.
- The standards listed as not verified above. FIPS 203, FIPS 204, SP 800-108 and SP 800-227 were not read in full.
- No code was run except the arithmetic. The rustls conclusions come from reading source, not a captured ClientHello.
- Vendor behaviour other than the pages named; latency and cost; legal erasure requirements; whether any candidate library implements the profiles.
- Security-engineering (G-SEC) questions, which belong to the other role.
