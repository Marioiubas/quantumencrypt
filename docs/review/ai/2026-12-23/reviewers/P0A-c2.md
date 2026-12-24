# P0A-c2: cryptographic protocol designer, second independent reviewer

Agent-written review input. It approves nothing and is not a ledger entry.

## Read

All 11 document hashes in the handoff table match the pinned tree.

| File | SHA-256 | Lines |
|---|---|---|
| docs/review/P0A_HANDOFF.md | `b615f7686a034d82f242a289fef09f73b1d6329d436f117bf6b1d99e5a543a8e` | all 210 |
| docs/design/vault-and-ledger.md | `c2e06665b0cdc649a3801ea6dee7deb11746694ed384e6dfbc5be8e18dfb9652` | all 918 |
| docs/design/privacy-architecture.md | `4c9457da5dd21905adc9ea7c119cfc0ec87a546737d4e9cc0dc7d67f425be83e` | 1-35, 120-330, 470-910, 995-1043 |
| docs/design/pseudonymization-dlp.md | `83fe0831105c1974b097c70c32742a6976aa276aaf0c37ec3604ba567ae6a8e5` | 68-637, 1139-1302 |
| docs/design/privacy-threat-model.md | `1577bc7331361ebb7bc5f6159c6070c038cd1df912a80a3896c908d881256c63` | only rows P12, P63, P68, P69, P82, P83, P85, P91-P93, P96, P97, P100, P102, P110-P123 |
| docs/review/P0A_REMEDIATION_MATRIX.md | `729556c04a5f786a5fbc97696d8b73dc0af76266294d14803ee367ad0f02c332` | 1-1111; table cells longer than about 1,200 characters cut |
| docs/review/P0A_ADVERSARIAL_TEST_PLAN.md | `e20613c47e6a7683d86f14d6799cb39692a2b46d59fe58ea4c83ec3d6c5ae112` | all 116 |
| docs/review/P0A_TEST_VECTORS.md | `b05e4b62ea925f1a18154ad799258a18ce0b3a4e292c5a75b2850d625c8f7d5c` | all 133 |
| docs/review/P0A_CRYPTO_SECURITY_REVIEW.md | `5b5c27f1d0525aae984ee8bb97e7811644a79884ce490dd182c5d101d90c09f4` | all 139, long cells cut at 600 characters |
| docs/review/p0a-owner-design-review-2026-12-13.md | `8e6c1a66e5a5270e4795c3cd8493e5a4989481753cad4dba128b4a3699c54e30` | part, long paragraphs cut |
| docs/design/data-policy.md | `ee37fff9817e012036a6866785876b1b87e8b50c7658d8b95f0ebe6e29aa57be` | keyword matches only |
| docs/design/aibom.md | `2254c42f9bd5e7b9901b28c94f74447c0ad9afee769aaf6178035336e2614949` | keyword matches only |
| docs/PLAN_2.0.md | `4c1208fc36a42f8bdec917f6cd2bba40d165a176df70081e1a6b6aba839f405a` | 525-562 and keyword matches |
| docs/design/signing.md | `12dbcf1ba848f59dbd3578734823e0b88d51335a6c2d71e560ac84fa3649717b` | all |

Primary sources read (relevant sections): SP 800-38D; RFC 10024, 9846, 9936, 9629, 9180, 8785 and its errata, 5083, 5084, 9709, 4998; draft-ietf-hpke-pq-05, draft-ietf-hpke-hpke-04; AWS KMS pages on encryption context, key deletion, HMAC keys, Sign and CloudTrail GenerateMac; Google Cloud KMS key states; AWS Encryption SDK message format; rustls 0.23.48 source.

## Verdicts

| Path | Verdict (crypto role) | Reason |
|---|---|---|
| docs/design/vault-and-ledger.md | CHANGES REQUESTED | Core choices are sound; findings 1-4, 6-12 need design text |
| docs/design/privacy-architecture.md | CHANGES REQUESTED | Finding 14. Strict group list and no-fallback rule accepted |
| docs/design/pseudonymization-dlp.md | APPROVE (sections 2.2.1, 2.2.2 only) | 128-bit specification accepted; finding 21 is low |
| docs/design/privacy-threat-model.md | CHANGES REQUESTED | P92/P118, P93/P102, P97, P111, P116, P119, P120 follow findings 6, 14, 12, 9 and 10, 11, 7, 3 |
| docs/review/P0A_ADVERSARIAL_TEST_PLAN.md | CHANGES REQUESTED | AT-03, AT-11, AT-13, AT-16, AT-19, AT-22 (findings 14, 18, 16, 4 and 10, 21, 1) |
| docs/review/P0A_TEST_VECTORS.md | CHANGES REQUESTED | Rule 2 cannot be met by three families (finding 19) |
| docs/review/P0A_REMEDIATION_MATRIX.md | CHANGES REQUESTED | Follows the design changes; several "unverified" rows can be closed (below) |
| docs/design/data-policy.md | NOT REVIEWED | No C question |
| docs/design/aibom.md | NOT REVIEWED | No C question |
| docs/review/P0A_CRYPTO_SECURITY_REVIEW.md | NOT REVIEWED | Read as a summary, not checked line by line |
| docs/review/p0a-owner-design-review-2026-12-13.md | NOT REVIEWED | Review input |

### G-CRYPTO items

| Item | Verdict | Reason or what is missing |
|---|---|---|
| C1 | Changes requested | One key per unit accepted. Open: 6, 8, 16; require a committing suite (2) |
| C2 | Accept as design direction | AWS claims confirmed. Google Cloud and Azure logging of associated data not verified. The context gives no isolation against a compromised gateway |
| C3 | Changes requested | 1, 2, 15. K1 (private OID) preferred: K2 labels a vendor blob as a standard key wrap it is not |
| C4 | Changes requested | E4 default and E2 deferral accepted; fix E1 (1). E3 undecidable until a composite definition is published and reviewed |
| C5 | Undecidable | No chunked construction is specified. Keep the split-object rule |
| C6 | Changes requested | Rewrap order and removal states (4) |
| C7 | Changes requested | 7, 8 |
| C8 | Undecidable (P2) | Direction reasonable. Missing: per-platform evidence fields and instance identity; formula fix (22) |
| C9 | Undecidable (P2) | No reviewed suite. Use a vault signature with PQ or hybrid KEMs (22) |
| C10 | Accept as design direction | Independent random epoch keys. Clarify 17 |
| C11 | Accept as design direction | RFC 8785 with no JSON numbers, and the domain tags. Fix 20; make every tag length-prefixed or prefix-free |
| C12 | Changes requested | 9, 10, 11, 13 |
| C13 | Changes requested | 12, 13. Freshness class and trust roots accepted |
| C14 | Changes requested | 2, 3, 4, 5, 6 |
| Surrogate randomness | Accept as design direction | 128 bits from the OS CSPRNG, uniqueness enforced per namespace. Fix the test (21) |

## Findings

### P0A-c2-1: E1 as written permits the deferred E2

- Severity: medium
- File: docs/design/vault-and-ledger.md:275 (against 276, 211-213, 440); docs/review/P0A_ADVERSARIAL_TEST_PLAN.md:75
- Scenario: An operator enables E1 for export. The object gets a KMS recipient and an ML-KEM recipient for one CEK, is labelled E1, and passes the test that refuses E2.
- Observed: E1 is defined as one KEMRecipientInfo "beside or instead of the KMS recipient". "Beside" is exactly E2 ("One KMS recipient and one ML-KEM recipient for the same content-encryption key"), which is deferred.
- Expected: The closed profile list separates the two; an object with both recipients is E2 and is refused.
- How verified: Compared the two table rows and test 7. The erasure rows do count E1 recipients, so the harm is the label and the refusal test, not a silent erasure claim.
- Fix: Define E1 as the ML-KEM recipient only, or name "E1 + KMS" as its own profile with its own decision. Make test 7 and AT-22 refuse two recipients under label E1.

### P0A-c2-2: No commitment to the content key: one signed object can open to two contents

- Severity: medium
- File: docs/design/vault-and-ledger.md:253, 264, 266, 275; 865 (C3), 876 (C14)
- Scenario: A malicious or compromised publisher crafts one AES-256-GCM ciphertext and tag valid under two keys, then wraps key A for the scanner and key B for the production consumer. Each opens the same signed object and gets a different model. With E4's single recipient the second wrap needs the rewrap service's collusion.
- Observed: The part digest deliberately excludes `recipientInfos`. Rule 4 says a rewrap "cannot change the content". AES-GCM is not key-committing, and no document mentions key commitment (grep of docs/design and the P0A files).
- Expected: The signed manifest fixes one plaintext per part, or the residual is stated.
- How verified: Reasoned from the known non-committing property of GCM. Refutation tried: the rewrap service alone, against an honestly made ciphertext, needs a second key matching a fixed 128-bit tag plus useful plaintext; not practical. So rule 4 holds for honest publishers only.
- Fix: Decide a CEK commitment in C3/C14: a reviewed KDF output of the random CEK bound to object id, version and part, carried in the signed manifest and checked before decryption; or a reviewed committing suite. For C1 require a committing suite (the ESDK's message format version 2 suites have one).

### P0A-c2-3: Recipient authorisation cannot be verified by the consumer; tenant is not in the manifest

- Severity: medium
- File: docs/design/vault-and-ledger.md:249-257, 264-265, 215
- Scenario: The publisher signing identity is compromised. It signs a new manifest version whose recipient policy contains the attacker's ML-KEM key. The consumer's checks all pass, although no recipient-policy administrator approved it.
- Observed: Rule 3 requires a separate administrator, but the only trace is a ledger event. Rule 2 checks only the publisher's signature. Neither the manifest fields nor `authAttrs` carry a tenant id. E1 recipients are named by "recipient certificate identifiers", which in CMS can be issuer and serial or SKI, i.e. labels.
- Expected: Separation of duties that a consumer can check, and an object bound to its tenant.
- How verified: Read every field and rule. P120 names publisher compromise as a residual, but presents the separate administrator as a mitigation it does not provide at the consumer.
- Fix: Carry the policy as an administrator-signed object referenced by hash; consumers verify it against a separate key list. Add the tenant id to manifest and `authAttrs`. Identify KEM recipients by SPKI SHA-256.

### P0A-c2-4: Removing a recipient makes objects unopenable, contradicting the recovery test

- Severity: medium
- File: docs/design/vault-and-ledger.md:264-266, 443; docs/review/P0A_ADVERSARIAL_TEST_PLAN.md:60 (AT-16)
- Scenario: Policy v2 removes recipient R and manifest v2 becomes current. Every object not yet rewrapped still lists R, so rule 2 refuses it. A crash mid-rewrap leaves a dataset partly unopenable.
- Observed: Rule 2 needs the current manifest and every recipient inside its policy. Rule 3 signs the new manifest before rule 4 rewraps. Test 10 and AT-16 expect the object to open "under the old or the new recipient set, both inside the policy"; for a removal the old set is outside it.
- Expected: A defined transition for removals.
- How verified: Walked add, replace and remove through rules 2 to 4. Additions work; removals and replacements do not.
- Fix: Specify a bounded transition state in the signed policy (previous set accepted until a deadline or a completion record), or per-object ordering with an atomic pointer switch. Restate test 10 and AT-16 for removals.

### P0A-c2-5: Export (E1) consumers have no way to check the current manifest version

- Severity: low
- File: docs/design/vault-and-ledger.md:264, 275
- Scenario: A consumer outside the KMS domain, the only audience of E1, receives an old signed manifest with an old vulnerable model.
- Observed: Rule 2 requires a rollback-resistant record "as in section 1.3.2"; that record is an internal store the export consumer cannot reach. The result is either always refused or an unspecified skipped check.
- Expected: A defined freshness input for export consumers.
- How verified: Read 1.3.2, 1.8.1 and 1.8.2 together.
- Fix: Define an expected-version input or a signed, dated current-version statement; otherwise report rollback as not checked.

### P0A-c2-6: Version record: access control or a signature does not give rollback resistance

- Severity: medium
- File: docs/design/vault-and-ledger.md:101, 103-106; also used by 264; docs/design/privacy-threat-model.md:256, 258
- Scenario: A store and its signed version record are restored together from last month's backup. The old record is validly signed, its digest matches the old credential, and the superseded credential is used.
- Observed: The record is called rollback-resistant, but "its integrity rests on that store's access control or on a signature by a separate identity". A signature proves origin, not currency.
- Expected: A freshness source that survives restore and replay of the record itself.
- How verified: Replayed the rules by hand. P92 and P118 accept compromise of the record's store as residual; a disaster-recovery restore is not a compromise and is not covered.
- Fix: Require a monotonic value held elsewhere (KMS-side state, a separate account's conditional store, or an anchored head) compared at start and after restore; deny until reconciled. Add a restore case to tests 2 and 10.

### P0A-c2-7: Erasure hierarchy omits the ledger's own keys

- Severity: medium
- File: docs/design/vault-and-ledger.md:313-319, 321 against 576, 578, 789, 793
- Scenario: A tenant's CMK is destroyed and the inventory is empty, so "Data protected under this CMK is erased" is reported. The KMS-held HMAC epoch keys still exist and re-identify every tagged principal by enumeration.
- Observed: Section 2.3 prefers MAC keys held in the KMS. Those are separate KMS keys, not wrapped by the CMK. The 1.10.1 table has no row for tag keys or recoverable ledger blocks, nor for a secret manager's own encryption key under option B.
- Expected: Every key class has a row and an inventory entry.
- How verified: Checked the literal claim: it is limited to data "under this CMK", so it is not false, but the tenant row is titled as the tenant granularity and reads as complete.
- Fix: Add rows for tag-epoch keys (KMS-held and wrapped), recoverable blocks and option B secrets. Report tenant erasure only when all are destroyed.

### P0A-c2-8: `recoverable` ledger block has no defined construction

- Severity: medium
- File: docs/design/vault-and-ledger.md:72, 497, 789-790; C-table 863-876
- Scenario: An implementer uses one per-tenant key, as the field table says, and returns to the long-lived-key nonce problem VK-01 removed. Or a block is moved between records and still decrypts.
- Observed: Line 497 says "Encrypted under a per-tenant key"; line 72 says one data key per block. No associated data (tenant, stream, seq, decision id) is defined, and no C item names the block. If the wrapped data key sits in the hashed record, moving to a new CMK cannot rewrap it without breaking the chain.
- Expected: One construction, with binding and a rewrap rule, under a C item.
- How verified: Read all mentions of `recoverable`. C1's data-key rule covers the key count only.
- Fix: Specify AAD and key placement (for example wrapped key in a sidecar, its replacement a ledger event), correct line 497, and add it to C1 or C7.

### P0A-c2-9: Signer restored from backup can sign a second history

- Severity: medium
- File: docs/design/vault-and-ledger.md:670-677, 685-696, 719-720
- Scenario: The signer's storage is restored to checkpoint 100 after it signed and anchored 105. A compromised gateway submits a different 101. Invariants 2 to 7 all pass and the signer signs a fork.
- Observed: Invariant 1: "Nothing else is a source of truth for it." Invariant 8 has the signer watch the anchor store, but the result is only an alarm. No state exists for start-up or restore.
- Expected: The signer never signs a number already anchored.
- How verified: Traced invariants 2 to 8 from the restored state. A later verifier holding the anchored head detects the fork, so this is a broken signer guarantee, not an invisible one.
- Fix: At start and after restore, compare with the anchor head; refuse until equal or operator-reconciled; halt, not only alarm, on an unknown anchored hash. Add states and an AT-16 case.

### P0A-c2-10: Atomic commit with a KMS signature is not realisable as stated

- Severity: medium
- File: docs/design/vault-and-ledger.md:675-676, 690-691, 702; docs/review/P0A_ADVERSARIAL_TEST_PLAN.md:60
- Scenario: KMS returns a signature for body B1 as number 101, then the signer crashes before commit. State still says 100. A different B2 for 101 is accepted and signed.
- Observed: Invariant 6 puts the external `Sign` inside one storage transaction: "either the state names the new checkpoint and the signature exists, or neither does". A remote call cannot be part of that transaction. This breaks invariant 7's "never signs two different checkpoints with the same number".
- Expected: A crash-safe order with an intermediate state.
- How verified: Enumerated crash points around `Checked` to `Signed`. B1's signature was not released by the signer, which limits exposure to someone who can read KMS responses or signer memory.
- Fix: Persist `Committed(number, hash)` first, then call `Sign`, then release. On recovery re-sign only the committed hash; any other body is `Conflict`.

### P0A-c2-11: Timestamp evidence is credited beyond what it gives after an algorithm break

- Severity: medium
- File: docs/design/vault-and-ledger.md:714, 716; docs/design/privacy-threat-model.md:242
- Scenario: Years later ECDSA and the TSA's classical signature are both forgeable. An attacker makes a checkpoint and a token with an old genTime. The stated policy (classical signature plus timestamp evidence predating a date) accepts both.
- Observed: "The token shows that the checkpoint existed before a later key compromise or algorithm break". RFC 3161 tokens and log heads are themselves classically signed. RFC 4998 section 1.1 says timestamps rely on mechanisms subject to the same problems and must be renewed in time.
- Expected: The claim is limited to checkpoint-key compromise, or a renewal rule exists.
- How verified: Read RFC 4998 section 1.1. P116's residual partly admits dependence on the timestamp authority. A write-once anchor store does give independent evidence, if its operator is trusted.
- Fix: Say that evidence survives an algorithm break only through renewal before the break (RFC 4998 style, or the PQ archival witness) or a trusted write-once store. Set a renewal trigger.

### P0A-c2-12: Retention can be shortened and then used to delete the evidence of the shortening

- Severity: medium
- File: docs/design/vault-and-ledger.md:792; docs/design/privacy-threat-model.md:233
- Scenario: An insider sets retention to one day, waits, and prefix-deletes everything older, including the policy-change record. The retention object names the one-day policy, so rules (a) and (b) pass.
- Observed: "The retention period comes from that policy, so shortening it is a recorded policy change, not a silent one." The record of the change can be inside the deleted prefix. The verifier is not told to apply an earlier or minimum period.
- Expected: Verifier detects or refuses retroactive shortening.
- How verified: Applied (a) and (b) literally with a policy changed on day 0 and deletion on day 3; both hold. P97 names control of the policy pin as residual, but the text claims visibility.
- Fix: Judge each interval by the longest period in force while it existed, or take a minimum retention as separate verifier input. Carry the deleted intervals' policy hashes in the retention object.

### P0A-c2-13: Key validity is judged by the checkpoint's own clock, and key fields are not cross-checked

- Severity: low
- File: docs/design/vault-and-ledger.md:644, 713, 740
- Scenario: A retired key leaks. Its holder sets `wall_time` inside the old window and the check passes.
- Observed: Check 3 tests `signing_key_version` against the window, with no requirement to use the anchored time. Nothing says the key that verified the signature must be the one the body names. No revocation input exists.
- Expected: Validity uses trusted time and the verified key.
- How verified: Read checks 3 to 5a and 2.5.4. Under `strong`, anchor evidence and a fresh head limit the attack, hence low.
- Fix: Use anchored time for the window; require verified key equals named id and version; add a compromised-since date.

### P0A-c2-14: Inbound gateway TLS leg is outside the resumption and hybrid settings

- Severity: medium
- File: docs/design/privacy-architecture.md:647-652, 682-693, 740-741; docs/design/privacy-threat-model.md:213, 216; docs/review/P0A_ADVERSARIAL_TEST_PLAN.md:47
- Scenario: A client whose mTLS certificate was revoked or whose profile was tightened resumes its earlier session on the gateway's listener, with no new certificate check.
- Observed: The text says resumption is disabled "on every gateway leg", but every setting named (`Resumption::disabled`, `send_ticket_request`, `enable_early_data`) is client-side, the single constructor builds only `ClientConfig`, and AT-03 tests outbound connections. rustls 0.23.48 `ServerConfig` defaults to a 256-session cache and two TLS 1.3 tickets (src/server/builder.rs:113, 123).
- Expected: Named server-side settings and a test.
- How verified: Read the rustls source. `max_early_data_size` defaults to 0, so 0-RTT is off inbound; resumption is not.
- Fix: Add a server constructor: `NoServerSessionStorage`, `send_tls13_tickets = 0`, no ticketer, explicit `max_early_data_size = 0`, the group list, and a client-certificate verifier rule. Add an inbound AT-03 case with rustls defaults as negative control.

### P0A-c2-15: RFC 9709 downgrade of AES-GCM CMS objects is not considered

- Severity: low
- File: docs/design/vault-and-ledger.md:201-216, C3 row 865
- Scenario: An attacker rewrites an exported AuthEnvelopedData object as AES-CBC EnvelopedData and submits it to a third-party CMS tool that acts as a decryption oracle.
- Observed: "EnvelopedData forbidden" binds AegisQ consumers only; E1 exists for other parties' tools. RFC 9709 describes this attack and mitigates it by deriving the content key with id-alg-cek-hkdf-sha256.
- Expected: C3 records a decision on it.
- How verified: Read RFC 9709; grep finds no mention in the designs.
- Fix: Add id-alg-cek-hkdf-sha256 for E1 to C3, or record why not (library support).

### P0A-c2-16: The named C1 candidate fails the design's own nonce test

- Severity: low
- File: docs/design/vault-and-ledger.md:74, 436; docs/review/P0A_ADVERSARIAL_TEST_PLAN.md:57; docs/review/P0A_TEST_VECTORS.md:115
- Scenario: The AWS Encryption SDK is adopted. AT-13 counts encryptions per data key and fails a correct library.
- Observed: Rule 3 says a data key performs one AES-GCM encryption, and AT-13 counts "exactly one encryption per data key". The SDK's documented framed format authenticates the header and encrypts each frame separately, with a distinct IV per frame, inside one message.
- Expected: The rule matches an acceptable library.
- How verified: Read the SDK's message-format reference.
- Fix: State it as one message per data key, with IVs unique by the library's deterministic construction and a fixed frame bound.

### P0A-c2-17: KMS MAC over tags is an egress action that needs an intent that needs the MAC

- Severity: low
- File: docs/design/vault-and-ledger.md:511, 514, 578
- Scenario: An implementer following 2.2.1 literally cannot write the first intent.
- Observed: 2.2.1 counts "a KMS MAC computed over request-derived input" as egress needing a durable intent. The intent contains the class or principal tag, which 2.3 prefers to compute by a KMS MAC.
- Expected: Tag MACs are explicitly classified.
- How verified: Line 511 says "if it is ever enabled", which suggests `content_tag` was meant; the text does not say so.
- Fix: Limit the rule to prompt-derived input and state that identity and class tag MACs precede the intent.

### P0A-c2-18: Negative control for vault substitution does not fail

- Severity: low
- File: docs/design/vault-and-ledger.md:434; docs/review/P0A_ADVERSARIAL_TEST_PLAN.md:55
- Scenario: A build whose associated data omits the version passes, so the test cannot show it checks the binding.
- Observed: With one data key per version, a ciphertext moved alone meets a different key and fails. Moved with its wrapped key, it fails on the KMS context, which carries the version (line 107).
- Expected: A control that fails.
- How verified: Worked both moves by hand.
- Fix: The control must omit the version from both associated data and KMS context, and move both fields; test each layer separately.

### P0A-c2-19: "Agree byte for byte" is impossible for randomised families

- Severity: low
- File: docs/review/P0A_TEST_VECTORS.md:45-47 against 103, 115, 116
- Scenario: `ld-signatures`, `vk-envelope-e4` and `vk-cms-kem` can never be accepted.
- Observed: Common rule 2 applies to every positive vector. Encapsulation, data keys, IVs and usual ECDSA or hedged ML-DSA signing are random.
- Expected: Agreement defined per kind.
- How verified: Compared the rule with each family's producers. The `vk-cms-kem` row itself uses cross-opening.
- Fix: Byte equality for deterministic outputs; cross-verification or cross-opening for the rest.

### P0A-c2-20: Negative failure classes do not cover the required negative vectors

- Severity: low
- File: docs/design/vault-and-ledger.md:625; docs/review/P0A_TEST_VECTORS.md:101
- Scenario: A consumer rejects uppercase hex but has no class to report, so the three languages diverge.
- Observed: The `expect` list has nothing for bad hexadecimal case or length, although `ld-jcs-negative` requires uppercase hexadecimal vectors.
- Expected: Each required negative maps to one class.
- How verified: Compared the lists item by item.
- Fix: Add `bad-hex` and an invalid-enum class.

### P0A-c2-21: Randomness test cannot show the source is the OS CSPRNG

- Severity: low
- File: docs/design/pseudonymization-dlp.md:138-139, 1296-1298; docs/review/P0A_ADVERSARIAL_TEST_PLAN.md:72
- Scenario: A build that seeds a PRNG from the clock or 32 bits passes, and identifiers become predictable or collide.
- Observed: The control is a fixed seed only. Behaviour when `getrandom` fails is not stated.
- Expected: Source checked, failure denies.
- How verified: Output tests cannot distinguish a seeded generator. Unpredictability is not relied on for authorisation, so the effect is accidental matches.
- Fix: Add a source check that only `getrandom` feeds identifiers, and specify deny on error.

### P0A-c2-22: C8/C9 text: Auth mode is not available for the listed PQ KEMs; report-data formula incomplete

- Severity: low
- File: docs/design/vault-and-ledger.md:371-372, 393, 401, 870-871
- Scenario: P2 picks ML-KEM-768 or X-Wing with "HPKE Auth mode", which cannot be built; or implements the step 2 formula and omits the job approval binding.
- Observed: draft-ietf-hpke-pq-05 section 7.2: its KEMs "do not support AuthEncap/AuthDecap". The step 2 formula and C8's encoding omit the approval digest and job nonce that line 401 adds.
- Expected: One complete formula and only possible modes.
- How verified: Read the draft and both passages. Design-only until P2.
- Fix: Require the vault signature for PQ and hybrid KEMs; put both fields in the formula and in C8.

### P0A-c2-23: W1-10 writes intent records without depending on the ledger design

- Severity: low
- File: docs/PLAN_2.0.md:545-546, 536, 604
- Scenario: W1-10 starts once part 1 is approved and fixes a record format before C11 is decided.
- Observed: W1-10 implements LD-02 (part 2, section 2.2.1), yet depends on "vault-and-ledger.md part 1" only. C10 to C13 gate W1-21, which comes later.
- Expected: The dependency names part 2 and the record encoding.
- How verified: Read the order table and both items.
- Fix: Add part 2 sections 2.2 to 2.4 and C11 to W1-10's dependencies, or mark its record format provisional.

### P0A-c2-24: SP 800-38D status row is stale

- Severity: info
- File: docs/review/P0A_REMEDIATION_MATRIX.md:844
- Scenario: A reader believes no revision activity followed March 2024.
- Observed: NIST issued pre-draft calls for Revision 1 on 2025-01-06 and 2026-06-01 (comments closed 2026-07-31). No draft text exists yet.
- Expected: Current status recorded.
- How verified: Read the NIST announcements. The announced directions (minimum tag length, wider GCM) do not affect one encryption per key.
- Fix: Update the row; the 2007 limits quoted are correct.

## Questions answered

### Both reviewers

- **Matrix matches design text?** Yes where compared, except where the design text itself is inconsistent (findings 1, 7, 8, 10).
- **Load-bearing "unverified" rows.** Can be closed: RFC 9846 4.2.3 (clients MUST check the sentinel); rustls hybrid-only list sends no classical share (0.23.48 client/hs.rs:301-311) and enforces the sentinel (client/tls12.rs:62-70), by source reading, the wire test still stands; RFC 8785 errata 7920 and 6292 (neither affects a format without numbers); collision arithmetic. AWS: the documented CloudTrail GenerateMac entry shows no message field. Still load-bearing: how each vendor reports completed destruction (C7), Google Cloud and Azure logging (C2), Encryption SDK for Rust version and support (C1), composite ML-KEM (E3), instance identity (C8). Rows at docs/review/P0A_REMEDIATION_MATRIX.md:84, 94, 281, 538, 551, 853-857.
- **States without a failure transition.** Checkpoint acceptance: crash between KMS `Sign` and commit, and signer restore (9, 10). Erasure: no transition for a refused or failed schedule call, nor an alarm when someone else cancels a deletion (vault 340-347). Rewrap and policy removal have no state machine (4). The TLS machine covers outbound only (14).
- **Test sufficiency.** Not sufficient or control does not fail: AT-03, AT-11, AT-13, AT-16, AT-19, AT-22. I did not find a crypto objection to the other rows.
- **Implementation order.** One item precedes a design it needs: W1-10 (23).

### Questions marked C

- **Arch 11.3, 11.4 (docs/design/privacy-architecture.md:687-703).** Yes: X25519MLKEM768 is RFC 10024 section 7.1, value 4588 (0x11EC), and refusing fallback is right. Adding SecP256r1MLKEM768 is a compatibility choice with no objection. Authentication stays classical. Disabling resumption removes the TLS-02 concerns outbound only (14). A later `psk_dhe_ke` proposal also needs, beyond lines 746-755: a ticket lifetime cap, client-certificate and revocation re-check on resumption, server ticket-key rotation, and 0-RTT still off.
- **DLP 2.2.1, 2.2.2 (docs/design/pseudonymization-dlp.md:138-146, 192-218).** Acceptable. Arithmetic re-checked: 2^32 identifiers give 2^-65; 10,000 give 1.47e-31. A shorter identifier needs a bound on accidental model-output matches, about live x candidates / 2^b (10^4 live and 10^6 candidates at 64 bits: 5e-10), enforced uniqueness including retired ids, measured copy fidelity, and its own G-CRYPTO decision. I would not go below 64 bits.
- **Vault 1.3.1 (docs/design/vault-and-ledger.md:72-80).** Yes: one encryption per fresh key makes the 2^32 limit (section 8.3) and IV uniqueness (section 8) moot under restart, retry and concurrency, provided a retry never reuses a key. Quoted limits are correct. For C1 I would accept a maintained vendor envelope library with a committing suite, such as the AWS Encryption SDK, after its Rust status and pinned version are checked and rule 3 is reworded (16).
- **Vault 1.10.1, 1.10.2 (docs/design/vault-and-ledger.md:313-349).** Not every path is named (7). The five states and their claims are right; AWS documents 7 to 30 days, possibly up to 24 hours longer, and cancellation. Google Cloud also has a recoverable scheduled state, and says a destroyed version can return if re-imported: imported key material must be a recovery path.
- **Vault 1.8.1, 1.8.2 (docs/design/vault-and-ledger.md:247-279).** The manifest direction is sound but incomplete (2-6). The profile set is right once E1 excludes the KMS recipient (1). The RFC 5083, 9629 section 7 and 9936 section 2.1 citations are correct.
- **Vault 1.11 (docs/design/vault-and-ledger.md:397-412).** The approval record is an independent binding if the control plane key is separate, but the workload-identity channel must be tied to the attested key, or a relay can join one instance's identity to another's evidence. RFC 9180 limits are recorded correctly. It stays design-only until P2 (line 412).
- **Ledger 2.7.1, 2.7.2, 2.8 (docs/design/vault-and-ledger.md:752-772, 792).** Classes and trust roots prevent the rollback described when the auditor obtains the head independently. Retention evidence does not stop retroactive shortening (12). "Reach" the head should say: the checkpoint with that number has that hash.
- **Ledger 2.4.1, 2.4.2 (docs/design/vault-and-ledger.md:594-630).** Restrictions are sufficient; failure classes are incomplete (20).
- **Ledger 2.3 (docs/design/vault-and-ledger.md:576-577).** The ratchet text is now right, and independent random keys are the right preference.
- **Ledger 2.5.1, 2.5.4 (docs/design/vault-and-ledger.md:638-646, 712-716).** Fields are needed but not sufficient (11, 13).
- **Threat rows.** P12, P63, P69, P82, P83, P85, P91, P96, P110, P112-P115, P117, P122 and P123: no overclaim found. P68 and P121 inherit finding 1. P92/P118, P93/P102, P97, P111, P116, P119 and P120 claim more than the text gives (6, 14, 12, 9 and 10, 11, 7, 3).

## Considered and rejected

- A hybrid-only rustls client leaks a classical share: no, the source filters by the configured list.
- The rewrap service alone can swap content under an honest ciphertext: no, it must match a fixed 128-bit tag.
- Unkeyed `prev_hash` reveals deleted low-entropy records: no, each record holds a random `decision_id`; its entropy should be stated as at least 128 bits.
- ML-KEM implicit rejection yields silent wrong keys: AES key wrap integrity catches it.
- ECDSA malleability forks the chain: checkpoint hashes cover the body, not the signature.
- Cancelling deletion returns the key to disabled: matches AWS and Google Cloud documentation.
- 128-bit identifiers are too short: no.

## Not checked

- FIPS 203, FIPS 204 and RFC 9162 text; Azure Key Vault; Google Cloud logging of associated data; LAMPS composite draft status; RustCrypto `cms` and OpenSSL support; Encryption SDK for Rust version; attestation vendor documents.
- No code was run. rustls behaviour was read, not observed on the wire.
- Unread parts of privacy-architecture.md, pseudonymization-dlp.md and privacy-threat-model.md; data-policy.md and aibom.md beyond keyword matches; questions marked S.
- Other reviewers' output was not opened.
