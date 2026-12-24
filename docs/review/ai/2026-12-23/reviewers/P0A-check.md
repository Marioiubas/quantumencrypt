# P0A-check: refuter of P0A-adv, P0A-c1, P0A-c2

AI review of design text. Nothing is built, so every result is reasoned from the text; none is reproduced in code. VL = docs/design/vault-and-ledger.md, ARCH = privacy-architecture.md, DLP = pseudonymization-dlp.md, POL = data-policy.md, TM = privacy-threat-model.md, ATP = docs/review/P0A_ADVERSARIAL_TEST_PLAN.md, TV = docs/review/P0A_TEST_VECTORS.md.
Severity rule used: medium = someone following the text would build a hole, or a stated guarantee is false and not admitted; low = wording, a missing test control, an experimental or P2 path, or an effect the text already admits.

## Read
| File | SHA-256 | Lines read |
|---|---|---|
| docs/design/vault-and-ledger.md | c2e06665b0cdc649a3801ea6dee7deb11746694ed384e6dfbc5be8e18dfb9652 | 20-918 |
| docs/design/privacy-architecture.md | 4c9457da5dd21905adc9ea7c119cfc0ec87a546737d4e9cc0dc7d67f425be83e | 150-262, 325-372, 440-480, 535-1043 |
| docs/design/pseudonymization-dlp.md | 83fe0831105c1974b097c70c32742a6976aa276aaf0c37ec3604ba567ae6a8e5 | 120-146, 186-220, 255-270, 300-335, 395-445, 470-637, 820-940 |
| docs/design/data-policy.md | ee37fff9817e012036a6866785876b1b87e8b50c7658d8b95f0ebe6e29aa57be | 45-60, 100-155, 315-430, 700-751 |
| docs/design/privacy-threat-model.md | 1577bc7331361ebb7bc5f6159c6070c038cd1df912a80a3896c908d881256c63 | rows P12, P13, P16, P28-P30, P62, P63, P65, P68, P82, P89-P94, P97, P100, P102, P104, P109-P112, P116-P123 |
| docs/review/P0A_ADVERSARIAL_TEST_PLAN.md | e20613c47e6a7683d86f14d6799cb39692a2b46d59fe58ea4c83ec3d6c5ae112 | 15-116 |
| docs/review/P0A_TEST_VECTORS.md | b05e4b62ea925f1a18154ad799258a18ce0b3a4e292c5a75b2850d625c8f7d5c | 38-60, 95-120 |
| docs/review/P0A_CRYPTO_SECURITY_REVIEW.md | 5b5c27f1d0525aae984ee8bb97e7811644a79884ce490dd182c5d101d90c09f4 | 80-139 |
| docs/review/P0A_REMEDIATION_MATRIX.md | 729556c04a5f786a5fbc97696d8b73dc0af76266294d14803ee367ad0f02c332 | keyword matches only |
| docs/PLAN_2.0.md | 4c1208fc36a42f8bdec917f6cd2bba40d165a176df70081e1a6b6aba839f405a | 525-562, 597-606 |

Also the three source reports in full, and rustls 0.23.48 src/server/builder.rs 100-130, src/client/hs.rs 295-315, and matches in src/server/tls13.rs.

## Verdicts
| Path | adv | c1 | c2 | This check |
|---|---|---|---|---|
| vault-and-ledger.md | changes | changes | changes | CHANGES REQUESTED (F1, F6-F13) |
| privacy-architecture.md | changes | accept (section 11 only) | changes | CHANGES REQUESTED (F2-F5, F14). c2 is better supported on section 11: c1 did not consider the inbound leg |
| pseudonymization-dlp.md | changes (3.6) | accept (2.2 only) | approve (2.2.1, 2.2.2 only) | APPROVE for the lines read. No real conflict: different sections. adv-3 drops to low (F15) |
| data-policy.md | changes | not read | not reviewed | CHANGES REQUESTED for the lines read (F2, F4, F5) |
| privacy-threat-model.md | not a target | changes (P116) | changes (8 rows) | CHANGES REQUESTED. c2's wider list is better supported: P28, P82, P89, P92, P93, P97, P102, P111, P118 and P119 rest on text F2, F6-F9, F11, F14 correct. No row covers F4 |
| P0A_ADVERSARIAL_TEST_PLAN.md | changes | changes | changes | CHANGES REQUESTED: AT-16 cannot be met for removal (F13), AT-03 omits inbound (F14), AT-09 needs rewording (F6) |
| P0A_TEST_VECTORS.md | - | accept | changes | c1's verdict fits the brief's rule: c2-19 is a true defect but low, so APPROVE with the low open |
| P0A_REMEDIATION_MATRIX.md | - | accept (lines read) | changes | c1 is better supported: c2's own finding against it is info (stale row). Not re-read here, so no verdict of my own |
| P0A_CRYPTO_SECURITY_REVIEW.md | - | accept | not reviewed | The one error is confirmed (line 103 says six result classes; VL 754-760 has seven), info. No verdict of my own: read in part |

## Consolidated findings

No high findings remain. F1 to F14 are medium.

**F1. A revoked credential can become `valid` again.** Source adv-1 (was high). VL 144-151, 155, 163-175, 100-101, 441. Confirmed at lower severity.
- Route A holds: operator revocation (147) does not change the version record or `AWSCURRENT`, and a fetch needs only a passing version check (165), so the revoked version is fetched again.
- Route C (fetch races the invalidation) holds: nothing ties an inserted entry to the generation read before the fetch.
- Route B is mostly refuted: a replica "catches up" (159) and each trigger removes matching entries (144). What remains is a missing `stale -> invalidated` edge.
- Lowered because the gateway sends the key only to its configured destination, provider-side revocation is stated as the control for leaked keys (159), and entries live about 5 minutes.
- Fix: record revoked versions in the authoritative record and deny them on fetch. Tag entries with the generation read before the fetch, require equality at insertion and injection, and add the missing edge.

**F2. Kill-switch state has no maximum age, so a cut-off replica keeps sending.** Source adv-2. POL 420-425; ARCH 553-554, 761-766, 774-782; VL 159; TM P28. Confirmed medium.
- "State unknown" (POL 423) is never defined to include old state. The partition key holds no kill state, so ARCH 774-776 is not true for a missed kill-switch broadcast. ARCH 780-782 admits lag, not unlimited lag. DLP 437-442 has the right rule, for restoration only.
- P28 is also wrong that a malicious operator affects only availability: operators may lift a switch (POL 424).
- Fix: give kill state a maximum confirmed age, deny past it, and check it just before the first write. Correct ARCH 774-776 and P28.

**F3. Taint can be lost in a taint-store failover or restore.** Source adv-4. ARCH 340-346, 355-363, 587. Confirmed medium.
- "Confirmed" is undefined for a replicated store, and an old but present record triggers neither fail-closed rule. "Must hold across failover" (341-342) is a requirement the listed rules do not meet.
- Fix: define confirmed as durable on every promotable copy, with linearizable reads. After an unclean failover or restore, treat existing sessions and floors as `restricted`.

**F4. Velocity counters and the `jti` replay cache have no shared store or atomic check.** Source adv-5. POL 401-416, 54; ARCH 454-455, 586; TM P90. Confirmed medium.
- ARCH 586 says the taint store is the only shared mutable state on the request path, so limits and replay checks are per replica. No text says so.
- Fix: name the store, an atomic reserve-before-send rule and its failure behaviour, or state plainly that both are per replica. Add a threat row.

**F5. `declassify` can overwrite a later taint raise.** Source adv-6. ARCH 355-359; POL 371, 375, 394. Confirmed medium.
- The window is the whole human review time, not a short write race. The order can also bypass the default ban on declassifying `restricted`. POL 375 ("never decreases, except by ending the session") contradicts 371 and 394.
- Fix: compare-and-set on the taint version the declassifier reviewed. Correct POL 375.

**F6. The signer's commit order and lost-reply handling are undefined.** Sources adv-7, c1-5, c2-10. VL 671, 675-676, 689-691, 702, 705; ATP 53. Confirmed medium.
- If KMS signs first and the signer then crashes, a second body can be signed for the same number, against 676. After a lost reply, the same body fails invariant 2 and a rebuilt body is a conflict that halts signing.
- Correction to c1 and c2: 675 alone can be met, by signing first and storing state and signature together. It is 675 and 676 together that cannot. Ledger test 4 (827) says "released signature" and can be met; AT-09 drops "released" and should not.
- Fix: durably record (number, body hash) first, sign only that body, store the signature, then release. An identical resubmission returns the stored signature.

**F7. A signer restored from backup can sign a fork; bootstrap is undefined.** Sources c1-7, c2-9. VL 670-677, 685-696, 772. Confirmed medium.
- Invariant 8 is monitoring with an alarm, not a precondition for signing. A verifier with the anchored head would detect the fork, so this is a broken signer guarantee, not an invisible one. The genesis value for `prev_checkpoint_hash` is named at 772 but not defined.
- Fix: at every start and restore, reconcile with the anchor head and refuse to sign if it is ahead or unreachable. Define checkpoint 1 and the genesis value.

**F8. The "rollback-resistant" version record may rest on a signature alone.** Sources c1-4, c2-6. VL 101, 264; TM P92, P118. Confirmed medium.
- A signature shows origin, not currency. Restoring the credential and its signed record together passes. adv rejected this as an admitted compromise of the record's store; that covers the access-control option, not the signature option or an ordinary disaster-recovery restore.
- Fix: require a freshness source outside the restored store (monotonic value or anchored head), and deny after a restore until reconciled. Add a joint-restore negative control.

**F9. The erasure hierarchy leaves out the ledger's keys, and wrapped epoch keys are not erasable as claimed.** Sources adv-8, c2-7. VL 311, 313-319, 576, 581, 789, 793; TM P82, P89, P119. Confirmed medium.
- 576 says any epoch can be shredded on its own, but a CMK-wrapped epoch key restored from backup still unwraps, which 311 itself calls "deletion, not erasure". KMS-held MAC keys survive CMK destruction and have no row.
- Limit: 581 adds "provided no copy ... survives", and the tenant claim is worded "under this CMK", so neither sentence is literally false.
- Fix: allow per-epoch shredding only for separately destroyable KMS keys. Add rows for epoch keys, recoverable blocks and option B secrets.

**F10. A replica lost with its disk leaves a silent gap.** Source adv-9. VL 515, 526-528, 678, 803; ARCH 590; TM P112. Confirmed medium.
- Durable means surviving a replica restart, and only that stream's own writer closes intents. `completeness unknown` (758) admits missing records in general, but 803 promises an outcome or an explicit `unresolved` for every egress action.
- Fix: acknowledge from storage that outlives the replica, or narrow 528 and 803. Define who closes an orphaned stream and how `basic` reports it.

**F11. Shortening retention lets an insider delete the evidence of the shortening.** Sources adv-10, c2-12. VL 791-792; TM P97. Confirmed medium.
- Rules (a) and (b) both pass once the new short period has elapsed, and the deleted prefix contains the policy-change record. P97's residual needs anchor-store control too; this does not.
- Fix: judge each interval by the longest period in force while it existed. Carry the retention history and a digest of the deleted intervals in the evidence.

**F12. E1 "beside" the KMS recipient is exactly the deferred E2.** Sources c1-3a, c2-1. VL 275 against 276, 201, 211-213, 440; ATP 75. Confirmed medium.
- The same object must be both accepted (E1) and refused (E2). Inventory rows still count E1 recipients, so there is no silent erasure claim.
- Fix: define E1 as the ML-KEM recipient only. Refuse any object with two recipients.

**F13. Removing a recipient makes objects unopenable until rewrapped.** Sources c2-4 (medium), c1-10a (low), adv-12.6 (low). VL 264-266, 443; ATP 60. Confirmed medium.
- It fails closed, so confidentiality is not affected. But an ordinary removal takes a dataset offline, and vault test 10 and AT-16 cannot be met for it.
- Fix: a signed, time-limited transition set in the policy, crash states for rewrap, and a restated test 10 and AT-16.

**F14. The inbound TLS leg has no settings that turn resumption off.** Source c2-14. ARCH 647-652, 682-693, 740-741, 900-902; TM P93, P102; ATP 47. Confirmed medium.
- 740 requires it on "every gateway leg", and 620 lists client-to-gateway as a leg, but every named setting and AT-03 are client-side.
- rustls 0.23.48 server defaults checked: 256-entry session cache, two TLS 1.3 tickets, early data 0 (src/server/builder.rs). On resumption it reuses the stored client certificate chain (src/server/tls13.rs 375).
- Fix: a server constructor with no session storage, zero tickets, no ticketer and the leg's group list. Add an inbound AT-03 case with rustls defaults as its negative control.

### Low
| ID | Source | Lines | Result and fix |
|---|---|---|---|
| F15 | adv-3 | DLP 609-610, 617, 620 against 506-507, 633, 879-883 | Contradiction confirmed, leak refuted (see below). Split sink denial from a DLP hit; repeat steps 5 and 6 after a revert; add deny and abort edges |
| F16 | adv-11, c2-18 | ATP 46, 50, 55; VL 434 | Controls that do not fail (see below). AT-11: drop the version from both the context and the associated data and move the wrapped key too. AT-06: test each layer alone on a renderer with markup. AT-02: use a leg that wrongly offers a classical group |
| F17 | c1-1 | VL 64, 79-87, 205-216 | No tag length anywhere (searched). Require 16 octets and refuse others |
| F18 | c1-3b | VL 187, 193-194, 274 | Azure RSA wrapping would break E4's premise. Refuse asymmetric wrapping keys under E4 before Azure is enabled |
| F19 | c1-6, c2-13 | VL 644, 668-678, 713, 740 | Signer and verifier do not check time, epoch, policy set or key fields. Check them; compare validity windows with the anchored time |
| F20 | c2-2 | VL 253, 264, 266 | AES-GCM is not key-committing. Record a decision in C3 and C14, or state the residual |
| F21 | c2-3, c1-10b | VL 249-257, 265; TM P120 | Administrator approval is not visible to the consumer; tenant id and algorithm fields are missing. Carry a signed policy object and add the fields |
| F22 | c2-8 | VL 72, 107, 497, 789-790 | `recoverable` block under-specified. Correct 497, define binding and key placement, name it in a C item |
| F23 | c2-11 | VL 714, 716 | Timestamp claim too broad after an algorithm break. Limit it to renewal before the break or a trusted write-once store |
| F24 | c1-2, c2-16 | VL 74, 436; ATP 57 | Plausible: a framed library encrypts several times per key. Say "one message per data key" with a bounded budget |
| F25 | c2-5 | VL 264, 275 | Plausible: an export consumer cannot reach the version record |
| F26 | c1-8, c2-20 | VL 588, 596, 625; TV 101 | Confirmed: no tag for retention evidence or state export, signed bytes not stated, no failure class for bad hexadecimal |
| F27 | c1-9, c2-15 | VL 201-216, 865 | Plausible: the RFC 9709 downgrade is not mentioned (searched); E1 only |
| F28 | c1-11, adv-12.8 | VL 325-349 | Confirmed: no failed or unknown deletion state; imported key material not in the inventory; diagram looser than 335 |
| F29 | c1-12, adv-12.5 | DLP 192-202, 330 | Confirmed: an echoed surrogate retires its mapping. Exempt surrogates the gateway issued in that context |
| F30 | c1-13, c2-21 | DLP 128-141; ATP 72 | Confirmed: alphabet, spare bits and RNG failure unspecified; a fixed-seed control does not show the source |
| F31 | c1-14, c2-22, adv-12.10 | VL 371-372, 393, 401, 870 | Confirmed: report-data formula omits the fields 401 adds; Auth mode with the listed PQ KEMs plausible. P2 only |
| F32 | c1-15, adv-12.3 | ARCH 822, 834 | Confirmed: `InUse` has no error, cancel or truncation edge. Never pool such a connection |
| F33 | c1-16, c2-23 | PLAN_2.0 545-546, 555, 604 | Confirmed: W1-10 writes part 2 records but depends on part 1 only; AT-08 needs checkpoints from W1-21 |
| F34 | c1-17 | VL 571, 579, 805 | Confirmed: frequencies can reveal a four-value class without the key |
| F35 | c2-17 | VL 511, 514, 578 | Plausible: a tag MAC could be read as egress needing the intent that needs the tag |
| F36 | c2-19 | TV 45-47, 103, 115, 116 | Confirmed: byte agreement is impossible for randomised outputs |
| F37 | adv-12.1 | VL 528, 536, 542 | Confirmed: no maximum-age edge from `Transmitting`; late outcomes undefined |
| F38 | adv-12.2 | VL 156; ARCH 777-780 | Confirmed: the two in-flight rules differ after a non-kill event |
| F39 | adv-12.4 | DLP 408, 421-428, 621 | Plausible: expiry and a taint change are not epoch events |
| F40 | adv-12.7 | VL 752-762, 792 | Plausible: no result class for an unverified start, so `basic` could exit 0 |
| F41 | adv-12.9 | POL 147-151; ARCH 671-674, 800, 832 | Confirmed: certificate drift may be relaxed to `warn` in one document and never in the other. Exclude TLS identity from the relaxation |
| F42 | c1-18, c2-24 | VL 89, 756; P0A_CRYPTO_SECURITY_REVIEW 103; PLAN_2.0 601 | Info: class count confirmed (six against seven); the NIST status was not re-checked |

## Refuted or downgraded
- **adv-1, high to medium:** route B mostly refuted; reasons in F1.
- **adv-3, medium to low:** the claimed leak is refuted. DLP 506-507 (nothing is released that has not passed all seven steps), release invariant (e) at 633 and 879-883 all block release of a segment whose step 6 was denied. The wrong diagram edge remains.
- **adv-11, medium to low:** a control that does not fail is caught by the plan's own rule 3 (ATP 23-26). AT-02 is partly refuted: its row also names a classical-fallback build, and that control works. AT-11 and AT-06 stand.
- **c1-1, medium to low:** 96-bit tags are permitted and each key protects one message; c1 calls it a loss of margin.
- **c1-3b, medium to low:** E4 is called adequate only "where no asymmetric step exists" (274), and 187 and 194 mark vendor behaviour as to confirm.
- **c1-6, medium to low (c2 rated it low):** under `strong`, anchor evidence and a fresh head are required (762), and `basic` never claims to resist this. The missing field checks are real.
- **c2-2, medium to low:** it needs a malicious publisher, whose compromise P120 admits. The special consequence, that a scanner and a consumer see different content, is not stated and should be.
- **c2-3, medium to low:** same admitted residual; the separate rewrap service still has to act.
- **c2-8, medium to low:** partly refuted. 107 gives ledger blocks a context purpose label, and 72 fixes the per-block key. The block is W2.
- **c2-11, medium to low:** partly handled by the archival witness (716) and admitted in P116's residual.
- **Duplicates:** c1-3a = c2-1; c1-4 = c2-6; c1-5 = c2-10, overlapping adv-7; c1-7 = c2-9; adv-10 = c2-12; adv-8 overlaps c2-7; c2-4 = c1-10a = adv-12.6; c2-18 = adv-11 (AT-11); other pairs are in the low table.

## Dissent table for C1-C14
"Accept" means accept as a design direction only. The last column says which view the text supports better. It is not an approval.

| Item | c1 | c2 | Better supported |
|---|---|---|---|
| C1 | changes | changes | Agree: F8, F17, F24 |
| C2 | changes (Azure RSA, no context) | accept | c1, narrowly: 864 puts Azure inside C2, and Google and Azure behaviour is unverified by both. AWS alone could be accepted |
| C3 | changes | changes | Agree: F12, F17, F20, F27. Both prefer K1 |
| C4 | accept | changes (because of E1) | c1: E1 belongs to C3 (865); C4 covers E3 and the E2 deferral (866), and both accept those. E3 has no published definition yet |
| C5 | undecidable | undecidable | Agree: no construction is given |
| C6 | undecidable | changes | c2: 1.8.1 rule 4 and test 10 give enough text to show a contradiction (F13). Both ask for the same content |
| C7 | accept, with items before implementation | changes | c2: the ledger keys are missing from the hierarchy C7 names (F9) |
| C8 | changes (P2) | undecidable (P2) | c1 for the formula, a plain inconsistency (F31); c2 is right that platform fields cannot be decided yet |
| C9 | changes (P2), suite undecidable | undecidable (P2) | Same substance. c1's label fits: the Auth-mode text needs correcting now |
| C10 | accept | accept | Agree; wording F34, F35. F9 affects the claim at 576 |
| C11 | changes (small) | accept, with fixes | c1: C11 includes the domain tags, and 588 leaves their form open (F26). Low severity |
| C12 | changes | changes | Agree: F6, F7, F19 |
| C13 | accept | changes | c2: retention evidence is part of C13 and has the F11 gap, which c1 did not raise |
| C14 | changes | changes | Agree: F8, F13, F20, F21 |
| Surrogate randomness | accept | accept | Agree; low items F29, F30 |

Other dissent: c1 considered key commitment and rejected it as a separate finding, while c2 rated it medium. Kept as low (F20). On inbound resumption, c1 answers that TLS-02 is closed and c2 says only outbound; c2 is right (F14).

## Considered and rejected
- F8 as already admitted by P92: only the access-control option is.
- F10 as covered by `completeness unknown`: 803 makes a stronger statement about egress actions.
- F14 as covered by the general rule at 740: the rule is there, but no named setting or test carries it out.

## Not checked
- Standards and vendor pages cited by c1 and c2 (RFC 9709, 9180, 5084, 4998, SP 800-38D status, Azure key types, the AWS Encryption SDK format, HPKE drafts) were not opened. Results that depend on them are marked plausible or rest on the source report.
- The adversary's 23-row table of test controls was checked only for AT-02, AT-06 and AT-11.
- The remediation matrix beyond keyword matches; aibom.md; signing.md; the owner review input; the unread ranges of the files above.
- The answers of c1 and c2 to the handoff questions, except where they bear on a finding or a C item.
- No new search for findings the three reports missed. No code was run or built.
