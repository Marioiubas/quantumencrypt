# P0A-r1: security and cryptography review of the P0a design packet

Role: reviewer (security and cryptography). Reviewer and author are AI models, possibly of the same family, so
shared blind spots are likely. This is not a human review and closes no G-CRYPTO or G-SEC gate.
Versions: commit 352b820c682b (byte-identical to the pin; the 11 hashes in P0A_HANDOFF.md match).
All documents below were read in full.

| Document | SHA-256 |
|---|---|
| docs/design/privacy-architecture.md (PA) | 49e820343a3cd887c821169215fdabbeae471514c3ea31884e82c62e54f16433 |
| docs/design/data-policy.md (DP) | a53d2785782954aa096448185743407e7d4c231a08423f2263bfcfd7ceaab73c |
| docs/design/pseudonymization-dlp.md (PD) | ebe6a1ba0897684529653c3f4b1520e77fd3c468629d370176ec8bdc2230e1c7 |
| docs/design/vault-and-ledger.md (VL) | 0f74c0892867ed48f573feab9a73391bbd7f26782740c807aa682bb95c2e39e8 |
| docs/design/aibom.md | 2254c42f9bd5e7b9901b28c94f74447c0ad9afee769aaf6178035336e2614949 |
| docs/design/privacy-threat-model.md (TM) | b0154a5b5b2ca978cf133955575d5a48089029b90d786434ec09014043d38d0e |
| docs/review/P0A_ADVERSARIAL_TEST_PLAN.md (TP) | 8ec8d5dd9e04dcbe87b9b530b97849eafd85187a2d34cee49b78c75cdefd8e1d |
| docs/review/P0A_TEST_VECTORS.md (TV) | 05dde161f20cb93f45e145d8b1aa8839d866ba49e81b9f692eef6ff872984de5 |
| docs/review/P0A_CRYPTO_SECURITY_REVIEW.md | 53d5f9c16f740755c96683ee4c7503fff717ecf1d6989d125e51493ee6386ac5 |
| docs/review/P0A_REMEDIATION_MATRIX.md | ecbd52988af26e5e3bb3ae33579f2f0abad7d23a9ee4c7cb1737187b737820c9 |
| docs/review/P0A_HANDOFF.md | c562830abe245853a5f3423363d252759fc68a36aa90a48e7037d406357c4ea6 |
| docs/review/p0a-owner-design-review-2026-12-13.md (input) | 8e6c1a66e5a5270e4795c3cd8493e5a4989481753cad4dba128b4a3699c54e30 |

# STEP 1: own review (written before any old finding was opened)

Nothing here is code, so "shown by" means a walk through the normative text, not a run.

## Findings

**P0A-r1-1, medium, VL:113 (1.3.2), TM:302 (P127), TP:62 (AT-12): reconciliation after a joint restore can bring a
revoked credential version back.** Case: version 6 is current and version 5 previous at backup time; 5 is then revoked
as leaked; store and version record are restored together. The freshness value denies use, correctly. The operator
reconciles: the generation is raised and "every version that the restored record does not list" is revoked. The old
record does list 5, as previous, and its revoked set does not hold it. So 5 is usable again. Expected: a revocation survives a
restore. Not refuted: no text replays the ledger's revocation events, asks the operator to, or names it as a residual;
VL test 2 and AT-12 stop at "refused until the operators reconcile". Provider-side revocation limits the harm if it was done.
Fix: on reconciliation treat every listed version as revoked until confirmed from the ledger events since the record's
generation or at the provider; test the state after reconciliation.

**P0A-r1-2, medium, PD:614-619 (3.5 step 6), PD:684 and 689-697 (3.6), TP:55 (AT-05): the final DLP rule redacts or halts
every restored value.** A value gets a surrogate because a detector matched it. Step 6 runs DLP on the restored output and
"a detector hit in a restored value counts as in any other output"; a hit is then redacted (`transform`) or halts
(`fail-closed`). So a restored email address is always redacted, or stops the response. This contradicts sections 3.1 and
14 test 8 ("still restored for its own principal"). "Hit" is nowhere limited to what the sink is not cleared for. An
implementer must break a normative rule for the feature to work; the obvious break, skipping DLP on restored spans, loses the check the
sentence asks for. Fix: a hit counts only if its class or category is not cleared for the sink, or if it is not the
category recorded in the mapping (a key inside a value minted as EMAIL still counts); add a positive test in both modes.

**P0A-r1-3, low, VL:113: the freshness value is under-specified.** (a) No order of the two writes: record first, and a
crash hides a one-step rollback; value first, and a crash denies everything. (b) The alternative, "the record's generation in the
latest anchored ledger checkpoint", has no field: the closed checkpoint body (VL 2.5.1) carries no vault generation. It would also lag
by a checkpoint interval plus anchoring, so a restore soon after a revocation is not seen.

**P0A-r1-4, low, VL:766 (2.5.2 invariant 10) against VL:718: skew limit equals the checkpoint interval.** A request whose newest
record is more than 5 minutes old is rejected with an alarm, and checkpoints come every 5 minutes. If traffic stops, or
the signer or KMS is away for longer and no new record follows, the last records can never be checkpointed. No
heartbeat record is defined. New traffic cures it, hence low. Fix: reject only records from the future, or define a heartbeat.

**P0A-r1-5, low, VL:603 and 636 against VL 2.5.1:** checkpoints must report a stream as `orphaned`; the closed
body schema allows only `active | retired`.

**P0A-r1-6, low, VL 2.5.2 invariants 1 and 5:** the signer keeps only the *count* of open intents per stream. It cannot tell an
outcome for an unknown or already closed intent from a valid one of an earlier interval; the offline verifier can, but only
while the intent is retained. Fix: keep the set of open intent hashes, or say that the verifier alone checks this.

**P0A-r1-7, low, VL:842 (2.7 check 4):** "checkpoints cover all records" is false for every live ledger (the unsigned tail). The
result class and exit code for a normal tail are not given.

**P0A-r1-8, low, VL 2.5.1:** one `epoch` per checkpoint, but records carry their own; an interval that spans an epoch
change is not defined.

**P0A-r1-9, low, TV:111 against VL:702:** the vectors require the ledger genesis object (its own domain tag) but the closed `kind`
list has no value for it.

**P0A-r1-10, low, PA:416, 497, 534:** a user assertion is single use and needs a `jti`, yet "the user's OIDC token" is an
accepted form. An ordinary OIDC token is reused over a session and `jti` is not a required ID Token claim, so the second request is denied. Fails closed.
Fix: require a per-request exchanged token or DPoP proof, and make the proof's `jti` the single-use value.

**P0A-r1-11, low, PD 7.4 (PD:1040 ff.):** the reservation for a windowed response counts hold buffer times 16 text streams but not the
buffered tool arguments and SSE event buffer that the same table allows, so the "worst case" is too small.

**P0A-r1-12, low, PD:1097, PA:271:** the pinned tool-definition hash uses "a canonical serialisation" that is not named; tool schemas
contain JSON numbers, which VL 2.4.1 forbids in its own profile.

**P0A-r1-13, low, contradictions:** VL:113 "a named operator" against TM:302 "two operators" (VL:971 only proposes two);
PA 15 decision 3 "unknown fields rejected in enforcing modes" against every mode in PA 9 and decision 9; DP 9.1 counts
`max_distinct_entities` from the per-replica session table although limits "hold for the deployment"; DP 8.1 calls lowering
the floor `declassify`, DP 8.2 says that is a separate operation; aibom.md 2.5 describes user-config scanning as built while 10.3/11 defer it.

**P0A-r1-14, info:** PD:153 "about 41 bits" is 40 with the specified base32 (8 x 5); aibom.md:358 "P74 onward" is P77 to P81;
PA 11.2 lists item 7 before 6; PA 11.2 cites old line numbers of the probe's tls.rs (now 95, 108, 145).

## What held

- Checked by calculation: collision bounds 2^-65 and 1.47e-31; 26 base32 characters = 130 bits, 2 spare; reservation
  counts 4 and 32; six domain tags over one body give six different hashes; JSON numbers above 2^53 do lose precision,
  so the decimal-string rule is needed.
- The packet holds **no computed vectors** (formats only), so there was no value to recompute.
- Primary sources (RFC text fetched): RFC 9846 section numbers, sentinel rule and 7-day ticket limit; 0x11EC in RFC 10024; RFC 9936
  2.1 mandatory algorithms; RFC 9629 "KEM algorithms do not provide data origin authentication"; RFC 9709 HKDF mitigation; RFC 5083
  message-digest advice; RFC 5084 ICV default of 12 (so requiring 16 matters); SP 800-38D 8.3 limit of 2^32.
- rustls 0.23.48 source: expired CRLs ignored by default, 256-entry session cache, 2 tickets, client chain taken from
  the resumed session, sentinel check. All as cited.
- RFC 8785 erratum 7920 (verified, `-0`), AWS KMS deletion wait of 7 to 30 days plus up to 24 hours. OIDC Core uses `jti` only in
  client-authentication assertions, not as an ID Token claim (supports r1-10).
- By reading: one AES-GCM message per data key; AAD binding; separate tag and epoch keys; reserve before sign; intent durable before
  egress; deletion states with failure; equality and frequency leakage stated; surrogates carry no authority;
  separate publisher and recipient-policy signatures; no transform lowers `restricted`.

## Not checked

SDK and cloud-vendor claims the packet itself marks "to confirm". Key commitment (C3) and chunked encryption (C5) have no design to review.

# STEP 2: the old findings F1 to F45, and the author's answer

Step 1 above was finished before the old reports were opened. Two findings came up during step 2:

**P0A-r1-15, low, VL:757 and 797 (2.5.2 invariants 1 and 7), VL:940, TP:85:** the start-up check compares the signer's state with the
*anchor* only, but a signature is released in state `Signed`, before anchoring. If the state is restored while a released
checkpoint N+1 is still `AnchorPending`, the anchor is not ahead, and the signer signs a second N+1. TM P126 admits this
residual; VL says "it never signs two different checkpoints with the same number" and names only joint compromise as the
exception. AT-26 does not cover it. Fix: after a restore always require reconciliation, or release only after anchoring; else state the limit in VL.

**P0A-r1-16, info:** TP:77 (AT-18 control) still says the command-line engine lowers `restricted` for `redact` today; it no longer does (F43).
RESPONSE.md calls F20 "C5"; key commitment is C3, C5 is chunked encryption. TP:61 lacks a comma ("two versions names a recipient").

| Finding | Decision on the current text | Evidence | RESPONSE accepted |
|---|---|---|---|
| F1 | fixed | VL 1.3.2 revoked versions in the record; 1.6.1 generation read before the fetch, `stale` exits; AT-07 | yes |
| F2 | fixed | PA 4.5, 9, 11.6; DP 9.2 `T_kill`, checked before the first write; TM P28; AT-24 | yes |
| F3 | fixed | PA 4.4 "confirmed", incarnation number, `restricted` after an unclean failover; AT-24 | yes |
| F4 | fixed; low remainder | PA 4.5, DP 9.1 atomic reserve; entity count still from the session table (r1-13), `jti` use (r1-10) | yes |
| F5 | fixed | PA 4.4, DP 8.1 and 8.2 compare-and-set; AT-24 | yes |
| F6 | fixed | VL 2.5.2 inv. 6, 7; 2.5.3 `Reserved`; AT-09 | yes |
| F7 | fixed for the anchored history | VL 2.5.2 inv. 1, 2.5.1 first checkpoint; AT-26; remainder r1-15 | yes, with r1-15 |
| F8 | **partly** | VL 1.3.2: signature no longer an alternative, joint restore is refused; reconciliation loses revocations (r1-1), source under-specified (r1-3) | **no, not in full** |
| F9 | fixed | VL 1.10.1 rows for epoch keys, tenant erasure list; 2.3; AT-14 | yes |
| F10 | fixed | VL 2.2.1 durable outside the replica, orphaned streams; AT-08; schema gap r1-5 | yes |
| F11 | fixed | VL 2.8 longest period, retention history; AT-27 | yes |
| F12 | fixed | VL 1.8, 1.8.2 E1 one recipient; AT-22 | yes |
| F13 | fixed | VL 1.8.1 rule 5, rewrap machine; AT-16 | yes |
| F14 | fixed | PA 11.5 server settings (checked against rustls source); AT-03 inbound control | yes |
| F15 | fixed as raised; new defect | PD 3.6 two failure ways, exits to `halted`; the new hit rule is r1-2 | yes for F15, **no** for the new rule |
| F16 | fixed | TP AT-02, AT-06, AT-11 controls can fail | yes |
| F17 | fixed | VL 1.3.1 rule 7; AT-13 | yes |
| F18 | fixed | VL 1.7 symmetric only, binding in the content; AT-28 | yes |
| F19 | fixed | VL 2.5.2 inv. 10, 2.5.4 evidence time; AT-09, AT-10; side effect r1-4 | yes |
| F20 | open by decision | VL 1.8 KC1 to KC3, TM P130: risk and options are stated honestly | yes, as open |
| F21 | fixed | VL 1.8.1 recipient-policy object with its own signer; AT-11 | yes |
| F22 | fixed | VL 2.8.1 key, associated data, sidecar, states; AT-28 | yes |
| F23 | fixed | VL 2.5.4 renewal before weakening | yes |
| F24 | fixed | VL 1.3.1 rule 3; AT-13 | yes |
| F25 | fixed | VL 1.8.1 rule 2 `freshness: not checked`; AT-28 | yes |
| F26 | fixed; low remainder | VL 2.4 `H`, six tags, signed bytes; TV `bad-hex`; `kind` gap r1-9 | yes |
| F27 | fixed | VL 1.8 EnvelopedData refused, RFC 9709 (source checked); TM P131; AT-28 | yes |
| F28 | fixed | VL 1.10.2 `deletion failed`, `state unknown`, imported material; AT-14 | yes |
| F29 | fixed | PD 2.2.2 echo rule; AT-19 | yes |
| F30 | fixed | PD 2.2.1 alphabet, spare bits zero, no fallback; AT-19 | yes |
| F31 | fixed (P2 text) | VL 1.11 one formula, Auth mode for DHKEM only; AT-23 | yes |
| F32 | fixed | PA 11.8 `InUse` to `Failed` to `Closed`, never pooled; TM P129; AT-29 | yes |
| F33 | fixed | PLAN_2.0.md W1-10 "Depends on" names VL 2.2 to 2.4 and C11 | yes |
| F34 | fixed | VL 2.3, 2.9 frequency statement | yes |
| F35 | fixed | VL 2.2.1 tags of the intent are not egress | yes |
| F36 | fixed | TV rule 2 cross-open and cross-verify | yes |
| F37 | fixed | VL 2.2.1 maximum age, abort then close, `late-outcome`; AT-08 | yes |
| F38 | fixed | PA 11.6 single in-flight rule, VL 1.6.1 refers to it | yes |
| F39 | fixed | PD 3.1 epoch events and stored earliest expiry, 3.5 step 5 arguments; AT-04 | yes |
| F40 | fixed | VL 2.7.1 start class, exit 1 in both profiles; AT-27 | yes |
| F41 | fixed | DP 5.2 TLS identity never relaxed | yes |
| F42 | fixed | eight classes in the crypto review and in VL 2.7.1 (counted) | yes |
| F43 | fixed | engine.rs `declassified`; test `f43_no_transform_declassifies_restricted_data` run here: passes; PD 2.3, DP 5.3 | yes; decision 6 stays with the owner |
| F44 | fixed as design | PA 11.2 items 1, 3, 7; behavioural test per library; AT-01 | yes |
| F45 | fixed | PA 5.1; AT-25 | yes |

Totals: 43 fixed (some with low remainders), 1 partly (F8), 1 open by decision (F20).
The s1 rows of RESPONSE.md follow the same pattern: s1-4 is not accepted in full (as F8); s1-7 is accepted with r1-11; s1-16 was re-counted
(every row from P94 and gap from G51 has an owner role). P0A_REMEDIATION_MATRIX.md describes the revised texts correctly where
checked; its answers are accepted except VK-02 (r1-1) and PS-03/PS-04 (r1-2), which need a further revision.

# Verdicts (SHA-256 in the table at the top)

| Document | Verdict | Because of |
|---|---|---|
| privacy-architecture.md `49e82034…` | approved | low: r1-10, 12, 13 |
| data-policy.md `a53d2785…` | approved | low: r1-13 |
| pseudonymization-dlp.md `ebe6a1ba…` | **changes requested** | r1-2 |
| vault-and-ledger.md `0f74c089…` | **changes requested** | r1-1; low: r1-3 to 9, 15 |
| aibom.md `2254c42f…` | approved | low and info only |
| privacy-threat-model.md `b0154a5b…` | **changes requested** | P127 claims the case of r1-1 is covered and does not list it as residual |
| P0A_ADVERSARIAL_TEST_PLAN.md `8ec8d5dd…` | **changes requested** | AT-12 stops before reconciliation (r1-1); AT-05 demands the rule of r1-2 |
| P0A_TEST_VECTORS.md `05dde161…` | approved | low: r1-9; no vector exists yet |
| P0A_CRYPTO_SECURITY_REVIEW.md `53d5f9c1…` | approved | no finding |
| P0A_REMEDIATION_MATRIX.md `ecbd5298…` | approved | describes the texts correctly; the VK-02 and PS-03/PS-04 entries need an update once r1-1 and r1-2 are fixed |
| P0A_HANDOFF.md `c562830a…` | approved | hashes match |

"Approved" means as design text, by an AI reviewer. All G-CRYPTO items stay unapproved until a human cryptographer decides them.
