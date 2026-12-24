# P0a cryptographic and security review: consolidated status

Status: **agent-written summary of remediation proposals; nothing is
approved.** This document consolidates the owner's P0a design review input
([p0a-owner-design-review-2026-12-13.md](p0a-owner-design-review-2026-12-13.md),
disposition "changes requested") and the design remediation that followed it
on `dev/2.x` (PLAN_2.0.md workstreams P0A-R-tls, P0A-R-pseudonymization,
P0A-R-ledger, P0A-R-vault and P0A-R-packet). It is not a review: an agent
wrote it, and an agent-written document, a passing test or a fuzz campaign
never counts as P0a, P0b or any human review gate (PLAN_2.0.md "P0a and P0b").

The authoritative per-finding record is
[P0A_REMEDIATION_MATRIX.md](P0A_REMEDIATION_MATRIX.md): evidence, proposed
correction, acceptance test, remaining assumptions and status for each of the
23 findings. The tests that would show each correction holds are in
[P0A_ADVERSARIAL_TEST_PLAN.md](P0A_ADVERSARIAL_TEST_PLAN.md); the vector and
interoperability formats in [P0A_TEST_VECTORS.md](P0A_TEST_VECTORS.md); what a
named human reviewer receives, with the SHA-256 of every document, in
[P0A_HANDOFF.md](P0A_HANDOFF.md).

Revised 2026-12-24 after the AI review of 2026-12-23. That review is not a
human review and this revision is not approved; the section "AI review of
2026-12-23" says what it found and what is open.

Revised again on 2026-12-24 after a second AI review, of 2026-12-24, which is not
a human review either; see the section "AI review of 2026-12-24".

## What was and was not done

- **Done:** design text only. Each finding has a proposed correction in the
  design it concerns, threat-model rows (P101 to P123 and corrected rows) and
  gaps (G51 to G74; since 2026-12-24 also P124 to P139 and G75 to G94) in
  [privacy-threat-model.md](../design/privacy-threat-model.md), explicit state
  machines and failure semantics, and acceptance tests specified as
  requirements on later work items. Standards and library statements were
  checked against primary sources on 2026-12-13; every statement that could
  not be checked is marked "unverified" in the matrix's standards tables.
- **Not done:** no gateway, vault, ledger or pseudonymization code exists or
  was written. No test vector was computed. No construction was invented: the
  designs name maintained providers and standardized formats, and every
  composition remains a G-CRYPTO proposal. The probe (`aegisq-probe`) was not
  changed.
- **Status of every finding:** "proposed, awaiting human review". None is
  closed. The review input itself records no reviewer name; until the owner
  records a named, independent human security reviewer and cryptographer in
  `docs/reviews/LEDGER.toml` against the exact hashes in the handoff packet,
  the designs stay unapproved proposals and no security-sensitive gateway,
  pseudonymization, ledger or vault code may start.

## Findings

Severities are the review input's (section 5): 6 Critical (TLS-01, PS-03,
LD-01, LD-02, VK-01, VK-03), 12 High, 4 Medium and 1 Informational, which
matches the input's own count of "6 critical design blockers, 12 high, 4
medium, 1 informational". The parenthetical note in the recorded input that
"the table lists 7 items marked Critical" is a miscount: its table marks six.

| ID | Severity | Title | Status | Design changed | Remains open |
|---|---|---|---|---|---|
| TLS-01 | Critical | Separate authenticated gateway TLS from record-only probe TLS | proposed, awaiting human review | privacy-architecture.md 11.2, 11.8; threat rows P101, G51 | Client libraries with their own TLS set-up need the hook or a reviewed exception (P128); OCSP not checked by the rustls WebPKI verifier, so revocation rests on customer CRLs and short-lived certificates; CA misissuance; dependency and source checks are requirements on W1-10, not code |
| TLS-02 | High | Formalize resumption and disable early data | proposed, awaiting human review | privacy-architecture.md 11.3, 11.5, 11.6; P93, P102, P104 | The server side and the pool rules are new text (P129) and not reviewed; full-handshake latency unmeasured; invalidation reaches replicas at different times; rustls reporting of TLS 1.3 resumption groups undocumented |
| TLS-03 | High | Enforce hybrid negotiation before application transmission | proposed, awaiting human review | privacy-architecture.md 11.3, 11.4, 11.7, 11.8 (connection state machine); P57, P103 | rustls behaviour read in the 0.23.48 source, to repeat on the wire for the pinned version; the `Verified` state is needed in W1-10 already; `observe` behaviour for a non-hybrid strict leg is owner decision 14 |
| TLS-04 | Informational | Preserve per-leg plaintext and authentication limitations | proposed, awaiting human review | privacy-architecture.md 11.1, 11.9, 11.10 (posture records); P58, P105 | Cloud legs the customer cannot configure stay classical; TLS terminating at a load balancer or provider edge is invisible to the gateway's record |
| PS-01 | High | Prohibit automatic restricted-data declassification | proposed, awaiting human review | pseudonymization-dlp.md 2.3 (new), 2.2.1, 2.2.3; data-policy.md 4.3, 5.3; P32, P106 | When a transform lowers a class is new text (P132) and not reviewed; whether `redact` may ever declassify `restricted` is owner decision 6; until then no transform does, and since 2026-12-24 the engine of the command-line tool enforces it (a file that lists it gets a lint warning and no effect, G75); context around surrogates still identifies people; the invariant relies on credential detection for unbound credentials |
| PS-02 | High | Extend identity bindings and reauthorize at rehydration | proposed, awaiting human review | pseudonymization-dlp.md 2.2.5, 2.2.6 (mapping lifecycle state machine), 3.1; data-policy.md 5.3; privacy-architecture.md 4.3 summary; P107 | The expected hit of the final check is new text (P134) and not reviewed; when a waiver, a review date or the taint ends an authorization is new text; released text cannot be recalled; the maximum authorization age bounds, not removes, the replica window; the authoritative epoch source is for the security reviewer |
| PS-03 | Critical | Prevent syntax changes and disclosure after rehydration | proposed, awaiting human review | pseudonymization-dlp.md 3.5 (seven-step typed pipeline), 3.6 (response release state machine); P36, P108 | Renderer grammars must be modelled correctly and change between versions; a structured plain-text sink is declared, not verified; restored plain text can still mislead a reader |
| PS-04 | High | Establish bounded streaming release semantics | proposed, awaiting human review | pseudonymization-dlp.md 7.2, 7.4 (bounded parser limits), 3.6 (release invariant); P109 | The list of inspected fields and the normalisation table are new text (P136) and not reviewed; request limits and the memory reservation are new (P125) and unmeasured; limits are starting values to measure; some SDKs present truncated streams as complete; `buffer-full` latency unmeasured |
| PS-05 | Medium | Strengthen identifier randomness and collision specification | proposed, awaiting human review | pseudonymization-dlp.md 2.2.1, 2.2.2, 13; data-policy.md 16; P91, P110 | The exact value as the key of a mapping is new text (P135) and not reviewed; 128-bit identifiers cost tokens and copy fidelity; a shorter identifier would be a separate G-CRYPTO item; randomness source and encoding stay G-CRYPTO |
| LD-01 | Critical | Require an independent checkpoint signer for strong assurance | proposed, awaiting human review | vault-and-ledger.md 2.1.1 (profiles), 2.5.2 (signer invariants), 2.5.3 (checkpoint acceptance state machine); P63, P111 | Reservation before signing, reconciliation at start and after every restore, release after anchoring and the open intents by hash are new text (P126) and not reviewed; how long egress may go on while the signer is halted is an owner decision; signer throughput unmeasured; KMS key policy must exclude gateway identities; joint compromise of signer and anchor store; the stream-creation operator is an insider risk |
| LD-02 | Critical | Durably log transmission intent before egress | proposed, awaiting human review | vault-and-ledger.md 2.2.1 (intent and outcome state machine), 2.2.2; privacy-architecture.md 4.1 step 7a; P66, P112 | The store for intents must outlive the replica, which costs latency; who closes the stream of a lost replica; durable acknowledgement depends on platform fsync semantics; write-ahead latency unmeasured; `observe` and `warn` are blind while degraded under the proposed default |
| LD-03 | High | Establish checkpoint freshness and anti-rollback verification | proposed, awaiting human review | vault-and-ledger.md 2.7.1 (result classes), 2.7.2 (trust roots), 2.8 (retention evidence); P96, P97, P113 | The retention history and the uncovered tail are new text and not reviewed; auditors must obtain the head independently; freshness window is a guess to tune; anchor evidence trust stays C13 |
| LD-04 | High | Standardize canonical encoding | proposed, awaiting human review | vault-and-ledger.md 2.4.1 (RFC 8785 with schema restrictions), 2.4.2 (golden-vector format); P114 | The definitions of every field and list order are new text and not reviewed; JCS library availability in three languages not re-checked; the domain-tag form of the hash input stays C11 |
| LD-05 | Medium | Correct ratchet erasure semantics | proposed, awaiting human review | vault-and-ledger.md 2.3 (independent random epoch keys preferred, ratchet direction corrected); P82 | A ratchet KDF, if ever chosen, must be one-way (G-CRYPTO); wrapped epoch keys cannot be shredded alone; KMS key destruction rests on vendor controls |
| LD-06 | Medium | Separate offline and KMS-assisted verification | proposed, awaiting human review | vault-and-ledger.md 2.7.3 (offline and authorized online verification), 2.2, 2.2.3 (`content_tag` disabled); P62, P67, P115 | Tags over short lists reveal values by frequency (F34); what KMS request logging records for MAC operations is unverified beyond an AWS example; Google Cloud and Azure MAC support to confirm; owner may still choose the raw-key exception |
| LD-07 | Medium | Define long-term signature migration | proposed, awaiting human review | vault-and-ledger.md 2.5.1 (signed algorithm and key-version fields), 2.5.4 (agility and archival migration); P116 | Time-stamp evidence must be renewed before its algorithms weaken; a customer-trusted TSA is needed for the strong profile; archival witness format is a future G-CRYPTO item; no SSHSIG profile for ML-DSA found |
| VK-01 | Critical | Finalize nonce and DEK lifecycle | proposed, awaiting human review | vault-and-ledger.md 1.3.1 (data key per immutable unit, SP 800-38D limits), 1.3, 1.8, 1.9; P12, P83, P117 | A reviewed envelope implementation for the chosen KMS is unverified; one KMS call per write unmeasured; the SP 800-38D revision has no draft text yet |
| VK-02 | High | Use authoritative credential version state | proposed, awaiting human review | vault-and-ledger.md 1.3.2, 1.2 (V8), 1.4, 1.7; P92, P118 | The reconciliation and the order of the two writes are new text (P127) and not reviewed; it needs a complete ledger and a provider that answers; rollback resistance rests on the access control of the version record and on a freshness value outside the restored store (C1, P127); non-AWS logging of additional authenticated data unverified |
| VK-03 | Critical | Define independently destroyable keys for erasure | proposed, awaiting human review | vault-and-ledger.md 1.10.1 (erasure hierarchy), 1.10.2 (five states, erasure lifecycle state machine); P68, P69, P119 | How vendors other than AWS report completed destruction is unverified; copies of imported key material; backup inventory outside AegisQ; plaintext already at a provider is out of reach |
| VK-04 | High | Authenticate object manifests and recipient policy | proposed, awaiting human review | vault-and-ledger.md 1.8.1 (authenticated manifest, recipient policy, rewrapping); P83, P120 | Key commitment is undecided and needs a reviewed choice (P130); digest input and signature format are C14 decisions; publisher identity compromise; a removed recipient keeps keys it already obtained |
| VK-05 | High | Adopt a simpler default envelope profile | proposed, awaiting human review | vault-and-ledger.md 1.8.2 (E4 default, E1 experimental, E2 deferred, E3 after review), 1.1, 1.9, 1.12; P68, P121 | Objects leaving the KMS domain wait for E1 review or E3; the LAMPS composite definition is not published yet and library support is unverified |
| VK-06 | High | Define cache invalidation and revocation semantics | proposed, awaiting human review | vault-and-ledger.md 1.6.1 (cache identity, invalidation, credential cache state machine), 1.5, 1.7; P70, P122 | The generation check of 1.6.1 is new text and not reviewed; `T_inv` and cache lifetime to measure and set; provider-side revocation to confirm per provider |
| VK-07 | High | Independently authorize attested workloads | proposed, awaiting human review | vault-and-ledger.md 1.11 (job approval record, RFC 9180 limits, design-only until P2); P72, P85, P123 | Platform instance identity semantics unverified per vendor; the customer control plane becomes a trust anchor; no reviewed HPKE suite yet; the platform fields of C8 are undecided |

## By component

**Hybrid TLS (TLS-01 to TLS-04).** privacy-architecture.md section 11 was
rewritten: the gateway never depends on `aegisq-probe` and cannot construct its
`RecordOnly` verifier; one module builds the gateway's rustls configuration
from trust roots and a profile; a `strict-hybrid` profile offers only the
approved hybrid group list over TLS 1.3, never falls back, and exposes no
writer until the connection state machine reaches `Verified`; resumption,
tickets and 0-RTT are off on every leg in W1; pools are partitioned and
invalidated; every actual connection on every leg gets a posture record. The
probe keeps its documented record-only behaviour.

**Pseudonymization (PS-01 to PS-05).** pseudonymization-dlp.md now states the
PS-01 rules as invariants (no transform declassifies `restricted`; credentials
are never reversibly pseudonymized; a DLP pass never lowers a class), binds
each mapping to a full binding set and reauthorizes every restoration under an
authorization epoch, restores through a seven-step typed pipeline with
context-safe encoding and reparse (first release: structured plain-text sinks
only), bounds the streaming parser with named limits and buffers in full by
default for `confidential` and `restricted`, and uses 128-bit identifiers with
a stated collision bound and namespace isolation. data-policy.md 4.3 and 5.3
carry the classification side.

**Signed ledger (LD-01 to LD-07).** vault-and-ledger.md part 2 defines `basic`
and `strong` profiles, with a mandatory separate signer and ten invariants for
`strong`; a two-phase intent and outcome lifecycle (privacy-architecture.md 4.1
now records the intent before the provider leg); eight verifier result classes
and trust roots that never start from the first supplied checkpoint; RFC 8785
with integers as decimal strings and a golden-vector format; independent
random epoch keys preferred and the ratchet text corrected; offline and
authorized online verification split, with `content_tag` absent from the first
profile; signed algorithm and key-version fields and an archival migration
path.

**Vault (VK-01 to VK-07).** vault-and-ledger.md part 1 uses a data key per
immutable unit (one encryption per key) and records the SP 800-38D limits;
keeps authoritative version state outside the KMS encryption context and
nothing sensitive in that context; gives an erasure hierarchy with five
lifecycle states; adds an authenticated manifest and recipient policy with
authorised rewrapping; sets E4 as the default profile; defines cache identity,
invalidation and in-flight semantics without promising immediate global
revocation; and requires an independently authenticated job approval for
attested key release, which stays design-only until P2.

## AI review of 2026-12-23

An AI review read the packet at commit `63ed8187ff8c`. Where it says "accept",
that is the reviewer's result for the hashes it read. Since the owner's decision
of 2026-12-23 an independent AI review counts as much as a human one
([REVIEW_GATES.md](../REVIEW_GATES.md#what-counts-as-a-review)), but only through
an entry that the owner writes in the ledger; this packet records none. The
revised texts are new content that no reviewer has read. It reported 45
findings (F1 to F45) and 17 from a second reader (s1-1 to s1-17). The designs
answer them in the revision of 2026-12-24.

**The 23 findings.** The review saw 12 as resolved on paper and 11 only in part:
TLS-01, TLS-02, PS-01, PS-02, PS-04, LD-01, LD-03, VK-02, VK-03, VK-04 and
VK-06. The matrix says for each what was missing and what the text says now.

**The G-CRYPTO items.** The review's opinion per item, for the next
cryptographic reviewer to use or discard. Nothing here is decided.

| Item | Opinion of the AI review | Answer in the revision |
|---|---|---|
| C1 | Changes needed: tag length, joint restore, recoverable blocks | vault-and-ledger.md 1.3.1, 1.3.2, 2.8.1 |
| C2 | Changes needed; AWS KMS alone had no open point | 1.7: symmetric wrapping keys, binding in the content |
| C3 | Changes needed; K1 preferred | 1.8: tag length, downgrade defence. Key commitment: undecided, needs a reviewed choice |
| C4 | No objection from one reader, objection to E1 as it stood from the other; E3 needs a published definition | 1.8.2: E1 with one recipient |
| C5 | Cannot be decided: no construction is described | Stays open; the C table lists what a proposal must state |
| C6 | Changes needed (one reader: cannot be decided): no states, no rule between two policies | 1.8.1: transitions and rewrap state machine |
| C7 | Changes needed (one reader: no objection, with items before implementation): keys missing from the hierarchy | 1.10.1, 1.10.2 |
| C8, C9 | Changes needed; platform fields cannot be decided | 1.11: one formula, authentication by KEM. Platform fields stay undecided until P2 |
| C10 | No objection | 2.3: limits of tags stated (F34, F35) |
| C11 | Small changes | 2.4: exact hash input, six domain tags, two failure classes |
| C12 | Changes needed: reservation, restore, signer-set fields | 2.5.1 to 2.5.4 |
| C13 | Changes needed (one reader: no objection): retention period and start | 2.7.1, 2.8 |
| C14 | Changes needed: recipient policy, freshness, commitment | 1.8.1. Key commitment as C3 |
| Surrogate randomness | No objection | pseudonymization-dlp.md 2.2.1: alphabet and failure of the source |

**The questions of the handoff packet.** *State machines without a failure
transition:* the review named five (TLS connection, intent and outcome,
checkpoint acceptance, credential cache, erasure lifecycle), a kill switch that
led to two states in the mapping lifecycle, and a failure in step 6 of the
restoration that the response release did not handle (F15). All seven are
changed; the rewrap has a new machine of its own. *Insufficient
tests:* listed at the top of the test plan. *Threat rows that claimed too much
or had no owner:* corrected, and privacy-threat-model.md has a section "Owner
role and phase". *Implementation order:* the review found that W1-10 also
depends on part 2 of vault-and-ledger.md (2.2 to 2.4) and on the `Verified`
state that PLAN_2.0.md puts into W1-14, and W1-12 on the DLP design; that plan is
not part of this packet and its owner has the list.

## AI review of 2026-12-24

A second AI review read the revised packet at commit `0b768ec`
([ai/2026-12-24/P0A-design.md](ai/2026-12-24/P0A-design.md)). It compared the
answers to the 45 findings of 2026-12-23 with the text and accepted them, with two
exceptions: F8 was answered in part only, and F20 (key commitment) is open by
decision. It reported 15 new entries, P0Ab-1 to P0Ab-15, the last of which
collects about 20 smaller points. Its result was "changes requested" for the
documents that it names. The designs answer them in the second revision of
2026-12-24, which no reviewer has read.

| Item | What changed after this review |
|---|---|
| C1 | vault-and-ledger.md 1.3.2: reconciliation by version, order of counter and record, the checkpoint withdrawn as a source of freshness (P0Ab-2, P0Ab-13) |
| C7 | A deletion must survive a restore (P0Ab-9) |
| C11 | 2.2, 2.4, 2.5.1: every field, list order and genesis object defined (P0Ab-12) |
| C12 | 2.5.2, 2.5.3: open intents by hash, release after anchoring, old records accepted (r1-4, r1-6, r1-15, adv-17, adv-18) |
| C13 | 2.7: the uncovered tail (r1-7) |
| Surrogates | pseudonymization-dlp.md 2.2.2: exact value as the key of a mapping (P0Ab-4) |

Two choices are open and named as options, not decided: the serialisation over which
a tool definition is pinned (pseudonymization-dlp.md 8.2), and key commitment (C3,
C14) as before. The points about [aibom.md](../design/aibom.md) are not answered in
that document; the owner has the list.

## Open across all findings

1. **Human review.** No finding has a recorded human review. The handoff
   packet lists the questions each reviewer must answer and the ledger entry
   the owner records.
2. **Unverified statements.** Every "unverified" row of the matrix's standards
   tables (for example KMS logging of MAC messages, destruction reporting by
   vendors other than AWS, the status of the composite ML-KEM drafts, platform
   instance identity) is an open assumption for the reviewer.
3. **Unmeasured costs.** Full handshakes without resumption, `buffer-full`
   streaming, write-ahead intents and one KMS call per write all add latency
   the budget of privacy-architecture.md section 10 has not measured.
4. **G-CRYPTO items.** C1 to C14 and the surrogate randomness source stay
   proposals until a named cryptographer decides each one.
5. **Owner decisions.** The recommendations of review section 7 are recorded
   in PLAN_2.0.md "Decisions for the owner" as proposed defaults, not decided.
6. **Implementation order.** PLAN_2.0.md's enforcement track now follows review
   section 8 and each item cites the findings it depends on; none of those
   items may start before the P0a entries for its designs are in the ledger.
