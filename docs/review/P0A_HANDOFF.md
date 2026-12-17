# P0a human reviewer handoff packet

Status: **agent-written handoff; nothing is approved.** Plan:
[PLAN_2.0.md](../PLAN_2.0.md) workstream P0A-R-packet and section "P0a and
P0b". This packet is what a named human security reviewer and a named human
cryptographer, independent of the authors, receive for the P0a review of the
privacy designs after the remediation of the owner's review input of
2026-12-13. Nothing in it, and no test that checks it, records or replaces a
review.

## How to use this packet

1. Check out the commit that contains this file. Each document below must
   hash to the listed SHA-256 (`sha256sum <path>`); a mismatch means the
   document changed after the packet was written, and the reviewer reviews
   the hash they actually read, not the one listed here.
   `crates/aegisq-cli/tests/p0a_packet.rs` fails when a listed hash no longer
   matches, so a document change without a packet update does not pass the
   gate of record (`scripts/verify.sh`).
2. Read the review input and the consolidated status first, then the matrix
   entry of each finding next to the design text it cites.
3. Answer the questions for your role below, per document. An answer may be
   "changes requested"; the remediation workstreams then revise the text and
   this packet is regenerated with new hashes.
4. Give the owner, for each document you accept, the exact path, the SHA-256
   you read, your full name, the date and the scope of what you did and did
   not review. Only the owner records the entry (section "Ledger entry
   shape").

## Documents and hashes

`docs/design/data-policy.md` changed after this packet was first written: the fixes for findings AQ-01 to AQ-04 of the code review of 2026-12-14 ([aegisq-code-review-2026-12-14.md](aegisq-code-review-2026-12-14.md)) added rules on flow waiver grants, missing counters, equal decisions across classes and fixture expectations, including the categories expectation added later. The hash below is of the changed file; `git log -- docs/design/data-policy.md` shows each change.

PLAN_2.0.md is context, not a reviewed design: it changes with every
workstream and is not hashed here. This handoff cannot list its own hash; the
owner pins it by the commit id.

| Document | SHA-256 | Role in the review |
|---|---|---|
| `docs/design/privacy-architecture.md` | `4c9457da5dd21905adc9ea7c119cfc0ec87a546737d4e9cc0dc7d67f425be83e` | Design: component map, request lifecycle (4.1 intent before egress), rehydration summary (4.3), hybrid TLS (section 11) |
| `docs/design/data-policy.md` | `ee37fff9817e012036a6866785876b1b87e8b50c7658d8b95f0ebe6e29aa57be` | Design: classes, flows, modes, waivers, per-part coverage, declassification invariant (4.3, 5.3) |
| `docs/design/pseudonymization-dlp.md` | `83fe0831105c1974b097c70c32742a6976aa276aaf0c37ec3604ba567ae6a8e5` | Design: surrogates, binding set, restoration pipeline, streaming limits, acceptance tests (section 14) |
| `docs/design/vault-and-ledger.md` | `c2e06665b0cdc649a3801ea6dee7deb11746694ed384e6dfbc5be8e18dfb9652` | Design: vault (part 1) and audit ledger (part 2), G-CRYPTO items C1 to C14, acceptance tests (1.13, 2.11) |
| `docs/design/aibom.md` | `2254c42f9bd5e7b9901b28c94f74447c0ad9afee769aaf6178035336e2614949` | Design: AI discovery in `aegisq scan --ai` (no P0a finding; reviewed for completeness of P0a scope) |
| `docs/design/privacy-threat-model.md` | `1577bc7331361ebb7bc5f6159c6070c038cd1df912a80a3896c908d881256c63` | Threat model: rows P1 to P123, gaps G1 to G74 |
| `docs/review/p0a-owner-design-review-2026-12-13.md` | `8e6c1a66e5a5270e4795c3cd8493e5a4989481753cad4dba128b4a3699c54e30` | Review input (changes requested), the 23 findings |
| `docs/review/P0A_REMEDIATION_MATRIX.md` | `729556c04a5f786a5fbc97696d8b73dc0af76266294d14803ee367ad0f02c332` | Per-finding evidence, correction, acceptance test, assumptions, status; standards tables |
| `docs/review/P0A_CRYPTO_SECURITY_REVIEW.md` | `5b5c27f1d0525aae984ee8bb97e7811644a79884ce490dd182c5d101d90c09f4` | Consolidated status of the 23 findings |
| `docs/review/P0A_ADVERSARIAL_TEST_PLAN.md` | `e20613c47e6a7683d86f14d6799cb39692a2b46d59fe58ea4c83ec3d6c5ae112` | Planned tests AT-01 to AT-23 for review section 6 and every finding |
| `docs/review/P0A_TEST_VECTORS.md` | `b05e4b62ea925f1a18154ad799258a18ce0b3a4e292c5a75b2850d625c8f7d5c` | Vector and interoperability formats; no vector computed |

## Questions for both reviewers

- Does every finding's proposed correction in the matrix match the design
  text it cites, at the hash you read?
- Is any "unverified" row of the matrix's standards tables load-bearing for a
  correction you would otherwise accept? Which ones must be verified before
  you accept the design?
- Does any state machine (TLS connection, mapping lifecycle, response release,
  intent and outcome, checkpoint acceptance, erasure lifecycle, credential
  cache) leave a state without a defined failure transition?
- Is each planned adversarial test in the test plan sufficient for its review
  section 6 row, and does its negative control actually exercise the failure?
- Does the implementation order in PLAN_2.0.md (review section 8) put any work
  item before a design it depends on?

## Questions per document

The security reviewer answers the questions marked **S**, the cryptographer
those marked **C**.

### Questions on privacy-architecture.md

- **S** Section 11.2: are the dependency ban and the source checks enough to
  keep the probe's `RecordOnly` verifier out of the gateway (TLS-01)? Is
  revocation through customer CRLs and short-lived certificates, without
  OCSP, acceptable for each leg?
- **S** Section 11.8 and the connection state machine: can any code path
  write an application byte before `Verified` (TLS-03)? Is pool partitioning
  and invalidation in 11.6 complete for tenant, credential and policy changes
  (TLS-02)?
- **C** Section 11.3 and 11.4: is the proposed approved group list
  (X25519MLKEM768, RFC 10024 section 7.1) and the refusal of classical
  fallback correct for `strict-hybrid`? Does disabling resumption, tickets and
  0-RTT remove the TLS-02 concerns, and what would a later `psk_dhe_ke`
  proposal need?
- **S** Section 4.1: does step 7a (intent durably acknowledged before the
  provider leg) hold on every path, retries and reroutes included (LD-02)?
- **S** Sections 11.9 and 11.10: are posture records per actual connection
  complete for every leg, and do they exclude content and credentials
  (TLS-04)?

### Questions on data-policy.md

- **S** Sections 4.3 and 5.3: is the PS-01 invariant (no transform
  declassifies `restricted`; credentials never reversibly pseudonymized; a
  detector pass never lowers a class) stated so the parser and engine can
  enforce it, not only lint?
- **S** Section 5.3 and 6.2: does per-part coverage guarantee that a detector
  hit cannot loosen a decision, and that a part without a source binding is
  denied in `fail-closed` mode?
- **S** Waivers: does the strict reading of `uncategorised` close the gap
  W1-19c and W1-19d addressed, and can a waiver from the restricted party's
  own file loosen anything?

### Questions on pseudonymization-dlp.md

- **S** Sections 2.2.5, 2.2.6 and 3.1: is the binding set complete, and does
  the authorization epoch withdraw a revoked authorization before any more
  restored text is released (PS-02)? Is the maximum authorization age an
  acceptable bound?
- **S** Section 3.5: does the seven-step typed pipeline prevent a restored
  value from changing syntax in every supported renderer (PS-03)? Is
  restricting the first release to structured plain-text sinks sufficient?
- **S** Section 7.4: are the streaming limits and the release invariant
  complete, and is `buffer-full` by default for `confidential` and
  `restricted` the right default (PS-04)?
- **C** Sections 2.2.1 and 2.2.2: is 128 random bits from the OS CSPRNG, with
  the stated collision bound and namespace isolation, an acceptable surrogate
  specification (PS-05)? What would a shorter identifier need?

### Questions on vault-and-ledger.md

- **C** Section 1.3.1: does a data key per immutable unit with one AES-GCM
  encryption per key satisfy the SP 800-38D limits under restart, retry and
  concurrency (VK-01)? Which envelope implementation would you accept for C1?
- **S** Section 1.3.2: is the authoritative version record rollback-resistant
  enough, and is the encryption context free of sensitive data (VK-02)?
- **C** Sections 1.10.1 and 1.10.2: does the erasure hierarchy name every
  recovery path, and are the five states and the claim allowed in each
  correct (VK-03)?
- **C** Sections 1.8.1 and 1.8.2: is the authenticated manifest and recipient
  policy sound (VK-04, C14), and is E4 by default with E1 experimental, E2
  deferred and E3 after review the right profile set (VK-05)?
- **S** Section 1.6.1: are cache identity, invalidation triggers, in-flight
  behaviour and `T_inv` acceptable, given that the design does not promise
  immediate global revocation (VK-06)?
- **C** Section 1.11: is the job approval record an independently
  authenticated binding, and are the RFC 9180 limits recorded correctly; does
  the section stay design-only until P2 (VK-07, C8, C9)?
- **S** Sections 2.1.1, 2.5.2 and 2.5.3: are the signer's nine invariants and
  the checkpoint acceptance state machine sufficient for the `strong` profile
  (LD-01)?
- **S** Sections 2.2.1 and 2.2.2: is the intent and outcome lifecycle,
  including the `unresolved` outcome and the per-mode failure semantics,
  correct (LD-02)?
- **C** Sections 2.7.1, 2.7.2 and 2.8: do the result classes, trust roots and
  retention evidence prevent rollback (LD-03, C13)?
- **C** Sections 2.4.1 and 2.4.2: are the RFC 8785 schema restrictions and the
  golden-vector specification sufficient (LD-04, C11)?
- **C** Section 2.3: is the corrected ratchet text right, and are
  independent random epoch keys the right preference (LD-05, C10)?
- **S** Section 2.7.3: is the split between offline and authorized online
  verification, with `content_tag` disabled in the first profile, acceptable
  (LD-06)?
- **C** Sections 2.5.1 and 2.5.4: are the signed agility fields and the
  archival migration path sufficient (LD-07, C12)?

### Questions on aibom.md

- **S** No P0a finding concerns this design. Does anything in it depend on a
  remediated design in a way the remediation changed (for example gateway
  hosts in `scan --ai`)? Does `scan --ai` stay free of network access?

### Questions on privacy-threat-model.md

- **S** Do rows P101 to P123 and the corrected rows cite each finding and
  state the residual risk honestly? Is any review-input concern without a
  row?
- **S** Are gaps G51 to G74 each owned by a work item or an owner decision?
- **C** Do the cryptographic rows (P12, P63, P68, P69, P82, P83, P85, P91 to
  P93, P96, P97 and P110 to P123) describe the constructions the designs
  propose, without claiming more than the primitives give?

## Ledger entry shape

Only the owner adds entries to `docs/reviews/LEDGER.toml`. Agents, bots and
contributors never add, change or remove an entry, including `verified_by`
(the file's header and CONTRIBUTING.md). One entry records one review of one
document at one exact SHA-256 by one named human. A design reviewed by both
reviewers gets two entries. Each G-CRYPTO item (C1 to C14 and the surrogate
randomness source) is named in the `scope` of the cryptographer's entry for
the document that defines it, and accepted only as far as that scope says.

```toml
[[review]]
path = "docs/design/vault-and-ledger.md"
sha256 = "<the 64 lowercase hex digits the reviewer read>"
gate = "G-CRYPTO"             # "G-SEC" for the security reviewer's design review
reviewer = "<full name of the independent human reviewer>"
date = 2027-01-31             # a TOML date, not a string
scope = "P0a design review of <sections>. G-CRYPTO items accepted: <list or none>. Changes requested: <list or none>. Not reviewed: implementation, deployment, <other exclusions>."
verified_by = "<owner, confirming the reviewer and the hash>"
```

Notes for the owner:

- `gate` takes the values `scripts/check_review_gates.py` accepts, `G-SEC` or
  `G-CRYPTO`. P0a approval of a design is recorded with the gate of the
  reviewer's role, as PLAN_2.0.md "P0a and P0b" states (a named human, the
  exact SHA-256, an owner entry).
- `scripts/check_review_gates.py` currently lists code and snapshot paths
  only, so it reports a design entry as "not a gated path; ignored". The
  entry is still the record PLAN_2.0.md requires; adding the design documents
  to the script's gated list is a separate change for the owner to decide.
- An entry with `scope` saying "changes requested" records the review but
  approves nothing; gateway or vault code waits for an entry whose scope
  accepts the design it depends on.
- When a document changes after its entry, the old entry stays as history and
  the new hash needs a new review and a new entry.
