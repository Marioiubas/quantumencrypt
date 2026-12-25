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

**Revision of 2026-12-24.** An AI review of 2026-12-23 read the packet at the
hashes of the table "Earlier hashes" below and asked for changes. It was not a
human review. Since the owner's decision of that day an independent AI review
counts as well ([REVIEW_GATES.md](../REVIEW_GATES.md#what-counts-as-a-review)),
through a ledger entry that only the owner writes; where this packet says "human
reviewer", that decision applies. The review asked for changes in every document
below except `aibom.md`, and nobody has reviewed the revised texts. Ten documents were revised and
the hashes below are those of the revised files; this revision is not approved
either. Two documents are byte for byte the same as before: `docs/design/aibom.md`
and the owner's review input.

**Second revision of 2026-12-24.** A second AI review, of 2026-12-24
([ai/2026-12-24/P0A-design.md](ai/2026-12-24/P0A-design.md)), read the packet at the
hashes of the table "Earlier hashes, second AI review" below. It was not a human
review. It asked for changes in seven documents and found nothing to object to in
`aibom.md` beyond low points. Ten documents, this one included, were revised again
to answer its findings P0Ab-1 to P0Ab-15, and the hashes below are those of the
files after that. Nobody has reviewed them, and this revision is not approved.
`docs/design/aibom.md` and the owner's review input are still byte for byte the
same; the low points about `aibom.md` are therefore not answered in it.

**Revision of 2026-12-25.** The third AI review ([ai/2026-12-25/U10-data-policy.md](ai/2026-12-25/U10-data-policy.md))
was about the code of the candidate, not about this packet. Its finding V9-5 was that
two documents say something else than the code: when a destination's declaration counts
(from `declared_on` to `review_by`, jurisdictions included). `docs/design/data-policy.md`
and row P52 of `docs/design/privacy-threat-model.md` say so now. Nobody has reviewed the
two files as they are, and this revision is not approved.

PLAN_2.0.md is context, not a reviewed design: it changes with every
workstream and is not hashed here. This handoff cannot list its own hash; the
owner pins it by the commit id.

| Document | SHA-256 | Role in the review |
|---|---|---|
| `docs/design/privacy-architecture.md` | `fc1dff20e76bf56c3e6e001d41f69b9a8c0e2a28cdc48569faa149ba839cb760` | Design: component map, request lifecycle (4.1 intent before egress), rehydration summary (4.3), hybrid TLS (section 11) |
| `docs/design/data-policy.md` | `5a3724ff7034c0112dcd9634fd469e8bd88fead47fe1607d774fd2770650b09f` | Design: classes, flows, modes, waivers, per-part coverage, declassification invariant (4.3, 5.3) |
| `docs/design/pseudonymization-dlp.md` | `4ac91e4bfb18fde417f48f39ef5a11a8f88165fb6a696d1266105836842a4cc5` | Design: surrogates, binding set, restoration pipeline, streaming limits, acceptance tests (section 14) |
| `docs/design/vault-and-ledger.md` | `1e56011ee55ac3c555245d967601d0d25164c88eaaece4e2bea86d27695c17df` | Design: vault (part 1) and audit ledger (part 2), G-CRYPTO items C1 to C14, acceptance tests (1.13, 2.11) |
| `docs/design/aibom.md` | `2254c42f9bd5e7b9901b28c94f74447c0ad9afee769aaf6178035336e2614949` | Design: AI discovery in `aegisq scan --ai` (no P0a finding; reviewed for completeness of P0a scope) |
| `docs/design/privacy-threat-model.md` | `af7b273fb13a5cd6e12752c778d61cdf24e329c41ad01776dfe20a38c80eb9b3` | Threat model: rows P1 to P139, gaps G1 to G94, owner role and phase |
| `docs/review/p0a-owner-design-review-2026-12-13.md` | `8e6c1a66e5a5270e4795c3cd8493e5a4989481753cad4dba128b4a3699c54e30` | Review input (changes requested), the 23 findings |
| `docs/review/P0A_REMEDIATION_MATRIX.md` | `2f1dcfb17b5d6131d2e832e07f65730d10f0f0274cd1bc34f8d3efe4a8607f5c` | Per-finding evidence, correction, acceptance test, assumptions, status; standards tables |
| `docs/review/P0A_CRYPTO_SECURITY_REVIEW.md` | `9e9b37ba4219c53d3e2df5fb06faf5ca7f2392a86b6f059c6e57b75918dd5037` | Consolidated status of the 23 findings; opinions of the AI review on C1 to C14; what the second AI review asked for |
| `docs/review/P0A_ADVERSARIAL_TEST_PLAN.md` | `26e88965b422217833f359aa6d8a9281cb4e4b67308af6f6e5752db794df01c5` | Planned tests AT-01 to AT-44 for review section 6 and every finding |
| `docs/review/P0A_TEST_VECTORS.md` | `59d9738658a4e1b35d70cb31a2ef88d1cc33635c61dbdbc71158aa1ddc6579f0` | Vector and interoperability formats; no vector computed |

### Earlier hashes

The files as the AI review of 2026-12-23 read them, all at commit
`63ed8187ff8c` (`git show 63ed8187ff8c:<path>`). The commit in the last column
is the one that wrote that version of the file.

| Earlier document | Earlier SHA-256 | Written by commit |
|---|---|---|
| `docs/design/privacy-architecture.md` | `4c9457da5dd21905adc9ea7c119cfc0ec87a546737d4e9cc0dc7d67f425be83e` | `37622d3` |
| `docs/design/data-policy.md` | `ee37fff9817e012036a6866785876b1b87e8b50c7658d8b95f0ebe6e29aa57be` | `17ea9b6` |
| `docs/design/pseudonymization-dlp.md` | `83fe0831105c1974b097c70c32742a6976aa276aaf0c37ec3604ba567ae6a8e5` | `5b88773` |
| `docs/design/vault-and-ledger.md` | `c2e06665b0cdc649a3801ea6dee7deb11746694ed384e6dfbc5be8e18dfb9652` | `11ba518` |
| `docs/design/privacy-threat-model.md` | `1577bc7331361ebb7bc5f6159c6070c038cd1df912a80a3896c908d881256c63` | `11ba518` |
| `docs/review/P0A_REMEDIATION_MATRIX.md` | `729556c04a5f786a5fbc97696d8b73dc0af76266294d14803ee367ad0f02c332` | `37622d3` |
| `docs/review/P0A_CRYPTO_SECURITY_REVIEW.md` | `5b5c27f1d0525aae984ee8bb97e7811644a79884ce490dd182c5d101d90c09f4` | `37622d3` |
| `docs/review/P0A_ADVERSARIAL_TEST_PLAN.md` | `e20613c47e6a7683d86f14d6799cb39692a2b46d59fe58ea4c83ec3d6c5ae112` | `37622d3` |
| `docs/review/P0A_TEST_VECTORS.md` | `b05e4b62ea925f1a18154ad799258a18ce0b3a4e292c5a75b2850d625c8f7d5c` | `37622d3` |
| `docs/review/P0A_HANDOFF.md` (this file) | `b615f7686a034d82f242a289fef09f73b1d6329d436f117bf6b1d99e5a543a8e` | `71a8fa9` |

### Earlier hashes, second AI review

The files as the AI review of 2026-12-24 read them (`git show 0b768ec:<path>`).
The commit in the last column is the one that wrote that version of the file.

| Earlier document | Earlier SHA-256 | Written by commit |
|---|---|---|
| `docs/design/privacy-architecture.md` | `49e820343a3cd887c821169215fdabbeae471514c3ea31884e82c62e54f16433` | `e648d2e` |
| `docs/design/data-policy.md` | `a53d2785782954aa096448185743407e7d4c231a08423f2263bfcfd7ceaab73c` | `cb63a1e` |
| `docs/design/pseudonymization-dlp.md` | `ebe6a1ba0897684529653c3f4b1520e77fd3c468629d370176ec8bdc2230e1c7` | `cb63a1e` |
| `docs/design/vault-and-ledger.md` | `0f74c0892867ed48f573feab9a73391bbd7f26782740c807aa682bb95c2e39e8` | `e648d2e` |
| `docs/design/privacy-threat-model.md` | `b0154a5b5b2ca978cf133955575d5a48089029b90d786434ec09014043d38d0e` | `cb63a1e` |
| `docs/review/P0A_REMEDIATION_MATRIX.md` | `ecbd52988af26e5e3bb3ae33579f2f0abad7d23a9ee4c7cb1737187b737820c9` | `cb63a1e` |
| `docs/review/P0A_CRYPTO_SECURITY_REVIEW.md` | `53d5f9c16f740755c96683ee4c7503fff717ecf1d6989d125e51493ee6386ac5` | `cb63a1e` |
| `docs/review/P0A_ADVERSARIAL_TEST_PLAN.md` | `8ec8d5dd9e04dcbe87b9b530b97849eafd85187a2d34cee49b78c75cdefd8e1d` | `e648d2e` |
| `docs/review/P0A_TEST_VECTORS.md` | `05dde161f20cb93f45e145d8b1aa8839d866ba49e81b9f692eef6ff872984de5` | `e648d2e` |
| `docs/review/P0A_HANDOFF.md` (this file) | `c562830abe245853a5f3423363d252759fc68a36aa90a48e7037d406357c4ea6` | `cb63a1e` |

### Earlier hashes, before the revision of 2026-12-25

The two files as they were in the fifth and sixth candidates
(`git show 98982a7:<path>`).

| Earlier document | Earlier SHA-256 | Written by commit |
|---|---|---|
| `docs/design/data-policy.md` | `2858a471e85b05f284d51ee1fe0629a9ef334ac32a13b5e23f6216e2e1c14ea4` | `b334ee1` |
| `docs/design/privacy-threat-model.md` | `7566790ad4b828881a76017b4be28c7ad21f92c2bae7ece43bb529b5473f6074` | `b334ee1` |

## Questions for both reviewers

- The matrix has a paragraph "Revision of 2026-12-24" per finding. Does it match
  the design, and are the 11 findings that the AI review called partly resolved
  resolved now?
- Twelve entries have a paragraph "Second revision of 2026-12-24". Does it match the
  design, and does it answer the finding of the second AI review that it names?
- Does every finding's proposed correction in the matrix match the design
  text it cites, at the hash you read?
- Is any "unverified" row of the matrix's standards tables load-bearing for a
  correction you would otherwise accept? Which ones must be verified before
  you accept the design?
- Does any state machine (TLS connection, mapping lifecycle, response release,
  intent and outcome, checkpoint acceptance, erasure lifecycle, credential
  cache, rewrap) leave a state without a defined failure transition?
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

- **S** Sections 4.4, 4.5 and 9: is the meaning of a confirmed write enough to
  keep taint across a failover, and is `T_kill`, after which all traffic stops
  in every mode, acceptable (F2 to F5)?
- **S** Section 5.1: are the request limits complete (F45)?
- **S** Sections 11.2 item 7, 11.5 and 11.8: does every client library fall
  under a rule, are the server-side settings complete, and can a connection in
  doubt return to the pool (F14, F32, F44)?
- **S** Section 4.4: is it right that every principal is `restricted` for one floor
  period after a restore, and is the incarnation outside the store enough to notice
  the restore (P0Ab-5)?
- **S** Section 6: are the two accepted forms of a user assertion the right ones,
  and complete (r1-10)?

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
- **S** Section 5.3 and decision 6: is the rule in force (no transform
  declassifies `restricted`, `redact` included) right until the owner decides,
  and what would an answer that allows `redact` have to require (F43)?
- **S** Section 5.3: is the condition for lowering a class strict enough (P0Ab-1)?
  It rests on the detectors that the policy declares for each category.
- **S** Sections 4.2 and 9.1: are the treatment of an unmapped label and the
  counting of limits right (P0Ab-7, P0Ab-11)?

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
- **C** Section 2.2.2: is the exact value the right key of a mapping (P0Ab-4)?
- **S** Sections 3.5, 4.1 and 4.2: are the definition of an expected hit, the table of
  invisible characters and the list of inspected fields sufficient (P0Ab-3, P0Ab-6,
  adv-14)?
- **C** Section 8.2: which serialisation for the pin of a tool definition? Options are
  recorded and none is chosen (r1-12).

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
- **S** Sections 2.1.1, 2.5.2 and 2.5.3: are the signer's ten invariants, the reservation before signing and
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

- **C** Section 1.8: which option for key commitment (KC1, KC2 or accepting the
  risk, KC3)? This is undecided and needs a reviewed choice (F20, C3, C14).
- **C** The C table, C5: no construction is proposed. Is the list of what a
  proposal must state complete?
- **S** Section 1.3.2: is the freshness value outside the restored store an
  acceptable check against a joint restore (F8)?
- **S** Section 2.2.1: which stores outlive the replica, and who may close the
  stream of a lost one (F10)?
- **C** Sections 1.10.1, 2.3 and 2.8.1: is it right that a wrapped epoch key is
  never reported as erased while the CMK exists (F9), and is the format of the
  recoverable block sound (F22)?
- **C** Section 1.3.2: does the reconciliation bring back no revoked version, and does
  the order of the two writes leave no gap (P0Ab-2, P0Ab-13)?
- **C** Sections 2.2, 2.4 and 2.5.1: is every byte that is hashed or signed defined now
  (P0Ab-12)?
- **S** Sections 2.5.2 and 2.7: can the signer be stopped or made to sign two histories
  after a restore, and is the uncovered tail reported in a way that nobody overlooks
  (r1-4, r1-6, r1-7, r1-15)?

### Questions on aibom.md

- **S** No P0a finding concerns this design. Does anything in it depend on a
  remediated design in a way the remediation changed (for example gateway
  hosts in `scan --ai`)? Does `scan --ai` stay free of network access?

### Questions on privacy-threat-model.md

- **S** Do rows P101 to P139 and the corrected rows cite each finding and
  state the residual risk honestly? Is any review-input concern without a
  row?
- **S** Are gaps G51 to G94 each owned by a work item or an owner decision (the
  section "Owner role and phase")?
- **C** Do the cryptographic rows (P12, P63, P68, P69, P82, P83, P85, P91 to
  P93, P96, P97, P110 to P123, P126, P127, P130, P131, P135, P137 and P138) describe the constructions the designs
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

- `gate` takes the values `cargo xtask review-gates` accepts, `G-SEC` or
  `G-CRYPTO`. P0a approval of a design is recorded with the gate of the
  reviewer's role, as PLAN_2.0.md "P0a and P0b" states (a named human, the
  exact SHA-256, an owner entry).
- `cargo xtask review-gates` currently lists code and snapshot paths
  only, so it reports a design entry as "not a gated path; ignored". The
  entry is still the record PLAN_2.0.md requires; adding the design documents
  to the script's gated list is a separate change for the owner to decide.
- An entry with `scope` saying "changes requested" records the review but
  approves nothing; gateway or vault code waits for an entry whose scope
  accepts the design it depends on.
- When a document changes after its entry, the old entry stays as history and
  the new hash needs a new review and a new entry.
