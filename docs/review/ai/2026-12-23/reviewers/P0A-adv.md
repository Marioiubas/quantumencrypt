# P0A-adv: adversary against the P0a designs

AI review. Nothing here is built, so every finding is **reasoned from the text**; none is reproduced in code. Short names: VAULT/LEDGER = docs/design/vault-and-ledger.md (V&L), ARCH = privacy-architecture.md, DLP = pseudonymization-dlp.md, POLICY = data-policy.md, TM = privacy-threat-model.md, ATP = docs/review/P0A_ADVERSARIAL_TEST_PLAN.md.

## Read
| File | SHA-256 | Lines read |
|---|---|---|
| docs/design/vault-and-ledger.md | c2e06665b0cdc649a3801ea6dee7deb11746694ed384e6dfbc5be8e18dfb9652 | 1-918 (all) |
| docs/design/pseudonymization-dlp.md | 83fe0831105c1974b097c70c32742a6976aa276aaf0c37ec3604ba567ae6a8e5 | 1-1302 (all) |
| docs/design/privacy-architecture.md | 4c9457da5dd21905adc9ea7c119cfc0ec87a546737d4e9cc0dc7d67f425be83e | 1-1043 (all) |
| docs/design/data-policy.md | ee37fff9817e012036a6866785876b1b87e8b50c7658d8b95f0ebe6e29aa57be | 1-751 (all) |
| docs/design/privacy-threat-model.md | 1577bc7331361ebb7bc5f6159c6070c038cd1df912a80a3896c908d881256c63 | 1-416 (all) |
| docs/review/P0A_ADVERSARIAL_TEST_PLAN.md | e20613c47e6a7683d86f14d6799cb39692a2b46d59fe58ea4c83ec3d6c5ae112 | 1-116 (all) |

Also: rustls 0.23.48 `client/builder.rs` 172, 180 and `client_conn.rs` 541-546 (resumption and early-data defaults), for AT-03.

## Verdicts
| Path | Verdict | Reason |
|---|---|---|
| docs/design/vault-and-ledger.md | CHANGES REQUESTED | adv-1, 2, 7, 8, 9, 10 |
| docs/design/pseudonymization-dlp.md | CHANGES REQUESTED | adv-3 |
| docs/design/privacy-architecture.md | CHANGES REQUESTED | adv-2, 4, 5 |
| docs/design/data-policy.md | CHANGES REQUESTED | adv-2, 5, 6 |
| docs/review/P0A_ADVERSARIAL_TEST_PLAN.md | CHANGES REQUESTED | adv-11: AT-02, AT-06 and AT-11 controls do not fail as written |
| docs/design/privacy-threat-model.md | NOT REVIEWED as a target | Read in full only to check what is already admitted |

## Findings

### P0A-adv-1 (high): a revoked credential becomes `valid` again
- **Where:** V&L 143-151, 155, 159, 163-175; version record 100-105; test 441. ADV-AGENT / fault injector.
- **Preconditions:** an operator uses trigger 2 ("Emergency revocation of a credential or a version", 147) and the provider has not (yet, or cannot) revoke the key.
- **Route A, no fault needed.** (1) The entry goes `valid -> invalidated -> absent` (166-168). (2) The next request fetches. The only gate is a "passing version check" (165). (3) The version record holds only current and previous numbers and digests (101), or the secret manager's `AWSCURRENT` (100). Nothing says revocation changes it. The check passes, the entry is `valid`, and the revoked credential is injected. Line 155 allows exactly this ("fetches again or is denied").
- **Route B, partition.** (1) The replica misses `T_inv` and the entry is `stale`. (2) Revocation or rotation lands. (3) The link heals and the replica confirms the *current* generation. (4) `stale` leaves only "to `valid` after confirmation" or by eviction (167, diagram 171-174). There is no `stale -> invalidated` edge, so the old entry is served until expiry (5 minutes proposed, 151).
- **Route C, race.** A fetch passes the version check, the invalidation removes "every matching entry" (144; none exists yet), then the fetch inserts. The generation is confirmed, so the entry is used.
- **Breaks:** 159 (exposure is at most `T_inv` plus in-flight time), TM P122.
- **Admitted?** No. P122's residual is only `T_inv` plus in-flight; P16 lists revocation as a mitigation.
- **Test gap:** vault test 8 / AT-07 checks that "the old entry" is not used, so all of A passes.
- **Fix:** record revoked versions (and kill state) in the authoritative record and deny on fetch; tag each entry with the generation read *before* the fetch and require equality at insertion and injection; `stale -> invalidated` when the generation moved.

### P0A-adv-2 (medium): the kill switch has no freshness bound, so a cut-off replica keeps sending to a killed destination
- **Where:** POLICY 422-423; ARCH 551-554, 761-782; V&L 148, 156, 159. ADV-NET, with a compromised provider.
- **Preconditions:** the attacker blocks only the control/invalidation path of one replica. The provider and secret manager stay reachable. No switch was set before.
- **Steps:** (1) The operator sets the switch. (2) The replica's last-known state is "not killed". ARCH 553-554 denies in every mode only for "a destination last known as killed". (3) After `T_inv` it must fetch "from the authority for each request" (159). That authority is the secret manager or version record, which does not know the switch, so the fetch succeeds. (4) The pool check does not help: the partition key (761-766) has no kill state or generation, and comparing it with "the current one" uses the same outdated local view. So "a replica that missed a broadcast still refuses a stale connection" (774-776) is wrong. (5) Prompts and credentials keep flowing with no time limit.
- **Breaks:** POLICY 420 ("at once"), 425 ("applies in every mode"), V&L 159.
- **Admitted?** No. P28 covers restart and unreadable state; P104 and P122 admit only a bounded lag. POLICY 423 can be read as denying unknown state in enforcing modes, but no text says that old state becomes unknown, and `observe`/`warn` still forward. DLP 437-442 has the right rule (maximum age), for restoration only.
- **Related wrong residual:** P28 says a malicious operator affects "availability, not confidentiality" and that a switch "can only tighten". The same operators may *lift* it (POLICY 424), so one compromised operator reopens a destination killed because its provider was breached.
- **Fix:** a maximum confirmed age for kill state, deny past it in every mode, checked just before the first write; correct ARCH 774-776 and P28; consider two people for a lift.

### P0A-adv-3 (medium): in `transform` mode a secret in model output passes step 6
- **Where:** DLP 553-558, 608-610, 617, 620 against 879-883. Malicious model output.
- **Preconditions:** a scope in `transform`, not `fail-closed`.
- **Steps:** (1) The model emits a key as ordinary text; no surrogate is involved. (2) Output DLP is part of step 6, which denies. (3) The machine says "outside fail-closed, a denied step 6 reverts the occurrences to the surrogate form instead" (609-610; also 620). There is nothing to revert, or reverting leaves the key untouched. (4) The machine gives no re-check and no halt after the revert, so the segment goes on to release.
- **Contradicts:** 7.3 (879-880) halts on "a secret in output" with no mode limit; POLICY 325 makes `transform` an enforcing mode.
- **Same machine:** `inspected` leaves only to `reauthorized` (617), although step 2 can deny a tool call (490). No state has an edge for a kill switch, client cancel or upstream error.
- **Admitted?** No (P40 and P109 concern timing and bounds).
- **Fix:** separate the two outcomes of step 6: a failed *sink authorization* may revert and must then repeat steps 5 and 6; a *DLP hit* outside a restored value halts or redacts in both enforcing modes. Add deny and abort edges to every state before `released`.

### P0A-adv-4 (medium): taint is shed by a taint-store failover
- **Where:** ARCH 340-346, 355-363, 587. Fault injector / ADV-AGENT.
- **Preconditions:** the replicated store acknowledges on its primary and replicates later. The text asks only for a "confirmed" write (357) to a store "itself replicated" (587).
- **Steps:** (1) The session record exists at `internal`. (2) A restricted tool result raises it; the primary confirms; the response is released. (3) The primary fails before replication. (4) The promoted copy is readable and *has* a record, `internal`, so neither the "unreadable" nor the "no record" rule (360-362) fires. (5) The next call goes to an external sink. Restoring the store from a backup does the same.
- **Breaks:** 341-342 (taint holds across "restarts, failover").
- **Admitted?** No. P94's residual is outage only.
- **Fix:** define "confirmed" as durable on every copy that can be promoted, with linearizable reads; after a restore or an unclean failover, treat existing sessions and floors as `restricted`.

### P0A-adv-5 (medium): velocity limits and the `jti` replay cache have no shared state
- **Where:** POLICY 401-416, 54; ARCH 454-455, 586. Malicious tenant.
- **Steps:** ARCH 586 says "the only shared mutable state on the request path is the taint store", so counters and the `jti` cache are per replica. (1) With N replicas a principal gets about N times `max_requests` / `max_bytes`, and again after each restart. The missing-counter rule (416) does not fire, because a local counter is present. No text makes check-and-increment atomic either, so parallel requests all read the count below the limit. (2) A user assertion accepted by replica A is accepted again by B within `exp`.
- **Breaks:** POLICY 401 (limits per principal, destination, class); ARCH 454 and TM P90 (`jti` replay cache). Also contradicts the shared epoch, generation and kill state other sections need.
- **Admitted?** No row covers velocity limits. Only the *distinct-entity* counter is stated to be session-scoped (414). P90's residual names only issuers without sender constraint.
- **Fix:** name the store, its atomic reserve-then-send rule and its failure behaviour, or state limits as per replica.

### P0A-adv-6 (medium): `declassify` can overwrite a concurrent taint raise
- **Where:** ARCH 355-359; POLICY 371, 394. Malicious tool or model output, honest declassifier.
- **Steps:** (1) A declassifier reviews a session at `confidential` and issues `declassify` to `internal`. (2) Before the write lands, a tool result raises taint to `restricted`. (3) `declassify` is just "a logged write to the same store". It names the session and the new class (394), not the taint it reviewed. (4) Last write wins: restricted content now sits under `internal`. The logged operation looks legitimate, and the default ban on declassifying `restricted` (394, unless the org allows it) is bypassed. Merge-by-maximum covers raises only (355).
- **Also:** POLICY 375 says taint never decreases except by ending the session, while 371 and 394 allow lowering it.
- **Admitted?** No (P30 is about broad use, not a race).
- **Fix:** compare-and-set on a taint version the declassifier saw; refuse if it changed or a request is in flight; state the effect on the principal floor.

### P0A-adv-7 (medium): one lost reply halts checkpoint signing
- **Where:** V&L 671, 675-676, 686-695, 705-706. Fault injector or compromised gateway.
- **Steps:** (1) The signer commits number N and its signature; the reply is lost. (2) The writer retries. Same body: N is not "last plus one", so invariant 2 rejects, and no operation returns the stored signature. Rebuilt body ("retries with a corrected checkpoint", 705; `wall_time` and new records differ): invariant 7 says conflict, and the signer "stops signing for that ledger until an operator" acts. The same input also satisfies both `Parsed -> Rejected` and `Parsed -> Conflict`. (3) A compromised gateway can trigger the halt at will and work in the unsigned period.
- **Breaks:** 675 (recovery after a crash) in practice; 730 (anchoring frequency bounds the rewrite window) has no bound during a halt.
- **Admitted?** P111 admits records "not yet covered by an accepted checkpoint", but not that the untrusted party can extend that without limit.
- **Test gap:** ledger test 4 injects faults inside the signer, never on the reply.
- **Fix:** same number and same body returns the stored signature; a read operation for the last accepted checkpoint; check invariant 7 before 2; let the signer keep checkpointing from the store under a defined rule; say what enforcing scopes do during a long halt.

### P0A-adv-8 (medium): an "epoch shredded on its own" is recoverable from a backup
- **Where:** V&L 576, 581, 793 against 311, 317; test 831. Insider with backup access.
- **Preconditions:** the permitted variant where epoch keys are "wrapped by the tenant's CMK" (576), not MAC keys held in the KMS.
- **Steps:** (1) Epoch e is "destroyed" by deleting its wrapped key. (2) The insider restores the wrapped key from a backup. (3) The tenant CMK is live (it serves other epochs), so anyone with decrypt rights unwraps it. (4) They tag the enumerable principal list and re-identify the erased subject.
- **Breaks:** 576 ("any epoch can be shredded on its own, in any order") and 793. V&L 311 itself says deleting a wrapped key under a live CMK is "deletion, not erasure". The hierarchy table (313-319) has no ledger-epoch row.
- **Admitted?** Partly. 581 adds "provided no copy ... survives"; but P82 and P89 present the wrapped variant as the mitigation and list no such residual.
- **Fix:** per-epoch shredding only for keys held in the KMS as their own key (or under an epoch KMS key); add the row; add a backup-restore step to test 8 / AT-14.

### P0A-adv-9 (medium): a lost replica leaves a silent gap in the ledger
- **Where:** V&L 515, 526, 528, 542-543; ARCH 590. Fault injector / ADV-HOST.
- **Steps:** (1) Durable means storage that "survives a restart of the replica" (515), and ARCH 590 is a "local durable spool, async shipping". (2) The replica sends a prompt, then its node is lost or scaled down with its disk before shipping. (3) No writer restarts on that stream. The restart scan and the max-age closure are both done by that stream's writer (528), so neither runs. (4) The intent and its egress are gone from every surviving copy. In `basic` (all of W1) nothing reports it. In `strong` there is an age alarm (678) but no record of what was sent.
- **Breaks:** 528 ("always yields an explicit unresolved outcome, never a silent gap"); 803.
- **Admitted?** No. P112's residual is storage that acknowledges writes it has not persisted; here the storage behaved as specified.
- **Fix:** require the acknowledgement from storage that outlives the replica, or narrow the claim; define who closes an orphaned stream and how it is reported in `basic`.

### P0A-adv-10 (medium): early prefix deletion by shortening retention removes its own evidence
- **Where:** V&L 791-792. Insider who can get a policy change through.
- **Steps:** (1) Change retention from 365 days to 1 day; the change is a ledger record. (2) Wait until that record's interval is older than one day. (3) Request a prefix deletion through that interval. Check (b) uses the policy "in force" at deletion, now one day, so the writer and signer accept and issue retention evidence. (4) The verifier sees valid evidence and one-day retention throughout. The change record and every checkpoint naming the old policy hash are gone.
- **Breaks:** 792 ("shortening it is a recorded policy change, not a silent one").
- **Admitted?** P97's residual needs control of the anchor store *and* the policy pin; this needs only the policy change.
- **Fix:** apply the longest retention in force since each interval was written; retention evidence must carry the retention history and the digest of what was deleted; delay shortening by the old period.

### P0A-adv-11 (medium): negative controls that do not fail
- **Where:** ATP 46, 50, 55; V&L 434; ATP rule 3 (23-25: a test without a working control does not count as run).
- **AT-02:** a strict leg offers only hybrid groups, so against a classical-only server the handshake never completes (ARCH 695-698). A build that writes before the group check still delivers zero application bytes and *passes*. Use a leg whose ClientHello wrongly offers a classical group, with the early write.
- **AT-06:** the first release restores only into structured plain text (DLP 564-572). That grammar has no link or HTML node, so splicing raw values adds none: the control passes. Also, removing only the encoding is caught by the reparse, and removing only the reparse is masked by the encoding. Test each layer alone at its own output, plus both off, on a renderer model that has markup.
- **AT-11 (and vault test 1):** dropping the version from the associated data is not enough. Each version has its own data key (V&L 72) and the KMS context also binds the version (107-108), so the moved record still fails. The control must drop the version from both the context and the associated data, and move the wrapped key with the ciphertext.
- **Fix:** as given per test; the other weak controls are in the table below.

### P0A-adv-12 (low): smaller contradictions and missing edges
1. **Intent max age against live streams.** V&L 528 closes an old intent as `unresolved`; the machine (533-543) has no such edge from `Transmitting`, and `Closed` is terminal. A provider that drips past the request timeout gets the intent closed while bytes still flow; a later `halted` or partial-delivery outcome is a second outcome or is lost. Also `IntentPending -> Refused` on timeout (536) can leave a durable intent, later reported `unresolved` though nothing was sent. Fix: tie max age above the 10-minute response cap (DLP 926); define late outcomes and the refused-but-durable case.
2. **In-flight rule.** After revocation, V&L 156 lets a transmitting request finish; ARCH 779-780 aborts it if the connection no longer satisfies the new policy. Pick one.
3. **TLS `InUse`.** ARCH 822-834 has no edge for client cancel, upstream reset, timeout or a DLP halt. Pooling a connection with unread bytes of user A's response can serve them to user B of the same tenant (partition 761-766 has no user when the credential is shared). State: anything but a fully read response goes to `Closed`.
4. **Restoration check covers the epoch only.** Expiry, `retired` (DLP 311-319) and a taint change (an input of 3.1 item 5, line 408) are not epoch events (421-424), so a mapping that expires between steps 3 and 7 is still released (621). Re-check mapping state and taint at release.
5. **Resent history retires live surrogates.** Surrogates stay in output for most clients (DLP 567-571), chat APIs resend history (POLICY 381), and any input equal to a live surrogate retires it and mints another (DLP 199-202). Normal second turns, or a tool that echoes an opaque token (489), burn mappings toward the 10,000 bound, which denies in fail-closed scopes (265). Exempt surrogates the gateway itself issued into that context.
6. **Recipient removal.** After the policy drops a recipient, un-rewrapped objects fail consumer rule 2 (V&L 264), and rewrapping first breaks rule 4 (266). Vault test 10 (443) cannot hold for removal. Define a transition set.
7. **Verifier class for the starting point.** V&L 750-760 has no class for "start verified by retention evidence", and 792 defines the failure only under `strong`. A truncated ledger under `basic` may exit 0 (762). Add the class.
8. **Erasure diagram.** V&L 346 goes from `erasure incomplete` to `reported erased` when the last path goes, including for a request still in `pending deletion` (349), which can be cancelled. The text at 335 is right; fix the diagram.
9. **Certificate drift.** POLICY 147-151 lets certificate-name drift be relaxed to `warn`; ARCH 671-674 and 800 deny it in every mode. Exclude TLS identity from the relaxation.
10. **Report data.** The V&L 372 formula omits the job approval digest and job nonce that 401 requires, and C8 (870) and P86 repeat the short list (P2 only).

## Questions answered

**Roles.** Malicious tenant: 5, 12.5. Compromised provider: 2, 12.1. Malicious model output or tool: 3, 6. Insider with DB write: 4 (store restore); the credential-store rollback itself is stopped on paper (V&L 101-106). Insider with backup access: 8. Compromised gateway: 7, 9; false records and memory access are admitted (P13, P63, P111). Compromised approver: 2 (switch lift), 10; false waiver approval and a compromised publisher are admitted (P25, P120). Network attacker: 2. Fault injector: 1, 4, 6, 7, 9.

**State machines.** TLS connection: `InUse` edges missing (12.3). Mapping lifecycle: complete, but release does not consult it (12.4). Response release: deny and abort edges missing or wrong (3). Intent/outcome: max age, late outcome, lost replica (9, 12.1). Checkpoint acceptance: retry and overlap (7). Erasure: one wrong edge, no failure edge if the KMS refuses deletion (12.8). Credential cache: wrong and missing edges (1).

**AT-01 to AT-23: does the negative control exercise the failure?**

| Test | Answer |
|---|---|
| AT-01 | Yes for certificates; but one accept-all verifier fails at the first case, so the CRL case needs its own control (a verifier with no CRL loaded). |
| AT-02 | **No** for the early write (adv-11); yes for the classical-fallback build. |
| AT-03 | Yes: rustls' default is an in-memory session store, and host-only pooling reuses. Early data has no control (it is off by default). |
| AT-04 | Partly: authorize-at-minting fails correctly. "Keyed by session alone" does not cross tenants, since session IDs are random and principal-bound; the control must also reuse the ID and drop that check. No control for the unconfirmed epoch. |
| AT-05 | Yes for a URL of 513 to 2,048 characters, if the test forces `window` mode. The UTF-8, SSE, JSON and stream-count limits have no control. |
| AT-06 | **No** (adv-11). |
| AT-07 | Yes for duplicates (if the race is scheduled, not left to chance) and for the cross-tenant entry. No control for revocation; adv-1 passes this test. |
| AT-08 | Yes for both builds. But killing a process keeps the page cache, so a build without `fsync` passes; add power-loss or volume-loss injection. A lost replica is not tested (adv-9). |
| AT-09 | Yes for tampering and extension. No control for atomic acceptance; no lost-reply case (adv-7). |
| AT-10 | Yes for truncation, only if valid head and anchor inputs are supplied (otherwise exit 1 comes from a missing class). No control for rollback freshness or for `sig_alg`. |
| AT-11 | **No** for the credential half (adv-11); yes for the envelope-only consumer. |
| AT-12 | Yes for the built-in store. In W1 there is no store record to restore; that part needs a control with a pinned old `VersionId`. |
| AT-13 | Yes, though the shared key is flagged with no fault at all; add a build that reuses the data key on retry. |
| AT-14 | Yes for both. A wrapped epoch key restored from backup is not tested (adv-8). |
| AT-15 | Yes for the two planted leaks. The other sinks have no plant, and the match must also cover base64 and hex forms. |
| AT-16 | Yes, if the crash is injected between the two named writes. No control for rewrap, and removal cannot meet the criterion (12.6). |
| AT-17 | Only if connections are counted independently (at the test servers); otherwise a bypassing leg is invisible. No control for duplicate records. |
| AT-18 | Yes for declassification, with the parser check off. None for the credential mapping or the silent detector. |
| AT-19 | Unclear: a seeded generator passes statistical tests in one run. It must compare two process starts. No control for redraw or retirement. |
| AT-20 | Yes for encoding. The negative vectors need their own control (a lenient parser). |
| AT-21 | Partly: a build that tries the KMS, swallows the error and prints "not performed" passes. Trace network calls. No control for key-file reads or `content_tag`. |
| AT-22 | Yes for E2 refusal. None for the default profile or the E1 label. |
| AT-23 | Yes for measurement-only release. None for the replayed release message. |

## Considered and rejected
- Compromised gateway writes false records or omits them: admitted (P63, V&L 801-802).
- Concurrent class-hiding leaks, equality leaks, provider reading plaintext, memory compromise: admitted (P61, P60, P52, P13).
- Restored old credential in the store: stopped by the external version record; its own compromise is admitted (P92).
- Atomic commit across KMS and signer storage "impossible": it is implementable by signing first, then committing state and signature together.
- Taint shed by a different principal, by paraphrase or after the floor period: admitted (P29, POLICY 395).
- Distinct-entity limit avoided by opening sessions: admitted (POLICY 414).
- Key-shaped values in `observe`: POLICY 111 differs from ARCH 476, but it is flagged as an open owner decision (POLICY 713).
- Two gateways writing one stream after a restart: the text gives one stream per replica; no concrete path found.
- Cross-namespace surrogate collision: harmless as argued.
- Launch by another account with victim identifiers: stopped on paper by the job record and workload identity (V&L 397-402).

## Not checked
- No code, model or test was built. rustls was read only for two defaults; early-write behaviour in AT-02 rests on ARCH 695-711 and TLS semantics.
- Vendor behaviour (KMS deletion, Object Lock, Secrets Manager) and RFC citations were not re-verified.
- The implemented policy engine and resolver were not compared with POLICY; aibom.md, signing.md, the matrix, the test-vector document and other review files were not read.
- Cryptographic soundness of C1 to C14 beyond the scenarios above.
