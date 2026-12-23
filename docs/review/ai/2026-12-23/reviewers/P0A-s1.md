# P0A-s1: security architect, security-role review of the P0a designs

Commit 63ed8187ff8c, read from the pinned tree. This is a review of design text plus the checks listed. It is not an approval by a human reviewer.

Short names: PA privacy-architecture.md, DP data-policy.md, PD pseudonymization-dlp.md, VL vault-and-ledger.md, TM privacy-threat-model.md, MX P0A_REMEDIATION_MATRIX.md, AT-nn tests of P0A_ADVERSARIAL_TEST_PLAN.md.

## Read

All 11 hashes in P0A_HANDOFF.md match (`sha256sum -c`). Read in full unless stated.

| File | SHA-256 (computed) | Lines |
|---|---|---|
| docs/review/P0A_HANDOFF.md | b615f7686a034d82f242a289fef09f73b1d6329d436f117bf6b1d99e5a543a8e | 210 |
| docs/design/privacy-architecture.md | 4c9457da5dd21905adc9ea7c119cfc0ec87a546737d4e9cc0dc7d67f425be83e | 1043 |
| docs/design/data-policy.md | ee37fff9817e012036a6866785876b1b87e8b50c7658d8b95f0ebe6e29aa57be | 751 |
| docs/design/pseudonymization-dlp.md | 83fe0831105c1974b097c70c32742a6976aa276aaf0c37ec3604ba567ae6a8e5 | 1302 |
| docs/design/vault-and-ledger.md | c2e06665b0cdc649a3801ea6dee7deb11746694ed384e6dfbc5be8e18dfb9652 | 918 |
| docs/design/aibom.md | 2254c42f9bd5e7b9901b28c94f74447c0ad9afee769aaf6178035336e2614949 | 431 |
| docs/design/privacy-threat-model.md | 1577bc7331361ebb7bc5f6159c6070c038cd1df912a80a3896c908d881256c63 | 416 |
| docs/review/p0a-owner-design-review-2026-12-13.md | 8e6c1a66e5a5270e4795c3cd8493e5a4989481753cad4dba128b4a3699c54e30 | 152 |
| docs/review/P0A_REMEDIATION_MATRIX.md | 729556c04a5f786a5fbc97696d8b73dc0af76266294d14803ee367ad0f02c332 | 1111 |
| docs/review/P0A_CRYPTO_SECURITY_REVIEW.md | 5b5c27f1d0525aae984ee8bb97e7811644a79884ce490dd182c5d101d90c09f4 | 139 |
| docs/review/P0A_ADVERSARIAL_TEST_PLAN.md | e20613c47e6a7683d86f14d6799cb39692a2b46d59fe58ea4c83ec3d6c5ae112 | 116 |
| docs/review/P0A_TEST_VECTORS.md | b05e4b62ea925f1a18154ad799258a18ce0b3a4e292c5a75b2850d625c8f7d5c | hash only, content not read |

Also read: docs/PLAN_2.0.md L523-645; crates/aegisq-probe/src/tls.rs and crates/aegisq-policy/src/data/engine.rs in full; parts of lint.rs, format.rs and deny.toml; the relevant parts of the rustls 0.23.48 source.

## Verdicts

| Path | Verdict (security role) | Reason |
|---|---|---|
| docs/design/privacy-architecture.md | changes requested | Findings 2, 6 (medium); 9, 10, 11 (low) |
| docs/design/data-policy.md | changes requested | Finding 1 (medium): a stated invariant is false for `redact`; 12, 17 (low) |
| docs/design/pseudonymization-dlp.md | changes requested | Findings 1, 5 (medium); 7, 13, 14 (low) |
| docs/design/vault-and-ledger.md | changes requested | Findings 3, 4 (medium); 8, 9, 15 (low) |
| docs/design/aibom.md | accept as design | No dependence on a remediated section that changed; network-free claim checked |
| docs/design/privacy-threat-model.md | changes requested | P111 and P118 rely on controls findings 3 and 4 show to be incomplete; missing rows (finding 16) |

## Findings

### P0A-s1-1: `redact` can declassify `restricted`, although PD states that no transform can and that policy cannot relax this
- **Severity:** medium
- **Where:** PD L341-345 and L356; DP L196 (compare L716, and "remaining assumptions" for PS-01 in MX)
- **Scenario:** an org file sets `class.restricted.declassifiable_by = ["redact"]`, and a `redact` flow has `declassifies_to = "internal"`. Scope mode is `transform`.
- **Expected (PD L341-345, L356):** the parser refuses the file; even if a policy says otherwise, no transform lowers the class.
- **Observed:** `policy lint` exits 0 with two warnings. `policy test` returns `allow-with-transform`, class `restricted`, `effective_class: internal`, to a US destination that fails the class's own `require = { jurisdictions = ["eu"] }`. With `declassifiable_by = []` the same request is denied. In `fail-closed` mode it is denied in both cases. DP L196 limits the refusal to `pseudonymize` and `tokenize`, and DP L716 leaves `redact` open, so the documents contradict each other.
- **Why it matters:** a detector miss under `redact` then sends restricted content out, the case PS-01 set out to exclude. AT-18 tests only `pseudonymize` and `tokenize`, so it would not notice.
- **How verified:** black-box runs of the prebuilt binary, and `Ctx::declassified` in engine.rs.
- **Fix:** the owner answers DP decision 6. Recommended: refuse every transform kind for `restricted` in the parser and engine now, and extend AT-18 to `redact` and `drop-field`. Otherwise reword PD L341-356 as "no pseudonymization or tokenization".

### P0A-s1-2: the TLS-01 source and dependency checks miss realistic ways to install or use an unverified TLS client
- **Severity:** medium
- **Where:** PA L640-661 (11.2 items 1 to 3), L622; AT-01
- **Scenarios:**
  1. rustls 0.23.48 exports `danger::DangerousClientConfig { pub cfg }`. A struct literal followed by `.set_certificate_verifier(..)` replaces the verifier without calling either disallowed method.
  2. `impl danger::ServerCertVerifier for X` and `<ServerCertVerified>::assertion()` avoid the listed strings.
  3. More likely in practice: a KMS, secret-manager or HTTP client crate builds its own `ClientConfig`, or is given a switch such as reqwest's `danger_accept_invalid_certs(true)`. No listed string or lint matches that switch. These clients serve the L622 legs, which carry credentials.
  4. `cargo tree -i aegisq-probe` covers only the selected features and host target.
- **Observed:** a crate using 1 and 2 under `#![forbid(unsafe_code)]`, with a `clippy.toml` that disallows `dangerous`, compiled with no clippy warning and no source-pattern hit. The positive control (`cfg.dangerous()`) was flagged. In this workspace, `cargo tree -p aegisq-cli --no-default-features -i aegisq-probe` finds nothing, while the default features find the dependency.
- **Expected:** the checks fail on any non-verifying client on any leg.
- **Fix:** clippy `disallowed-types` for `rustls::client::danger::*` (and the server equivalents); match the bare identifiers `DangerousClientConfig`, `ServerCertVerifier` and `danger_accept_invalid`; require every leg, SDKs included, to use the one constructor's configuration or a listed, reviewed exception; run cargo-deny and `cargo tree` with all features, targets and edge kinds. Make the behavioural test (wrong host, untrusted root, expired) run per leg and per client library: it is the check that covers the rest.

### P0A-s1-3: the independent signer is not protected against restore of its own state, and its atomic step cannot be implemented as written
- **Severity:** medium
- **Where:** VL L670 (invariant 1), L675 (invariant 6), L677 (invariant 8), L690-691, L695, L698-706
- **Scenario A, restore:** the signer's store is restored from a backup at checkpoint N-3. Invariant 1 makes that state the only source of truth, so the signer accepts a different N-2 and signs a fork. Invariant 7 cannot fire because the state has forgotten N-2. Invariant 8 looks for hashes the signer "did not sign", which may alarm later but does not stop signing.
- **Scenario B, atomicity:** `Checked → Signed` is "atomic commit + KMS Sign". KMS is remote, so it cannot join a storage transaction. If KMS signs and the commit or the reply is lost, the machine says `Rejected (state unchanged)` although a valid signature may exist. A corrected checkpoint with the same number then yields two signed bodies for one number.
- **Also:** `AnchorPending` and `Alarm` have no table row, and it is not stated whether signing continues in them. `Conflict → Received` does not say what an operator may resolve to.
- **Expected:** invariant 7, "never signs two different checkpoints with the same number", holds across crash and restore.
- **How verified:** reading and a state walk; there is no implementation.
- **Fix:** persist the exact body as `Reserved(number, hash)` before calling KMS; after a crash, only that body may be signed for that number. At start, and before signing, compare state with the anchor head and refuse to sign if the anchor is ahead or unreadable. Add both missing states. Add restore-from-backup and lost-KMS-reply cases to AT-09 and AT-16.

### P0A-s1-4: a signature alone does not make the version record rollback-resistant
- **Severity:** medium
- **Where:** VL L101 (option C), L105; reused by L264 (manifest rule 2)
- **Scenario:** L101 lets the record's integrity rest on access control "or on a signature by a separate identity". Whoever can restore the credential store and the version record together supplies the older record with its valid older signature. The old wrapped credential is then "current", and its digest matches.
- **Expected:** VK-02: a restored older version is refused.
- **Observed:** a signature gives authenticity, not freshness. AT-12 restores only the store record, so it passes.
- **Also:** L105 keeps `previous` usable during the rotation overlap and does not say that emergency revocation removes it.
- **How verified:** reading.
- **Fix:** require a monotonic or independently anchored version (a store with its own administrators and no restore path shared with the vault, or the record's head in the ledger checkpoint). A signature is an addition, not an alternative. State that emergency revocation clears `previous`. Add a joint-restore case to AT-12.

### P0A-s1-5: PS-04 asked for a maximum decoded input size, and none is set for the request body
- **Severity:** medium
- **Where:** PD L912-926 (7.4 covers responses only); PD L769 (64 MiB decompressed per request, in the attachment section, W2); PA has no request size limit
- **Scenario:** a client sends a very large or highly compressed JSON body, deep nesting, or millions of small parts. The gateway must parse the whole body before deciding.
- **Expected:** owner review PS-04, "maximum decoded input and response size".
- **Observed:** W1-10 parses requests with no design limit on body size, compression ratio, JSON depth, part count or parse time, and AT-05 has no request-side case. DP `max_bytes` is an optional policy velocity limit, not a parser bound.
- **How verified:** full read, plus a search of the four design documents.
- **Fix:** add a request table to 7.4 or PA 4.1 (bytes before and after decoding, ratio, depth, parts, time), deny in every mode, enforce while reading, and add tests to W1-10.

### P0A-s1-6: the TLS connection machine has no failure transition from `InUse`
- **Severity:** medium
- **Where:** PA L815-836
- **Scenario:** a response is cut by a reset, timeout, client cancel, DLP halt or framing error. The only exits listed are "response complete" and invalidation. An implementation that returns the connection to the pool lets leftover response bytes be read as the next request's response. The partition key includes the principal scope only "where the credential is per principal" (L764-765), so the next request can belong to another user of the same tenant.
- **Expected:** any end other than a complete, cleanly framed exchange closes the connection.
- **Observed:** the failure classes for `InUse` are only `kill_switch` and `policy_changed`. `Idle`, `PoolLookup`, `Pooled` and `Failed` have no table row. HTTP/2, where one connection carries several requests, is not mentioned in PA.
- **How verified:** reading and text search.
- **Fix:** add `InUse → Closed (never Pooled)` for each of these causes. State HTTP/1.1 only for W1, or define per-stream rules. Add a poisoned-connection test to AT-03.

### P0A-s1-7: aggregate buffering is not sized for `buffer-full`
- **Severity:** low
- **Where:** PD L914, L916, L925
- **Scenario:** 16 streams per principal at 8 MiB each is 128 MiB, so two principals can fill the 256 MiB replica limit; the stated 1,000 streams average about 256 KiB each. A stream admitted while memory is free can also grow past the cap later, and only refusal of *new* streams is defined.
- **Fix:** reserve the worst case at admission or define which stream halts when the cap is reached; add a per-principal byte cap and a concurrency case in AT-05.

### P0A-s1-8: gaps in the intent and outcome lifecycle
- **Severity:** low
- **Where:** VL L528-552; compare PD L926
- **Observed:**
  1. Maximum age is "request timeout plus 60 seconds", but `Transmitting` has no timeout transition in the diagram, and what happens to a real outcome that arrives after an `unresolved (timeout)` closure is undefined (two outcomes, or a lost one).
  2. A crash in `IntentDurable` is covered by the restart prose but has no transition.
  3. A replica that never restarts leaves its stream with open intents forever; no other party may close them.
  4. It is not stated that a retry or reroute after a write needs its own intent (4.1 step 7a covers reroutes; retries are unstated).
- **Fix:** add the transitions, a `late-outcome` record linked to the closure, an operator-authorised closure for lost streams, and "one intent per attempt that may write". Extend AT-08 with a permanently lost replica.

### P0A-s1-9: PA and VL give different in-flight rules
- **Severity:** low
- **Where:** PA L777-780 against VL L156
- **Observed:** after a policy change or credential revocation, PA aborts a request being written if the connection no longer satisfies the new policy. VL lets it finish unless the kill switch is set. An implementer can satisfy only one.
- **Fix:** one normative rule, referenced from the other document. Recommended: the PA rule, plus abort on emergency credential revocation.

### P0A-s1-10: expired CRLs are errors only in `strict-hybrid`
- **Severity:** low
- **Where:** PA L666-668
- **Scenario:** on a `prefer-hybrid` leg the customer's CRL has expired. rustls' default is `ExpirationPolicy::Ignore` (server_verifier.rs L44), so a certificate revoked after that CRL was issued is accepted, with no alert required. Certificate strictness is tied to the key-exchange profile, which is unrelated.
- **Fix:** where CRLs are configured, call `enforce_revocation_expiration` on every profile, or record and alert. Add an expired-CRL case to AT-01.

### P0A-s1-11: pool invalidation omits certificate-side events
- **Severity:** low
- **Where:** PA L772-782
- **Observed:** a new CRL that revokes the peer's leaf, and expiry of the leaf during a connection's life, do not make a pooled connection `Stale`. Maximum age bounds this, but has no value.
- **Fix:** add both events, or cap maximum age at the leaf's `notAfter` and at the CRL refresh interval.

### P0A-s1-12: credential denial in `observe` is stated two ways, and one stated refusal is not built
- **Severity:** low
- **Where:** DP L111, L318 and L713 against PA L476-482 and L551-554; DP L197 and L201
- **Observed:** DP 4.4 denies "in every mode above observe" and leaves `observe` open; PA denies in every mode. The engine follows PA (`observe`: outcome `deny`, rule `aegisq.credential-egress`). DP L197 also says a transform flow whose `transform.categories` names `credentials` is refused, and L201 says the invariant has nothing to enforce yet. Such a `redact` flow is accepted today (lint exit 0). The built-in still denies the content, so this is not a leak.
- **Fix:** align DP 4.4, 7.1 and decision 3 with PA and the code; refuse `credentials` in `transform.categories` now, or say it is not built.

### P0A-s1-13: the mapping binding set has no destination, and the kill switch leads to two states
- **Severity:** low
- **Where:** PD L281-291, L310-318, L329, L332
- **Observed:** a kill switch "for the destination" revokes mappings, but no binding records which destination received the surrogate. A kill-switch change enters `suspended` (L329) and a kill switch enters `revoked` (L332); from `suspended`, reauthorization can return a mapping to `active`.
- **Fix:** bind the set of destinations the surrogate was sent to; state set → `revoked`, cleared → no change.

### P0A-s1-14: the authorization epoch misses some events, and tool arguments contradict step 5
- **Severity:** low
- **Where:** PD L405-409 against L420-425; PD L488 against L543-552
- **Observed:**
  1. Restoration depends on "current session taint", but a taint raise by a concurrent request does not increment the epoch, so held text can be released under the old taint. Time-based lapses (a waiver's `until`, a destination's `review_by`) are also not listed.
  2. L488 restores surrogates in cleared tool arguments, while step 5 requires "the same tool-call arguments" after restoration. Taken literally, every such restoration is reverted. This fails safe but is unimplementable.
- **Fix:** add these events to the epoch list. Say that tool arguments may differ only inside restored string values, or defer argument restoration together with the non-plain-text renderers.

### P0A-s1-15: the `stale` credential-cache state is incomplete
- **Severity:** low
- **Where:** VL L161-175
- **Observed:** `stale` leaves to `valid` "after confirmation" or to `absent`. Not stated: confirmation that shows a newer generation, and expiry (trigger 6) while stale, must go to `invalidated`. An implementation that follows the diagram revives a revoked entry. The general `invalidated` row ("a trigger matched") implies the right answer.
- **Fix:** `stale → valid` only if the generation is unchanged and the entry is unexpired, otherwise `invalidated`. Add the case to AT-07.

### P0A-s1-16: threat-model rows missing, and gap rows without an owner
- **Severity:** low
- **Where:** TM L217 (P103), P111, P118, L349-372 (G51-G74)
- **Observed:** there is no row for restore of the signer's state or the version record (findings 3, 4), request-side parser exhaustion (5), or TLS stacks inside third-party clients (2). P103 claims residual "None if the state machine is enforced by the connection type", which hides the `InUse` gap (6). G51-G74 name a remediation, but no work item or owner decision; PLAN_2.0.md maps findings to items, so ownership exists only there.
- **Fix:** add the rows and an owner column.

### P0A-s1-17: PLAN_2.0 order lets work start before a design it needs
- **Severity:** low
- **Where:** PLAN_2.0.md L541-575 (W1-10, W1-14, W1-12); DP L5
- **Observed:**
  1. W1-10 builds the intent and outcome records of VL **part 2** but depends on approval of VL **part 1** only.
  2. W1-10 brokers credentials and sends traffic, while the `Verified` machine and TLS-03 are in W1-14, which depends on W1-10. W1-10's tests do not include AT-02.
  3. W1-12 implements PD 7.4 and names no approval of pseudonymization-dlp.md; only W1-20 does.
  4. AT-08 is a W1-10 acceptance test but checks "the next checkpoint", which first exists in W1-21.
  5. DP L5 still says "Nothing here is built" and cites rows P1-P81 and gaps G1-G28; DP L502 describes the engine as built.
- **Mitigation present:** the general sentence at PLAN L529 says no item starts before the entries for its designs.
- **Fix:** add VL part 2 to W1-10 and PD to W1-12; move the `Verified` machine into W1-10, or forbid real traffic before W1-14; split AT-08; refresh DP L5.

## Questions answered

### The 23 findings: does the text at this hash resolve them?

| ID | Resolved | Where | Remark |
|---|---|---|---|
| TLS-01 | partly | PA 11.2 L624-678 | Separation is right; checks bypassable (finding 2), CRL expiry (10) |
| TLS-02 | yes | PA 11.3, 11.5, 11.6 L680-782 | Low gap: finding 11 |
| TLS-03 | yes | PA 11.3, 11.4 L686-728, 11.8 | Both open rustls assumptions confirmed, see B2 |
| TLS-04 | yes | PA 11.9, 11.10 L841-884 | |
| PS-01 | partly | DP 5.3 L194-201; PD 2.3 L339-370 | `redact` (finding 1) |
| PS-02 | partly | PD 2.2.5, 2.2.6 L274-337; 3.1 L405-442 | Findings 13, 14 |
| PS-03 | yes, first release | PD 3.5 L498-591 | Plain-text renderers only; 14.2 for tools |
| PS-04 | partly | PD 3.6 L625-636; 7.4 L902-965 | No input limit (finding 5); 7 |
| PS-05 | yes | PD 2.2.1 L128-146; 2.2.2 L184-237 | |
| LD-01 | partly | VL 2.1.1 L458-467; 2.5.2, 2.5.3 L658-706 | Finding 3 |
| LD-02 | yes | VL 2.2.1, 2.2.2 L507-561; PA L207-219 | Low gaps: finding 8 |
| LD-03 | yes | VL 2.7.1, 2.7.2, 2.8 L748-792 | |
| LD-04 | yes | VL 2.4.1 L594-607 | |
| LD-05 | yes | VL 2.3 L576-577 | |
| LD-06 | yes | VL 2.2.3 L563-565; 2.7.3 L774-783 | |
| LD-07 | yes | VL 2.5.4 L708-716 | |
| VK-01 | yes | VL 1.3.1 L68-91 | |
| VK-02 | partly | VL 1.3.2 L93-108 | Options A and B yes, option C no (finding 4) |
| VK-03 | yes | VL 1.10.1, 1.10.2 L309-349 | |
| VK-04 | partly | VL 1.8.1 L245-266 | Rule 2 inherits finding 4 |
| VK-05 | yes | VL 1.8.2 L268-279 | |
| VK-06 | partly | VL 1.6.1 L140-177 | Findings 9, 15 |
| VK-07 | yes, design only | VL 1.11 L397-412 | |

### Both reviewers
- **B1, matrix against design text:** yes, with two exceptions. The PS-01 entry leaves `redact` open while PD 2.3 says it is closed (finding 1). The PS-04 entry does not note that the input size is missing (finding 5). The matrix's tls.rs line citations are correct.
- **B2, unverified rows that carry weight:**
  - *Resolved in this review.* (a) A hybrid-only rustls client sends no classical share: a captured ClientHello had `supported_groups` = {11ec} and one 1216-byte share. (b) RFC 9846 4.2.3 text: clients MUST check the sentinel; rustls enforces it (client/tls12.rs L63-70). (c) RFC 8785 errata: 7920 (technical, verified) asks parsers to reject `-0`, 6292 is a reference fix. VL 2.4.1 removes JSON numbers from hashed objects, so neither changes the design, but the golden vectors should include a rejected `-0`.
  - *Must be verified before acceptance of the item that uses it:* how each KMS reports completed key destruction (VK-03); whether KMS logs the MAC `Message` (only if `content_tag` returns); what Google Cloud and Azure log of additional authenticated data (VK-02); the current-version marker of any secret manager other than AWS.
  - *Not load-bearing for the first release:* the others.
- **B3, missing failure transitions:** TLS connection yes (finding 6); mapping lifecycle ambiguous kill switch (13); response release none missing, apart from the aggregate cap (7); intent/outcome yes (8); checkpoint acceptance yes (3); erasure none found; credential cache yes (15).
- **B4, adversarial tests:** negative controls are meaningful for AT-02, AT-04, AT-06, AT-10, AT-11, AT-13 to AT-15, AT-17, AT-19. Not sufficient as written:
  - AT-01: third-party client, expired CRL
  - AT-03: poisoned connection, certificate-side invalidation
  - AT-05: request side, aggregate memory
  - AT-07: stale entry confirmed at a newer generation
  - AT-08: lost replica, late outcome
  - AT-09 and AT-16: signer restore, lost KMS reply
  - AT-12: joint restore
  - AT-18: `redact`

  AT-20 and AT-21 were read but are left to the cryptographic role.
- **B5, plan order:** yes, see finding 17.

### privacy-architecture.md
- **11.2 dependency ban and source checks enough?** No (finding 2). The probe itself is as described: it is record-only, writes no application data, and at this commit only aegisq-cli (optional feature), aegisq-bench and fuzz depend on it. This repository's deny.toml has no such ban; the design asks for it in the future gateway repository only, so that is not a defect here.
- **CRL and short-lived certificates without OCSP?** Acceptable for internal legs with customer roots and short-lived certificates, and for provider legs as a recorded residual. For KMS and secret-manager legs, require a CRL or an SPKI pin where available, with finding 10 fixed.
- **11.8, a byte before `Verified`?** Not through the machine as drawn. An SDK with its own TLS stack is outside it (finding 2).
- **11.6 complete?** Yes for tenant, credential and policy. Certificate-side events are missing (finding 11).
- **4.1 step 7a on every path?** Reroutes and tool calls are named; retries after a write are not (finding 8).
- **11.9 and 11.10?** Complete, with no content or credentials. One caution: `host` and `issuer` can name an internal system.

### data-policy.md
- **PS-01 enforceable?** Yes for `pseudonymize` and `tokenize`: the parser refuses both kinds today (exit 2). Not as PD words it for `redact` (finding 1).
- **Can a detector hit loosen a decision?** I found no way: detectors only raise the class and add views, every view must be covered, and the most restrictive decision over all classes stands. This matches engine.rs. The crate's own tests pass (`cargo test -p aegisq-policy --all-features`: 264 passed, 0 failed), including the per-part property tests.
- **Part without a source binding in `fail-closed`?** Denied unless a matching flow omits `match.source` and names `uncategorised`. This is the documented rule, not an unconditional deny.
- **Waivers:** strict `uncategorised` closes the W1-19c/d gap as described. A waiver in a project file is refused (exit 2, reproduced).

### pseudonymization-dlp.md
- **Binding set, epoch, maximum age:** nearly complete (findings 13, 14). The epoch is compared before each release, so a listed revocation stops further release. 30 seconds is acceptable if fail-closed scopes deny when it cannot be confirmed, as written.
- **Seven steps and plain-text-only first release:** sufficient for text. Clarify tool arguments (finding 14).
- **7.4 and the release invariant:** the invariant is sound for responses. Limits are incomplete (findings 5, 7). `buffer-full` for `confidential` is the right default.

### vault-and-ledger.md
- **1.3.2:** options A and B yes; option C no (finding 4). The context content rule is right; AWS documents that the context appears in plaintext in CloudTrail and must not be sensitive.
- **1.6.1:** identity and triggers are complete. T_inv of 30 seconds is acceptable because the text promises no immediate revocation. Fix findings 9 and 15.
- **2.5.2 and 2.5.3:** the nine invariants are the right set for a signer whose state is intact, but not sufficient across restore or a lost KMS reply (finding 3).
- **2.2.1 and 2.2.2:** the order is correct and resolves the LD-02 contradiction. Per-mode failure is correct for the enforcing modes. Forwarding in `warn` and `observe` is an owner decision and is honestly labelled.
- **2.7.3:** acceptable, and `content_tag` should stay disabled.

### aibom.md
- **Dependence on a changed design:** none found. Gateway hosts come from `--ai-gateway-host` or a local file.
- **Network-free:** yes for the tested path. Under `strace -f -e trace=network` a `scan --ai` run made no network call. In an empty network namespace the output was the same except for the timestamp. aegisq-discovery has no network crate in its dependency tree.

### privacy-threat-model.md
- **P101-P123:** every one of the 23 findings has a row (LD-05 is P82). Residual risk is stated fairly except P103, and P111/P118 as in finding 16.
- **G51-G74:** no owner in the table itself (finding 16).

### External claims checked at the primary source

| Claim | Result |
|---|---|
| RFC 10024 hybrid groups, share concatenation | agrees |
| RFC 9846 4.2.3, 4.3.9, 4.5.2, 4.5.3, section 8 (existence); 4.2.3 (text) | agrees |
| RFC 9525 6.2, 6.3 (existence) | agrees |
| RFC 9180 9.7.2-9.7.4: limits on downgrade, replay, forward secrecy | agrees |
| SP 800-38D: 2^32 invocation limit | agrees |
| GFM 6.9 extended autolink quotation | agrees |
| AWS KMS: encryption context in plaintext in CloudTrail | agrees |
| AWS ScheduleKeyDeletion: 7 to 30 days, multi-Region replica rule | agrees |

## Considered and rejected
- **Kill switch or policy change during the durable-intent wait.** PA L774-777 compares the partition key before writing, `Verified` has a `policy_changed` exit, and VL's `not-sent` result names both cases.
- **`cargo-deny` ban missing in this repository.** The requirement is for the gateway repository.
- **Restricted data leaking through `redact` in `fail-closed`.** Reproduced as denied.
- **Unbound content allowed in `fail-closed`.** Only by a flow that says so in words.
- **`observe` letting credentials through.** The engine denies.
- **aibom.md row pointer ("P74 onward", rows are P77-P81) and its older home-directory wording.** Editorial.

## Not checked
- Test-vector content, the cryptographic constructions and C1-C14 choices (cryptographic role).
- Azure and Google Cloud KMS claims; RFC 5083, 9629, 9936, 9162 and 3161 text; the SP 800-38D revision; provider API behaviour.
- `scan --ai` was traced on one small synthetic tree only.
- rustls was read only where cited; aws-lc-rs was not reviewed.
- No gateway, vault, signer or ledger code exists, so findings 3-11 and 13-15 rest on reading.
- The off-limits corpora were not opened.
