# P0A-adv: attack on the P0a design packet

## 1. Role, material and limits

Role: adversary of the design documents. The question was what an attacker can do if a careful engineer builds exactly what the text says. Nothing is built, so every finding comes from reading; none was reproduced by running code. Reviewer and author are AI models, possibly of the same family. This is not a human review and approves nothing.

Read in full, and byte-identical at the pin and at 352b820c682b:

| Short | File | SHA-256 |
|---|---|---|
| ARCH | docs/design/privacy-architecture.md | 49e820343a3cd887c821169215fdabbeae471514c3ea31884e82c62e54f16433 |
| POL | docs/design/data-policy.md | a53d2785782954aa096448185743407e7d4c231a08423f2263bfcfd7ceaab73c |
| DLP | docs/design/pseudonymization-dlp.md | ebe6a1ba0897684529653c3f4b1520e77fd3c468629d370176ec8bdc2230e1c7 |
| VL | docs/design/vault-and-ledger.md | 0f74c0892867ed48f573feab9a73391bbd7f26782740c807aa682bb95c2e39e8 |
| BOM | docs/design/aibom.md | 2254c42f9bd5e7b9901b28c94f74447c0ad9afee769aaf6178035336e2614949 |
| TM | docs/design/privacy-threat-model.md | b0154a5b5b2ca978cf133955575d5a48089029b90d786434ec09014043d38d0e |
| ATP | docs/review/P0A_ADVERSARIAL_TEST_PLAN.md | 8ec8d5dd9e04dcbe87b9b530b97849eafd85187a2d34cee49b78c75cdefd8e1d |
| VEC | docs/review/P0A_TEST_VECTORS.md | 05dde161f20cb93f45e145d8b1aa8839d866ba49e81b9f692eef6ff872984de5 |
| - | docs/review/P0A_HANDOFF.md | c562830abe245853a5f3423363d252759fc68a36aa90a48e7037d406357c4ea6 |

Read in part: crates/aegisq-policy/src/data/engine.rs (lines 570-610 and search hits), only to see which reading the tool takes. Not opened: the remediation matrix, the crypto review status, the owner design review, other reports.

## 2. Verdict per path

| Path | Verdict |
|---|---|
| data-policy.md | changes requested (1, 6, 9, 10) |
| pseudonymization-dlp.md | changes requested (1, 2, 5, 6, 7, 8) |
| privacy-architecture.md | changes requested (3, 5, 9, 11) |
| vault-and-ledger.md | changes requested (4, 11, 12, 13) |
| privacy-threat-model.md | changes requested: rows P106, P127, P94, P64 claim more than the text gives (1, 3, 4, 11) |
| aibom.md | approved with low (16) |
| P0A_ADVERSARIAL_TEST_PLAN.md | changes requested: no test catches 1 (a flow with `declassifies_to`), 2, 3, 6, 10 |
| P0A_TEST_VECTORS.md | changes requested (12) |

## 3. Findings

"Refutation" says what I looked for in the packet to defeat the attack and why it did not.

**P0A-adv-1, high. A transform that found nothing still lowers the class, and the plaintext leaves.** POL:192 and DLP:404, against POL:109 and DLP:410-415.
- Steps: the org binds a staff list as `confidential`, category `pii`, and has a flow like the example at POL:609-610 (`pseudonymize`, `declassifies_to = "internal"`). A user sends names and postal addresses. W1 has no detector for them (DLP:732: "ML (W2)"). Nothing is replaced, the transform succeeds, the class drops, the external model gets the original text.
- Permitting text, POL:192: "The effective class is the highest class any applied flow leaves: its `declassifies_to` when the class's `declassifiable_by` honours it". No condition on what the transform did.
- Refutation: POL:109 says the reverse ("a part in which no detector fires, or whose matches were all redacted, keeps the class its provenance gives it"), and TM P106 lists that as the mitigation. Both rules are normative and cannot both hold for a declassifying flow. The offline engine follows POL:192 (engine.rs:1073-1087 looks only at the flow and the class). TM P22 admits detector misses, but DLP:72 says "A detector miss never allows anything". AT-18 tests a silent detector without saying what a `declassifies_to` flow does then.
- Fix, after "honours it" in POL:192: "and the transform acted on every category of the part's provenance, through a field-level drop or a detector declared to cover that category; otherwise the class stays". Reword POL:109 to match.

**P0A-adv-2, medium. An attacker's lookalike value is restored in place of the genuine one.** DLP:261.
- Steps: a document in the session holds an e-mail address with a Cyrillic letter, placed before the genuine address. "Minting is insert-if-absent on the canonical form of the original value". Canonical form is not defined; the only normalisation in the text (DLP:743-746, shared by POL:391) folds NFKC, zero-width characters and homoglyphs. Both spellings get one surrogate, bound to the first spelling. The answer about the genuine contact is restored with the attacker's address, and the user copies it.
- Refutation: the collision rules (DLP:216-239) concern surrogate strings, not two originals. Step 4 (DLP:592-596) refuses control and bidi characters only. DLP:503 claims restoring "never puts the wrong value in".
- Fix: "The key is the exact code point sequence of the original; values that differ in any code point get different surrogates."

**P0A-adv-3, medium. After a restore, a principal who touched restricted data starts clean.** ARCH:374-379, POL:378.
- Steps: backup at 09:00. At 10:00 an agent reads restricted data; its floor record is written for the first time. At 11:00 the store is restored and the incarnation is raised correctly. The agent opens a new session. Its floor record does not exist, so the rule "A session or floor whose last write carries an older incarnation is `restricted`" has nothing to apply to. The session record is new and valid, so the missing-session rule (ARCH:389-391) does not apply either. The request is decided at `default_class`.
- Refutation: AT-24 asks that "older sessions and floors are `restricted`", which again covers records that exist. The residual of TM P94 covers only a store that cannot detect the unclean failover; here it was detected.
- Also: the incarnation is "set by the operator's procedure"; nothing outside the store notices a forgotten step, unlike VL:113. That half is a stated residual.
- Fix: "For one floor period after a new incarnation, a principal without a floor record of that incarnation is `restricted`." Keep the incarnation outside the restored store.

**P0A-adv-4, medium. Reconciliation after a restore brings the revoked credential back and revokes the good one.** VL:113.
- Steps: backup while v1 is current; v1 leaks, is emergency-revoked, v2 is stored; store and version record are restored. The freshness check denies, correctly. The operator then does what the text says: the reconciliation "treats every version that the restored record does not list as revoked". The old record lists v1 as current and does not know v2. v1 is usable, v2 is revoked.
- Refutation: TM P127 repeats the same rule and names "credentials that are still valid at the provider" as residual, so the harm needs a provider key that was not yet revoked. AT-12 stops at "until the operators reconcile" and does not test the state afterwards. POL:437 does consult the ledger for kill switches; VL:113 does not for revocations. VL says "a named operator", TM P127 "two operators".
- Fix: "Every version, listed or not, is unusable until it is confirmed against the ledger's revocation and rotation events and the provider; a version the ledger shows as revoked is added to the revoked set." One operator count in both files.

**P0A-adv-5, medium. Response fields and non-string request values are never inspected.** DLP:760-761, ARCH:438-444.
- Steps (provider or injected prompt): put the value in a part of the response that is not in "Text output, proposed tool calls, citations and URLs": token log-probabilities (which repeat the output text token by token), a reasoning or refusal field, an error message, an id. Steps (client): send a card number as a JSON number, or a value as an object key in `metadata` or tool arguments.
- Refutation: TM P17 widens inspection to "Every string-valued field", but only for requests and not for numbers or keys. ARCH:440 denies unknown fields in a request; for a response with an unknown field no outcome is stated, so one implementation drops it, one halts and one passes it on.
- Fix: "Every string, number and object key of the typed model, in both directions, is inspected or dropped; token arrays are joined first. An unknown response field is dropped and counted."

**P0A-adv-6, medium. Two transform flows of one kind: parameters are not merged by any rule.** POL:192, POL:67, POL:243.
- Steps: the org flow is `pseudonymize`, categories `pii` and `financial`, `rehydrate_to = ["principal"]`. A project adds a matching `pseudonymize` flow with fewer categories and a further sink. The text says "each kind once" and "with the obligations of both". An implementation that takes the union of `rehydrate_to` gives the project a sink the org never cleared; one that keeps one flow's `categories` leaves the other category in plaintext.
- Refutation: the child table (POL:252-266) has no row for `rehydrate_to` or `categories`. "So a project can only add restrictions" (POL:243) holds for outcomes, not for a permission inside an obligation. Sink clearance (DLP 3.1) still limits the class of the sink. The fixed order names only `drop-field` and `redact`.
- Fix: "For flows of one kind, across both policies: categories are the union, `rehydrate_to` is the intersection." Add both to the child table and place `pseudonymize` and `tokenize` in the order.

**P0A-adv-7, medium. In the default streaming mode some secret detectors do not run, silently.** DLP:1002 with DLP:949.
- Steps: an `internal` session streams in `window` mode by default. "A detector without a declared bound runs only in `buffer-full` responses". JWTs and connection strings (DLP:728) have no natural length, so an author who declares none loses the detector for these streams, and a secret in the output is released.
- Refutation: DLP:907-909 and P109 promise that nothing uninspected is released; no rule makes the missing detector visible or changes the mode. A PEM header has a fixed prefix and is not affected.
- Fix: "If an enabled detector of the secrets family has no bound, the response is `buffer-full`. Lint reports every other detector that does not run in `window`."

**P0A-adv-8, medium. A deleted document comes back with a restored snapshot.** DLP:1223-1228.
- Steps: snapshot on day 1, document deleted on day 2, snapshot restored on day 3, inside the allowed retention. The document is served again and nothing deletes it: snapshots expire on time, the live copy does not.
- Refutation: "retention no longer than the deletion deadline" bounds the snapshot, not the restored store. VL:349 and TM P100 repeat that rule. I found no sentence in the packet that replays deletions after a restore. Per-source keys stop it, but are optional (DLP:1235).
- Fix: "Deletions are kept in a journal outside the restored store and are applied again before a restored store serves a query."

**P0A-adv-9, medium. A classifier time-out has two answers.** ARCH:188-190 against ARCH:642-643.
- Steps: a client in a `transform` scope sends input that makes the classifier time out. Step 3 treats this as "the scope's configured default" and goes on; section 9 says "each of these is also a deny: classifier error or timeout (treated as the scope default class)". An implementer of step 3 sends unclassified text at the default class; one of section 9 denies.
- Refutation: the parenthesis in section 9 supports both readings, and the latency table (ARCH:670, "timeout -> unknown class") supports the first.
- Fix: "In both enforcing modes a classifier error or time-out denies", and remove the parenthesis.

**P0A-adv-10, medium. A label value without a mapping is ignored in silence.** POL:89.
- Steps: a labelling system renames "Restricted", or a document carries a misspelled or lookalike label. The policy maps only known values. The part falls to `default_class` (recommended: `confidential`), which a transform may declassify, while `restricted` may not be.
- Refutation: no rule, lint or test mentions it. The offline engine does exactly this (engine.rs:603: an absent map entry leaves the default). TM P21 covers an omitted label, not one that is present and unknown.
- Fix: "A label that is present but not mapped makes the part `restricted` and is reported."

**P0A-adv-11, medium. User-chosen object keys reach the ledger.** VL:558, ARCH:242-255.
- Steps: a client sends tool arguments or metadata whose key is an e-mail address; a redaction inside that value is recorded with its `field_path`. The key is now in an append-only, hash-chained record that cannot be erased (VL:897).
- Refutation: TM P64 claims a "Fixed schema with no free-text field", but no rule limits `field_path` to names of the API schema. AT-15's canary would find it only if a canary is used as a key. With a non-ASCII key the record is invalid (VL:685) and the request is denied.
- Same area, low: ARCH:242 lists "latency" as a record field and VL 2.2, which is normative, does not; microsecond times of intent and outcome approximate the response length that P64 keeps out.
- Fix: "`field_path` uses names of the typed API model only; every caller-supplied key is written as `*`." Remove "latency" or coarsen it.

**P0A-adv-12, medium. Hashed ledger content that two correct implementations compute differently.** VL:723-730, VL:672, VL:761.
- `stream_set_hash` has no formula and none of the six closed domain tags. The order of `streams`, `rule_ids` and the policy hash set is not fixed, and RFC 8785 does not sort arrays. Whether the first `seq` is 0 or 1, whether the genesis record counts in `record_count`, and whether `first_seq` belongs to the interval or the stream is not said. `policy_hash` is over a "canonical policy bundle" (VL:552) with no canonical form for TOML.
- The record table (VL:540-564) has no `stream_id`, `schema_version`, `reason`, event kind or partial-delivery flag, although VL:673, 588, 599 and 601 require them and unknown properties are rejected.
- The stream genesis (VL:672) does not list `ledger_id`; signer invariant 4 (VL:760) requires that it "names this ledger". Under `basic`, where no signer checks, a stream could be shown as part of another ledger of the tenant.
- Impact: valid ledgers fail, or a verifier is loosened to accept them. VEC `ld-jcs-records` fixes encodings of given objects and cannot settle what goes into them.
- Fix: define each item in 2.5.1 and complete the table; drop `stream_set_hash`, since `streams` is already signed.

**P0A-adv-13, medium. The freshness value can lag behind a revocation.** VL:112-113.
- Steps: a revocation writes the version record (generation 8). The counter is still at 7, because of a crash or an outage; no order of the two writes is given and no rule ties completion to both. A restore to generation 7 passes ("A lower generation ... denies"; 7 is not lower). With the second option, "the record's generation in the latest anchored ledger checkpoint", the lag is normal: up to a checkpoint interval plus anchoring. The checkpoint body (VL:723-730) also has no field for that generation.
- Refutation: AT-12 assumes that the value "is ahead". No text covers the window.
- Fix: "Raise the counter first, then write the record; a revocation is complete only when both are durable; a record generation that differs from the counter denies." Drop the checkpoint option or define the field.

**Low**

- **P0A-adv-14.** DLP:743-745. "zero-width characters" and "common homoglyphs" have no table. Unicode tag characters and variation selectors can carry text that a model reads and the detector may or may not see; the padding cap (DLP:917) covers only responses and allows runs up to 16. Largely the stated residual of P22 and P99. Fix: one normative table, and removal of these code points from what is forwarded.
- **P0A-adv-15.** POL:411. Limits "keyed by (principal, destination, class)" let a caller spread over destinations under a `*external` limit, and the entity counter starts again with each session (stated, POL:424). `1h` (fixed or sliding) and `MB` are undefined. Fix: count per limit and principal over everything the limit matches; define both units.
- **P0A-adv-16.** BOM:128 and BOM:358. The fingerprint has no value input by design, so a real key that replaces a fixture key under the same provider and pattern keeps its fingerprint and is not "new" in `diff`; a path waiver covers it as well. Say so in section 1.2. The AIBOM rows are P77 to P81, not "P74 onward".
- **P0A-adv-17.** VL:766. A checkpoint "whose newest record lies outside a set skew (proposed 5 minutes)" is rejected. If the signer is down longer than that on a quiet ledger, the last interval stays unsigned until new traffic comes. Fix: exempt an interval with no newer record, or let the writer add a heartbeat event.
- **P0A-adv-18.** VL:760. Stream retirement does not require `open_intents` = 0, and a retired stream leaves the set. Verifier check 2 still counts them if the records are supplied. Fix: require zero.
- **P0A-adv-19.** POL:393. An unknown provider thread is "`default_class` tainted", while ARCH:389-391 gives `restricted` to a session without a record. Stateful APIs are denied in W1. Fix: `restricted`.
- **P0A-adv-20.** POL:113 ("No transform takes the deny away") against POL:200, DLP:406 and DLP:742 ("or removed", "or redacted"). The engine denies. Fix: delete the alternatives.
- **P0A-adv-21.** DLP:280 "Across sessions there is no linkage" is false when a client resends the same history in a new session: the text around the new surrogates links them. DLP:287 (fresh surrogate per occurrence) contradicts insert-if-absent (DLP:261).
- **P0A-adv-22.** POL:302-317. `until`, `granted_on` and `review_by` name no time zone and no clock source, so replicas can differ about an expiry. Fix: UTC, end of day, and a stated maximum clock error.
- **P0A-adv-23.** ARCH:270. The free text an MCP server returns at `initialize` is recorded in part, but is neither pinned nor inspected, unlike tool descriptions.
- **P0A-adv-24.** ARCH:676, TM P23. A policy bundle has a hash and a maximum staleness but no rising version, so an operator who restores an old bundle with its pin brings back a looser policy or a withdrawn waiver. TM P23 states the residual for an attacker who holds both, not for a restore. Fix: a policy generation in the shared store.

## 4. What held, and what was not checked

Attacks the text stops:
- Parsing: duplicate JSON keys, unknown request fields, content encodings, client query strings and headers, redirects.
- Policy: a client lowering its own class; a label, taint or detection turning a deny into an allow; a project loosening the outcome of its org (both policies are evaluated); a self-granted waiver; a reroute to a target that refuses the data; a failed transform falling back to plaintext in an enforcing mode.
- Surrogates: use from another namespace, session or principal; restoring inside a URL; a restored value that changes markup; revocation during a stream; an echoed surrogate that ends its mapping.
- State: parallel requests passing a counter; a replayed `jti` at another replica; a replica that missed a kill switch; taint that arrives during a declassification.
- Vault: a ciphertext or wrapped key moved to another record; nonce reuse; short tags; the EnvelopedData downgrade; two recipients; RSA or EC wrapping; the cache race on revocation; a joint restore when the counter is ahead.
- Ledger: egress without a durable intent; a second signature for one number; rollback of the signer's state; under `strong` with a trusted head, truncation, early prefix deletion and a retention period shortened for a moment; relabelled or backdated signatures.
- TLS: resumption, classical fallback, bytes before the checks, reuse of a connection after an error.

Stated residuals, not counted as findings: split, encoded or paraphrased data, a compromised gateway, key commitment (P130), the W1 ledger without a chain, freshness under `basic`, tag frequencies (F34).

Not checked: vendor behaviour and RFC claims against their sources; the policy engine beyond the lines named; performance values; whether earlier reviews already recorded any of these points.
