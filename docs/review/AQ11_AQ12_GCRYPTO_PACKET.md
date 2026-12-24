# G-CRYPTO packet: AQ-11 and AQ-12 (revised, 2026-12-21)

**Status: a review request, not a review.** An agent wrote this packet. It is not
independent human sign-off, approves nothing, and changes no gate, ledger entry or
code. Every check it proposes is a proposal for the G-CRYPTO reviewer to accept,
change or reject. Nothing proposed here may be written until the review is recorded
in `docs/reviews/LEDGER.toml` by its owner (roadmap P0 item 4: "No code before
approval"). The test vectors in section 6 are planned and will be written only after
approval.

**Added 2026-12-24.** The AI review of 2026-12-23 examined this packet
([its report](ai/2026-12-23/C2-attest.md)). The owner then approved fixing everything
that review found, these two files included, and the checks were built as the review
answered them. The text below describes the code before that. The new code awaits a
review, and the ledger records no approval.

## 1. Scope and pin

| Item | Value |
|---|---|
| Branch and commit | `dev/2.x` at `db58561f5058a6e92a22849354bc1e1dc20549bb984414b463e267c533499842` (package pin `3e65cd2`; neither file below changed between the two) |
| `crates/aegisq-report/src/attest.rs` | sha256 `639ceff7cdee0ac40d18b1796b33b147fc1b30922f802c72d5eb6825673ef9ea`, G-CRYPTO, unchanged since rc.1 `f64be83`, "changes requested" |
| `crates/aegisq-cli/src/cmd/attest.rs` | sha256 `f2c598afb2034b2faf3d7b2e5d221d2b782bbd92af440e2fe4458267cbc56528`, G-CRYPTO, unchanged since rc.1, "changes requested" |
| `crates/aegisq-cli/src/cmd/diff.rs` | sha256 `33835cf0d0344fd901e1ab5e1238409a7f32cd9d4647013dd6b2d06da600fa28`. This is the caller of `require_signed`. A change here is G-SEC (report `diff.rs`), not G-CRYPTO |
| Feature | `experimental-signing`: off by default, and labelled UNREVIEWED in every run |
| Source of the findings | Review input of 2026-12-14 ([aegisq-code-review-2026-12-14.md](aegisq-code-review-2026-12-14.md), rows AQ-11 and AQ-12). That reviewer is not named, and their input is not a G-CRYPTO approval |
| Related | [signing.md](../design/signing.md) (threats and open questions), THREAT_MODEL T28, [G-CRYPTO-dev2x-3e65cd2.md](packages/G-CRYPTO-dev2x-3e65cd2.md) |

This packet revises the AQ-11/AQ-12 part of the exact-hash package. It adds
reproductions from the pinned code, the threat for each gap, and proposed checks with
their trade-offs.

**Constraint on every proposal:** use only what the feature already uses. That means
SSHSIG verification through the `ssh-key` crate, in-toto Statement v1 and DSSE
parsing through `serde_json`, and SHA-256. No new primitive, signature format,
encoding or construction is proposed. AegisQ still never signs.

## 2. Findings, located in the pinned code

| ID | Finding | Location |
|---|---|---|
| F-1 | `SubjectIn.digest` is a `BTreeMap<String,String>`. A duplicated `"sha256"` key is accepted, and the **last** value wins | `attest.rs` `struct SubjectIn` (line 230) |
| F-2 | `StatementIn` has no `predicate` field, so the predicate is never read. A missing, altered or duplicated predicate is accepted | `attest.rs` `struct StatementIn` (line 221) |
| F-3 | `subject[].name` is never read | `attest.rs` line 230 |
| F-4 | Unknown fields are ignored. There is no `deny_unknown_fields` (in-toto requires this behaviour; see section 4, Q-2) | `attest.rs` lines 221–233 |
| F-5 | The comment "Typed parsing throughout, so a duplicated key is an error" over-claims. It holds for `_type`, `subject` and `predicateType`. It fails for `digest` (F-1) and for fields that are not parsed (F-2) | `attest.rs` line 247 |
| F-6 | A statement passes if **any** of up to 1024 subjects names the report's SHA-256, so one signature covers many reports | `attest.rs` `check_statement`, line 274 onward |
| F-7 | Principals are collected for display only. Any key in the allowed-signers file passes, and `verify` has no option to require an identity | `attest.rs` `verify_sshsig`, lines 553–566; `verify --help` |
| F-8 | `diff --require-signed` checks `before` and `after` independently against the same signer set. Nothing requires one signer, an order, freshness, or the same subject | `diff.rs` lines 60–64; `cmd/attest.rs` `require_signed` (line 157) |
| F-9 | `generated` and `subject` inside a report are covered by the signature, but they are signer-claimed. Nothing compares them, and nothing treats them as trusted time | report format; `diff.rs` |

## 3. Reproductions (actual results, 2026-12-21)

**Setup.**
- Binary: `target/debug/aegisq` 1.1.0-dev, built with `--features experimental-signing` from the pinned tree.
- Keys: two throwaway synthetic Ed25519 keys made with `ssh-keygen` for this run only: k1 (`alice@example`) and k2 (`bob@example`). Both are in one `allowed_signers` file with `namespaces="aegisq-report"`.
- Signing: done with `ssh-keygen -Y sign -n aegisq-report`. AegisQ does not sign.
- Reports:
  - `before.json`: subject `simulated-bank`, `generated` 2025-12-06T05:46:40Z, sha256 `fd481b78…`
  - `after.json`: subject `simulated-bank`, `generated` 2025-12-17T19:33:20Z, sha256 `55c07503…`
  - `other.json`: subject `ai-manifests`
- Everything is in session scratch space: no key, signature or statement is committed. These are reproductions, not the test vectors (section 6).

**AQ-12** (commands abbreviated; every one ends `--allowed-signers allowed_signers`)

| # | Command | Exit | What it shows |
|---|---|---|---|
| R-1 | `diff before.json after.json --require-signed` (both signed by k1) | 0 | Baseline |
| R-2 | `diff after.json before.json --require-signed` | 0 | Swapped order is accepted. The header reads `(2025-12-17…) → (2025-12-06…)`, so time runs backwards and nothing objects |
| R-3 | `diff before.json after-k2.json --require-signed` (k1 signed one input, k2 the other) | 0 | Different signers are accepted |
| R-4 | `diff before.json other-k2.json --require-signed` | 0 | Different subjects are accepted: `simulated-bank → ai-manifests`, "41 → 1 (-40)". A cross-system comparison looks like 40 fixed findings |
| R-5 | `verify after-k2.json` | 0 | Prints `principals: bob@example`. No flag can require `alice@example` |

**AQ-11** (`verify before.json --statement S --sig S.sig`; every statement signed by k1)

| # | Statement S | Exit | What it shows |
|---|---|---|---|
| R-6 | Well-formed, one subject, predicate `review: "UNREVIEWED"` | 0 | Baseline |
| R-7 | `"digest": {"sha256": "55c0…(after)", "sha256": "fd48…(before)"}` | 0 | Duplicate key accepted; AegisQ keeps the last value |
| R-8 | The same, values in the other order | 1 against before.json, **0 against after.json** | One signed statement names after.json to AegisQ and before.json to any parser that keeps the first value. Python's `json` keeps the last, as AegisQ does. Which one a consumer sees depends on its parser |
| R-9 | `subject[0].name` = `"not-this-report.json"` | 0 | Name not checked |
| R-10 | `predicate` removed | 0 | Predicate not required |
| R-11 | Predicate `tool: "something-else"`, `review: "APPROVED"`, plus a top-level `"approvedForDeployment": true` | 0 | Signed content claiming approval passes unchanged. A consumer that reads the predicate would see "APPROVED" from a statement AegisQ says it verified |
| R-12 | One statement, two subjects (before and after); verify each | 0 and 0 | One signature covers both reports (F-6) |
| R-13 | `predicate` duplicated: `{"review":"APPROVED"}` then the real one | 0 | Duplicates in unparsed fields are accepted |
| C-1 | `_type` duplicated | 1 | Control: a duplicated parsed field is rejected, as the comment says |
| C-2 | `predicateType` duplicated (`"x"`, then the real value) | 1 | Control, as C-1 |

C-1 and C-2 bound F-5: the comment is right for the fields that are parsed, and wrong for the rest.

## 4. Threats and proposed checks

Each check is labelled **P-n** and carries its trade-offs. None is approved.

### AQ-11: the statement says something other than what AegisQ checked

**Threat.** A signed statement is read one way by AegisQ and another way by the
consumer it is handed to (R-7, R-8, R-13). Or it carries signed claims that AegisQ
never looked at, but that a reader takes as verified (R-9 to R-11). In both cases a
reader trusts content that verification did not cover.

| Check | Proposal | Trade-off or reviewer question |
|---|---|---|
| P-1 | Reject any duplicate object key anywhere in the statement (and in a DSSE payload), not only in the parsed fields. Implement with a duplicate-rejecting `serde` map visitor over `serde_json::Value`, or a pre-pass, before the typed parse | Stops R-7, R-8, R-13. RFC 8259 says object names "SHOULD be unique" and leaves behaviour on duplicates undefined, so rejecting them is conformant. Cost: one more pass over at most the size cap |
| P-2 | `digest` must be exactly `{"sha256": <64 lowercase hex>}`: no other algorithm and no duplicate (needs P-1) | Rejects statements that also list `sha512` and others, which in-toto allows. **Q-1:** require exactly one key, or allow other keys but require `sha256` and ignore the rest? |
| P-3 | Parse the predicate strictly against the v0 fields AegisQ writes (`tool = "aegisq"`, `report_format`, schema version, `review = "UNREVIEWED"`), and reject a statement whose predicate is missing or differs | Stops R-10 and R-11. It ties `verify` to AegisQ-written statements only; a third party's richer predicate under the same `predicateType` would fail. **Q-3:** should `review` be required to equal `"UNREVIEWED"` while the feature is unreviewed? |
| P-4 | Unknown fields. Option (a): reject them (`deny_unknown_fields`) at statement and predicate level. Option (b): keep in-toto's rule and ignore them, but never print or pass them on as verified | **Q-2.** in-toto v1 says consumers "MUST ignore unrecognized fields" unless the predicate specification says otherwise, under its monotonic principle. Option (a) conflicts with that for the Statement layer, but AegisQ's own predicate spec may opt out. Option (b) leaves R-11's `approvedForDeployment` in signed bytes, so its safety depends on no consumer treating it as verified |
| P-5 | Exactly one subject. Or: one subject whose `name` equals the report's file name, with `--subject-name` to override | Stops R-12 and R-9. in-toto allows many subjects and says the name semantics "are up to the producer and consumer". A one-subject rule breaks multi-report statements, which AegisQ never writes. **Q-4:** one subject, or match by name? |
| P-6 | Correct the over-claiming comment (F-5) to say exactly which fields reject duplicates | Documentation only, but in a G-CRYPTO file, so it waits for the review like the rest |

### AQ-12: a valid signature is taken for more than it proves

**Threat.** A signature shows that some allowed key signed these exact bytes. It does
not show **who** among the allowed keys signed (R-3, R-5). It does not show **when**:
an old report can be replayed as current (R-2). It does not show **which system** the
report covers (R-4), or that two diff inputs belong together. A reader of `diff
--require-signed` output can take a reversed, mixed-signer or cross-system comparison
as a verified change. Evidence is not authorization: none of the checks below makes a
signed report permission to deploy anything.

| Check | Proposal | Trade-off or reviewer question |
|---|---|---|
| P-7 | `verify --signer <principal>` (repeatable): pass only if the verifying key's allowed-signers line lists that principal. This follows `ssh-keygen -Y verify -I`. Principal matching is exact string equality; no wildcards | Answers signing.md open question 1. **Q-5:** should `diff --require-signed` *require* `--signer`, or keep it optional with a warning? Requiring it breaks current invocations of an experimental, unreviewed feature |
| P-8 | `diff --require-signed` requires both inputs to verify under the same principal. Alternatively, `--before-signer` and `--after-signer` name them explicitly | Stops R-3. Same key versus same principal: **Q-6.** Key rotation between scans argues for the principal |
| P-9 | `diff --require-signed` requires `after.generated > before.generated`, and refuses otherwise (or needs `--allow-reversed`) | Stops R-2 as a *claim check*. `generated` is signer-controlled, and `--reproducible` reports carry the Unix epoch, so two reproducible reports tie. **Q-7:** refuse ties, or allow them only when both are reproducible? |
| P-10 | `diff --require-signed` requires `before.subject == after.subject`, or `--allow-subject-change` | Stops R-4. Subject is a display name, not an identity; two systems can share one. This is a consistency check, not proof of identity |
| P-11 | Optional `--max-age <duration>` on `verify` and `diff`: refuse a report whose `generated` is older than now minus the duration | Freshness against a **signer-claimed** time only. A signer who backdates or postdates defeats it. Trusted time needs a timestamp authority or transparency log, both out of scope and not proposed here. **Q-8:** worth adding with that limit stated, or omit so as not to imply freshness? |
| P-12 | Output: print the signer, the subject and `generated` of both diff inputs on the diff header line. Keep the UNREVIEWED label | No new check. Makes R-2 to R-4 visible to a reader even before P-8 to P-10 |

**Not proposed (out of scope or not AegisQ's job):**
- Revocation lists.
- Trusted timestamps (RFC 3161), or a Sigstore or Rekor log inside AegisQ. Sigstore stays with `cosign`, as signing.md says.
- Role or authorization semantics. Deciding whether a signer may approve a deployment belongs to the policy authority, which composes evidence under the Noetform contract. That contract makes no signature sufficient on its own, and no component may override another authority's denial.

### Where each check lands

| Check | File | Gate |
|---|---|---|
| P-1 to P-6, P-7 (verification part) | `attest.rs` | G-CRYPTO |
| P-7 and P-11 flags on `verify`, P-8 to P-11 wiring | `cmd/attest.rs` | G-CRYPTO |
| P-8 to P-12 in `diff --require-signed` | `diff.rs` | G-SEC (and G-CRYPTO for the call into `attest`) |
| Threat rows, help text | `docs/design/signing.md`, THREAT_MODEL T28 | Docs (signing.md is not pinned) |

## 5. Questions for the reviewer

- **Q-1:** `digest`: exactly `{sha256}`, or `sha256` required with other algorithms ignored? (P-2)
- **Q-2:** unknown fields: reject them, against in-toto's "MUST ignore", or ignore them and never surface them? (P-4)
- **Q-3:** must `predicate.review` equal `"UNREVIEWED"` until review? (P-3)
- **Q-4:** exactly one subject, or a subject matched by name? (P-5)
- **Q-5:** is `--signer` mandatory for `diff --require-signed`? (P-7)
- **Q-6:** same principal or same key for both diff inputs? (P-8)
- **Q-7:** how should P-9 treat equal `generated` values (reproducible reports)?
- **Q-8:** is a signer-claimed `--max-age` worth having? (P-11)

The four open questions in [signing.md](../design/signing.md#open-questions-for-the-reviewer) are still open: principal matching (now P-7), RSA and `sk-*` keys, SSHSIG version 1 only, and the v0 `predicateType` under the repository URL.

## 6. Planned test vectors (to be written only after approval)

When a check is approved, a negative-control vector for it goes in
`crates/aegisq-cli/tests/fixtures/signing/`, marked TEST ONLY like the existing
fixtures. The keys will be newly generated test keys, never these scratch keys and
never a real one.

| Vector | Mirrors | Expected after the fix |
|---|---|---|
| V-1 duplicate `sha256`, report's digest last | R-7 | Refused (P-1) |
| V-2 duplicate `sha256`, report's digest first, verified against the other report | R-8 | Refused (P-1) |
| V-3 duplicate `predicate` | R-13 | Refused (P-1) |
| V-4 extra digest algorithm | — | Per Q-1 |
| V-5 predicate missing | R-10 | Refused (P-3) |
| V-6 predicate `review: "APPROVED"`, `tool` changed | R-11 | Refused (P-3) |
| V-7 unknown top-level field | R-11 | Per Q-2 |
| V-8 two subjects | R-12 | Refused, or name-matched (Q-4) |
| V-9 wrong `subject.name` | R-9 | Per Q-4 |
| V-10 `verify --signer alice` on a bob-signed report | R-5 | Refused (P-7) |
| V-11 diff of mixed signers | R-3 | Refused (P-8) |
| V-12 diff in reversed order | R-2 | Refused (P-9) |
| V-13 diff across subjects | R-4 | Refused (P-10) |
| V-14 well-formed baselines | R-1, R-6 | Still accepted (positive controls) |
| V-15 duplicated `_type` and `predicateType` | C-1, C-2 | Still refused |

Each vector also gets a mutation check: undo the fix and the vector's test must fail.
That is the same discipline as the existing first, middle and last byte tests.

## 7. What this packet does not change

- No change to `attest.rs`, `cmd/attest.rs` or `diff.rs`.
- No key, signature or statement is committed.
- No ledger entry, no gate change, no `verified_by` field.
- `experimental-signing` stays off by default and labelled UNREVIEWED.
- signing.md's threat row for AQ-12 already says "Not stopped". It stays that way until a reviewed fix lands.

**Remaining human gates:** a named G-CRYPTO reviewer (the request to an outside cryptographer is still unanswered). Then the owner records the decision in the ledger. Then a G-SEC review of any `diff.rs` change. Only after these may P-n code and V-n vectors be written.
