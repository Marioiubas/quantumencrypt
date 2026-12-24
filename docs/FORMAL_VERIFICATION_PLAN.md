# Formal verification plan and bounded results

Status: **plan and first results, written by the implementing agent on 2026-12-21** (directive of 2026-12-20, deliverable 5). No one independent has reviewed it.

This document does three things:

- it records which property of AegisQ is checked, by what method, within what bound and under what assumptions;
- it gives the bounded results that exist (section 3: E-1 to E-6 in 3.1, E-7 to E-10 in 3.2, E-11, the stronger E-7 and the random floor tests in 3.3, and E-12 in 3.4);
- it sets out what is planned (section 4).

What it does not claim:

- **No part of AegisQ is formally verified.** The results below are exhaustive checks of a stated, small universe: inside the bound they hold for every case, and outside it they say nothing.
- **No result here bears on cryptographic algorithms, keys or protocols.** AegisQ implements no new cryptography. The G-CRYPTO review gates are untouched.
- **Passing a bounded check is not passing a review gate.** It changes no item's review state.

The rule this follows comes from the directive: "Every formal result must identify its assumptions, bounds, exact revision and unverified properties. Do not claim formal verification of the entire system because one bounded model passes."

Related documents:

- [FORMAL_POLICY_SPEC.md](FORMAL_POLICY_SPEC.md): the engine's semantics, its invariants I-1 to I-26 and findings FP-1 to FP-16.
- [SECURITY_INVARIANTS.md](SECURITY_INVARIANTS.md): every invariant and its status.
- [SEMANTIC_DISCOVERY_SPEC.md](SEMANTIC_DISCOVERY_SPEC.md): discovery's bounds.

## 1. Vocabulary

| Term | Meaning here |
|---|---|
| **Example test** | Checks named cases. |
| **Property test** | Checks a property on generated inputs, sampled at random with a fixed seed. Finds counterexamples; proves nothing. |
| **Reference model** | A second implementation written apart from the code under test, compared with it on generated or enumerated inputs. Agreement can still be shared error. |
| **Bounded exhaustive check** | Checks a property on **every** input of a finite, stated universe, by enumeration. The result is exact for that universe and silent outside it (the small-scope hypothesis: many bugs show in small cases, which is a heuristic, not a theorem). |
| **Bounded model check** | The same guarantee, obtained symbolically by a tool (Kani, CBMC), usually over all values of bounded-size inputs. None exists in this repository yet. |
| **Proof** | A machine-checked argument for all inputs. None exists in this repository. |

## 2. What can be checked, by component

| Component | State | Property kind | Method (now → planned) | Notes |
|---|---|---|---|---|
| Data-policy decision engine (`aegisq-policy`, `data/engine.rs`) | experimental; decides no real traffic | Safety invariants of a pure function (I-1 to I-29) | example and property tests, two reference models, **bounded exhaustive E-1 to E-6, E-8 to E-12**, mutation testing ([MUTATION_TESTING.md](MUTATION_TESTING.md)) → Kani on the merge functions, a wider universe | The engine has no state, clock, I/O or randomness (I-14), so it is a good candidate for exhaustive and symbolic checks |
| Policy resolver (`data/resolve.rs`) | experimental | The effective policy is at least as restrictive as its org (I-10) | the engine decides by the org policy as well (S-11.6), checked by **bounded exhaustive E-7 and E-11** and by random policies (3.3); the resolver's own search, mutation testing → wider E-7, then an SMT encoding | The resolver's search alone does not show it: the review of 2026-12-23 found loosenings it accepts (S-11.5) |
| Discovery (`aegisq-discovery`) | shipped | Coverage accounting; termination within bounds; that no text is read past its bounds | tests, fuzzing, the completeness matrix → Kani on small pure helpers (`source::windows`, `dynamic::argument`), a property check of coverage accounting | Whether a finding is *right* is an accuracy question (corpus), not a formal one |
| Report formats | shipped | Schemas, determinism | schema drift test, reproducible goldens | — |
| Signing and attestation (`attest.rs`) | G-CRYPTO gated, awaiting review | — | **none by agents** | Any formal work on these paths is part of their G-CRYPTO review |
| Cryptographic primitives | not implemented by AegisQ | — | differential testing against independent implementations (OpenSSL, Go, libcrux) and ACVP vectors | libcrux states that parts of it are formally verified. AegisQ uses it only as a test reference, does not re-check that claim, and inherits no guarantee from it |
| Gateway, vault, kill switch, ledger services | **do not exist** (P0a hard stop) | State-machine safety (no egress before checks, revocation, persistence) | → TLA+ models once their designs are approved, before code (section 4) | Hard stop H-1. No model is written ahead of the design approval it would check |
| Noetform shared contracts | specified (N-1 to N-13) | Composition: no component overrides another's denial | → covered by the contract fixtures (deliverable 6) and, if wanted, a TLA+ composition model | — |

## 3. Results

### 3.1 E-1 to E-6: bounded exhaustive checks of the decision engine

**Where:** `crates/aegisq-policy/tests/data_bounded.rs`.

**Revision:** commit `cec920114528f4abc5ed384e9cc40432ea4e78bbab1f9ce1e1b82d2979b39e0f` on `dev/2.x`. The engine checked is `crates/aegisq-policy/src/data/engine.rs` at that commit, which these tests leave unchanged.

**How the universe is built.** Every policy is a fixed base plus a variable part.

The fixed base:

- the example org's destinations (`examples/data-policy/org.policy.toml`);
- `default_class = "internal"`;
- the four classes, with `confidential` declassifiable by redact and drop-field;
- two sources: `crm-records`, confidential with `pii`; and `wiki-pages`, internal;
- one detector: `email`, which adds `pii`.

The variable part:

- the mode (`fail-closed` or `transform`);
- the class the detector raises to;
- one flow, or an unordered pair of flows, drawn from the **flow shapes**;
- one of three **acceptance variants** for the reroute targets, appended after the generated flows:
  - A0: no flow;
  - A1: allow every category at `internal-llm` and `openai-eu-gpt`;
  - A2: redact internal data there and allow confidential data, the shape of FP-1.

A flow shape is a choice of:

- class match: any, `internal` or `confidential`;
- source match: any or `crm-records`;
- detection match: any or `email`;
- destination match: any or `anthropic-us`;
- outcome:
  - deny;
  - allow;
  - allow with `redact`;
  - allow with `drop-field` limited to `pii`;
  - reroute to `internal-llm`;
  - reroute to `openai-eu-gpt`.

**Requests:**

- destination: `anthropic-us`, `internal-llm` or `openai-eu-gpt`;
- parts: zero, one, or an unordered pair;
- each part has a source (crm, wiki or none) and either an `email` detection or none;
- the counters exceed no limit; there is no kill switch, session taint or failed transform.

| Bound | Flow shapes | Policies | Requests | Where it runs |
|---|---|---|---|---|
| default | 30: no source or detection match, no drop-field | 5,580 (2 modes × 1 detector raise × 3 acceptance variants × 930 flow sets) | 30 (2 destinations; parts drawn from crm or none, with or without email) | every `cargo test`, so `scripts/verify.sh` and CI |
| full (`AEGISQ_BOUNDED=full`) | 144 | 127,008 (2 × 2 × 3 × 10,584) | 84 | on demand, in release mode; recorded in the table below |

Both universe sizes are asserted by the tests, so a change that shrinks either one fails instead of passing on less.

| Id | Property (FORMAL_POLICY_SPEC section 14) | Checked |
|---|---|---|
| E-1 | I-3, I-4, I-23. Adding the `email` detection to any part never loosens `outcome` or `would_be`. At an equal allow-with-transform, or an equal reroute to the same target, no transform is dropped and no obligation is narrowed. | every request, at every part without a detection |
| E-2 | I-22. Adding any one part never loosens the decision. When the outcome and target are unchanged, every earlier obligation is still held. | every request, with each part kind added |
| E-3 | I-19. Reversing the order of all flow rules, including the acceptance flows, changes no decision. Decisions are compared by meaning: outcome, `would_be`, mode, classes, transforms, obligations, target, waivers, and the rules as a set. | every policy with two or more flows |
| E-4 | I-11. In `fail-closed`, the resolver's reference model, written apart from the engine, gives the same outcome, transforms and reroute target. | every `fail-closed` policy and every request |
| E-5 | I-15 and I-16, in part. The obligations' kinds are exactly the decision's transforms, and each obligation names an existing part and only flows that require its kind. | every decision |
| E-6 | I-14. Evaluating the same input twice gives the same decision. | every policy and request (a smoke check: it cannot detect nondeterminism that both evaluations share) |

**Results.**

| Bound | Revision | Result | Cases checked |
|---|---|---|---|
| default | `cec92011…` | pass | E-1: 77,220 detection pairs. E-2: 356,400 part pairs (333,320 with the outcome kept). E-3: 87,300 reorderings. E-4: 44,550 comparisons. E-5: 8,822 obligations. About 30 s in debug. |
| full | `cec92011…` | **E-1 and E-2 fail: finding FP-6.** E-3, E-4, E-5 and E-6, and the transform and obligation parts of E-1 and E-2, pass. | E-3: 10,620,288 reorderings. E-4: 5,334,336 comparisons. E-5: 780,856 obligations. E-1: 9,515,184 detection pairs, of which 10,416 loosen. E-2: 64,001,616 part pairs, of which 10,416 loosen (60,384,464 with the outcome kept). Release mode; about 6 minutes until the first failure, and about 25 minutes for the counting run below. |
| default | FP-6 fix (the commit that adds this row) | pass | The same counts as at `cec92011…`: the default universe has no flow that matches both a source and a detection, so option (a) changes none of its decisions. |
| full | FP-6 fix (the commit that adds this row) | **pass**, all of E-1 to E-6 | E-1: 9,525,600 detection pairs. E-2: 64,012,032 part pairs (60,469,256 with the outcome kept). E-3: 10,620,288 reorderings. E-4: 5,334,336 comparisons. E-5: 783,160 obligations. Release mode, 1,671 s (about 28 minutes). The E-1 and E-2 totals are the earlier counting run's plus its 10,416 loosenings each: that run counted only the pairs that did not loosen. |

**FP-6 (fixed 2026-12-21).** The committed test stops at the first counterexample. To count them and to check E-2 at the full bound, a temporary copy of the test, not committed, counted each loosening instead of stopping, and classified it.

- Every loosening has one shape: the earlier decision denies with `aegisq.transform-failed` or `aegisq.reroute-failed`, the later one allows with a transform or reroutes, and the policy has a transform flow that matches both a source and a detection. There are 10,416 in E-1, 10,416 in E-2, and 0 of any other shape.
- The classification checks the shape, not the mechanism. The mechanism was read from the minimal case (FORMAL_POLICY_SPEC section 15, FP-6): such a flow matches the request through the union of different parts, cannot be placed on any one part, and denies (I-20). A detection or a part that meets the flow on its own lifts that deny.
- The owner chose option (a) on 2026-12-21: an `allow-with-transform` flow applies only where its match holds on some part (FORMAL_POLICY_SPEC S-5.1). With that change in `engine.rs` and the reference model, the full bound passes (the row above); the checks were not changed. The engine before the fix is the negative control for this result: it fails E-1 and E-2 at the full bound (the `cec92011…` row).

**Negative controls.** Each control was a temporary edit to `engine.rs` in a throwaway worktree, reverted afterwards and never committed. Each re-introduces a bug that was found and fixed earlier, and each is run at the default bound:

| Re-introduced | Edit | Failed |
|---|---|---|
| FP-4: two reroutes at one class settled by file order | the stage's `reroute_conflict` check disabled | E-3 and E-4 |
| FP-1: an equal reroute dropped the lower class's target transforms | `merge_equal` combines transforms only for allow-with-transform | E-1 and E-4 |
| FP-5: one more part could loosen a decision | decisions start at the request's class instead of the lowest part's | E-1 and E-4 |

**A finding about the method.** Two lessons came out of this work. First, the default bound alone would have missed FP-6: its flows match neither sources nor detections, so the full bound is the one that matters, and it should be run on every engine change. Second, the first universe had pairs of flows and nothing that accepts a rerouted request at its target. It **passed under all three re-introduced bugs**. Without an acceptance flow, every reroute ends in a deny at the target, which hides the target's decision. The acceptance variants A1 and A2 were added for this reason. The lesson for every result in this document: a bounded check is only as strong as its universe, and each check needs a negative control that shows it can fail.

**Assumptions.** These are FORMAL_POLICY_SPEC section 16's:

- the facts are truthful (section 2 of that document);
- the parser's validation holds;
- the policy is an org policy with `default_class` set.

**Not checked (unverified properties):**

- **Modes and policy features** (the `warn` and `observe` modes, limits and waivers are checked in 3.2, for single-flow policies only):
  - the `warn` and `observe` modes;
  - limits and counters (I-8);
  - waivers (I-17);
  - kill switch and credential built-ins (I-5);
  - session taint;
  - failed transforms (I-6);
  - `require` clauses;
  - `transformable` denies (I-7);
  - labels;
  - more than one detector;
  - categories beyond `pii`.
- **Policies:**
  - three or more generated flows;
  - project and effective policies, and so the resolver (I-10), here (see 3.2 for E-7);
  - mode scopes (FP-3).
- **Requests:** three or more parts.
- **Properties:**
  - I-15's "the flow's match holds on that part" and the obligations' category scopes, which the property test in `data_per_part.rs` checks on sampled inputs;
  - I-21 (replay), and every invariant not named in the table above;
  - the reference model's own correctness: E-4 is agreement, and a shared misreading would pass.
- **Implementation level:** the Rust compiler, the `toml` parser and the standard library are trusted, and integer overflow is outside the universe.

### 3.2 E-7 to E-10: modes, waivers, limits and the resolver

**Where:** `crates/aegisq-policy/tests/data_bounded.rs`, the section "F-1 and F-2 of the plan".

**Revision:** the commit that adds this section to `dev/2.x`; its parent is `c18b8e5ba88603817189017dce34b7669d7d5b20c8267472f9cf2d34b048ea49`. That commit adds tests only: `engine.rs` and `resolve.rs` are as at `c18b8e5…`. The full-bound run below was made on that parent with the new test file in the working tree.

**Universe.** Each check starts from the **single-flow policies** of 3.1. Each is the fixed base with one generated flow from the flow shapes, combined with every mode, detector raise and acceptance variant:

- 180 single-flow policies at the default bound (2 modes × 1 raise × 3 acceptance variants × 30 shapes);
- 1,728 at the full bound (2 × 2 × 3 × 144).

The requests are those of 3.1: 30 at the default bound and 84 at the full bound. Pairs of generated flows are left out so that each added dimension stays exhaustive at a run time CI can afford. Every universe size is asserted, as in 3.1.

| Id | Property (FORMAL_POLICY_SPEC) | What varies | Checked |
|---|---|---|---|
| E-8 | S-3.3, S-10.4: the mode only ever loosens, and `would_be` does not depend on it | Each `transform`-mode policy, re-written into `observe`, `warn`, `transform` and `fail-closed` | (a) the outcome is ordered `observe` ≤ `warn` ≤ `transform` ≤ `fail-closed`; (b) `would_be` is equal in all four; (c) in `fail-closed` the outcome is `would_be`; (d) `observe` gives `allow`, and (e) `warn` gives `allow` or `warn`, both with no transform, obligation or reroute |
| E-9 | I-17, S-8: a waiver loosens only what a rule decided | One waiver added to each policy. It is a flow grant (by class, destination, categories and outcome) or a mode grant, and has one of three windows (in force on the check date, lapsed or not yet started) and one of three scopes (none, the request's project or another project) | (a) a lapsed, future or other-project waiver changes no decision (compared by meaning as in E-3); (b) at a default deny, no flow waiver applies, and `would_be` and the deciding rule are unchanged; (c) no waiver makes `outcome` or `would_be` more restrictive |
| E-10 | I-8, S-9.2, S-9.3: limits never loosen and an unknown count is exceeded | One limit of 5 requests per hour added to each policy. It matches everything, a class, a category or a destination, with `on_exceed` `deny`, `kill`, `warn` or a reroute. The request counter is 0, 5, 6 or missing | (a) counts of 0 and 5 decide as the policy without the limit; (b) a missing counter decides as 6; (c) 6 never loosens against 5; (d) a firing `deny` or `kill` limit denies; (e) a limit waiver in force for the limit decides as the policy without the limit |
| E-7 | I-10, S-11.4: resolver soundness | Org: each single-flow policy (default bound: only the 30 `transform`-mode policies with acceptance variant A2). Project: zero or one flow from the **project flows** (class any, `internal` or `confidential`; destination any, `anthropic-us` or `internal-llm`; the six outcomes; 24 of these 54 at the default bound), with or without raising `default_class` to `confidential` | For each project the resolver accepts, on every request of one or two parts: neither the outcome nor `would_be` of the effective policy is lower than the org's, and at two `allow-with-transform` decisions every transform of the org's is kept |

E-7 checks multi-part requests. FORMAL_POLICY_SPEC S-11.5 had only argued that they are sound. E-7 checks them in this universe, and nothing more. (The argument was wrong, and this universe too small to show it: see 3.3, which also gives E-7 as it is now.)

**Results.**

| Bound | Revision | Result | Cases checked |
|---|---|---|---|
| default | the commit adding this section | pass | E-8: 2,700 requests in four modes (2,218 where the mode changed the outcome). E-9: 243,000 (115,560 at a default deny; a waiver applied in 13,736). E-10: 86,400 (the limit fired in 66,876). E-7: 533 projects resolved (15,990 comparisons) and 967 refused. About 65 s in debug for the four, on top of E-1 to E-6 |
| full | the commit adding this section | **pass**, all of E-7 to E-10 | E-8: 72,576 (58,140). E-9: 41,368,320 (28,163,700 at a default deny; a waiver applied in 370,640). E-10: 2,322,432 (the limit fired in 1,682,856). E-7: 40,372 projects resolved (3,391,248 comparisons) and 149,708 refused. Release mode, 1,106 s with 4 test threads |
| full, E-7 only | `c5156cb2…` (after the FP-7 fix to `resolve.rs`) | **pass** | The same counts as the row above: 40,372 projects resolved (3,391,248 comparisons) and 149,708 refused. Release mode, 1,727 s on one thread beside another job |

**Negative controls.** As in 3.1, each was a temporary edit in a throwaway worktree, run at the default bound, reverted and never committed:

| Control | Edit | Result |
|---|---|---|
| NC-8a | `observe` keeps the enforcing outcome | E-8 fails (E-8a) |
| NC-8b | `warn` keeps a deny | E-8 fails (E-8d/e) |
| NC-8, discarded | `observe` keeps its transforms | E-8 **passes**. This edit is an equivalent mutant, so it was discarded as a control. `evaluate` builds the decision with no transforms unless the outcome is `allow-with-transform` or reroute, so the line it removes is redundant |
| NC-9 | a waiver stays in force after its `until` date | E-9 fails (E-9a) |
| NC-10 | a missing counter does not exceed a limit (AQ-03 re-introduced) | E-10 fails (E-10b) |
| NC-7 | the resolver's outcome comparison never finds a lower outcome | E-7 fails |

E-7 also carries a built-in control. Each refused project's flow and `default_class` is written into the org without the resolver's checks, and the result is evaluated. A refusal is "caught" if that unchecked merge loosens some decision. At the default bound 120 of the 967 refusals are caught; at the full bound 49,160 of the 149,708. So the universe contains loosening projects, and E-7 would fail if the resolver accepted them. The remaining refusals loosen no request of this universe. They may be refusals of loosenings this universe cannot express, or refusals that are stricter than needed; this check cannot tell which.

The mutation run in [MUTATION_TESTING.md](MUTATION_TESTING.md) is the broader broken-code control for these checks and the rest of the policy tests.

**Assumptions.** Those of 3.1. In addition:

- the waivers are checked at one date (2027-02-01), with whole-day windows;
- one project (`support`) is checked;
- `approved_by` is taken as given (it is a record, not an authentication).

**Not checked (unverified properties):**

- **Combinations.** Two generated flows with a waiver, a limit or a project flow. One waiver or one limit at a time; waivers and limits together.
- **Waivers:**
  - waivers in a separate waiver file (only `[[waiver]]` entries in the policy itself are checked);
  - `env` scopes;
  - `max_days` and other lint rules (E-9 checks the engine, not lint);
  - flow grants with `operation` or `source`.
- **Limits:**
  - the `bytes`, `distinct_entities` and `tool_calls` counters;
  - a limit with more than one cap;
  - two limits;
  - limits with operations;
  - the `kill` action's effect beyond the decision.
- **Modes:** mode scopes (FP-3), and mode grants of `warn` and `transform` at the default bound.
- **The resolver:**
  - projects of two or more flows;
  - `require` clauses;
  - project limits and labels;
  - `extends` chains;
  - the resolver by a second implementation: E-7 checks the resolver's acceptance against the engine's decisions, and both are this repository's code, so a misreading they share passes.
- **Requests:** as in 3.1, so at most two parts, and no kill switch, credential or session taint.

### 3.3 After the review of 2026-12-23: the org floor

**What the review showed about 3.2.** Seven kinds of project that the resolver accepted loosened their org (FORMAL_POLICY_SPEC FP-9), and E-7 passed over all of them. Its projects only added a flow or raised the default class, its comparison did not look at obligations or at where a reroute goes, and its orgs had no waiver, limit or second mode. Since then an effective policy carries its org policy and the engine decides by both (S-11.6), so the claim checked here is about the engine, not about the resolver's search.

**Where:** `data_bounded.rs` (E-7, E-11) and `data_floor.rs` (the named counterexamples and the random tests), both in `crates/aegisq-policy/tests/`. The relation "not looser" is in `tests/floor_relation/mod.rs`: the outcome and `would_be` are not lower; what was denied stays denied; every obligation of the org is held (same part, same transform, at least its categories); and a reroute goes only where the org itself would send the request or allow it directly.

**Revision:** the commit that adds this section.

| Id | Property | What varies |
|---|---|---|
| E-7, stronger | I-10: for each project that resolves, no request is decided more loosely than by its org, in the relation above | As in 3.2, and each project also with one of six changes besides its flow: none; `default_class` raised; a destination hidden; the CRM binding raised to `restricted`; a wiki binding raised to `confidential`; that and the category `hr`. At the default bound the last four come without a flow |
| E-11 | S-11.6: the org layer holds whatever the second policy says | Every ordered pair of an org and an unrelated second policy (default bound: 180 × 30 single-flow policies; full: 1,728 × 288), with no resolver between them, on every request of 3.1 |

**Results of the bounded checks.**

| Bound | Result | Cases checked |
|---|---|---|
| default | pass, all of E-1 to E-11 | E-1: 77,220. E-2: 356,400 (333,320 with the outcome kept). E-3: 87,300. E-4: 44,550. E-5: 8,822. E-7: 601 projects resolved (18,030 comparisons; none needs the org layer) and 1,019 refused (120 caught). E-8: 2,700 (2,218). E-9: 243,000 (115,560 at a default deny; a waiver applied in 13,848). E-10: 86,400 (66,876). E-11: 162,000 comparisons, of which 19,240 would be looser without the org layer |
| full | pass for E-1 to E-6 and E-8 to E-11. **E-7 did not finish** within the two hours the run was given and has no result at the full bound on this code | E-1: 9,525,600. E-2: 64,012,032 (60,470,312 with the outcome kept). E-3: 10,620,288. E-4: 5,334,336. E-5: 782,840. E-8: 72,576 (58,140). E-9: 41,368,320 (28,163,700 at a default deny; a waiver applied in 390,752). E-10: 2,322,432 (the limit fired in 1,682,904). E-11: 41,803,776, of which 2,826,048 would be looser without the org layer. Release mode, two test threads, beside other jobs |

E-9's count of applied waivers differs from 3.2 because a destination waiver that decides is now recorded (FP-15).

**Random policies.** `data_floor.rs` generates orgs with several flows, waivers, limits, mode scopes, bindings, `require` clauses and transformable denies, projects that use every way the format gives to change them, and requests of up to three parts with detections, labels, taint, a kill switch and failed transforms. Three of four pairs come from a small universe aimed at the reviewed shapes. For each decision the engine is also compared with a model written from FORMAL_POLICY_SPEC alone, not from the engine or the resolver.

| Test | Long run (2026-12-24, 30,000 pairs, release mode, 954 s) |
|---|---|
| `generated_projects_that_resolve_never_loosen_their_org` | 18,649 projects resolved, 11,351 refused; 745,960 requests, none looser than under the org, and the engine and the model agree on every one, for the org and for the effective policy. The merged rules alone would have been looser in 13,823 of them: 327 of the kind of U10-F2, 1,931 F3, 19 F4, 11,322 F5, 84 F6, 51 F7, 60 F8 and 29 of no named kind |
| `an_org_layer_holds_under_any_policy` | 1,200,000 requests on unrelated pairs, none looser; 347,370 looser under the second policy alone |
| `reroutes_and_raises_never_loosen_on_generated_policies` | 10,507 reroutes, each accepted where the target would accept the request directly and with the obligations it has there; 5,549,865 requests with an added taint, asserted label or detection, none looser than without it, 481,650 of them raising the class of a denied request |

`cargo test` runs the same tests on fewer pairs; `AEGISQ_FLOOR_PAIRS` sets the number.

**Negative controls.** They are built in. Each test evaluates the merged rules without the org layer as well, and the default run fails if the generator no longer reaches one of F2 to F8. Each counterexample of the review has a test that shows the loosening without the fix. The mutation run on the changed functions is in [MUTATION_TESTING.md](MUTATION_TESTING.md) section 3.

**Not checked.** What the resolver should refuse: a project that resolves and whose merged rules are looser is now harmless, but its author is not told. A shared misreading: the specification, the model and the engine were written by the same agent. Whether the gateway uses the effective file with the right org policy: the floor is only as good as the org file inside it, and pinning the effective file is the operator's. More than three parts, more than two layers.

### 3.4 After the second review of 2026-12-24: when a class is lowered

**Where:** `crates/aegisq-policy/tests/data_lowering.rs`. The rule is S-7.3 of FORMAL_POLICY_SPEC.

| Id | Property | What varies |
|---|---|---|
| E-12 | I-27: a transform lowers the class only when it acts on each category that brings the class, and otherwise the request is denied; adding a part or a detection turns no deny into anything else (I-3) | Every set of one or two transform flows from a small set of shapes (redact or drop a field; its `categories` absent, `pii` or `address`; with and without `declassifies_to`; a matcher on `pii` or `address`, and at the full bound also on `uncategorised`, on every category, and with or without a detection), each set alone, beside a flow that allows and beside one that reroutes; every request of one or two parts from six kinds. The rule is written in the test apart from the engine, and the resolver's model is compared too |

| Bound | Result | Cases checked |
|---|---|---|
| default | pass | 900 policies, 24,300 decisions (526 lower the class, 3,625 are denied because it could not be), 30,281 pairs of a request and the same with one part or detection more |
| full | pass | 13,968 policies, 377,136 decisions (5,038 lowered, 53,509 denied), 503,200 pairs |

**The earlier checks on the changed engine.** At the full bound E-1 to E-6 and E-8 to E-11 pass with the counts of 3.3 (release mode, one test thread, 5,397 s beside other jobs). E-7 was not run at the full bound. The random tests of 3.3 pass on 30,000 pairs: 19,102 projects resolved and 764,080 requests, none looser than under the org; 1,200,000 requests on unrelated pairs, none looser; 5,549,877 requests with something added, none looser. In all of them the engine agrees with the model. A run on 10,000 pairs before that found one difference, in which the model was too loose: it let a transform count for a part on which its flow does not hold. The model is corrected, and `p0ab_1_a_flow_of_another_part_lowers_nothing_of_this_one` has the case.

**Old engine against new.** Both engines, the one before these changes and the one after, decided the same generated requests in a program that is not part of the repository: 1,089,560 requests on 7,000 pairs of policies, from the generators of `data_floor.rs` and `data_per_part.rs`. **None was decided more loosely.** 41,347 were decided more strictly: because the class was not lowered, because a label had no entry in the map, because a request without a project or environment now gets the strictest mode it may have, or because two reroutes conflict.

**Not checked.** Whether a detector finds all of a category: the org declares it (`detected_by`), and nothing in AegisQ can test the declaration. More than two parts and more than two transform flows, except in the random test `property_nothing_added_lifts_a_deny`.

## 4. Plan

Ordered by expected value per effort. **Gated** means the item needs a review or decision before it may start. The tool items need tools this environment does not have: Kani, CBMC, an SMT solver or TLC are not installed, and installing them needs network access the session may not have.

| # | Item | Method | Bound and assumptions | Depends on |
|---|---|---|---|---|
| F-0 | Done 2026-12-21: FP-6 decided (option (a)), fixed in `engine.rs` and the reference model, and the full bound passes. Remaining: run the full bound on every engine change, for example as a scheduled CI job, since the default bound cannot see FP-6. The random floor tests of 3.3 likewise: the long run on every engine or resolver change | bounded exhaustive (E-1, E-2 at the full bound) as the acceptance test | as in 3.1 | G-SEC review of the `engine.rs` and `resolve.rs` change |
| F-1 | **Partly done 2026-12-21 (3.2: E-8 to E-10, single-flow policies).** Remaining: three flows, and waivers and limits combined with two flows. Extend E-1 to E-6 to waivers (I-17: a waiver never lifts a default deny), limits (I-8), `warn` and `observe` modes, and three flows at the default bound if the run time allows | bounded exhaustive | as in 3.1, plus one waiver grant shape and one limit | — |
| F-2 | **Done 2026-12-21 for projects of zero or one flow (3.2), and 2026-12-24 with changed bindings, hidden destinations and the org floor (3.3).** Remaining, exhaustively: projects of two flows, `require` clauses and project limits, which the random tests of 3.3 sample. E-7: resolver soundness (I-10), for every org and project pair of the universe, the effective policy decides each request at least as restrictively as the org | bounded exhaustive | org from the universe, a project of zero to two flows | — |
| F-3 | Kani harnesses for `combine_transforms`, `Duties`, `obligations_held` and `combine` (as they are called since 2026-12-24): for all decisions up to a size, the merge keeps both inputs' transforms and obligations and denies conflicting targets | bounded model check | decisions of at most 2 obligations and 2 rules | Kani installed; G-SEC review of any change to `engine.rs` needed for harnesses placed in it (harnesses in a separate test crate avoid that) |
| F-4 | Kani harnesses for `source::windows` (every match of up to `WINDOW_OVERLAP` bytes lies wholly inside some window) and `dynamic::argument` (never panics; returns a substring) | bounded model check | strings up to a small length, with the constants reduced by a `cfg(kani)` override | Kani installed |
| F-5 | **Done 2026-12-22 (`crates/aegisq-discovery/tests/coverage_conservation.rs`), with "at least one counter" instead of "exactly one".** 39 kinds of file: each alone, every set of two or three kinds (9,880 trees, one fixed layout each), and 100 random trees with a fixed seed. Every counter of a tree is the sum of its files' counters, and the tree is complete exactly when no file is a failure and one was analysed. It found DA-9. Not shown: kinds outside the 39, links and pruned directories (tested in `lib.rs`), that a file counted as analysed was understood. A file can be in two counters (a Swift file that holds a PEM block). Coverage conservation: every file under the scan root is analysed, a scope exclusion or a coverage failure, never more than one and never none | property test over generated trees, then bounded exhaustive over trees of up to 3 entries | file kinds from the completeness matrix | — |
| F-6 | SMT encoding of FORMAL_POLICY_SPEC S-5.4 and S-11.4 for one part: search for facts where the effective policy is less restrictive than the org | SMT (z3) | one part, the flow language without limits | an SMT solver; F-2 first, so the two can be compared |
| F-7 | TLA+ models of kill-switch persistence and revocation, and of "no application data leaves before authentication, policy, transformation and durable intent succeed" | model checking (TLC) | small numbers of requests and nodes | **gated**: P0a and the item's approved design; no gateway or vault exists (H-1) |
| F-8 | A composition model of the Noetform contracts: no component overrides another mandatory authority's denial | TLA+ or bounded exhaustive over the contract fixtures | the contract fixtures of deliverable 6 | deliverable 6 |

Every result added under section 3 follows the format of 3.1: universe, revision, result with counts, negative controls, assumptions and the properties not checked.

## 5. Running the checks

```sh
cargo test -p aegisq-policy --test data_bounded --test data_lowering -- --nocapture
```

```sh
AEGISQ_BOUNDED=full cargo test --release -p aegisq-policy --test data_bounded --test data_lowering -- --nocapture
```

```sh
AEGISQ_FLOOR_PAIRS=30000 cargo test --release -p aegisq-policy --test data_floor -- --nocapture
```

These print the counts reported in 3.1 to 3.4. When the universe, the engine or these checks change, run the full bound again and add a row to the results table with the new revision. Old rows stay: they describe the revision they name.
