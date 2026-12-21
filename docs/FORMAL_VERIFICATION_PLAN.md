# Formal verification plan and bounded results

Status: **plan and first results, written by the implementing agent on 2026-12-21** (directive of 2026-12-20, deliverable 5). No one independent has reviewed it.

This document does three things:

- it records which property of AegisQ is checked, by what method, within what bound and under what assumptions;
- it gives the one family of bounded results that exists (section 3);
- it sets out what is planned (section 4).

What it does not claim:

- **No part of AegisQ is formally verified.** The results below are exhaustive checks of a stated, small universe: inside the bound they hold for every case, and outside it they say nothing.
- **No result here bears on cryptographic algorithms, keys or protocols.** AegisQ implements no new cryptography. The G-CRYPTO review gates are untouched.
- **Passing a bounded check is not passing a review gate.** It changes no item's review state.

The rule this follows comes from the directive: "Every formal result must identify its assumptions, bounds, exact revision and unverified properties. Do not claim formal verification of the entire system because one bounded model passes."

Related documents:

- [FORMAL_POLICY_SPEC.md](FORMAL_POLICY_SPEC.md): the engine's semantics, its invariants I-1 to I-24 and findings FP-1 to FP-5.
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
| Data-policy decision engine (`aegisq-policy`, `data/engine.rs`) | experimental; decides no real traffic | Safety invariants of a pure function (I-1 to I-24) | example and property tests, reference model, **bounded exhaustive E-1 to E-6** → Kani on the merge functions, a wider universe | The engine has no state, clock, I/O or randomness (I-14), so it is a good candidate for exhaustive and symbolic checks |
| Policy resolver (`data/resolve.rs`) | experimental | The effective policy is at least as restrictive as its org (I-10) | search over facts the flows distinguish, tests with a negative control → bounded exhaustive over org and project pairs (E-7), then an SMT encoding | Multi-part soundness is argued, not checked (FORMAL_POLICY_SPEC S-11.5) |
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

- **Modes and policy features:**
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
  - project and effective policies, and so the resolver (I-10);
  - mode scopes (FP-3).
- **Requests:** three or more parts.
- **Properties:**
  - I-15's "the flow's match holds on that part" and the obligations' category scopes, which the property test in `data_per_part.rs` checks on sampled inputs;
  - I-21 (replay), and every invariant not named in the table above;
  - the reference model's own correctness: E-4 is agreement, and a shared misreading would pass.
- **Implementation level:** the Rust compiler, the `toml` parser and the standard library are trusted, and integer overflow is outside the universe.

## 4. Plan

Ordered by expected value per effort. **Gated** means the item needs a review or decision before it may start. The tool items need tools this environment does not have: Kani, CBMC, an SMT solver or TLC are not installed, and installing them needs network access the session may not have.

| # | Item | Method | Bound and assumptions | Depends on |
|---|---|---|---|---|
| F-0 | Done 2026-12-21: FP-6 decided (option (a)), fixed in `engine.rs` and the reference model, and the full bound passes. Remaining: run the full bound on every engine change, for example as a scheduled CI job, since the default bound cannot see FP-6 | bounded exhaustive (E-1, E-2 at the full bound) as the acceptance test | as in 3.1 | G-SEC review of the `engine.rs` and `resolve.rs` change |
| F-1 | Extend E-1 to E-6 to waivers (I-17: a waiver never lifts a default deny), limits (I-8), `warn` and `observe` modes, and three flows at the default bound if the run time allows | bounded exhaustive | as in 3.1, plus one waiver grant shape and one limit | — |
| F-2 | E-7: resolver soundness (I-10), for every org and project pair of the universe, the effective policy decides each request at least as restrictively as the org | bounded exhaustive | org from the universe, a project of zero to two flows | — |
| F-3 | Kani harnesses for `combine_transforms`, `merge_obligations`, `obligations_held` and `merge_equal`: for all decisions up to a size, the merge keeps both inputs' transforms and obligations and denies conflicting targets | bounded model check | decisions of at most 2 obligations and 2 rules | Kani installed; G-SEC review of any change to `engine.rs` needed for harnesses placed in it (harnesses in a separate test crate avoid that) |
| F-4 | Kani harnesses for `source::windows` (every match of up to `WINDOW_OVERLAP` bytes lies wholly inside some window) and `dynamic::argument` (never panics; returns a substring) | bounded model check | strings up to a small length, with the constants reduced by a `cfg(kani)` override | Kani installed |
| F-5 | Coverage conservation: every file under the scan root is analysed, a scope exclusion or a coverage failure, never more than one and never none | property test over generated trees, then bounded exhaustive over trees of up to 3 entries | file kinds from the completeness matrix | — |
| F-6 | SMT encoding of FORMAL_POLICY_SPEC S-5.4 and S-11.4 for one part: search for facts where the effective policy is less restrictive than the org | SMT (z3) | one part, the flow language without limits | an SMT solver; F-2 first, so the two can be compared |
| F-7 | TLA+ models of kill-switch persistence and revocation, and of "no application data leaves before authentication, policy, transformation and durable intent succeed" | model checking (TLC) | small numbers of requests and nodes | **gated**: P0a and the item's approved design; no gateway or vault exists (H-1) |
| F-8 | A composition model of the Noetform contracts: no component overrides another mandatory authority's denial | TLA+ or bounded exhaustive over the contract fixtures | the contract fixtures of deliverable 6 | deliverable 6 |

Every result added under section 3 follows the format of 3.1: universe, revision, result with counts, negative controls, assumptions and the properties not checked.

## 5. Running the checks

```sh
cargo test -p aegisq-policy --test data_bounded -- --nocapture
```

```sh
AEGISQ_BOUNDED=full cargo test --release -p aegisq-policy --test data_bounded -- --nocapture
```

Both print the counts reported in 3.1. When the universe, the engine or these checks change, run the full bound again and add a row to the results table with the new revision. Old rows stay: they describe the revision they name.
