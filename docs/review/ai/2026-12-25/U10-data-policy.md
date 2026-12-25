# V9: data policy engine, resolver, format, fixtures, replay (candidate 98982a7)

This is an AI review. The author and the reviewers may be models of the same kind and may share blind spots.
The feature is off in the release binary (`aegisq-6 policy` has only `check`), so everything here ran through a small
program of mine that calls the crate `aegisq-policy` of pin6 (release build), and the same against pin (4cfb921).
The findings of phase 1 were written down before the old reports were opened.

| File (`crates/aegisq-policy/src/data/`) | SHA-256 | Verdict |
|---|---|---|
| `engine.rs` | `8675d9888274c74d1085be6e707850050dd0934840b635d30fbe3bbc84fb0603` | **changes requested** (V9-1) |
| `resolve.rs` | `a1a24424bad3d3d7c3697ddbb5d4f16ab80a232bc1fe26e37d74452b3f30b712` | approved (its reference model shares V9-2, whose cause is in `format.rs`) |
| `format.rs` | `d73b9e66bd9860ef8fe601a0c238b78dbb4e5a8388034f4241206176679ca38f` | **changes requested** (V9-2) |
| `flowset.rs` | `5bce0c670d462f7ad47a546dd2eaff71f61551162ec7f6028ec654e66791077e` | approved |
| `fixture.rs` | `8a242195baeec2a62947441cbcccd02c92a8738950558f4475e9b8e13929d977` | approved |
| `replay.rs` | `e5dc7305a934572d5652c39cfc4972e759e01eaaa8fb5a7b066f7c465082a12c` | **changes requested** (V9-1: the stated limit is false) |

**Read.** `engine.rs`, `flowset.rs`, `fixture.rs`, `replay.rs`: every line. `format.rs`, `resolve.rs`: every line that
changed since 4cfb921; of the rest, dates, `require`, the closed list and destination narrowing. Design 5.3, 6.3, 7.1,
11.2 and the changed lines of the design; FORMAL_POLICY_SPEC sections 5 to 12. **Not read:** the rest of `resolve.rs`
(search for witnesses, merge) and of `format.rs`; `lint.rs` except the date checks; the bodies of the author's tests.

## Findings

### V9-1, medium: the step limit does not count categories, so a run can take most of an hour and is not refused
`engine.rs:2275-2300` (`steps_to_classify`), `:638`, `:694` (`classify`), `:2172`; `replay.rs:54-56`. The cost is older than 4cfb921; the limit and its
claims are new, so this is an incomplete fix of U10b-1.

| Input | Counted | Measured on pin6 | On pin |
|---|---|---|---|
| Policy 1,047,294 bytes: 2,354 bindings on tool `t`, 64 categories each. Fixture 21 KB: 4 cases of 256 parts `{source={tool="t"}}` | 5,444,272 steps a case | 8.2 s | 6.8 s |
| The same with 20 cases (about 100 KB) | 1.1e8 steps | **35.9 s, passed** | not run |
| The same with 40 cases (about 200 KB) | 2.2e8 steps | **no result in 100 s** | not run |
| Policy 874 bytes. Fixture 1 MB: 818 cases of 256 empty parts and a session taint of 64 categories | 1,871 steps a case | 4.5 s | 2.8 s |

(The machine was shared, so times vary.) A 1 MiB fixture holds 201 such cases: about 6 minutes, extrapolated. The limit of
10,000,000,000 steps would admit 1,836 of them over several files: about 55 minutes, extrapolated.
*Cause:* a binding, a detector and a detection each count as one step, but `classify` copies all of their categories
(up to 64 strings) for each part, and copies the taint for each detection. One counted step cost about 330 ns here;
`evaluate_within` says "a step is a few nanoseconds" and "an upper bound", and `MAX_RUN_STEPS` says "under a minute for
the slowest input found". FORMAL_POLICY_SPEC section 10, "Work", repeats the upper bound; RESPONSE says "The
classification counts its steps too".
*Fix:* add the number of categories of each binding, detector and taint to the count, weighted for a string copy, or
classify equal parts once and use category numbers in place of strings. Add a test that measures bindings with 64 categories.

### V9-2, medium: a destination declaration dated in the future already counts
`format.rs:923` (`lapsed`) and `format.rs:980` (`met_by`). Older than 4cfb921 (pin decides the same).
*Input:* destination `ext` with `retention = "zdr-contracted"`, `declared_on = 2027-03-01`, `review_by = 2027-06-01`;
`class.confidential` and the flow require `zdr-contracted`; mode `fail-closed`; one confidential part; date 2026-12-24.
*Result:* `allow`, rule `f`, and no note in the report. On 2027-06-02 the same request is denied.
*Why it is wrong:* a contract that starts in March releases confidential data in December. `policy lint` warns about this
very entry in the words "nobody has declared this yet" (`declared-in-the-future`), and design 6.3 makes a waiver with a
future `granted_on` invalid. The formal text (S-5.2) speaks only of `review_by`, so code and formal text agree and both
miss it. **The reference model cannot find it:** it calls the same `lapsed` and `met_by`.
*Fix:* read `retention` and `training_use` as `unknown` before `declared_on` too; a destination waiver must not lift that; say so
in design 5.1 and S-5.2. The severity is a judgement: a reader could call it a missing rule and not a broken one.

### V9-3, low: after `review_by` the jurisdiction still counts, and the documents disagree
`format.rs:980`. A flow with `require = { jurisdictions = ["eu"] }` still allows confidential data one day after
`review_by` (reproduced, 2027-06-02: `allow`). Design 5.1 and S-5.2 name only retention and training use, which is what
the code does. Design 5.3 step 2 says "declared, not lapsed" for all attributes, and threat row P52 says that the region lapses to
`unknown` too. The example org guards `restricted` with a jurisdiction alone. The design states that the stricter of two
texts was kept; here the looser one was. *Fix:* let it lapse, or correct P52 and step 2. Older.

### V9-4, low: `always_overridden` says something false about equal flows
`replay.rs:175`, `CoverageItem` and `run`. Two `allow` flows that match one case: the second is marked `always_overridden`,
documented as "another rule was always the more restrictive". It was equal, and it may be the flow that covers a category.
The set of deciding ids also holds plain ids, so a limit with the id of a flow hides the mark (reasoned, not run). It gates nothing. New.

### V9-5, low: texts that no longer fit the code
- Design 5.3 step 6: `T` is the *highest* `declassifies_to`. The code takes the lowest, which is right and is recorded as
  D-15; the text that calls itself normative still says the opposite. The same for D-16 (a reroute whose origin denies).
- Design 11.2, "As built": "Which transform covers which category is not compared: a decision does not record it yet". Both are done.
- S-7.3 point 3 and RESPONSE: "every category that *brings a class above* `to`". The code asks for every category of
  the view, as the design does. The code is the stricter.

### V9-6, info: a warning limit is not named when an alternative stands in
`engine.rs`, `stage` and `decide`. In `transform` mode an exceeded `warn` limit adds its id to the denied stage; the alternative
that replaces it has its own rule list without that id. Reasoned from the code, not run.

## Phase 2: old findings

| Old finding | Result | Check |
|---|---|---|
| P0Ab-1 (high) class lowered by a transform that found nothing | fixed | Example fixtures; my evaluator, which was written from the texts (below); a mutant with the highest `T` was seen as different |
| P0Ab-7 merging categories | fixed | Obligations compared in the same runs |
| P0Ab-11 unmapped label | fixed | Unmapped labels and asserted labels in the same runs; none lifted a deny |
| U10b-1 quadratic work | **partly** | Original shape: 377 KB of policy and one request now 0.1 s. V9-1 remains |
| U10b-2 waiver not named | answer accepted | Code read and `same_as` followed; not run again |
| U10b-3 `would_be` with two targets | fixed | `would_be` compared in every mode |
| U10b-4 repeated table header prints a key | fixed | Two forms: "duplicate key (line 24)" |
| U10b-5 class not compared | fixed | Baseline edited: `changed`, run fails |
| U10b-6 report of gigabytes | fixed | 360 KB and 327 KB: refused after 0.6 s, 71 MB |
| U10b-7 empty baseline | fixed | Code read; not run |
| U10b-8 unknown project, labels, counters | fixed | Code read; labels also run |
| U10b-9 merged endpoints not compared | fixed | Endpoint of an effective file edited: refused; the carried org text edited: refused |
| U10b-10 various | fixed, except the wording in V9-4 | 250 generated `xn--` names were accepted, five malformed ones refused |

**What did the fixes break?** Nothing found. Decisions got stricter where intended.

## What held

- **Independent model.** I wrote an evaluator from the written rules, without the author's reference model: classification,
  views, coverage, lowering, reroutes, class `require`, obligations, labels, taint, four modes. It was compared on random policies
  (no waivers, limits, kill switch or project) in outcome, `would_be`, target, obligations and effective class.
  Four runs that finished, over 36,000 policies with 12 requests each, of which more than half have no waiver: **no difference.**
  A mutant of my model that drops the origin's obligations gave 52 differences in 6,000 policies, so the comparison sees such faults.
- **Nothing added lifts a deny.** In the same runs, flow waivers included, one more part, detection, taint or
  asserted label never loosened a decision, lost an obligation or moved a reroute.
- **Replay.** An edited value of each of 13 recorded fields was noticed. Two edits counted as a tightening, which is right.
- **Dates of waivers:** `granted_on` in the future and `until` in the past are refused in engine and model (read).
- **Work of deciding.** 4,000 flows, 256 different parts, nine detectors and a taint: 0.2 s for 2.4e8 counted steps.

## Not checked

The full CLI with the feature on; the merge and witness search of the resolver; destination, mode and limit waivers, limits and
the kill switch by running (read only); random projects over an org; a baseline with very many obligations (the
comparison is a product of both sides; the baseline is trusted by design); whether some valid `xn--` name is refused.
Two larger random runs were stopped by the time limit before they reported totals; they printed no difference.

## Lead's check
Run with a build that has every feature on, through `policy test`:
- V9-1 confirmed: a 1 MB policy with a 104 KB fixture of 20 cases took 60.7 s and was not refused (other work ran beside it).
- V9-2 confirmed: the case dated 2026-12-24 is allowed by a declaration dated 2027-03-01, and `policy lint` warns "nobody has declared this yet". The lead keeps it at medium: the policy is fail-closed.
The data policy is an experimental feature that is off in the default build.
