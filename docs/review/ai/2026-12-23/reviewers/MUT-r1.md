# MUT-r1: mutation-equivalence checker (tries to disprove)

AI review. All paths are in the pinned tree. `engine.rs` and `resolve.rs` mean `crates/aegisq-policy/src/data/…`.

## Read
| File | SHA-256 | Lines read |
|---|---|---|
| docs/mutants/survivors.txt | 3b4d2b3472d83da076e67212da91e5df2f8cb15127d19cdd747a8ff46a6cde11 | all |
| docs/MUTATION_TESTING.md | 6ddefefb66f95cf118b4a80191de2474adf1142cda38f131944d396354e4f23b | all |
| engine.rs | 41abc181770aab6404deb9a4a9b17b9807d9ca90791d3cf982371f125a363ca3 | all 1576 |
| resolve.rs | 4b34a02baa2947f4d3247e0d49c21db8415bcb31aea80eaa89d176fc0e7a3b92 | 1-330 and 700-2275 (not 330-700, most of the closed list) |
| format.rs | e7b17d11269aa1c1c7c1165fea86177627bd323ae6295a6e20b5231b15b9d5bb | only Outcome, Flow, Limit, Waiver, DataPolicy and the flow, limit, waiver and level validation |
| xtask/src/mutants.rs | 414e31d5d95768fb5ada0535375c639a42b6c1ebde20d95a42da05ec71df52ad | all |

## Verdicts
| Path | Verdict | Reason |
|---|---|---|
| docs/mutants/survivors.txt | APPROVE, with low findings open | 16 of 18 entries are equivalent. The `step` entry is correctly listed as not equivalent. The `changes` entry is mislabelled: it is NOT equivalent, but it only refuses more. No entry hides a loosening |
| docs/MUTATION_TESTING.md | APPROVE, with low findings open | The gate description is accurate. The count "nine provisionally equivalent" for resolve.rs should be eight, with two not equivalent |

### Entry by entry
"Places" is the number of mutants with that description in `cargo mutants --list` (27.1.0, 879 mutants). "Every input" includes `DataPolicy` values edited after parsing (its `file` is public).

| # | Entry | Place (line:col) | Verdict | Argument | Test run |
|---|---|---|---|---|---|
| 1 | `<`→`<=` declassified | engine 955:13 (1 place) | equivalent, every input | Differs only when `to == class`, giving Some(class). `combined_class` does `unwrap_or(class)`, the same value. `alternative_outcome` uses it only for (Deny, allow-with-transform) with own_require met; that deny can then come only from `class_ok == false`, so `class_require_met(class)` is false and filters it out | 0 diffs |
| 2 | `<`→`<=` combined_class | engine 963:12 (1) | equivalent, every input | Gives Some(class) for None. In `take_target` every changed arm yields Some(class) where it was None, or max(class, b) = class. `evaluate_at` maps Some(class) to class. Even with entry 6 or 8 applied as well the value is the same | 0 diffs, also with 1, 6, 8 combined |
| 3 | `&&`→`\|\|` stage | engine 1083:40 (21 places) | equivalent, every input | `replaceable` is true only on a Deny, so the change only computes `alternative` for a final deny. The only reader matches `(replaceable, alternative)` on `(true, Some)`. The computation is pure (`&self`) | 0 diffs |
| 4 | `>`→`>=` evaluate | engine 1387:41 (2 places; the entry names no line) | equivalent, every input | `restrictiveness` is injective (format.rs 207-215), so equal rank means the same outcome is assigned | 0 diffs |
| 5 | `>`→`>=` merge_equal | engine 1434:35 (1) | equivalent, every input | Assigns an equal `Class` | 0 diffs |
| 6 | guard → true, evaluate_at | engine 1556:21 (1) | equivalent by defence in depth | Invariant: Some(to) implies to < class (enforced at 963) and outcome allow-with-transform or reroute. Enforced by `clear_effects` (limits, `settle`, `fire`), the flow-waiver branch, and the warn and observe arms; `take_target` sets it only on a reroute. Nothing here rests on the parser | 0 diffs |
| 7 | `&&`→`\|\|` evaluate_at | engine 1556:29 (2 places; 1487:40 is the other) | equivalent by defence in depth | The same invariant: when Some, both operands are true | 0 diffs |
| 8 | `<`→`<=` evaluate_at | engine 1556:35 (1) | equivalent, every input | `to == class` gives class in either arm | 0 diffs |
| 9 | guard `e.level() == Effective` → true | resolve 269:36 (1) | equivalent by defence in depth | `merge` always inserts `level = "effective"` and nothing later overwrites it. `resolve` takes bytes, so no caller can supply `e` | 0 diffs |
| 10 | own_met → true | resolve 1063:9 (1) | equivalent, every input | One caller (1782), reached only after `best == DENY` returned. `Side::outcome` tests the same `require`, destination map and date and ranks an unmet one DENY, so every flow left has it met | 0 diffs |
| 11 | delete arm 3, outcome_of | resolve 1078:9 (1) | equivalent, every input | Stronger than the listed reason: the arm is never reached. At 1292 rank is not REROUTE. `decide_views` short-circuits on a reroute that matches the view before `covers_elem`; `coverings` gets ranks ≤ 2; `addressed` passes 0 | 0 diffs; the arm was never executed in any run |
| 12 | `&&`→`\|\|` reference_decision_parts | resolve 1262:67 (3 places: also 1235:71, 1259:65) | equivalent, every input | The outcomes are equal here. For a reroute, equal targets were taken by the branch before. For any other outcome `reference` always returns `reroute_to: None`, so the targets do not differ | 0 diffs, also on the directed per-class set |
| 13 | delete arm 2, outcome_label | resolve 1429:9 (1) | equivalent, every input | The only caller, `Dec::label`, matches TRANSFORM first. Unreachable | 0 diffs; never executed |
| 14 | `==`→`!=` decide_views | resolve 1794:**17** (9 places, two on line 1794) | equivalent by defence in depth | Rank TRANSFORM implies a flow outcome of allow-with-transform, and the FP-6 filter (1753) has already required such a flow to hold on a view, so the `any` is always false. The mutant at 1794:**68** is NOT equivalent, and is killed | 0 diffs; col 68 gives diffs |
| 15 | `&&`→`\|\|` flows_enter_waivers | resolve 1972:76 (10 places) | equivalent by defence in depth, resting on the parser | `validate_waiver` (format.rs, `Loosens::*` arms) requires an outcome for a flow waiver and refuses one for any other kind. The function is private and `e` is always parsed, so no public caller can bypass it | 0 diffs |
| 16 | `>`→`>=` changes | resolve 2068:14 (1) | **NOT equivalent** (fails safe) | The extra change is an identity, so no decision changes, but a whole second search is counted against the limit. See MUT-r1-1 | **Killed** by a public-API input and by a unit test |
| 17 | `>`→`>=` step | resolve 1469:23 (1) | NOT equivalent, as listed | Differs only at exactly 100,000,000 steps, and then refuses | **Killed** by a unit test |
| 18 | `<=`→`>` distinct_lists | resolve 1823:29 (1) | equivalent, every input | Negates one bool inside the dedup key. The key stays a bijection of the original, and file order is kept | 0 diffs |

### Experiments
- One build held the original and all mutants behind a bit switch, with 8 more mutants as positive controls (siblings that share a listed description).
- **Random engine test**, about 30 s on 2 threads: 996 policies, 59,760 requests, all modes, limits, waivers, kill-switch fallbacks and multi-part requests. A third of the policies were edited after parsing into forms the parser refuses. It compared the whole `Decision` with `exercised`, and three reference-model calls.
- **Directed test**, 25 s: 14,172 requests over per-class outcome combinations, for cross-class merges and reroutes.
- **Random resolver test**, 40 s on 2 threads: 344 generated org/project pairs, 166 of them compared (the rest were refused early or were slow). It compared text, digest, error and step count.
- The controls did produce differences: 1393, 1487, 1259, 1235, 1794:68, 1114, 1129 and 1990.
- **Existing suite:** the unmutated copy passes 247 tests plus the 3 with "kill" in their name (run apart). With entries 1-6 and 9-18 on together, and with 7 and 8 on alone, all 250 still pass. Each of the 8 controls fails at least one existing test; 1487 is killed by `a_kill_switch_fallback_never_reroutes_a_denied_request_and_keeps_its_rules`, as the documentation says.
- **Which binary ran.** The first runs used the shared `$S/target`. After the coordinator's warning, the unit tests, the existing suite and the gate check were rerun in private target directories, and shorter differential runs (12 s; the directed one 25 s) were repeated there with the same outcome. A marker file recorded each mutated site executed and the binary's path: all from the private directory, every site reached except the two unreachable arms (11, 13). The larger counts above come from the shared directory; those tests use a symbol that exists only in my copy, so they cannot have linked another copy's library.

## Findings

### MUT-r1-1: the `changes` entry is listed as equivalent, but a public input kills it
- **Severity:** low (the mutant refuses more, never less; no defect in the shipped code)
- **Where:** docs/mutants/survivors.txt, `replace > with >= in changes`; resolve.rs 2068; also "nine provisionally equivalent and one accepted" in docs/MUTATION_TESTING.md section 4.
- **Input:** the org of `policies_too_large_to_check_are_not_resolved` with 900 flows instead of 1,200, and a project that restates `default_class = "confidential"`.
- **Observed:** the original resolves (80,791,380 steps). The mutant returns `TooComplex`.
- **Expected:** the entry says NOT equivalent, or a test kills the mutant. "Except for the step count" understates it: the mutant repeats a whole search, so it can refuse pairs well below the limit, not only at its edge.
- **Verified:** reproduced through `resolve::resolve`.
- **Fix:** add this unit test in resolve.rs (confirmed to pass on the code and fail on the mutant), then remove the entry:
  `let (p, c) = pair("", "default_class = \"confidential\"\n"); assert!(changes(&p, &c).is_empty());`

### MUT-r1-2: a new killable survivor can take the place of an accepted one of the same description
- **Severity:** low (a weakness of the gate; no current instance found)
- **Where:** xtask/src/mutants.rs `key` and `check`; docs/MUTATION_TESTING.md section 2.
- **Scenario:** the gate counts survivors per description. If 1487 survives and 1556 is caught or no longer exists, the single `replace && with || in evaluate_at` entry covers 1487, a mutant that changes kill-switch decisions.
- **Observed:** `xtask mutants --check` on such results exits 0 with no warning, both when 1556 is caught and when it is gone. The stale check is silent because survivors still equal entries. With both surviving it exits 1 as documented, but names 1556, the accepted one, and not 1487.
- **Exposure:** six entries have siblings: stage (21 places), evaluate (2), evaluate_at (2), reference_decision_parts (3), decide_views (9), flows_enter_waivers (10). That is 41 unlisted mutants. 111 of the 556 descriptions are shared.
- **Verified:** reproduced with crafted result lists and an unmodified xtask.
- **Fix:** put a stable anchor in the entry, such as the trimmed source line plus the occurrence of the operator on it, and compare that. The line text alone is not enough: 1794 holds two mutants with one description. At the least, when a description has several places, print every place with its result and fail unless the entry's place matches.

### MUT-r1-3: two entries do not identify their mutant
- **Severity:** info
- **Where:** survivors.txt, `replace > with >= in evaluate` (no line given; 1387 is meant, while 1393 is killed) and `replace == with != in Checker::decide_views` ("line 1794" holds two such mutants; column 17 is meant, while column 68 is killed).
- **Verified:** reproduced; both siblings fail existing tests.
- **Fix:** give line and column in the reasons.

### MUT-r1-4: the `step` entry can be killed instead of accepted
- **Severity:** info
- **Where:** survivors.txt, `replace > with >= in Checker::step`; resolve.rs 1469.
- **Verified:** reproduced. This unit test passes on the code and fails on the mutant: `assert!(Checker { steps: 0 }.step(MAX_CHECK_STEPS).is_ok());`
- **Fix:** add it and remove the entry.

## Questions answered
- **Is each entry equivalent?** 11 for every input, 5 by defence in depth (6, 7, 9, 14, 15), 2 not equivalent (16, 17), none undecided.
- **Do callers that build structs without the parser break one?** No. `evaluate` and the reference functions accept edited policies, and none of their entries rests on the parser. Entry 15 does, but only `resolve_loaded` reaches it, with parsed policies.
- **Can a new killable survivor hide behind an accepted one?** Not while the accepted one also survives. Yes if the accepted one is caught or removed at the same time (MUT-r1-2).

## Considered and rejected
- Entry 2 leaking Some(class) through a reroute's carried class: every arm of `take_target` ends at class.
- Entry 3 changing the result through a reroute target or fallback: a Deny stage is never taken as a target, and a flow waiver clears the alternative.
- Entry 14 through requests that match only as a union of parts: the FP-6 filter removes those transform flows first.
- 1487 surviving the suite: my own `--skip kill` filter had skipped the test that kills it.

## Not checked
- The full cargo-mutants run was not repeated. Of the 41 unlisted siblings I confirmed 8 as caught; the other 33 rest on the documented run.
- resolve.rs 330-700, and the correctness of the engine and resolver themselves.
- A real policy pair that needs exactly 100,000,000 steps (entry 17 was killed by a unit test only).
- The random resolver test compared only 166 pairs; for the resolver entries the argument carries more weight than the run.
