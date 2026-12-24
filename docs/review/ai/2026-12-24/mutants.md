# Claims that a surviving mutant is equivalent

AI review by the lead alone: one reviewer, no adversary. Reviewer and author are AI models, possibly of the same family, so they can share blind spots. The lead read each entry against the code at the pin, and ran the changes in a throwaway copy with all tests of `aegisq-policy` and all features.

| Document | SHA-256 | Verdict |
|---|---|---|
| `docs/mutants/survivors.txt` | `b8a6f126aa492ffa34a0072a838954f963a29c6d78734670b3f55749bda532c9` | **changes requested**: one of eight entries is not equivalent |
| `docs/MUTATION_TESTING.md` | `eebf4aa9420f482fcb34ee94b03fe8a9f7119a9219eb961eae85a38711d4fb30` | **changes requested**: "Eight entries are left, all provisionally equivalent" is false |

| Entry (`resolve.rs`) | Result |
|---|---|
| 1304:60, `&&` to `\|\|` in `reference` | **Not equivalent.** The reason given names an earlier branch that takes two reroutes to one target. There is none at the pin. The mutant denies them, and three present tests fail: `bounded_reference_model_and_obligations` (`data_bounded.rs`), `the_resolvers_reference_model_and_the_engine_agree_on_generated_facts_waivers_included` (`data_engine.rs`), `the_resolvers_reference_model_decides_per_part_as_the_engine_does` (`data_per_part.rs`) |
| 1074:9, `own_met` to `true` | No difference found. The reason is out of date: the function now has two callers (lines 1361 and 1891), not one |
| 287:36, 1089:9, 1524:9, 1903:17, 1932:29, 2081:76 | No difference found, and the reasons fit the code |

The last seven were applied together in one copy, and 1074:9 also alone. Every test passes. That supports the claims and does not prove them.

## Findings

| ID | Severity | Finding | Fix |
|---|---|---|---|
| MUTb-1 | low | The entry for 1304:60 is wrong. It hides no loosening: the mutant is stricter, and tests catch it | Drop the entry; correct the count |
| MUTb-2 | low | The reason for 1074:9 does not cover its second caller | Correct it |

## The findings of 2026-12-23

| Finding | Result | Why |
|---|---|---|
| MUT-F1 | **partly** | Both entries named then are gone. Another entry has the same fault: the code moved and its reason was not checked again |
| MUT-F2, F3 | fixed, answers accepted | Every entry has a line and a column, and all eight point at the right code. The six tests of `xtask/src/mutants.rs` pass |

## Not checked

The full `cargo mutants` run. The document says itself that it was not repeated on the present code, so survivors that are not listed are possible.
