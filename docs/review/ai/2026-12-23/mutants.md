# Claims that a surviving mutant is equivalent

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Two reviewers judged each entry without seeing the other's result: [MUT-r1](reviewers/MUT-r1.md) and [U10-r2](reviewers/U10-r2.md). Both tried to refute each claim with tests in private build folders, with a marker at each changed place.

| Document | SHA-256 | Verdict |
|---|---|---|
| `docs/mutants/survivors.txt` | `3b4d2b3472d83da076e67212da91e5df2f8cb15127d19cdd747a8ff46a6cde11` | **changes requested**: one of 18 entries is labelled wrongly |
| `docs/MUTATION_TESTING.md` | `6ddefefb66f95cf118b4a80191de2474adf1142cda38f131944d396354e4f23b` | **changes requested**: the count for `resolve.rs` is wrong |

MUT-r1 approved both documents with low findings open. The lead asks for changes because a statement in each is false; both corrections are one line. No entry hides a loosening.

| # | Entry | MUT-r1 | U10-r2 | Result |
|---|---|---|---|---|
| 1 | engine, `<` to `<=` in `declassified` (955) | equivalent | equivalent | **equivalent** |
| 2 | engine, `<` to `<=` in `combined_class` (963) | equivalent | equivalent | **equivalent** |
| 3 | engine, `&&` to `\|\|` in `stage` (1083) | equivalent | equivalent | **equivalent** |
| 4 | engine, `>` to `>=` in `evaluate` (1387) | equivalent | equivalent | **equivalent** |
| 5 | engine, `>` to `>=` in `merge_equal` (1434) | equivalent | equivalent | **equivalent** |
| 6 | engine, guard to `true` in `evaluate_at` (1556) | equivalent | equivalent | **equivalent**, by a rule kept elsewhere |
| 7 | engine, `&&` to `\|\|` in `evaluate_at` (1556) | equivalent | equivalent | **equivalent**, by a rule kept elsewhere |
| 8 | engine, `<` to `<=` in `evaluate_at` (1556) | equivalent | equivalent | **equivalent** |
| 9 | resolve, level guard to `true` (269) | equivalent | equivalent | **equivalent**, by a rule kept elsewhere |
| 10 | resolve, `own_met` to `true` (1063) | equivalent | equivalent | **equivalent** |
| 11 | resolve, arm 3 deleted in `outcome_of` (1078) | equivalent, never reached | equivalent | **equivalent** |
| 12 | resolve, `&&` to `\|\|` in `reference_decision_parts` (1262) | equivalent | equivalent | **equivalent** |
| 13 | resolve, arm 2 deleted in `outcome_label` (1429) | equivalent, never reached | equivalent | **equivalent** |
| 14 | resolve, `==` to `!=` in `decide_views` (1794) | first one equivalent | first one equivalent | **equivalent** for the first `==` of the line (column 17). The second (column 68) is not, and a test kills it. The entry must say which |
| 15 | resolve, `&&` to `\|\|` in `flows_enter_waivers` (1972) | equivalent | equivalent | **equivalent**, by a rule kept in the parser |
| 16 | resolve, `>` to `>=` in `changes` (2068) | **not**, killed | **not**, killed | **not equivalent.** The mutant refuses a large policy that the original resolves. It never loosens a decision |
| 17 | resolve, `>` to `>=` in `step` (1469) | not, killed | not, killed | **not equivalent, as listed.** One unit test kills it, so it need not stay on the list |
| 18 | resolve, `<=` to `>` in `distinct_lists` (1823) | equivalent | equivalent | **equivalent** |

## Findings

| ID | Severity | Finding | Fix |
|---|---|---|---|
| MUT-F1 | low | Entry 16 is labelled "provisionally equivalent" and is not. `resolve.rs` has eight equivalent entries and two that are not, instead of nine and one | Correct both documents, or add the test and drop the entry |
| MUT-F2 | low | Entries name no column, and the check cannot tell mutants with the same text apart. A new survivor that takes the place of an accepted one passes without a warning. Six entries have 41 unlisted siblings; no present case was found | Match by line and column, and record them |
| MUT-F3 | info | Entry 4 names no line; entry 14 fits two mutants | Name the place |

"Equivalent" is about these mutants only. The resolver behind entries 9 to 18 has serious findings of its own ([U10](U10-data-policy.md)).

## Not checked

The full `cargo mutants` run, 33 of the 41 siblings, and survivors in other crates. The verdicts for the resolver rest mainly on the written arguments, because the test samples were small.
