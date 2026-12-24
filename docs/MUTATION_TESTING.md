# Mutation testing of the data-policy engine

Status: **configured, and run on `engine.rs` and `resolve.rs` by the implementing agent on 2026-12-21 and 2026-12-22.** Both files changed on 2026-12-24 (the review of 2026-12-23): only the changed functions of `engine.rs` were run again, and the full run has **not** been repeated on the new code (section 3). Nobody independent has reviewed this document, the configuration or the triage below. RELEASE_ACCEPTANCE_MATRIX item A-6.

Mutation testing makes many small, deliberate changes ("mutants") to the code. Each one, for example, replaces `<` with `<=`, makes a function return a default value, or deletes a `!`. The tests are then run against each mutant:

- a mutant the tests **catch** (some test fails) shows that the tests can see that change;
- a mutant they **miss** (every test still passes) is either a gap in the tests or an *equivalent* mutant that cannot change any observable behaviour.

What a run does not show:

- **It shows nothing about correctness.** A mutant the tests catch shows only that the tests notice that change, not that the code or the tests are right.
- **It is not a coverage guarantee.** It tests only the mutations cargo-mutants knows how to make (its operators), in the files in scope.
- **A mutant marked "equivalent" is a claim.** Each such entry says who made the claim, and every one is provisional until an independent reviewer confirms it (the owner's direction of 2026-12-22).

## 1. Configuration

| Item | Value |
|---|---|
| Tool | cargo-mutants 27.1.0 (`cargo install --locked cargo-mutants@27.1.0`) |
| Scope | `crates/aegisq-policy/src/data/engine.rs` (the decision engine) and `crates/aegisq-policy/src/data/resolve.rs` (the resolver), in `.cargo/mutants.toml` |
| Tests run against each mutant | every test of `aegisq-policy`, including the bounded checks E-1 to E-11 at their default bound ([FORMAL_VERIFICATION_PLAN.md](FORMAL_VERIFICATION_PLAN.md)). The CLI tests in `aegisq-cli` are not run |
| Build profile | `[profile.mutants]` in `Cargo.toml`: the test profile with `opt-level = 1` and no debug info, to make each mutant's test run shorter |
| Timeout | 3 × the unmutated test time (cargo-mutants' `timeout_multiplier`) |
| Mutants | engine.rs 337, resolve.rs 551 (`cargo mutants --list`, 2026-12-24; 339 and 540 at the runs of section 3) |

cargo-mutants works on a copy of the tree. No mutant is ever written into the repository, so the G-SEC-gated files `engine.rs` and `resolve.rs` are not changed.

## 2. Running it

```sh
cargo xtask mutants --jobs 2
```

```sh
cargo xtask mutants --jobs 2 --exclude crates/aegisq-policy/src/data/resolve.rs
```

```sh
cargo xtask mutants --check target/mutants
```

The first runs the whole scope. The second runs one file: cargo-mutants adds `--file` to the configured files rather than narrowing them, so a narrower run uses `--exclude`. `--shard K/N` splits a run across machines. The third gates the results of a run already made.

`cargo xtask mutants`:

- exits 2 if cargo-mutants is not installed: a missing tool fails, never skips;
- exits 1 if the unmutated tree fails its tests;
- exits 1 if any mutant that was missed or timed out is not listed, with a reason, in [docs/mutants/survivors.txt](mutants/survivors.txt);
- counts a mutant without a result as a survivor: one whose test run was killed by a signal, or that an interrupted run never reached. It exits 2 if the run's list of mutants is missing;
- reports listed survivors that the tests now catch as stale.

A mutant can also make the code use memory without end. Set a limit in the shell before a run (8 GB here), so that its tests fail instead of the system killing the run:

```sh
ulimit -v 8388608
```

Entries are matched by file, line, column and mutation. Two mutants of one function can share a description (`replace && with || in evaluate_at` occurred at two lines of `engine.rs`), and an entry's reason is about one of them. Until 2026-12-24 entries had no position, so a new survivor could take the place of an accepted one with the same description, and nothing said so (MUT-F2 of the review of 2026-12-23).

An edit above an entry therefore moves it, and the entry must be corrected. That does not need a run: `cargo xtask mutants` refuses to start, and the xtask unit test `the_survivors_list_parses_and_every_entry_stands_in_the_source` fails, when the operator, guard or match arm that an entry names is not at its position. (For a replaced function body only the position itself is checked.) When a survivor is unlisted but the same mutation is listed at another place, the message names that place. Before correcting a position, check that the reason still holds there.

`--iterate` resumes an interrupted run in the same `--out` directory, or re-tests a run's survivors against new tests: cargo-mutants skips the mutants that directory's last run caught or found unviable. Each run rewrites `mutants.out`, so the results of a resumed run are the sum of its runs (section 3 gives them by run).

The run is not part of `scripts/verify.sh` or CI. One mutant takes about a minute on a 4-core machine (a build of `aegisq-policy` and its tests, then the tests), so the whole scope takes several hours.

## 3. Results

### engine.rs: done, 2026-12-22

| | Mutants |
|---|---|
| Caught | 311 |
| Unviable (do not compile) | 20 |
| Missed, listed in `survivors.txt` | 8 |
| Timed out | 0 |
| **Total** | **339** |

The results come from four runs of `cargo xtask mutants` in one `--out` directory, with `--jobs 2` or `--jobs 1`:

1. **Run 1**, from 18:41 UTC, on the tree of `6951b85…`, ended after 2 h 35 min when the disk filled. cargo-mutants copied the untracked `fuzz/target` directory (6.2 GB) into each build directory. By then: 186 caught, 13 unviable, 5 missed, 1 timed out. `.cargo/mutants.toml` now sets `gitignore = true`, so only what git tracks is copied (100–260 MB a copy).
2. **Run 2** (`--iterate`), from about 21:22 UTC, on `5b4ea37…`. That commit adds tests for two of run 1's survivors, `Stage::clear_effects` and `flow_covers_detected`. It re-tested the other 140 mutants: 110 caught, 7 unviable, 23 missed, none timed out. Run 1's timeout (`dest_in -> true`) was caught.
3. **Run 3** (`--iterate --jobs 1`), from 23:05 UTC, on the tree of `c6a32ce…`, re-tested the 23 survivors against new tests: 14 caught, 9 missed. `cargo xtask mutants --check` on its results exited 0 with the nine entries listed then.
4. **Run 4** (`--iterate --jobs 2`), from 06:03 to 06:09 UTC on 2026-12-22, on `1d8019b…`, re-tested the nine survivors: 1 caught (`stage` line 1142, the waiver tie-break of section 4), 8 missed. `cargo xtask mutants` exited 0 with the eight entries now listed.

The runs were paused (SIGSTOP) while `scripts/verify.sh` ran, from 19:37 to 19:50 and from 21:24 to 21:37 UTC. A pause can make a mutant time out falsely. No engine.rs mutant timed out in runs 2 to 4.

`engine.rs` and `resolve.rs` are the same in all four trees: only tests, xtask and documents changed.

### resolve.rs before the FP-7 fix: done, 2026-12-22

| | Mutants |
|---|---|
| Caught | 478 |
| Unviable (do not compile) | 26 |
| Missed, listed in `survivors.txt` | 12 |
| Timed out, or without a result | 0 |
| **Total** | **516** |

The results come from four runs with `--jobs 2` in one `--out` directory. `resolve.rs` is the same in all four trees.

1. **Run 1**, from 22:51 UTC on 2026-12-21, on `5b4ea37…`, ended when the container restarted, at about 03:22. By then: 286 caught, 18 unviable, 33 missed, 9 timed out, 170 not finished.
2. **Run 2** (`--iterate`), from 03:23 to 05:34 UTC, on `7a9f957…`, re-tested the other 212: 151 caught, 8 unviable, 50 missed, 2 timed out, and 1 without a result (below).
3. **Run 3** (`--iterate`), from 05:35 to 06:02 UTC, on `1d8019b…`, re-tested those 53 against new tests: 40 caught, 13 missed, none timed out.
4. **Run 4** (`--iterate`), ending at 06:20 UTC, on `0158c51…`, re-tested the 13: 1 caught, 12 missed. `cargo xtask mutants --check` on its results exits 0.

Runs 1 and 2 were paused while `scripts/verify.sh` ran (23:18 to 23:32, 01:35 to 01:48, 03:28 to 03:42 and 03:46 to 04:01 UTC), and run 1 competed with the `engine.rs` run for the CPU. Both can make a mutant time out falsely. Runs 3 and 4 were neither paused nor sharing the machine with another run, and nothing timed out in them.

**The mutant without a result.** `delete !` in `Checker::coverings` (line 1646) makes the search grow without end. In run 2 the system killed its test run at 13.9 GB of memory. cargo-mutants records that as a failure in none of its lists, and `cargo xtask mutants` said nothing about it. The gate now compares the lists with the run's own list of mutants, and counts one without a result as a survivor. The `engine.rs` totals add up to all 339 mutants, so none was lost there. From run 3 on, the runs have a memory limit (section 2). The mutant's tests then fail with an allocation error, and it counts as caught.

### resolve.rs after the FP-7 fix: done, 2026-12-22

The table above is for `resolve.rs` before the FP-7 fix (FORMAL_POLICY_SPEC section 15), which changed the file. It now has 540 mutants, and all of them were run on the new code:

| | Mutants |
|---|---|
| Caught | 502 |
| Unviable (do not compile) | 28 |
| Missed, listed in `survivors.txt` | 10 |
| Timed out, or without a result | 0 |
| **Total** | **540** |

The results come from three runs with `--jobs 2` in one `--out` directory. `resolve.rs` is the same in all three trees.

1. **Run 1**, from 10:23 to 15:45 UTC, on `5840d72…`: 491 caught, 28 unviable, 11 missed, 10 timed out. It was paused while `scripts/verify.sh` ran (10:59 to 11:25, 11:46 to 12:06, 12:19 to 12:39, 12:47 to 13:07 and 13:15 to 13:35 UTC).
2. **Run 2** (`--iterate`), from 15:46 to 15:59 UTC, on `02c66d9…`, neither paused nor sharing the machine with another run, re-tested those 21: all ten timeouts were caught, so they came from the pauses. The same 11 were missed.
3. **Run 3** (`--iterate`), from 16:01 to 16:08 UTC, on `02c66d9…` with the new test below, re-tested the 11: 1 caught, 10 missed. `cargo xtask mutants` exits 0 with the ten entries now listed.

In the logs of runs 1 and 2, 500 of the 501 caught mutants failed a named test. The other is the mutant without end described above (`delete !` in `Checker::coverings`, now line 1680), which ran into the memory limit.

**One new survivor, killed with a test.** `>` → `==` in `Checker::step` (line 1469) stops the check only when the count of steps is exactly 100,000,000. The count goes up by more than one at a time, so it usually passes over that number, and a pair that is too large would be resolved instead of refused. The test for the limit, `policies_too_large_to_check_are_not_resolved`, did not notice: with its 1,200 flows, the count since the fix happened to reach exactly 100,000,000 (since the changes of 2026-12-24 both of its sizes pass over it). It now also checks 1,199 flows, where the count passes over the limit. That case fails on the mutant (105,653,140 steps, and the pair is resolved) and passes on the code as it is.

**Two entries removed.** `delete !` in `Checker::cell` (line 1580) and `<` → `<=` in `class_keys` are now caught, by the tests that count steps, which came with the FP-7 fix. Those tests see the extra or missing work, not a different decision.

Before this full run, only the 55 mutants on the lines the fix changed had been run again (`cargo mutants --in-diff`), in three passes on `9757b85…`, `b46258a…` and `dba4b4e…`. In the first pass, fourteen of the 17 missed changed what a step counts, and one merged transform flows that transform different categories, which can hide a loosening. New tests killed them.

Line numbers in the `resolve.rs` table of section 4 are those before the fix; `survivors.txt` has the current ones.

### engine.rs after the review of 2026-12-23: the changed functions only, 2026-12-24

The fixes for the review rewrote much of the decision (every class, both layers, reroute targets judged as direct requests). The 162 mutants in the functions they changed (of 337 in the file) were run with `cargo mutants` directly, on `engine.rs` as of `197d638`, with the tests of `2261bc8`:

| | Mutants |
|---|---|
| Caught | 123 |
| Unviable (do not compile) | 16 |
| Missed | 0 |
| Selected, but not run to a result | 23 |
| Timed out | 0 |
| **Selected** | **162** |

1. **Run 1** (`mutants` profile), the unit tests, `data_floor.rs` with 60 generated pairs, `data_engine.rs` and `data_per_part.rs`: 16 caught, 2 unviable. It was stopped because the machine was shared and each mutant took minutes.
2. **Run 2** (`--iterate`, `dev` profile), `data_floor.rs` alone, on what was left. Its misses were no result yet: that file does not check the order of rules, the coverage record or the transform-failure rule, which `data_engine.rs` does.
3. **Run 3** (`--iterate`, `dev` profile), the unit tests, `data_engine.rs` and `data_per_part.rs`, on what run 2 missed or did not reach.

The bounded checks, `data_resolve.rs` and the other test files were left out for time, so a mutant missed here may be caught by the full test set.

**Not measured:** the other 175 mutants of `engine.rs`, and all 551 of `resolve.rs`, have not been run since the change. The tables above are for earlier code and do not carry over. A full run is needed before this document may claim a result for the current code.

## 4. Triage of survivors

Each missed or timed-out mutant is either:

1. **killed with a new test** (preferred), when it shows a behaviour the tests should constrain; or
2. **listed** in `docs/mutants/survivors.txt` with a reason, when it is equivalent (no input can tell it apart) or outside what the tests are meant to constrain. Examples: a diagnostic string, or a capacity hint.

An entry names who triaged it and whether anyone reviewed it, for example `(agent-triaged 2026-12-21, unreviewed)`. A reviewer who disagrees with an entry removes it, and the run then fails until a test kills the mutant.

### engine.rs survivors

Sixteen survivors were killed with tests, all in `crates/aegisq-policy/tests/`. Each test was confirmed to fail on its mutant: by hand for the first two, by run 3 for the rest.

| Mutant (line) | What it let through | Test |
|---|---|---|
| `Stage::clear_effects` → `()` (868) | a kill-switch deny in `transform` mode became the transform alternative | `data_engine.rs` `a_built_in_deny_drops_a_transform_mode_alternative` |
| `flow_covers_detected` → `true` (720) | a flow keyed by one detection covered another | `data_per_part.rs` `a_flow_keyed_by_one_detection_does_not_cover_another` |
| `&&` → `\|\|` in the limit-waiver match (1184) | any limit waiver waived every limit, in or out of its scope | `a_limit_waiver_waives_only_its_own_limit_in_its_own_scope` |
| `==` → `!=` (1209) | a reroute limit lost its target | `a_reroute_limit_reroutes_to_its_own_target` |
| `==` → `!=` in `mode_in_force` (1321, 1322, 1323) | an env, class or destination mode scope applied everywhere except where it names | `a_mode_scope_applies_only_to_the_env_class_and_destination_it_names` |
| `<` → `<=` in `mode_in_force` (1337) | a mode waiver granting the mode in force was reported as exercised | `a_mode_waiver_that_does_not_lower_the_mode_is_not_exercised` |
| `!=` → `==` in `merge_equal` (1428) | a cross-class reroute conflict dropped the higher class's rules | `two_classes_rerouted_to_different_targets_deny_and_keep_both_rules` |
| `>` → `==`, `<` in `merge_equal` (1434) | the merged effective class was the wrong one of the two | `two_classes_transformed_keep_the_higher_class_left` |
| `&&` → `\|\|` (1487) | a kill-switch fallback rerouted a request the flows had denied | `a_kill_switch_fallback_never_reroutes_a_denied_request_and_keeps_its_rules` |
| `!=` → `==` (1499) | the fallback reroute kept only the kill-switch rule | the same test |
| `&&` → `\|\|` in the reroute protections (1114); `take_target` match arms deleted (1260, 1261) | a reroute (I-24) declassified wrongly | `a_reroute_declassifies_only_as_far_as_both_sides_take_it` |

The two most serious are 1184 and 1487: each turned a deny into something less restrictive. No existing test, the bounded checks E-1 to E-10 included, noticed them. The bounded checks do not generate limit waivers that name another limit, or kill-switch fallbacks for denied requests.

(This table and the list below are about the code before 2026-12-24. Its eight entries are no longer in `survivors.txt`, because the code they were about is gone.)

Run 3 left nine survivors (agent-triaged 2026-12-21, unreviewed):

- **Eight are provisionally equivalent**, and listed in `survivors.txt` with their reasons. Five are guards made redundant by an invariant elsewhere: `declassifies_to` is set only below the class, and only for allow-with-transform or reroute (`declassified`, `combined_class`, and the three mutants of the effective-class guard in `evaluate_at`). The guard in `evaluate_at` is defence in depth, kept on purpose. The other three are a comparison that assigns an equal value (`evaluate`, `merge_equal`) and an alternative computed but never read (`stage`, line 1083).
- **One was not equivalent, and is now killed:** `stage`, line 1142. Between two flow waivers with the same grant, the mutant recorded the later one instead of the first. The owner decided on 2026-12-22 that the first applicable waiver in file order is recorded, in the engine and the reference model, and that file order determines attribution only, never authorisation (FORMAL_POLICY_SPEC S-8.7). This is the existing behaviour. Run 4 confirmed that the tests catch the mutant.

Two tests in `data_engine.rs` pin that decision. Negative controls, run by hand on 2026-12-22 in a throwaway worktree of `a629acb…` with the new tests:

| Change | `among_equal_flow_grants_the_first_applicable_waiver_in_the_file_is_recorded` | `property_the_order_of_waivers_never_changes_an_authorisation` |
|---|---|---|
| none | passes | passes |
| `engine.rs` 1142 `<` → `<=` (a tie records the last) | fails | passes: the authorisation is the same |
| `resolve.rs` 1336 `<` → `<=` (the same, in the reference model) | fails | passes: the authorisation is the same |
| `engine.rs` 1142: the last applicable grant wins, whatever it grants | fails | fails |
| `engine.rs` 1142: the first applicable grant wins, whatever it grants | fails | fails |

The negative controls of FORMAL_VERIFICATION_PLAN 3.2 showed one equivalent mutant by hand: dropping `st.transforms.clear()` in `observe` mode. `evaluate` already gives no transforms unless the outcome is `allow-with-transform` or reroute, so the line is redundant.

### resolve.rs survivors

New tests in `crates/aegisq-policy/tests/data_resolve.rs` killed every survivor that is not listed (and one test in `data_engine.rs` the tie-break, line 1336). The runs confirmed each kill. By what the mutants let through:

| Mutants (line) | What the tests did not constrain | Test |
|---|---|---|
| `witness_sets` guard (1760); `pick` (1778); the unnamed detection (1558); `seen` (1596); `a_certs` (1616) | **the no-loosening check missed a real loosening**, when it needed several facts at once or a detection no flow names | `a_binding_that_only_adds_a_category_is_checked`, `a_class_change_*`, `a_project_reroute_that_names_all_three_dimensions_may_not_replace_a_deny` |
| the unchanged-binding and unchanged-detector tests (2007, 2034) | **a changed binding or detector was not checked at all** | the first two of those, and `a_detector_or_label_the_project_changes_in_one_part_is_checked` |
| `list_held` → `true` (1981); `cats_held` (1969, 1970, 1973) | **a project flow brought data into an org waiver's reach**; some also refused harmless flows | `a_project_flow_enters_a_waiver_only_by_categories_and_operations_the_grant_reaches` |
| `Checker::step` (1452, 1453) | **the limit on the check did nothing**: no test reached it | `policies_too_large_to_check_are_not_resolved` |
| `cats_meet` (1957, 1960); the operations (1919, 1922); `class_keys` (1801, 1805); the lapse window (1505) | harmless projects were refused | the waiver test above, `a_mode_scope_a_class_change_leaves_matters_only_if_nothing_as_broad_keeps_its_mode`, `an_unchanged_review_date_is_not_checked_as_if_it_lapsed_early` |
| the closed list (310, 325, 450, 482, 524 to 526, 532, 603, 672 to 675) | restated org values, limits and unrelated bindings were refused, or a changed limit accepted | `restating_an_org_value_is_not_a_loosening`, `a_limit_with_an_org_id_keeps_each_part_of_its_match`, `a_reroute_limit_keeps_its_org_target`, `bindings_of_different_kinds_of_source_never_overlap` |
| the merge (740, 774, 778, 810, 851, 868) | the effective policy's content or text | `hiding_*`, `a_project_category_is_added_after_the_orgs_once`, `a_projects_destination_replaces_the_orgs_entry_as_written` |
| the reference model (1284, 1325, 1723); an org without flows (1683 `-`) | the model the engine is compared with | `reference_*`, `an_org_without_flows_resolves_and_denies` |
| labels in messages (297, 310, 1411, 1412, 1420) | what a refusal says | `a_lowered_default_mode_and_a_loosened_fallback_name_the_org_value`, `a_flow_loosens_refusal_names_the_fact_and_both_outcomes` |

`resolve.rs` itself does none of these things: each row describes a broken copy that every earlier test passed.

Run 4 left twelve survivors (agent-triaged 2026-12-22, unreviewed), with their reasons in `survivors.txt`:

- **Ten are provisionally equivalent.**
- **Two are not equivalent, and accepted:** they change by a little when the check gives up on a pair that is too large (`>` → `>=` in `step`; one step fewer for each decision). It still refuses such a pair.

The FP-7 fix removed the line of the second accepted one, and added one provisionally equivalent survivor (`<=` → `>` in `distinct_lists`). The full run after the fix removed two more (section 3), which left ten entries for `resolve.rs`. This section then counted nine of them as provisionally equivalent and one as accepted. That was wrong (MUT-F1 of the review of 2026-12-23): `>` → `>=` in `changes` was not equivalent either, as its own reason said. It takes an unchanged `default_class` for a raised one and searches every class again, which can push a large policy over the step limit and so refuse it.

Both now have a test in `resolve.rs`, and their entries are gone:

| Mutant | Test |
|---|---|
| `>` → `>=` in `Checker::step` | `the_step_limit_is_the_last_number_allowed` |
| `>` → `>=` in `changes` | `a_default_class_the_project_only_restates_is_no_change` |

That left eight entries for `resolve.rs`, all called provisionally equivalent. **Two of the eight were not equivalent either** (MUTb-1 and MUTb-2 of the review of 2026-12-24), and are gone:

| Mutant (line in the tree of `36c771a`) | What was wrong with the reason | Test |
|---|---|---|
| `&&` → `\|\|` in `reference` (1304) | It spoke of an earlier branch that takes two reroutes to one target, which is no longer there. The mutant denies two classes that reroute to the same target, so it is stricter than the code and hides no loosening | `bounded_reference_model_and_obligations`, `the_resolvers_reference_model_and_the_engine_agree_on_generated_facts_waivers_included`, `the_resolvers_reference_model_decides_per_part_as_the_engine_does` |
| `Side::own_met` → `true` (1074) | It named one caller. The second, `carried`, asks for the transforms that go with a reroute, also at a class whose deny a waiver lifted: there a flow whose own `require` is unmet carries nothing, and the mutant lets it carry its transform | `mutb_2_a_flow_whose_require_is_unmet_carries_nothing_to_a_reroute` in `data_lowering.rs`, which fails on the mutant (checked by hand) |

Six entries are left for `resolve.rs`, all provisionally equivalent. Their lines in `survivors.txt` are those since the fixes of 2026-12-24 for that review. These fixes rewrote large parts of `engine.rs` and `resolve.rs`, and neither file has been run in full since: new survivors are likely, and the list says nothing about them.

**Two claims of equivalence were wrong.** The implementing agent had first judged the `witness_sets` guard (1760) and the merge of keyed entries (810) equivalent by reasoning. A test written for another mutant killed the first, which loosens the check. Checking the second against the code showed that it can change the effective policy's text. The other claims were then checked against the code again, by the same agent. This is why the list is provisional: an independent reviewer should try to break each entry.

## 5. Limitations

- **Two files only.** The parser (`data/format.rs`), `rules.rs`, `fixture.rs`, `replay.rs`, the CLI, discovery, the probe, the reports and the bench are not in scope. Neither are the G-CRYPTO paths: any mutation work on those is part of their review.
- **Tests in other crates are not run.** A mutant that only `aegisq-cli`'s tests would catch counts as missed.
- **Agent-written tests and agent triage.** The tests, the configuration and any triage are the implementing agent's. A high catch rate shows the tests are sensitive to these mutations, not that they were written independently.
- **The operators are cargo-mutants'.** Mutants it cannot express are not tried, for example a wrong constant in a table or a swapped pair of arguments of the same type.
