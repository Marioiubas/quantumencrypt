# Mutation testing of the data-policy engine

Status: **configured, and run on `engine.rs` by the implementing agent on 2026-12-21; `resolve.rs` in progress.** Nobody independent has reviewed this document, the configuration or the triage below. RELEASE_ACCEPTANCE_MATRIX item A-6.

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
| Tests run against each mutant | every test of `aegisq-policy`, including the bounded checks E-1 to E-10 at their default bound ([FORMAL_VERIFICATION_PLAN.md](FORMAL_VERIFICATION_PLAN.md)). The CLI tests in `aegisq-cli` are not run |
| Build profile | `[profile.mutants]` in `Cargo.toml`: the test profile with `opt-level = 1` and no debug info, to make each mutant's test run shorter |
| Timeout | 3 × the unmutated test time (cargo-mutants' `timeout_multiplier`) |
| Mutants | engine.rs 339, resolve.rs 516 (`cargo mutants --list`) |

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
- reports listed survivors that the tests now catch as stale.

Entries are matched by file and mutation, not by line, so an unrelated edit does not unlist one. One entry covers one survivor: two mutants of one function can share a description (`replace && with || in evaluate_at` occurs at two lines of `engine.rs`), and listing the description once does not cover a second survivor with it.

`--iterate` resumes an interrupted run in the same `--out` directory, or re-tests a run's survivors against new tests: cargo-mutants skips the mutants that directory's last run caught or found unviable. Each run rewrites `mutants.out`, so the results of a resumed run are the sum of its runs (section 3 gives them by run).

The run is not part of `scripts/verify.sh` or CI. One mutant takes about a minute on a 4-core machine (a build of `aegisq-policy` and its tests, then the tests), so the whole scope takes several hours.

## 3. Results

### engine.rs: done, 2026-12-21

| | Mutants |
|---|---|
| Caught | 310 |
| Unviable (do not compile) | 20 |
| Missed, listed in `survivors.txt` | 9 |
| Timed out | 0 |
| **Total** | **339** |

The run took three runs of `cargo xtask mutants` in one `--out` directory, with `--jobs 2` and then `--jobs 1`:

1. **Run 1**, from 18:41 UTC, on the tree of `6951b85…`, ended after 2 h 35 min when the disk filled. cargo-mutants copied the untracked `fuzz/target` directory (6.2 GB) into each build directory. By then: 186 caught, 13 unviable, 5 missed, 1 timed out. `.cargo/mutants.toml` now sets `gitignore = true`, so only what git tracks is copied (100–260 MB a copy).
2. **Run 2** (`--iterate`), from about 21:22 UTC, on `5b4ea37…`. That commit adds tests for two of run 1's survivors, `Stage::clear_effects` and `flow_covers_detected`. It re-tested the other 140 mutants: 110 caught, 7 unviable, 23 missed, none timed out. Run 1's timeout (`dest_in -> true`) was caught.
3. **Run 3** (`--iterate --jobs 1`), from 23:05 UTC, on the tree of `c6a32ce…`, re-tested the 23 survivors against new tests: 14 caught, 9 missed. `cargo xtask mutants --check` on its results exited 0 with the nine entries listed then.

The runs were paused (SIGSTOP) while `scripts/verify.sh` ran, from 19:37 to 19:50 and from 21:24 to 21:37 UTC. A pause can make a mutant time out falsely. No engine.rs mutant timed out in runs 2 and 3.

`engine.rs` and `resolve.rs` are the same in all three trees: only tests, xtask and documents changed.

The table gives run 3's results. One of its nine survivors, `stage` line 1142, has since been killed by a test (section 4), so `survivors.txt` lists eight. That was confirmed by hand, not yet by a run.

### resolve.rs: in progress

Started at 22:51 UTC on `5b4ea37…`, with `--jobs 2`: 516 mutants. Its first timeouts came while run 3 above competed for the CPU, with test runs of about 85 s against an 88 s timeout. Every timeout is re-tested before it counts.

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

Run 3 left nine survivors (agent-triaged 2026-12-21, unreviewed):

- **Eight are provisionally equivalent**, and listed in `survivors.txt` with their reasons. Five are guards made redundant by an invariant elsewhere: `declassifies_to` is set only below the class, and only for allow-with-transform or reroute (`declassified`, `combined_class`, and the three mutants of the effective-class guard in `evaluate_at`). The guard in `evaluate_at` is defence in depth, kept on purpose. The other three are a comparison that assigns an equal value (`evaluate`, `merge_equal`) and an alternative computed but never read (`stage`, line 1083).
- **One was not equivalent, and is now killed:** `stage`, line 1142. Between two flow waivers with the same grant, the mutant recorded the later one instead of the first. The owner decided on 2026-12-22 that the first applicable waiver in file order is recorded, in the engine and the reference model, and that file order determines attribution only, never authorisation (FORMAL_POLICY_SPEC S-8.7). This is the existing behaviour.

Two tests in `data_engine.rs` pin that decision. Negative controls, run by hand on 2026-12-22 in a throwaway worktree of `a629acb…` with the new tests:

| Change | `among_equal_flow_grants_the_first_applicable_waiver_in_the_file_is_recorded` | `property_the_order_of_waivers_never_changes_an_authorisation` |
|---|---|---|
| none | passes | passes |
| `engine.rs` 1142 `<` → `<=` (a tie records the last) | fails | passes: the authorisation is the same |
| `resolve.rs` 1336 `<` → `<=` (the same, in the reference model) | fails | passes: the authorisation is the same |
| `engine.rs` 1142: the last applicable grant wins, whatever it grants | fails | fails |
| `engine.rs` 1142: the first applicable grant wins, whatever it grants | fails | fails |

The negative controls of FORMAL_VERIFICATION_PLAN 3.2 showed one equivalent mutant by hand: dropping `st.transforms.clear()` in `observe` mode. `evaluate` already gives no transforms unless the outcome is `allow-with-transform` or reroute, so the line is redundant.

## 5. Limitations

- **Two files only.** The parser (`data/format.rs`), `rules.rs`, `fixture.rs`, `replay.rs`, the CLI, discovery, the probe, the reports and the bench are not in scope. Neither are the G-CRYPTO paths: any mutation work on those is part of their review.
- **Tests in other crates are not run.** A mutant that only `aegisq-cli`'s tests would catch counts as missed.
- **Agent-written tests and agent triage.** The tests, the configuration and any triage are the implementing agent's. A high catch rate shows the tests are sensitive to these mutations, not that they were written independently.
- **The operators are cargo-mutants'.** Mutants it cannot express are not tried, for example a wrong constant in a table or a swapped pair of arguments of the same type.
