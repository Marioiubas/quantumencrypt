# Mutation testing of the data-policy engine

Status: **configured and run once, by the implementing agent, on 2026-12-21.** Nobody independent has reviewed this document, the configuration or the triage below. RELEASE_ACCEPTANCE_MATRIX item A-6.

Mutation testing makes many small, deliberate changes ("mutants") to the code. Each one, for example, replaces `<` with `<=`, makes a function return a default value, or deletes a `!`. The tests are then run against each mutant:

- a mutant the tests **catch** (some test fails) shows that the tests can see that change;
- a mutant they **miss** (every test still passes) is either a gap in the tests or an *equivalent* mutant that cannot change any observable behaviour.

What a run does not show:

- **It shows nothing about correctness.** A mutant the tests catch shows only that the tests notice that change, not that the code or the tests are right.
- **It is not a coverage guarantee.** It tests only the mutations cargo-mutants knows how to make (its operators), in the files in scope.
- **A mutant marked "equivalent" is a claim.** Each such entry says who made the claim.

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

**None recorded at this commit.** The first run started on 2026-12-21 at about 18:41 UTC, on `engine.rs` only. It runs with `--jobs 2` on the tree of `6951b85ea9da…`, whose `engine.rs` and `resolve.rs` match `c18b8e5…`.

- The unmutated tree passed: a 65 s build and a 36 s test run, so a mutant times out after 110 s.
- At 19:21 UTC, 45 of 339 mutants were done: 39 caught, 6 unviable (they do not compile), and none missed or timed out.

These are interim counts, not a result. The final counts, every survivor and its triage go here when the run ends. `resolve.rs` is not yet run.

## 4. Triage of survivors

Each missed or timed-out mutant is either:

1. **killed with a new test** (preferred), when it shows a behaviour the tests should constrain; or
2. **listed** in `docs/mutants/survivors.txt` with a reason, when it is equivalent (no input can tell it apart) or outside what the tests are meant to constrain. Examples: a diagnostic string, or a capacity hint.

An entry names who triaged it and whether anyone reviewed it, for example `(agent-triaged 2026-12-21, unreviewed)`. A reviewer who disagrees with an entry removes it, and the run then fails until a test kills the mutant.

The negative controls of FORMAL_VERIFICATION_PLAN 3.2 showed one equivalent mutant by hand: dropping `st.transforms.clear()` in `observe` mode. `evaluate` already gives no transforms unless the outcome is `allow-with-transform` or reroute, so the line is redundant.

## 5. Limitations

- **Two files only.** The parser (`data/format.rs`), `rules.rs`, `fixture.rs`, `replay.rs`, the CLI, discovery, the probe, the reports and the bench are not in scope. Neither are the G-CRYPTO paths: any mutation work on those is part of their review.
- **Tests in other crates are not run.** A mutant that only `aegisq-cli`'s tests would catch counts as missed.
- **Agent-written tests and agent triage.** The tests, the configuration and any triage are the implementing agent's. A high catch rate shows the tests are sensitive to these mutations, not that they were written independently.
- **The operators are cargo-mutants'.** Mutants it cannot express are not tried, for example a wrong constant in a table or a swapped pair of arguments of the same type.
