# CI and fuzzing recovery report

Status: **written 2026-12-21 by an agent, unreviewed.** Directive deliverable 7. It records the state of CI and fuzzing on that date, why each is failing, what was fixed here, and what only the owner can do. It approves nothing and changes no gate. Fuzzing finds bugs; it does not show their absence, and no number below is evidence that a parser is safe.

Revision examined: `dev/2.x` at `ceee8b1f193835d8d2d1e776d67901e8f776efc4bb34b978672db81cc6c41fbd`. Workflow history: the 342 most recent workflow runs of Marioiubas/quantumencrypt, read through the GitHub REST API on 2026-12-21 at about 15:10 UTC (`gh api repos/Marioiubas/quantumencrypt/actions/runs?per_page=100&page=N`, the jobs of selected runs, their check-run annotations and two job logs).

## 1. Summary

| Workflow | Runs on | Last success | State on 2026-12-21 |
|---|---|---|---|
| CI on `dev/2.x` | the self-hosted runner (`vars.AEGISQ_RUNNER`) | 2026-12-14 16:27 UTC, at `2bddd9f` | **No result for 70 commits.** Since 2026-12-14 18:45 UTC no job has started: 45 runs were cancelled while queued (each by the next push), and the run for `ceee8b1` is queued. |
| CI on `release/1.0` | GitHub-hosted (the release branch's own `ci.yml`) | none recorded in the window | Its one run (2026-12-08 16:31 UTC) failed: jobs not started, billing. |
| Fuzz (scheduled) | GitHub-hosted | 2026-12-08 02:00 UTC (a push run) | 13 scheduled runs, 2026-12-09 to 2026-12-21, all failed without starting: billing. |
| Perf (scheduled) | GitHub-hosted | none recorded | 13 scheduled runs, all failed without starting: billing. |
| Release | GitHub-hosted | never run | Not run, and not authorized: no tags, no release (standing rule). |

**Net effect:**
- No CI result exists for any `dev/2.x` commit after `2bddd9f`.
- No fuzzing hours and no performance result have been recorded by CI since 2026-12-08.
- Every check of `dev/2.x` since then is local: `scripts/verify.sh`, which has passed before every push from this session.

A local verify run is evidence from one Linux machine. It is not CI: CI is independent of the session, runs on other platforms and keeps its results.

### Update, 2026-12-22

Read again through the REST API at about 20:00 UTC. **CI is not restored, and nothing in the repository can restore it.**

| Workflow | State on 2026-12-22 |
|---|---|
| CI on `dev/2.x` | Still no job has started. The run for each push is queued for the self-hosted runner, and cancelled by the next push |
| Fuzz and Perf (scheduled) | Both failed again without starting, on `ubuntu-latest`, from the default branch (CI-1, CI-5) |

In its place, `scripts/verify.sh --full` was run at `f8f01a7eace4c9676a6e98ed92f996b123c6c8d8fbe4effc488f8a24b1017f78`: "all gates passed", exit 0. `--full` runs the same gates as the jobs of `ci.yml`, on one Linux machine, by the agent:

| CI job | Local result at `f8f01a7` |
|---|---|
| Format, vet and clippy | Passed |
| Tests (with Go interop required) | Passed |
| Pure-Rust build (no C dependencies) | Passed, with and without `experimental-signing` |
| Minimum supported Rust version (1.90) | Passed |
| Experimental features (all at once) | Passed, with and without default features |
| Advisories, licences, bans and sources | Passed |
| CBOM and native JSON validation, policy packs, performance smoke | Passed |
| Known-answer tests on the full ACVP vector sets | 1,636 passed, 0 failed, 2,570 skipped because a provider's API cannot run them |
| OpenSSL 3.5 interoperability and KAT harness | Passed. 1,512 of 2,103 cases, the rest skipped as pre-hash |
| Labelled corpus | No regression from either baseline |

Over all feature sets, 5,716 test executions passed, none failed and none was ignored; most tests run in several feature sets. This is not CI: it is not independent of the agent, and it covers no platform but Linux.

### Update, 2026-12-22, evening: the repository is public and every workflow runs on hosted runners

The owner made the repository public, so GitHub-hosted runners cost nothing. A self-hosted runner would now run the code of anyone who opens a pull request. Commit `a82e419` therefore puts every job on GitHub-hosted runners, and a test refuses any other runner. The repository variable `AEGISQ_RUNNER` is no longer read.

| Cause | State now |
|---|---|
| CI-1 (billing) | Should no longer apply to a public repository. Confirmed: hosted jobs start. **CI passed at `a82e419`, all 10 jobs** ([run 51185792114](https://github.com/Marioiubas/quantumencrypt/actions/runs/51185792114), 2026-12-22 22:24 to 22:39 UTC). It is the first green CI result on `dev/2.x` since 2026-12-14, and the first on hosted Linux runners. The scheduled Fuzz and Perf runs have not been seen since |
| CI-2, CI-3 (the runner is offline, its disk full) | No longer matter. The owner should remove the runner and the variable from the repository's settings |
| CI-5, CI-6 (default branch, `dev/**` smoke run) | Unchanged, owner decisions |
| CI-8 (perf machine) | Settled: Perf runs on `ubuntu-latest`, the machine its bound is stated for |

**What counts as fuzzing time changed too.** The owner's decisions of that day are in [fuzz/QUALIFICATION.md](../fuzz/QUALIFICATION.md): CPU-hours measured outside the fuzzer, on workers the owner lists, count; ComputeMesh hours do not. None of the 8.50 hours recorded before that day qualifies, because their CPU time was not measured. The hosted fuzz workflow now measures it, and a run may fuzz each target for up to five hours.

A first hosted fuzz run at `4615fb2` ([run 51193693663](https://github.com/Marioiubas/quantumencrypt/actions/runs/51193693663), 60 s a target) ran 36 of 37 targets without a crash and recorded 0.61 measured CPU-hours. The job of `ast_ts` failed before it started fuzzing: "Error in the HTTP2 framing layer" while fetching the repository. The checkout step of every workflow now tries four times.

## 2. Root causes

| ID | Cause | Evidence | Effect | Who can fix it |
|---|---|---|---|---|
| CI-1 | **GitHub-hosted jobs are refused for billing.** Every job annotation reads "The job was not started because recent account payments have failed or your spending limit needs to be increased". | Annotations of the jobs of runs 48107015109 (release/1.0, 2026-12-08), 48337266655, 49354564483 and 50772265756 (Fuzz, schedule) and 50611697421 (Perf). The first failing run is 47967414277 (2026-12-08 02:01 UTC): its fuzz jobs ran and its ledger job did not. | Fuzz, Perf, `release/1.0` CI, dependabot branches and any release are blocked. | Owner: the account's billing or spending limit. |
| CI-2 | **The self-hosted runner has been offline since 2026-12-14.** The last job it ran (runner `192`) finished at 18:44:58 UTC that day. | The jobs of run 49360189142 (the last that ran), and of cancelled runs 50585878923 and 50764839272 (every job cancelled with no runner); run 50830213475 is queued. | No CI result for 70 commits on `dev/2.x`. | Owner: start the runner (its machine and service). |
| CI-3 | **The runner's disk was full.** The last run's "Experimental features" job failed at link time with `ld: write() failed, errno=28 (No space left on device)`. | Log of the job "Experimental features (all at once)" of run 49360189142. | One more failure on that run; it will recur when the runner is back unless space is freed. Its checkout step runs `git clean -ffdx`, but other build directories on the runner are not cleaned. | Owner: free space on the runner; a periodic clean of its work directories. |
| CI-4 | **A race in a probe test.** `a_closed_port_is_unknown_not_a_panic` bound a port, dropped the listener and connected to it. A test running in parallel could bind the same port in between. On the runner the probe connected and got `could not send the ClientHello: Broken pipe`, not "could not connect". | Log of the job "Tests (with Go interop required)" of run 49360189142, `crates/aegisq-probe/tests/legacy_tls.rs:373`. | A spurious CI failure. | **Fixed here:** the test connects to port 0, which accepts no connection. The assertion is unchanged. Checked on Linux only; not on the runner, which is offline. |
| CI-5 | **Scheduled runs use the default branch's workflows, which are out of date.** GitHub runs a scheduled workflow from the default branch, `claude/serene-gauss-gga9t0` (at `bb412bc`, 2026-12-08). There, `fuzz.yml` and `perf.yml` still name `ubuntu-latest` and run daily. The move to the self-hosted runner (2026-12-18) is on `dev/2.x` only. | `git show origin/claude/serene-gauss-gga9t0:.github/workflows/fuzz.yml` and `perf.yml`. | Even with a runner online, scheduled Fuzz and Perf go to GitHub-hosted runners and hit CI-1. | Owner: which branch is the default, and whether the workflow files are brought to it (roadmap P0.5, branch reconciliation). Not done here: it changes a branch this session may not push to. |
| CI-6 | **`dev/2.x` gets no fuzz smoke run.** `fuzz.yml`'s push trigger names `main` and `release/**` only. | `.github/workflows/fuzz.yml`, `on.push.branches`. | Parsers changed on `dev/2.x` are fuzzed only by local runs. The committed corpora are replayed in every `cargo test` (`crates/aegisq-cli/tests/fuzz_corpus.rs`), which finds regressions of known crashes, not new ones. | Proposed, not changed here: add `dev/**` to the push trigger once CI-1 or CI-2 is resolved. Until then it would only add queued or refused runs. |
| CI-7 | **The fuzz README disagrees with the workflow.** `fuzz/README.md` says every target runs "for 30 minutes each night". The workflow runs 10 minutes a target, weekly. | `fuzz/README.md` line 10; `fuzz.yml` `on.schedule`. | A reader overestimates the scheduled fuzzing. | **Fixed here.** |
| CI-8 | **The performance bound names its machine.** `perf.yml` and docs/PERFORMANCE.md state the 1M-line bound for `ubuntu-latest`. On the self-hosted runner (macOS) the job would measure another machine. | `perf.yml` header. | A pass or fail there is not comparable with the documented bound. | Proposed: record the machine in the result (the job already records it) and state a bound per machine, or keep Perf on one named machine. The owner chooses. |
| CI-9 | **`fuzz/Cargo.lock` was stale.** cargo-fuzz has no `--locked`, so a fuzz build silently rewrites the lockfile. The committed one (last changed 2026-12-08, `fa7036b`) lacked crates added since, such as cap-std from AQ-08. The rewritten one resolved four shared crates to versions the workspace does not ship: `ecdsa` 0.17.0 (workspace 0.17.1) and `serde`, `serde_core`, `serde_derive` 1.0.229 (workspace 1.0.230). | The smoke run's build changed `fuzz/Cargo.lock` (147 lines added, 29 removed). `fuzz.yml` has a step, "fuzz/Cargo.lock is current", that would have failed, but it has not run since CI-1. Local verify had no such check. | The next CI fuzz run would fail at that step. Until then, fuzz binaries were built from dependency versions that do not ship. That breaks the "exact pinned binaries" condition for any campaign. | **Fixed here:** the lockfile is regenerated and the four crates set to the workspace's versions. Verify now fails when `fuzz/Cargo.lock` is not current or holds another version of a crate the workspace also uses (section 4). |

## 3. Fuzzing evidence

**Requirement, unchanged:** at least 24 CPU-hours per target, with no open crash. Each crash must be fixed with a committed regression input (docs/PLAN_1.0.md, 09-02). There are 37 targets, so 888 CPU-hours in all.

**Recorded hours, before this report** (`fuzz/STATUS.md`, six local ledgers of 2026-12-08):
- 3.26 CPU-hours in all, and 0 of 37 targets at 24 hours.
- 3 crashed runs (`jar`, `kms_json`, `oci`, at `55582dc`). Each was fixed with a regression input in `ef476fa`.

CI has recorded no hours: no ledger artefact has been downloaded into `fuzz/ledgers/`, and since CI-1 no workflow has produced one.

**This report's run.** A local smoke run of every target at `ceee8b1`, through the documented tool:

```bash
cargo xtask fuzz-ledger run --seconds 120 --jobs 4 --out <scratch>
```

Its result is in section 3.1. Its ledger is added to `fuzz/ledgers/`, and `fuzz/STATUS.md` is regenerated from all the ledgers with `cargo xtask fuzz-ledger status --write fuzz/STATUS.md fuzz/ledgers/*.json`.

### 3.1 Result of the smoke run

**Every one of the 37 targets ran 120 seconds (121 s by the clock) at `ceee8b1` and exited with status 0. No crash, leak or timeout artefact was written.** It took two runs, because the disk allowance ran out during the first:

- **First run** (ledger `local-20261221T154332Z`, 1.076 CPU-hours): 32 targets ran to the end with exit status 0.
  - `server_hello`, `smtp_reply` and `snapshot_json` were stopped part-way, and their records are empty.
  - `socks_reply` recorded 1 second with exit status 1. Its log shows the cause: the linker failed (`linking with cc failed`) while building the target, because the disk was full. No input was fuzzed.
  - `suppress_apply` did not start: the tool stopped with `No space left on device (os error 28)` creating its artefact directory.
  - The ledger keeps only the 32 complete records. The other five are left out, not counted as passes or as crashes. The tool aborted before it wrote a ledger, so it was written with `cargo xtask fuzz-ledger sum` over a copy of the run directory that holds only those 32 records.
- **Second run** (ledger `local-20261221T155144Z`, 0.168 CPU-hours), after space was freed: the five other targets, each 121 s, exit status 0.

  ```bash
  cargo xtask fuzz-ledger run --seconds 120 --jobs 4 --out <scratch> --target server_hello --target smtp_reply --target snapshot_json --target socks_reply --target suppress_apply
  ```

**After this report** (`fuzz/STATUS.md`, 8 ledgers):
- 4.50 CPU-hours in all (1.24 added), and 0 of 37 targets at 24 hours. Each target now has about 0.13 to 0.18 hours, except `ai_endpoint_url`, `dotenv` and `mcp_config` at 0.05.
- About 884 CPU-hours remain before every target reaches 24.
- The 3 crashed runs of 2026-12-08 are still listed. Each was fixed with a regression input, and none recurred.

**Caveat on these hours.** Both runs built against the lockfile the build rewrote (CI-9). It resolved `ecdsa` 0.17.0 and `serde` 1.0.229, not the 0.17.1 and 1.0.230 committed here. The ledgers name commit `ceee8b1`, but the binaries differ from that commit's workspace in those four crate versions. The hours are recorded as they ran. A campaign that counts toward the 24-hour requirement should be built from the corrected lockfile.

### 3.1.1 Result on 2026-12-22

The eight targets of highest priority ([fuzz/COMPUTEMESH_CAMPAIGN.md](../fuzz/COMPUTEMESH_CAMPAIGN.md) section 2.2) ran for 1,800 s each, four at a time, with the packed binaries of `f8f01a7`: `material_ssh_keys`, `config_ssh`, `material_pem`, `material_der`, `jar`, `data_policy`, `acvp_json` and `external_reply`. No crash. The total is now 8.50 of 888 CPU-hours, and 0 of 37 targets have reached 24. On the machine used here, with 4 cores, the rest would take more than nine days without a pause, and the machine does not last that long.

### 3.2 What it would take to reach 24 CPU-hours per target

888 CPU-hours is about 37 days of one core. The roadmap's planning estimate is about 69 hours elapsed on two 8-core workers at 80% use. No such campaign is scheduled. Options, none started:

1. **GitHub-hosted runners, by dispatch** (since 2026-12-22). `fuzz.yml` with `seconds: 17300` gives about 4.8 hours per target per run, so five runs reach 24 hours each. The ledger artefacts and GitHub's job records must be committed, and the owner must list `github-hosted` in `fuzz/WORKERS.toml` ([fuzz/QUALIFICATION.md](../fuzz/QUALIFICATION.md)).
2. **Local runs** with `cargo xtask fuzz-ledger run --seconds N --jobs N`, on any machine the owner trusts, with the ledgers committed.
3. **ComputeMesh, as an isolated research campaign,** as the directive puts it: exact pinned binaries, synthetic inputs, no production credentials, and no dependency on an unaccepted ComputeMesh release. A proposed shape:
   - **Pinned inputs.** Build each target once, on a trusted machine, at one commit. Record the SHA-256 of every fuzz binary and of every seed corpus. Workers receive only those binaries and the committed synthetic corpora. They get no repository credentials, no tokens and no secrets: a fuzz job needs none (NOETFORM_INTEGRATION_SPEC I-5, N-8).
   - **Crashes are self-verifying.** A crash input is reproduced on a trusted machine against the same pinned binary before it counts. A crash that does not reproduce is recorded and investigated, not discarded.
   - **Hours are not.** A worker's tags and its reported run time are its own claims (ComputeMesh gap C-5). Hours from ComputeMesh therefore need their own ledger event (for example `computemesh`). They do not count toward the 24-hour requirement (the owner's decision of 2026-12-22).

     A way to make them checkable: each worker returns its grown corpus and libFuzzer's final statistics (`-print_final_stats=1`). A trusted machine then replays the corpus and confirms the coverage it reports. That checks coverage, not time.
   - **Gate.** The requirement stays 24 CPU-hours per target. ComputeMesh hours do not count (the owner's decision of 2026-12-22).

## 4. Negative controls

- **Missing mandatory tools fail, not skip.** `scripts/verify.sh` (`cargo xtask verify`) and CI set `AEGISQ_REQUIRE_INTEROP=1` and `AEGISQ_REQUIRE_OPENSSL35=1`. I ran `cargo test -p aegisq-bench --test interop_go` with `go` removed from `PATH`:
  - with `AEGISQ_REQUIRE_INTEROP=1`, it failed (`AEGISQ_REQUIRE_INTEROP=1 but go is not installed`);
  - without the variable, it passed, which is a silent skip.

  So a plain `cargo test` on a machine without Go reports a pass that tested nothing. Only verify and CI are authoritative. This closes roadmap P0.3, "make a job fail, not skip, when a mandatory tool or dependency is missing", for the interop and OpenSSL 3.5 tests. Other optional tools were not surveyed here.
- **A CI job that cannot start is a failure, not a pass.** Every billing-refused job has the conclusion `failure` (CI-1), so a refused run is never green.

  A run cancelled while queued (CI-2) has the conclusion `cancelled` and leaves no result. Branch protection, if any, decides whether that blocks a merge; it was not read here.
- **The fuzz ledger is checked.** The xtask tests fail while `fuzz/STATUS.md` does not match the ledgers (`fuzz/README.md`).
- **The fuzz lockfile must be current and match the workspace (CI-9).**
  - With the old `fuzz/Cargo.lock` back in place, `cargo metadata --locked --manifest-path fuzz/Cargo.toml` (the new verify step, and the existing `fuzz.yml` step) exits 101: `cannot update the lock file ... because --locked was passed`.
  - With the corrected lockfile, but `serde` set back to 1.0.229 by hand, the xtask test `the_committed_fuzz_lock_does_not_drift_from_the_workspace` fails with `serde: 1.0.229 (workspace: 1.0.230)`. Verify runs the same check, `lock_drift`, as a step of its own.
  - With the corrected lockfile restored, both pass.
- **CI-4:** the race cannot be reproduced on demand on Linux. The fix removes the window: port 0 is never connectable.

## 5. Changes made with this report

- `crates/aegisq-probe/tests/legacy_tls.rs`: the closed-port test connects to port 0 (CI-4).
- `fuzz/README.md`: the scheduled run is described as the workflow defines it (CI-7).
- `fuzz/ledgers/`: the two ledgers of the smoke run (section 3.1), and `fuzz/STATUS.md` regenerated from all eight. The generated fuzz-hours block of `docs/review/1.0-packet.md` is regenerated from it (`AEGISQ_UPDATE_GOLDEN=1 cargo test -p aegisq-cli --test user_docs`); nothing else in the packet changed.
- `fuzz/Cargo.lock`: regenerated, with `ecdsa` and `serde` at the workspace's versions (CI-9).
- `xtask/src/verify.rs`, `xtask/src/fuzz_targets.rs`: the verify step "fuzz/Cargo.lock is current and holds the workspace's versions", the function `lock_drift`, and two tests (CI-9).
- No workflow file was changed. CI-5, CI-6 and CI-8 are decisions for the owner, and they would only produce more refused or queued runs until CI-1 or CI-2 is resolved.

## 6. Known limitations

- Workflow history was read only for the 342 most recent runs, and failures were sampled, not read run by run. Runner state was inferred from job records: the runner API is not available to this session.
- The CI-4 fix is checked only on Linux.
- The smoke run is 120 seconds a target on one machine. It shows that every target builds and runs at `ceee8b1` and found what section 3.1 says. It says nothing about the 24-hour requirement beyond the hours it adds. Its binaries were built from the stale lockfile's versions of four crates (section 3.1).
- The first run's five incomplete records were left out by hand-picking the complete ones, as described in section 3.1. The tool has no mode that writes a ledger for an aborted run.
- `lock_drift` compares versions only for crates both lockfiles hold. Crates only the fuzz harness uses (`libfuzzer-sys`, `arbitrary`) are pinned by `fuzz/Cargo.lock` alone.
- The local verify runs that stand in for CI run on one Linux container. They do not cover macOS (the runner's platform) or the release targets.

## 7. Owner actions, in order

1. **Runner (CI-2, CI-3):** remove the self-hosted runner and the variable `AEGISQ_RUNNER` from the repository's settings. The workflows no longer use either (2026-12-22).
2. **Trusted workers:** decide which workers' measured hours count, and list them in `fuzz/WORKERS.toml`.
3. **Default branch (CI-5):** decide the default branch, or bring the current `fuzz.yml` and `perf.yml` to it (roadmap P0.5).
4. **Fuzz campaign (section 3.2):** start the 888 CPU-hours on the workers listed.

Gates unchanged: P0a, P0b, G-SEC and G-CRYPTO. 1.0 is not accepted. Its fuzzing requirement is not met, and its CI is not green on any platform.
