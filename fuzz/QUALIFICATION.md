# Which fuzzing hours count

The requirement is unchanged: 24 CPU-hours per target with no open crash, for all 37 targets, 888 CPU-hours in all (docs/PLAN_1.0.md, 09-02). This page says which hours count towards it. The rules follow the owner's decisions of 2026-12-22:

- "Count independently measured CPU-hours on trusted workers, including remote workers with appropriate monitoring."
- ComputeMesh is used "for bug discovery, but keep its self-reported hours separate".

`cargo xtask fuzz-ledger status` applies them (`xtask/src/fuzz_basis.rs`) and writes both numbers to [STATUS.md](STATUS.md): **recorded** hours, everything in the ledgers, and **qualifying** hours.

## The rules

A target's time in a ledger counts only if all of these hold:

| | Rule | What checks it |
|---|---|---|
| 1 | The ledger is not a ComputeMesh one | `event` |
| 2 | The CPU time was measured from outside the fuzzer | `cpu_seconds` and `wall_seconds`, which `fuzz-ledger run --bin-dir` takes from the kernel's account of the process (`/proc/PID/stat`). The time libFuzzer reports about itself does not count |
| 3 | The implementation is the frozen candidate | `implementation_sha256` equals the digest of [docs/CANDIDATE.md](../docs/CANDIDATE.md) |
| 4 | The worker is trusted | It is listed in [WORKERS.toml](WORKERS.toml), which only the owner edits |
| 5 | The run ended well | Exit status 0 |
| 6 | A remote worker was monitored | An outside record covers the time (below) |
| 7 | The run is counted once | Its run ID and target, and its worker, start, end and binary, so a copy under another run ID is found |

What counts is the smallest of the CPU time, the elapsed time and, for a remote worker, the time the monitor saw. A target qualifies at 24 such hours **and** with no crash recorded at the candidate, whoever found it: a crash found on a ComputeMesh worker blocks a target too. One target's surplus never makes up for another.

## Remote workers

A remote worker's own ledger is a claim. It counts only where somebody other than the job recorded the run. One kind is implemented, `github-hosted`: GitHub's own record of the run's jobs, saved as `fuzz/ledgers/monitor/RUN.ATTEMPT.json`:

```sh
gh api "repos/OWNER/REPO/actions/runs/RUN/attempts/ATTEMPT/jobs?per_page=100" > fuzz/ledgers/monitor/RUN.ATTEMPT.json
```

The record must show exactly one job `Fuzz <target>` of that run and attempt, at the ledger's commit, that succeeded on a runner of the group "GitHub Actions", with exactly one fuzzing step. The time counted is never more than that step took. Another kind of remote worker needs its own check in `fuzz_basis.rs` before it can be listed.

## Limits

- **The monitor sees the step, not the process.** GitHub's record shows that the step ran that long at that commit. That the step spent the time fuzzing follows from the workflow file at that commit, which a reviewer can read.
- **The records are not signed.** The committed JSON was downloaded by whoever added it. Fetching it again from GitHub is the check, while GitHub keeps the run.
- **A `local` worker has no outside monitor.** Listing one means that the owner vouches for the machine and for who can write its ledgers.
- **The CPU time is a lower bound by up to one clock tick** (10 ms), and includes the fuzzer's start-up.
- **Hours measure effort.** They do not show that the code has no bugs.
- **The nightly compiler and the harnesses are not part of the implementation digest.** The commit in each ledger names the harnesses; the compiler is in the job's log.

## State on 2026-12-22

9.12 hours are recorded and **none qualify**.

- 8.50 hours were spent before the CPU time was measured. They can never qualify.
- 0.61 hours are the first hosted run with measured CPU time ([run 51193693663](https://github.com/Marioiubas/quantumencrypt/actions/runs/51193693663) at `4615fb2`, 60 s a target). 36 of 37 targets ran, none crashed, and GitHub's record fits each of them. `ast_ts` did not run: its checkout failed with a network error, which the workflow now retries. These hours do not count because `WORKERS.toml` lists no worker.

The next step is the owner's: to list a worker. If `github-hosted` is listed, these 0.61 hours count too.

If a job of a campaign fails for a reason outside the fuzzer, start a new run for it. Re-running it makes a second attempt, whose ledger and job record name another attempt than the first jobs, and what does not match is refused.
