# Why a replayed corpus fell short of the reported coverage

Status: investigated and fixed on 2026-12-22 by the implementing agent; not independently reviewed. The limit is unchanged: a replay must reach at least 95% of the features the worker reported (`COVERAGE_TOLERANCE` in `xtask/src/fuzz_campaign.rs`).

## The question

In the dry run at `f8f01a7`, `material_ssh_keys` reported 14,735 features and a replay of its corpus reached 13,925: 94.5%, so an honest task was refused. A survey of all 37 targets (20 s each, corpus only) then found four below 95%: `snapshot_json` 86.2%, `ai_endpoint_url` 90.1%, `attest_verify` 90.2% and `material_ssh_keys` 93.6%. The others reached 96.5% or more.

There are two causes. Both are in how coverage was measured; neither is in a parser.

## Cause 1: the replay left the seeds out

libFuzzer is given two directories, its output corpus and the committed seeds. It loads both and writes only what it finds itself to the first, so what only a seed reaches counts in the report and is missing from the returned corpus. The verifier replayed the returned corpus alone.

**Fix:** `fuzz-campaign verify` replays the corpus together with the bundle's own seeds. The seeds are the verifier's and prove nothing about the worker, so the corpus must also reach **more** than they do alone. A worker that returns nothing is still refused.

## Cause 2: start-up work was counted as coverage

Several parsers compile regular expressions once, on first use. libFuzzer credits the coverage of that compilation to whichever input ran first. It depends on the order of the inputs and on what the process did before, so a replay does not reach the same counters. For the SSH target, 2,728 features were lost in a 60 s run and **no edge**: all were hit-count buckets, most of them inside `regex-syntax` and `regex-automata`.

Two other explanations were tested and rejected. Repeating the corpus 4, 16 and 48 times did not recover the features, so they are not reached by more or later runs. Switching off the regex engine's lazy caches, in a patched copy, did not remove the loss.

**Fix:** the two harnesses that this affects, `material_ssh_keys` and `ai_endpoint_url`, run their committed seeds once in libFuzzer's `init` step, before it starts to count. `acvp_json` was tried too; it made no difference there, so it was left alone.

The absolute numbers of these two targets are lower than before (for SSH, about 11,500 features instead of 14,500), because start-up work is no longer counted. They cannot be compared with older logs.

## Result

45 s of fuzzing, then replays. "Before" is the binary packed at `f8f01a7`.

| Target | Harness | Seed | Corpus only | Corpus and seeds | Seeds alone |
|---|---|---:|---:|---:|---:|
| `material_ssh_keys` | before | 21 | 94.47% | 94.43% | 40.42% |
| `material_ssh_keys` | warmed | 21 | 99.66% | 99.77% | 14.19% |
| `material_ssh_keys` | warmed | 22 | 99.63% | 100.37% | 13.79% |
| `ai_endpoint_url` | before | 21 | 91.11% | 91.08% | 51.65% |
| `ai_endpoint_url` | warmed | 21 | 100.53% | 100.52% | 25.68% |
| `ai_endpoint_url` | warmed | 22 | 100.68% | 100.83% | 25.04% |
| `snapshot_json` | unchanged | 21 | 91.00% | 100.00% | 37.52% |
| `attest_verify` | unchanged | 21 | 94.60% | 100.00% | 44.44% |

A replay can exceed 100%, because hit counts still vary a little between runs.

Then the same through the real tool: four tasks of 45 s, packed from the fixed harnesses, run with the bundle's `run.sh` and judged by `fuzz-campaign verify` (exit 0):

| Target | Verdict | Reported `cov`, `ft` | Replayed `cov`, `ft` | Seeds alone |
|---|---|---|---|---|
| `material_ssh_keys` | ok | 4,272, 11,706 | 4,269, 11,600 (99.1%) | 966, 1,621 |
| `ai_endpoint_url` | ok | 2,239, 11,298 | 2,243, 11,336 (100.3%) | 1,384, 2,792 |
| `snapshot_json` | ok | 4,752, 15,382 | 4,750, 15,370 (99.9%) | 3,174, 5,618 |
| `attest_verify` | ok | 3,915, 8,031 | 3,915, 8,031 (100.0%) | 2,589, 3,498 |

**Negative controls**, on a copy of these results: with the SSH corpus emptied, and with the reported features of `ai_endpoint_url` raised to 1,011,298, `verify` exits 1 and says "coverage not confirmed" for both. The unit test `the_seeds_are_replayed_and_do_not_stand_in_for_a_corpus` also covers a worker that returns nothing and reports only what the seeds reach.

## Limits

- The runs were short. A corpus grown over hours can behave differently; the check still refuses it if it falls below 95%.
- The survey used the binaries of `f8f01a7` and one random seed per target. A target near the limit under another seed could still be refused. That fails safe: a refused task is looked at, not counted.
- Coverage confirms the corpus. It never confirms how long a worker ran ([QUALIFICATION.md](QUALIFICATION.md)).
