# Sustained fuzzing through ComputeMesh: preparation and local dry run

Status: **prepared, not run.** Written by the implementing agent on 2026-12-21; nobody independent has reviewed it. No job has been submitted to any ComputeMesh deployment. Submitting one is the owner's decision. **Its hours do not count** towards the requirement: the owner decided on 2026-12-22 to "use distributed fuzzing for bug discovery, but keep its self-reported hours separate" ([QUALIFICATION.md](QUALIFICATION.md)).

This is the isolated research campaign of [docs/CI_FUZZING_RECOVERY_REPORT.md](../docs/CI_FUZZING_RECOVERY_REPORT.md) section 3.2, prepared under the directive's terms: "an isolated research campaign using exact pinned binaries, synthetic inputs and no production credentials—not a dependency on an unaccepted ComputeMesh release candidate".

The requirement is unchanged: **24 CPU-hours per target with no open crash**, for all 40 targets, 960 CPU-hours in all. Hours run on ComputeMesh workers are **not counted** towards it. A crash found there does count against the target.

## 1. What exists

`cargo xtask fuzz-campaign` (`xtask/src/fuzz_campaign.rs`) has two subcommands.

`pack` runs on a machine the owner trusts, at a clean checkout. It:

1. refuses a checkout with uncommitted changes;
2. builds each target with `cargo +nightly fuzz build --release`. Local paths (the checkout, the cargo home and the home directory) are rewritten to `/aegisq`, `/cargo` and `/home`, through `--remap-path-prefix` in RUSTFLAGS and `-ffile-prefix-map` in CFLAGS and CXXFLAGS;
3. refuses any binary that still holds one of those paths, so a worker does not learn a path that can carry a user name;
4. writes a bundle of exactly these files:
   - `bin/<target>`: the fuzz binaries;
   - `seeds/<target>/`: the committed seed corpora, which are synthetic, written from the repository's examples;
   - `run.sh`: the task;
   - `tasks.tsv`: maps each task index to a target and a shard;
   - `campaign.json`: commit, lockfile hashes, toolchain, binary hashes, tasks and the submit command;
   - `SHA256SUMS`: over all of the above.

The submit command it prints has this shape:

```sh
cmesh submit --name aegisq-fuzz --input BUNDLE:campaign --collect 'out/**' -r 0:N-1 --cpus 1 --attempts 1 --timeout SECONDS+600 -- sh campaign/run.sh {i}
```

It passes no `--env` and no other `--input`, and a task needs no token, key, repository access or network. NOETFORM_INTEGRATION_SPEC I-5 and N-8: no keys or credentials go to workers.

**`run.sh`, on each worker:**

1. checks `SHA256SUMS` and exits 3 without running anything on a mismatch;
2. runs the fuzzer under `env -i PATH=/usr/bin:/bin`, so nothing of the worker's environment reaches it (ComputeMesh gap C-5). The fuzzer runs with `-max_total_time`, `-print_final_stats=1` and a seed per task;
3. writes `out/fuzz.log`, `out/corpus/`, `out/crashes/` and `out/task.json`.

**`verify`** runs on the trusted machine against what `cmesh fetch` returns (`DIR/<task index>/out/...`). It:

1. re-checks the bundle against `SHA256SUMS`;
2. for each task, requires `task.json` to name the task's index, its target and the bundle's binary hash;
3. refuses a claimed fuzzing time longer than the task was given (more than 60 s over);
4. runs every returned crash input against the pinned binary. A crash input that does not reproduce is kept and reported, not dropped;
5. replays the returned corpus together with the bundle's seeds, with `-runs=0`, and requires at least 95% of the features (`ft`) the worker reported, and more than the seeds reach alone.

It writes a ledger with the event `computemesh`, `"claimed": true` and every task's verdict, and exits 1 if any task is not `ok`. `cargo xtask fuzz-ledger status` lists `computemesh` ledgers on a line of their own, marked **not counted**, and leaves them out of every total.

## 2. Local dry run (2026-12-21)

No ComputeMesh was involved. The workers were emulated on the development machine: four fresh directories, each with a copy of the bundle at `campaign/`, each running `sh campaign/run.sh i`, two at a time.

**Pack.**

- Commit: `05c3cbf40e66ed07f57e97b08d8ef0948eb948f0ff378c9661f03be09b672e53` (`dev/2.x`, local).
- Toolchain: `rustc 1.102.0-nightly (d25cb0721 2026-12-06)`.
- Command:

  ```sh
  cargo xtask fuzz-campaign pack --out BUNDLE --seconds 60 --shards 2 --target data_policy --target policy_rules
  ```

- Result: 2 targets and 4 tasks of 60 s. Binary SHA-256 hashes:
  - `data_policy`: `11207dbd98cb…`;
  - `policy_rules`: `ef33bbbf4c9d…`.

  `strings` finds no local path in either binary.

**Honest run.** All four tasks exited 0, and `verify` exited 0:

| Task | Target | Verdict | Claimed time | Reported `ft` | Replayed `ft` |
|---|---|---|---|---|---|
| 0 | `data_policy` | ok | 61 s | 45,780 | 45,698 |
| 1 | `data_policy` | ok | 61 s | 52,511 | 51,539 |
| 2 | `policy_rules` | ok | 61 s | 31,110 | 31,149 |
| 3 | `policy_rules` | ok | 61 s | 30,295 | 30,246 |

The ledger claims 0.068 CPU-hours. It is not counted and not committed.

**Negative controls.** Each control altered a copy of the honest results or of the bundle, as a dishonest or faulty worker might:

| Control | Alteration | `verify` | Verdict |
|---|---|---|---|
| a | the returned corpus emptied | exit 1 | coverage not confirmed |
| b | the reported `ft` multiplied by 1,000 | exit 1 | coverage not confirmed |
| c | `task.json` names another binary hash | exit 1 | mismatch |
| d | `task.json` removed | exit 1 | missing |
| e | a crash file that does not crash | exit 1 | crash, `reproduced: false` (kept for investigation) |
| f | the claimed time raised from 61 s to 86,400 s | exit 1 | mismatch: claims more time than the task allowed. **Before this check was added, `verify` accepted it and claimed 24 CPU-hours**; the dry run found that, and the fix is in `dca0995` |
| g | one seed file of the bundle changed | exit 2 (refused before reading results) | `run.sh` on that bundle exits 3 and runs nothing |

The unit tests of `xtask/src/fuzz_campaign.rs` cover the same cases with a stub fuzzer, so they run in every `cargo test`.

### 2.1 Every target packed (2026-12-22)

- Commit: `f8f01a7eace4c9676a6e98ed92f996b123c6c8d8fbe4effc488f8a24b1017f78` (`dev/2.x`, pushed).
- Toolchain: `rustc 1.102.0-nightly (d25cb0721 2026-12-06)`.
- Commands (the first makes the neutral cargo home, with hard links to the crates already downloaded):

  ```sh
  mkdir /cargo && cp -al ~/.cargo/registry /cargo/
  CARGO_HOME=/cargo cargo xtask fuzz-campaign pack --out BUNDLE --seconds 60 --shards 1
  ```

- Result: 37 targets, `acvp_json` and `external_reply` for the first time. The bundle is 2.9 GB. `strings` finds neither the home directory nor the checkout in any of the 37 binaries.
- Four tasks were run as a worker would run them, 60 s each, all exit 0. `verify` gave:

| Target | Verdict | Reported `cov`, `ft` | Replayed `cov`, `ft` |
|---|---|---|---|
| `acvp_json` | ok | 2,508, 6,278 | 2,455, 6,222 |
| `config_ssh` | ok | 2,146, 9,480 | 2,144, 9,468 |
| `external_reply` | ok | 1,913, 6,799 | 1,913, 6,780 |
| `material_ssh_keys` | coverage not confirmed (section 3) | 5,904, 14,735 | 5,905, 13,925 |

`verify` exited 1, as it must: one task was refused and the other 33 had no result.

**Negative controls**, each on a copy of these results: a claimed time of 86,400 s and a binary hash of zeros were both refused as a mismatch, exit 1.

### 2.2 Order of the campaign

The 24 CPU-hours apply to every target. The order says only which run first: the parsers that changed most recently, then those that read what an attacker controls over a network, then the rest.

1. `material_ssh_keys`, `config_ssh`, `material_pem`, `material_der`, `jar`, `data_policy`: changed on 2026-12-22 (C29 to C34, FP-7).
2. `probe_ssh`, `server_hello`, `smtp_reply`, `ldap_ber`, `socks_reply`, `external_reply`, `acvp_json`: replies and vectors from outside.
3. `oci`, `kms_json` (with `jar`, the targets that crashed on 2026-12-08), `elf_pe`, `hcl`.
4. Every other target.

A campaign for the first group:

```sh
CARGO_HOME=/cargo cargo xtask fuzz-campaign pack --out BUNDLE --seconds 3600 --shards 24 --target material_ssh_keys --target config_ssh --target material_pem --target material_der --target jar --target data_policy
```

## 3. Known limitations

- **Time is a claim.** `verify` cannot check how long a worker fuzzed. It refuses only time beyond the task's limit. A worker that ran for 1 second and claims 60 passes, provided it returns a corpus that reaches the coverage it reports. A corpus can be grown anywhere, so coverage confirms the corpus, not the time. This is why the hours are not counted.
- **Coverage tolerance.** libFuzzer's feature count is not exactly reproducible across runs, so the check is 95% of the reported value. It is a tolerance, not a proof.
- **Packing needs a cargo home at `/cargo`.** `aws-lc-sys` compiles some of its C sources (jitterentropy) without the CFLAGS of the environment, so the remapping flags do not reach them, and `acvp_json` and `external_reply` would hold the path of the cargo home. `pack` still refuses that. With the cargo home at the neutral path `/cargo` there is nothing to rewrite, and all 37 targets pack (section 2.1).
- **The refused SSH task of section 2.1 is explained and fixed**, without lowering the limit: the replay left the seeds out, and start-up work was counted as coverage ([COVERAGE_REPLAY.md](COVERAGE_REPLAY.md)). An honest task can still be refused if its corpus replays below 95%; it is then looked at, not lost.
- **`run.sh`'s hash check guards against corruption, not against the worker.** A worker can change `run.sh` and `SHA256SUMS` together. What protects the result is that `verify` runs on the trusted machine against the trusted bundle.
- **`verify` runs the pinned binaries on inputs a worker chose.** The binaries are built to take hostile input, but run `verify` in a disposable directory, with no credentials in its environment.
- **Linux x86_64 only.** The binaries are built for the packing machine's target. Workers need `sh`, `sha256sum`, `sed`, `cut` and the C runtime the binaries link against.
- **The ComputeMesh CLI shape was read from its documentation** (Marioiubas/computemesh at `4e9d696`, read-only), not run. No ComputeMesh job, worker or server was used.
- **A worker sees the binaries and seeds.** They come from this repository and hold no secret, but the owner should still treat them as disclosed to every worker.

## 4. What the owner decides

1. Whether to run the campaign on ComputeMesh at all, on which workers, and from which commit. The pack commit should be one whose fuzz targets will be reviewed.
2. ~~Whether `computemesh` hours count.~~ Decided on 2026-12-22: they do not. `fuzz-ledger status` lists them apart.
3. Who submits the jobs. Agents do not submit them.

Running it, once decided:

```sh
CARGO_HOME=/cargo cargo xtask fuzz-campaign pack --out BUNDLE --seconds 3600 --shards 24
```

Then run the `submit` line from `BUNDLE/campaign.json` with the bundle's path in place of `BUNDLE`, and fetch the results:

```sh
cmesh fetch JOB --out RESULTS
```

```sh
cargo xtask fuzz-campaign verify --bundle BUNDLE --results RESULTS --run-id ID --write-ledger fuzz/ledgers/computemesh/ID.json
```

Any `crash` verdict is investigated: a reproduced crash input becomes a `regression-*` corpus file and a fix. Investigation also covers crashes that did not reproduce.

## 5. What it would take for distributed hours to count

A long-term goal, set by the owner on 2026-12-22: ComputeMesh "should support independently attributable distributed fuzzing evidence", as an objective across Fabric, Evidence and Trust. Nothing of it exists, and nothing here depends on it.

What is missing today is a record that somebody other than the worker makes. Such a record would have to say:

1. **who** ran the task: an identity of the worker that it cannot choose itself (gap C-5: worker tags are self-reported);
2. **what** ran: the hash of the binary that was started, not of the one that was sent;
3. **how long** on the CPU: measured by the machine's supervisor, outside the task's reach;
4. that it was made **for this task**, once: bound to the job and the task index, so it cannot be replayed.

The coordinator would keep it, and the verifier here would need a new worker class with its own check (`fuzz_basis.rs`). Whether such a record is signed, and with what keys, is a design under G-CRYPTO and is not proposed here.
