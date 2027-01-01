# Release acceptance matrix

Status: **written 2026-12-21 by an agent, unreviewed.** Directive deliverable 8. For every criterion a release must meet, it records the evidence that exists, the state that evidence supports, and what blocks the rest. It accepts nothing. Release 1.0 is not accepted, and no AegisQ component is accepted for production use. Only the owner accepts a release, and only a named human reviewer's ledger entry counts as review ([REVIEW_GATES.md](REVIEW_GATES.md#what-counts-as-a-review)).

Revisions examined:
- **1.0 candidate:** `1.0.0-rc.1` at `f64be8357c25144c88bd377d8e685d4df814c07929c862973ed6bd7103827fd4` ("Set version 1.0.0-rc.1"), the commit the [1.0 review packet](review/1.0-packet.md) names. The head of `release/1.0`, `bb412bc`, adds two commits that change only documentation (`docs/PLAN_1.0.md`, `docs/PLAN_2.0.md`, `docs/ROADMAP.md`, `docs/design/*.md` and the packet). Every gated path has the same content at both.
- **Development line:** `dev/2.x` at `094a5dff2d909f2e57cef71d1065fab583f7efd2079cb22fcddc54135dc5b7b9` (version `1.1.0-dev`), 124 commits ahead of `release/1.0`.
- **New candidate:** `dev/2.x` at `f6698601fe756e0687b6bf30c02e4af07b34cfe716be025d57e8f7ed86b27d70` (2027-01-01, the twenty-sixth, [CANDIDATE.md](CANDIDATE.md)).
- **An AI review counts** as much as a human one since the owner's decision of 2026-12-23 ([REVIEW_GATES.md](REVIEW_GATES.md#what-counts-as-a-review)). Where a row asks for a human reviewer, an independent AI review does it too.
- **Requalified:** `dev/2.x` at `f8f01a7eace4c9676a6e98ed92f996b123c6c8d8fbe4effc488f8a24b1017f78` (2026-12-22). `scripts/verify.sh --full` passed there. Rows that name this commit were checked again; the others stand as of 2026-12-21.

## 1. How to read the states

Each row has exactly one state. A state is claimed only with the evidence the row cites. A higher state includes the lower ones.

| State | Meaning |
|---|---|
| Not started | Nothing exists for it. |
| Planned | Specified in a plan or design; no code. |
| Implemented | The code or workflow exists. Nothing shows it works. |
| Tested locally | Its tests or checks pass on one machine, run by an agent. This is not CI. |
| Tested in CI | A GitHub Actions run that is green on the named commit. |
| Independently reviewed | The ledger holds a review of the path at its current SHA-256, by a human or an AI; the entry says which. |
| Accepted | The owner accepts it for the release. Only the owner can record this. |

Production validation is outside this matrix: no AegisQ component has been operated in production, and none may be until P0b.

**Blocked** means the evidence the criterion needs cannot be produced without an owner action. The blocker column names the action.

## 2. Summary

| Area | Release 1.0 (`rc.1`) | `dev/2.x` |
|---|---|---|
| Builds and tests | Tested locally: `verify.sh --full` passed at the parent of rc.1 (2026-12-08) | Tested locally: verify passed at `094a5df` (2026-12-21) |
| CI | **Blocked:** no green run since 2026-12-08 (billing, CI-1) | Passed on hosted Linux runners at `a82e419` (2026-12-22, all 10 jobs). Scheduled Fuzz and Perf: blocked (CI-5) |
| Fuzzing, 24 CPU-hours per target | **Not met:** 0 of 33 rc.1 targets | **Not met:** 0 of 40; 199.73 of 960 CPU-hours at the twenty-sixth candidate, 3,127.57 recorded; the crashes found are fixed in it, except those in published software of others ([CANDIDATE.md](CANDIDATE.md)) |
| Performance bound on the named machine | Tested locally only | Tested locally only |
| Release pipeline (dry run, tag, provenance) | Local x86_64 dry run only; **blocked** on GitHub | Not exercised |
| Review gates (`--release`) | **Fail:** 0 of 33 paths matched at rc.1 (exit 1) | **Fail:** 9 of 53 paths matched (0 human, 9 AI; exit 1) |
| Timeline packs (`--release`) | **Fail:** 3 packs, every `verified_by` empty (exit 1) | **Fail:** the same |
| Signed human sign-off | Not started (owner-only file) | Not applicable yet |
| Owner acceptance | No | No |

**Net:** release 1.0 fails four of its own release gates today. Two are owner-only (the sign-off and the ledger). Two need GitHub Actions (CI and the release dry run). A fifth, 24 fuzz hours per target, needs a campaign. No agent action can close any of them.

## 3. Release 1.0: the plan's acceptance criteria

The criteria are those of [PLAN_1.0.md](PLAN_1.0.md) workstreams 09-01 to 10-02 and their exit criteria. The plan's v0.9 amendment split each criterion into a local part (agents) and a GitHub part (owner). Both parts are listed.

| ID | Criterion (source) | Evidence (commit, command, result) | State | Blocker, and who |
|---|---|---|---|---|
| R-1 | Golden tests pin help text, exit codes, schemas, SARIF rule IDs and fp1 fingerprints (09-01) | `crates/aegisq-cli/tests/golden_help/`, contract tests; part of `cargo test --locked --workspace` in `scripts/verify.sh --full`, passed at `ee99a9a` (parent of rc.1, 2026-12-08; packet section 9) | Tested locally | CI (R-12) |
| R-2 | Compat configs and reports load; diff from v0.4.0 and v0.8.0 works (09-01) | `tests/compat/v0.4.0/`, `v0.8.0/`; the same run | Tested locally | CI (R-12) |
| R-3 | Completions for four shells; the man page renders (09-01) | Generated by `aegisq generate`; man page checked for roff structure only, not rendered (plan, v0.9 close) | Implemented; rendering not checked | A roff renderer, any machine |
| R-4 | 24 CPU-hours per fuzz target, no open crash, recorded before rc (09-02) | `fuzz/STATUS.md` at rc.1: 3.12 CPU-hours, 0 of 33 targets at 24 hours. rc.1 also has the `hcl` problem: a file of 147 bytes kept its scan busy for 15 seconds. On `dev/2.x`, 2027-01-01: 3,127.57 hours recorded, 199.73 of 960 qualifying at the twenty-sixth candidate, 0 of 40; the crashes found are fixed in it, except those in published software of others ([fuzz/QUALIFICATION.md](../fuzz/QUALIFICATION.md), [CI_FUZZING_RECOVERY_REPORT.md](CI_FUZZING_RECOVERY_REPORT.md) section 3). The 3 crashed runs of 2026-12-08 were fixed with regression inputs at `ef476fa` | **Not met** | A campaign (960 CPU-hours) on workers the owner lists in `fuzz/WORKERS.toml`; recovery report section 3.2 |
| R-5 | The 1M-line scan meets the documented bound on `ubuntu-latest`, with peak memory (09-02) | Measured locally only ([PERFORMANCE.md](PERFORMANCE.md)); `perf.yml` has never run | Tested locally | CI-1; the bound's machine (CI-8): owner |
| R-6 | Scheduled fuzz and perf jobs run on the default branch and are green (09-02) | Every scheduled run since 2026-12-08 failed without starting; the default branch holds stale workflow files | **Blocked** | CI-1 (billing) and CI-5 (default branch): owner |
| R-7 | The `workflow_dispatch` release dry run produces all artefacts (09-03) | The local x86_64 Linux dry run passed; a second build was byte-identical (packet section 10). Never run on GitHub; aarch64, musl, macOS and Windows builds never made | Tested locally (x86_64 Linux only) | CI-1: owner |
| R-8 | Provenance blocked without environment approval; least-privilege job permissions (09-03) | `release.yml` gives `id-token` and `attestations` write to the provenance job only, behind the `release` environment. Read from the workflow file; never exercised | Implemented | The `release` environment with the owner as reviewer, and a run: owner |
| R-9 | The SHA-256 repository rehearsal at rc.1: checkout, reusable-workflow call, attestation or fallback ([RELEASING.md](RELEASING.md#the-rc1-rehearsal-sha-256-repository)) | Not run: it needs the owner's rc.1 tag | Implemented | The tag `v1.0.0-rc.1`: owner only |
| R-10 | Every doc linked from the README; the CLI.md drift test green (09-04) | `crates/aegisq-cli/tests/user_docs.rs`; passes at `094a5df` | Tested locally | CI (R-12) |
| R-11 | The packet lists every G-CRYPTO and G-SEC item with its state; nothing is called production-ready; banned wording fails a test (09-04) | Packet section 2; `crates/aegisq-cli/tests/wording.rs` passes at `094a5df` | Tested locally | CI (R-12) |
| R-12 | Exit 09: all required CI jobs, scheduled fuzz and perf, interop and the release dry run green on one commit | None since 2026-12-08 (CI-1, CI-2) | **Blocked** | CI-1, CI-2, CI-5: owner |
| R-13 | Exit 09: version 1.0.0-rc.1, CHANGELOG "Breaking since 0.x" | `f64be83` | Met | — |
| R-14 | Exit 09: the owner's rc.1 tag, a draft release, `gh attestation verify` on its files | No tag exists (agents never create tags) | **Blocked** | Owner |
| R-15 | `1.0-signoff.md` signed by a named human, with scope and date (10-01) | The file does not exist; agents may not create it (packet section 13) | Not started | Named reviewers and owner |
| R-16 | `review-gates --release` passes (10-01) | Run 2026-12-21 at `release/1.0` (`python3 scripts/check_review_gates.py --release`, the tool at that commit): "0 of 33 gated paths have a matching human review", exit 1. At `094a5df` and again at `f8f01a7` (`cargo xtask review-gates --release`): "0 of 41", exit 1; at `6ee797e`, 0 of 42; at `4cfb921` and `00ebf5f`, 0 of 48; at `fac40d1` and `98982a7`, 0 of 52, and 9 of 52 (0 human, 9 AI) since the ledger entries of 2026-12-25; at `cfbac69`, 9 of 55; at `328392d`, 7 of 57 (0 human, 7 AI); at `7691e3b`, `b6f67ba`, `6edadcd`, `51814f5`, `22909f2`, `97dccee`, `c2c2a5e`, `876d2dd`, `a05e150`, `540d041`, `ace308a`, `c259816`, `f087e3f`, `a26df37`, `69b9e4f`, `e7f854c` and `f669860`, 7 of 59 (0 human, 7 AI). See section 5 | **Fails** | Ledger entries for the other 52 of 59 paths at the twenty-sixth candidate (an AI approval of exactly this content is proposed for each): owner |
| R-17 | `policy-packs --release` passes, or the unverified packs leave the release (10-01) | Run 2026-12-21 at both commits: "3 pack(s) failed (--release requires every verified_by to be filled in by a person)", exit 1; the same at `f8f01a7` | **Fails** | A reviewer checks 15 entries, and the owner fills `verified_by`; or the owner removes the packs |
| R-18 | 10-02: the owner's tag; the release workflow green; attestations verify; the published binary matches the golden file | Not started | Not started | Owner, after R-15 to R-17 |
| R-19 | No component that implements or verifies cryptography is described as production-ready without a ledger entry (exit 10) | Wording test passes; the packet and REVIEW_STATUS say no component is reviewed | Tested locally | — |

## 4. Release assurance required by the directive (AQ-M3)

The directive of 2026-12-20 adds these requirements. They are not in PLAN_1.0. They apply to the next release and to any 1.0 candidate built after it.

| ID | Requirement | Evidence | State | Next step |
|---|---|---|---|---|
| A-1 | Mandatory tests fail, not skip, when a tool or dependency is missing | `AEGISQ_REQUIRE_INTEROP=1`, `AEGISQ_REQUIRE_OPENSSL35=1` and, since 2026-12-22, `AEGISQ_REQUIRE_STRACE=1` in verify and CI. Negative control: with `go` removed from `PATH`, `interop_go` fails with the variable and passes without it (recovery report section 4). Verify fails on a stale fuzz lockfile (CI-9) | Tested locally (Go and OpenSSL 3.5 only) | Survey the other optional tools |
| A-2 | Restored CI | CI passed on GitHub-hosted Linux runners at `a82e419` on 2026-12-22, all 10 jobs ([run 51185792114](https://github.com/Marioiubas/quantumencrypt/actions/runs/51185792114)). Its implementation is the frozen candidate's | **CI restored**; scheduled Fuzz and Perf not | CI-5: owner. No CI job runs on macOS or Windows |
| A-3 | Sustained fuzzing of every target | = R-4 | Not met | = R-4 |
| A-4 | Sanitizer testing | The OpenSSL 3.5 KAT harness runs under ASan and UBSan in verify `--full` and CI. Fuzz targets build with ASan (cargo-fuzz default). The Rust crates are `forbid(unsafe_code)`; their C dependencies (tree-sitter, AWS-LC) get no sanitizer run of their own | Tested locally (harness, fuzz builds) | Decide whether a sanitizer run over the tree-sitter grammars is required |
| A-5 | Parser resource-exhaustion tests | Size, count, depth and ratio caps with tests for archives, OCI images, the allow-list, CBOM input, policy and data-policy files (for example `artefacts_jar.rs`, `artefacts_oci.rs`, `allowlist_limits.rs`, `cbom_in.rs`); [PERFORMANCE.md](PERFORMANCE.md) states what `catch_unwind` cannot contain | Tested locally | [ADVERSARIAL_TEST_MATRIX.md](ADVERSARIAL_TEST_MATRIX.md) (2026-12-21) maps the threat rows to their tests (T4, T31, T39 for exhaustion). It does not map every parser to its exhaustion tests: that survey is still to do |
| A-6 | Mutation testing | cargo-mutants 27.1.0 over the policy engine and resolver (`engine.rs`, `resolve.rs`) against every `aegisq-policy` test; `cargo xtask mutants` fails on an unlisted survivor or a missing tool ([MUTATION_TESTING.md](MUTATION_TESTING.md)). Run locally on 2026-12-21 and 2026-12-22. `engine.rs`: 311 caught, 20 unviable, 8 survivors. `resolve.rs`, all of it after the FP-7 fix: 502 caught, 28 unviable, 10 survivors. The list has 18 survivors: 17 provisionally equivalent and one accepted (agent-triaged, unreviewed); the rest were killed with new tests | Tested locally | Independently review the 18 listed survivors (two earlier claims of equivalence proved wrong); decide whether it is required for the release and whether to widen its scope |
| A-7 | Independently reproducible provider interoperability | Go 1.24, OpenSSL 3.5.10 (pinned tarball) and libcrux run out of process. Their results are recorded locally (packet section 9). The directive keeps these independent implementations | Tested locally | CI (A-2); someone other than the agent reruns them |
| A-8 | Dependency auditing | `cargo deny --all-features --locked check` (advisories, licences, bans, sources) in every verify; the libcrux helper has its own `deny.toml` | Tested locally | CI (A-2) |
| A-9 | Reproducible release builds | `cargo xtask release compare`: two local x86_64 Linux builds were byte-identical (packet section 10). Not gating; other targets never built | Tested locally (one target) | The GitHub dry run (R-7) |
| A-10 | Coverage, provenance and uncertainty survive every output format | Coverage verdict in JSON, CBOM, SARIF and Markdown since DA-1/DA-2, with tests; CodeProof ingestion is a contract proposal only ([NOETFORM_INTEGRATION_SPEC.md](NOETFORM_INTEGRATION_SPEC.md)) | Tested locally (AegisQ formats) | CodeProof's side: joint contract review |
| A-11 | Exact-hash reviewer packages | [review/packages/](review/packages/): G-SEC and G-CRYPTO packages pinned at `dev/2.x` `f6698601fe75…`, with a `sha256sum` file, and one guide for the RSA and SSH changes C29 to C34; the packages at `e7f854c`, `69b9e4f`, `a26df37`, `f087e3f`, `c259816`, `ace308a`, `540d041`, `a05e150`, `876d2dd`, `c2c2a5e`, `97dccee`, `22909f2`, `51814f5`, `6edadcd`, `b6f67ba`, `7691e3b`, `328392d`, `cfbac69`, `e2684ad`, `fac40d1`, `4cfb921`, `6ee797e`, `f8f01a7` and `3e65cd2` stay as history; `crates/aegisq-cli/tests/review_packages.rs` keeps them consistent (2026-12-22) | Implemented | Named reviewers: owner |

## 5. What a review is bound to: rc.1 and `dev/2.x` differ

A ledger entry binds a review to one SHA-256 of one path. The two release candidates have different content:

| | Gated paths | Same content at both | Different | Only on `dev/2.x` |
|---|---:|---:|---:|---:|
| `release/1.0` (rc.1) | 33 | 12 | 21 | — |
| `dev/2.x` (`094a5df`) | 41 | 12 | 21 | 8 |

How these were obtained (2026-12-21): `python3 scripts/check_review_gates.py --list` in a worktree of `release/1.0`, and `cargo xtask review-gates --list` at `094a5df`. The 21 changed paths include `material.rs`, every probe file except `socks.rs` and the four STARTTLS files, the ACVP and CBOM parsers, `rules.rs` and the classification snapshot. The 8 new ones are the AI parsers and the data-policy engine, all experimental and outside 1.0.

Consequences:
- A review of rc.1 does not count for `dev/2.x`, and the reverse, for 21 paths. Reviewing both costs about twice as much. The owner should pick the candidate before reviewers start. Deliverable 9 will list both hash sets.
- **The one recorded review applies to rc.1, but rc.1's branch does not hold it.** The ledger entry of 2026-12-13 (G-CRYPTO, classification snapshot, sha256 `a05e7aab…`) matches the snapshot at rc.1 exactly. The entry was committed only on `dev/2.x` (`52934e9`, `7651c46`, `e9e7cbd`); `release/1.0` has an empty ledger. So the release gate at `release/1.0` reports 0 of 33, where 1 of 33 matches if the entry were there. On `dev/2.x` the snapshot has since changed (DA-4, DA-5; now `493e8743…`), so the entry is history there (REVIEW_STATUS.md).
  - Bringing the entry to `release/1.0` is the owner's decision. Agents do not edit the ledger and do not push to the release branch.
- REVIEW_STATUS.md already names that entry and its scope. The documentation discrepancy the directive raised was resolved before this report. One small drift is left in an owner-only file: the header comment of `docs/reviews/LEDGER.toml` still names `scripts/check_review_gates.py`, which on `dev/2.x` is now `cargo xtask review-gates`.

## 6. Features outside 1.0: conditions before each may ship or become default

None of these is in the 1.0 contract. Each stays off by default, labelled experimental, until its conditions hold.

| Feature | Conditions (source) | State today |
|---|---|---|
| `experimental-signing` (attest, verify) | G-CRYPTO review of `attest.rs` and `cmd/attest.rs`, and the 10-01 review explicitly approving it (PLAN_1.0 10-01); AQ-11 and AQ-12 G-CRYPTO packet before any change | Implemented. An AI review of 2026-12-23 examined the packet and the code and asked for changes; the owner approved them, and they were made on 2026-12-24. The new code is not reviewed |
| `experimental-helpers` on by default | The independently adjudicated corpus v2 meets the applicable gates and review (directive) | Off; corpus v2 has no label and no labeller ([review/CORPUS_V2_HANDOFF.md](review/CORPUS_V2_HANDOFF.md)) |
| `experimental-ai` | G-SEC review of `ai/mcp.rs`, `ai/user_configs.rs`, `ai/callsite.rs` | Tested locally; no review |
| `experimental-data-policy` | G-SEC review of `data/format.rs`, `resolve.rs`, `engine.rs`, `fixture.rs`, `replay.rs` (including the FP-6 change); the formal plan's open items ([FORMAL_VERIFICATION_PLAN.md](FORMAL_VERIFICATION_PLAN.md)); prompt-derived content tags off in the first production profile | Tested locally; bounded checks E-1 to E-6 pass; no review |
| Gateway, vault, signing service, new cryptographic constructions | P0a approvals, then the item-specific G-CRYPTO and G-SEC approvals; no production customer data before P0b ([PLAN_2.0.md](PLAN_2.0.md)) | Design only; nothing implemented, as required |

## 7. Negative controls

- **The release gates fail on missing reviews.** Both `--release` checks exit 1 at both commits today (R-16, R-17). They are run by the release checklist ([RELEASING.md](RELEASING.md#per-release-checklist), step 3), and the release workflow cannot publish without the owner.
- **A review is bound to content.** Section 5 is itself the control: the 2026-12-13 entry matches rc.1's snapshot and not `dev/2.x`'s, and the gate tool reports the latter as "changed since the review" (REVIEW_STATUS.md).
- **No agent can produce acceptance.** Tags are refused to this session's pushes. `docs/review/1.0-signoff.md`, the ledger and the `release` environment are owner-only, and none was touched.

## 8. Known limitations

- The local states rest on runs by agents on one Linux container: `verify.sh --full` at `ee99a9a` (2026-12-08) for rc.1, and `scripts/verify.sh` (without `--full`) at `094a5df` for `dev/2.x`. `--full` (full ACVP sets, OpenSSL 3.5 and the corpus) passed on `dev/2.x` at `f8f01a7` on 2026-12-22 ([CI_FUZZING_RECOVERY_REPORT.md](CI_FUZZING_RECOVERY_REPORT.md) section 1).
- R-8 and the least-privilege claim come from reading `release.yml`, not from a run.
- Section 4 surveys what exists by name and test file. It does not measure how much of each parser the exhaustion tests reach.
- The matrix holds no performance, fuzz or interop measurement made for it, except the release-gate runs of section 3 and the hash comparison of section 5.

## 9. Owner decisions, in order

1. **Which candidate is reviewed:** decided 2026-12-21: `dev/2.x`. The packages of deliverable 9 pin `f6698601fe75…` since 2027-01-01 (before, `e7f854c1f1f9…`, `69b9e4f06453…`, `a26df3723c43…`, `f087e3f14ce0…`, `c25981670c28…`, `ace308acb415…`, `540d04163e3c…`, `a05e15049370…`, `876d2dd5b7ce…`, `c2c2a5e2e8f4…`, `97dccee2a2c9…`, `22909f2eacc2…`, `51814f58459c…`, `6edadcd89b45…`, `b6f67ba5c9fd…`, `7691e3bca143…`, `328392d74648…`, `cfbac697ac59…`, `e2684aded1dd…`, `fac40d1c7a24…`, `4cfb9218338a…`, `6ee797e44922…`, `f8f01a7eace4…` and `3e65cd27b3c3…`). A release from that content needs a new rc cut from it; reviews of these hashes do not count for `1.0.0-rc.1`'s 21 differing paths.
2. **The 2026-12-13 ledger entry on `release/1.0`:** whether to bring it to the release branch, where it matches.
3. **CI:** billing (CI-1), the runner (CI-2, CI-3) and the default branch (CI-5), then the rc.1 tag for the rehearsal (R-9, R-14).
4. **Fuzzing campaign** (R-4), on the workers the owner lists in `fuzz/WORKERS.toml`. ComputeMesh hours do not count (decided 2026-12-22); a campaign there is prepared for bug discovery, not run ([fuzz/COMPUTEMESH_CAMPAIGN.md](../fuzz/COMPUTEMESH_CAMPAIGN.md)).
5. **Reviewers:** a cryptographer and a security reviewer named for 10-01; a person for the 15 timeline entries, or removing the packs from 1.0 (R-17).
6. **Mutation testing** (A-6): whether it is required for the next release, and its scope.
7. **External security assessment:** whether 1.0 needs one (packet section 12).

Gates unchanged: P0a, P0b, G-SEC and G-CRYPTO. The ledger, `release/1.0`, the sign-off and the tags are untouched.
