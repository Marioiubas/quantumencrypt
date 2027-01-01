# AegisQ trust master roadmap

Status: PROPOSED, agent-written, UNREVIEWED. It approves nothing and records no review. It sits beside [PLAN_1.0.md](PLAN_1.0.md), [PLAN_2.0.md](PLAN_2.0.md) and [REVIEW_GATES.md](REVIEW_GATES.md) and does not replace them: where they differ, they win.

The aim is a tool whose security claims hold up under independent scrutiny, not the largest feature set. A clean scan is never evidence that a system is secure, and an incomplete scan or an unknown asset is never treated as safe.

## How status is stated

Every item below carries exactly one of these states. An item moves forward only with the evidence named in its row.

| State | Meaning | Evidence that moves an item here |
|---|---|---|
| Planned | Written down, no code | This document or a plan |
| Implemented | Code on `dev/2.x` | A commit |
| Tested | Tests in the repository pass and fail on the code before the change | `scripts/verify.sh` "all gates passed", a regression test, CI where it runs |
| Independently reviewed | A qualified human, or since 2026-12-23 an AI session other than the author's, reviewed it ([REVIEW_GATES.md](REVIEW_GATES.md#what-counts-as-a-review)) | An owner-written entry in `docs/reviews/LEDGER.toml` (agents never write one) |
| Production-validated | Run on real workloads under controlled deployment | P0b review passed, deployment evidence (section P7) |

Nothing in AegisQ is in the last state today. No path is independently reviewed yet unless `docs/reviews/LEDGER.toml` says so.

## Where things stand (2026-12-17)

### Code review findings AQ-01 to AQ-16

From [the code review of 2026-12-14](review/aegisq-code-review-2026-12-14.md). Every fix is agent-written and unreviewed, and most touch G-SEC paths that need owner ledger entries after human review.

| ID | State | Remaining |
|---|---|---|
| AQ-01, AQ-03, AQ-05, AQ-06, AQ-10, AQ-13, AQ-14, AQ-15, AQ-16 | Tested | Review |
| AQ-02 | Part (a) tested; the same gap for two reroutes to one target (FORMAL_POLICY_SPEC.md FP-1) fixed and tested 2026-12-20 Part (b) built and tested 2026-12-20 as the owner's Option B: obligations per part, with categories and requiring flows, compared by replay ([FORMAL_POLICY_SPEC.md](FORMAL_POLICY_SPEC.md) section 13) | Questions (2) and (3) of section 13 answered as built and confirmed by the owner (2026-12-20); a gateway that carries obligations out does not exist |
| AQ-04 | Tested: effects, waivers, categories, mode, class and rules are compared | Obligations per part are compared since AQ-02(b) (2026-12-20) |
| AQ-07 | Tested: one deadline per handshake and exchange, and four timeouts per target | Review |
| AQ-08 | Tested: the walk and OCI layout reads go by directory handle (`cap-std`), so neither a file nor a directory swapped for a link is followed | `--ai-user-configs` still opens by path with a same-file check; review |
| AQ-09 | Tested: layers, manifests and nested indexes are checked against their digests | The top `index.json` and `docker save` `manifest.json` have no digest to check; registry provenance is out of scope |
| AQ-11 | Built 2026-12-24 after the AI review, not reviewed since | G-CRYPTO: `attest.rs` has "changes requested". A review request went to an outside cryptographer on 2026-12-15; no answer recorded |
| AQ-12 | Built 2026-12-24 but for freshness, not reviewed since | Signer role, freshness, subject and input binding are G-CRYPTO, as above. Revised packet with reproductions and proposed checks: [review/AQ11_AQ12_GCRYPTO_PACKET.md](review/AQ11_AQ12_GCRYPTO_PACKET.md) (2026-12-21, unreviewed) |

### Discovery accuracy

From `tests/corpus/BASELINE.json`, written at 0.6.0-dev. Rerun at `d60854e` on 2026-12-20 ([DISCOVERY_ACCURACY_REPORT.md](DISCOVERY_ACCURACY_REPORT.md)): every count is unchanged, so the syntax analysis that landed since changed nothing on this corpus. Most misses are algorithm names outside an API call, which the rules do not try to match. The rerun also found that files in unsupported languages and vendored directories were dropped from a scan without any mark (DA-1, DA-2); fixed the same day.

| Split | Language | Labels | Precision | Recall |
|---|---|---:|---:|---:|
| train | Rust | 217 | 1.00 | 0.79 |
| train | JavaScript | 107 | 1.00 | 0.10 |
| train | Python | 68 | 1.00 | 0.06 |
| train | Java | 34 | 1.00 | 0.12 |
| train | Go | 22 | 1.00 | 0.14 |
| train | TypeScript | 11 | 0.33 | 0.09 |
| holdout | all | 44 | 1.00 | 0.11 |

The holdout has 44 labels in two languages. No confidence interval can support the proposed targets from it: with 44 labels and 5 hits the 95% Wilson interval for recall is roughly 5% to 24%. The AI corpus is better (holdout recall 0.76 to 1.0 by kind) but also small.

### Fuzzing

From [fuzz/STATUS.md](../fuzz/STATUS.md): 40 targets, 3,127.57 hours recorded, of which 199.73 qualify at the current candidate ([fuzz/QUALIFICATION.md](../fuzz/QUALIFICATION.md)), 0 of 40 at the 24 CPU-hours each that 1.0 needs (960 in all), 16 crashed or failed runs recorded (one on 2027-01-01, two on 2026-12-31 and one on 2026-12-28, all fixed; 9 on 2026-12-23, from five problems that are fixed; 3 on 2026-12-08, each fixed with a regression input). A local smoke run on 2026-12-21 ran every target 120 seconds at `ceee8b1` with no crash ([CI_FUZZING_RECOVERY_REPORT.md](CI_FUZZING_RECOVERY_REPORT.md) section 3.1).

### CI

Diagnosed in [CI_FUZZING_RECOVERY_REPORT.md](CI_FUZZING_RECOVERY_REPORT.md) (2026-12-21):
- GitHub-hosted jobs have been refused for billing since 2026-12-08 (CI-1). Scheduled Fuzz and Perf run from the default branch's workflow files, which still name `ubuntu-latest` (CI-5), so every scheduled run since then has failed without starting.
- The self-hosted runner has been offline since 2026-12-14 18:45 UTC (CI-2). **Changed on 2026-12-22:** the repository is public and every workflow names GitHub-hosted runners. CI passed at `a82e419` that day, all 10 jobs, on Linux.
- Fixed in this repository: a probe test race (CI-4), the fuzz README (CI-7) and a stale `fuzz/Cargo.lock`, now checked by verify (CI-9). Billing, the runner, its disk and the default branch are owner actions.

## The tracks

Each track lists its objective, the gate it cannot pass without, and its first concrete steps. Numbers are proposed targets, not claims.

### P0: Release closure

Objective: every authorized part of AQ-01 to AQ-16 done, CI green, roadmap and docs matching the code.

1. AQ-02(b) is built as Option B (2026-12-20), with questions (2) and (3) of FORMAL_POLICY_SPEC.md section 13 confirmed by the owner.
2. AQ-08 directory substitution: done with `cap-std` (owner-approved 2026-12-18).
3. Fuzz and Perf moved to the runner CI uses (2026-12-18), on `dev/2.x` only (CI-5). Fail, not skip, when a mandatory tool is missing: checked 2026-12-21 for the Go interop and OpenSSL 3.5 tests (a negative control in CI_FUZZING_RECOVERY_REPORT.md section 4), and verify now fails on a stale fuzz lockfile. Other optional tools were not surveyed. CI itself is not green: it has not run since 2026-12-14 (CI-1, CI-2).
4. Revised G-CRYPTO packet for AQ-11 and AQ-12: the threat (replay, swapped inputs, other signers), the proposed checks, test vectors to be written only after approval. No code before approval. Packet written, unreviewed (2026-12-21): [review/AQ11_AQ12_GCRYPTO_PACKET.md](review/AQ11_AQ12_GCRYPTO_PACKET.md), with 13 reproductions on the pinned code, 12 proposed checks, 8 questions for the reviewer and 15 planned vectors. No code changed.
5. Reconcile branches: `main`, `release/1.0`, `dev/2.x` and the default branch `claude/serene-gauss-gga9t0`; five open dependabot branches.

Gates: G-SEC entries for every changed G-SEC path; G-CRYPTO for AQ-11 and AQ-12.

### P1: Discovery accuracy

Objective, proposed and subject to independently labelled data: precision at least 98% on supported patterns, recall at least 90% on supported cryptographic patterns and 95% on supported critical-risk patterns and AI inventory, reported per language and category with 95% intervals.

1. Rerun both corpora at the current revision and record the results as they are, low numbers included. Done 2026-12-20: [DISCOVERY_ACCURACY_REPORT.md](DISCOVERY_ACCURACY_REPORT.md).
2. Find why recall outside Rust is low: label each miss as unsupported pattern, missing rule, analysis limit (imports, wrappers, constants across files) or label error. First pass 2026-12-20 on the training split (agent triage, holdout not opened): 212 of 264 misses are identifiers outside a call, 37 missing rules, 12 analysis limits, 3 label questions. The missing verify-side, HMAC and hash-constructor rules were added the same day: training recall 0.425 to 0.497, precision 0.991, holdout unchanged (DISCOVERY_ACCURACY_REPORT section 3.3). A classifier defect found on the way, `sha384` read as SHA-3 (DA-4), waits for the G-CRYPTO gate. The algorithm-identifier vocabulary (JOSE, SSH, TLS suite names, Rust and Java constants) followed: training recall 0.898, precision 0.995, holdout still 5 of 44, so the training gain is not evidence of recall on unseen code. A second classifier defect, an OAEP or signature digest size read as the RSA key size (DA-5), was fixed with the owner's go-ahead and awaits human G-CRYPTO review.
3. Grow the corpus with labels written by someone who did not write the rules, in three splits: development, calibration and a held-out set never used for tuning. Prepared 2026-12-20: `tests/corpus/independent/` pins two C packages (one held out, one calibration) and a labelling protocol; the tooling has a calibration split. No label is written yet; a person who has not written rules writes them, and the owner records their independence.
4. Semantic analysis, in order of expected recall gain: cross-file symbol resolution, constant propagation across modules, bounded interprocedural following of wrappers, type-aware API matching, dependency-aware classification. Each lands behind the corpus gate: no language may lose recall or precision. Started 2026-12-20: imported names are resolved to their module within a file (Python, JavaScript/TypeScript, Rust); training recall 0.902, precision 0.995, holdout unchanged. Helper following, in the same file and across files, followed behind the non-default `experimental-helpers` feature: training recall 0.915 with it, and it waits for corpus version 2, relabelled by an independent labeller under the written definition of transitive uses (owner decision 2026-12-20), before it is enabled by default.
5. Report unsupported patterns in the output rather than dropping them, and mark a scan incomplete whenever a file, archive or language was skipped. Files and directories: done 2026-12-20 (DA-1, DA-2; `coverage` in every report with the declared scope, coverage failures apart from declared scope exclusions, and the gate; THREAT_MODEL T46). By the owner's decision of the same day, `--fail-on` fails an incomplete scan, and `--allow-incomplete` lets an advisory run exit 0 without changing the reported coverage. Skips inside archives, image layers and executables: done 2026-12-20 (DA-6, coverage failure `artefact-content`; members in languages without rules count as on disk). An adversarial completeness matrix followed the same day ([COMPLETENESS_MATRIX.md](COMPLETENESS_MATRIX.md), DA-7): shebang scripts, UTF-16 source, notebooks, unread archive formats and scans that analysed nothing no longer read as clean; runtime-selected algorithms are uncertainty records since the owner's decision of the same day (C16); its other open rows (unknown extensions and interpreters, other encodings, the inventory feed) remain. Open: unsupported patterns inside supported languages, and coverage in the inventory feed.

Gate: the targets count only on a held-out set labelled independently.

### P2: Continuous adversarial assurance

1. CI green on every supported platform, testing the release binaries.
2. 24 CPU-hours per fuzz target with no open crash, each crash fixed with a regression input. A planning estimate on two 8-core workers at 80% use is about 69 hours elapsed. That is an estimate, not a scheduled campaign. Only hours measured outside the fuzzer, at the frozen candidate ([CANDIDATE.md](CANDIDATE.md)), on workers the owner lists, count ([fuzz/QUALIFICATION.md](../fuzz/QUALIFICATION.md)).
3. Property-based, differential (against OpenSSL and Go, already in `tools/`), mutation and sanitizer runs, and resource-exhaustion and malformed-input tests for every parser.

Fuzzing finds bugs; it does not show their absence.

### P3: Formal policy correctness

1. FORMAL_POLICY_SPEC.md: the semantics of authorization, classification, transformations, routing, waivers, counters and inheritance as written in the engine, with every point where the code and the design differ. Proposed 2026-12-20: [FORMAL_POLICY_SPEC.md](FORMAL_POLICY_SPEC.md), with differences D-1 to D-11 and findings FP-1 to FP-5 (FP-1, FP-2, FP-4 and FP-5 fixed; FP-3 an observation), and the owner's proposed invariants as I-15 to I-24 with their evidence.
2. Invariants to state and check: a project never widens the org (A_project ⊆ A_org); every mandatory obligation of every applicable decision is kept, and incompatible or unverifiable obligations deny; uncertainty fails closed; a reroute takes the target's full decision.
3. Bounded checks first: Kani on the resolver and transform combination, proptest against the existing reference models, then an SMT encoding of inheritance and obligation conflicts. TLA+ only for revocation and ledger state machines once they exist.

Every formal result states its assumptions and scope and is kept apart from test results.

### P4: Independent review and 1.0

Source snapshots with file hashes, the threat model, regression evidence, corpus reports, fuzz ledgers, interoperability matrices, SBOMs and provenance attestations for qualified human reviewers. Release only after the mandatory gates pass. Agents never write approvals.

### P5: Privacy infrastructure (conditional)

No gateway, vault or G-CRYPTO code before P0a approval and the item's own approval. After approval: an authenticated egress gateway that sends nothing before authentication, policy, transformation and a durable intent record succeed; the probe's record-only certificate verifier unreachable from it by construction (separate crate, no dependency path); external KMS first; reviewed cryptographic implementations only.

Pseudonymization is not anonymization, and post-quantum transport does not stop the provider reading what it receives.

### P6: Noetform integration

Sandbox, ComputeMesh, CodeProof, NeuralSurgeon, Chronos and IntelligenceOS, through narrow interfaces. No component may override a deny from another mandatory authority: the effective authorization is the intersection, the effective obligations the union. The repositories were surveyed on 2026-12-19 (with Constellation, which the owner also named), and the proposed specification is [NOETFORM_INTEGRATION_SPEC.md](NOETFORM_INTEGRATION_SPEC.md): the interfaces, the outcome lattice, invariants N-1 to N-12, and gaps C-1 to C-8 found in the other repositories. Specification only; the gateway, overlay and signing interfaces stay gated. Owner decision of 2026-12-20, recorded in the specification's section 2.3:
- Sandbox owns egress and credential brokering.
- AegisQ owns classification, data-policy decisions, transformation semantics and cryptographic policy.
- Key custody is with AegisQ or an external KMS.
- IntelligenceOS orchestrates.
- AegisQ's gateway integrates with Sandbox rather than duplicating it.

Following that decision:
- Sandbox's ADR-058 (`broker.restrictions/v2`) was corrected so that a reroute keeps its original destination's protections.
- A shared contract with negative fixtures is proposed under IntelligenceOS/contracts/, for joint review.
- Both use static synthetic overlays only, and obligated requests stay denied.

### P7: Production assurance

P0b implementation and deployment review before any production customer data. Controlled deployments, load and failure tests, backup and restore, credential revocation drills, incident rehearsals, measured latency, throughput, memory and classification accuracy.

## Pure Rust

Code the project runs is to be Rust where that is practical. Today that is not so:

| Code | Lines | Plan |
|---|---:|---|
| `scripts/*.py`, `scripts/tests/*.py` (release, corpus evaluation, schema validation, review gates, ACVP vectors, policy packs) | about 7,500 | Rewrite as a Rust `xtask` crate, one script at a time, each checked against the Python output before the Python is removed. Done (2026-12-18): no Python is left in `scripts/` |
| `scripts/*.sh` (`verify.sh`, `build_openssl.sh`) | about 370 | Done: the gates are `cargo xtask verify [--full]`, and `scripts/verify.sh` is a three-line shim that runs it, so the gate command stays the same. `build_openssl.sh` is done too: `cargo xtask openssl-build`; so is the C harness's build script, `cargo xtask openssl-harness` |
| `fuzz/*.py` (ledger, target selection, seeding) | about 1,200 | Into the `xtask`. Done: `cargo xtask fuzz-ledger`, `fuzz-targets` and `fuzz-seeds` |
| `examples/artefacts/*/build.py`, `make_pe.py` | about 550 | Into the `xtask`; they only generate committed fixtures. Done: `cargo xtask artefacts` |
| `tools/providers/openssl35/harness.c`, `tools/providers/go-mlkem`, `tools/interop/go-tls` | about 1,600 | Keep (decided 2026-12-18 after trying the Rust options). They exist to be independent implementations for differential and interoperability tests. A rustls TLS peer would test rustls against itself, since AegisQ's TLS is rustls. A Rust OpenSSL harness would still run OpenSSL's C, and rust-openssl 0.10.82 has no public OSSL_PARAM, KEM or message-signing API, so it would need `unsafe` FFI. The Rust addition that does keep the independence is `tools/providers/libcrux-pq` (libcrux ML-KEM and ML-DSA), which runs more of the vectors than the Go helper |
| Example and corpus sources in Python, Go, TypeScript, Java and C# | — | Keep. They are test inputs for those languages |
| `.github/workflows/*.yml` | — | Keep (GitHub requires YAML); move logic out of them into the `xtask` |

## Decisions needed from the owner

1. AQ-02(b): answered 2026-12-20 with Option B (per part), built, and questions (2) and (3) of FORMAL_POLICY_SPEC.md section 13 confirmed as built.
2. AQ-08: answered 2026-12-18, `cap-std` approved and used.
3. CI: answered 2026-12-22. The repository is public, and every workflow runs on GitHub-hosted runners.
4. Pure Rust: answered 2026-12-18, rewrite all tooling in Rust; for the OpenSSL C and Go harnesses, write Rust versions, test both, and keep or revert each on the evidence.
5. Noetform: answered 2026-12-18; the repositories were named on 2026-12-19. Gaps C-1 to C-7 were filed as issues in their repositories on 2026-12-19. Ownership, composition and the shared-contract location were answered on 2026-12-20 (section 2.3 there). Still open in its section 8: the owner of the common lattice, the class bound of the Sandbox overlay, and whether Chronos and Constellation belong in Noetform.
6. FORMAL_POLICY_SPEC.md FP-2 and FP-4: answered 2026-12-20 (waivers may not authorise unaddressed sources or views; conflicting reroutes deny in every path) and fixed. I-24 resolved 2026-12-20 in the direction the owner's invariant states: a rerouted request carries the transforms its original destination requires as well as the target's (FORMAL_POLICY_SPEC S-10.2, D-11). It only adds transforms.
7. FORMAL_POLICY_SPEC.md FP-6 (found 2026-12-21 by the bounded check at the full bound): answered 2026-12-21 with option (a), a transform flow applies only where it holds on some part, and fixed; the change to `engine.rs` and `resolve.rs` awaits G-SEC review. FP-7 (found 2026-12-22): answered the same day, the resolver's step limit now counts all of its work; the change to `resolve.rs` awaits G-SEC review. Also open: corpus version 2's labeller and the three questions of docs/review/CORPUS_V2_HANDOFF.md section 8.

## Deliverables and their state

| Deliverable | State |
|---|---|
| AEGISQ_TRUST_MASTER_ROADMAP.md | This document, proposed |
| DISCOVERY_ACCURACY_REPORT.md | Proposed, unreviewed: [DISCOVERY_ACCURACY_REPORT.md](DISCOVERY_ACCURACY_REPORT.md), the P1.1 rerun and a first P1.2 triage; coverage defects DA-1 to DA-3 fixed 2026-12-20, DA-9 on 2026-12-22 |
| FORMAL_POLICY_SPEC.md | Proposed, unreviewed: [FORMAL_POLICY_SPEC.md](FORMAL_POLICY_SPEC.md), agent-written from the code; AQ-02(b) built as the owner's Option B |
| SECURITY_INVARIANTS.md | Proposed, unreviewed: [SECURITY_INVARIANTS.md](SECURITY_INVARIANTS.md), with two hygiene tests (2026-12-20) |
| Corpus version 2 handoff | Written: [review/CORPUS_V2_HANDOFF.md](review/CORPUS_V2_HANDOFF.md) and its tooling (2026-12-21); no label exists, no labeller named |
| Formal verification plan and bounded results | Proposed, unreviewed: [FORMAL_VERIFICATION_PLAN.md](FORMAL_VERIFICATION_PLAN.md); bounded checks E-1 to E-6 of the policy engine, which found FP-6 (fixed 2026-12-21 with option (a); the full bound passes since), and E-7 to E-10 (modes, waivers, limits, resolver soundness for one-flow projects; both bounds pass, with negative controls) |
| ADVERSARIAL_TEST_MATRIX.md | Written, unreviewed: [ADVERSARIAL_TEST_MATRIX.md](ADVERSARIAL_TEST_MATRIX.md) (2026-12-21): T1 to T46 mapped to 162 existing tests (more since), 19 rows with a recorded negative control, the policy engine's checks by property, and the gaps. Mutation testing of the policy engine and resolver configured and run: [MUTATION_TESTING.md](MUTATION_TESTING.md) |
| Fuzzing and interoperability evidence | CI and fuzzing recovery report written, unreviewed: [CI_FUZZING_RECOVERY_REPORT.md](CI_FUZZING_RECOVERY_REPORT.md) (2026-12-21). A 120-second smoke run of all 37 targets found no crash; Campaign run 1 found four crashes, run 2 the same four; the first run at the second candidate found one more. Short runs at the third candidate found a panic that a fix had brought in. All of these are fixed; The first long run at the sixteenth candidate was clean, the second found digits that the masking rules left out. Four long runs at the twenty-third ended without a crash (two jobs of the second were lost with their machines), and the fifth found a fault in reading Ruby. The first at the twenty-fourth stopped at a check of its own that was wrong. The first at the twenty-fifth was clean, and the second stopped at another wrong check. The candidate is the twenty-sixth now; 199.73 of 960 hours qualify and 3,127.57 are recorded (2027-01-01). CI moved to GitHub-hosted runners that day. A ComputeMesh campaign is prepared and dry-run locally with negative controls, not submitted; its hours are worker claims and do not count (owner, 2026-12-22) ([fuzz/COMPUTEMESH_CAMPAIGN.md](../fuzz/COMPUTEMESH_CAMPAIGN.md)) |
| Reviewer handoff packets | P0a packet exists. Exact-hash G-SEC and G-CRYPTO packages written, unreviewed: [review/packages/](review/packages/), pinned at `dev/2.x` `f6698601fe75…` (2027-01-01; before, `e7f854c1f1f9…`, `69b9e4f06453…`, `a26df3723c43…`, `f087e3f14ce0…`, `c25981670c28…`, `ace308acb415…`, `540d04163e3c…`, `a05e15049370…`, `876d2dd5b7ce…`, `c2c2a5e2e8f4…`, `97dccee2a2c9…`, `22909f2eacc2…`, `51814f58459c…`, `6edadcd89b45…`, `b6f67ba5c9fd…`, `7691e3bca143…`, `328392d74648…`, `cfbac697ac59…`, `e2684aded1dd…`, `fac40d1c7a24…`, `4cfb9218338a…`, `6ee797e44922…`, `f8f01a7eace4…` and `3e65cd27b3c3…`), with one guide for the RSA and SSH changes C29 to C34, 53 G-SEC and 6 G-CRYPTO paths with a `sha256sum` file. G-CRYPTO packet for AQ-11 and AQ-12 written, unreviewed (2026-12-21): [review/AQ11_AQ12_GCRYPTO_PACKET.md](review/AQ11_AQ12_GCRYPTO_PACKET.md) |
| Release acceptance matrix | Written, unreviewed: [RELEASE_ACCEPTANCE_MATRIX.md](RELEASE_ACCEPTANCE_MATRIX.md) (2026-12-21). Release 1.0 fails its review-gate and timeline-pack release checks at both candidates, and CI, fuzz hours and the release rehearsal are blocked on the owner. 21 of rc.1's 33 gated paths differ on `dev/2.x`, so the owner picks the candidate to review first |
| Frozen candidate | `f669860`, 2027-01-01, the twenty-sixth: corrected checks of two fuzz targets and no change of the product; the twenty-second AI review looked at it and asked for no change of code ([summary](review/ai/2027-01-01-f669860/SUMMARY.md)); before, `e7f854c`, `69b9e4f`, `a26df37`, `f087e3f`, `c259816`, `ace308a`, `540d041`, `a05e150`, `876d2dd`, `c2c2a5e`, `97dccee`, `22909f2`, `51814f5`, `6edadcd`, `b6f67ba`, `7691e3b`, `328392d`, `cfbac69`, `e2684ad`, `98982a7`, `fac40d1`, `00ebf5f`, `4cfb921`, `6ee797e` and `f8f01a7`: [CANDIDATE.md](CANDIDATE.md), checked by verify and CI |
| Distributed fuzzing evidence (long term) | Not started. The owner's objective of 2026-12-22 across Fabric, Evidence and Trust: ComputeMesh "should support independently attributable distributed fuzzing evidence". What is missing is listed in [fuzz/COMPUTEMESH_CAMPAIGN.md](../fuzz/COMPUTEMESH_CAMPAIGN.md) section 5. Any signing of such evidence is under G-CRYPTO |
| Noetform integration specifications | Proposed: [NOETFORM_INTEGRATION_SPEC.md](NOETFORM_INTEGRATION_SPEC.md), specification only, unreviewed |
| Noetform shared-contract proposal and synthetic conformance fixtures | Proposed, unreviewed (2026-12-21): `contracts/authority-composition` in Marioiubas/intelligenceos at `81b60101b20a…`, 19 fixtures with a reference composer and negative controls; AegisQ's answers pinned at `ed487e4950ae…` (NOETFORM_INTEGRATION_SPEC I-9). Awaits joint review by the authorities it names |
| Privacy infrastructure runbooks | Not started: gated on P0a |
