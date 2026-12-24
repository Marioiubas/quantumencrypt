# Noetform integration specification (P6)

Status: **proposed specification, unapproved.** It describes how AegisQ is meant to work with the other Noetform components. It builds nothing, approves nothing and changes no review gate. Every interface below that touches the gateway, the vault, the ledger or cryptography stays behind P0a, G-SEC and, where it applies, G-CRYPTO ([docs/review/P0A_HANDOFF.md](review/P0A_HANDOFF.md)). An agent wrote this document. It is not an independent review of any component, and it does not count as one.

Roadmap item: P6 in [AEGISQ_TRUST_MASTER_ROADMAP.md](AEGISQ_TRUST_MASTER_ROADMAP.md). It covers one rule: **no component may override a deny from another mandatory authority.** The effective authorization is the intersection of the authorities' decisions, and the effective obligations are their union.

## 1. Components as surveyed

Each repository was read once at the commit below, on 2026-12-19, read-only. Nothing was built or run in them. "State" summarizes what each repository says about itself, checked against its code where a claim matters below. It is not a measurement.

| Component | Repository, commit | What it is | State | Role in a Noetform decision |
|---|---|---|---|---|
| AegisQ | Marioiubas/quantumencrypt `dev/2.x` | Cryptographic inventory scanner (1.x). Experimental AI discovery and data-policy engine (`aegisq-policy::data`, UNREVIEWED). | 1.x CLI built. The data-policy engine is experimental. Gateway, vault and ledger are not built (gated). | Mandatory authority for data processing and cryptographic policy, **once approved**. Until then, evidence only. |
| IntelligenceOS (Noetform Studio) | Marioiubas/intelligenceos `cc06e28` | Control plane: model registry, evaluations, an OpenAI-compatible gateway with a location and data-class check, a hash-chained ledger, CI gate, MCP. Its README names the product Noetform. | One Rust crate of about 7.6k lines, plus a TS frontend. Pre-1.0. | Orchestrator and composer. Holds the request path, so it must apply every mandatory authority and relax none. |
| Sandbox (agent broker) | Marioiubas/sandbox `1893840` | Egress and credential broker plus OS sandbox for AI agents. Every network, L7, git and MCP action is decided by Cedar. | Rust workspace of about 48k lines. M0 and M1 built, M2 in progress. | Mandatory authority for process, filesystem, network and credential use. |
| CodeProof | Marioiubas/codeproof `6682300` | Evidence-based verification and an acceptance gate (Accept, Block or Escalate). Signed decisions and approvals. | Rust, about 80k lines including tests. v0.34, pre-1.0. | Mandatory authority for release acceptance. Imports AegisQ JSON today. |
| ComputeMesh | Marioiubas/computemesh `4108eea` | Batch-job cluster (`cmesh`): a coordinator plus TLS-pinned workers. | Rust, about 27k lines. v1.2.1. | Executor. It makes placement decisions, not authorization decisions. **Not a trust boundary** (see C-5). |
| NeuralSurgeon | Marioiubas/neuralsurgeon `ccb263f` | Recorder, diagnostics and live "surgery" for neural network training. | Python, 0.1.0.dev0, alpha. | Advisory. Its findings and surgery policy are not mandatory authorities. |
| Chronos | Marioiubas/chronos `256022f` | Deterministic discrete-event simulation laboratory (a student project). | Java, v0.1: a scheduler only. | None in production. Possibly an offline source of failure scenarios later. |
| Constellation | Marioiubas/constellation-phase0 `e17169a` | Phase 0 feasibility study for splitting rendering across two GPUs. | Python simulators, plus a probe that has not been built. Simulation results only. | None. It is unrelated to data or cryptographic policy and is listed because the owner named it. |

Four of the eight repositories do not mention AegisQ at all: ComputeMesh, NeuralSurgeon, Chronos and Constellation. The ones that do are IntelligenceOS, Sandbox and CodeProof. IntelligenceOS's target architecture (`context2.md`, section 3) already states the rule this document specifies: Sandbox and AegisQ "denials compose restrictively. Neither overrides the other". It also labels that architecture "not a diagram of verified current calls".

## 2. The composition rule

### 2.1 Authorities

A **mandatory authority** is a component whose deny must stop an action of its kind. An **advisory source** produces evidence that a mandatory authority may read. An advisory source can never allow anything on its own.

| Action | Mandatory authorities | Advisory sources |
|---|---|---|
| Data leaves for an AI provider or tool (gateway request, evaluation traffic, agent egress) | AegisQ data policy (when approved), Sandbox (agent egress), IntelligenceOS route policy | AegisQ scan and AI inventory |
| A process runs with credentials or network access | Sandbox | CodeProof, NeuralSurgeon findings |
| A model, deployment or release is accepted | CodeProof gate, IntelligenceOS deployment policy | AegisQ reports, NeuralSurgeon findings, Constellation and Chronos results |
| Cryptographic key use (signing, KMS) | AegisQ cryptographic policy (G-CRYPTO gated), the KMS's own policy | AegisQ inventory |
| Work is placed on machines | none (ComputeMesh decides placement, not permission) | ComputeMesh eligibility |

### 2.2 Combination

For one action, let the mandatory authorities that apply be A1..An, each returning a decision Di.

1. **Every applicable authority must answer.** A missing, unreachable, timed-out, unparseable or wrong-version answer is a deny. Fail closed.
2. **Outcome.** Each outcome is first mapped into the common lattice in section 3. The effective outcome is the most restrictive. A deny from any Ai is final for that action. Another authority's allow, an advisory pass, or an approval issued for a different purpose cannot lift it.
3. **Obligations.** The effective obligations are the union of every Di's obligations: required transforms, destination restrictions, credential scope, limits, retention, and the recording of provenance. If two obligations are incompatible, or any obligation cannot be checked as fulfilled, the outcome is deny.
4. **Executability.** An action runs only when the effective outcome allows it **and** every obligation has been fulfilled and verified. `allow-with-transform` is not executable until the transform has run and its result has been checked (code review AQ-04; AegisQ engine constant `aegisq.transform-failed`).
5. **Reroute.** A reroute or fallback to another destination does not inherit the original's allow. Every authority decides afresh for the new destination. It keeps the original destination's protections, and it does not assume the reroute removed them. Its obligations are the union of the new destination's and the original destination's (AegisQ S-10.2, I-24; owner decision 2026-12-20). The same holds for a retry and for a workload relocated to another host.
6. **Lifting a deny.** The only way is the denying authority's own documented mechanism, scoped to that one action. An example is Sandbox's `needs_approval` forbid with `broker approve` (Sandbox ADR-037, ADR-051). No component may lift another component's deny.
7. **Relaxed modes.** Shadow, record, learn and audit modes are not enforcement. While a session runs in one of them, its decisions are not evidence that the action was authorized.

### 2.3 Ownership (owner decision, 2026-12-20)

| Concern | Owner |
|---|---|
| Runtime network egress enforcement, credential brokering | Sandbox |
| Data classification, data-policy decisions, transformation semantics, cryptographic policy | AegisQ |
| Cryptographic key custody | AegisQ or an external KMS |
| Orchestrating the request | IntelligenceOS |
| The semantic decision and the mapping that exports restrictions from it | AegisQ |
| `broker.restrictions/v2` and its enforcement semantics | Sandbox |
| Shared versioned interfaces | `IntelligenceOS/contracts/`, reviewed jointly by both authorities |

AegisQ's proposed gateway integrates with Sandbox rather than duplicating its network and credential broker. That gateway is still gated on P0a.

Workload-persistent restrictions are distinct from request-specific data obligations:
- **Workload-persistent:** the destinations a workload may reach, and its isolation floor.
- **Request-specific:** the transforms and evidence one request's data requires, at one destination or at every destination.

Future evidence that an obligation was fulfilled must bind all of these:
- the exact request;
- the data-part identities;
- the input and output digests;
- the policy digest;
- the final destination;
- the obligations that applied.

No such evidence exists. AegisQ's offline experimental decision format is usable for synthetic integration design only. There is no production decision interface, no enforcement of actual payload transformation and no authenticated transformation evidence. So obligated requests stay denied until those requirements can be verified. P0a, P0b, G-SEC and G-CRYPTO are unchanged.

### 2.4 What composition does not give

- A clean result from every authority is not proof that an action is safe. It means that no applicable rule denied it under the facts each authority saw.
- An authority decides only on the facts it receives. A data class that the client declares (IntelligenceOS today, C-3) or a worker tag that the worker reports about itself (ComputeMesh, C-5) is a claim, not a fact.
- A hash-chained record shows that the recorded rows were not changed after their successors were written, and only if the head is kept somewhere independent. It does not show that every event was recorded, or that any decision was correct. None of the chains surveyed is signed (IntelligenceOS ledger, Sandbox audit store, AegisQ's planned ledger).

## 3. Common outcome lattice

A proposal for mapping each component's outcome, from least to most restrictive. An outcome that cannot be mapped is a deny.

| Lattice | AegisQ data policy (`Outcome`) | Sandbox (`DecisionResult`) | CodeProof gate | IntelligenceOS router | IntelligenceOS evidence `status` |
|---|---|---|---|---|---|
| allow | `allow` | `Allow` in Enforce mode | `Accept` | routed | `pass` |
| allow with obligations | `allow-with-transform`, `reroute` (in `fail-closed` or `transform` mode) | (none) | (none) | (none) | (none) |
| undecided: treat as deny | (none) | (none) | `Escalate`; verify `INCONCLUSIVE` | (none) | `inconclusive` |
| deny | `deny`, or any decision made in `observe` or `warn` mode (N-6) | `Deny`, or any decision made in Record, Shadow or Audit mode | `Block`; verify `FAIL` | `403 policy_denied` | `fail` |
| not a decision | scan and bench reports | evidence export | report.json | (none) | `info` |

Notes:
- Neither IntelligenceOS nor Sandbox has an obligation-carrying outcome today. Until each can carry and enforce obligations, a decision from AegisQ that has obligations must be **denied** wherever it is routed through them (N-4).
- AegisQ's `Decision` (crates/aegisq-policy/src/data/engine.rs) carries outcome, class, categories, transforms, reroute target, rules and waivers. It does not yet carry credential scope, limits or a policy provenance digest, which code review AQ-04 asks for. Section 4's interfaces assume those fields exist, so they wait on that work, which is itself part of the gated data-policy track.

## 4. Interfaces

Each interface has an ID, an owner on each side, a state and a gate. "AegisQ side" means work in this repository. Nothing marked gated is to be built before its approvals are recorded in docs/reviews/LEDGER.toml by the owner.

### I-1 AegisQ → Sandbox: restriction overlay (`broker.restrictions/v2`)

- **Exists on Sandbox's side, proposed.** ADR-058 (Marioiubas/sandbox, branch `phase4-restrictive-composition`, corrected 2026-12-20 at `812a933`) is a versioned successor to ADR-052's `broker.restrictions/v1`, which keeps its meaning. A v2 overlay has three parts:
  - **`persistent`** holds workload-persistent restrictions: the allowed destinations and an isolation floor. They bind every request, retry, reroute, fallback and relocation.
  - **`destinations`** holds destination-bound obligations (transforms per category and data part, required evidence). They close their destination (`transform_required`), because the broker applies no transforms and verifies no evidence.
  - **`request`** may appear only in restrictions that a `broker exec` request carries. It holds request-specific obligations, which close every destination. It also holds `rerouted_from`: if a destination a rerouted or fallen-back request was first bound for carries obligations or evidence in any composed overlay, every destination is closed for that request.

  Restrictions travel with the workload in its `broker exec` request. A host overlay takes effect only after the host user approves its exact digest. Only `stage: static` over `data: synthetic` is accepted.
- **AegisQ side:** the export mapping from AegisQ's decision is AegisQ's to own, and it is not built. Overlays are hand-written static files over synthetic data. The mapping would come from `aegisq policy resolve` (the effective policy) and per-part `obligations` (AQ-02(b)). **Gated** on P0a and G-SEC.
- **Shared contract:** proposed under `IntelligenceOS/contracts/restrictive-composition` (Marioiubas/intelligenceos, branch `contracts/restrictive-composition`, `2b8effc`), for joint review by AegisQ and Sandbox. It has negative fixtures for reroute, fallback, relocation, missing evidence, mismatched payload and undeclared reroute, and every one denies. An agent wrote it; it is unreviewed.
- **Required before use:**
  - **C-1:** an absent overlay must be a deny wherever one is required (see section 5).
  - **The orchestrator declares reroutes.** The broker cannot link a connection to data meant for another destination. IntelligenceOS must name the original destinations in `request.rerouted_from` on every reroute and fallback, and carry the restrictions on every retry and relocation. An undeclared reroute breaks the contract, and the broker does not detect it.
  - **Mapping is lossy.** The broker has no data-class facts, so a per-host list cannot express "this host for `internal` only". The export must list only destinations that the policy allows for the **highest class the session can carry**. Without a declared bound, that is the highest class in the policy, and the export is the empty list if no destination allows it.
  - The overlay is unsigned (ADR-058 open question 3). Signing it is G-CRYPTO work. Until then, the integrity check is the host user's digest approval.

### I-2 AegisQ → IntelligenceOS: evidence envelopes

- **Exists on IntelligenceOS's side.** `schemas/evidence-envelope.v1.schema.json` and `intelos ingest envelope`. `aegisq` is a known `source`, with the example kind `pq_readiness`.
- **AegisQ side:** not built. It is not gated, because it only reshapes existing 1.x reports. Proposed mapping:
  - A scan is `info`, or `inconclusive` when it skipped files, hit limits or reported warnings. A partial inventory cannot show that something is absent.
  - **Required (owner, 2026-12-20):** a scan report whose `coverage.complete` is false (`coverage.evidence_status` is `inconclusive`) is `inconclusive` at best, never `pass`, whatever its findings and whatever its `coverage.gate` says. `--allow-incomplete` changes only AegisQ's exit status, and a gate outcome of `inconclusive` is not a pass. The only exception is an acceptance requirement established independently of the scan (by the owner of the acceptance policy, not by the scan's flags or the pipeline that ran it) that explicitly accepts the declared `coverage.scope`, and its exact coverage failures, for that subject. A report with no `coverage` object (an older AegisQ, or `probe`) gives no completeness evidence and is `inconclusive` for any claim of absence. The inventory feed (`scan --inventory-feed`, experimental) has one record per finding and no completeness information, and an incomplete scan with no findings writes an empty feed: IntelligenceOS must never infer absence from the feed, only from a scan report's `coverage`. Adding a scan-level record to the feed is a change to its design (docs/design/aibom.md, section 5) and is not made here.
  - A policy check that did not pass is `fail`.
  - A known-answer or size check is `pass` or `fail`, and a fully skipped bench is `inconclusive`.
  - `detail.binds` names the scanned commit and the report's SHA-256, so the evidence goes stale when either changes.
- A `pass` envelope is evidence that a stated check passed. It is not an authorization, and IntelligenceOS must not route a request on it.

### I-3 AegisQ → CodeProof: report import

- **Exists on CodeProof's side.** `src/accept/import/aegisq.rs` reads AegisQ JSON with `schema_version` 1 (scan, probe, policy-check, bench-kat, bench-sizes, diff). It refuses CBOM and SARIF. Its mapping matches I-2: only AegisQ's own gates produce `fail`, and partial results are `inconclusive`.
- **Required (owner, 2026-12-20):** CodeProof applies the I-2 rule for incomplete discovery evidence. A scan report whose `coverage.complete` is false is `inconclusive` at best and never yields Accept on its own, regardless of its findings, its `coverage.gate` outcome or the exit status of the run that made it. It may count toward Accept only where an acceptance requirement established independently of AegisQ and of the pipeline explicitly permits the declared `coverage.scope` with those coverage failures. Declared `scope_exclusions` are part of what the requirement must accept: a path excluded by `--exclude` is not evidence about that path.
- **Gap (C-9):** the importer predates `coverage` (added in 1.1.0-dev) and does not read it, so it cannot yet tell a complete scan from an incomplete one with the same findings.
- **Gap (C-6):** the importer verifies no signatures. AegisQ's signed reports (`aegisq attest`) are G-CRYPTO gated, and their review asked for changes (AQ-11, AQ-12). Until approved, a signature on an AegisQ report must not be read by CodeProof, or by anyone else, as authorization. Even when approved, a valid signature shows who produced the bytes, not that the producer was entitled to decide (code review, section 3).
- **AegisQ side:** keep `schema_version` 1 stable (docs/STABILITY.md). Any breaking change needs a version bump that CodeProof refuses until it is supported.

### I-4 IntelligenceOS gateway → AegisQ data-policy decision

- **The central interface. Gated:** gateway work waits on P0a and its own approval. The data-policy engine is UNREVIEWED.
- **Today:** IntelligenceOS routes on a client-declared data class and a location check. It has no allow-with-transform outcome, no obligations and no hook for an external authority. AegisQ "is not involved yet" (IntelligenceOS docs/THREAT_MODEL.md).
- **Required properties, all to be met before any production data passes through:**
  1. The gateway sends AegisQ the engine's `Facts`: principal, scope, operation, destination, parts with source facts and detector **counts**, session taint, drift, counters. It sends no content.
  2. The data class comes from detection and connector labels, not from the caller. A caller's label may only raise the class (the AegisQ engine already treats asserted labels that way).
  3. The gateway forwards nothing until authentication, every mandatory decision, every required transform and a durable intent record have all succeeded. A failed intent or audit write is a deny (C-2).
  4. Evaluation traffic, streaming responses and MCP calls go through the same decision path (C-4).
  5. An unreachable, slow or version-mismatched AegisQ is a deny.
  6. Prompts, responses and secrets never appear in decisions, logs, the ledger or error text. Prompt-derived content tags stay disabled in the initial production profile.

### I-5 ComputeMesh: execution and keys

- ComputeMesh sends a job's command, environment and inputs in plaintext to whichever eligible worker the scheduler picks. It keeps them unencrypted in `state.db` and the artifact store. Eligibility rests on hardware and tag claims that workers make about themselves. Tasks inherit the worker's environment apart from `CMESH_*` (computemesh docs/security-model.md, src/worker.rs).
- **Rule (standing):** production cryptographic keys, and credentials that can reach them, are never given to the general-purpose ComputeMesh worker pool. This includes `--env`, `--input`, inherited environment and artifacts. Under the current design no tag, flag or pool can make that safe, because worker tags are not a security boundary.
- Workloads that need credentials run through Sandbox (`broker.exec/v1`, ADR-050, whose first consumer is ComputeMesh's broker backend), so credentials are attached by the broker after authorization and never enter the task.
- AegisQ scans may run as ComputeMesh jobs: they need no secrets, and their output is evidence. Because a worker can fabricate its results, a scan result from a ComputeMesh worker is `inconclusive` until it is rerun or bound to an attested runner (CodeProof already marks such results `worker_attested: false`).
- **Fuzzing evidence** (2026-12-22). A campaign's ledgers (`fuzz-run-hours.json`) are claims. CodeProof judges them with its own code, `codeproof import fuzz-campaign` (proposed on its branch `claude/fuzz-campaign-evidence`, not merged), and reads none of AegisQ's totals or verdicts. The caller supplies what decides: the implementation digest ([CANDIDATE.md](CANDIDATE.md)), the required targets, the trusted workers and GitHub's job records. Outcomes: `pass` when every required target has its measured hours; `fail` when any crashed at that implementation; `inconclusive` otherwise, including for a target no ledger names. Hours a ComputeMesh worker reports about itself are shown and never counted. Neither tool's result overrides a denial of the other.

### I-6 NeuralSurgeon

- **No interface with AegisQ.** NeuralSurgeon's MCP surgery policy (`mcp.py`) applies only on the MCP path. The HTTP route and the control inbox bypass it, so it is advisory, not a mandatory authority. Its review pause continues training on timeout by default (`recorder.py`, `on_timeout: "continue"`).
- AegisQ's AI discovery (`scan --ai`) can inventory NeuralSurgeon's model and Hugging Face usage as for any repository. That output is advisory.

### I-7 Chronos

None in production. IntelligenceOS's architecture describes it as an offline research tool, not a production dependency. It has no time, ordering or ledger authority, and none should be assumed. Later it could generate counterexamples for the revocation and ledger state machines planned under P3, as test input.

### I-8 Constellation

None. Its gates (G1, G2) concern GPU rendering feasibility and are unrelated to this policy.

### I-9 Shared contract: authority composition (`contracts.authority-composition/v0`)

- **Proposed, unreviewed, synthetic only (2026-12-21).** It lives under `IntelligenceOS/contracts/authority-composition` (Marioiubas/intelligenceos, branch `contracts/restrictive-composition`, commit `81b60101b20a9492ef230309c9232b92bee238d34c64d7f9df0140390d57618c`). It is the companion of the restrictive-composition contract (I-1). It states how the orchestrator combines the decisions of every mandatory authority for one action into one effective decision, following section 2.2. It takes effect only after joint review by the authorities it names. An agent wrote it.
- **Fixtures:** 19 static synthetic cases.
  - **Decisions and precedence:** a successful decision; deny precedence in both directions; a deny that a fallback does not route around; relaxed modes.
  - **Bad or missing answers:** missing, unreachable, unknown-version and unmappable answers; a stale policy digest.
  - **Reroutes and obligations:** conflicting authorities; reroutes decided afresh and keeping their obligations; obligation preservation; partial transformation.
  - **Evidence and acceptance:** unverifiable and mismatched evidence; evidence that is not authorization; a CodeProof escalation.

  Only the successful case is executable. No authentication of fulfilment evidence is recognised, so every obligated action denies (N-4).
- **Tests there:** a reference composer written from the contract reproduces every fixture. Twelve deliberately flawed composers (ignore a missing authority, least restrictive wins, trust relaxed modes, skip the digest, and others) each disagree with at least one fixture.
- **AegisQ side** (built, test-only):
  - AegisQ's answers in the fixtures are copied unchanged from `examples/noetform/aegisq-answers.json` at commit `ed487e4950aeb5876611abb8b0e8586057a4542787835b3bfde186adb0f6aeeb`. That file is the output of `aegisq policy test` over `examples/noetform/aegisq-answers.fixtures.toml` against the example org policy (sha256 `953b5e08…`).
  - `crates/aegisq-cli/tests/noetform_contract.rs` keeps the file equal to the engine's output, byte for byte. It also checks the contract's lattice mapping, with negative controls.
  - An engine change that changes an answer fails that test until the file and the contract fixtures are regenerated together.
  - **The file changed on 2026-12-24, and the contract's fixtures have not been regenerated yet.** A redaction no longer lowers the class of a staff record (P0Ab-1), so the cases with a transform are about a list of e-mail addresses now, and each answer has a new policy digest. Until they are, the fixtures in IntelligenceOS hold the answers of the commit above.
- **What it does not show:**
  - The Sandbox, router, CodeProof and deployment answers are hand-written in the shape the contract assumes. No component emits the contract today.
  - Agreement between the two repositories is checked by the pinned commit and SHA-256, not by a test that reads both.
  - Passing fixtures say nothing about any running system.
- **Not gated:** it builds no gateway, transformation or signing. Using it for real requests is I-4, which stays gated on P0a and G-SEC; evidence authentication stays gated on G-CRYPTO.

## 5. Gaps found in the surveyed repositories

These were found while reading other repositories for this specification. They are not fixed here. Each was filed as an issue in its repository at the owner's request (C-1 to C-7 on 2026-12-19, C-9 on 2026-12-20), and each repository's owner decides on the fix. Each is a place where composition as specified in section 2 would not hold today.

| ID | Component | Gap | Where | What section 2 needs | Issue |
|---|---|---|---|---|---|
| C-1 | Sandbox | A missing `restrictions.json` means no overlay; only a present but invalid file fails closed. An AegisQ restriction that was never delivered is silently absent. | `code/crates/brokerd/src/restrictions.rs:1-17` | A setting that makes the overlay required, so its absence refuses every session. | [Marioiubas/sandbox#2](https://github.com/Marioiubas/sandbox/issues/2) |
| C-2 | IntelligenceOS | A failed audit write is printed to stderr, and the request proceeds. | `src/gateway.rs` (audit append) | A failed durable record denies (I-4.3). | [Marioiubas/intelligenceos#9](https://github.com/Marioiubas/intelligenceos/issues/9) |
| C-3 | IntelligenceOS | The data class is declared by the client; untasked requests skip the evaluation check by default. | `docs/THREAT_MODEL.md`; `src/spec.rs` defaults | Class from detection (I-4.2); defaults that fail closed. | [Marioiubas/intelligenceos#10](https://github.com/Marioiubas/intelligenceos/issues/10) |
| C-4 | IntelligenceOS | Evaluation traffic is sent to providers with no data-class check, and streams pass uninspected. | `src/eval.rs`, `src/gateway.rs` | One decision path for every egress (I-4.4). | [Marioiubas/intelligenceos#11](https://github.com/Marioiubas/intelligenceos/issues/11) |
| C-5 | ComputeMesh | Plaintext secrets to workers and at rest; self-reported worker claims; inherited environment passed to tasks. | `docs/security-model.md`, `src/worker.rs` | Never a key holder (I-5). | [Marioiubas/computemesh#10](https://github.com/Marioiubas/computemesh/issues/10) |
| C-6 | CodeProof | The AegisQ importer verifies no signatures; policy-digest pinning and signed evidence are optional by default. | `src/accept/import/aegisq.rs`, `src/accept/gate.rs` | Required digest and signature checks in the Noetform profile, once AegisQ signing is approved (I-3). | [Marioiubas/codeproof#46](https://github.com/Marioiubas/codeproof/issues/46) |
| C-7 | NeuralSurgeon | The surgery policy is bypassed by the HTTP route and inbox; the review pause continues on timeout. | `server.py`, `surgery.py`, `recorder.py` | Treated as advisory only (I-6); `on_timeout: "stop"` if it is ever relied on. | [Marioiubas/NeuralSurgeon#10](https://github.com/Marioiubas/NeuralSurgeon/issues/10) |
| C-8 | All | Four decision vocabularies and no obligation field outside AegisQ. | section 3 | The lattice in section 3, with "unmapped means deny". | (this document) |
| C-9 | CodeProof, IntelligenceOS | Neither reads AegisQ's `coverage` (new in 1.1.0-dev): an incomplete scan with no findings can be read as a pass. | `src/accept/import/aegisq.rs` (CodeProof); the AegisQ envelope mapping (IntelligenceOS, not built) | `coverage.complete: false` maps to `inconclusive` at best, unless an independently established acceptance requirement permits the declared scope (I-2, I-3, N-13). | [Marioiubas/codeproof#48](https://github.com/Marioiubas/codeproof/issues/48), [Marioiubas/intelligenceos#14](https://github.com/Marioiubas/intelligenceos/issues/14) |

## 6. Invariants

Indexed, with their status, in [SECURITY_INVARIANTS.md](SECURITY_INVARIANTS.md) (section N); the adversarial test matrix for discovery is [COMPLETENESS_MATRIX.md](COMPLETENESS_MATRIX.md). Each will need a test that fails when the invariant is broken. None is tested across components yet.

- **N-1** A deny from any applicable mandatory authority stops the action. No other component's output lifts it.
- **N-2** A missing, late, malformed or unknown-version answer from a mandatory authority is a deny.
- **N-3** Effective obligations are the union. An incompatible or unverifiable obligation is a deny.
- **N-4** No obligated outcome (`allow-with-transform`, `reroute`) executes through a component that cannot carry and enforce its obligations.
- **N-5** A reroute or fallback is decided afresh by every authority for its new destination. It keeps every protection of its original destination: obligations accumulate by union. Sandbox side: ADR-058 `request.rerouted_from`. AegisQ side: S-10.2, I-24.
- **N-6** Relaxed modes (record, shadow, learn, audit) never produce authorization evidence.
- **N-7** No application data leaves before authentication, every mandatory decision, every transform and a durable intent record have succeeded.
- **N-8** No production cryptographic key, or credential that reaches one, is given to the general ComputeMesh worker pool.
- **N-9** No prompt, response or secret appears in a decision, log, ledger row, evidence envelope or error text.
- **N-10** Evidence is not authorization: a `pass` envelope, a signed report or an Accept verdict grants nothing beyond what its own authority decides.
- **N-11** No record is described as proving that every event was captured or that a decision was correct.
- **N-12** Probe-only certificate behaviour (the probe's record-only verifier) has no dependency path into any gateway component.
- **N-13** Incomplete discovery evidence is never a pass. An AegisQ scan whose coverage is incomplete is `inconclusive` at best in every consumer, whatever its findings, flags or exit status, unless an acceptance requirement established independently of the scan explicitly permits its declared scope. A clean scan is not proof that a system is secure in any case.

## 7. Order of work

1. **Not gated, AegisQ side:** I-2 envelopes from existing 1.x reports, and keeping I-3 stable. These change no security decision.
2. **Gated on AQ-04 and the data-policy review:** the complete `Decision` (credential scope, limits, provenance digest), then I-4's request and response schema as a specification.
3. **Gated on P0a and G-SEC:** the I-1 overlay export, and any I-4 code. Until then, I-1 is static synthetic overlays plus the shared contract's negative fixtures.
4. **Gated on G-CRYPTO:** signing of the overlay, the reports and the ledger.
5. **Other repositories, by their owner:** C-1 to C-7, and C-9.

## 8. Decisions needed from the owner

1. Answered 2026-12-19: gaps C-1 to C-7 are filed as issues in their repositories (section 5).
2. Answered 2026-12-20 in part (section 2.3). AegisQ owns the semantic decision and the export mapping, and Sandbox owns `broker.restrictions/v2`. Shared versioned interfaces live under `IntelligenceOS/contracts/` with joint review, so no single authority can change them. Who owns the common lattice of section 3 is not yet named.
3. The session class bound for I-1 (section 4): per session, per workspace, or the policy-wide maximum.
4. Whether Chronos and Constellation belong in Noetform at all. Neither is a policy or execution component today.
5. Answered 2026-12-20: C-9 is filed in Marioiubas/codeproof and Marioiubas/intelligenceos (section 5).
6. (2026-12-21) The I-9 contract maps AegisQ's `warn` mode to deny, as a relaxed mode (N-6). Section 3 had listed it under allow with obligations, and has been changed to match. This is more restrictive. Please confirm, or say which way it should go. The other open questions of I-9 (who owns the lattice, a policy digest inside AegisQ's decision, and whether the router carries obligations) are in the contract's README, section 8.
