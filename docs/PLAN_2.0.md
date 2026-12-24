# Plan after 1.0: enforceable privacy infrastructure

Produced on 2026-12-08 by a design swarm of agents (architecture, policy, data protection, custody, AIBOM, a threat-model reviewer, a cryptography reviewer and a synthesiser). It is a plan, not a commitment. Decisions marked for the owner have defaults that apply until the owner says otherwise. Nothing in it is built, and nothing in it has had human review.

The designs it schedules are in [docs/design/](design/):

| Design | Covers |
|---|---|
| [privacy-architecture.md](design/privacy-architecture.md) | The one-spine component map, the gateway request lifecycle, wire compatibility, identity, credential brokering, egress patterns, fail-closed semantics, hybrid TLS, deployment model, repository split |
| [data-policy.md](design/data-policy.md) | Data classes, destinations, flows, modes, org -> project inheritance, waivers, taint, velocity limits, kill switch, `aegisq policy test` |
| [pseudonymization-dlp.md](design/pseudonymization-dlp.md) | Redaction, reversible session-scoped pseudonymization, rehydration, detectors, streaming DLP, MCP and tool gating, exfiltration guardrails, RAG |
| [vault-and-ledger.md](design/vault-and-ledger.md) | Credential custody, customer-managed keys, envelope encryption, crypto-shredding, attestation-bound key release (P2), the audit ledger |
| [aibom.md](design/aibom.md) | AI and shadow-AI discovery in `aegisq scan --ai` |
| [privacy-threat-model.md](design/privacy-threat-model.md) | Rows P1 to P100, gaps G1 to G50, inconsistencies X1 to X12, answers to the W1 pre-review |

## Goal

Let a business control how its data is stored, transmitted, accessed and processed, including when it uses external AI infrastructure. Post-quantum encryption protects data in transit and at rest; it cannot stop a conventional AI provider from reading plaintext during inference, because the provider must decrypt the prompt to run the model. So AegisQ grows from a read-only inventory tool into enforceable privacy infrastructure with one spine:

- `aegisq-discovery`: one asset graph, CBOM (crypto) plus AIBOM (AI SDKs, endpoints, MCP servers, vector stores, stray AI keys);
- `aegisq-policy`: one policy engine for crypto posture and data-in-use posture, with org -> project inheritance;
- `aegisq-gateway`: one enforcement plane for AI traffic (identity, egress, hybrid TLS, credential injection, classification, DLP, pseudonymization, taint, MCP gating, fail-closed routing);
- `aegisq-vault`: custody (credential brokering, customer-managed keys, envelope encryption, attestation-bound key release later);
- `aegisq-report`: evidence (reports, AIBOM, policy-test results, audit ledger export and verification).

Three ways to reduce exposure, in wave order: do not send the data (classify, deny, redact, pseudonymize); send it only where it is allowed (declared destinations, pinning, drift detection, egress controls); send it only to hardware that can prove what runs on it (confidential inference, research grade).

## Non-goals

- AegisQ does not make a provider trustworthy. Zero data retention, retention periods, training use and processing region are contractual facts an operator declares. AegisQ pins endpoints and detects drift; it never calls a destination "verified ZDR".
- AegisQ alone does not prevent bypass. A proxy enforces policy only on traffic that reaches it. Prevention needs network and IAM controls outside AegisQ and no provider credentials on workloads; AegisQ adds detection.
- Classifiers and DLP are not exact. Fail-closed decisions rest on provenance labels and taint; content detection is a second line that can only raise a class.
- The audit ledger is evidence that supports an assessment. It is not a "mathematical proof of compliance" and never says that an organisation meets a regulation.
- No hosted service. The gateway and vault are deployed by the customer in the customer's accounts. A service hosted by AegisQ for many organisations stays excluded, as PLAN_1.0 excludes a hosted Studio.
- No new cryptography. AegisQ composes established primitives through maintained libraries, and every composition is a G-CRYPTO proposal until a human approves it.
- MPC and homomorphic encryption are research topics, not deliverables.

## Scale, stated plainly

This is far larger than the 1.0 inventory tool. 1.0 took ten milestones for an offline, read-only CLI. The gateway and vault are an online enforcement plane that holds plaintext and credentials on the request path. Realistic expectations, all to be revised after P0a:

| Wave | What it delivers | Rough duration |
|---|---|---|
| W1 (P0) | An enforceable AI boundary for two provider APIs and MCP over HTTP, with offline policy tooling and AIBOM in the existing CLI | Two to three quarters, of which the offline CLI pieces are the first one |
| W2 (P1) | Deep data control and unified crypto: vault with customer-managed keys, envelopes, rotation, crypto-shredding, more APIs, attachments, RAG controls | Two to four quarters after W1 |
| W3 (P2/P3) | Hardware-rooted privacy in use: attestation-bound key release and confidential inference, design and review first | Open-ended; research grade |

Every wave names an MVP and what it explicitly defers. Anything not in an MVP is not promised.

## P0a and P0b

The owner's P0 is split into two human gates. Agents can prepare for both; they cannot pass either.

**Changed by the owner on 2026-12-23:** an independent AI review counts as much as a human one ([REVIEW_GATES.md](REVIEW_GATES.md#what-counts-as-a-review)). Where this plan asks for a human reviewer, or says that an agent's review never counts, that decision applies instead. It does not cover what is not a review: the assessment of a deployed test system in P0b, and every approval that is the owner's own.

| Phase | What happens | Who | Gate before |
|---|---|---|---|
| **P0a** | Human review of the threat model ([privacy-threat-model.md](design/privacy-threat-model.md)) and the architecture of the five designs: trust boundaries, deployment model, fail-closed semantics, the repository split, and every G-CRYPTO proposal at design level | A named human security reviewer and a named human cryptographer, independent of the authors | Any gateway or vault code. Any code for a G-CRYPTO item |
| **P0b** | Independent review of the implementation and the cryptography: the gateway and vault code, parsers, identity, credential handling, the ledger constructions, and a security assessment of a deployed test system | An independent human reviewer or firm chosen by the owner | Any production customer data passing the gateway |

Rules:

- P0a approval is recorded per design and per G-CRYPTO item, in the same way [REVIEW_GATES.md](REVIEW_GATES.md) records reviews (a named human, exact SHA-256 of the reviewed document, an owner entry in `docs/reviews/LEDGER.toml`). Approval of a design does not approve its implementation.
- Work that needs no new cryptographic construction and only adds to the 1.x CLI can start before P0a (the "buildable now" list below), behind non-default `experimental-*` features, with its own G-SEC reviews.
- Until P0b passes, the gateway is labelled `UNREVIEWED` in its output and documentation, and its documentation says it must not carry production customer data.
- The author's own QA (until 2026-12-23: any agent's review), a passing test suite or a fuzz campaign never counts as P0a or P0b.

## Dependency on the 1.0 release

State on 2026-12-08: version 1.0.0-rc.1 is frozen at commit `5862c1c` and awaits the human review of PLAN_1.0 workstream 10-01. GitHub Actions has refused to start some jobs because of the owner's account billing since 2026-12-08, so CI is blocked; `scripts/verify.sh` is the gate of record until Actions runs again (PLAN_1.0, carried-over rules of v0.6).

How post-1.0 work avoids disturbing a 1.0 fix:

1. **The rc stays where it is.** Nothing in this plan changes anything under `crates/`, `schemas/`, `tests/`, `scripts/`, `CHANGELOG.md`, `README.md` or the review packet until the owner has created a release branch.
2. **The owner creates a release branch** (default name `release/1.0`) at `5862c1c`. Every `1.0.0-rc.N` fix is cut from that branch and lands only there first. Agents do not create this branch; it is an owner action, like tags.
3. **Post-1.0 work lands on a separate development branch** (default `dev/2.x`, created by the owner from the same commit). The version on that branch moves to `1.1.0-dev`.
4. **Fixes flow one way.** A fix landed on `release/1.0` is forward-ported to `dev/2.x` by the lead in its own commit. Nothing from `dev/2.x` is merged into `release/1.0`.
5. **Design documents are the exception.** Files under `docs/design/` and this plan touch no code, schema or test, so they may sit on the rc branch without changing what the reviewer reviews. They are covered by the wording test (`crates/aegisq-cli/tests/wording.rs`), which must stay green.
6. **1.x contract.** Everything that lands in this workspace after 1.0 is a minor, additive change under [STABILITY.md](STABILITY.md): new subcommands, new optional fields, new document kinds. No 1.x invariant is relaxed: private key bodies are never decoded or emitted, `scan` makes no network access, `probe` contacts only allow-listed endpoints, private-key findings cannot be suppressed or waived.
7. **CI first.** Before the first post-1.0 code workstream integrates, CI must run again on GitHub, or the owner must record in writing that `scripts/verify.sh` stays the gate of record (workstream W1-07).

## Where the code lives

Default (owner decision 1): a split, as [privacy-architecture.md](design/privacy-architecture.md) section 13 recommends.

| Track | Repository | Contents | Release |
|---|---|---|---|
| CLI track | This repository, `dev/2.x` | AIBOM in `aegisq-discovery`; the unified data-policy document, resolver, decision engine and `policy lint`/`resolve`/`test` in `aegisq-policy` and `aegisq-cli`; AIBOM and policy-test outputs and, after G-CRYPTO approval, `ledger verify` in `aegisq-report` | 1.x minor releases |
| Enforcement track | A new repository the owner creates (default name `aegisq-gateway`) | `aegisq-gateway` and `aegisq-vault`, with their own threat model (starting from the P-rows), review gates, CI, release keys and versioning | Its own releases, pinned to tagged releases of `aegisq-core` and `aegisq-policy` |

The shared decision engine has one implementation in `aegisq-policy`, used offline by `aegisq policy test` and online by the gateway, so fixture replays are faithful. Library crates stay `publish = false` until the owner decides on crates.io; the gateway repository depends on them by git tag.

## Stability and wording rules for this track

- New CLI features start behind non-default features: `experimental-ai` (AIBOM; promoted to `scan --ai` once reviewed), `experimental-data-policy` (unified policy file, `lint`, `resolve`, `test`), `experimental-ledger` (`ledger verify`). Names are owner decisions. Their output is outside the stability contract and labelled `UNREVIEWED` until reviewed.
- The unified policy document is `kind = "aegisq-policy"`, `schema_version = 2`. v1 rule files and `aegisq.toml` keep loading with the same meaning in every 1.x release. A 1.0 binary refuses a v2 file with exit 2, which fails closed.
- Mode identifiers are `observe`, `warn`, `transform` (the owner's "redact/reroute" step) and `fail-closed`, in every design.
- Threat rows are P-rows in [privacy-threat-model.md](design/privacy-threat-model.md) until integrated. Each P-row becomes a T-row in [THREAT_MODEL.md](THREAT_MODEL.md), or in the gateway repository's threat model, in the same commit as its feature, taking the next free number then.
- The wording rule of 1.0 applies to every new document, report and log line: no claim that anything is "quantum-safe", "compliant", "FIPS validated", "certified", "audited" or "production-ready". Use "supports evidence for" and "helps meet".

## Development workflow

The PLAN_1.0 workflow carries over for the CLI track: the lead integrates, at most two build agents in separate worktrees, a wave scaffold with all dependencies first, tests first, `scripts/verify.sh` before every handback, one logical commit per workstream, lead-only files, hard stops. Additions:

- **Hard stops (added).** Stop and escalate, without proceeding, on: any gateway or vault code before P0a approval of its design; any code for a G-CRYPTO item before its approval is recorded; any change that would let a secret value, a credential, prompt text or response text reach an output, log or ledger field; any change that would weaken a 1.x invariant.
- **Fixtures carry no real data.** Policy-test fixtures, DLP corpus entries and AIBOM fixtures are synthetic. A fixture whose text matches a credential pattern is refused by the parser.
- **Canary tests.** Every workstream that handles secrets or content adds a canary test that runs every output format and fails if a marker, or any 8-character substring of it, appears (as 07-04 did for tfstate).
- **Enforcement track.** The gateway repository adopts the same rules plus its own lead-only files. Its workflow is written when the owner creates it; this plan does not assume it.

## W1: enforceable AI boundary (P0)

**MVP.** A customer-deployed gateway for OpenAI Chat Completions and Anthropic Messages (text only, streaming and non-streaming) and MCP over HTTP (tools only), with mTLS/SPIFFE and OIDC identity required in every mode, credential brokering by reference, provenance labels plus deterministic DLP, `redact`, `drop-field` and deny, the four modes per scope, a persisted kill switch, decision records without content, and the offline policy tooling and AIBOM in the CLI. Reversible pseudonymization and the hash-chained ledger come in W1-late, only after their G-CRYPTO approval.

**Explicitly deferred from W1.** Gemini; OpenAI Responses and Embeddings; file, batch and stateful APIs; provider-executed tools (denied); multimodal parts (rejected); stdio MCP; ML classifiers; fuzzy rehydration; rehydration of format-shaped surrogates; any FPE; the built-in secret store; envelopes; HSM; attestation.

### Buildable now (CLI track; no cryptographic construction; additive to 1.x)

These can start once the owner has created `dev/2.x`. Each is G0 or G-SEC.

#### W1-00-scaffold: Feature flags, clap variants and string/comment distinction (lead)

The lead alone adds the `experimental-ai` and `experimental-data-policy` features, the clap variants and stubs for `scan --ai`, `--aibom`, `--inventory-feed`, `policy lint`, `policy resolve` and `policy test`, and all new dependencies, so Cargo.lock is final for the wave. It also extends the shared syntax layer so endpoint and model rules can match inside string literals while comments stay excluded ([aibom.md](design/aibom.md) AI-00).

Owns: `crates/aegisq-discovery/src/ast/mod.rs` (string/comment distinction), `crates/aegisq-cli/src/main.rs` (variants)  
Depends on: owner creates `dev/2.x`  
Gate: G-SEC (`ast/mod.rs` is a gated path)

Acceptance:
- Every 1.0 golden file (JSON, SARIF, CBOM) is byte-identical without the new flags.
- `cli_contract.rs` pins the new flags; existing pinned help is unchanged when the features are off.
- A comment containing a provider URL produces no string-literal match; a string literal does.

#### W1-01-aibom-model: AI asset model, manifests and outputs

`AiAsset` as an optional top-level `ai_assets` array; manifest rules for Cargo, npm, PyPI, Go and Maven/Gradle (AI SDKs, agent frameworks, vector databases, cloud model SDKs); SARIF rules AQ101 to AQ107; the CycloneDX AIBOM as a separate `--aibom` file; text and Markdown sections that print the limits. Workstreams AI-01, AI-02, AI-07 and AI-08 of [aibom.md](design/aibom.md).

Owns: `crates/aegisq-discovery/src/ai/` (model, manifests), `crates/aegisq-report/src/aibom.rs`, AI golden files  
Depends on: W1-00  
Gate: G0 for the rule tables; G-SEC only where a manifest parser changes

Acceptance:
- Without `--ai`, every output and the published schemas are unchanged; with it, `ai_assets` validates against the regenerated schema as an additive change.
- A 1.0.0 binary still reads a report produced with `--ai` (`diff` and `policy check` ignore `ai_assets`) by test.
- Every AI rule writes a fixed evidence string, never a source excerpt.

#### W1-02-aibom-secrets: AI credentials, endpoints and MCP configuration

Credential patterns and key variable names in source, configuration and `.env` files, recording only provider, pattern ID and location; the endpoint URL normaliser (scheme, host, port only); the MCP configuration parser with a field allow-list. AI-03, AI-04 and AI-05.

Owns: `crates/aegisq-discovery/src/ai/credentials.rs`, `ai/endpoint.rs`, `ai/mcp.rs`, fuzz targets `dotenv`, `ai_endpoint_url`, `mcp_config`  
Depends on: W1-01  
Gate: G-SEC (secret handling; three new parsers of untrusted input)

Acceptance:
- The canary test passes for every output format, including lines that combine an SDK constructor, a base URL and a key.
- Inline `aegisq:ignore` does not suppress a credential finding.
- Userinfo, path, query and fragment never reach output; `env` and `headers` values never reach output.
- Each fuzz target runs 60 s without a crash; threat-model rows (from P77 to P81) land in the same commit.

#### W1-03-aibom-gate: AIBOM policy hooks, corpus and inventory feed

The additive v1 rule-file keys (`match.asset` AI values, `provider`, `host`, `route`, `approved`) and an `[ai]` table with exact hosts only; the built-in `aegisq.ai-credential` rule; the AI corpus with a no-regression gate; the JSON Lines inventory feed for IntelligenceOS (files only, never pushed by `scan`). AI-09, AI-10 and AI-11.

Owns: `crates/aegisq-policy/src/rules.rs` (additive keys), `tests/corpus/labels/ai/`, `crates/aegisq-report/src/feed.rs`  
Depends on: W1-02  
Gate: G-SEC (`rules.rs` is gated); G0 for the feed

Acceptance:
- Every 1.0 rule file in `tests/compat/` loads with the same result; a new-key file on the 1.0 binary exits 2.
- A wildcard in `approved_hosts` is rejected at load.
- The corpus gate fails when one AI rule is removed (local check recorded).
- The feed validates against its schema and is byte-identical under `--reproducible`.

#### W1-04-policy-format: Unified data-policy document and `policy lint`

The parser and published schema for `kind = "aegisq-policy"`, `schema_version = 2` ([data-policy.md](design/data-policy.md) section 12): classes, categories, source bindings, built-in detector names, destinations with declared attributes that lapse, flows, modes, waivers (org file or org-pinned waiver file only), kill-switch declaration, `[crypto]`, `[discovery.ai]`. `aegisq policy lint` for the checks of section 14.

Owns: `crates/aegisq-policy/src/data/format.rs`, `crates/aegisq-cli/src/cmd/policy_lint.rs`, `schemas/aegisq-policy.v2.schema.json`, fuzz target `data_policy`  
Depends on: W1-00  
Gate: G-SEC (new parser of untrusted input)

Acceptance:
- Unknown keys are refused at every level; size caps hold; a waiver in a project file is refused with exit 2.
- A destination declaration past `review_by` reads as `unknown` in lint output.
- v1 rule files and `aegisq.toml` load unchanged.

#### W1-05-policy-resolve: Org -> project inheritance with the outcome-based check

`aegisq policy resolve`: two levels, parent pinned by SHA-256 and never fetched; the outcome-based tightening check (bindings may not assign a class below the parent's effective class, `default_class` included; reroute and fallback targets cannot be hidden; unlisted elements refused).

Owns: `crates/aegisq-policy/src/data/resolve.rs`, `crates/aegisq-cli/src/cmd/policy_resolve.rs`  
Depends on: W1-04  
Gate: G-SEC (a resolver bug silently loosens a project)

Acceptance:
- Differential tests over generated facts show every child decision at least as restrictive as the parent's.
- Each loosening in the data-policy threat rows P24 and P25 is refused by test.
- The effective policy and its SHA-256 are byte-identical across runs.

#### W1-06-policy-test: Decision engine and `aegisq policy test`

The pure decision function of [data-policy.md](design/data-policy.md) section 3, with the restrictiveness order, default deny and the built-in invariants (`aegisq.credential-egress`, kill switch, unknown destination, TEE unavailable); `aegisq policy test` with fixtures, coverage, `--require-coverage`, and a baseline decision diff that flags loosening. CI reads the baseline from the protected base branch, and a removed or renamed case counts as a change.

Owns: `crates/aegisq-policy/src/data/engine.rs`, `crates/aegisq-cli/src/cmd/policy_test.rs`, `examples/data-policy/`  
Depends on: W1-05  
Gate: G-SEC (engine and fixture parser)

Acceptance:
- The three fixture examples of section 11.1 pass; a fixture with credential-shaped text is refused, reporting only the pattern name and case id.
- Exit codes 0, 1 and 2 as `diff` and `policy check`.
- A transform or reroute failure in `transform` mode yields deny (fixture).
- A loosening change exits 1 under `--fail-on-change loosening`.

#### W1-07-ci: CI reliability (P0)

Make the gate of record dependable while GitHub Actions is blocked: `scripts/verify.sh` stays the reference; new jobs for the experimental features, the AI corpus and the new fuzz targets are proposed as patches to the lead-only `ci.yml`; flaky tests are treated as blockers. If the owner decides to use another runner, its setup is a separate owner action.

Owns: `scripts/verify.sh` (feature matrix), proposed `ci.yml` patch  
Depends on: nothing  
Gate: G0

Acceptance:
- `scripts/verify.sh` runs the default, no-default-features and all-experimental-features builds and tests locally.
- The owner records which gate is of record (Actions or local) before the first W1 code integration.

### Buildable now, second wave (CLI track)

Added after the first wave integrated (36e8926), with the owner's answers of 2026-12-09.

#### W1-06b-transform-precedence: Explicit flow denies are final in `transform` mode

Owner question from W1-06; lead recommendation adopted as the default. In `transform` mode a transform or reroute rule may replace only a deny that no explicit flow rule produced (default deny, or a class above the destination's ceiling), and only when the transform's `declassifies_to` brings the class within that ceiling. A deny produced by an explicit flow rule (for example `support-no-source-code-out`) is final unless that flow sets `transformable = true`, which lint reports. A redaction of one kind of data says nothing about another, so letting it lift an unrelated category deny is a silent loosening. Update data-policy.md section 7.1, the format and schema (`transformable`, default false), the engine, the reference model in `resolve.rs` (including a class's own `require`, a W1-06 follow-up) and the differential test.

Owns: `crates/aegisq-policy/src/data/engine.rs`, `data/resolve.rs`, `data/format.rs`, `schemas/aegisq-policy.v2.schema.json`, `docs/design/data-policy.md` section 7.1  
Depends on: W1-06  
Gate: G-SEC

Acceptance:
- Fixture: `support-no-source-code-out` plus a PII redaction flow yields deny in `transform` mode; the same with `transformable = true` yields allow-with-transform.
- Fixture: a default deny replaced by a declassifying transform still works; a transform whose `declassifies_to` leaves the class above the ceiling does not replace the deny.
- The resolver's reference model and the engine agree on generated facts, class `require` included.

#### W1-08-ai-callsites: SDK client, base-URL and environment-variable rules (AI-06)

Syntax-aware rules for the six grammars that link SDK constructor calls to endpoint and credential assets: the client kind, the base URL (resolved through a constant one level deep, as crypto rules resolve wrappers), and the environment variable a key is read from (name only). `route` is `gateway` only when the resolved host is an approved gateway host; an unresolved base URL is `unresolved`, never `gateway`. Regenerate AI_BASELINE.json; corpus recall must rise and precision must not fall.

Owns: `crates/aegisq-discovery/src/ai/source.rs` (or `callsite.rs`), grammar node lists where needed, AI corpus labels and baseline  
Depends on: W1-03  
Gate: G-SEC for any grammar-file change; G0 for rule tables

Acceptance:
- `route` resolves through a constant in each language; an unresolved base URL is `unresolved` (test per language).
- Comments and docstrings never produce a call-site finding (Python docstrings excluded, a W1-00 follow-up).
- No source excerpt, argument value or key value reaches output (canary test across every format).
- AI corpus train and holdout recall both rise over the W1-03 baseline, with precision not lower.

#### W1-09-ai-user-mcp: Per-user MCP configurations (opt-in)

Owner decision: scan per-user MCP client configurations as well as those in the scanned tree. Because these files sit outside the scanned path and differ per machine, reading them is opt-in: `scan --ai --ai-user-configs`. A fixed table of known per-user locations for each OS (Cursor, Claude Desktop, Claude Code, VS Code, Windsurf, Gemini CLI and similar; each entry marked with the client version it was checked against or as unconfirmed), read with the existing W1-02 allow-list parser and caps. Output shows the location with the home directory replaced by `~`, never the absolute path or the user name. Symlinks are not followed; a file over the cap or unreadable yields a warning, not a failure. Files that hold much else besides MCP servers (for example `~/.claude.json`) are parsed for the MCP keys only, every other field skipped unread.

Owns: `crates/aegisq-discovery/src/ai/user_configs.rs`, the `--ai-user-configs` flag (help goldens, cli_contract, CLI.md)  
Depends on: W1-02  
Gate: G-SEC (reads files outside the scanned tree)

Acceptance:
- Without the flag, nothing outside the scanned tree is read (test with a fake HOME containing configs).
- With it, a fake HOME's configs are found and reported as `~/...`; the absolute HOME path and user name appear in no output format (canary).
- `env`/`headers` values never reach output (canary, as W1-02); symlinked config files are skipped with a warning.
- A threat-model row for reading outside the scanned tree lands in the same commit.

#### W1-08b-ai-diff-archives: `diff` for AI assets, `--ai` with `--image`, ignores in archive members

W1-01 follow-ups: `aegisq diff` compares `ai_assets` (added, removed, changed route or approval), `--ai` works together with `--image`, and `aegisq:ignore` applies to AI assets found inside archive members as it does to files on disk (never to credential findings).

Owns: `crates/aegisq-report/src/diff.rs` (AI section), `crates/aegisq-discovery/src/oci.rs` and archive hooks as needed  
Depends on: W1-08  
Gate: G-SEC (`diff.rs` and `oci.rs` are gated paths); the change is written and left for the human review like every other gated path

Acceptance:
- 1.0 diff goldens unchanged for reports without `ai_assets`; new AI diff goldens pinned.
- `scan --ai --image` finds AI assets in a fixture image; credential findings inside layers stay unsuppressible.

### Fixes from the W1 AI-assisted pre-review

The confirmed findings of [docs/review/w1-ai-prereview.md](review/w1-ai-prereview.md) (commit 204d181), grouped by file ownership. Each fix adds a test or fixture that fails without it. Design changes are proposals answering a finding; they stay pending the named human review of P0a, and for cryptographic designs the text only records the concern and the proposed direction.

#### W1-18a-review-ai: AI discovery and AI output fixes

Findings: PR-ai-discovery (all confirmed: docker/podman and npx flags whose value is taken as the image or package, MCP `command` copied verbatim, quadratic endpoint/model scan, model rule copying raw values), PR-ast (Python comments inside implicitly concatenated strings; suppression reasons on AI assets carrying key fragments), PR-outputs (AIBOM dropping a remote MCP endpoint without `type`, AIBOM merging distinct servers that share a name, feed idempotency key colliding across repositories).

Owns: `crates/aegisq-discovery/src/ai/`, `ast/python.rs`, `suppress.rs`, `crates/aegisq-report/src/aibom.rs`, `feed.rs` and the feed schema  
Depends on: W1-08b  
Gate: G-SEC (also edits `xtask/src/review_gates.rs` and `docs/REVIEW_GATES.md` for the gate list only)

Acceptance:
- Canaries for `podman run --creds`, `docker run --env-file`/unknown value flags, `npx --registry`/config flags and an MCP `command` with embedded arguments: no value reaches any output format.
- A 1 MiB single-line source file scans in linear time (test with a time bound well above the measured time).
- Each AIBOM and feed finding has a regression test; the feed schema change is additive or versioned.
- `ai/mcp.rs`, `ai/user_configs.rs` and `ai/callsite.rs` are added to GATED in `xtask/src/review_gates.rs` and `docs/REVIEW_GATES.md` (follow-up from W1-09/W1-08), each listed as "no human review recorded".

#### W1-18b-review-policy-parse: Data-policy parser fixes

Findings: PR-policy-parse (limit `window` panic on a multi-byte last character, parse errors echoing source lines and values, `credential_ref` accepting token-shaped values).

Owns: `crates/aegisq-policy/src/data/format.rs`, `data/lint.rs`, fuzz target `data_policy`  
Depends on: W1-06b  
Gate: G-SEC

Acceptance:
- The fuzz target runs 60 s clean with a multi-byte seed added to the corpus.
- No parse error message contains input text beyond the key path and a fixed description (canary with a marker value).
- A token-shaped `credential_ref` is refused, reporting only the pattern name.

#### W1-18c-review-policy-engine: Decision semantics and resolver fixes

Findings: PR-policy-design-1 (category any-of match lets uncovered categories through: for allow and transform outcomes the request's categories must be covered, uncovered ones fall to default deny), PR-policy-design-2 (combine every required transform in a defined order, deny if they cannot be combined; the resolver compares transform sets), PR-policy-design-3 (a reroute or kill-switch fallback takes the target's full decision, transform included), PR-policy-design-4 (destination waivers scoped by class so they cannot bypass `waivable = false`), and PR-policy-engine (class-keyed mode scopes, waivers and velocity limits in the classification check; velocity limits not bypassable in `transform` mode; the reroute-to-deny limit tightening resolves).

Owns: `crates/aegisq-policy/src/data/engine.rs`, `data/resolve.rs`, `docs/design/data-policy.md`, `examples/data-policy/`  
Depends on: W1-18b  
Gate: G-SEC

Acceptance:
- A fixture per finding that fails before the fix.
- The differential test (engine vs. reference model) covers multi-category requests, combined transforms, reroutes with a transforming target and class-keyed scopes, and agrees on generated facts.
- data-policy.md states each rule, marked as a change answering the pre-review.

#### W1-18d-review-designs: Architecture, threat model, DLP and ledger designs

Findings: PR-arch (durable session taint and principal floor; required agent-user intersection by default; decision records without prompt/response lengths; key-shaped values rejected in every mode; sink-clearance check on MCP sampling responses; threat-row cross-references) and PR-crypto-design (ledger truncation detected through checkpoints; prefix deletion tied to retention; rehydration before output parsing reconsidered; streaming DLP window measured on normalised text; retention-bound crypto-shredding with per-tenant keys).

Owns: `docs/design/privacy-architecture.md`, `privacy-threat-model.md`, `pseudonymization-dlp.md`, `vault-and-ledger.md`  
Depends on: nothing  
Gate: P0a (design text only; no code). For the cryptographic items the change records the concern and a proposed direction for the human crypto reviewer; it decides nothing.

Acceptance:
- Each confirmed finding is answered in the text or listed as an open question for the named reviewers, with its PR- ID.
- New or corrected P-rows for every new threat; cross-references checked.
- The wording test passes.

### Owner follow-ups of 2026-12-09 (CLI track)

#### W1-08c-ai-gateway-route: Approved gateway hosts reach `scan --ai`

`scan --ai --ai-gateway-host HOST` (repeatable, exact host names, no wildcards) and, when `--policy FILE` (renamed `--data-policy FILE` by W1-08f) names a data-policy v2 file, its `[discovery.ai] approved_hosts`, fill the approved gateway hosts, so a call site whose resolved base URL is one of them has `route = gateway`. An explicit base URL to a known provider API host gets the new additive route value `provider` instead of `other-host`.

Owns: `crates/aegisq-discovery/src/ai/callsite.rs`, `ScanOptions`, `crates/aegisq-cli/src/cmd/scan.rs`, the AI report schema (additive), `docs/CLI.md`, `docs/design/aibom.md`  
Depends on: W1-18a  
Gate: G-SEC

Acceptance:
- A literal and a constant-resolved base URL to an approved host give `gateway` in each of the six languages; a host that only shares a suffix does not.
- `[discovery.ai] approved_hosts` from `--policy` gives the same result as the flag; an invalid host is a usage error that does not echo the value.
- `api.openai.com`, `api.anthropic.com` and the other built-in provider hosts give `provider`; the schema change is additive and older reports still validate.
- An unresolved base URL is still `unresolved`, never `gateway`.

#### W1-08d-ai-holdout-labels: Held-out call-site labels

Add application-style packages with SDK client constructions to the AI holdout split and label them. The labelling agent must not read `ai/callsite.rs`, the rule tables or the train labels, and says so in its handback; labels are marked agent-written for the owner to spot-check. Regenerate `AI_BASELINE.json`.

Owns: `tests/corpus/` (AI holdout packages and labels), `AI_BASELINE.json`  
Depends on: W1-08c  
Gate: G0

Acceptance:
- At least 30 labelled call sites across the six languages in the holdout split, including negatives (comments, docstrings, wrappers).
- Holdout and train recall reported before and after; precision not lower than the W1-03 baseline. If a rule must change to reach this, the change is reported, not made on the holdout.

#### W1-19a-policy-coverage: Close the category-coverage gaps

Implements the owner's answer: request content with no category carries the implicit category `uncategorised`, which a flow covers only by naming it; for coverage, every source and every detected type of the request must be matched by an allowing flow, as categories are (5.3). Anything not covered falls to the default deny. Lint reports a transform flow whose `transform.categories` is narrower than its `match.categories`. The resolver's outcome check and its reference model follow.

Owns: `crates/aegisq-policy/src/data/engine.rs`, `resolve.rs`, `lint.rs`, `format.rs` (the reserved name only), `docs/design/data-policy.md` 5.3, 6.2 and the open questions of W1-18c, `examples/data-policy/`  
Depends on: W1-18c  
Gate: G-SEC

Acceptance:
- Fixture: confidential content with one PII detection and uncategorised content is denied unless a flow names `uncategorised`.
- Fixture: a request mixing a matched source with an unmatched one is denied in fail-closed mode.
- The resolver and engine agree on generated facts, including uncategorised content and mixed sources.
- Lint code for the narrow-transform case, with a test.

#### W1-19b-v1-leftovers: 1.x error and reason text

The v1 rule loader (`rules.rs` dates, globs, rule ids) and `fixture.rs` give errors without input values, sharing `format::scrub`. The 1.x suppression reason is cut at a block-comment terminator, as the AI reason rule is. 1.x output text changes, recorded under Fixed in the CHANGELOG; no exit code or JSON field changes.

Owns: `crates/aegisq-policy/src/rules.rs`, `crates/aegisq-policy/src/data/fixture.rs`, `crates/aegisq-discovery/src/suppress.rs` (1.x rule), affected goldens  
Depends on: W1-18b  
Gate: G-SEC

Acceptance:
- Canary tests: a secret-shaped value in a v1 rule file date, glob or id never appears in an error.
- A `<!-- aegisq:ignore reason -->` line keeps only `reason`.
- Every changed golden is listed in the handback.

### Owner follow-ups of 2026-12-09, third round (CLI track)

#### W1-08e-ai-rule-fixes: False positives and missing clients from the holdout report

Fix the detection gaps the W1-08d handback reported, working from the handback's description only. The builder must not read `tests/corpus/holdout/` or `labels/ai/` holdout labels and says so in its handback; it writes its own small train fixtures for each case. Rule changes:
- skip `package.json` `keywords` arrays when reporting SDKs;
- `async_openai` `OpenAIConfig::new()` is configuration, not a client construction; `Client::with_config(..)` is a construction;
- a string constant whose whole value is only an environment-variable name (such as `OPENAI_API_KEY`) is not an `ai-credential`;
- add client constructions for Gemini / google-genai, Vertex AI, Ollama (Python `ollama.Client`, Go and C# `OllamaApiClient`) and Cohere in the languages their SDKs ship.

After the rules change, regenerate `AI_BASELINE.json` with the gate's own command (numbers only) and report holdout and train precision and recall before and after.

Owns: `crates/aegisq-discovery/src/ai/` (callsite.rs, endpoint.rs, rule tables), train fixtures and labels under `tests/corpus/` (not holdout), `AI_BASELINE.json`, `docs/design/aibom.md`  
Depends on: W1-08d  
Gate: G-SEC

Acceptance:
- A train fixture per case above, failing before the change and passing after.
- Holdout precision not below 0.955 and recall not below 0.720; if either is missed, it is reported, not tuned against the holdout.
- Canary: no secret marker reaches any output.

#### W1-19c-strict-uncategorised: Only a named `uncategorised` covers uncategorised content

The owner chose the strict reading (2026-12-09): a flow with no `match.categories` no longer covers `uncategorised`; only a flow that names `uncategorised` does. Engine, resolver and its reference model agree. Lint warns on an allowing flow without `match.categories` when the policy names `uncategorised` nowhere.

Owns: `crates/aegisq-policy/src/data/engine.rs`, `resolve.rs`, `lint.rs`, `docs/design/data-policy.md` 5.3 and 6.2, `examples/data-policy/`, affected fixtures  
Depends on: W1-19a  
Gate: G-SEC

Acceptance:
- Fixture: uncategorised content matched only by a flow without `match.categories` is denied; with a flow naming `uncategorised` it is allowed.
- Resolver and engine agree on generated facts.
- CHANGELOG entry under Changed.

#### W1-08f-rename-data-policy-flag: `scan --policy` becomes `scan --data-policy`

The owner chose to rename the data-policy v2 flag of `scan` to avoid confusion with `--config` (1.x crypto policy). The flag is experimental, so there is no deprecated alias. Help, `docs/CLI.md`, `cli_contract`, POLICY.md, aibom.md and the CHANGELOG follow.

Owns: `crates/aegisq-cli/src/cmd/scan.rs`, `crates/aegisq-cli/tests/`, docs named above  
Depends on: W1-08e  
Gate: G-SEC

Acceptance:
- `scan --ai --data-policy FILE` behaves as `--policy FILE` did; `--policy` is an unknown-flag usage error.
- Generated help and `docs/CLI.md` match.

### Owner follow-ups of 2026-12-13 (CLI track and P0a design remediation)

#### W1-19d-waiver-strict-uncategorised: Waivers follow the strict reading

The owner chose (2026-12-13) that waivers follow W1-19c: a waiver grant without `categories` no longer reaches `uncategorised` content; only a grant that names `uncategorised` does. Engine, resolver and reference model agree; lint warns as for flows.

Owns: `crates/aegisq-policy/src/data/engine.rs`, `resolve.rs`, `lint.rs`, waiver parsing in `format.rs` (semantics only), `docs/design/data-policy.md` (waivers), examples and fixtures  
Depends on: W1-19c  
Gate: G-SEC

Acceptance:
- Fixture: uncategorised content is not waived by a grant without `categories`; a grant naming `uncategorised` waives it.
- Resolver and engine agree on generated facts, waivers included.
- CHANGELOG entry under Changed.

#### W1-19e-per-part-coverage: Coverage per request part, so a detector hit cannot loosen a decision

The owner chose (2026-12-13) to close the residual risk recorded in data-policy.md 5.3: coverage is decided for each data part separately (its categories, its detected types, its source binding), and the request is allowed only if every part is covered by an allowing flow; a part with no source binding counts as an unmatched source. A detector adding a category to one part must never make a request pass that would be denied without the detection. The resolver and its reference model follow. Build it independently of the existing combined-set code path: write the per-part semantics and the property test first, then change the engine.

Owns: `crates/aegisq-policy/src/data/engine.rs`, `resolve.rs`, fixtures, `docs/design/data-policy.md` 5.3 and 6.2, `examples/data-policy/`  
Depends on: W1-19d  
Gate: G-SEC

Acceptance:
- Property test over generated policies and requests: adding a detection to any part never turns a deny into an allow.
- Fixture: the e-mail example of 5.3 is denied.
- Fixture: a part without a source binding is denied in fail-closed mode.
- Resolver and engine agree on generated facts.

#### P0A-R-tls: Hybrid TLS remediation (findings TLS-01 to TLS-04)

Design text and specifications only; no gateway code. Input: [p0a-owner-design-review-2026-12-13.md](review/p0a-owner-design-review-2026-12-13.md). Verify RFC 10024 (or the current number of the X25519MLKEM768 TLS document), RFC 8446 and its current revision, and the current rustls and aws-lc-rs support against primary sources; record exact sections and versions, and mark anything unverifiable as an unresolved assumption. Specify strict TLS 1.3 profiles, group offering, certificate validation, resumption and tickets disabled for strict scopes, 0-RTT disabled, pooling partitions, policy-change invalidation, downgrade failure, and the rule that no application byte is written before authentication and group checks pass. Specify how the gateway is prevented from constructing the probe's record-only verifier (separate crates or types), as a requirement for W1-10, without changing the probe. Add a TLS connection state machine with failure semantics and per-leg posture records.

Owns: `docs/design/privacy-architecture.md` section 11, a TLS section of `docs/review/P0A_REMEDIATION_MATRIX.md`, `docs/design/privacy-threat-model.md` (TLS rows)  
Depends on: none  
Gate: P0a (design text only)

Acceptance:
- Each finding TLS-01..04 has an evidence reference (file and line or section), proposed correction, acceptance test, remaining assumptions and status "proposed, awaiting human review".
- Standards table with verified sections and versions, or explicit "unverified".

#### P0A-R-pseudonymization: Pseudonymization remediation (findings PS-01 to PS-05)

Design text only. PS-01 becomes an invariant (restricted data never declassified by pseudonymization; credentials never reversibly pseudonymized); PS-02 binding set and reauthorization at rehydration, including revocation mid-stream; PS-03 the seven-step typed response pipeline with context-safe substitution and reparse; PS-04 bounded streaming parser limits and release invariant, full buffering by default for confidential; PS-05 128-bit identifiers, collision handling, concurrency and namespace semantics, wording fixed. data-policy.md updated where classification and transforms meet. State machines for mapping lifecycle and response release.

Owns: `docs/design/pseudonymization-dlp.md`, `docs/design/data-policy.md` (transform and declassification text only), matrix and threat-model rows for PS  
Depends on: P0A-R-tls  
Gate: P0a (design text only)

Acceptance: as P0A-R-tls, for PS-01..05.

#### P0A-R-ledger: Signed ledger remediation (findings LD-01 to LD-07)

Design text only. Resolve the LD-02 contradiction between privacy-architecture.md 4.1 and vault-and-ledger.md 2.2 with a two-phase intent/outcome lifecycle; mandatory independent signer for the strong assurance profile with its enforced invariants; verifier result classes and freshness/retention roots; RFC 8785 canonical encoding with exact integer rules and a cross-language golden-vector specification (format, not vectors computed by a new construction); LD-05 ratchet text corrected and independent random epoch keys preferred; offline vs online verification split; `content_tag` disabled in the first profile; signature agility and archival migration. State machines for intent/outcome and checkpoint acceptance.

Owns: `docs/design/vault-and-ledger.md` part 2, `docs/design/privacy-architecture.md` 4.1 (audit ordering only), matrix and threat-model rows for LD  
Depends on: P0A-R-pseudonymization  
Gate: P0a (design text only)

Acceptance: as P0A-R-tls, for LD-01..07; RFC 8785 sections verified.

#### P0A-R-vault: Vault remediation (findings VK-01 to VK-07)

Design text only. VK-01 per-object or per-credential-version data keys through a reviewed envelope implementation, with NIST SP 800-38D limits recorded; VK-02 authoritative version metadata outside KMS context, and no sensitive data in encryption context; VK-03 erasure hierarchy table per granularity including backups, caches and recovery recipients, with the five lifecycle states; VK-04 authenticated manifest and recipient-policy integrity with authorized rewrapping (RFC 5083, RFC 9629, RFC 9936 verified); VK-05 E4 default, E1 experimental, E2 deferred, E3 after review; VK-06 cache partitioning, invalidation and in-flight semantics; VK-07 independently authenticated workload authorization, HPKE (RFC 9180) limits, design-only until P2. Record the owner-decision recommendations of review section 7 as proposed defaults in the "Decisions for the owner" list, not as decided.

Owns: `docs/design/vault-and-ledger.md` part 1, matrix and threat-model rows for VK, PLAN "Decisions for the owner"  
Depends on: P0A-R-ledger  
Gate: P0a (design text only)

Acceptance: as P0A-R-tls, for VK-01..07.

#### P0A-R-packet: Consolidated review, test plan and human handoff packet

Write `docs/review/P0A_CRYPTO_SECURITY_REVIEW.md` (summary of all 23 findings, current status, what changed in each design, what remains open), complete `docs/review/P0A_REMEDIATION_MATRIX.md`, an adversarial security test plan covering every row of review section 6 (`docs/review/P0A_ADVERSARIAL_TEST_PLAN.md`), a test-vector and interoperability specification (`docs/review/P0A_TEST_VECTORS.md`), and a human reviewer handoff packet (`docs/review/P0A_HANDOFF.md`) listing each document with its current SHA-256, the questions each reviewer must answer, and the exact LEDGER.toml entry shape the owner records after a named human review. Update PLAN_2.0.md: the enforcement-track items cite the findings they depend on, and the implementation order follows review section 8. Nothing is marked approved.

Owns: the `docs/review/P0A_*` files, PLAN_2.0.md enforcement-track text  
Depends on: P0A-R-vault  
Gate: P0a (design text only)

Acceptance:
- Every finding appears in the matrix with all five fields; none is marked approved.
- Every section 6 test row maps to a planned test with an acceptance criterion and the work item that builds it.
- Handoff hashes match the committed documents.

### Blocked on P0a human approval (enforcement track)

None of these starts before the owner creates the gateway repository and P0a approves the relevant design. Each needs its own G-SEC review, and P0b before production customer data.

#### Implementation order (review section 8)

The enforcement track follows the order of section 8 of the P0a design review input ([p0a-owner-design-review-2026-12-13.md](review/p0a-owner-design-review-2026-12-13.md)); the sections below are listed in that order. Each item's `Findings:` line names the findings of the review whose remediated design it implements ([P0A_REMEDIATION_MATRIX.md](review/P0A_REMEDIATION_MATRIX.md)); none starts before the P0a entries for those designs are in the ledger, and nothing here marks a finding approved.

| Step | Review section 8 | Work items | Findings |
|---|---|---|---|
| 1 | Authenticated gateway and hybrid TLS | W1-10 (identity, parsing, TLS configuration module, pools), W1-14 | TLS-01, TLS-02, TLS-03, TLS-04 |
| 2 | External secret-manager integration | W1-10 (credential brokering from an external secret manager or federation only; no built-in store in W1) | VK-02, VK-06 |
| 3 | One-way redaction and egress enforcement | W1-12, W1-13, W1-11 | PS-01, PS-03, PS-04, TLS-04 |
| 4 | Durable audit records and independent signing | W1-10 (intent and outcome records), W1-21 | LD-01, LD-02, LD-03, LD-04, LD-05, LD-06, LD-07 |
| 5 | Reversible pseudonymization | W1-20 | PS-01, PS-02, PS-03, PS-04, PS-05 |
| 6 | Envelope encryption and key lifecycle management | W2-01, W2-02, W2-03, W2-08 | VK-01, VK-02, VK-03, VK-04, VK-05, LD-05 |
| 7 | Confidential computing and attested key release | W3-01, W3-03 | VK-07 |

#### W1-10-gateway-core: Identity, parsing, brokering, modes and decision records

Authentication required in every mode (mTLS/SPIFFE terminated at the gateway or forwarded only from an authenticated hop; OIDC with an algorithm allow-list, issuer-bound JWKS, audience, replay cache); parse-to-known-schema for OpenAI Chat Completions and Anthropic Messages including SSE, with unknown fields denied in every mode and provider-executed features denied by default; credential brokering by reference (never for unauthenticated callers; keys in headers, bodies or query strings rejected); the decision engine from W1-06; `redact`, `drop-field`, deny, reroute; the four modes with deny on any transform or reroute failure; destination pinning and drift; kill switch with persisted state and an mTLS operator channel; decision records without content and without keyed tags. From the P0a remediation: outbound TLS built only by the gateway's own configuration module from trust roots and a profile, with no dependency on `aegisq-probe` and no `dangerous()` call (TLS-01, privacy-architecture.md 11.2); connection pools partitioned and invalidated as 11.6 states (TLS-02); an `intent` record durably acknowledged before any egress and an `outcome` record after it (LD-02, vault-and-ledger.md 2.2.1); credentials brokered from an external secret manager or federation only in W1, with the secret manager's current version as the authority and a cache keyed by tenant, destination, credential reference, version and principal scope (VK-02, VK-06, vault-and-ledger.md 1.3.2 and 1.6.1).

Findings: TLS-01, TLS-02, TLS-04, LD-02, VK-02, VK-06  
Depends on: P0a approval of privacy-architecture.md, data-policy.md, and vault-and-ledger.md part 1 and sections 2.2 to 2.4; approval of G-CRYPTO item C11, because this item writes intents and records (F33, s1-17); W1-06  
Gate: G-SEC (parsers, identity, injection path, evaluator on the request path, kill-switch channel)

Acceptance:
- An unauthenticated request is denied in `observe` mode and no credential is injected (test).
- A request with an unknown field is denied in every mode (test per API).
- A key-shaped value in a query string is rejected and only its pattern name is recorded.
- After a restart with unreadable kill-switch state, last-known active switches stay active.
- Canary tests show no prompt text, response text or credential in any log, metric, trace or record.
- Adversarial tests AT-01, AT-03 (pools), AT-07 (credential cache), AT-08 (intents), AT-12, AT-15, AT-24, AT-25, AT-29, AT-37, AT-38, AT-43 and AT-44 of [P0A_ADVERSARIAL_TEST_PLAN.md](review/P0A_ADVERSARIAL_TEST_PLAN.md).
- Request limits (privacy-architecture.md 5.1) and the shared enforcement state (4.5) are part of this item.
- No real traffic flows before W1-14 is done: the `Verified` state that must be reached before the first application byte is built there (F33). Until then the gateway reaches only test servers.

#### W1-14-hybrid-tls: Hybrid TLS posture on every gateway leg

rustls with aws-lc-rs on the client leg, the provider leg and the gateway's own legs (KMS, secret manager, ledger storage, MCP servers, control channels); profiles per leg as privacy-architecture.md section 11 states after the P0a remediation: a `strict-hybrid` profile offers only approved hybrid groups over TLS 1.3 and never falls back (TLS-03); no application byte is written before the connection state machine reaches `Verified`, which needs a validated chain and an approved negotiated group (TLS-01, TLS-03); resumption, session tickets and 0-RTT disabled on every leg in W1 (TLS-02); one posture record per actual connection on every leg, with no content or credential (TLS-04).

Findings: TLS-01, TLS-02, TLS-03, TLS-04  
Depends on: W1-10; G-CRYPTO approval of the group list and the `require` rules  
Gate: G-CRYPTO (proposal, not approved) and G-SEC

Acceptance: an interop matrix like 04-06 for each leg; a `strict-hybrid` leg against a classical-only server is denied with zero application bytes at the server; a server that issues tickets never causes a resumed handshake and early data is never sent; adversarial tests AT-01 to AT-03 and AT-17 of the P0a test plan.

#### W1-12-dlp: Deterministic detectors, streaming DLP and guardrails

Detectors for secrets, code secrets, email, phone, IP, cards (Luhn) and IBAN (mod-97), with normalisation and a linear-time engine; a bounded stateful SSE and JSON parser with the limits of pseudonymization-dlp.md 7.4 and `buffer-full` as the default for `confidential` and `restricted` sessions (PS-04); mid-stream halt semantics; markdown image and link guardrails; whole-buffered tool-call arguments; a synthetic DLP corpus with a regression baseline. Uninspectable parts default to `restricted` in both enforcing modes.

Findings: PS-01, PS-03, PS-04  
Depends on: W1-10; P0a approval of pseudonymization-dlp.md  
Gate: G-SEC

Acceptance: adversarial tests AT-05, AT-06 (guardrails), AT-25 (parser), AT-33 and AT-35 of the P0a test plan; the corpus gate fails on a removed detector; a stream halted mid-way ends with a protocol error event and a record of partial delivery; a markdown image to a non-allow-listed host is neutralised.

#### W1-13-egress: Egress deployment patterns and the egress canary

Deployment guides for the sidecar, cluster egress gateway, VPC egress, cloud-IAM model services (deny model-invocation permissions to every identity but the gateway's) and developer laptops, each with what AegisQ can and cannot guarantee. An egress canary that checks, from inside a workload, that direct provider connections fail. The canary lives in the gateway repository; `aegisq probe` semantics do not change.

Findings: TLS-04 (per-leg limitations in every guide)  
Depends on: P0a approval of privacy-architecture.md section 8  
Gate: G0 for the guides; G-SEC for the canary (new network behaviour)

Acceptance: every guide has a "cannot guarantee" column; no document describes AegisQ alone as preventing bypass (wording review).

#### W1-11-mcp-proxy: MCP over HTTP, tools only

Tool allow-lists per principal and project with `clearance`, `output_class`, `egress` and `rehydrate`; tool definitions pinned by SHA-256 over name, description, `inputSchema` and annotations, removed on change; shadowed tool names refused; arguments checked against the pinned schema; result DLP; tool credentials by (tenant, destination, principal) with no token passthrough; server-initiated requests denied.

Findings: PS-01 (a DLP pass on tool results never lowers a class), PS-03 (no rehydration into tool calls unless the pinned schema and a cleared sink allow it), TLS-04 (posture record for each MCP server connection)  
Depends on: W1-10  
Gate: G-SEC

Acceptance: a changed `inputSchema` property description removes the tool in every mode; a duplicate tool name across two servers is refused; the inbound client credential never reaches an MCP server (test); adversarial test AT-42 of the P0a test plan.

### W1-late: blocked on G-CRYPTO approval

#### W1-21-ledger: Keyed tags, hash chain, checkpoints and `ledger verify`

Keyed tags with independent random epoch keys, preferably KMS-held MAC keys (LD-05); records hashed in RFC 8785 form with integers as decimal strings and cross-language golden vectors (LD-04); a hash chain per stream with domain tags; checkpoints that carry `sig_alg`, `signing_key_version` and timestamp evidence (LD-07), signed by the customer's KMS through a separate signer service that is mandatory for the `strong` profile and enforces the invariants of vault-and-ledger.md 2.5.2 (LD-01); write-once storage anchoring; offline `aegisq ledger verify` behind `experimental-ledger` in this workspace, which reports the eight result classes of 2.7.1 and never treats the first supplied checkpoint as a trust root (LD-03), reports tag verification as not performed and holds no raw tag key, with KMS-assisted tag verification in a separate authorized online subcommand (LD-06); `content_tag` absent from the first profile.

Findings: LD-01, LD-02, LD-03, LD-04, LD-05, LD-06, LD-07  
Depends on: W1-10; G-CRYPTO approval of C10 to C13 in vault-and-ledger.md; owner decision on "AegisQ requests signatures from a customer KMS"; an answer to who creates the KMS-held MAC keys, since the vault comes only in W2  
Gate: G-CRYPTO (proposal, not approved) and G-SEC (`ledger verify` parser, fuzz target)

Acceptance: adversarial tests AT-08 (checkpoint counts), AT-09, AT-10, AT-14 (epochs), AT-16, AT-20, AT-21, AT-26, AT-27 and AT-39 to AT-41 of the P0a test plan; flipping one byte in a record, removing a middle interval or reordering records makes `ledger verify` exit 1; output labelled `UNREVIEWED`; the no-plaintext canary passes over every record.

#### W1-20-pseudonymization: Reversible session-scoped pseudonymization

Tagged random surrogates (OS CSPRNG, 128 random bits per identifier, uniqueness enforced within the (tenant, project, session) namespace, linearizable minting; PS-05), a per-replica memory-only session table whose mappings carry the binding set of pseudonymization-dlp.md 2.2.5 and the lifecycle of 2.2.6 (PS-02), exact-match rehydration of tagged surrogates only, under the confused-deputy rule (same session and principal; cleared sink; never inside a URL; agent principals only when their tools pass the gateway), with every restoration reauthorized under the current policy and authorization epoch (PS-02), the seven-step typed restoration pipeline of 3.5 into structured plain-text sinks only (PS-03), the release invariant of 3.6 (PS-04), and no transform declassifying `restricted` and no reversible pseudonymization of credentials (PS-01). Rehydration fidelity fixtures replayed by `policy test`.

Findings: PS-01, PS-02, PS-03, PS-04, PS-05  
Depends on: W1-12; G-CRYPTO approval of surrogate generation; P0a approval of pseudonymization-dlp.md  
Gate: G-CRYPTO (proposal, not approved) and G-SEC

Acceptance: adversarial tests AT-04 to AT-07, AT-18, AT-19, AT-30 to AT-32 and AT-34 of the P0a test plan; a surrogate from another session or principal is never rehydrated; a surrogate inside a link target is never rehydrated; a format-shaped surrogate is never rehydrated; table exhaustion redacts or denies, never forwards originals.

## W2: deep data control and unified crypto (P1)

**MVP.** The vault with customer-managed keys through AWS KMS first, the built-in wrapped store, envelope profile E4 by default, with E1 as an experimental export profile, E2 deferred and E3 only after interoperability tests and independent review (VK-05), credential rotation, per-tenant crypto-shredding that covers every recipient; Gemini, OpenAI Responses and Embeddings; bounded attachment inspection; RAG pre-retrieval filtering and embedding destination rules; vault-backed `tokenize`; per-tenant ledger erasure keys and SIEM or IntelligenceOS export; a third inheritance level; readiness reports; migration tracking that joins CBOM, AIBOM and probe results over time.

**Explicitly deferred from W2.** HSM; per-subject keys at scale; chunked streaming envelopes beyond a reviewed design; Merkle inclusion proofs; ML-DSA checkpoint signatures; OCR; audio and video; stdio MCP wrapper; data residency beyond declared attributes.

| Id | Workstream | Owns | Depends on | Acceptance | Gate | Status | Findings |
|---|---|---|---|---|---|---|---|
| W2-01 | Vault CMK (AWS KMS, then Google Cloud KMS, Azure Key Vault) and the built-in store | Gateway repo `aegisq-vault` | W1-10 | No value-disclosure path in the admin API; rollback refused by the current-version check; KMS outage denies unwraps; AT-28 | G-CRYPTO (C1, C2), G-SEC (S1 to S4, S10) | Blocked on P0a and G-CRYPTO | VK-01, VK-02, VK-03, VK-06 |
| W2-02 | Envelope encryption: AuthEnvelopedData, ML-KEM recipient per RFC 9629 and RFC 9936, KMS recipient profile, split-object manifest | `aegisq-vault` | W2-01 | Objects open with the reviewed profile; an object with a second recipient is reported as not shreddable by CMK destruction alone; CMS parser fuzzed; AT-28 | G-CRYPTO (C3 to C5), G-SEC (S5) | Blocked on G-CRYPTO | VK-01, VK-04, VK-05 |
| W2-03 | Rotation and crypto-shredding | `aegisq-vault` | W2-02 | Shred procedure destroys every recipient's key; shred events recorded; backups listed; AT-36 | G-CRYPTO (C6, C7) | Blocked on G-CRYPTO | VK-03 |
| W2-04 | More wire APIs: Gemini, OpenAI Responses and Embeddings | Gateway repo | W1-10 | Unknown fields denied per API version; provider-executed features listed and denied by default | G-SEC | Blocked on P0a | none |
| W2-05 | Attachments and ML detectors | Gateway repo | W1-12 | Bounds per format; C or C++ parsers out of process; a detector or classifier that fails, runs out of time or is stopped before the end of a part denies the request in both enforcing modes, and in `observe` and `warn` counts as `restricted` for the session's taint, never as the scope's default class ([privacy-architecture.md](design/privacy-architecture.md) sections 4.1 and 9) | G-SEC | Blocked on P0a | none |
| W2-06 | RAG controls and embeddings | Gateway repo | W1-11, W2-05 | Filtering inside the vector query; no confidential or restricted text to external embedding APIs by default | G-SEC | Blocked on P0a | none |
| W2-07 | `tokenize` (vault-backed, persistent) | `aegisq-vault`, gateway | W2-01 | No keyed or deterministic surrogate ships without approval | G-CRYPTO | Blocked on G-CRYPTO | PS-01, PS-05 |
| W2-08 | Ledger erasure keys, recoverable blocks, export interface | Gateway repo, `aegisq-report` | W1-21, W2-01 | Subject erasure covers tagged principal fields; export schema published; AT-28 | G-CRYPTO (C7, C10) | Blocked on G-CRYPTO | LD-05, VK-03 |
| W2-09 | Third inheritance level, readiness reports, policy signatures | `aegisq-policy`, CLI | W1-06 | Signatures behind a non-default feature until approved | G-SEC; G-CRYPTO for signatures | Inheritance and readiness buildable after W1-06; signatures blocked | none |
| W2-10 | AIBOM depth: NuGet, model artefact files (pickle never loaded), binary-embedded endpoints | `aegisq-discovery` | W1-03 | Fuzz targets; canary test extended | G-SEC | Buildable (CLI track) | none |
| W2-11 | Migration tracking and the IntelligenceOS interface | `aegisq-report` | W1-03 | `diff` over AIBOM and CBOM; documented JSON Lines formats only; no push from `scan` | G0 | Buildable (CLI track) | none |

## W3: hardware-rooted privacy in use (P2/P3)

**MVP.** Design and human review only for attestation-bound key release on Intel TDX, AMD SEV-SNP and NVIDIA confidential GPUs ([vault-and-ledger.md](design/vault-and-ledger.md) section 1.11): an injective report-data binding, launch-configuration and owner binding, event-log replay, policy and TCB checks, authenticated HPKE release, and customer-reproducible reference values. HSM access through an out-of-process PKCS#11 bridge. Compliance evidence export as formats only.

**Explicitly deferred from W3.** Any key-release code before named human cryptographic review; RA-TLS; reachable `tee = "required"` destinations until review; confidential training; MPC and homomorphic encryption (research notes only); differential privacy and synthetic evaluation sandboxes (research).

| Id | Workstream | Depends on | Acceptance | Gate | Status | Findings |
|---|---|---|---|---|---|---|
| W3-01 | Attestation-bound key release design for review, with vendor references confirmed | W2-01 | A named cryptographer approves or rejects each of C8 and C9 | G-CRYPTO | Design only | VK-07 |
| W3-02 | HSM through an out-of-process PKCS#11 bridge | W2-01 | No FFI in the vault process; bridge protocol bounded and fuzzed | G-SEC; G-CRYPTO for wrapping | Blocked | none |
| W3-03 | Confidential-inference destinations (`tee = "required"`) | W3-01 approval | Release refused for a measurement-only match; ComputeMesh endpoints as destinations through a documented evidence format | G-CRYPTO, G-SEC | Blocked | VK-07 |
| W3-04 | Evidence export for assessments | W2-08 | Phrased as evidence that supports an assessment; never a statement of conformity | G0 | Blocked on W2-08 | LD-03 |
| W3-05 | Research notes: MPC, homomorphic encryption, differential privacy, synthetic evaluation | none | Notes under `docs/research/`; no code | G0 | Research | none |

## Integration with the owner's other products

IntelligenceOS, ComputeMesh and CodeProof are the owner's other products and are not in this repository. AegisQ defines interfaces only and assumes nothing about their internals:

| Product | Interface |
|---|---|
| IntelligenceOS | CycloneDX CBOM and AIBOM files; native report JSON; `policy check` and `policy test` JSON; the JSON Lines inventory feed; ledger export JSON Lines with no content fields. Optionally, a label file it produces, pinned by SHA-256 in policy, whose labels can only raise a class |
| ComputeMesh | Its endpoints as gateway destinations with declared attributes; in W3, attestation evidence in a documented format |
| CodeProof | SARIF 2.1.0 from AIBOM scans and `policy test`; reproducible-build reference values for approved inference images, as a format |

Formats are agreed with those products' owners (owner decision 9).

## Never

Carried over from PLAN_1.0:

- Inventing cryptographic algorithms or constructions: no hand-written primitives, KEM combiners, KDFs, key wrap, composite or dual-signature semantics, or TLS/SSH key exchanges.
- Custody of real cryptocurrency or real assets, and ingesting wallet exports, balances, WIF, xprv or seed phrases.
- Any code path that decodes, decrypts or emits a private-key body.
- Network access from `aegisq scan`, including fetching policies, CBOMs, AIBOM rules or label files by URL.
- Probe range or service discovery, wildcards, CIDR ranges, or contacting more than one address per allow-list entry; widening `probe` semantics to serve as the egress canary.
- AegisQ generating, storing or holding long-lived signing keys.
- Agents creating or pushing tags or release branches without the owner's written delegation; agents publishing releases or crates; agents editing review ledgers, allowed_signers, sign-off files or `verified_by` fields.
- Counting the author's own QA (until 2026-12-23: any agent-written review), passing tests or fuzz hours as P0a, P0b or any human review gate.
- Report, README or log wording such as "quantum-safe", "compliant", "FIPS validated", "certified", "audited" or "production-ready".
- Enabling any G-CRYPTO feature by default without a human ledger entry.
- Rust FFI (`unsafe`) to C providers, including PKCS#11 libraries; C code runs out of process only.
- A hosted Studio, gateway, ledger or AIBOM store that keeps organisations' data or weakness maps.
- RustCrypto ml-kem, ml-dsa or slh-dsa outside `aegisq-bench`.

Added for the gateway and vault:

- Logging, storing or exporting prompt or response plaintext, tool arguments or results, surrogate tables or secret values by default; any content-capture or request-mirroring feature.
- Passing through unknown request fields or bytes the gateway has not parsed to a known schema, in any mode.
- Failing open: forwarding the original request when a transform, reroute, classifier, policy load, ledger write or kill-switch read fails, or a classifier or detector does not finish in time, in an enforcing mode; lowering a mode automatically.
- Accepting unauthenticated AI traffic in any mode, or injecting a brokered credential into an unauthenticated request.
- Provider or tool credentials in workloads, agents, model context, tool definitions or tool arguments; forwarding a client's inbound credential upstream.
- Recording a detected credential's value, any part of it, its length or any hash of it.
- Shipping or enabling an unreviewed G-CRYPTO construction: format-preserving encryption, a home-made hybrid, an envelope profile, ledger keyed tags or chains, policy signatures, attestation binding.
- Rehydrating a surrogate minted in another session or for another principal, into a URL or link target, or into a sink not cleared for the original class.
- Approving a host by wildcard or pattern; patterns are for detection only.
- Accepting a loosening waiver from the file of the party being restricted, or letting a tool or agent fill `approved_by`.
- Calling a destination "verified ZDR", saying data "stayed in region", or describing the ledger as a "mathematical proof of compliance".
- Treating a clean AIBOM, a silent detector or an empty ledger as proof of absence.
- Production customer data through the gateway before P0b.

## Risks

- **Scope outruns review capacity.** Human reviewers are the bottleneck, as for 1.0. Mitigation: P0a reviews designs, not code; the buildable-now list needs only G-SEC reviews; each G-CRYPTO item is small and separately approvable.
- **Provider APIs change faster than the gateway.** Rejecting unknown fields breaks traffic when providers add fields. Mitigation: a fast update path, a per-field allow-list recorded in the ledger that treats the field as content to inspect, and early warning from `observe` deployments. This is the intended fail-closed trade-off.
- **A fail-closed gateway becomes a single point of failure.** Mitigation: N+1 replicas per zone, measured latency budgets, modes never lowered automatically, readiness criteria before moving a scope to `fail-closed`.
- **Bypass makes enforcement claims hollow.** Mitigation: deployment guides with "cannot guarantee" columns, IAM deny for cloud model services, AIBOM and the egress canary for detection, and readiness criteria that require measured coverage.
- **The gateway concentrates plaintext and credentials.** Mitigation: brokering by reference, short caches, zeroization, minimal process, per-tier deployments; stated as a residual risk, not solved.
- **Over-tainting pushes operators to declassify broadly.** Mitigation: sub-sessions, reroute to internal models, logged `declassify` by listed principals, readiness metrics.
- **Vendor attestation PKI and TCB churn.** Mitigation: W3 stays design-only until review; accepted TCB statuses are policy.
- **CI stays blocked.** Mitigation: `scripts/verify.sh` as the gate of record, recorded by the owner, and no integration on an unknown CI state.
- **The 1.0 review is delayed by this work.** Mitigation: the rc stays frozen, rc fixes live on `release/1.0`, and only design documents land before the release branch exists.

## Decisions for the owner (defaults apply until answered)

Answered on 2026-12-09:
- **Gate of record:** the local `scripts/verify.sh`, while GitHub Actions stays unavailable for billing; `ci.yml` is kept in step so it can take over.
- **Transform vs. explicit deny:** explicit flow denies are final in `transform` mode unless the flow sets `transformable = true` (W1-06b).
- **Per-user MCP configurations:** scanned, opt-in with `--ai-user-configs` (W1-09).
- **Reviews:** the owner asked for an AI-assisted pre-review of the P0a designs and the W1 gated code. Its findings are fixed or tracked, but it does not replace decision 10: P0a approval and P0b still need named humans, and every gated path stays "no human review recorded" until one signs.

Answered on 2026-12-09 (second round):
- **Call-site follow-ups:** finish both (W1-08c gateway route, W1-08d held-out labels).
- **Category coverage gaps:** close them, failing closed (W1-19a). Lead's recommendation, adopted: an implicit `uncategorised` category that a flow must name to cover, and `match.sources` / `match.detected` checked all-of for coverage, so anything a flow does not cover falls to the default deny.
- **1.x leftovers:** fix them (W1-19b), even though 1.x error and reason text changes.
- **Human review:** the owner states they reviewed the P0a designs and the gated paths and that they pass. Per `docs/reviews/LEDGER.toml` only the owner records an entry, so the review counts once the owner commits entries with their full name and the exact SHA-256 values (`cargo xtask review-gates --list`). Gateway code (W1-10 onward) starts when entries for the designs it depends on are in the ledger. The lead recommends a named cryptographer for the G-CRYPTO items (W1-14, W1-20, W1-21, W2-01) before their code; the owner decides.
- **GitHub Actions:** minutes cannot be topped up. Fuzzing and the perf scan are weekly, ci.yml runs once per change, and `AEGISQ_RUNNER` allows a self-hosted runner; `scripts/verify.sh` stays the gate of record.
- **Release tags:** the owner asked for v0.4.0 to v0.8.0 and v1.0.0-rc.1 on their release commits; this environment cannot push tags, so the owner pushes them.
- **Gateway repository:** `Marioiubas/aegisq-gateway` (private), created empty.

Proposed by the P0a design review input of 2026-12-13 (section 7 of [p0a-owner-design-review-2026-12-13.md](review/p0a-owner-design-review-2026-12-13.md)); recorded by workstream P0A-R-vault as proposed defaults, not decided. Each applies as a default only through the numbered decision or design-document decision it names, until the owner answers:
- **Credential custody:** external secret manager or federation only for W1 (decision 1 below; vault-and-ledger.md decision 1).
- **First KMS:** AWS KMS, subject to customer requirements (decision 5 below; vault-and-ledger.md decision 2).
- **KMS outage:** fail closed where an authorized unwrap is unavailable (vault-and-ledger.md decision 3).
- **Credential cache:** short, bounded and revocation-aware (vault-and-ledger.md decision 3 and section 1.6.1).
- **Envelope encryption:** E4 by default; E1 experimental, E2 deferred, E3 after interoperability and independent review (vault-and-ledger.md decision 4 and section 1.8.2).
- **Erasure granularity:** tenant-level initially; no unsupported per-subject guarantees (vault-and-ledger.md decision 5 and section 1.10.1).
- **Ledger class visibility:** explicit class metadata, accessible only to cleared reviewers (vault-and-ledger.md decision 6).
- **Prompt content tags:** disabled (vault-and-ledger.md decision 6 and section 2.2.3).
- **Observe-mode audit failure:** an explicit degraded state and an alert, with no enforcement claim (vault-and-ledger.md decision 7).
- **Checkpoint signatures:** an established format, classical initially, crypto-agile (decision 11 below; vault-and-ledger.md decision 8).
- **External anchoring:** a separate customer-controlled account with independent monitoring (vault-and-ledger.md decision 9).
- **Confidential computing:** P2, independently reviewed (vault-and-ledger.md decision 10).
- **HSM integration:** the out-of-process bridge as proposed (vault-and-ledger.md decision 11).
- **Tag verification:** KMS-side verification where authorized; no raw key export (vault-and-ledger.md decision 12).
- **Checkpoint signer:** a separate service, mandatory for strong assurance (vault-and-ledger.md decision 13).


1. **Repository and track.** Default: CLI-track features in this repository on `dev/2.x`; gateway and vault in a new repository the owner creates. Alternative: new crates in this workspace after 1.0.
2. **Release and development branches.** Default: the owner creates `release/1.0` and `dev/2.x` at `5862c1c`; rc fixes on `release/1.0`, forward-ported.
3. **First protocol targets.** Default: OpenAI Chat Completions, Anthropic Messages and MCP over HTTP (tools only) in W1; Gemini, OpenAI Responses and Embeddings in W2.
4. **Identity providers.** Default: SPIFFE/SPIRE X.509-SVIDs for services, OIDC workload identity for cloud workloads, the organisation's OIDC provider for users, RFC 8693 token exchange for delegation; sender-constrained tokens where the issuer supports them. Name the providers to test against first.
5. **KMS targets.** Default: AWS KMS first, then Google Cloud KMS and Azure Key Vault in W2; HSM through an out-of-process PKCS#11 bridge in W3.
6. **Licensing of new components.** Default: the same licence as this repository for the CLI-track features; the gateway repository's licence is the owner's choice before its first commit.
7. **Deployment model.** Default: customer-deployed only; no hosted or multi-tenant service.
8. **Fail-closed defaults.** Default: authentication and unknown-field denial in every mode, `observe` included; deny on transform or reroute failure in both enforcing modes; `observe` for new scopes and `fail-closed` for `restricted` scopes.
9. **Interfaces to IntelligenceOS, ComputeMesh and CodeProof.** Default: file formats listed above, agreed with those products' owners.
10. **Named reviewers for P0a and P0b**, and whether P0b includes an external security assessment of a deployed test system. Default: P0b requires both an implementation review and a crypto review by named humans.
11. **Ledger signing.** Default: the ledger requests signatures from a customer KMS through a separate signer service and never holds the key; this amends the "AegisQ never signs" rule of [signing.md](design/signing.md) for the ledger only.
12. **Pseudonymization timing.** Default: W1-late at the earliest, after G-CRYPTO approval, tagged surrogates only; FPE never scheduled.

Each design document lists further, narrower decisions; the defaults there apply until answered.
