# Contributing to AegisQ

AegisQ is a read-only post-quantum migration assessment toolkit. It finds and classifies cryptography; it never implements it. Most of the code is written by agents under the workflow in [docs/PLAN_1.0.md](docs/PLAN_1.0.md), and the rules below apply to every contributor, human or agent.

## Before you hand back or open a change

- Start with a failing test that encodes what the change must do. Detection rules need a positive case, a negative case (the name inside a string or comment) and a fixture. Known-answer and interop work needs a negative control. A parser of untrusted input needs a bounded design, a test that malformed input fails cleanly, a fuzz target ([fuzz/README.md](fuzz/README.md)) and a threat-model row in the same commit. A crash a fuzzer finds becomes a `fuzz/corpus/<target>/regression-*` input and a unit test before it is fixed.
- Run `scripts/verify.sh` (a shim for `cargo xtask verify`, which holds the gates in xtask/src/verify.rs). It runs the same gates as CI: rustfmt, gofmt and go vet, clippy with and without default features, the workspace tests with Go interop required, the pure-Rust dependency guard, the MSRV check, cargo-deny, CBOM validation, the review-gate script's tests and the advisory review-gate check.
- Never relax `-D warnings`, add `#[ignore]`, or drop an `AEGISQ_REQUIRE_*` variable to get green.
- Commit messages say what changed and why.

## CI

`scripts/verify.sh` is the gate of record whenever GitHub Actions cannot run. ci.yml runs on pushes to `main`, `release/**` and `dev/**` and on pull requests (a newer push cancels the older run), fuzzing and the performance scan run weekly, and Dependabot opens updates monthly.

Every workflow runs on GitHub-hosted runners. **Do not point a workflow at a self-hosted runner.** The repository is public and ci.yml runs on pull requests, so anyone who opens one would run their code on that machine. The repository variable `AEGISQ_RUNNER`, which used to select a self-hosted runner, is no longer read.

To run the gates on a Mac: only 127.0.0.1 answers there by default, and the probe tests also use 127.0.0.2, so add that address once per boot with `sudo ifconfig lo0 alias 127.0.0.2 up`. The performance smoke needs GNU time (`brew install gnu-time`).

## Review gates

Changes are sorted into three gates (G0, G-SEC, G-CRYPTO) by [docs/REVIEW_GATES.md](docs/REVIEW_GATES.md). In short: a new parser of untrusted input, network behaviour, FFI or C code is G-SEC; anything that signs, encrypts, verifies signatures, or changes what AegisQ calls safe is G-CRYPTO. Both need an independent review before release. [docs/REVIEW_STATUS.md](docs/REVIEW_STATUS.md) shows where every component stands.

**The author of a change never reviews it for a gate.** A cargo-vet entry, a green CI run or a passing known-answer test is no review either. A gate needs a named, independent reviewer, recorded by the owner in the ledger. Since the owner's decision of 2026-12-23 that reviewer may be an AI session other than the author's; it is always recorded as an AI review ([docs/REVIEW_GATES.md](docs/REVIEW_GATES.md#what-counts-as-a-review)).

A change to the classification snapshot (`crates/aegisq-core/tests/snapshots/classification.txt`) that moves an algorithm into `hybrid-pq` or `quantum-resistant` carries a `REVIEW-NEEDED:` line in its commit message and an entry in docs/REVIEW_STATUS.md. The snapshot test tells you when this applies.

## Owner-only files

Agents must never edit these, and human contributors leave them to the owner:

- entries in `docs/reviews/LEDGER.toml` (the review ledger);
- `.github/allowed_signers`;
- the release environment configuration (the GitHub `release` environment, its required reviewers, and the repository rules for `v*` tags);
- sign-off files, `docs/review/*-signoff.md`;
- every `verified_by` field, wherever it appears (the ledger, timeline policy packs, and any later file that has one).

An agent that believes one of these needs a change reports it to the owner instead.

## Stop and ask the owner

Stop, commit nothing unsafe, and escalate on any change that would:

- implement or compose cryptography beyond calling a maintained provider's API (no hand-written primitives, KEM combiners, KDFs, key wrap, composite signatures or key exchanges);
- read, decode or emit private-key material;
- widen the probe allow-list semantics (wildcards, ranges, more than one address per entry);
- make `aegisq scan` access the network;
- add `unsafe` Rust or Rust FFI (C providers run out of process only);
- create a tag, publish a release or publish a crate.

## Wording

Reports, documentation and commit messages never claim that something is "quantum-safe", "compliant", "certified", "audited" or "FIPS validated". AegisQ describes what it observed, with its method and limits; see [docs/SECURITY_ASSUMPTIONS.md](docs/SECURITY_ASSUMPTIONS.md).

## Security issues

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in public issues.

## Licence

Contributions are licensed under MIT OR Apache-2.0, like the rest of the repository.
