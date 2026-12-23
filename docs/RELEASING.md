# Releasing AegisQ

This is the per-release checklist and a description of the release pipeline: `.github/workflows/release.yml` and `cargo xtask release` (`xtask/src/release.rs`, formerly `scripts/release.py`), the command the workflow calls for every artefact. Agents prepare a release up to a passing dry run. Only the owner creates `v*` tags, approves the `release` environment and publishes a release. The workflow itself only creates a **draft**.

## What a release contains

| Artefact | What it is |
|---|---|
| `aegisq-<version>-x86_64-unknown-linux-gnu.tar.gz` | `aegisq` with every default feature (syntax analysis, `probe`, `bench`), plus README, CHANGELOG and licences |
| `aegisq-<version>-aarch64-unknown-linux-gnu.tar.gz` | the same, built natively on an `ubuntu-24.04-arm` runner |
| `aegisq-<version>-x86_64-unknown-linux-musl.tar.gz` | the pure-Rust scanner (`--no-default-features`: line rules only, no `probe` or `bench`, no C code), statically linked |
| `aegisq-<version>-aarch64-apple-darwin.tar.gz` | the pure-Rust scanner for macOS on Apple silicon |
| `aegisq-<version>-x86_64-pc-windows-msvc.zip` | the pure-Rust scanner for Windows |
| `aegisq-<version>-<target>.sbom.cdx.json` | one CycloneDX 1.6 SBOM per target (cargo-cyclonedx, with that target's features), validated offline against the vendored schema |
| `aegisq-<version>.cbom.cdx.json` | AegisQ's own CBOM: the x86_64 binary scanning this source tree (the crates and the workspace manifests; tests, examples, fuzz corpora, docs, tools and scripts are excluded), validated offline. It lists the algorithms AegisQ's code and dependencies name, including the provider code of `aegisq bench`, and some names from its own detection tables |
| `aegisq-<version>-schemas.tar.gz` | the published JSON Schemas (`schemas/aegisq-*.v1.schema.json`) |
| `aegisq-<version>-completions.tar.gz` | completion scripts for bash, zsh, fish, PowerShell and elvish (`aegisq generate completions`) |
| `aegisq-<version>-man.tar.gz` | one man page per command (`aegisq generate man`) |
| `SHA256SUMS` | SHA-256 of every file above, in `sha256sum -c` format |
| `SHA256SUMS.sigstore.json` | a Sigstore keyless signature over `SHA256SUMS` (cosign bundle) |

Every file in `SHA256SUMS` also has a GitHub build provenance attestation (SLSA provenance, made by `actions/attest-build-provenance`), stored by GitHub and checked with `gh attestation verify`. Completions, man pages and the self-CBOM come from the full-feature x86_64 Linux build. The pure-Rust builds have no `probe` or `bench` subcommands, so their help omits those commands.

Every binary is built with `cargo auditable`, so its dependency list is embedded in the `.dep-v0` section (`cargo audit bin aegisq` reads it). Builds use `--locked`, the release toolchain pinned in `release.yml` (`RUST_RELEASE_TOOLCHAIN`), `SOURCE_DATE_EPOCH` set to the commit time, and `--remap-path-prefix` (and `-ffile-prefix-map` for the C code of tree-sitter and AWS-LC), so the checkout, the target directory and `CARGO_HOME` appear as `/aegisq`, `/target` and `/cargo`. A caller's `RUSTFLAGS` never reaches a release build. Archives are deterministic: sorted entries, fixed times, owners and modes.

## The workflow

`release.yml` runs on a push of a `v*` tag, and by hand (`workflow_dispatch`) as a dry run.

| Job | Runs | Permissions | What it does |
|---|---|---|---|
| `gate` | always | `contents: read` | re-runs every job of `ci.yml` on the commit (`ci.yml` is also a reusable workflow, `workflow_call`) |
| `source` | always | `contents: read` | checks out the commit (the SHA-256 checkout script), checks that a tag is exactly `v<workspace version>` and not a `-dev` version, and archives the commit with `git archive`; every build unpacks this one archive |
| `build` (5 targets) | after `gate` and `source` | `contents: read` | `cargo xtask release build`; the x86_64 Linux leg also runs `cargo xtask release extras` |
| `reproducibility` | after `build` | `contents: read` | builds the x86_64 Linux archive again in another directory and compares it byte for byte (`cargo xtask release compare`). Non-gating (`continue-on-error`): the result is in the job summary |
| `assemble` | after `build` | `contents: read` | checks the set of artefacts is complete (`check-dist`), writes and checks `SHA256SUMS`, and takes the release notes from the CHANGELOG section of the version (tags only) |
| `provenance` | tag pushes only, in the `release` environment | `contents: read`, `id-token: write`, `attestations: write` | verifies `SHA256SUMS`, attests build provenance for every file it lists, and signs `SHA256SUMS` with cosign (keyless) |
| `draft-release` | tag pushes only, after `provenance`, in the `release` environment | `contents: write` | verifies `SHA256SUMS` and creates a **draft** GitHub Release (`gh release create --draft --verify-tag`, marked pre-release for `-rc.N`) |

Least privilege, as reviewed for 09-03:

- The workflow default is `contents: read`, and every job states its own permissions.
- Only `provenance` can mint an OIDC token (`id-token: write`, which Sigstore and the attestation need) or write attestations. It reads the built files as workflow artefacts and runs no build or repository code: its steps are `sha256sum`, the pinned attestation action, the pinned cosign installer and `cosign sign-blob`.
- Only `draft-release` can write to the repository, and only to create a draft release for a tag that already exists. Nothing in the workflow creates or pushes tags, edits or publishes releases, or uses repository secrets.
- `provenance` and `draft-release` have `if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')`, so a dry run skips them, and both use the `release` environment, so neither starts until the owner approves it.
- GitHub values (tag names, refs) reach scripts only through `env:`, never as `${{ }}` inside a `run:` script.
- Third-party actions are pinned by full commit SHA; `cargo-auditable` and `cargo-cyclonedx` are installed with `cargo install --locked` at pinned versions.

`crates/aegisq-cli/tests/release_workflow.rs` checks these properties of `release.yml` (triggers, permissions per job, environments and conditions, draft-only, the five targets, that artefacts come from `cargo xtask release`, the checkout script), and the xtask tests check the command offline (build and SBOM commands, path remapping, deterministic archives whose uncompressed tar streams match pinned digests of what Python's tarfile wrote, `SHA256SUMS` with tampered, missing and unlisted files, tag checks, release notes).

## Owner set-up (once)

1. Create the `release` GitHub Environment (Settings, Environments) with the owner as required reviewer, "Prevent self-review" off (the owner pushes the tag and approves), and a deployment rule allowing only tags matching `v*`.
2. Restrict creation of `v*` tags to the owner with a tag ruleset.
3. Leave the repository variable `AEGISQ_PROVENANCE_FALLBACK` unset (see the rc.1 rehearsal).
4. GitHub Actions must be able to run jobs. Since 2026-12-08 the account's billing has stopped every job, so the dry run on GitHub has not run yet.

## Dry runs

### Locally

The local dry run builds the x86_64 Linux artefacts, the SBOMs, the self-CBOM, the schemas, completions and man pages and `SHA256SUMS` with the same script the workflow calls, then verifies them:

```bash
cargo install --locked cargo-auditable@0.7.8
cargo install --locked cargo-cyclonedx@0.5.10
cargo xtask release local --out target/dist
(cd target/dist && sha256sum -c SHA256SUMS)
```

To check reproducibility, unpack the same source somewhere else and build again with another target directory, then compare:

```bash
epoch=$(git log -1 --format=%ct)
(cd /elsewhere/aegisq-src && SOURCE_DATE_EPOCH=$epoch CARGO_TARGET_DIR=/tmp/aegisq-rebuild \
    cargo xtask release build --target x86_64-unknown-linux-gnu --out /tmp/aegisq-rebuild-dist)
cargo xtask release compare target/dist/aegisq-<version>-x86_64-unknown-linux-gnu.tar.gz \
    /tmp/aegisq-rebuild-dist/aegisq-<version>-x86_64-unknown-linux-gnu.tar.gz
```

On 2026-12-08 (version 0.9.0-dev, x86_64 Linux, Rust 1.97.0) the local dry run produced all ten files a local run makes (one archive, five SBOMs, the self-CBOM, schemas, completions, man pages) plus `SHA256SUMS`, every CBOM and SBOM validated, the binary contained no build path, and a second build from another directory and target directory was byte-identical. The pure-Rust `x86_64-unknown-linux-musl` archive was also built locally. The macOS, Windows and aarch64 builds have only run on GitHub's runners, so they are unverified until the dry run on GitHub runs.

On 2026-12-18 (version 1.1.0-dev, x86_64 Linux, Rust 1.100.1) `cargo xtask release local` replaced `python3 scripts/release.py local`. Run on the same tree and target directory, the two wrote byte-identical SBOMs (five) and self-CBOM, and the x86_64 Linux archive, schemas, completions and man pages had byte-identical uncompressed tar streams; only the gzip compression differs (miniz_oxide instead of zlib). A second `cargo xtask release build` from a copy of the tree in another directory, with another target directory, was byte-identical to the first, and its binary held no build path. The workflow steps that now call `cargo xtask release` have not run on GitHub yet.

### On GitHub

Agents may run the dry run on the branch; it creates no release and no attestation:

```bash
gh workflow run release.yml --ref <branch>
gh run list --workflow release.yml --limit 1         # note the run ID
gh run watch <run-id>
gh run download <run-id> --name release --dir dry-run
(cd dry-run && sha256sum -c SHA256SUMS)
cargo xtask release check-dist --version <version> dry-run
```

The dry run passes when `gate`, `source`, all five `build` legs and `assemble` are green and the `release` artefact holds the five archives, five SBOMs, the self-CBOM, the schemas, completions and man pages, and `SHA256SUMS`. `provenance` and `draft-release` must show as skipped. Read the `reproducibility` job's summary and record whether the two builds matched.

## Per-release checklist

For `vX.Y.Z` or `vX.Y.Z-rc.N`:

1. Every job of `ci.yml` is green on the release commit, and the lead has run `scripts/verify.sh --full` on it.
2. The workspace version in `Cargo.toml` is the release version (no `-dev`), and `CHANGELOG.md` has a `## [X.Y.Z] - <date>` section (it becomes the release notes; the workflow fails without it).
3. For 1.0.0: `cargo xtask review-gates --release` and `cargo xtask policy-packs --release` pass, and `docs/review/1.0-signoff.md` is signed by the owner, with the named reviewers, human or AI, and the scope of each.
4. A `workflow_dispatch` dry run of `release.yml` on the release commit is green (above).
5. The owner creates and pushes the tag: `git tag -s vX.Y.Z <commit> && git push origin vX.Y.Z`. Agents never create or push tags.
6. The tag push starts `release.yml`. When `gate`, the builds and `assemble` are green, the owner reviews the run and approves the `release` environment for `provenance`, then for `draft-release`.
7. Verify the draft's files as a user would (next section): download them with `gh release download vX.Y.Z --repo marioiubas/quantumencrypt --dir check`, then `sha256sum -c SHA256SUMS`, `gh attestation verify` on every file, and `cosign verify-blob` on `SHA256SUMS`.
8. Scan `examples/simulated-bank` with the downloaded x86_64 Linux binary and compare its JSON output (with `--reproducible`) with `crates/aegisq-cli/tests/golden/`.
9. Check the reproducibility summary of the run and note the result in the release notes.
10. The owner publishes the draft by hand. The workflow never publishes.
11. The lead moves the workspace version to the next `-dev` version.

## Verifying a release

Every artefact is listed in `SHA256SUMS`:

```bash
sha256sum --ignore-missing -c SHA256SUMS
```

Its build provenance shows which workflow run built it from which commit:

```bash
gh attestation verify aegisq-<version>-x86_64-unknown-linux-gnu.tar.gz --repo marioiubas/quantumencrypt
```

The keyless signature over `SHA256SUMS` was made by the release workflow for that tag:

```bash
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
    --certificate-identity "https://github.com/marioiubas/quantumencrypt/.github/workflows/release.yml@refs/tags/v<version>" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

`cargo audit bin aegisq` lists known advisories for the dependencies embedded in the binary.

These checks show that an artefact was built by this repository's release workflow from the tagged commit and has not changed since. They do not show that the code is free of defects, and AegisQ remains an assessment tool: it is not an audit, not FIPS 140-3 validation and not legal advice.

## The rc.1 rehearsal (SHA-256 repository)

This repository uses Git's SHA-256 object format, and some release tooling assumes 40-hex SHA-1 commit IDs. `1.0.0-rc.1` is the rehearsal for the first release with provenance; record each outcome in the 1.0 review packet:

1. **Checkout.** The `source` job uses the SHA-256 checkout script (as `ci.yml` does), and the other jobs build from its archive, so no job uses `actions/checkout`.
2. **Reusable workflow.** `gate` calls `./.github/workflows/ci.yml` at the same commit. If GitHub cannot resolve the 64-hex commit for the call, the run fails at once. Then replace `gate` with a job that runs `scripts/verify.sh` (which mirrors `ci.yml`) and tag the next rc.
3. **Attestation.** The SLSA provenance names the commit ID (`resolvedDependencies[].digest.gitCommit`, 64 hex digits here). If `actions/attest-build-provenance` fails, or `gh attestation verify` rejects the result:
   - the owner sets the repository variable `AEGISQ_PROVENANCE_FALLBACK=1` (Settings, Variables), which makes the attestation step non-blocking, and re-runs the failed jobs;
   - the release then relies on the fallback: `SHA256SUMS` plus its cosign keyless signature (`SHA256SUMS.sigstore.json`), which `provenance` always makes and which checks the workflow identity and tag without involving the commit ID;
   - the release notes say that build provenance attestations are missing and why, and verification uses `sha256sum -c` and `cosign verify-blob` as above;
   - the variable is removed again once a later rc attests successfully.
4. **Verification.** After the draft exists, run `gh attestation verify` on every file and `cosign verify-blob` on `SHA256SUMS`, as a user would, and record both outcomes.

Until the rehearsal succeeds, the statement in docs/THREAT_MODEL.md that supply-chain verification of release artefacts is out of scope stays.

## Updating the pins

- **Toolchain.** `RUST_RELEASE_TOOLCHAIN` in `release.yml` pins the compiler of release builds (independent of CI's stable and the 1.90 MSRV). Bump it on purpose, run the local dry run with the same version (`rustup run <version> ...`), and note it in the CHANGELOG.
- **Tools.** `CARGO_AUDITABLE_VERSION` and `CARGO_CYCLONEDX_VERSION` in `release.yml`, and the commands above.
- **Actions.** Like every workflow, `release.yml` pins third-party actions by commit SHA (checked by `crates/aegisq-cli/tests/repo_hygiene.rs`); Dependabot proposes updates.
