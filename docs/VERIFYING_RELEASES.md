# Verifying an AegisQ release

AegisQ reads your source code, configuration and, with `probe`, your network, so check that a downloaded binary is the one this repository's release workflow built before you run it. This page is for users. [RELEASING.md](RELEASING.md) describes how releases are built and the maintainers' checklist; [INSTALL.md](INSTALL.md) covers installing.

No release has been published yet, and the release workflow has not yet run on a tag. The commands below are the ones the release process is designed for; the first release candidate is also the rehearsal of the attestation step ([RELEASING.md](RELEASING.md#the-rc1-rehearsal-sha-256-repository)), and its release notes say if anything differs.

## What you need

- A SHA-256 tool: `sha256sum` (Linux), `shasum -a 256` (macOS) or PowerShell's `Get-FileHash`.
- The [GitHub CLI](https://cli.github.com/) (`gh`), recent enough to have `gh attestation verify`, for the build provenance.
- [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 2.x, for the signature over `SHA256SUMS`.

Download the files you want together with `SHA256SUMS` and `SHA256SUMS.sigstore.json`:

```bash
gh release download v<version> --repo marioiubas/quantumencrypt --dir aegisq-release
cd aegisq-release
```

## 1. Checksums

`SHA256SUMS` lists the SHA-256 of every release file. Check the files you downloaded against it:

```bash
sha256sum --ignore-missing -c SHA256SUMS
```

On macOS, check each file you downloaded by its line:

```bash
grep ' aegisq-<version>-aarch64-apple-darwin.tar.gz$' SHA256SUMS | shasum -a 256 -c
```

On Windows, compare `(Get-FileHash aegisq-<version>-x86_64-pc-windows-msvc.zip -Algorithm SHA256).Hash` with the file's line in `SHA256SUMS` (case does not matter).

Every file must say `OK`. A checksum alone only shows that the file matches the list; steps 2 and 3 show who made the list and the files.

## 2. Build provenance

Every file in `SHA256SUMS` has a build provenance attestation (SLSA provenance) that GitHub stores and that names the workflow run, the repository and the commit that built it:

```bash
gh attestation verify aegisq-<version>-x86_64-unknown-linux-gnu.tar.gz \
    --repo marioiubas/quantumencrypt \
    --signer-workflow marioiubas/quantumencrypt/.github/workflows/release.yml \
    --source-ref refs/tags/v<version> \
    --deny-self-hosted-runners
```

`--repo` alone checks that the attestation was made in this repository; `--signer-workflow` and `--source-ref` also require that the release workflow made it for that tag, and `--deny-self-hosted-runners` that it ran on a GitHub-hosted runner. Run it for each file you use (a shell loop over `SHA256SUMS` does all of them):

```bash
cut -d' ' -f3 SHA256SUMS | while read -r f; do
    gh attestation verify "$f" --repo marioiubas/quantumencrypt \
        --signer-workflow marioiubas/quantumencrypt/.github/workflows/release.yml \
        --source-ref refs/tags/v<version> --deny-self-hosted-runners || echo "FAILED: $f"
done
```

## 3. The signature over `SHA256SUMS`

The release workflow also signs `SHA256SUMS` with a Sigstore keyless signature. The certificate in the bundle must name the release workflow at the tag you downloaded:

```bash
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
    --certificate-identity "https://github.com/marioiubas/quantumencrypt/.github/workflows/release.yml@refs/tags/v<version>" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

This signature does not depend on the commit ID format. This repository uses Git's SHA-256 object format; if GitHub's attestation tooling cannot attest a release built from it, the release notes say that build provenance attestations are missing and why, and steps 1 and 3 are the verification for that release ([RELEASING.md](RELEASING.md#the-rc1-rehearsal-sha-256-repository)).

## 4. Dependencies (optional)

Every binary is built with `cargo auditable`, so the exact dependency list is embedded in it. [cargo-audit](https://crates.io/crates/cargo-audit) checks it against the RustSec advisory database:

```bash
cargo audit bin aegisq
```

Each target also has a CycloneDX SBOM (`aegisq-<version>-<target>.sbom.cdx.json`), and AegisQ's own CBOM (`aegisq-<version>.cbom.cdx.json`) lists the cryptographic algorithms its code and dependencies name. Both are covered by `SHA256SUMS` and the attestations. A checkout of the repository can validate them offline against the vendored CycloneDX schemas:

```bash
python3 scripts/validate_cbom.py aegisq-<version>.cbom.cdx.json
```

## 5. Rebuilding (optional)

Release builds use `--locked`, a pinned Rust toolchain, `SOURCE_DATE_EPOCH` set to the commit time and remapped build paths, and archives are deterministic, so a rebuild of the x86_64 Linux archive from the tagged commit is designed to be byte-identical. The release workflow compares two such builds and reports the result in its summary without gating on it; this has been confirmed on x86_64 Linux by local builds only. [RELEASING.md](RELEASING.md#locally) shows how to rebuild and compare with `scripts/release.py`.

## What these checks show

They show that a file was built by this repository's release workflow, on a GitHub-hosted runner, from the tagged commit, and has not changed since. They do not show that AegisQ is free of defects, and they say nothing about the quality of its findings. AegisQ is an assessment tool: its reports are a starting inventory to verify, not an audit, not FIPS 140-3 validation and not legal advice. [REVIEW_STATUS.md](REVIEW_STATUS.md) says which parts have had independent human review.

## If a check fails

Do not run the file. Download it again from the release page; if the check still fails, report it privately as described in [SECURITY.md](../SECURITY.md), with the file name, the release and the command output.
