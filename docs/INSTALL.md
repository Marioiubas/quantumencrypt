# Installing AegisQ

AegisQ is one command-line program, `aegisq`. It runs on Linux, macOS and Windows, needs no service, database or network access to scan, and stores nothing outside the files you ask it to write. This page covers the release archives, building from source, the optional features, and shell completions and man pages. [CLI.md](CLI.md) is the command reference; the [README](../README.md) has a walk-through.

## Which build to choose

AegisQ comes in two builds:

| Build | Has | Needs to build | Release archives |
|---|---|---|---|
| **Full** (default features `ast`, `probe`, `bench`) | `scan` with syntax analysis of Python, Java, Go, TypeScript/TSX, JavaScript, C# and Rust; `probe`; `bench kat` and `bench sizes`; `diff`, `policy check`, `classify`, `mosca` | Rust 1.90 or later, a C compiler and CMake (tree-sitter and AWS-LC are C) | x86_64 and aarch64 Linux (glibc) |
| **Pure Rust** (`--no-default-features`) | `scan` with line rules only (no syntax analysis), `diff`, `policy check`, `classify`, `mosca`; no `probe`, no `bench`, and no C code at all | Rust 1.90 or later | x86_64 Linux (musl, statically linked), macOS on Apple silicon, Windows x86_64 |

Both builds read the same configuration files and write the same report formats. Line rules find fewer occurrences than syntax analysis in the languages it covers (multi-line calls, constants and wrapper functions are followed only with syntax analysis), so prefer the full build where you can build or run it. The pure-Rust build suits locked-down CI runners and machines without a C toolchain.

`experimental-signing` is a third, non-default feature: it adds `attest`, `verify` and `diff --require-signed`. It is outside the stability contract and its output is labelled UNREVIEWED until a human review of its design is recorded ([REVIEW_STATUS.md](REVIEW_STATUS.md)); no release archive enables it.

## From a release archive

No release has been published yet. Once one is, each release on the repository's GitHub Releases page carries:

| File | Contents |
|---|---|
| `aegisq-<version>-<target>.tar.gz` (`.zip` for Windows) | the `aegisq` binary in a directory `aegisq-<version>-<target>/`, with `README.md`, `CHANGELOG.md` and the licences |
| `aegisq-<version>-completions.tar.gz` | completion scripts for bash, zsh, fish, PowerShell and elvish |
| `aegisq-<version>-man.tar.gz` | one man page per command |
| `aegisq-<version>-schemas.tar.gz` | the JSON Schemas of the report formats |
| `aegisq-<version>-<target>.sbom.cdx.json`, `aegisq-<version>.cbom.cdx.json` | a CycloneDX SBOM per target, and AegisQ's own CBOM |
| `SHA256SUMS`, `SHA256SUMS.sigstore.json` | checksums of every file, and a keyless signature over them |

The targets are `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` (full build), and `x86_64-unknown-linux-musl`, `aarch64-apple-darwin` and `x86_64-pc-windows-msvc` (pure Rust). [RELEASING.md](RELEASING.md) describes how each file is built.

1. Download the archive for your platform and `SHA256SUMS`, for example with the GitHub CLI:

   ```bash
   gh release download v<version> --repo marioiubas/quantumencrypt \
       --pattern 'aegisq-<version>-x86_64-unknown-linux-gnu.tar.gz' --pattern 'SHA256SUMS*'
   ```

2. **Verify it before you run it**, as described in [VERIFYING_RELEASES.md](VERIFYING_RELEASES.md): at least `sha256sum --ignore-missing -c SHA256SUMS` and `gh attestation verify`.

3. Unpack it and put the binary on your `PATH`:

   ```bash
   tar -xzf aegisq-<version>-x86_64-unknown-linux-gnu.tar.gz
   install -m 755 aegisq-<version>-x86_64-unknown-linux-gnu/aegisq ~/.local/bin/aegisq
   ```

   On Windows, extract the `.zip` and put the folder holding `aegisq.exe` on your `Path`. On macOS, a binary downloaded with a browser carries the quarantine attribute; after verifying it, remove the attribute with `xattr -d com.apple.quarantine aegisq` (a download with `gh` or `curl` has none). The macOS binary is not notarised.

4. Check it runs:

   ```bash
   aegisq --version
   ```

## From source

You need Rust 1.90 or later ([rustup](https://rustup.rs/)). For the full build you also need a C compiler and CMake (for example `apt-get install build-essential cmake` on Debian or Ubuntu, the Xcode command-line tools and `brew install cmake` on macOS, or Visual Studio's C++ build tools and CMake on Windows).

From a checkout of the repository:

```bash
# Full build: the default features.
cargo install --locked --path crates/aegisq-cli

# Pure-Rust build: line rules only, no probe or bench, no C compiler needed.
cargo install --locked --path crates/aegisq-cli --no-default-features
```

`--locked` builds with the exact dependency versions in `Cargo.lock`, which `cargo deny` checks in CI. `cargo install` puts `aegisq` in `~/.cargo/bin`. To build without installing, use `cargo build --release --locked` (add `--no-default-features` for the pure-Rust build) and run `target/release/aegisq`.

The features can also be combined one by one:

| Feature | Adds | Needs |
|---|---|---|
| `ast` | Syntax analysis of Python, Java, Go, TypeScript/TSX, JavaScript, C# and Rust in `scan` (`--no-syntax` turns it off for one run) | a C compiler (tree-sitter) |
| `probe` | `aegisq probe` (rustls with AWS-LC) | a C compiler and CMake (AWS-LC) |
| `bench` | `aegisq bench kat` and `aegisq bench sizes` (AWS-LC and RustCrypto providers) | a C compiler and CMake (AWS-LC) |
| `experimental-signing` | `aegisq attest`, `aegisq verify` and `diff --require-signed` (pure Rust); outside the stability contract, UNREVIEWED | nothing extra |
| `experimental-ai` | Development builds of `dev/2.x` only: `scan --ai` and `--aibom` (AI assets from dependency manifests and a CycloneDX AIBOM; experimental, heuristic, outside the stability contract, UNREVIEWED; [PLAN_2.0.md](PLAN_2.0.md) W1-01) and `--inventory-feed` (W1-03, not implemented yet: it refuses to run with exit 2) | nothing extra |
| `experimental-data-policy` | Development builds of `dev/2.x` only: `aegisq policy lint`, `policy resolve` and `policy test` ([PLAN_2.0.md](PLAN_2.0.md) W1-04 to W1-06). Experimental and UNREVIEWED | nothing extra |
| `experimental-helpers` | Development builds of `dev/2.x` only: helper following in `scan` (a call to a project function whose body uses a fixed algorithm is reported at the call, one level deep, in the same file and across files; [DISCOVERY_ACCURACY_REPORT.md](DISCOVERY_ACCURACY_REPORT.md) section 7 step 5b). Experimental, outside the stability contract, off until the corpus is relabelled | nothing extra |

For example, a scanner with syntax analysis but without the network-capable `probe`:

```bash
cargo install --locked --path crates/aegisq-cli --no-default-features --features ast
```

All crates are `publish = false`: AegisQ is not on crates.io, so `cargo install aegisq` does not install it.

## Shell completions and man pages

Release archives include both (above). From any build, generate them from the binary itself, so they always match its flags:

```bash
aegisq generate completions bash > aegisq.bash          # also zsh, fish, powershell, elvish
aegisq generate man --out-dir man1                      # aegisq.1, aegisq-scan.1, ...
```

Where to put them depends on your system. Common places:

| Shell or pager | Install |
|---|---|
| bash | `install -m 644 aegisq.bash ~/.local/share/bash-completion/completions/aegisq` |
| zsh | `install -m 644 _aegisq ~/.zfunc/_aegisq`, with `fpath+=(~/.zfunc)` before `compinit` in `~/.zshrc` |
| fish | `install -m 644 aegisq.fish ~/.config/fish/completions/aegisq.fish` |
| PowerShell | `. path\to\_aegisq.ps1` in your `$PROFILE` |
| man | `install -m 644 man1/*.1 ~/.local/share/man/man1/` |

The generated files are written owner-only (mode 0600) and never through a symbolic link, so install them with the mode your system needs, as above. `aegisq generate` is hidden from `--help` and outside the stability contract ([STABILITY.md](STABILITY.md)).

## Optional tools

None of these are needed to scan. They are used by parts of AegisQ that test other implementations:

- **Go 1.24 or later**: the Go `crypto/mlkem` known-answer-test provider (`tools/providers/go-mlkem`) and the Go hybrid-TLS interop tests.
- **OpenSSL 3.5**, built from the pinned tarball by `cargo xtask openssl-build`: the OpenSSL known-answer-test provider (`tools/providers/openssl35`) and the OpenSSL interop tests. AegisQ itself never links to OpenSSL.

## Check the installation

Scan the bundled example (from a checkout of the repository):

```bash
aegisq scan examples/simulated-bank
```

It reports 61 findings for the simulated bank and exits 0. Use `--fail-on high` to make findings at or above a priority fail a CI job (exit status 1), as described in the [README](../README.md).

## Upgrading and removing

Upgrading from a 0.x version: see [MIGRATING.md](MIGRATING.md). To remove AegisQ, delete the binary (`cargo uninstall aegisq-cli` for a `cargo install`), and the completion scripts and man pages you installed. AegisQ keeps no state, cache or configuration of its own; `aegisq.toml`, allow-lists and policy files are files you wrote.
