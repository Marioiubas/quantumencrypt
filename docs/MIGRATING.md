# Migrating from 0.x to 1.0

Before 1.0, a minor version of AegisQ could change the command line, the report formats and the configuration files. From 1.0.0, the interfaces in [STABILITY.md](STABILITY.md) follow Semantic Versioning: within 1.x they only grow, and a flag that will go away first warns for at least one minor release. This page lists what changed across the 0.x versions that matters when you move a pipeline, a baseline or a configuration file to 1.0. The [CHANGELOG](../CHANGELOG.md) has every change, version by version.

Versions 0.2 and 0.3 were never released separately (their commits still said `0.1.0`), and no 0.x version was tagged; the CHANGELOG names the commits each version corresponds to.

## 1.1.0: `scan --fail-on` also fails an incomplete scan

**Behaviour change.** From 1.1, `aegisq scan --fail-on X` exits 1 when the scan is incomplete, even if no finding is at or above X. In 1.0 it exited 0. A CI job that passed with 1.0 can fail with 1.1 without any new finding. This is an owner-approved exception to the deprecation rule ([STABILITY.md](STABILITY.md#exit-codes)): the 1.0 gate passed on code AegisQ never analysed.

A scan is incomplete when something inside its declared scope was not analysed. Every output says what, under `coverage`:

| `coverage_failures` kind | What it means | What to do |
|---|---|---|
| `unsupported-language` | Files in a language AegisQ has no rules for (Swift, Elixir, shell...). | Review that code another way, or `--exclude` it to declare it out of scope. |
| `dependency-directory` | `node_modules`, `vendor`, `target` or another dependency or build directory was not entered. | `--include-vendored` to scan them, or `--exclude node_modules` (one per directory) to declare them out of scope. |
| `too-large`, `unreadable`, `unlistable-directory` | Files over the size limit, or files and directories that could not be read. | Fix permissions, or `--exclude` them. |
| `syntax-fallback` | Syntax analysis failed or ran out of time, so only line rules ran. | See the warnings; report a parser failure as a bug. |
| `unread-archive` | An archive or compressed file in a format AegisQ does not read (xz, bzip2, zstd, 7z, rar, ar, a gzip stream that holds no tar...). | Unpack it and scan the content, or `--exclude` it. |
| `nothing-analysed` | No file was analysed: an empty target, documentation only, or everything excluded. A scan that read nothing is not evidence. | Check the scan target. |
| `artefact-content` | Members, image layers or parts of an archive or executable were not analysed: encrypted, unreadable, over a size cap, nested too deep, or left when a limit stopped the walk. | See the warnings; scan the content another way, or raise the caps where that is safe. |

Archive and image members count as files do: a member in a language without rules, or one whose syntax analysis fell back, adds to `unsupported-language` and `syntax-fallback`. A container image with shell scripts in it is therefore incomplete, as the same scripts on disk are. Extensionless scripts are read by their `#!` line (a Python script gets the Python rules; a shell script counts as shell), source in UTF-16 with a byte-order mark is decoded and scanned, and Jupyter notebooks' code cells are scanned; each of these may add findings or coverage failures that 1.0 did not report. [COMPLETENESS_MATRIX.md](COMPLETENESS_MATRIX.md) lists every case tested, and the ones still open.

`--exclude` is an explicit, recorded decision: excluded paths are listed under `coverage.scope_exclusions` with `declared_by: "--exclude"`, and `coverage.scope.exclude` lists the patterns, so whoever reads the report sees what was left out and why. Do not exclude code to make a gate pass; that makes the report say less, not the code safer.

For an advisory job that must not fail on incompleteness, add `--allow-incomplete`. It changes the exit status only: findings at or above X still exit 1, the report still says `complete: false` and `evidence_status: "inconclusive"`, the gate outcome is `inconclusive`, and standard error says the run is not a security pass. Without `--fail-on` or `--fail-on-incomplete`, a scan is exploratory and exits 0 as before, with the verdict in every output. `--allow-incomplete` without `--fail-on`, or together with `--fail-on-incomplete`, is a usage error (exit 2).

Since 1.1.0-dev, `coverage` may also carry `uncertainties` and `runtime_selections` (both left out when empty): calls that select their algorithm at run time from a value the scan did not resolve, such as `hashlib.new(name)` or `Cipher.getInstance(alg)`. They are neither findings nor coverage failures and change neither `complete` nor the exit status; what such a call uses is unknown, not safe. To review them, read `runtime_selections` (path, line, API and the line as evidence). Readers of the report schema need no change: the fields are additive.

Tools that read AegisQ reports should treat a report whose `coverage.evidence_status` is `inconclusive` as inconclusive at best, never as a pass, unless their own acceptance requirements, set independently of the scan, explicitly accept the declared scope (docs/NOETFORM_INTEGRATION_SPEC.md, I-2 and I-3).

## 1.1.0: `probe --fail-on` also fails on an incomplete probe

**Behaviour change.** From 1.1, `aegisq probe --fail-on X` exits 1 when a target, or a part of it, could not be checked, even without a finding at or above X. In 1.0 it exited 0 with a warning, also when no target was reached at all. A nightly probe of many targets may start to fail where one of them is down: read `coverage.coverage_failures` in the report ([ALLOWLIST.md](ALLOWLIST.md#what-could-not-be-checked) explains the kinds), then repair or remove the target, raise `--timeout`, or add `--allow-incomplete` for an advisory run. `--fail-on-incomplete` works without a level, as for `scan`.

`aegisq diff` no longer counts a probe finding as *resolved* when the later report does not show that its target was checked in full; it names these targets in a warning.

## 1.1.0: `diff --fail-on-new` and `policy check` also fail on an incomplete scan

**Behaviour change.** From 1.1, `aegisq diff --fail-on-new X` exits 1 when the *later* input is from an incomplete scan, and `aegisq policy check` exits 1 when its input is, even without a new finding or a violation. In 1.0 both exited 0: a key moved into a directory the scan does not enter passed the documented pipeline. It follows the same rule as `scan --fail-on` above, and the same table says what to do. For advisory runs, both take `--allow-incomplete`; the output still calls the result inconclusive.

Inputs that do not say whether their scan was complete (reports and CBOMs from before 1.1, or from other tools) are gated on their findings as before, with a note on stderr.

Other stricter readings of the same release:

- **`policy check` with a pinned rule file and scopes from the scanned tree** exits 2. If you use `--policy-sha256` with rules that have a `scope`, and your `aegisq.toml` is in the repository you scan, either scan with `--config` and a file from outside it or add `--trust-scanned-scopes`; [POLICY.md](POLICY.md#scopes-and-the-scanned-tree) explains the choice.
- **`policy check` with a pinned rule file and scopes that the check cannot vouch for** exits 2 as well: when the report does not say where its scopes come from (reports of 1.0 and before; scan again, or accept it with `--trust-scanned-scopes`), and when a rule names a scope that the scan did not have (`--trust-scanned-scopes` does not change that; correct the name, or take the rule out of the pinned file). The example pack `eu-pqc-roadmap.toml` has rules for `High-risk*` and `Firmware*`: edit or remove them before you pin your copy.
- **`diff`** reports a new finding as new when an older one like it was suppressed in the same change, and a finding whose quantum status got worse at the same priority as *worsened*.
- **Rule files and `aegisq.toml`** with a path pattern that can match nothing (empty, or ending in `/`), an `aegisq.toml` scope with an empty `paths` list, or an `aegisq.toml` over the limits in [POLICY.md](POLICY.md#limits-and-threats) are refused (exit 2) instead of silently doing nothing or stalling the scan.
- **CBOMs from other tools**: a component takes the worst of what its name, object identifier and other properties say, never the first one recognised; asset types that CycloneDX 1.6 does not define are refused. Fingerprints of findings read *best effort* changed, so compare two such CBOMs with the same AegisQ version.
- **`bench kat --vectors DIR`** exits 2 when a set that the directory's manifest lists is missing or altered, when a test group does not say what it tests, and when a provider you named ran no test at all. A vector set in a subdirectory, or one named `.JSON`, is refused when there is a manifest and named otherwise; a repeated key in a set, or in an answer of a `--provider-cmd` program, is refused.

## 1.1.0: `diff --fail-on-new` also fails when the later scan covered less

**Behaviour change**, approved by the owner on 2026-12-25 ([STABILITY.md](STABILITY.md#exit-codes)). A finding in a directory that only the later scan excludes was *resolved* or not shown, and the gate passed. From 1.1, `aegisq diff --fail-on-new X` exits 1 when the later input declares a smaller scope than the earlier one, and the diff names what is missing (in JSON under `scope_reduced`). An equal or larger scope changes nothing.

What to do: scan both sides with the same flags, from the same directory of the repository and with as many `--kms-export` files: since the review of 2026-12-25 the scope includes them. When a new `--exclude` is meant, make a new baseline with it, after a look at what it leaves out. For an advisory run, add `--allow-incomplete`. Patterns are compared as text, so a pattern that you only write in another way counts as a new one. Inputs that do not say what their scope was (reports and CBOMs from before 1.1, or from other tools) give a warning, not a failure.

Also changed by the review of 2026-12-24:

- **`diff` matches findings by path, detector, asset, algorithm, usage and number**, no longer by the fingerprint alone. For honest inputs the result is the same, and older reports and CBOMs are read as before. When a finding has the fingerprint of a different earlier one, it is new, and a warning says so.
- **CBOMs** written by 1.1 carry two more values, a digest of each finding's evidence line (in `aegisq:occurrenceIdentity`) and one of the policy assumptions, so that a diff of CBOMs notices what a diff of JSON reports notices. Findings without a recognised algorithm, which earlier CBOMs left out, are in them as the component `unknown`, so against an older CBOM they can appear as *new*. A protocol with broken versions has the property `aegisq:weakVersions` (since 1.1.0): what is broken in it, separated by commas. An older CBOM does not have it, so a broken version that was added since is *unchanged* against it, with a remark.
- **Exit status 101 is gone.** A command whose output cannot be written, for example `aegisq scan . | head -1`, exits 2 with a message.
- **`scan --subject NAME`** sets the name of what was scanned; without it, the report has the name of the directory, as before.

Also changed by the review of 2026-12-25; the owner has not decided yet whether the first three are accepted as exceptions to the stability contract:

- **Waivers have to name every algorithm of a finding.** For a certificate that is its key and its signature: `family = ["ecdsa", "rsa"]`. A waiver by `paths` alone is as before.
- **Deny rules match other spellings of a name**, so a rule on `SHA1` that never matched can fail now.
- **More makes a scan incomplete, and more is found**: Terraform keys whose spec is an expression, `ipsec.conf` proposals, archives with odd names, links to nothing or data behind a script; digests and key sizes in `openssl.cnf`, OpenVPN files, more calls in source code. A gate can fail on what was missed before.
- **DSA has its size in its name** (`DSA-1024`) where a key or certificate gives it, so such findings have a new fingerprint: renew the suppressions and baselines tied to them. A deny rule on `DSA` still matches every size; a waiver has to name the size, or be `DSA-*`.

## In short

1. Re-scan with 1.0 and keep the new JSON report (`--json`) as your baseline. `aegisq diff` reads JSON reports and CBOMs from 0.4.0 on, but findings that 0.x could not see (below) appear as *new* against an older baseline.
2. Keep your `aegisq.toml`, allow-lists and policy rule files: every file written for 0.4.0 or later loads with the same meaning, except the few that 1.1 refuses (above).
3. If `aegisq probe` targets have names that resolve to several addresses, check the one-address rule (0.8, below).
4. Use `--reproducible` (or set `SOURCE_DATE_EPOCH`) where you compare or sign reports.

## Reports and baselines

- **`schema_version`** (0.4). Native JSON reports, diff JSON and bench JSON carry `"schema_version": "1"`, and `diff` and `policy check` refuse a report from another major version (exit 2). Reports from before 0.4 have no `schema_version`; `diff` still reads them, but only reports from 0.4.0 on are checked by test (`tests/compat/`), so re-scan rather than rely on older ones. The JSON Schemas are in `schemas/` and in each release ([STABILITY.md](STABILITY.md#report-formats)).
- **Fingerprints** (fp1). Each finding's fingerprint is a hash of its path, detector, asset name, algorithm and usage, never its line number, and `diff`, SARIF `partialFingerprints` and the CBOM's `aegisq:fingerprint` all use it. It is fixed for 1.x. Before 1.0 a change of detector changed the fingerprint of the findings it made, so they showed as resolved and new: in 0.6, the curve of a WebCrypto `ECDH` key moved from `js.namedcurve` (reported as ECDSA) to `js.webcrypto.ecdh.curve`, and the curve passed to .NET `ECDiffieHellman.Create` from `cs.curve` to `cs.ecdh.curve`. Reports from 0.1.0 predate stable fingerprints.
- **CBOM** (0.5). Every CBOM occurrence carries its finding's `aegisq:fingerprint` and `aegisq:occurrenceIdentity`, so `diff` and `policy check` read AegisQ's own CBOMs exactly like its JSON reports. CBOMs from earlier versions lack these properties and are read best effort, like other tools' CBOMs; diff the JSON report instead. Since 0.5, a library named by several manifests is one `library` component with one occurrence per manifest entry (before, only the first was kept).
- **Ordering** (0.4). Findings, CBOM components and diff entries are in a canonical order, so output no longer depends on the order files were found. With `--reproducible` or `SOURCE_DATE_EPOCH`, JSON, SARIF and CBOM output is byte-identical for the same input.
- **New findings that are not new code.** A scan with 1.0 sees more than 0.x did, and against an older baseline these appear as *new*:
  - syntax analysis of TypeScript/TSX, JavaScript, C# and Rust (0.6), and wrapper functions followed one level deep in every parsed language (0.6);
  - JAR, WAR and EAR archives, ELF and PE executables and local container images (0.7), found by their contents during a directory scan, and `scan --image` for an OCI layout or `docker save` tarball;
  - KMS key specs from Terraform `.tf` files (and state with `--include-tfstate`) and from AWS, Google Cloud and Azure CLI JSON exports (`--kms-export`) (0.7);
  - from `probe`, TLS 1.0 and 1.1 acceptance (`probe.tls.version` findings, 0.8) and STARTTLS targets (0.8).

  Re-scanning with 1.0 and keeping that report as the baseline avoids reading these as regressions.

## Output files

Since 0.4, every file AegisQ writes (`--output`, `--json`, `--cbom`, `--sarif`, `--markdown`, and the output of `diff`, `bench` and `policy check`) is created with mode 0600 on Unix, and AegisQ refuses (exit 2) to write through a symbolic link at an output path; an existing regular file keeps its permissions. If a later step of your pipeline runs as another user, set the permissions you need after the scan.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success: nothing tripped a gate |
| 1 | A gate tripped: `--fail-on` (since 1.1, also an incomplete scan or probe; above), `--fail-on-incomplete` (`scan`, `probe`), `diff --fail-on-new`, a `policy check` violation (for both since 1.1, also an incomplete scan, and for `diff` a smaller one; above), a failed known-answer test or size check, or a `verify` failure |
| 2 | A usage, configuration or allow-list error, including a refused probe target, a malformed `SOURCE_DATE_EPOCH`, an input from a future major version, an output path that is a symbolic link, and an unsigned input under `--require-signed` |

From 1.0 this table is part of the contract and printed by `aegisq --help`. A CI job that treats any non-zero exit as a finding should tell 1 (findings) from 2 (the job is misconfigured).

## The probe allow-list (0.8)

Allow-lists written for earlier versions load unchanged, but `aegisq probe` now contacts **exactly one IP address per entry** ([ALLOWLIST.md](ALLOWLIST.md#one-address-per-target)): the entry's `address` pin, the host itself when it is an IP address, or the first address its name resolves to, resolved once. Before 0.8, every handshake re-resolved the name and connected to the first address that accepted, so one entry could reach several hosts, and a refused address was skipped for the next one. Now a target whose address refuses is reported unreachable.

- To probe a particular host behind a name, pin it with `address = "..."`; the name is still sent as the TLS server name.
- To probe several hosts, list each as its own entry (by IP address as `host`, which sends no server name, or by distinct names).
- Findings record the address contacted (`address` in the JSON report), and `--audit-log FILE` appends a line per target, including one written before each contact.

Also new in 0.8: the STARTTLS protocol values `smtp-starttls`, `ldap-starttls` and `postgres-starttls`, and `[[proxy]]` entries for SOCKS5. A proxy with credentials (`username_env`/`password_env`) must have an `address` pin or an IP address as its host, or the file is refused. Proxies are never taken from flags or the `*_PROXY` environment variables.

## Policy rule files and timeline packs (0.5)

`aegisq policy check` rule files carry `schema_version = 1` and are unchanged since they were introduced. The example timeline packs in `examples/policies/` are editable examples, never loaded by default and labelled UNREVIEWED; no entry has been verified by a person yet. Copy one, check it against its source, and pin your copy with `--policy-sha256`. Since 1.1 the pin does not accept scopes from the scanned tree ([above](#110-diff---fail-on-new-and-policy-check-also-fail-on-an-incomplete-scan)).

## Building

- Rust 1.90 or later is needed since 0.2 (tree-sitter 0.27).
- `--no-default-features` builds the pure-Rust scanner, with no C code, no `probe` and no `bench`; `--no-syntax` turns syntax analysis off for one run of the full build.
- Releases carry binaries for five targets ([INSTALL.md](INSTALL.md)); check them as described in [VERIFYING_RELEASES.md](VERIFYING_RELEASES.md).

## What stays outside the contract

- `attest`, `verify` and `diff --require-signed` (feature `experimental-signing`): they may change in any release until a human review of the signing design is recorded.
- `aegisq generate` (completions and man pages), the wording of text and Markdown output and of `--help`, timings in `bench` output, and the Rust APIs of the library crates.

See [STABILITY.md](STABILITY.md#what-is-not-covered).

## After 1.0

Within 1.x, a renamed or removed flag keeps working for at least one minor release and prints a deprecation warning on stderr (the exit code and the machine-readable output are unchanged), so a pipeline that watches stderr sees it coming. Report formats only gain optional fields; the schemas accept unknown fields, so a 1.x consumer keeps validating newer 1.x output.
