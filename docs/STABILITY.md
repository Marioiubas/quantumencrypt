# Stability contract

From 1.0.0, AegisQ follows [Semantic Versioning](https://semver.org/) for the
interfaces listed here. Within 1.x, every listed interface keeps working as
documented: a minor release may add to it, and only a major release may remove
or rename anything. This document is the contract itself; each item names
the test that enforces it, so an incompatible change fails the build before
it can ship. It finalises the contract that [PLAN_1.0.md](PLAN_1.0.md)
("Stability contract") set out.

Before 1.0.0 (versions 0.x), a minor version may still change these
interfaces; the CHANGELOG records every change.

## What is covered

### Command line

The subcommands, their flags, short and long names, positional arguments,
defaults and possible values, of:

- `aegisq scan`, `aegisq probe`, `aegisq bench kat`, `aegisq bench sizes`,
  `aegisq diff`, `aegisq policy check`, `aegisq classify` and `aegisq mosca`.

Builds without the default features (`ast`, `probe`, `bench`) lack the
`probe` and `bench` subcommands; `--no-syntax` stays accepted. `attest`,
`verify` and `diff --require-signed` with its other flags (`--allowed-signers`,
`--signer`, `--before-signer`, `--after-signer`, `--before-sha256`, `--after-sha256`,
`--after-not-before`, `--subject`, `--allow-unordered`,
`--allow-subject-change`) exist only with the non-default
`experimental-signing` feature and are outside the contract until a human
review of the signing design is recorded
([REVIEW_STATUS.md](REVIEW_STATUS.md)).

Enforced by `crates/aegisq-cli/tests/cli_contract.rs`, which pins every
flag item by item, and `crates/aegisq-cli/tests/golden_help/`, which pins the
full `--help` text of every subcommand. The help text of builds with other
feature sets is pinned in `help/<command>@<features>.txt` where it differs.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success: nothing tripped a gate. |
| 1 | A gate tripped: `--fail-on` (a finding at or above it, or an incomplete scan or probe unless `--allow-incomplete`), `--fail-on-incomplete` (`scan`, `probe`), `diff --fail-on-new` or a `policy check` violation (for both, also an input from an incomplete scan, and for `diff` a later scan that covered less than the earlier one, unless `--allow-incomplete`), a failed known-answer test (`bench kat`), a provider output length that differs from the published size (`bench sizes`), or a `verify` failure. |
| 2 | A usage, configuration or allow-list error, including a probe target that is not on the allow-list, a malformed `SOURCE_DATE_EPOCH`, an input from a future major version, a result or message that cannot be written, an input under `--require-signed` that is unsigned, signed by another signer than the one named, or out of order, a report that `policy check --max-age` or `--subject` refuses, and a rule file pinned with `--policy-sha256` whose rules select by scopes from the scanned tree. |

`aegisq --help` prints this table. Enforced by `cli_contract.rs` (one case
per gate and error class) and by the pinned top-level help.

**Exception: `scan --fail-on` and incomplete scans (1.1).** From 1.1,
`aegisq scan --fail-on X` also exits 1 when the scan is incomplete, where
1.0 exited 0 if no finding was at or above X. This changes the exit code of
an existing flag without a deprecation period or a major release, which
rule 3 below would otherwise require. The owner approved the exception on
2026-12-20 because the 1.0 behaviour let a CI gate pass on code AegisQ
never analysed (docs/DISCOVERY_ACCURACY_REPORT.md, DA-1 and DA-2), which is
a security defect rather than a compatibility choice. `--allow-incomplete`
restores the exit status for advisory runs without changing what the
report says. [MIGRATING.md](MIGRATING.md#110-scan---fail-on-also-fails-an-incomplete-scan)
says what to do; `crates/aegisq-cli/tests/incomplete_gate.rs` pins the
behaviour.

**Exception: the other gates and incomplete scans (1.1).** For the same
reason, `aegisq diff --fail-on-new` and `aegisq policy check` exit 1 from 1.1
on when their input is from an incomplete scan (for `diff`, the later one),
unless `--allow-incomplete` is given, and `policy check --policy-sha256`
exits 2 when rules select by `scope` and the scopes come from an
`aegisq.toml` in the scanned tree, unless `--trust-scanned-scopes` is given.
1.0 exited 0 in these cases if no finding tripped the gate. Reports that do
not say whether they are complete keep the 1.0 exit status. The independent AI review of 2026-12-23 found both (U78-F1,
U9-F1, U9-F2), and the owner approved fixing its findings.
`crates/aegisq-cli/tests/report_gates.rs` pins the behaviour, and
[MIGRATING.md](MIGRATING.md#110-diff---fail-on-new-and-policy-check-also-fail-on-an-incomplete-scan)
says what to do.

The review of 2026-12-24 found two ways around the pin (U9b-1, U9b-2), so with
`--policy-sha256` two more cases exit 2 from 1.1 on: a report that does not
say where its scopes come from (unless `--trust-scanned-scopes` is given), and
a rule whose `scope` the scan did not have. A check that would take more than
the limit of work in [POLICY.md](POLICY.md#limits-and-threats) exits 2 as well
(U9b-4). Without a pin, the first two only warn. The owner approved these
three exceptions on 2026-12-25.

**Exception: `probe --fail-on` and targets that were not checked (1.1).**
From 1.1, `aegisq probe --fail-on X` exits 1 when a target, or a part of it,
could not be checked, unless `--allow-incomplete` is given; 1.0 exited 0 with
a warning, even when no target was reached. The second AI review
(2026-12-24, U6b-6) found it. The owner approved this exception on
2026-12-25.
`crates/aegisq-cli/tests/probe_cli.rs` pins the behaviour, and
[MIGRATING.md](MIGRATING.md#110-probe---fail-on-also-fails-on-an-incomplete-probe)
says what to do.

**Exception: known-answer tests that did not run (1.1).** `aegisq bench kat`
exits 2 from 1.1 on, instead of 0, when a vector set that the manifest of the
`--vectors` directory lists is missing or has another digest, when a test
group does not say which function or hash it tests, and when a provider named
with `--provider` or `--provider-cmd` ran no test. 1.0 left these out of the
run without failing it (U78-F6, U78-F7, U78-F10).
The owner approved this exception on 2026-12-25.
`crates/aegisq-cli/tests/bench_cli.rs` and `bench_external.rs` pin this.

**Exception: smaller scopes, altered reports and lost output (1.1).** The
second AI review (2026-12-24) found cases in which a gate passed, or ended
in a status outside the table. From 1.1 on:

- `aegisq diff --fail-on-new` exits 1, unless `--allow-incomplete` is given,
  when the later scan declares a smaller scope than the earlier one: an
  `--exclude` pattern more, no `--include-vendored` or `--include-tfstate`
  where the earlier one had it, `--no-syntax`, no rules for a language, or
  probe targets of the earlier run that were not checked in full (U78b-4).
  1.0 exited 0 and said nothing. A report that does not say what its scope
  was gives a warning only.
- It exits 1 for a new finding whose fingerprint equals that of another
  earlier finding, and for a new finding behind a suppression that moved
  (U78b-1, U78b-5). A report in which a private key is marked as suppressed,
  which no scan writes, counts the key as active.
- A CBOM whose private key stands under an asset type that has none is
  refused (exit 2), or read as a private key (U78b-8), and `policy check`
  finds more in CBOMs of other tools, because a name counts with every
  algorithm in it (U78b-2, U78b-7).
- Every command exits 2 when its output, or a message on standard error,
  cannot be written (a full disk, a closed pipe). 1.0 exited 101 (C2b-8).

`crates/aegisq-cli/tests/diff_scope.rs` and `probe_cli.rs`,
`crates/aegisq-report/tests/diff_identity.rs` and `cbom_in.rs` pin them, and
[MIGRATING.md](MIGRATING.md#110-diff---fail-on-new-also-fails-when-the-later-scan-covered-less)
says what to do. The owner approved these exceptions on 2026-12-25.

**Proposed exception, not approved yet: stricter gates after the third AI
review (1.1).** The review of 2026-12-25 found gates that passed wrongly. The
owner approved fixing them the same day, but has not decided on these changes
to what an existing command answers. From 1.1 on:

- `aegisq diff --fail-on-new` also counts as a smaller scope: a scan of a part
  of the repository that the earlier scan covered whole, of another place in
  it, or with fewer `--kms-export` files (V8-1). `--allow-incomplete` turns it
  off, as for the other smaller scopes.
- A waive rule with `family` or `algorithm` exempts a certificate only when it
  names the algorithm of the key and that of the signature (V11-1).
- A deny rule that names an algorithm in another spelling than AegisQ's
  matches it (V11-3), and `policy check` finds more in CBOMs of other tools:
  assets without a location, and small keys (V8-2, V8-3, V11-2).
- After the fourth AI review, of the same day: a waiver covers what it names.
  It no longer covers a size, a curve or a mode that a CBOM gives beside the
  name: `["RSA-4096"]` does not cover a parameter set of 1024,
  `["AES-256-GCM"]` not the mode `ecb`, `["ECDSA-P256"]` not the curve
  `secp112r1`, and `["RSA"]` not RSA with 1024 beside it. A pattern with a
  wildcard covers a joined name only if it names each algorithm in it:
  `["SHA*"]` does not cover `SHA1withRSA`. A wildcard over another spelling
  (`DES-EDE3*`, `prime*`) must also fit the name that AegisQ gives the
  algorithm (`3DES`, `ECDSA-P256`); the full spelling still counts (GX-1,
  GX-2, U9A-1). After the fifth review, of 2026-12-26, the same holds for the
  size of a key that a CBOM gives under any name (`rsaEncryption` with 1024),
  for a field with more than one value (`128,256`), and for an OID of another
  algorithm (U89A-1, U9B-1 to U9B-3).
- `diff` compares places: a finding in a new place is new also beside one of
  the same component without a place, and a smaller size, fewer bits of
  security or one more broken protocol version is "worsened" (U68A-2, GX-4).
  So is a weaker curve or parameter set, and one that is no longer given, also
  where the finding would be milder without it (XP-1).
  Another spelling of a protocol version and an added TLS 1.3 are not
  (U89A-2, U89A-3), and neither is a newer broken version in the place of an
  older one: of the versions that only one of the two CBOMs has, the oldest one
  counts. A smaller size is "worsened" also where the bits of security stay the
  same (3DES with 56 for 168), and so is a stated level that falls
  (`classicalSecurityLevel` or `nistQuantumSecurityLevel`), where AegisQ can
  rate the algorithm. A stated level of `AES` without a size, whose status is
  `unknown`, is not kept and not compared, and a level of 0 counts as none
  given. A key with an `algorithmRef` is also
  read by its own name and OID: where these say something weaker, or name a
  family, size or curve that the reference does not have, the key has a second
  finding (RX-2), whatever kind of component the reference leads to. What a
  key says is safe by its own name only is a second finding too, with the
  status `unknown`, because the reference says something else (A-2), also where
  its name has more in it than the algorithm or its OID is not known (C-1). So is the
  size of a key without a telling name, where the reference leads to no
  algorithm (A-3). A
  larger number that is no size of the algorithm (`RFC 8017` for 2048 bits of
  RSA) is "worsened" (RX-1).
- `diff` can call less information "improved": where the mode `ecb`, the OID
  or the TLS version of a broken algorithm is no longer given, the later CBOM
  has nothing that is broken (RA-3, RX-4). A smaller size is "worsened" also
  where something broken went away with the same change (RA-4). A key without
  `algorithmRef` whose size stands in its name only is another asset under
  another name: resolved and new (RA-5).
- A CBOM with a reference that names no component is incomplete, and one with
  a component of a `type` that CycloneDX does not have is refused (exit 2).

More findings and more incomplete scans, which this contract does not count as
a change of an exit code, can fail a gate as well.
`crates/aegisq-cli/tests/diff_scope.rs`, `crates/aegisq-policy/tests/rules.rs`
and `crates/aegisq-report/tests/cbom_in.rs` pin them, and
[MIGRATING.md](MIGRATING.md#110-diff---fail-on-new-also-fails-when-the-later-scan-covered-less)
says what to do.

### Report formats

- **Native JSON**: the `scan` and `probe` report, the `diff` JSON, the
  `policy check` JSON and the `bench kat` and `bench sizes` JSON carry
  `"schema_version": "1"`. Their JSON Schemas (draft 2020-12, generated from
  the Rust types) are published in `schemas/`:
  `aegisq-report.v1.schema.json`, `aegisq-diff.v1.schema.json`,
  `aegisq-bench.v1.schema.json`, `aegisq-policy-check.v1.schema.json`, and
  `aegisq-policy-rules.v1.schema.json` for rule files. (The experimental
  `aegisq-policy.v2.schema.json`, for the unified data-policy document of
  the non-default `experimental-data-policy` feature, is outside this
  contract until reviewed.) Adding an optional
  field is a minor change (the schemas allow unknown properties, so 1.x
  consumers keep validating newer 1.x output); renaming, removing or retyping
  a field needs `schema_version` "2" and a major release. Enforced by the
  schema drift tests (`crates/aegisq-report/tests/schema_drift.rs`,
  `crates/aegisq-bench/tests/schema_drift.rs`), which keep each schema equal
  to its types, and by `golden_help/schemas.sha256`, which pins the schema
  files themselves.
- **CycloneDX 1.6 CBOM**: valid against the vendored, SHA-256-pinned schemas
  in `schemas/cyclonedx/`, with the `aegisq:*` property names, including the
  per-occurrence `aegisq:fingerprint` and `aegisq:occurrenceIdentity`, and
  `aegisq:weakVersions` (since 1.1.0): what is broken in a protocol, separated
  by commas; absent when nothing is.
  Enforced by `cargo xtask validate-cbom` in CI and `scripts/verify.sh`, and
  by `cli_contract.rs`, which checks that each compat CBOM's components and
  property names are still written.
- **SARIF 2.1.0**: the rule IDs (`AQ000` to `AQ004` for `scan` and `probe`,
  `aegisq.private-key` and the policy's own rule IDs for `policy check`),
  which finding status maps to which rule, and the `partialFingerprints` key
  `aegisqFindingHash/v1`. Enforced by `golden_help/sarif.txt`.
- **Determinism**: with `--reproducible` or `SOURCE_DATE_EPOCH`, JSON, SARIF
  and CBOM output is byte-identical for the same input. Enforced by
  `crates/aegisq-cli/tests/reproducible.rs` and its golden files.

### Fingerprints (fp1)

Each finding's fingerprint is fp1: 64-bit FNV-1a over its identity key
(path, detector, asset name, algorithm and usage; never the line number),
`#`, and its occurrence index among findings with the same key in the same
file, written as 16 lower-case hex digits. SARIF `partialFingerprints`, the
CBOM's `aegisq:fingerprint` and the `diff` output carry it, so a finding
keeps its fingerprint across 1.x releases and baselines keyed on it keep
working. It is an identifier, not a protection: FNV-1a can be calculated
backwards, and whoever chooses a file name can choose the fingerprint of a
finding in it. So `diff` matches findings by the identity itself, and nothing
in AegisQ suppresses or waives a finding by its fingerprint; do not build a
gate on it alone. Enforced by
`golden_help/main.rs` (known answers of the function, computed
independently of the Rust code) and `golden_help/fp1-simulated-bank.txt`
(the fingerprint of every finding in `examples/simulated-bank`; a new
finding may be added, a pinned one may not change).

### Earlier reports

`aegisq diff` and `aegisq policy check` read the native JSON reports and
CBOMs of every earlier release from 0.4.0 on. Each release's output for the
simulated bank is kept in `tests/compat/<version>/` (0.4.0 and 0.8.0 so far),
and `cli_contract.rs` diffs it against the current output and expects no
change.

### Configuration files

- `aegisq.toml` (risk assumptions and scopes);
- the probe allow-list ([ALLOWLIST.md](ALLOWLIST.md)): protocol values,
  `[[proxy]]` entries, the address pin and the one-address-per-entry rule;
- the policy rule file ([POLICY.md](POLICY.md)), with its own
  `schema_version = 1`.

Files written for 0.4.0 or later keep loading with the same meaning; unknown
keys stay errors. From 1.1, a path pattern that can match no file (empty, or
ending in `/`) is an error in both `aegisq.toml` and rule files, and so are
an empty `paths` list and more scopes, patterns or text than the limits in
[POLICY.md](POLICY.md#limits-and-threats) in `aegisq.toml`: such a file did
nothing, or stalled the scan of a tree it was planted in. Enforced by `crates/aegisq-cli/tests/config_compat.rs` over
the files kept in `tests/compat/<version>/` (each release's files, byte for
byte), and `crates/aegisq-probe/tests/allowlist_v2.rs`.

### Invariants

Never relaxed within 1.x: private-key bodies are never decoded or emitted;
`scan` makes no network access; `probe` contacts only allow-listed endpoints,
one address per entry; private-key findings cannot be suppressed or waived
by policy.

## What is not covered

- The library crates' Rust APIs (every crate is `publish = false`).
- Timing output of `bench`.
- The wording of human-readable output: text and Markdown reports, warnings
  and the prose of `--help` (the flags it documents are covered).
- Anything behind an `experimental-*` feature.
- `aegisq generate` (hidden): shell completions and man pages for packagers.
- `aegisq parser-process` (hidden): the process that `scan` starts to parse
  source code (THREAT_MODEL T5b). Its input and output can change in any
  release.

## Changing a covered interface

1. **Adding** a flag, subcommand, optional JSON field, SARIF rule or
   protocol value is a minor change. Add it to the pinned lists in
   `cli_contract.rs`, regenerate the golden files
   (`AEGISQ_UPDATE_GOLDEN=1 cargo test -p aegisq-cli --test golden_help`,
   once per feature set whose help changes, and
   `AEGISQ_UPDATE_SCHEMAS=1 cargo test -p aegisq-report -p aegisq-bench --test schema_drift`)
   and commit the reviewed diff with the change.
2. **Rewording** help text is a minor change: regenerate the help goldens.
3. **Removing or renaming** anything covered needs a major release, after at
   least one minor release with a deprecation warning (below). A pinned fp1
   fingerprint never changes within 1.x; if a finding is legitimately gone,
   its line is removed from `fp1-simulated-bank.txt` in the commit that
   explains why.
4. **Each release** adds its simulated-bank report, CBOM and configuration
   files to `tests/compat/v<version>/`, made with that release's binary,
   and never edits an earlier directory's files.

### Deprecating a flag

A flag that will be renamed or removed keeps working, listed in `--help` and
in `cli_contract.rs`, for at least one minor release, and warns on stderr
when used. `deprecated` in `crates/aegisq-cli/src/cmd/mod.rs` does this:

```rust
/// Deprecated since 1.2.0: use --fail-on.
#[arg(long)]
gate: Option<String>,

let fail_on = deprecated(a.gate.take(), "--gate", "1.2.0", Some("--fail-on")).or(a.fail_on);
// aegisq: warning: --gate is deprecated since 1.2.0 and will be removed in the
// next major release; use --fail-on instead
```

The warning goes to stderr only, so JSON, SARIF and CBOM output and the exit
code are unchanged. No flag is deprecated yet.

## Shell completions and man pages

```bash
aegisq generate completions bash > aegisq.bash   # also zsh, fish, powershell, elvish
aegisq generate man --out-dir man1               # aegisq.1, aegisq-scan.1, ...
```

Both are generated from the command definition the binary parses, so they
match its flags exactly. Man pages take their date from `SOURCE_DATE_EPOCH`
when set (for reproducible packages), otherwise today's date. Files are
written owner-only, never through a symbolic link; install them with the
permissions your package needs (`install -m 644`).
