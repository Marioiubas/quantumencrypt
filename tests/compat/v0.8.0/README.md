# Compatibility fixtures: AegisQ 0.8.0

Output and configuration files of the AegisQ 0.8.0 release, kept so that
every 1.x release proves it still reads them ([docs/STABILITY.md](../../../docs/STABILITY.md)).

| File | What |
|---|---|
| `simulated-bank.json` | Native JSON report of `examples/simulated-bank`, `schema_version` "1", `version` "0.8.0" |
| `simulated-bank.cdx.json` | CycloneDX 1.6 CBOM of the same scan |
| `SOURCE_DATE_EPOCH` | The clock the scan used (2026-01-01T00:00:00Z) |
| `aegisq.toml` | `examples/simulated-bank/aegisq.toml` as of the `Release 0.8.0` commit, byte for byte (identical to 0.4.0's) |
| `allow-list.toml` | `examples/probe/allow-list.toml` as of `Release 0.8.0`, byte for byte |
| `allow-list-v2.toml` | The allow-list example of `docs/ALLOWLIST.md` as of `Release 0.8.0` (the TOML block under "File format", byte for byte): a target with an address pin going through a `[[proxy]]` with credential variable names |
| `policies/cnsa-2.0.toml`, `policies/eu-pqc-roadmap.toml`, `policies/nist-ir-8547.toml` | `examples/policies/*.toml` as of `Release 0.8.0`, byte for byte (unchanged since 0.5.0) |
| `policies/archive-key-transport.toml` | `crates/aegisq-cli/tests/policy/archive-key-transport.toml` as of `Release 0.8.0`, byte for byte (unchanged since 0.5.0) |

The report and CBOM were made with the `aegisq` binary built from the commit
that set version 0.8.0 (`Release 0.8.0`, 1fcf988), with
`cargo build --release -p aegisq-cli --no-default-features --features ast`
(scan output does not depend on the `probe` and `bench` features), from the
repository root of that commit:

```bash
SOURCE_DATE_EPOCH=1767225600 aegisq scan examples/simulated-bank --reproducible \
    --format json --output tests/compat/v0.8.0/simulated-bank.json \
    --cbom tests/compat/v0.8.0/simulated-bank.cdx.json
```

The configuration files were copied from that commit (`git show
1fcf988:<path>`; for `allow-list-v2.toml`, lines 18 to 32 of
`docs/ALLOWLIST.md`).

What reads them:

- `crates/aegisq-cli/tests/cli_contract.rs` scans the example again with the
  same `SOURCE_DATE_EPOCH` and checks that `aegisq diff` from the JSON report
  to the current output exits 0 and reports no change, and that the current
  CBOM keeps every component and `aegisq:*` property name of this one.
- `crates/aegisq-cli/tests/config_compat.rs` loads `aegisq.toml` (and checks
  its scopes still reach their findings), both allow-lists (same targets, pin
  and proxy; nothing is contacted) and every rule file under `policies/`
  (each evaluated with `aegisq policy check` against `simulated-bank.json`).
- CI and `scripts/verify.sh` validate `simulated-bank.json` against
  `schemas/aegisq-report.v1.schema.json`.

These files are evidence of what 0.8.0 wrote and read: never regenerate or
edit them. If a later detection change legitimately alters the bank's
findings, the test must say which changes are expected, not the fixture.
