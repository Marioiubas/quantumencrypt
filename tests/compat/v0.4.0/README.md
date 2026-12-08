# Compatibility fixtures: AegisQ 0.4.0

Output of the AegisQ 0.4.0 release for `examples/simulated-bank`, kept so that
later versions prove they still read it (docs/PLAN_1.0.md, "Stability
contract": `aegisq diff` must accept reports from every earlier release).

| File | What |
|---|---|
| `simulated-bank.json` | Native JSON report, `schema_version` "1", `version` "0.4.0" |
| `simulated-bank.cdx.json` | CycloneDX 1.6 CBOM of the same scan |
| `SOURCE_DATE_EPOCH` | The clock the scan used (2026-01-01T00:00:00Z) |
| `allow-list.toml` | `examples/probe/allow-list.toml` as of the `Release 0.4.0` commit, byte for byte (`git show 17bbb07:examples/probe/allow-list.toml`) |
| `aegisq.toml` | `examples/simulated-bank/aegisq.toml` as of the `Release 0.4.0` commit, byte for byte (`git show 17bbb07:examples/simulated-bank/aegisq.toml`; added with 0.9 workstream 09-01) |

Made with the `aegisq` binary built from the commit that set version 0.4.0
(`Release 0.4.0`, 17bbb07), from the repository root:

```bash
SOURCE_DATE_EPOCH=1767225600 aegisq scan examples/simulated-bank --reproducible \
    --format json --output tests/compat/v0.4.0/simulated-bank.json \
    --cbom tests/compat/v0.4.0/simulated-bank.cdx.json
```

`crates/aegisq-cli/tests/cli_contract.rs` scans the example again with the
same `SOURCE_DATE_EPOCH` and checks that `aegisq diff` from the JSON report to
the current output exits 0 and reports no change, and that the current CBOM
keeps every component and `aegisq:*` property name of this one. CI also
validates the JSON report against `schemas/aegisq-report.v1.schema.json`.
`crates/aegisq-probe/tests/allowlist_v2.rs` loads `allow-list.toml` with the
current parser and checks it yields the same targets 0.4.0 read from it
([docs/ALLOWLIST.md](../../../docs/ALLOWLIST.md)).
`crates/aegisq-cli/tests/config_compat.rs` loads `aegisq.toml` and
`allow-list.toml` and checks they keep their meaning.

These files are evidence of what 0.4.0 wrote: never regenerate or edit them.
If a later detection change legitimately alters the bank's findings, the test
must say which changes are expected, not the fixture.
