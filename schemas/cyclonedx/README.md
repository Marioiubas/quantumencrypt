# Vendored CycloneDX schemas

`cargo xtask validate-cbom` (`xtask/src/validate_cbom.rs`) validates AegisQ
CBOMs against these files and never downloads anything. Each file must match its SHA-256 in `SHA256SUMS`, or
the validator refuses to run (exit status 2).

| File | Source |
|---|---|
| `bom-1.6.schema.json` | `schema/bom-1.6.schema.json` |
| `spdx.schema.json` | `schema/spdx.schema.json` |
| `jsf-0.82.schema.json` | `schema/jsf-0.82.schema.json` |

Source: https://github.com/CycloneDX/specification, tag `1.6.2`, commit
`e833d732337dd33aceb45ff1991f896796f1e5e7`. The files are unmodified copies,
licensed under the Apache License 2.0 (`LICENSE`, copied from the same commit).

## Updating

1. Download the three files from a tagged commit (not `master`) of the
   CycloneDX specification repository and copy them here unmodified.
2. Run `sha256sum bom-1.6.schema.json jsf-0.82.schema.json spdx.schema.json > SHA256SUMS` in this directory.
3. Update the tag and commit above, and run `scripts/verify.sh`.

Review the diff of the schemas themselves, not just the hashes: a schema
change can make an invalid CBOM pass.
