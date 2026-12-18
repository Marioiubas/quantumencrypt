# CBOM input examples

`aegisq diff` and `aegisq policy check` read CycloneDX 1.6 CBOMs as well as AegisQ's native JSON. This directory holds CBOMs used to test that.

- `other-tool.cdx.json` stands in for a CBOM written by another tool: no `aegisq:*` properties, its own `bom-ref` scheme, nested evidence, and key material with `relatedCryptoMaterialProperties.value` fields. The values are a fixed test marker (the base64 of `AEGISQ-TEST-VALUE-MARKER-not-a-key`), not key material. AegisQ never reads `value` (or `id`, `securedBy` or an occurrence's `additionalContext`), and tests check the marker reaches no output. Because it carries `value` fields, `cargo xtask validate-cbom` reports it as invalid on purpose: AegisQ never writes a CBOM like it.

Try it:

```sh
aegisq diff examples/cbom/other-tool.cdx.json examples/cbom/other-tool.cdx.json
aegisq policy check --policy crates/aegisq-cli/tests/policy/archive-key-transport.toml examples/cbom/other-tool.cdx.json
```

A CBOM without AegisQ's per-occurrence identity (`aegisq:occurrenceIdentity` properties) is read *best effort*: each occurrence of a cryptographic asset becomes a finding identified by the component's `bom-ref`, its algorithm and the occurrence's location, classified by AegisQ's own taxonomy and assessed with the default assumptions (usage unknown, so the worst case). The diff says so. Components without occurrences, secret keys and other related material (nonces, digests...), and non-cryptographic components are not compared.
