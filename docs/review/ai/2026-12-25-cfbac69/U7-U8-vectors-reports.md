# U7 and U8: vectors, reading and comparing reports

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `cfbac697ac59ca816ea62907801be9f7a2492d13c9781c2cf50d05dd46da70d2`, compared with `98982a7`. Reports of the reviewers, with inputs, lines and fixes for every finding: [GX](reviewers/GX.md), [U68A](reviewers/U68A.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-report/src/diff.rs` | `f7b4792de151cb15947b79a3c6a7501f025e3b41dcb64430e1a223bdffae75d7` | **changes requested** | none | U68A-2 medium, new; U68A-6, GX-4 low |
| `crates/aegisq-report/src/cbom_in.rs` | `5005a09ef5b1a2bef2640ec75bbad7803bb42afb2590ae08452004549aa281d6` | **changes requested** | U68A approves, GX asks for changes | GX-1 medium; U68A-7 low |

U7 (`acvp.rs`, `providers/external.rs`) and `json_in.rs` are unchanged and carried over: the lead compared the hashes and read nothing again.

## Read and checked

All code of `diff.rs` and `cbom_in.rs`, not their tests.

## Findings

### U68A-2 = GX-3, medium, NEW: a new weak finding is "unchanged"
`crates/aegisq-report/src/diff.rs:731-745` (`by_component`). It came with the fix of V8-3. Found by two reviewers, run by the lead.
- **Input:** two CBOMs without `bom-ref`, one component without a place. The later one has `RSA-1024` at `src/evil.c` in place of `old/a.c`.
- **Observed:** `diff --fail-on-new low`: old exit 1, new exit 0, "unchanged 2".
- **Fix:** without a `bom-ref`, match a component without a place only to one without a place.

### GX-1, medium, older: name rules do not see a size that stands beside the name
`crates/aegisq-report/src/cbom_in.rs:691-800` and `crates/aegisq-policy/src/rules.rs:862`, `:931-965`.
- **Input:** a CBOM of another tool with `AES`, `parameterSetIdentifier: "128"`, `mode: "gcm"`; also `ML-KEM` with `512` and `SHA-2` with `256`.
- **Observed:** the shipped `examples/policies/cnsa-2.0.toml` passes all three (`--as-of 2040-01-01`); as `AES-128-GCM` and so on it fails. No hint. The lead confirmed the difference in the pending findings.
- **Fix:** give the rules the name that the parameters make as well.

### Low
U68A-4 (`evidence.rs:199`: every repository root is ".", so two repositories count as one place), U68A-6 = GX-5 (`diff.rs:739`, time grows with the square), U68A-7 (`cbom_in.rs:1575`, weak asset of a wrong type), GX-4 (`diff` does not see a weaker size when the status stays the same).

## Dissent

U68A approves `cbom_in.rs`, GX does not. **Decision: changes requested**: the name that the rules need is lost there.

## Not checked

CBOMs of other tools than those made by hand.
