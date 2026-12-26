# U9: rules and waivers

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `7691e3bca1432dcc9927b1383cd8ef44b5518165d9bbf3425926f5df711ed456`, compared with `328392d`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [PB](reviewers/PB.md), [XG](reviewers/XG.md), [V](reviewers/V.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-policy/src/beside.rs` | `034b32160465486e68016c34397ea9ff03262022fb73c88075e958b652e5d65a` | approved | none | PB-5, XG-6, V-4 low |

`rules.rs`, `document.rs` and `evidence.rs` are unchanged and were approved earlier.

## Read and checked

PB read the file in full. The inputs of U9B-1 to U9B-3 and 15 more give a violation now; 5 waivers that are right still hold (V).

## Findings of this unit

None of high or medium severity. Low, list B: XG-6 (a waiver for `RSA-2048` covers a component that states a security level of 40 bits), PB-5, V-4 (`urn:oid:` before the OID of a curve, see [C1](C1-classification.md)).

**V-7, a text to correct:** `docs/POLICY.md` says that a report whose summary counts other numbers than it lists gets a warning. A report from which a finding was removed gets none (CB-2 of the last review).
