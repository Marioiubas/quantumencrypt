# C2: signing and verification

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `7691e3bca1432dcc9927b1383cd8ef44b5518165d9bbf3425926f5df711ed456`, compared with `328392d`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [PB](reviewers/PB.md), [XG](reviewers/XG.md), [V](reviewers/V.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-report/src/attest.rs` | `23bc865529323aa8e353a50013c425ceff74e89122a3580902d27d5b06e794c5` | approved | none | CA-4 of the last review low (V-7: a text to correct) |

`crates/aegisq-cli/src/cmd/attest.rs` is unchanged and was approved earlier.

## Read and checked

PB read `attest.rs` and `report/src/schema.rs`; XG attacked them. The names of the report's fields are built once per process now (CA-1): V measured 2,000 lines at 3.7 s before and 0.12 s now, and 30,000 lines at 1.1 s.

## Findings of this unit

None of high or medium severity.

**V-7, a text to correct:** `docs/design/signing.md`, step 8, says that a repeated key in the signed file is refused. A file with `[1, 1e999, {"b":1,"b":2}]` verifies with exit 0 (CA-4 of the last review, listed as open there). The code is as known; the sentence is too wide.

## Not checked

Side channels, and the third-party library that signs.
