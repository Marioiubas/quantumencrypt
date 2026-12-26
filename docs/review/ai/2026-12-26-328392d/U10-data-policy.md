# U10: data policy (experimental, off by default)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `328392d746489c6dffd0a3eb27a7bbea5170de5ed2458ce83106de86ffee3622`, compared with `cfbac69`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [U6A](reviewers/U6A.md), [U9B](reviewers/U9B.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-policy/src/data/format.rs` | `b9dcdb21e1a1b007d9d660554da639f22e2602564ba83309ef8d4ac568ba5665` | approved | none | U6A-4 info |
| `crates/aegisq-policy/src/data/engine.rs` | `b79e916f03c89eca68ed111731cc4911831a8a0e0e798468cea7e03bef3fc3fb` | approved | none | none |
| `crates/aegisq-policy/src/data/replay.rs` | `e5dfcd5595a43c22eb93ffd2e66b51e9a11a85f3963ff5b84ccabece57cd67ea` | approved | none | U6A-5 info |

## Read and checked

All changes of the three files and what they touch, by two reviewers who did not see each other's work; `replay.rs` nearly whole. 438 pairs of organisation and project gave no weaker decision. 3,300 pairs of policies and 1,935 supposed tightenings held no loosening.

## Findings of this unit

No finding of high or medium severity. The reroute of U10B-1 is fixed.

### Low and info

U6A-4 (info): the text of `require-met-by-unknown` is too wide when `require` has two keys. U6A-5 (info): a deny is a tightening whatever else changed.

## Dissent

None.

## Not checked

**No adversary tested the data policy:** X2 had no budget left. Large parts of `engine.rs` and `format.rs` that did not change. `lint.rs` was read by U6A and has no finding.
