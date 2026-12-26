# U9: policy rules and waivers

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `328392d746489c6dffd0a3eb27a7bbea5170de5ed2458ce83106de86ffee3622`, compared with `cfbac69`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [U89A](reviewers/U89A.md), [U9B](reviewers/U9B.md), [X4](reviewers/X4.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-policy/src/rules.rs` | `681f15b9226be041a2028ec2a770fdcdc759c92ec0b5a77dbfc521697c81650e` | approved | none | U89A-4 low; U9B-4 info. U9B-1 to -3 show here, their cause is in `beside.rs` |
| `crates/aegisq-policy/src/beside.rs` | `35ede89960c927089cbe24b3b21dbefc548d728240cdce006667536830e75394` | **changes requested** | U89A approves | U9B-1, U9B-2, U9B-3 low, new: a stated rule is false and a gate passes |
| `crates/aegisq-policy/src/evidence.rs` | `bb7121de5bb5b306857c2100124e385fb0556d55179a5f42b7c55babc1596757` | approved | none | CB-2 low |
| `crates/aegisq-policy/src/document.rs` | `4994776634d7a424366900b54a8555fa70bbd0729ef72903d6c2f74e46a9edfe` | approved | none | none |

## Read and checked

`beside.rs` and `document.rs` in full. `rules.rs` and `evidence.rs`: all changes and what they touch, and most of the rest.

## Findings of this unit

### U9B-1, U9B-2, U9B-3, low, NEW: a waiver covers an algorithm that it does not name
`crates/aegisq-policy/src/beside.rs:34`, `:56`, `:76`, `:113-114`, with `rules.rs:927-937`. Three ways: a weak algorithm that is given by its OID is dropped; a field that was cut at 64 characters counts as understood; so does a field with several values of which one was read. Repeated by the lead, all three: the old program fails (exit 1), this one passes (exit 0). `docs/POLICY.md` and the comment on `Beside::whole` say that everything beside a name must be understood.
Low, because a CBOM of another program and a fitting waiver are needed. **Changes are requested all the same**, because a gate passes what it did not pass before, against a stated rule.
**Fix:** "understood" only if every part was read, the field is complete, and the OID agrees with the name.

### Low and info

CB-2 (`evidence.rs`, about line 499): a report with an `aegisq:ignore` always gets the warning that it was changed. U89A-4 (new): an exact waiver does not hold when the curve is repeated in another spelling; safe side. U9B-4 info.

## Dissent

U89A approves `beside.rs` and did not see the three.

## Not checked

AI rules in `rules.rs` were not run. The last part of `rules.rs`. The CNSA and EU packs were not attacked.
