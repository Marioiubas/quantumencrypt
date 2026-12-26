# U4: Terraform and KMS exports

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `328392d746489c6dffd0a3eb27a7bbea5170de5ed2458ce83106de86ffee3622`, compared with `cfbac69`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [U45A](reviewers/U45A.md), [X3](reviewers/X3.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-discovery/src/kms/terraform.rs` | `2a43e9c3f4c7c979527c534c483505ea496667932407aa348a8e3d7ba76f54c5` | approved | none | X3-3, X3-4 low |
| `crates/aegisq-discovery/src/kms/terraform/values.rs` | `ebf3955abf8c859ebdc2952fddd0afd5161e1c80482096b1de420b8e6273d897` | approved | none | U45A-5, X3-2 low |
| `vendor/hcl-edit/src/parser/expr.rs` | `113a360e14ceacdce52b2d50600286f1e2ed5300bba3b4df0b6ea4f1880adc50` | **changes requested** | none | U4-F1 to F3, open, details withheld; file unchanged |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | `652a252eb073a72f13a66f28e37b67de66959cfead17f05663d1ca2aa7a9b651` | approved | none | none |

## Read and checked

`values.rs` in full; `terraform.rs` and `cli_json.rs` all code but the tests. **The memory and time faults of the last round are gone:** 96 KB that aborted the scan take 19 MB now, and inputs of 10 to 30 s take about 0.01 s. X3 altered 24,000 files without a panic, though about half could no longer be read as their format.

## Findings of this unit

No finding of high or medium severity in the three files that were reviewed.

**`vendor/hcl-edit/src/parser/expr.rs` was not read again.** Its content is unchanged, U4-F1 to F3 are open, and the verdict "changes requested" is carried over. The hosted fuzz target `hcl` stopped with a timeout in run 51881838469. The input is not published by the project, and nothing about it is written here. As long as this is open, the target cannot complete its hours.

### Low and info

U45A-5: a repeated key in `locals` takes 7.7 s at 1 MB and 28 s at 2 MB; bounded. X3-2: a key spec that is the key of a map in a module input is silent (repeated by the lead). X3-3: a weak key of an unread type in a state file is silent, while the same in a `.tf` file is counted. X3-4: the note on an `ephemeral` key says that it is stored in the state, which is false to the knowledge of the reviewer.

## Dissent

None.

## Not checked

Real exports of cloud programs. Files over 2 MB. The parser itself.
