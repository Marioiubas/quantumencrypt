# U4: Terraform and KMS

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `51814f58459c8dfa985eb94c313ce973f59638e5b9ebd71bca26752f473594af` ("new"), compared with `6edadcd` ("old") and `b6f67ba` ("older"). Reports: [SA](reviewers/SA.md), [SX](reviewers/SX.md) (adversary), [V](reviewers/V.md) (lead).

## Verdict

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `vendor/hcl-edit/src/parser/nesting.rs` | `da1bd3a49a442e1a09cde360f846f48c237954916858acb2dc89dcc46b5e0fad` | **approved** | none | SX-6 = SA-6 low (list B) |
| `crates/aegisq-discovery/src/kms/terraform.rs` | `3381b9195f319e39a895d25c896d53b6098f6b32e7c034d02d99fcac30006a46` | **approved**, the changed test only | none | none |

All of `terraform.rs` before `mod tests` is byte for byte what was approved in the last review; it was not read again. `values.rs`, `cli_json.rs`, `expr.rs` and `template.rs` are unchanged and were approved earlier.

## Read and checked

SA read all of `nesting.rs`, SX lines 1-197, both with the reader of object keys, the visitor and the equality of the expression types. A key after the first that has an object in it is now refused, so two such keys are never compared. SA compared the visitor with the definitions of the types: every child is visited. The counter is not reset when the parser goes back in the text.

SA ran 126 Terraform files, SX 588 and many altered ones. The slowest took 2.3 s, a chain of operators in 128 KB, the same in all three programs. Nobody found an input that keeps the parser busy.

**A limit of this review:** the input of SA-1 = SX-1 of the last review is withheld, and the lead did not have it. SA and SX tested its class. The owner or the author should run the withheld input once more against this hash.

## List A

None.

## List B

**SX-6 = SA-6, low, new.** `nesting.rs:179`. Some valid but rare Terraform is refused with its whole file, for example an object with the keys `(jsonencode({a=1}))` and `(jsonencode({b=2}))`. The scan says "incomplete" and `--fail-on` gives exit 1, so nothing is hidden. `vendor/README.md` says so; a line for users would help.

## Old findings

SA-1 = SX-1: **fixed in its cause**, as said above. SA-2 = SX-6: **fixed**.

## Not checked

`.tf.json`, memory, Windows, long fuzzing.
