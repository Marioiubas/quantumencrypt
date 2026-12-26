# U4: Terraform and the HCL parser

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `b6f67ba5c9fd334a2ae8ecd2bd54f8048f95ecba0fc63c7e7805d7f59d277698`, compared with `7691e3b`. Reports: [KR](reviewers/KR.md), [KX](reviewers/KX.md) (adversary). V is the lead.

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-discovery/src/kms/terraform.rs` | `20b43b06b448138e3dcc8ea3aa0102ffc592d009e5c85e961ad864b3f4295d8a` | approved | none | KR-4, LEAD-2 low; KX-6, KR-7 info |
| `crates/aegisq-discovery/src/kms/terraform/values.rs` | `baaf2d421c4bcf3186d30640e2c1e1faa20bfb254f04204749ad956ad7b58277` | approved | none | none |
| `vendor/hcl-edit/src/parser/expr.rs` | `bdb4c45b52812f4b910a5f6277c356bc6e4f918082add8e7b201571d988500e5` | approved | **KX requests a change** (KX-1, whose cause is in `nesting.rs`) | none of its own |
| `vendor/hcl-edit/src/parser/nesting.rs` | `7b2209f9419db056588f48121d6192129448b923beb0242e4a14f626d1951388` | **changes requested** | **KR approves** (its KR-3 is a small form of KX-1) | KX-1 = KR-3 medium |

`kms/cli_json.rs` and `parser/template.rs` are unchanged and were approved earlier.

## Read and checked

KR read all product code of the four files, but for the last lines of `expr.rs`, and tried 7,500 altered files. KX read `nesting.rs` in full, `expr.rs` but for about 50 lines, `terraform.rs` to about line 1340 and `values.rs` to about line 1130, and tried 25,600 altered Terraform files and about 40 real forms. No panic. V repeated V-1 with the old input and four other shapes: 0.2 to 0.4 s, and counted. XS-1 is closed for nested lists in `dynamic`, modules and locals.

## Findings of this unit

### KX-1, medium, older, list A: object keys that are objects take time in the square of their length
`nesting.rs:142` (`check_object_key`), called at `expr.rs:615`. A key that is an object is compared member by member in any order, at every level. The budget charges a quarter of its bytes. The whole parse is one call, so no clock looks at it.
Input: `locals { m = { {..}=1 {..}=1 } }` with 60 keys, each four levels of eight members and alike but for the last. **1.3 MB: 48 s of CPU, accepted, and the scan is "complete"** (the lead); 650 KB: 13 s, in the last candidate 17 s. KX measured 82 s for 2 MB, refused only at its end.
This is what is left of HB-1. That finding was called low because one file stayed within the 28 seconds that the project states; this one does not.
**Fix:** refuse a key that is an object or a list (Terraform needs one that can be a string), or charge the square of its length.

### Low and info, list B
- **KR-4:** state with `aws_acm_certificate.key_algorithm = RSA_1024` and `--include-tfstate --fail-on-incomplete`: no finding, "complete", exit 0. In a `.tf` file the same makes the scan incomplete. Repeated.
- **LEAD-2:** in `.tf.json`, `"version_template": ["${var.t}"]` gives the default and "complete", and a list in a list of texts gives nothing and "complete". The answer to XS-1 says that what is no object there is counted. Terraform probably refuses both forms.
- KX-6, KR-7: key sizes of other providers are passed over, as the module says; the user documentation should say it too.

## Dissent

KR measured 6 to 16 s with lists of short operators and called the limit bounded, low. KX found the shape that the limit does not bound in practice. **Decision: medium, list A.** `expr.rs` only passes the key on, and is approved.

## Not checked

Terraform itself; the other files of the parser (`error.rs`, `repr.rs`, `number.rs`); a long fuzz run; ten such files at once.
