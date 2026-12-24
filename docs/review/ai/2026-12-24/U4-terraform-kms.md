# U4: Terraform and cloud KMS exports

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [U4-r1](reviewers/U4-r1.md) (reviewer), [U4-adv](reviewers/U4-adv.md) (adversary). Neither saw the other's result. All paths are G-SEC.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-discovery/src/kms/terraform.rs` | `b97678340f9149e5f374ac5fc0309bc2f85e1f512fd4cfac4cd5292fd9d8565d` | **changes requested** (2 of 2) |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | `2643ead1e1f18192d37a45f6ac3f71736f4765259f67a7f67d2a43865bfe6421` | **changes requested** (2 of 2) |
| `vendor/hcl-edit/src/parser/expr.rs` | `113a360e14ceacdce52b2d50600286f1e2ed5300bba3b4df0b6ea4f1880adc50` | **changes requested**, carried over from 2026-12-23: the file is unchanged and U4-F1 to F3 are open by decision. Not reviewed again |

**What held:** no secret of a state file came out, under about 20 names, in archives, and in all formats. Parse errors give a position only. An expression is never guessed. Unknown names are never shown as safe.

## Findings (consolidated)

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| U4b-1 | **high** | **New fault of the fix for U4-F6:** `json.end()` in the loop of `cli_json::read` (line 641) builds an error for each value, and each error scans the text from its start. 2 MB took 26 s in the lead's run (old candidate: 0.007 s). A JAR of 115 KB took 47 s | Test whether only white space is left, without building an error | r1-1 |
| U4b-2 | medium | An export wrapped under `Keys`, `key`, `name` or `primary` is lost without a trace (`cli_json.rs:352,440,551`). `jq -s '{Keys: .}'` gives this form. The module promises "objects of any other shape". Reproduced by the lead | Search a known field too when its value has not the expected shape | r1-2, adv-1 |
| U4b-3 | medium | Of two conditional `dynamic "version_template"` blocks only the first counts: ML-DSA-65, high confidence, no note; RSA is shown nowhere (`terraform.rs`, `attribute`). Reproduced by the lead | Collect every value; if they differ, report each or say "not known" | r1-4 |
| U4b-4 | medium | An asymmetric Google key is rated by `versionTemplate`, which holds for **new** versions only. A key with RSA versions in use and a new ML-DSA template is quantum-resistant with high confidence (`cli_json.rs:573`, `terraform.rs:823`). The output is reproduced by the lead; the behaviour of the cloud service is taken from its documentation | Say that it is the template, lower the confidence, ask for the list of versions | adv-2 |
| U4b-5 | medium | `MODULE_SPECS` (`terraform.rs:95`) lacks `key_algorithm`, the input of Google's own KMS module, and `key_type` and `key_size`. Such a call is silent; the README says that it counts as not analysed. Reproduced by the lead | Add the names | adv-3, r1-6 |
| U4b-6 | medium | A value that is redacted in the evidence is printed in the note: `key_spec = "correct-horse-…"`. Reproduced by the lead | Build the note from the redacted text | r1-3 |
| U4b-7 | low | Missed without a trace: Azure names over 64 characters, `list-aliases`, newer Terragrunt and stack file names, `awscc` replicas, UTF-16 without a mark. State inside a saved plan is read by the ordinary rules. An override file without a spec gives a false AES-256 finding. The text of T33 is out of date | See the reports | r1-5 to 7, adv-4 to 6 |

## The findings of 2026-12-23

| Finding | Result | Why |
|---|---|---|
| U4-F1, F2, F3 | open by the owner's decision | Details withheld, not tested again |
| U4-F4, F5, F7, F9, F10 | fixed | Original inputs and variants |
| U4-F6 | **partly** | Wrappers named `Keys`, `key`, … (U4b-2); the fix brought U4b-1 |
| U4-F8 | **partly** | The note (U4b-6) |
| U4-F11 | fixed in the code; answer not accepted for the text | T33 still says "by prefix and size" |

## Dissent

- The module inputs (U4b-5): the reviewer said low, because the documents say that inputs are not followed; the adversary said medium. The lead takes medium: the README promises a count.

## Not checked

Real cloud accounts, provider schemas for Azure and `awscc` (from memory), container images, fuzzing.
