# U4: Terraform, cloud key exports and the vendored HCL parser

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [U4-r1](reviewers/U4-r1.md) (reviewer), [U4-adv](reviewers/U4-adv.md) (adversary). Neither saw the other's result. All paths are G-SEC.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-discovery/src/kms/terraform.rs` | `0d8b22917dc8afc63a07d983ca8620fe333e16a7493182759b0dc64314f65df7` | **changes requested** (2 of 2) |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | `5c1cfafa4b6d7bdfc37620361895c7255d91e6f48c06a493662319f09f690d18` | **changes requested** (r1 approve, adversary changes) |
| `vendor/hcl-edit/src/parser/expr.rs` | `113a360e14ceacdce52b2d50600286f1e2ed5300bba3b4df0b6ea4f1880adc50` | **changes requested** (r1 changes; the adversary approved AegisQ's patch only) |

What held: the vendored crate matches upstream apart from `expr.rs`. Over 16 million comparisons by two reviewers found no difference between the patched and the original parser in tree, text or error; one difference was then built by reasoning (F9). No value outside the field allow-list reached an output. Nesting limits hold, with no crash. The name tables map to the expected algorithms.

## Withheld details

Three findings also concern the published upstream crate. This repository is public, so their inputs, causes and fixes are not here. The owner gets them outside the repository.

| ID | Severity | Effect |
|---|---|---|
| U4-F1 | medium | A very small crafted `.tf` file keeps a scan busy for a long time. The patch in `expr.rs` was made to stop this kind of input and does not cover this form. Reproduced by the lead |
| U4-F2 | medium | A crafted `.tf` file of a few hundred KB, under the size cap, keeps a scan busy for more than a minute |
| U4-F3 | medium | A crafted `.tf` file hides a quantum-vulnerable cloud key: no finding, coverage `complete`, gate passed. Reproduced by the lead |

A work budget in AegisQ around the parser would limit F1 and F2 without waiting for upstream.

## Other findings (consolidated)

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| U4-F4 | medium | State backups under other names are read without `--include-tfstate`: `terraform.tfstate.<time>.backup`, `.bak`, `~`, `.orig` (`terraform.rs:66`). X-4 is false. No secret value was printed | Treat every name with `.tfstate` followed by the end or a separator as state | r1-3, adv-5 |
| U4-F5 | medium | `*.tf.json` is never read and the scan is `complete`; `.tofu`, `.tfvars` and `terragrunt.hcl` too. An RSA-2048 key passes the gate (reproduced by the lead). r1 did not count it, because the code calls it deferred | Read it, or count it as not analysed | adv-1 |
| U4-F6 | medium (r1: low) | Several `describe-key` outputs in one file, a duplicate member or a wrapped object are dropped silently with coverage `complete` (`cli_json.rs:554`) | Read a stream of values; a file with a marker and no result is a coverage failure | r1-6, adv-2 |
| U4-F7 | medium (r1: low) | With `--include-tfstate`: an RSA key in `attributes_flat` is reported as AES-256-GCM, and encrypted OpenTofu state is `complete` with no key (`terraform.rs:312,455`) | Never assume defaults from state; require `version` and `resources` | r1-7, adv-3, adv-4 |
| U4-F8 | low | Notes print a value that the evidence shows as `[REDACTED]`, in both `kms` files | Redact notes, or leave the value out | r1-5, adv-6, adv-7 |
| U4-F9 | low | "The same input is accepted" is not strictly true of the patch: it accepts one form that upstream refuses. No safety is lost | State the exception, or restore the count | r1-4 |
| U4-F10 | low | Quoted numbers, expressions, `null`, modules and other resource types lose the size or the key, mostly with coverage `complete` | Accept digit strings; medium confidence and a note when a size is unknown | r1-8, adv-8, adv-9 |
| U4-F11 | info | Google RSA names match by prefix, although T33 says by exact name | List the names, or correct the text | r1-9 |

## Dissent

- `expr.rs`: the adversary found no difference and no slow form in what it tried, and approved the patch. r1 found F1 and F9. The lead reproduced F1 and follows r1: `vendor/README.md` and T33 present the problem as fixed.
- `cli_json.rs`: r1 rated F6 low because T33 documents the silence. The lead takes medium: the scan calls itself complete.

## Not checked

Provider name lists against today's cloud documentation, Terraform, OpenTofu and cloud command-line tools themselves (file names and state formats come from knowledge), state inside archives, and any fix.
