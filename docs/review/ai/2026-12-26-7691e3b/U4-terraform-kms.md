# U4: Terraform and the vendored parser

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `7691e3bca1432dcc9927b1383cd8ef44b5518165d9bbf3425926f5df711ed456`, compared with `328392d`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [HA](reviewers/HA.md), [HB](reviewers/HB.md), [XS](reviewers/XS.md), [V](reviewers/V.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-discovery/src/kms/terraform.rs` | `8e34b54460a695f14ed5d593a1cc7e89ff579e1368aec318d268e5a808b58f12` | **changes requested** | HA approves, without XS-1 | XS-1 medium; HA-3 info |
| `crates/aegisq-discovery/src/kms/terraform/values.rs` | `ebf3955abf8c859ebdc2952fddd0afd5161e1c80482096b1de420b8e6273d897` | **changes requested**; it was approved earlier with the same content | XS, who read it nearly in full, found nothing | V-1 **high** |
| `vendor/hcl-edit/src/parser/expr.rs` | `aa48382c5328769134792725c77829efc7de8b491b12266792540f3f713829f5` | approved | none | none |
| `vendor/hcl-edit/src/parser/template.rs` | `0ee11ae71f23145416e7c4117a5c00c29e901354f7733e8c11eee5951e416eb6` | approved | none | HA-4 = HB-3 info |
| `vendor/hcl-edit/src/parser/nesting.rs` | `86ebd837866cc264c0161e58cfd3c939d8a1dd726f305f2ac1226186efee96ce` | approved | **HB requests a change** (HB-1) | HB-1 = HA-1 = XS-4 low |

`kms/cli_json.rs` is unchanged and was approved earlier.

## Read and checked

HA and HB read the three parser files in full, without knowledge of each other. Against the published version of the crate: the same answers for 1.2 million inputs without heredocs (HB) and 800,000 (HA). With heredocs the answers differ where the change is meant to differ, as far as the examples were read. XS ran about 26,000 nested mixes: none slow, no panic. The inputs of U4-F1 to F3 took over 10 s and take 0.00 s now (V, with a clean build of the old version).

## Findings of this unit

### V-1, high, older: definitions of one name are walked before they are paid for
`crates/aegisq-discovery/src/kms/terraform/values.rs:752` (`Names::kept`). `nodes.iter().all(|n| n.text())` runs over every definition of the name, each time the name is asked for; the budget is charged after it, and with 1. With n definitions that each name themselves this is n squared.
Repeated by the lead with a generator of its own: `{"locals":{"a":"${local.a}", ...}` in a `.tf.json` file: 0.5 MB 1.2 s, 1 MB 8.2 s, 2 MB 35 s. **A zip of 56,613 bytes with two such files: 68 s of CPU**; `328392d` 70 s.
It is the rest of U45A-5, for which the author's answer says that "the clock below is the bound". **That answer is not accepted:** nothing in `kms/` looks at the clock.
**Fix:** find out once for each name whether all its definitions are text, or pay for their number first. Then a `tick()` in `Work::pay`. List A.

**This file has not changed since the last review, which approved it.** The approval overlooked this and should not be recorded; see [ledger-entries.toml](ledger-entries.toml).

### XS-1, medium, older: a list in a list hides a key in `.tf.json`, or gives it a false default
`kms/terraform.rs:984` (`Json::objects`). `{"resource":{"aws_kms_key":{"k":[[{"customer_master_key_spec":"RSA_2048"}]]}}}`: no finding, "complete". `"version_template":[[{"algorithm":"RSA_SIGN_PKCS1_2048_SHA256"}]]`: the RSA key is reported as **AES-256-GCM, quantum-resistant**. Both repeated by the lead.
That Terraform accepts this form is from the knowledge of XS and the lead of its source code; there was no Terraform here to run. Terraform or not, AegisQ says something about the file that is not in it.
**Fix:** an element of such a list that is neither an object nor `null` is followed one level further, or the file is counted as not analysed. List A.

### HB-1 = HA-1 = XS-4, low, older: the limit on object keys counts bytes, not the work
`vendor/hcl-edit/src/parser/nesting.rs:134-150`. Keys that are expressions are compared node by node. 379 KB: 21.5 s, 207 KB: 13.6 s, accepted, "complete"; without the new limit 19.6 s and 13.2 s (the lead, on a quiet machine). The limit is for the whole file: with three such objects in one file the file is refused after 22 s and counted.
**Fix:** charge `1 + key_len` for a key that is an expression.

HA-3, HA-4 = HB-3: info, list B; both on the safe side.

## Dissent

HB calls HB-1 medium, list A, and requests a change; HA and XS call it low, list B. **Decision: low; the file is approved; the fix is on list A2.** One file stays within the 28 seconds that the project states for a file of 2 MB, and is counted beyond that. HB's run that did not end in 115 s was three separate files on a loaded machine; the lead measured 67 s for them. That many files add up is XR-1. XS found nothing in `values.rs`, where V found V-1; the lead's runs decide.

## A mistake of the lead

The first program of the old version was built in the same folder as the new one and was linked with the **new** parser. HB found it. A clean build was made, and every comparison of `.tf` files quoted here is from it.

## Not checked

Terraform itself; state files; `error.rs`, `repr.rs` and `tests.rs` of the parser.
