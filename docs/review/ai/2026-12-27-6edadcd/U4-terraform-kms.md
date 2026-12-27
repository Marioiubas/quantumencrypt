# U4: Terraform and the vendored HCL parser

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `6edadcd89b45b1300cdddece6585d4f21763fe262724ff4a622ca6cbc8620b46`, compared with `b6f67ba` ("old"). Reports: [SA](reviewers/SA.md), [SX](reviewers/SX.md) (adversary), [V](reviewers/V.md) (lead).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-discovery/src/kms/terraform.rs` | `8390a14e86844b5dbd457de5b24ef707be65cc588bf744cb53088ca1fec348dc` | approved | none | SA-6 info |
| `vendor/hcl-edit/src/parser/nesting.rs` | `299110c434ed9a1825fcf90f272e5fbbd04065c53e69531ac78dd67915bbb789` | **changes requested** | none | SA-1 = SX-1 high, SA-2 = SX-6 medium (list A); SA-7 info |

`expr.rs`, `template.rs`, `values.rs` and `cli_json.rs` are unchanged and were approved earlier. `terraform.rs` differs from the version approved in the last review in one test only (compared by the lead); the rest of its text was not read again.

## Read and checked

SA and SX read `nesting.rs` whole, its callers in `expr.rs`, the visitor and the equality of the types used as keys. Dozens of forms of key near the limit, old and new. SX changed 13,554 source and `.tf` files at random: no panic. The forms reported last time (KX-1, KR-3) are refused at once now; the lead saw the old program take 1.8 s, 7.4 s and over 70 s for 252 KB, 504 KB and 2 MB.

## List A

### SA-1 = SX-1, high, older (the old program does the same): the limit on comparing keys does not bound the work
`nesting.rs:163-172`. For one form of key the new charge is far below the real work. A very small `.tf` file keeps the scan busy without end, with no note, and nothing looks at the clock in the parser. SA and SX found it apart from each other; the lead repeated it.
**The form and the cause are withheld here**, because the published crate, software of others, has the same behaviour. The owner has them from the lead.
**Fix:** refuse a key that Terraform could not turn into text, or compute what a comparison costs by one walk over the key that follows the equality as it is, with saturation. The comment at the charge and `vendor/README.md` item 4 ("costs the square of its length") are not true and need the same change. Because the file is so small, the fuzz target `hcl` can meet it as a hang during the campaign.

### SA-2 = SX-6, medium, new code: an object in a `for` of a template is not seen
`nesting.rs:138-150` (`has_object`); `visit_for_template_expr` in `visit.rs` does not visit `collection_expr`.
Input: 50 keys `"%{for x in {k0=1,…,k699=1,z=N}}x%{endfor}" = 1`: read in full in 2.6 s (the lead), where the same objects as plain keys are refused at once. The form of KX-1 can so be put in a text to avoid the charge.
**Fix:** visit `collection_expr` (`visit_mut.rs` does).

## List B

SA-6: the input of the changed test took the old program 0.3 s, so it shows the refusal and not the cost it names. Better a form that was slow. SA-7: an object with more than about 1,000 to 1,300 keys with a variable in them is refused now (about 1,750 before); the scan says so.

## Old findings

KX-1 and KR-3: **fixed** for what was reported; the cause, that the charge is not the work, is **not gone** (SA-1). LEAD-2 / XS-1: **answer accepted**, docs/SECURITY_ASSUMPTIONS.md names what is not counted. KX-6, KR-4, KR-6, KR-7: open as limits.

## Not checked

`.tf.json`, the parser on Windows, use of memory.
