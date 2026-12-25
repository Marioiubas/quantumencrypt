# U4: Terraform and key-management exports

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `cfbac697ac59ca816ea62907801be9f7a2492d13c9781c2cf50d05dd46da70d2`, compared with `98982a7`. Reports of the reviewers, with inputs, lines and fixes for every finding: [U45X](reviewers/U45X.md), [U4A](reviewers/U4A.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-discovery/src/kms/terraform.rs` | `8e2bf33c43b585e3fe57d1c6581e2cf035e49ca3f4dd77d72d8b02277ab52591` | approved | none | U45X-4, U45X-5 low |
| `crates/aegisq-discovery/src/kms/terraform/values.rs` | `18d822e4529a9256a255f7dc910a181db0611aab966e5152f8aca425d00ff88f` | **changes requested** | none | **U45X-1 high, new**; U4A-1, U45X-2 medium, new; U4A-4, U4A-5 low |
| `vendor/hcl-edit/src/parser/expr.rs` | `113a360e14ceacdce52b2d50600286f1e2ed5300bba3b4df0b6ea4f1880adc50` | **changes requested** | none | U4-F1 to F3, open, details withheld; file unchanged |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | `ca84a4d9ff2b22287637f7d79f9c96182c3566f5a15a87b6d4f16b434803265a` | **changes requested** | none | U4A-3 low, a stated rule is false; U4A-2, U45X-4, U45X-6 low |

## Read and checked

All code of `terraform.rs`, `values.rs` and `cli_json.rs`, not every test. `vendor/hcl-edit/src/parser/expr.rs` in full; it has not changed.

## Findings

### U45X-1, HIGH, NEW: a small Terraform file ends the whole scan
`crates/aegisq-discovery/src/kms/terraform/values.rs:264-268`. Run by the lead.

    locals {
     a = local.a.x.x.x        # ".x" repeated
    }
    resource "aws_kms_key" "k" {
     key_spec=local.a
    }

- **Observed** (limit 5 GB): 8 KB of input use 653 MB. 96 KB end the scan (SIGABRT, no report). The old version uses 43 MB and exits 0. The default build is affected too.
- **Cause:** at each of up to 140 levels, the names after the reference are joined to all those before.
- **Fix:** limit the length of `wanted` to a few dozen names, and do not follow a name that is being followed already.

### U4A-1 and U45X-2, medium, NEW: seconds to minutes for a few KB
`values.rs:195`, `:233`, `:251`, `:277`, `:288`, `:468-492`. The class of V7-1 again. Run by the lead: 5 KB of `.tf.json` take 13 s (old 0.04 s); 50 KB of another form take 5.9 s.
- **Cause:** `MAX_FOLLOWED` counts names, not what is read behind each.
- **Fix:** charge the budget for bytes and members read, for the whole scan and not for each file.

### Low
- **U4A-3**, `cli_json.rs:10-12`, `:703`: what the header promises is not true for Azure. Correcting the text is enough.
- **U4A-2**, `cli_json.rs:641`, `:684`: the rest of V7-5. **U45X-6**, `cli_json.rs:821`: an Azure key without `kid` in a scanned `.json` is silent.
- **U4A-4**, **U4A-5**, `values.rs:102`, `:135`, `:380`. **U45X-4**, `terraform.rs:420`: an unknown key specification leaves the scan complete, though the finding is shown. **U45X-5**, `terraform.rs:877`: `1024.0` loses the key size.
- **U4-F1 to U4-F3** in the vendored parser stay open. The details are withheld.

## Dissent

None.

## Not checked

`--include-tfstate`, and real exports of the cloud providers. The vendored parser outside `expr.rs`.
