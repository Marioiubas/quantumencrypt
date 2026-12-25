# U4A: Terraform and cloud KMS export readers

This is an AI review. Role: G-SEC, unit U4, reviewer. Commit cfbac69, compared with 98982a7.
Author and reviewers are AI systems and may share blind spots.

Old/new results use the corrected `bin/old-all` (sha256 `9bea46d3...`). It differs from both new binaries, and it shows the old behaviour (V7-1 slow, V7-2 silent). Nothing here rests on the first, wrong `old-all`.

| File | SHA-256 | Read | Verdict |
|---|---|---|---|
| `crates/aegisq-discovery/src/kms/terraform.rs` | `8e2bf33c43b585e3fe57d1c6581e2cf035e49ca3f4dd77d72d8b02277ab52591` | all code, not every test; removed lines of the diff | **approved** (one info) |
| `crates/aegisq-discovery/src/kms/terraform/values.rs` | `18d822e4529a9256a255f7dc910a181db0611aab966e5152f8aca425d00ff88f` | whole | **changes requested** (U4A-1) |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | `ca84a4d9ff2b22287637f7d79f9c96182c3566f5a15a87b6d4f16b434803265a` | all code and its diff, not every test | **changes requested** (U4A-3: a stated rule is false; correcting the text is enough) |
| `vendor/hcl-edit/src/parser/expr.rs` | `113a360e14ceacdce52b2d50600286f1e2ed5300bba3b4df0b6ea4f1880adc50` | whole; unchanged since 98982a7 | **changes requested** (known third-party findings still open, details withheld) |
| `crates/aegisq-discovery/src/kms/mod.rs` (ungated) | `9f6086359ae5f4047b6622253f8df9e9b5c1b0e496aa71a679f9a538bf4c72e5` | whole | no finding |

## Findings

| Id | Severity | Place | Age |
|---|---|---|---|
| U4A-1 | **medium** | values.rs:195, 233, 251, 277, 288, 472, 492 | **new, regression** |
| U4A-2 | low | cli_json.rs:641, 684 | older; rest of V7-5 |
| U4A-3 | low | cli_json.rs:10-12, 703 | miss is old, the promise is new |
| U4A-4 | low | values.rs:102, 135 | older; exemption is new |
| U4A-5 | low | values.rs:380 | older |
| U4A-6 | info | terraform.rs:1394 | older |
| U4A-7 | info | docs/THREAT_MODEL.md, T33 | new |

### U4A-1: time grows as the square of the file
A local holds a long text, and an expression names that local many times. `main.tf.json`, with half the file in `s` and half in `local.s`:
`{"locals":{"s":"${x} a a a ..."},"resource":{"aws_kms_key":{"k":{"key_spec":"${local.s} local.s local.s ..."}}}}`

| Input | Size | old | new |
|---|---|---|---|
| resource, as above | 50 KB | not run | 4.0 s |
| same | 100 KB | 0.01 s | 15.6 s |
| same | 200 KB | 0.01 s | **58.8 s** |
| `"module":{"k":{"foo":"${local.s} local.s ..."}}` | 50 KB | not run | 6.0 s |
| same | 100 KB | 0.01 s | 24.4 s (exit 0, complete) |
| `.tf`: `s = jsondecode(" a a ...")`, `key_spec = coalesce(local.s,local.s,...)` | 50 KB | not run | 5.6 s |
| same | 100 KB | 0.02 s | 24.9 s |
| `"b":{"a":1,"a":1,...}`, `"${local.b.x} local.b.x ..."` | 400 KB | not run | 4.6 s |
| same | 800 KB | 0.02 s | 42.7 s |

Twice the size takes 3.8 to 4.4 times as long; the last form takes 9 times. The machine was shared. The file limit is 2 MiB. At the same rate the first form would take more than an hour there (extrapolated, not run).
**Cause:** `MAX_FOLLOWED` counts one step for each value that is visited, whatever its size. `words()` reads the whole text again at each visit, and `any(...)` over an object looks at all members before one is counted.
**Fix:** charge the budget by the length of the text and the number of members, or keep the words of each named value. Test a long named value that is used many times.

### U4A-2: Google projection without purpose is silent
`[{"name":"sig","versionTemplate":{"algorithm":"RSA_SIGN_PSS_2048_SHA256"}}]` in `k.json`, beside a `.py` file. Old and new: no finding, no warning, exit 0 with `--fail-on-incomplete`.
With `protectionLevel` beside the algorithm, new reports it. A known Google algorithm inside `versionTemplate` or `primary` leaves little doubt. That gcloud writes this shape is from memory.
**Fix:** accept a known algorithm inside either of these two members.

### U4A-3: Azure projection without `kid` is silent, against the module text
`[{"name":"k","kty":"RSA-HSM","key_size":2048,"key_ops":["sign"],"enabled":true}]`: old and new silent, exit 0.
Lines 10-12 say that, without an identifier, an object counts when it has a key spec beside a usage or state. This holds for AWS and Google; there is no such branch for Azure.
**Fix:** accept a known `kty` beside known `key_ops`, at least for `RSA-HSM`, `EC-HSM` and `oct-HSM`, or limit the sentence to AWS and Google.

### U4A-4: an argument that ends in `name` is taken to hold no key
`module "k" { source = "./x"  algorithm_name = local.alg }`, with `alg` in another file: silent, exit 0. With `algorithm = local.alg` it counts, exit 1. `NOT_A_KEY` matches the end of the argument's name.
**Fix:** do not exempt a name that also contains `alg`, `spec`, `curve` or `key_type`.

### U4A-5: a spec put together by a function in a module call is silent
`algorithm = format("RSA_SIGN_PSS_%s_SHA256", var.bits)`, `join("_", ["RSA","2048"])` and `replace("RSA-2048","-","_")` in a module call: silent, exit 0. `"RSA_SIGN_PSS_${var.bits}_SHA256"` now counts, exit 1 (old: silent).
**Fix:** use `starts_a_spec` on the literal arguments of `format`, and count `join` and `replace` when an argument is part of a spec.

### U4A-6 (info): a post-quantum version template in `.tf` leaves the scan complete
`version_template { algorithm = "PQ_SIGN_ML_DSA_65" }`: ML-DSA-65, medium confidence, exit 0. In an export or in state the same template makes the scan incomplete, because existing versions may be classical. The finding has a note that says so. This is a choice to state, not a silent miss.

### U4A-7 (info): T33 lists the export fields without `state` and `enabled`
Both are now read and can reach the evidence (`ALLOWED` in cli_json.rs).

## Checked and held
- **Expressions of resources:** conditions, `lookup`, `coalesce`, heredoc, `each.value`, variable defaults, a `dynamic` block with its own `iterator`, and `.tf.json`: each gives a finding and an incomplete scan. Known specs are shown as possible.
- **Text of expressions:** marker values in a variable default, a local, a function argument and a module argument reached none of the five output formats. By reading: only names that a provider has pass `known()`.
- **Defaults, by reading and from memory of the providers:** `SYMMETRIC_DEFAULT`, `GOOGLE_SYMMETRIC_ENCRYPTION` (only for the default purpose), RSA 2048 and P224 for `tls_private_key`. None is assumed for Azure, state or override files.
- **Key state:** Google `DESTROYED`, Azure `enabled: false` and AWS states are shown; the key is still reported.
- **Time of exports:** 50,000 objects in a row (1.75 MB) took 0.8 s. 127 nested `KeyMetadata` give no crash.
- **Panics:** none seen, and none found by reading.

## Limits that the code states (not counted as findings)
Silent in old and new: a module input that is a variable without a default; projections as bare lists or with renamed fields; resources of other types.
Also silent, and not named in the text I read: a module input from `each.value.x` or `module.y.z`; `{type="RSA", size=2048}` in a module's map; an `.hcl` file that sets only `algorithm` or `key_type`; YAML output of the CLIs (new binary only for the last two). The user learns of none of these from the report.

## Not checked
Real cloud accounts and current provider schemas; container images and archives; fuzzing; the test suite; every test body.

## Old findings (phase 2, U4-terraform-kms.md)

| Id | Result | Evidence (old, then new) |
|---|---|---|
| V7-1 | fixed | 466 KB: 9.7 s, then 0.02 s; own attributes are read once. The class is back in values.rs as U4A-1 |
| V7-2 | fixed for its inputs | `for`, index, `jsondecode`, `local.keys`, and variants with splat and `for` over a local: exit 0, then exit 1. Rest: U4A-4, U4A-5 |
| V7-3 | fixed | Condition, `each.value.spec`, JSON default: exit 0 with an unknown spec, then exit 1 with possible specs |
| V7-4 | fixed | No state shown, then `state = "DESTROYED"` and `enabled = false` |
| V7-5 | partly | Both original inputs: silent, then found. U4A-2 and U4A-3 are what is left |
| V7-6 | fixed | Input with an ARN: silent, then exit 1. Without any ARN it is still silent |
| V7-7 | fixed | Same key: exit 1, then exit 0. A second key that is only listed still counts |
| V7-8 | fixed | RSA 8192 and ECDSA P999: no algorithm, then the family at medium confidence |
| V7-9 | fixed | State: exit 0, then exit 1; with a version of the key in state, exit 0 and both shown |
| V7-10 | fixed | The header now names state that is known by its content |
| U4b-1 to U4b-7 | fixed where run | U4b-1 (many values in a row), U4b-2, U4b-5 and U4b-7 (alias) run; U4b-3, U4b-4 and U4b-6 by reading |
| U4-F1 to U4-F3 | not fixed | `expr.rs` is unchanged |

**Answers in RESPONSE.md**
- V7-2, narrower scope for a local of another file: **accepted in principle**, since counting every local would make most module calls incomplete, and the text says so. The match on the end of a name is too wide (U4A-4).
- V7-5, "is a key, also without its identifier": **not accepted as written**; it is not true for Azure (U4A-3).
- U4-F1 to U4-F3 as open, "a small crafted `.tf` file can still keep a scan busy": true. Since U4A-1, AegisQ's own code can do this too, also for `.tf.json`.

## Ungated files that should be gated
`kms/mod.rs`: it decides which files count as not read, and `not_in_table` decides whether a value is shown in a note.
