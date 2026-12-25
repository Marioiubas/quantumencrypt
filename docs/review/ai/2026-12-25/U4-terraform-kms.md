# V7: Terraform and cloud CLI readers (KMS)

This is an AI review. Author and reviewers are AI models and may share blind spots. Code: 98982a7, compared with 4cfb921.
Phase 1 findings (V7-1 to V7-8) were written before the old report was opened; V7-9 and V7-10 came in phase 2.

| File | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-discovery/src/kms/terraform.rs` | `ea2c646a486325e5c5dd32fcaab25a5031d0d98f63b35d2d1c6046a4c013075a` | **changes requested** (V7-1, V7-2, V7-3) |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | `8576aeb6474d5ca595e7597f5fa8b5b55294deb61686c7b1e0698b0a88489e66` | **approved** (only low findings) |

**Read:** all of both files, tests included, `kms/mod.rs`, the name table in `kms_names.rs`, and the dispatch in `lib.rs`.
**Not read:** `vendor/hcl-edit` (excluded; known third-party findings stay open).

## Findings

| Id | Severity | Place | Finding | Age |
|---|---|---|---|---|
| V7-1 | **medium** | terraform.rs:374-404 | Time grows with the square of the file: 46 s for 950 KB | **new**, from the fix of U4b-3 |
| V7-2 | **medium** | terraform.rs:547-568 | Module calls that set a key spec in a `for` expression or behind an index are silent | miss is old, the promise is new |
| V7-3 | **medium** | terraform.rs:1079-1086 | A key whose spec is an expression leaves the scan "complete" and the gate passed, even with `RSA_2048` written in it | older |
| V7-4 | low | cli_json.rs:186-191, 966-980 | State of Google versions and Azure keys is not read | older |
| V7-5 | low | cli_json.rs:554-558, 583-605 | Projected exports without the key's identifier are silent | older |
| V7-6 | low | cli_json.rs:556 | Bare AWS metadata without a spec is silent; the wrapped form is reported | older |
| V7-7 | low | cli_json.rs:801-822 | `list-keys` plus `describe-key` of the same key in one file still counts as not read | older |
| V7-8 | low | terraform.rs:1207, 1268 | An RSA size outside the table loses the family, and the note is untrue | older |
| V7-9 | low | terraform.rs:1185-1191 | A post-quantum template in state does not make the scan incomplete, as it does in an export | rest of U4b-4 |
| V7-10 | low | terraform.rs:39-45 | Header comment is not true for state known by its content | new |

### V7-1: quadratic time
Input, `main.tf.json`, 950,050 bytes, below the 2 MB default limit:
`{"resource":{"google_kms_crypto_key":{"k":{` + `"purpose":"MAC",` x 29,687 + `"version_template":[` + `{"algorithm":"A"},` x 26,388 + `{}]}}}}`
Command: `aegisq-6 scan <dir> --reproducible --fail-on-incomplete -f json -o out.json`

| Input | Size | aegisq-6 | aegisq-pin |
|---|---|---|---|
| JSON as above | 475 KB | 11.9 s | not run |
| JSON as above | 950 KB | **46.4 s** | 0.07 s |
| JSON as above | 1.9 MB | stopped at 60 s | not run |
| Same in `x.tfstate`, `--include-tfstate` | 950 KB | **41.5 s** | 0.08 s |
| `.tf`: `a0=1`, `a1=1`... then `version_template{algorithm="A"}` lines | 939 KB | **13.7 s** | 0.11 s |
| `.tf`: only the blocks | 950 KB | 6.5 s | 0.10 s |

The machine was shared (load about 3.6). Twice the size takes 3.9 times as long.
**Cause:** `of(Some(&block))` calls `own(a)` for each block, and `own` walks the whole resource body again. The stop at `MAX_RESOURCES` counts distinct variants only, so equal blocks never reach it.
**Fix:** read the resource's own attributes once (`bare` has them) and add only the nested ones for each block.
**Test:** `many_blocks_and_modules_are_read_in_linear_time` does not test what its name says. Its 20,000 blocks are the quadratic case; it passes (5.4 s here, debug) because its limit is 40 s. Compare two sizes, and mix attributes with blocks.

### V7-2: module calls that are not counted
```
module "kms" {
  source = "x/y"
  keys   = { for n in var.names : n => { key_spec = "RSA_2048", key_usage = "SIGN_VERIFY" } }
}
```
Result: no finding, no warning, exit 0 with `--fail-on-incomplete`. The same holds for `[for n in ... : { key_type = "RSA", key_size = 2048 }]`, for `[{ key_spec = "RSA_2048" }][0]`, for `jsondecode("...key_spec...")`, and for `keys = local.keys` with the spec in `locals` of the same file. Control: `keys = [{ key_spec = "RSA_2048" }]` is counted, exit 1.
README line 201 and the file header say that a call that sets a key spec counts as not analysed; the test comment says "however deep it is".
**Cause:** `argument_sets_spec` enters lists, objects, parentheses, calls and conditionals only. Other expressions are judged by the argument's name.
**Fix:** enter `for` expressions, traversals, operators and templates too. For `local.x`, look in the file's `locals`, or say in the README that it is not followed.

### V7-3: an unknown spec passes the gate
```
resource "aws_kms_key" "c" {
  key_spec  = var.pq ? "ML_DSA_65" : "RSA_2048"
  key_usage = "SIGN_VERIFY"
}
```
`aegisq-6 scan <dir> --fail-on medium --fail-on-incomplete` on a file with this and four similar resources: five findings "unknown", priority low, "Coverage: complete for the declared scope", "Gate: passed", exit 0. `var.s` with `default = "ECC_NIST_P256"` in the same file, and `each.value.spec` over a local map, behave the same.
The finding is visible and says that the spec is not known, so this is no silent miss. But the same unknown in a `.tfvars` file or a module call makes the scan incomplete. Severity is a judgement: the earlier review counted "never guessed" as held.
**Fix:** count a key whose spec is an expression as not analysed, or report the known names in both branches as is done for `dynamic` blocks.

### Low findings
- **V7-4.** A `gcloud kms keys versions list` entry with `"state":"DESTROYED"` and `RSA_SIGN_PSS_2048_SHA256` is RSA-2048, high confidence, priority high, without a note. `az` output with `"enabled": false` has no note either. AWS states do have one. Fix: read `state` and `attributes.enabled` through the allow-list.
- **V7-5.** `[{"KeySpec":"RSA_2048","KeyUsage":"SIGN_VERIFY","Origin":"AWS_KMS","KeyState":"Enabled"}]` and `[{"name":"k","purpose":"ASYMMETRIC_SIGN","versionTemplate":{"algorithm":"RSA_SIGN_PSS_2048_SHA256"}}]`, each beside a `.py` file: nothing reported, exit 0. That the CLIs write these with a projection is from memory. Fix: accept a known spec name beside a known usage or purpose.
- **V7-6.** `{"KeyId":"k","Arn":"arn:aws:kms:...:key/k","KeyUsage":"SIGN_VERIFY","KeyState":"Enabled"}`: silent. Inside `KeyMetadata` it gives an unclassified finding. Fix: treat a KMS ARN as `KeyArn` is treated.
- **V7-7.** Safe direction, but a user who follows the warning's advice and appends the output still gets it.
- **V7-8.** `key_type = "RSA"`, `key_size = 8192`: no algorithm, priority low, note "key spec RSA is not in AegisQ's KMS name table". RSA is in it. Fix: keep the family, say that the size is unknown.
- **V7-9.** State with `version_template` `PQ_SIGN_ML_DSA_65` and no version: ML-DSA-65, medium confidence, with the note, but exit 0. State describes a key that exists, so its versions may be classical. CHANGELOG line 46 says that such a template makes the scan incomplete.
- **V7-10.** The header says that no other rule reads state. State known by its content is read by the other rules, on purpose (`is_state_text`).

## Old findings

| Old | Result | Check |
|---|---|---|
| U4b-1 | fixed | 660,000 values, 2 MB: 0.09 s. The JAR variant I built was refused by the 100:1 limit, so it proves nothing |
| U4b-2 | fixed | `Keys`, `key`, `name`, `primary` as wrappers: all four keys found |
| U4b-3 | fixed, **but the fix brought V7-1** | Both variants reported, medium confidence |
| U4b-4 | fixed for exports; **partly** for state (V7-9) | Export: warning, exit 1 |
| U4b-5 | **partly** (V7-2) | `key_algorithm` is counted |
| U4b-6 | fixed | The value is masked in evidence and note, both readers |
| U4b-7 | fixed | Long Azure name, `list-aliases`, `root.hcl`, `awscc` replica, UTF-16 without a mark, override file, renamed state |
| U4-F1 to F3 | not reviewed | third-party, withheld |

## What held
- **Secrets:** 14 marker values in state and an export (private key, outputs, index key, resource name, `key_opts`, `KeyUsage`, `Origin`, `d`, `Plaintext`...) reached none of the five output formats.
- **Encodings:** UTF-16 with a mark (JSON and `.tf`), UTF-8 mark, CRLF, Latin-1 comment, upper-case extension. UTF-32, record separators, text before or after the JSON, and a second byte-order mark all give exit 1.
- **Shapes:** list forms of `.tf.json`, constant templates, heredocs, `dynamic` with an expression, old flat state attributes, data sources in state.
- **Time:** 12 other mixed inputs of up to 950 KB (repeated members, deep nesting, many documents, many module arguments, many resources) took at most 1.1 s.

## Not checked
Real cloud accounts and provider schemas; container images; V7-1 inside an archive with a normal compression ratio; fuzzing; the full test suite (one named test was run). REST answers with `nextPageToken` are read without a word about the missing pages; the documents do not claim REST, so this is not counted as a finding.

## Lead's check and severity
- V7-1 is confirmed: the same 950 KB file takes 41.2 s, and 0.02 s in the previous candidate.
- V7-2 is confirmed with a `for` expression over `local.keys` in a module call: no finding, "complete", exit 0 with `--fail-on-incomplete`.
- **The lead lowers V7-3 from medium to low.** The key is reported, and the finding says that its spec is not known, so nothing is silent. It should still count as not analysed, as the same case does in a module call.
