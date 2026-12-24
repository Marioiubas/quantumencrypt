# U4-adv: adversary (G-SEC), Terraform / KMS CLI JSON / patched HCL expression parser

## Read
| File | SHA-256 | Lines read |
|---|---|---|
| crates/aegisq-discovery/src/kms/terraform.rs | 0d8b22917dc8afc63a07d983ca8620fe333e16a7493182759b0dc64314f65df7 | 1-700 of 964 (all non-test code) |
| crates/aegisq-discovery/src/kms/cli_json.rs | 5c1cfafa4b6d7bdfc37620361895c7255d91e6f48c06a493662319f09f690d18 | 1-760 of 1044 (all non-test code) |
| vendor/hcl-edit/src/parser/expr.rs | 113a360e14ceacdce52b2d50600286f1e2ed5300bba3b4df0b6ea4f1880adc50 | 1-953 (all), and the full diff against upstream 0.10.1 |

Followed calls into kms/mod.rs, lib.rs (scan_bytes_xref, coverage_gaps), core kms_names.rs and finding.rs (redact), and the parser's nesting, template, structure, trivia, number and string modules.

## Verdicts
| Path | Verdict | Reason |
|---|---|---|
| kms/terraform.rs | CHANGES REQUESTED | U4-adv-1, 3, 4, 5 and the withheld items: missed or misclassified keys with complete coverage; X-4 false for common state backup names |
| kms/cli_json.rs | CHANGES REQUESTED | U4-adv-2: a file of several describe-key outputs is dropped silently with complete coverage |
| vendor/hcl-edit/src/parser/expr.rs | APPROVE (the AegisQ change only) | no difference from upstream found in about 12.5 million comparisons, and no doubling left in the forms tried; the withheld items are not caused by the change |

## Findings
All were reproduced with the prebuilt `aegisq-all`.

### U4-adv-1: Terraform JSON configuration (`*.tf.json`) is never read, and the scan stays complete
- Severity: medium. Where: kms/mod.rs:33 (extension `json` goes to cli_json only).
- Input `main.tf.json`: `{"resource":{"aws_kms_key":{"k":{"customer_master_key_spec":"RSA_2048","key_usage":"SIGN_VERIFY"}}}}` beside `o.tf` with `x=1`.
- Observed: 0 findings, no warning, `complete: true`, file listed only as `not-recognised`; `--fail-on info` exits 0 and prints "Gate: passed". Expected: a finding, or a coverage failure.
- Also not read, same effect: `*.tofu`, `*.tfvars`, `terragrunt.hcl`.
- Fix: read `.tf.json` through the same allow-list; until then count it as a coverage failure.

### U4-adv-2: several `aws kms describe-key` outputs in one `.json` file are dropped silently
- Severity: medium. Where: cli_json.rs:554 (`read(text).ok()`).
- Input: two lines, each `{"KeyMetadata":{"KeyId":"k1","KeySpec":"RSA_2048","KeyUsage":"SIGN_VERIFY"}}` (what a shell loop over describe-key writes).
- Observed: 0 findings, no warning, `complete: true`. With `--kms-export` it is correctly a failure. Expected: read as a JSON stream, or a failure.
- Same silent result for: a duplicated member (`"KeySpec"` twice); describe-key objects inside another object (`{"keys":[{"KeyMetadata":...}]}`); `gcloud kms keys versions list` output (`.../cryptoKeyVersions/1` with an RSA algorithm); a name written with `\/`.
- Fix: use a stream deserialiser; when a marker such as `"KeyMetadata"` is present and nothing is read, warn and count the file as unread.

### U4-adv-3: `--include-tfstate` reads OpenTofu encrypted state as complete with no keys
- Severity: medium. Where: terraform.rs:455 `scan_state` (the version is checked only when present; `resources` defaults to empty).
- Input: `{"serial":1,"lineage":"x","meta":{},"encrypted_data":"AAAA","encryption_version":"v0"}`.
- Observed: 0 findings, no warning, `complete: true`. Any JSON object behaves the same. Fix: require `version` 4 and a `resources` list; otherwise warn and count as unreadable.

### U4-adv-4: state with `attributes_flat` reports an RSA key as AES-256-GCM
- Severity: medium. Where: terraform.rs:312 `StateInstance` (`attributes` defaults to empty), then `spec_or_default`.
- Input: a version 4 `aws_kms_key` instance `{"attributes_flat":{"customer_master_key_spec":"RSA_2048","key_usage":"SIGN_VERIFY"}}`.
- Observed: finding `AES-256-GCM`, "provider default SYMMETRIC_DEFAULT is assumed", `complete: true`. Expected: RSA-2048, or not known. An instance `{}` gives the same.
- That real state files still hold this field is from knowledge of the format, not checked here.
- Fix: never assume provider defaults from state; read `attributes_flat` or report the key as unread.

### U4-adv-5: state under common backup names is read without `--include-tfstate` (invariant X-4)
- Severity: medium. Where: terraform.rs:66 `is_state_file` (only `.tfstate` and `.tfstate.backup`).
- Input: state holding a `private_key_pem`, named `terraform.tfstate.1692000000.backup`, `terraform.tfstate.bak`, `terraform.tfstate~`, `terraform.tfstate.orig` or `state.json`.
- Observed: the generic rules read each one (finding `pem.private-key`), with no state warning. No secret value was printed. The timestamped name is, from knowledge, what `terraform state mv/rm` writes.
- Fix: match `.tfstate` followed by the end of the name or a non-alphanumeric character; recognise renamed state by shape, or narrow X-4 to file names.

### U4-adv-6: notes print values that evidence redacts
- Severity: low (THREAT_MODEL T33 accepts spec-shaped secrets as residual risk, but `redact` is bypassed). Where: terraform.rs:622 and cli_json.rs:722, the "key spec {spec} is not in AegisQ's KMS name table" notes; cli_json.rs:669 "key state is {state}".
- Input: `customer_master_key_spec = "MARKERa1b2c3d4e5f6a7b8c9d0e1f2"`, and the same in `KeySpec` / `KeyState`.
- Observed in JSON output: evidence shows `[REDACTED]`, and the note beside it shows the full value. Text, CBOM, SARIF and Markdown did not show it. Shorter values appear in evidence as well.
- Fix: leave the value out of the notes, or pass notes through `redact`.

### U4-adv-7: "its value was dropped" is false for whole numbers
- Severity: low. `customer_master_key_spec = 4929123412341234`, or `"KeySpec":4929123412341234`: the note says the value was dropped, and evidence prints it. Azure `key_size` prints any u64 too. Fix: keep numbers only for size attributes, within a plausible range.

### U4-adv-8: keys whose spec is not known do not affect coverage
- Severity: low. `var.s` (even with a literal default in the same directory), `("RSA_2048")`, `"${"RSA_2048"}"`, a conditional with RSA in both arms, `upper(...)`, `["RSA_2048"][0]` and heredocs give an `unknown`, low-priority finding with `complete: true` and no uncertain entry. The key is listed, not missed, but `--fail-on medium` cannot see it.
- `aws kms list-keys` output: a warning only, `complete: true`, though no spec was read.
- Fix: count these as `Uncertain` coverage, and list-keys / key list output as unread.

### U4-adv-9: other keys not reported, with complete coverage
- Severity: low.
- Outside the four documented resource types: `module` inputs, `ephemeral "tls_private_key"`, `aws_kms_replica_key`, `azurerm_key_vault_managed_hardware_security_module_key`, `azurerm_key_vault_certificate`, `awscc_kms_key`. The scope statement does not say so.
- A `.tf` with a NUL byte in a comment is skipped as `binary`; HashiCorp's parser accepts it and sees the RSA key. UTF-16 without a byte-order mark is skipped the same way.
- `key_spec = "SYMMETRIC_DEFAULT"` with `customer_master_key_spec = "RSA_2048"` is classified AES-256-GCM (evidence shows both).
- `dynamic "version_template"` with an RSA algorithm: "version_template.algorithm not set".

### U4-adv-10: withheld (third-party)
- Severity: medium. Effect: availability. A small crafted `.tf` file, under the size cap, keeps a scan busy past 60 s. Details withheld. Not caused by the AegisQ patch.

### U4-adv-11: withheld (third-party)
- Severity: medium. Effect: a crafted `.tf` file hides a quantum-vulnerable KMS key: 0 findings, `complete: true`, gate passed. Details withheld. Not caused by the AegisQ patch.

## Questions answered
- (a) Secret output: only values of the documented spec shape, whole numbers and identifiers (U4-adv-6, 7). 60+ markers in the other places, 60 malformed variants, 5 formats, 4 option sets including `--ai` and `--kms-export`: none printed.
- (b) State read without the option: yes, by name (U4-adv-5). `.tfstate` and `.tfstate.backup` in any letter case were skipped.
- (c) Missed keys with complete coverage: yes (U4-adv-1 to 4, 9, 11).
- (d) Hang or crash: one hang (U4-adv-10). No crash or stack overflow.
- (e) Patched parser against upstream 0.10.1 (crate SHA-256 matches vendor/README.md): no difference in acceptance, tree (Debug, text, spans) or error (text, position) in about 12.5 million comparisons: random token strings, generated and mutated expressions, all 4-token strings over 22 tokens, part of the 5-token ones, 3-token tails after 4 chains. Expression, body and template entry points.

## Considered and rejected
- Remaining exponential parses: 42 expression forms at depth 30 and 60, 9 cores that fail by backtracking, open and closed, plus 2,416 random mixes: worst 48 ms including process start.
- Stack overflow: 1,000,000 `[` or `-`, 300,000 blocks, depth 63 with 127 operators, JSON nested 900,000 deep: warnings or normal results.
- Memory and time of 2 MiB arrays, attributes, templates, traversals, comments, whitespace after 63 unary operators: 17 s or less on the loaded machine, within 6 GB.
- `1e999` or deep nesting beside `KeyMetadata` does not hide the key. UTF-16 with a byte-order mark is read. A UTF-8 byte-order mark in `.tf` fails to parse, and the scan is incomplete.
- More than 10,000 keys: warned and incomplete.

## Not checked
- Terraform or OpenTofu themselves (HashiCorp's HCL parser was used); real cloud CLI output; test code in the two kms files; state inside archives and images; Windows; the 5-token exhaustive run beyond 18 %; semantics of upstream beyond the withheld items.
