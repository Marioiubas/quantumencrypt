# U4 adversary report (id U4-adv), pin 4cfb9218338a

## 1. Role and what was read

Role: adversary; tries to break the unit, does not approve it as a whole. Reviewer and author are both AI models, possibly of the same family.

| File | Read | SHA-256 |
|---|---|---|
| `crates/aegisq-discovery/src/kms/terraform.rs` | all non-test code, start of the tests | `b97678340f9149e5f374ac5fc0309bc2f85e1f512fd4cfac4cd5292fd9d8565d` |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | all non-test code, start of the tests | `2643ead1e1f18192d37a45f6ac3f71736f4765259f67a7f67d2a43865bfe6421` |
| `kms/mod.rs` | full | |
| `aegisq-core/src/kms_names.rs` | the mapping code; not its tests | |
| `aegisq-discovery/src/lib.rs` | only the dispatch and `--kms-export` parts | |

Not worked on: `vendor/hcl-edit/src/parser/expr.rs` (known slow parses, open). Method: about 130 small inputs run through the release binary (`bin/aegisq-pin`), and provider documentation read on 2026-12-24.

## 2. Verdict

- `kms/cli_json.rs`: **changes requested** (U4-adv-1, U4-adv-2).
- `kms/terraform.rs`: **changes requested** (U4-adv-3; U4-adv-2 has a Terraform side).

## 3. Findings

"Silent" below was checked in a directory that also holds a trivial `a.py`: without any other analysed file the scan says "no file was analysed" and the gate fails.

### U4-adv-1, medium: a describe-key export under a wrapper named `Keys`, `key`, `primary` or `name` is silently lost
`cli_json.rs:440` (`visit_map`), with `Entry` (line 352) and `recognise` (line 551). Reproduced.

Input `keys.json`, what `for k in ...; do aws kms describe-key --key-id $k; done | jq -s '{Keys: .}'` gives:

    {"Keys":[{"KeyMetadata":{"KeyId":"k1","KeySpec":"RSA_2048","KeyUsage":"SIGN_VERIFY"}}]}

`aegisq scan DIR --fail-on low`: 0 findings, no warning, "Coverage: complete", exit 0. Expected: RSA-2048, exit 1.
Same result for `[{"alias":"a","key":{"KeyMetadata":{...}}}]`, `{"primary":{"KeyMetadata":{...}},"replicas":[]}`, `{"name":{"KeyMetadata":{...}}}`, and a Google key under `"key"`.

Cause: a field name that belongs to one shape is read into that shape's typed structure at every level, and the rest of its value is skipped. Only `Other` fields are searched further. The module comment (lines 29-31) says an output "may be wrapped in objects of any other shape".
Worse in a mixed file: an ML_DSA_65 key at the top plus an RSA_2048 key under `Keys` reports only ML-DSA-65, complete, exit 0; with `--kms-export` as well.
Not refuted by `--kms-export`: it does warn when nothing at all is recognised, but not in the mixed case, and `.json` auto-detection is the documented path.
Fix: when the value of a known field is an object or list, also search it for exports; or count as `odd` an object of a known field that has none of the expected members.

### U4-adv-2, medium: a Google key whose template was changed to ML-DSA is reported quantum-resistant while its versions are RSA
`cli_json.rs:573` (`primary` or else `versionTemplate`) ; `terraform.rs:823`, the `google_kms_crypto_key` arm of `classify`. Output reproduced; the state of a real cloud key follows from Google's documentation and was not tested against Google.

Google's REST reference for CryptoKey: `versionTemplate` is "a template describing settings for **new** CryptoKeyVersion instances", and `primary` exists only for purpose `ENCRYPT_DECRYPT`; "for other keys, this field will be omitted". So for every asymmetric key `gcloud kms keys list` shows only what the *next* version will be. After the template is changed from RSA to `PQ_SIGN_ML_DSA_65`, the normal first step of a migration, the existing RSA versions stay in use.

Input: `[{"name":"projects/p/locations/l/keyRings/r/cryptoKeys/k","purpose":"ASYMMETRIC_SIGN","versionTemplate":{"algorithm":"PQ_SIGN_ML_DSA_65"}}]`
Observed: ML-DSA-65, quantum-resistant, confidence high, exit 0 with `--fail-on low`. The only note is the general one about the export being a snapshot. Nothing says the value is a template or that `gcloud kms keys versions list` is needed.
The same holds in `.tf` (high confidence, no note) and in state, where `google_kms_crypto_key_version`, which would show the real algorithm, is not read.
Fix: for a purpose other than `ENCRYPT_DECRYPT`, say that the algorithm is the template's, lower the confidence, and for a post-quantum template do not count the key as done without its versions.

### U4-adv-3, medium: the module-call check misses Google's and Azure's argument names
`terraform.rs:95` (`MODULE_SPECS`), used at lines 297 and 533. Reproduced.

    module "kms" {
      source        = "terraform-google-modules/kms/google"
      purpose       = "ASYMMETRIC_SIGN"
      key_algorithm = "RSA_SIGN_PKCS1_2048_SHA256"
    }

Observed: 0 findings, no warning, "Coverage: complete", "Gate: passed for the declared scope", exit 0 with `--fail-on low`. Same in `.tf.json`. `key_algorithm` is the documented input of Google's own KMS module.
Also silent: `key_type = "RSA"` with `key_size = 2048` in a module call, and the nested `keys = { cmk = { key_type = "RSA", key_size = 2048 } }`.
README line 201 states: "a module call that sets a key spec counts as not analysed". That is false here. The AWS form (`key_spec`) does warn and fails the gate.
Fix: add `key_algorithm`, and `key_type`/`curve`/`key_size` when the literal is a known name; look inside object and list arguments.

### U4-adv-4, low: common exports that name keys without a readable spec are silent
`cli_json.rs:654` (`MARKERS`) and `recognise`. Reproduced, all with coverage complete:
- `aws kms list-aliases` (`{"Aliases":[{"AliasArn":...,"TargetKeyId":...}]}`): names keys, like `list-keys`, which does warn.
- `[{"Arn":"arn:aws:kms:...:key/k1","KeySpec":"RSA_2048"}]` and `{"KeyArn":...,"KeySpec":"RSA_2048"}`: the spec is in the file, but `KeyId` is required.
- `gcloud kms keys list --format="json(name)"`; a flattened Google key `{"name":".../cryptoKeys/k","algorithm":"RSA_SIGN_PKCS1_2048_SHA256"}`.
- `{"key":{"kid":"https://v.vault.azure.net/keys/n/1"}}`.
- Exports saved as `.jsonl`, or as UTF-16 without a byte-order mark, or with a trailing NUL byte. (`--kms-export` reads `.jsonl`, and the README says other names need it.)
Fix: warn as for `list-keys` when a key name is seen with no spec, and accept `KeySpec` with `Arn`/`KeyArn`.

### U4-adv-5, low: state is only known by its file name; `--include-tfstate` misses it in a saved plan
`terraform.rs:104` (`is_state_file`). Reproduced. A saved plan (`terraform plan -out`) is a zip whose state member is called `tfstate`, with no dot. The ordinary rules read it without the option, and with `--include-tfstate` an RSA_2048 key that is only in that state is not reported (coverage complete, exit 0). `terraform state pull > state.json` behaves the same.
THREAT_MODEL T33 records the renamed case as a residual risk, so this is low, but X-4 ("not read unless asked") has no such exception. No secret leaked (section 4).
Fix: treat a member or file named exactly `tfstate` or `tfstate-prev` as state; recognise `"version": 4` with `"resources"` and `"lineage"` by content.

### U4-adv-6, low: two sources of a wrong "AES-256, quantum-resistant"
`terraform.rs`, `aws_kms_key` arm of `classify`. Reproduced.
- `main_override.tf` with only `description` for a key that is RSA_2048 in `main.tf`: Terraform merges the two, AegisQ adds an AES-256-GCM finding. The RSA finding from `main.tf` is still made.
- `key_usage = "SIGN_VERIFY"` with no spec: reported AES-256-GCM; AWS has no such key.
Both have medium confidence and a note. Fix: no default in `*_override.tf`/`override.tf`, nor when the usage contradicts it.

### U4-adv-7, info
- `key_spec = "ML_DSA_65"` with `customer_master_key_spec = "RSA_2048"` reports ML-DSA only, high confidence, no note (AWS would refuse it). The "differ" note exists only for SYMMETRIC_DEFAULT.
- A `KeyId` of 12 digits is printed as an identifier. AWS never writes an account id there, so this needs a made-up file.
- Terragrunt files other than `terragrunt.hcl` (for example `root.hcl`) and `terraform show -json` output are silent; neither is claimed to be read, but the scope statement does not name them.
- `mode: "data"` entries in state are skipped without a note.

## 4. What held

- **Secrets (B).** Synthetic canaries (RSA private key, passwords, AWS key pair, account id, connection string, description, policy) in state, provider, variable, output and resource blocks and exports. State under 16 names, in a zip, a JAR and a saved plan; each with and without `--include-tfstate`. Searched JSON, CBOM, SARIF, Markdown, stdout and stderr for the canaries and 16-character pieces of the key body: none found, except the made-up `KeyId`/`KeyUsage` file of U4-adv-7. A renamed state gives a `pem.private-key` finding with the header line only.
- **Parse errors (C).** Broken `.tf`, `.tf.json`, state and exports with canaries at the error: line and column only.
- **Time and memory (D).** 20 crafted files, up to the 2 MiB cap (repeated names, 100-deep nesting, deep `dynamic`, hundreds of thousands of small objects, a 2 MB dotted name): at most 1.9 s and 93 MB.
- **Defaults (E).** Checked against the AWS provider pages for `aws_kms_key` and `aws_kms_external_key` and Google's CryptoKey reference: `SYMMETRIC_DEFAULT`, `ENCRYPT_DECRYPT` and `GOOGLE_SYMMETRIC_ENCRYPTION` only for `ENCRYPT_DECRYPT` are right.
- **Encodings and forms.** UTF-16 with a mark, UTF-8 mark, CRLF, Latin-1 bytes, concatenated and pretty output, list forms of `.tf.json`, escaped names: read. A comma or a second mark between outputs, or log text before them: a warning and an incomplete scan.

## 5. Not checked

Container images (only zip and JAR); the `azurerm`, `tls` and `awscc` provider pages (their defaults were judged from memory); the test code after its first cases; the fuzz targets; real cloud accounts; the HCL parser.
