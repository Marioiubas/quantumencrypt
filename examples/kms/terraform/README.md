# Terraform KMS fixture

Terraform files of a simulated bank for the KMS inventory (workstream 07-04, THREAT_MODEL T33). Nothing here is applied anywhere.

```sh
aegisq scan examples/kms/terraform                      # .tf files; the state file is skipped with a warning
aegisq scan examples/kms/terraform --include-tfstate    # also key specs from terraform.tfstate
```

| File | What it exercises |
|---|---|
| `aws.tf` | `aws_kms_key`: the default key spec (`SYMMETRIC_DEFAULT`), `RSA_3072` for signing, `ECC_NIST_P256` for key agreement (reported as ECDH), `ML_DSA_65`, and a spec set by a variable. Negative cases: an S3 bucket, a `data` block and a commented-out key |
| `gcp.tf` | `google_kms_crypto_key`: the default symmetric key, `EC_SIGN_P256_SHA256` and `RSA_DECRYPT_OAEP_2048_SHA256` in `version_template`; the key ring is not a key |
| `azure.tf` | `azurerm_key_vault_key`: `RSA-HSM` 2048 for key wrapping and `EC` P-384 for signing |
| `tls.tf` | `tls_private_key`: RSA 4096 and Ed25519 |
| `terraform.tfstate` | State holding a `tls_private_key`'s private key in three encodings, a KMS key, a database password and a sensitive output |

Only allow-listed attributes are read: key spec, usage and rotation for AWS; purpose, rotation period and `version_template.algorithm` for Google Cloud (it holds for new versions of the key only, so at medium confidence), and in state the `algorithm` of a key version; key type, size, curve and operations for Azure; and `algorithm`, `rsa_bits` and `ecdsa_curve` for `tls_private_key`. Every other value is dropped before a finding is built.

**No real secrets or key material.** Every secret is an `AEGISQ-FAKE-...` marker, and every private key body in the state file is the base64 of an `AEGISQ-FAKE-...-NOT-A-KEY` marker. `crates/aegisq-cli/tests/kms_terraform.rs` checks the findings, and that no marker, key body or its base64 reaches any output format, with and without `--include-tfstate`.
