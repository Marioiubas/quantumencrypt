# Cloud KMS CLI export fixture

Cloud CLI exports of a simulated bank's KMS keys for the KMS inventory (workstream 07-05, THREAT_MODEL T33). Nothing here was taken from a real account.

```sh
aegisq scan examples/kms/cli                                      # .json exports, recognised by shape
aegisq scan examples/kms/cli --kms-export examples/kms/cli/azure-keys.txt
aegisq scan --kms-export examples/kms/cli/azure-keys.txt          # only the named export
```

| File | Command it imitates | What it exercises |
|---|---|---|
| `aws-describe-key.json` | `aws kms describe-key` | An `RSA_3072` signing key, with fake `Plaintext` and `CiphertextBlob` fields inside and next to `KeyMetadata` |
| `aws-keys.json` | `aws kms list-keys` plus `describe-key` for each key, as a list | `SYMMETRIC_DEFAULT`, `ECC_NIST_P256` for key agreement (reported as ECDH), `ML_DSA_65`, an `HMAC_256` key pending deletion, and `SM2` (not classified) |
| `aws-list-keys.json` | `aws kms list-keys` | Key IDs without specs: a warning that names `describe-key`, no findings |
| `gcp-keys.json` | `gcloud kms keys list --format=json` | The default symmetric key (read from `primary`), `EC_SIGN_P384_SHA384` and `RSA_DECRYPT_OAEP_4096_SHA256` in an HSM, `PQ_SIGN_ML_DSA_65`, and `KEM_XWING` (not classified). All but the first are read from the version template, which holds for new versions only: medium confidence, and a warning for the post-quantum one, whose versions may still be classical |
| `azure-key-show.json` | `az keyvault key show` | An `RSA-HSM` key-wrapping key whose JWK holds fake private members (`d`, `p`, `q`, `dp`, `dq`, `qi`); the size is not in the export. It is also reported as a private key, without its values |
| `azure-key-list.json` | `az keyvault key list` | Key names without types: a warning that names `key show`, no findings |
| `azure-keys.txt` | `az keyvault key show` for two keys, saved under another name | Read only with `--kms-export`: an `EC` `P-256K` signing key and an `oct-HSM` key, with fake `d` and `k`. These two are reported as private keys also without the option; their values are not shown |
| `not-an-export.json` | none | A runbook whose strings quote export fields: no findings (negative case) |

Only allow-listed fields are read: `KeySpec` (or `CustomerMasterKeySpec`), `KeyUsage`, `Origin` and `KeyState` for AWS; `purpose`, and `algorithm` and `protectionLevel` of the primary version or the version template, for Google Cloud; `kty`, `crv`, `key_size` and `key_ops` (`keyOps`) for Azure. The key's identifier (AWS `KeyId`, the Google key ring and key, the Azure key name) is kept when it looks like an identifier; account IDs, ARNs, project and vault host names, descriptions, labels and tags are dropped.

**No real secrets or key material.** Every secret is an `AEGISQ-FAKE-...` marker or the base64 of one. `crates/aegisq-cli/tests/kms_cli.rs` checks the findings, and that no marker, its base64 or a field outside the allow-list reaches any output format.
