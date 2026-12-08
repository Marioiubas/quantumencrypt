//! KMS keys declared in Terraform `.tf` files (workstream 07-04), parsed with
//! hcl-rs through an attribute allow-list per resource type (`aws_kms_key`,
//! `google_kms_crypto_key`, `azurerm_key_vault_key`, `tls_private_key`);
//! every other attribute value is dropped before a finding is built.
//! `*.tfstate` is skipped unless `--include-tfstate` asks for it, and is then
//! read through the same allow-list.
//!
//! Stub: handles nothing yet.

use crate::binary::{Scanned, Session};

/// Scan a `.tf` file. `None`: not handled.
pub(crate) fn scan(_file_name: &str, _rel_path: &str, _text: &str, _session: &mut Session) -> Option<Scanned> {
    None
}
