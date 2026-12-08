//! KMS inventory from exported configuration: key specs and usage only, never
//! key material (THREAT_MODEL T33).
//!
//! | Module | Files | Workstream |
//! |---|---|---|
//! | [`terraform`] | Terraform `.tf` files (`*.tfstate` only with `--include-tfstate`) | 07-04 |
//! | [`cli_json`] | AWS, GCP and Azure CLI JSON exports, recognised by shape | 07-05 |
//!
//! [`scan`] runs on the text of every file the scan reads, after the
//! dependency manifests. A module answers `None` when the file is not one it
//! handles. Invariants every module keeps: values are read only for
//! allow-listed attributes or fields (deserialised into typed structures, so
//! anything else is never retained); key material, secrets and ciphertext
//! never reach a finding, its evidence or a warning; malformed input is a
//! warning, never a panic.
//!
//! Both modules are stubs in v0.7.0-dev's scaffold and return nothing, so
//! scan output is unchanged. Provider algorithm names map into the taxonomy
//! through `aegisq_core::kms_names`.

pub mod cli_json;
pub mod terraform;

use crate::binary::{Scanned, Session};

/// Hand a text file to the KMS module for its type. `ext` is the lowercase
/// extension. `None`: no module handles it.
pub fn scan(file_name: &str, ext: Option<&str>, rel_path: &str, text: &str, session: &mut Session) -> Option<Scanned> {
    match ext {
        Some("tf") => terraform::scan(file_name, rel_path, text, session),
        Some("json") => cli_json::scan(file_name, rel_path, text, session),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::Limits;

    #[test]
    fn stub_modules_handle_nothing_yet() {
        let mut session = Session::new(time::OffsetDateTime::UNIX_EPOCH, false, Limits::default());
        let tf = "resource \"aws_kms_key\" \"k\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n";
        let aws = r#"{"KeyMetadata": {"KeyId": "k", "KeySpec": "RSA_2048", "KeyUsage": "ENCRYPT_DECRYPT"}}"#;
        assert!(scan("main.tf", Some("tf"), "main.tf", tf, &mut session).is_none());
        assert!(scan("key.json", Some("json"), "key.json", aws, &mut session).is_none());
        assert!(scan("main.py", Some("py"), "main.py", tf, &mut session).is_none());
        assert!(session.warnings.is_empty());
    }
}
