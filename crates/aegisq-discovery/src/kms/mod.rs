//! KMS inventory from exported configuration: key specs and usage only, never
//! key material (THREAT_MODEL T33).
//!
//! | Module | Files | Workstream |
//! |---|---|---|
//! | [`terraform`] | Terraform and OpenTofu `.tf`, `.tofu`, `.tf.json` and `.tofu.json` files (`*.tfstate` only with `--include-tfstate`, dispatched by `crate::scan_bytes_in`) | 07-04 |
//! | [`cli_json`] | AWS, GCP and Azure CLI JSON exports: `.json` files (`.jsonl`, `.ndjson`) recognised by shape, and files named with `--kms-export` (dispatched by `crate::scan`) | 07-05 |
//!
//! [`scan`] runs on the text of every file the scan reads, after the
//! dependency manifests. A module answers `None` when the file is not one it
//! handles. Invariants every module keeps: values are read only for
//! allow-listed attributes or fields (deserialised into typed structures, so
//! anything else is never retained); key material, secrets and ciphertext
//! never reach a finding, its evidence or a warning; malformed input is a
//! warning, never a panic.
//!
//! [`terraform`] reads the key resources of AWS, Google Cloud, Azure and the
//! `tls` provider ([`terraform::ALLOWED`]); [`cli_json`] reads
//! `aws kms describe-key`, `gcloud kms keys list` and `az keyvault key show`
//! output. Provider algorithm names map into the
//! taxonomy through `aegisq_core::kms_names`.

pub mod cli_json;
pub mod terraform;

use crate::binary::{Scanned, Session};
use aegisq_core::{Algorithm, Family};

/// What a module read from a file.
#[derive(Debug, Default)]
pub struct Outcome {
    /// `None`: not a file it handles, or nothing in it was readable.
    pub scanned: Option<Scanned>,
    /// Keys in the file, or the whole of it, were not read: a coverage
    /// failure. A warning says why.
    pub unread: bool,
}

/// The note on a key spec that stands for no known algorithm. It names the
/// spec only where the finding's evidence does: the evidence has been through
/// the rules that mask secrets with everything around the value, such as the
/// attribute's name, that those rules look at (U4b-6).
fn not_in_table(spec: &str, evidence: &str) -> String {
    let shown = if evidence.contains(&format!("\"{spec}\"")) { format!("{spec} ") } else { "(value not shown) ".to_string() };
    format!("key spec {shown}is not in AegisQ's KMS name table, so it is not classified")
}

/// The family of a key whose type is known and whose size or curve is not one
/// a provider has: the key is still an RSA or an EC key (V7-8). `what` names
/// the attribute.
fn family_alone(family: Option<Algorithm>, what: &str, partial: &mut bool, notes: &mut Vec<String>) -> Option<Algorithm> {
    if family.is_some() {
        *partial = true;
        notes.push(format!("{what} is not one that AegisQ knows for this type of key, so the size is taken as unknown"));
    }
    family
}

/// Whether the versions of a Google key with this in its version template can
/// be weaker than the template says.
fn post_quantum(family: Family) -> bool {
    matches!(family, Family::MlDsa | Family::SlhDsa | Family::MlKem | Family::HybridKem)
}

/// Hand a text file to the KMS module for its type. `ext` is the lowercase
/// extension.
pub fn scan(file_name: &str, ext: Option<&str>, rel_path: &str, text: &str, session: &mut Session) -> Outcome {
    if terraform::is_source(file_name) {
        return terraform::scan(file_name, rel_path, text, session);
    }
    if let Some(why) = terraform::unread_input(file_name) {
        session.warn(rel_path, why);
        return Outcome { scanned: None, unread: true };
    }
    if terraform::is_state_text(text) {
        if session.include_tfstate {
            return terraform::scan_state(rel_path, text, session);
        }
        session.warn(
            rel_path,
            "Terraform state under another name: its key specs are not read (--include-tfstate reads them through an allow-list)",
        );
        return Outcome { scanned: None, unread: true };
    }
    if let Some(why) = terraform::unread_text(ext, text) {
        session.warn(rel_path, why);
        return Outcome { scanned: None, unread: true };
    }
    match ext {
        // JSON Lines: several outputs in a row, as a shell loop writes them.
        Some("json" | "jsonl" | "ndjson") => cli_json::scan(file_name, rel_path, text, session),
        _ => Outcome::default(),
    }
}

#[cfg(test)]
mod expression_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::Limits;

    #[test]
    fn terraform_and_json_files_are_dispatched_by_extension() {
        let mut session = Session::new(time::OffsetDateTime::UNIX_EPOCH, false, Limits::default());
        let tf = "resource \"aws_kms_key\" \"k\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n";
        let aws = r#"{"KeyMetadata": {"KeyId": "k", "KeySpec": "RSA_2048", "KeyUsage": "ENCRYPT_DECRYPT"}}"#;
        let found = scan("main.tf", Some("tf"), "main.tf", tf, &mut session).scanned.expect("a .tf file is handled");
        assert_eq!(found.kind, "terraform");
        assert_eq!(found.findings.len(), 1);
        assert_eq!(found.findings[0].algorithm.as_ref().unwrap().name, "RSA-2048");
        let found = scan("key.json", Some("json"), "key.json", aws, &mut session).scanned.expect("an export is handled");
        assert_eq!(found.kind, "kms-cli");
        assert_eq!(found.findings[0].detector, "kms-cli.aws");
        assert_eq!(found.findings[0].algorithm.as_ref().unwrap().name, "RSA-2048");
        // An export under another extension is read only with --kms-export.
        assert!(scan("key.txt", Some("txt"), "key.txt", aws, &mut session).scanned.is_none());
        assert!(scan("main.py", Some("py"), "main.py", tf, &mut session).scanned.is_none());
        // State is never read here: crate::scan_bytes_in decides on it.
        assert!(scan("terraform.tfstate", Some("tfstate"), "terraform.tfstate", "{}", &mut session).scanned.is_none());
        assert!(session.warnings.is_empty());
    }
}
