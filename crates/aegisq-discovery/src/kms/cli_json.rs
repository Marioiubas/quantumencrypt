//! KMS keys in cloud CLI JSON exports (workstream 07-05), recognised by
//! shape: `aws kms describe-key`, `gcloud kms keys list --format=json` and
//! `az keyvault key list`/`show`. Only allow-listed fields (KeySpec,
//! KeyUsage, Origin, KeyState, algorithm, protectionLevel, kty, crv,
//! key_size, key_ops) are deserialised, into typed structures, so unknown
//! fields such as `Plaintext` or a JWK's private members are never retained.
//!
//! Stub: handles nothing yet.

use crate::binary::{Scanned, Session};

/// Scan a JSON file. `None`: not a recognised export.
pub(crate) fn scan(_file_name: &str, _rel_path: &str, _text: &str, _session: &mut Session) -> Option<Scanned> {
    None
}
