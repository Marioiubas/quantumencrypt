//! Cloud KMS key-spec names mapped into the algorithm taxonomy: AWS KMS
//! (`RSA_2048`, `ECC_NIST_P256`, `ML_DSA_65`), Google Cloud KMS
//! (`EC_SIGN_P256_SHA256`, `RSA_DECRYPT_OAEP_3072_SHA256`), Azure Key Vault
//! (`kty`/`crv`/`key_size`) and Terraform's `tls_private_key`.
//!
//! Filled in by workstreams 07-04 (Terraform) and 07-05 (CLI JSON exports).
//! A new mapping to `hybrid-pq` or `quantum-resistant` changes what AegisQ
//! calls safe, so it goes into the classification snapshot and is flagged
//! REVIEW-NEEDED (docs/REVIEW_GATES.md).
//!
//! Stub: no name is mapped yet.

use crate::algorithm::Algorithm;

/// Whose naming scheme a key-spec name follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KmsProvider {
    /// AWS KMS `KeySpec` / `CustomerMasterKeySpec`.
    Aws,
    /// Google Cloud KMS `CryptoKeyVersionAlgorithm`.
    Gcp,
    /// Azure Key Vault key types and curves.
    Azure,
    /// Terraform's `tls_private_key` resource (`algorithm`, `rsa_bits`, `ecdsa_curve`).
    TerraformTls,
}

/// The algorithm a provider's key-spec name stands for, or `None` when the
/// name is not known.
pub fn identify(_provider: KmsProvider, _name: &str) -> Option<Algorithm> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_maps_nothing_yet() {
        for (p, n) in [
            (KmsProvider::Aws, "RSA_2048"),
            (KmsProvider::Gcp, "EC_SIGN_P256_SHA256"),
            (KmsProvider::Azure, "EC"),
            (KmsProvider::TerraformTls, "ED25519"),
        ] {
            assert!(identify(p, n).is_none());
        }
    }
}
