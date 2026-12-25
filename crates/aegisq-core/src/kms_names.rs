//! Cloud KMS key-spec names mapped into the algorithm taxonomy: AWS KMS
//! (`RSA_2048`, `ECC_NIST_P256`, `ML_DSA_65`), Google Cloud KMS
//! (`EC_SIGN_P256_SHA256`, `RSA_DECRYPT_OAEP_3072_SHA256`), Azure Key Vault
//! (`kty`/`crv`/`key_size`) and Terraform's `tls_private_key`, plus each
//! provider's key-usage names mapped to a [`Usage`].
//!
//! Used by workstreams 07-04 (Terraform) and 07-05 (CLI JSON exports). Every
//! mapping only names an algorithm that `crate::algorithm` already
//! classifies; nothing here decides a status. The mappings are rendered into
//! the classification snapshot (`tests/snapshots/classification.txt`,
//! section `kms_names`), so a new name that maps to `hybrid-pq` or
//! `quantum-resistant` changes the reviewed file and is flagged
//! REVIEW-NEEDED (docs/REVIEW_GATES.md).
//!
//! Names are matched exactly (ASCII case-insensitively), never by substring:
//! an unknown or new provider name maps to `None`, which a scanner reports as
//! an unclassified key spec rather than guessing.

use crate::algorithm::{self as alg, Algorithm, Family};
use crate::finding::Usage;

/// Whose naming scheme a key-spec name follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KmsProvider {
    /// AWS KMS `KeySpec` / `CustomerMasterKeySpec`.
    Aws,
    /// Google Cloud KMS `CryptoKeyVersionAlgorithm`.
    Gcp,
    /// Azure Key Vault key types (`kty`); see [`azure_key`] for sizes and curves.
    Azure,
    /// Terraform's `tls_private_key` resource (`algorithm`); see [`tls_private_key`].
    TerraformTls,
}

impl KmsProvider {
    pub fn label(self) -> &'static str {
        match self {
            KmsProvider::Aws => "aws",
            KmsProvider::Gcp => "gcp",
            KmsProvider::Azure => "azure",
            KmsProvider::TerraformTls => "terraform-tls",
        }
    }
}

/// The algorithm a provider's key-spec name stands for, or `None` when the
/// name is not known. Azure key types and `tls_private_key` algorithms name
/// a family only; [`azure_key`] and [`tls_private_key`] add the size or curve.
pub fn identify(provider: KmsProvider, name: &str) -> Option<Algorithm> {
    let name = name.to_ascii_uppercase();
    match provider {
        KmsProvider::Aws => aws(&name),
        KmsProvider::Gcp => gcp(&name),
        KmsProvider::Azure => azure_key(&name, None, None),
        KmsProvider::TerraformTls => tls_private_key(&name, None, None),
    }
}

/// AWS KMS key specs (CreateKey `KeySpec`; the deprecated
/// `CustomerMasterKeySpec` uses the same names).
fn aws(name: &str) -> Option<Algorithm> {
    Some(match name {
        // A 256-bit AES-GCM key, except in the China Regions: see `note`.
        "SYMMETRIC_DEFAULT" => alg::aes(Some(256), Some("gcm")),
        "RSA_2048" => alg::rsa(Some(2048)),
        "RSA_3072" => alg::rsa(Some(3072)),
        "RSA_4096" => alg::rsa(Some(4096)),
        "ECC_NIST_P256" => alg::ecdsa(Some("P-256")),
        "ECC_NIST_P384" => alg::ecdsa(Some("P-384")),
        "ECC_NIST_P521" => alg::ecdsa(Some("P-521")),
        "ECC_SECG_P256K1" => alg::ecdsa(Some("secp256k1")),
        "ECC_NIST_EDWARDS25519" => alg::ed25519(),
        "HMAC_224" => alg::hmac(&alg::sha2(224)),
        "HMAC_256" => alg::hmac(&alg::sha2(256)),
        "HMAC_384" => alg::hmac(&alg::sha2(384)),
        "HMAC_512" => alg::hmac(&alg::sha2(512)),
        "ML_DSA_44" => alg::ml_dsa(44),
        "ML_DSA_65" => alg::ml_dsa(65),
        "ML_DSA_87" => alg::ml_dsa(87),
        "ML_KEM_512" => alg::ml_kem(512),
        "ML_KEM_768" => alg::ml_kem(768),
        "ML_KEM_1024" => alg::ml_kem(1024),
        // SM2 (China regions) is not in the taxonomy.
        _ => return None,
    })
}

/// What a reader has to know about a key-spec name that stands for another
/// algorithm in some places.
///
/// AWS KMS API Reference, CreateKey, `KeySpec`: SYMMETRIC_DEFAULT is a 256-bit
/// AES-GCM key "except in China Regions, where it creates a 128-bit symmetric
/// key that uses SM4 encryption". A file does not always name its Region.
pub fn note(provider: KmsProvider, name: &str) -> Option<&'static str> {
    (provider == KmsProvider::Aws && name.eq_ignore_ascii_case("SYMMETRIC_DEFAULT"))
        .then_some("SYMMETRIC_DEFAULT is AES-256-GCM, but a 128-bit SM4 key in the AWS China Regions")
}

/// Google Cloud KMS `CryptoKeyVersionAlgorithm` names.
fn gcp(name: &str) -> Option<Algorithm> {
    Some(match name {
        // A 256-bit AES-GCM key.
        "GOOGLE_SYMMETRIC_ENCRYPTION" => alg::aes(Some(256), Some("gcm")),
        "AES_128_GCM" => alg::aes(Some(128), Some("gcm")),
        "AES_256_GCM" => alg::aes(Some(256), Some("gcm")),
        "AES_128_CBC" => alg::aes(Some(128), Some("cbc")),
        "AES_256_CBC" => alg::aes(Some(256), Some("cbc")),
        "AES_128_CTR" => alg::aes(Some(128), Some("ctr")),
        "AES_256_CTR" => alg::aes(Some(256), Some("ctr")),
        // AES key wrap with padding (RFC 5649).
        "AES_256_KWP" => alg::aes(Some(256), Some("kw")),
        "EC_SIGN_P256_SHA256" => alg::ecdsa(Some("P-256")),
        "EC_SIGN_P384_SHA384" => alg::ecdsa(Some("P-384")),
        "EC_SIGN_SECP256K1_SHA256" => alg::ecdsa(Some("secp256k1")),
        "EC_SIGN_ED25519" => alg::ed25519(),
        "KEM_ECDH_P256" => alg::ecdh(Some("P-256")),
        "KEM_ECDH_P384" => alg::ecdh(Some("P-384")),
        "HMAC_SHA1" => alg::hmac(&alg::sha1()),
        "HMAC_SHA224" => alg::hmac(&alg::sha2(224)),
        "HMAC_SHA256" => alg::hmac(&alg::sha2(256)),
        "HMAC_SHA384" => alg::hmac(&alg::sha2(384)),
        "HMAC_SHA512" => alg::hmac(&alg::sha2(512)),
        "ML_KEM_768" => alg::ml_kem(768),
        "ML_KEM_1024" => alg::ml_kem(1024),
        "PQ_SIGN_ML_DSA_44" | "PQ_SIGN_ML_DSA_44_EXTERNAL_MU" => alg::ml_dsa(44),
        "PQ_SIGN_ML_DSA_65" | "PQ_SIGN_ML_DSA_65_EXTERNAL_MU" => alg::ml_dsa(65),
        "PQ_SIGN_ML_DSA_87" | "PQ_SIGN_ML_DSA_87_EXTERNAL_MU" => alg::ml_dsa(87),
        "PQ_SIGN_SLH_DSA_SHA2_128S" => alg::slh_dsa(Some("SHA2-128s")),
        "PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256" => alg::hash_slh_dsa(Some("SHA2-128s")),
        "RSA_SIGN_PSS_2048_SHA256"
        | "RSA_SIGN_PKCS1_2048_SHA256"
        | "RSA_SIGN_RAW_PKCS1_2048"
        | "RSA_DECRYPT_OAEP_2048_SHA256"
        | "RSA_DECRYPT_OAEP_2048_SHA1" => alg::rsa(Some(2048)),
        "RSA_SIGN_PSS_3072_SHA256"
        | "RSA_SIGN_PKCS1_3072_SHA256"
        | "RSA_SIGN_RAW_PKCS1_3072"
        | "RSA_DECRYPT_OAEP_3072_SHA256"
        | "RSA_DECRYPT_OAEP_3072_SHA1" => alg::rsa(Some(3072)),
        "RSA_SIGN_PSS_4096_SHA256"
        | "RSA_SIGN_PSS_4096_SHA512"
        | "RSA_SIGN_PKCS1_4096_SHA256"
        | "RSA_SIGN_PKCS1_4096_SHA512"
        | "RSA_SIGN_RAW_PKCS1_4096"
        | "RSA_DECRYPT_OAEP_4096_SHA256"
        | "RSA_DECRYPT_OAEP_4096_SHA512"
        | "RSA_DECRYPT_OAEP_4096_SHA1" => alg::rsa(Some(4096)),
        // KEM_XWING (a hybrid KEM) and EXTERNAL_SYMMETRIC_ENCRYPTION (a key
        // held outside Google) are not classified here.
        _ => return None,
    })
}

/// An Azure Key Vault key from its type (`kty`: `RSA`, `RSA-HSM`, `EC`,
/// `EC-HSM`, `oct`, `oct-HSM`), size in bits (`key_size`, RSA and oct) and
/// curve (`crv`: `P-256`, `P-256K`, `P-384`, `P-521`). `None` for an unknown
/// type, curve or size.
pub fn azure_key(kty: &str, key_size: Option<u32>, curve: Option<&str>) -> Option<Algorithm> {
    match kty.to_ascii_uppercase().as_str() {
        "RSA" | "RSA-HSM" => match key_size {
            None => Some(alg::rsa(None)),
            Some(b @ (1024 | 2048 | 3072 | 4096)) => Some(alg::rsa(Some(b))),
            Some(_) => None,
        },
        "EC" | "EC-HSM" => match curve.map(str::to_ascii_uppercase).as_deref() {
            None => Some(alg::ecdsa(None)),
            Some("P-256") => Some(alg::ecdsa(Some("P-256"))),
            Some("P-256K") | Some("SECP256K1") => Some(alg::ecdsa(Some("secp256k1"))),
            Some("P-384") => Some(alg::ecdsa(Some("P-384"))),
            Some("P-521") => Some(alg::ecdsa(Some("P-521"))),
            Some(_) => None,
        },
        "OCT" | "OCT-HSM" => match key_size {
            None => Some(alg::aes(None, None)),
            Some(b @ (128 | 192 | 256)) => Some(alg::aes(Some(b as u16), None)),
            Some(_) => None,
        },
        _ => None,
    }
}

/// Terraform's `tls_private_key`: `algorithm` (`RSA`, `ECDSA`, `ED25519`),
/// `rsa_bits` and `ecdsa_curve` (`P224`, `P256`, `P384`, `P521`). A missing
/// size or curve gives the family only; the caller applies the provider's
/// defaults (2048 bits, P224) when it knows the attribute is unset.
pub fn tls_private_key(algorithm: &str, rsa_bits: Option<u32>, ecdsa_curve: Option<&str>) -> Option<Algorithm> {
    match algorithm.to_ascii_uppercase().as_str() {
        "RSA" => match rsa_bits {
            None => Some(alg::rsa(None)),
            Some(b) if (512..=16384).contains(&b) => Some(alg::rsa(Some(b))),
            Some(_) => None,
        },
        "ECDSA" => match ecdsa_curve.map(str::to_ascii_uppercase).as_deref() {
            None => Some(alg::ecdsa(None)),
            Some(c @ ("P224" | "P256" | "P384" | "P521")) => Some(alg::ecdsa(Some(c))),
            Some(_) => None,
        },
        "ED25519" => Some(alg::ed25519()),
        _ => None,
    }
}

/// A key used for key agreement or encapsulation rather than signing: an EC
/// key spec (named the same for both uses by AWS, and by Azure) becomes ECDH
/// on its curve. Any other algorithm is returned unchanged.
pub fn for_usage(algorithm: Algorithm, usage: Usage) -> Algorithm {
    if usage == Usage::KeyEstablishment && algorithm.family == Family::Ecdsa {
        return alg::ecdh(algorithm.curve.as_deref());
    }
    algorithm
}

/// The [`Usage`] a provider's key-usage name stands for:
///
/// * AWS `KeyUsage`: `ENCRYPT_DECRYPT`, `SIGN_VERIFY`, `GENERATE_VERIFY_MAC`,
///   `KEY_AGREEMENT`, `ENCAPSULATE_DECAPSULATE`;
/// * Google Cloud `CryptoKeyPurpose`: `ENCRYPT_DECRYPT`,
///   `RAW_ENCRYPT_DECRYPT`, `ASYMMETRIC_DECRYPT`, `ASYMMETRIC_SIGN`, `MAC`,
///   `KEY_ENCAPSULATION`;
/// * Azure key operations (`key_opts`/`key_ops`): `wrapKey`, `unwrapKey`,
///   `encrypt`, `decrypt`, `sign`, `verify`. Use [`azure_usage`] for a list.
///
/// `None` for an unknown name.
pub fn usage(provider: KmsProvider, name: &str) -> Option<Usage> {
    let name = name.to_ascii_uppercase();
    match provider {
        KmsProvider::Aws => match name.as_str() {
            "ENCRYPT_DECRYPT" => Some(Usage::DataEncryption),
            "SIGN_VERIFY" => Some(Usage::Authentication),
            "GENERATE_VERIFY_MAC" => Some(Usage::Integrity),
            "KEY_AGREEMENT" | "ENCAPSULATE_DECAPSULATE" => Some(Usage::KeyEstablishment),
            _ => None,
        },
        KmsProvider::Gcp => match name.as_str() {
            "ENCRYPT_DECRYPT" | "RAW_ENCRYPT_DECRYPT" | "ASYMMETRIC_DECRYPT" => Some(Usage::DataEncryption),
            "ASYMMETRIC_SIGN" => Some(Usage::Authentication),
            "MAC" => Some(Usage::Integrity),
            "KEY_ENCAPSULATION" => Some(Usage::KeyEstablishment),
            _ => None,
        },
        KmsProvider::Azure => match name.as_str() {
            "WRAPKEY" | "UNWRAPKEY" => Some(Usage::KeyEstablishment),
            "ENCRYPT" | "DECRYPT" => Some(Usage::DataEncryption),
            "SIGN" | "VERIFY" => Some(Usage::Authentication),
            _ => None,
        },
        KmsProvider::TerraformTls => None,
    }
}

/// The usage of an Azure key from its permitted operations. A key allowed
/// several uses takes the one most exposed to a quantum attacker: key
/// wrapping, then encryption (both harvest-now-decrypt-later), then signing.
/// `None` when no operation is known.
pub fn azure_usage<'a>(ops: impl IntoIterator<Item = &'a str>) -> Option<Usage> {
    let found: Vec<Usage> = ops.into_iter().filter_map(|o| usage(KmsProvider::Azure, o)).collect();
    [Usage::KeyEstablishment, Usage::DataEncryption, Usage::Authentication].into_iter().find(|u| found.contains(u))
}

/// Every name this module maps, per provider, for the classification
/// snapshot and tests: AWS and Google Cloud key specs, Azure `kty` with a
/// size or curve (as `kty/size` or `kty/curve`), and `tls_private_key`
/// algorithms with a size or curve.
pub fn known_names() -> Vec<(KmsProvider, &'static str)> {
    let mut v: Vec<(KmsProvider, &'static str)> = [
        "SYMMETRIC_DEFAULT",
        "RSA_2048",
        "RSA_3072",
        "RSA_4096",
        "ECC_NIST_P256",
        "ECC_NIST_P384",
        "ECC_NIST_P521",
        "ECC_SECG_P256K1",
        "ECC_NIST_EDWARDS25519",
        "HMAC_224",
        "HMAC_256",
        "HMAC_384",
        "HMAC_512",
        "ML_DSA_44",
        "ML_DSA_65",
        "ML_DSA_87",
        "ML_KEM_512",
        "ML_KEM_768",
        "ML_KEM_1024",
        "SM2",
    ]
    .into_iter()
    .map(|n| (KmsProvider::Aws, n))
    .collect();
    v.extend(
        [
            "GOOGLE_SYMMETRIC_ENCRYPTION",
            "AES_128_GCM",
            "AES_256_GCM",
            "AES_128_CBC",
            "AES_256_CBC",
            "AES_128_CTR",
            "AES_256_CTR",
            "AES_256_KWP",
            "RSA_SIGN_PSS_2048_SHA256",
            "RSA_SIGN_PSS_3072_SHA256",
            "RSA_SIGN_PSS_4096_SHA256",
            "RSA_SIGN_PSS_4096_SHA512",
            "RSA_SIGN_PKCS1_2048_SHA256",
            "RSA_SIGN_PKCS1_3072_SHA256",
            "RSA_SIGN_PKCS1_4096_SHA256",
            "RSA_SIGN_PKCS1_4096_SHA512",
            "RSA_SIGN_RAW_PKCS1_2048",
            "RSA_SIGN_RAW_PKCS1_3072",
            "RSA_SIGN_RAW_PKCS1_4096",
            "RSA_DECRYPT_OAEP_2048_SHA256",
            "RSA_DECRYPT_OAEP_3072_SHA256",
            "RSA_DECRYPT_OAEP_4096_SHA256",
            "RSA_DECRYPT_OAEP_4096_SHA512",
            "RSA_DECRYPT_OAEP_2048_SHA1",
            "RSA_DECRYPT_OAEP_3072_SHA1",
            "RSA_DECRYPT_OAEP_4096_SHA1",
            "EC_SIGN_P256_SHA256",
            "EC_SIGN_P384_SHA384",
            "EC_SIGN_SECP256K1_SHA256",
            "EC_SIGN_ED25519",
            "KEM_ECDH_P256",
            "KEM_ECDH_P384",
            "HMAC_SHA1",
            "HMAC_SHA224",
            "HMAC_SHA256",
            "HMAC_SHA384",
            "HMAC_SHA512",
            "ML_KEM_768",
            "ML_KEM_1024",
            "KEM_XWING",
            "PQ_SIGN_ML_DSA_44",
            "PQ_SIGN_ML_DSA_65",
            "PQ_SIGN_ML_DSA_87",
            "PQ_SIGN_ML_DSA_44_EXTERNAL_MU",
            "PQ_SIGN_ML_DSA_65_EXTERNAL_MU",
            "PQ_SIGN_ML_DSA_87_EXTERNAL_MU",
            "PQ_SIGN_SLH_DSA_SHA2_128S",
            "PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256",
            "EXTERNAL_SYMMETRIC_ENCRYPTION",
        ]
        .into_iter()
        .map(|n| (KmsProvider::Gcp, n)),
    );
    v.extend(
        [
            "RSA",
            "RSA/2048",
            "RSA/3072",
            "RSA/4096",
            "RSA-HSM/2048",
            "EC",
            "EC/P-256",
            "EC/P-256K",
            "EC/P-384",
            "EC-HSM/P-521",
            "oct/256",
            "oct-HSM/128",
        ]
        .into_iter()
        .map(|n| (KmsProvider::Azure, n)),
    );
    v.extend(
        ["RSA", "RSA/2048", "RSA/4096", "ECDSA", "ECDSA/P224", "ECDSA/P256", "ECDSA/P384", "ECDSA/P521", "ED25519"]
            .into_iter()
            .map(|n| (KmsProvider::TerraformTls, n)),
    );
    v
}

/// [`identify`], [`azure_key`] or [`tls_private_key`] for a name as
/// [`known_names`] spells it (`kty/size`, `kty/curve`, `algorithm/size`,
/// `algorithm/curve`).
pub fn identify_spelled(provider: KmsProvider, spelled: &str) -> Option<Algorithm> {
    let (head, tail) = match spelled.split_once('/') {
        Some((h, t)) => (h, Some(t)),
        None => (spelled, None),
    };
    let size = tail.and_then(|t| t.parse::<u32>().ok());
    let curve = tail.filter(|_| size.is_none());
    match provider {
        KmsProvider::Azure => azure_key(head, size, curve),
        KmsProvider::TerraformTls => tls_private_key(head, size, curve),
        _ => identify(provider, spelled),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algorithm::QuantumStatus;

    fn name(p: KmsProvider, n: &str) -> Option<String> {
        identify(p, n).map(|a| a.name)
    }

    #[test]
    fn aws_key_specs_map_into_the_taxonomy() {
        assert_eq!(name(KmsProvider::Aws, "RSA_2048").as_deref(), Some("RSA-2048"));
        assert_eq!(name(KmsProvider::Aws, "ECC_NIST_P256").as_deref(), Some("ECDSA-P256"));
        assert_eq!(name(KmsProvider::Aws, "ECC_SECG_P256K1").as_deref(), Some("ECDSA-secp256k1"));
        assert_eq!(name(KmsProvider::Aws, "SYMMETRIC_DEFAULT").as_deref(), Some("AES-256-GCM"));
        assert_eq!(name(KmsProvider::Aws, "HMAC_256").as_deref(), Some("HMAC-SHA-256"));
        assert_eq!(name(KmsProvider::Aws, "ML_DSA_65").as_deref(), Some("ML-DSA-65"));
        assert_eq!(name(KmsProvider::Aws, "ml_kem_768").as_deref(), Some("ML-KEM-768"), "case-insensitive");
        assert_eq!(identify(KmsProvider::Aws, "ML_DSA_65").unwrap().status, QuantumStatus::QuantumResistant);
        assert_eq!(identify(KmsProvider::Aws, "RSA_2048").unwrap().status, QuantumStatus::QuantumVulnerable);
    }

    #[test]
    fn gcp_algorithms_map_into_the_taxonomy() {
        assert_eq!(name(KmsProvider::Gcp, "EC_SIGN_P256_SHA256").as_deref(), Some("ECDSA-P256"));
        assert_eq!(name(KmsProvider::Gcp, "RSA_DECRYPT_OAEP_3072_SHA256").as_deref(), Some("RSA-3072"));
        assert_eq!(name(KmsProvider::Gcp, "RSA_SIGN_RAW_PKCS1_4096").as_deref(), Some("RSA-4096"));
        assert_eq!(name(KmsProvider::Gcp, "GOOGLE_SYMMETRIC_ENCRYPTION").as_deref(), Some("AES-256-GCM"));
        assert_eq!(name(KmsProvider::Gcp, "KEM_ECDH_P384").as_deref(), Some("ECDH-P384"));
        assert_eq!(name(KmsProvider::Gcp, "PQ_SIGN_ML_DSA_87").as_deref(), Some("ML-DSA-87"));
        assert_eq!(name(KmsProvider::Gcp, "PQ_SIGN_SLH_DSA_SHA2_128S").as_deref(), Some("SLH-DSA-SHA2-128s"));
        // The pre-hash version has an OID of its own, and `identify` says so too.
        let prehash = identify(KmsProvider::Gcp, "PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256").unwrap();
        assert_eq!((prehash.name.as_str(), prehash.oid.as_deref()), ("HashSLH-DSA-SHA2-128s", Some("2.16.840.1.101.3.4.3.35")));
        assert_eq!(alg::identify("PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256").unwrap(), prehash);
    }

    #[test]
    fn azure_and_tls_keys_use_size_and_curve() {
        assert_eq!(azure_key("RSA-HSM", Some(3072), None).unwrap().name, "RSA-3072");
        assert_eq!(azure_key("EC", None, Some("P-256K")).unwrap().name, "ECDSA-secp256k1", "P-256K is not P-256");
        assert_eq!(azure_key("EC-HSM", None, Some("p-384")).unwrap().name, "ECDSA-P384");
        assert_eq!(azure_key("oct-HSM", Some(256), None).unwrap().name, "AES-256");
        assert_eq!(tls_private_key("RSA", Some(4096), None).unwrap().name, "RSA-4096");
        assert_eq!(tls_private_key("ECDSA", None, Some("P224")).unwrap().name, "ECDSA-P224");
        assert_eq!(tls_private_key("ED25519", None, None).unwrap().name, "Ed25519");
        assert_eq!(identify(KmsProvider::Azure, "RSA").unwrap().name, "RSA");
        assert_eq!(identify_spelled(KmsProvider::Azure, "EC/P-521").unwrap().name, "ECDSA-P521");
        assert_eq!(identify_spelled(KmsProvider::TerraformTls, "RSA/2048").unwrap().name, "RSA-2048");
    }

    #[test]
    fn the_aws_default_says_that_china_regions_use_sm4() {
        assert!(note(KmsProvider::Aws, "symmetric_default").unwrap().contains("SM4"));
        assert_eq!(note(KmsProvider::Aws, "RSA_2048"), None);
        assert_eq!(note(KmsProvider::Gcp, "SYMMETRIC_DEFAULT"), None);
    }

    #[test]
    fn unknown_names_sizes_and_curves_map_to_none() {
        for (p, n) in [
            (KmsProvider::Aws, "SM2"),
            (KmsProvider::Aws, "RSA_1024"),
            (KmsProvider::Aws, "rsa_2048 "),
            (KmsProvider::Aws, "XRSA_2048"),
            (KmsProvider::Gcp, "KEM_XWING"),
            (KmsProvider::Gcp, "RSA_SIGN_PSS_1024_SHA256"),
            // U4-F11: Google's RSA names are a list, not a prefix.
            (KmsProvider::Gcp, "RSA_SIGN_PSS_2048_SHA1"),
            (KmsProvider::Gcp, "RSA_SIGN_BANANA_2048"),
            (KmsProvider::Gcp, "RSA_DECRYPT_2048"),
            (KmsProvider::Gcp, "EXTERNAL_SYMMETRIC_ENCRYPTION"),
            (KmsProvider::Azure, "banana"),
            (KmsProvider::TerraformTls, "DSA"),
            (KmsProvider::Aws, ""),
        ] {
            assert!(identify(p, n).is_none(), "{p:?} {n:?}");
        }
        assert!(azure_key("EC", None, Some("P-224")).is_none());
        assert!(azure_key("RSA", Some(1234), None).is_none());
        assert!(azure_key("oct", Some(512), None).is_none());
        assert!(tls_private_key("ECDSA", None, Some("P-256")).is_none(), "Terraform spells it P256");
        assert!(tls_private_key("RSA", Some(u32::MAX), None).is_none());
    }

    #[test]
    fn ec_keys_used_for_key_agreement_are_ecdh() {
        let p256 = identify(KmsProvider::Aws, "ECC_NIST_P256").unwrap();
        assert_eq!(for_usage(p256.clone(), Usage::KeyEstablishment).name, "ECDH-P256");
        assert_eq!(for_usage(p256, Usage::Authentication).name, "ECDSA-P256");
        let rsa = identify(KmsProvider::Aws, "RSA_2048").unwrap();
        assert_eq!(for_usage(rsa, Usage::KeyEstablishment).name, "RSA-2048");
    }

    #[test]
    fn usages_map_per_provider() {
        assert_eq!(usage(KmsProvider::Aws, "SIGN_VERIFY"), Some(Usage::Authentication));
        assert_eq!(usage(KmsProvider::Aws, "KEY_AGREEMENT"), Some(Usage::KeyEstablishment));
        assert_eq!(usage(KmsProvider::Aws, "GENERATE_VERIFY_MAC"), Some(Usage::Integrity));
        assert_eq!(usage(KmsProvider::Gcp, "ASYMMETRIC_SIGN"), Some(Usage::Authentication));
        assert_eq!(usage(KmsProvider::Gcp, "ENCRYPT_DECRYPT"), Some(Usage::DataEncryption));
        assert_eq!(usage(KmsProvider::Gcp, "SIGN_VERIFY"), None);
        assert_eq!(azure_usage(["sign", "verify"]), Some(Usage::Authentication));
        assert_eq!(azure_usage(["decrypt", "encrypt", "sign", "unwrapKey", "verify", "wrapKey"]), Some(Usage::KeyEstablishment));
        assert_eq!(azure_usage(["encrypt", "sign"]), Some(Usage::DataEncryption));
        assert_eq!(azure_usage(["import"]), None);
    }

    #[test]
    fn every_known_name_except_the_listed_gaps_is_mapped() {
        let unmapped: Vec<&str> = known_names().into_iter().filter(|(p, n)| identify_spelled(*p, n).is_none()).map(|(_, n)| n).collect();
        assert_eq!(unmapped, ["SM2", "KEM_XWING", "EXTERNAL_SYMMETRIC_ENCRYPTION"]);
    }
}
