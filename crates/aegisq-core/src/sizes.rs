//! Published key, ciphertext and signature sizes of the NIST post-quantum
//! parameter sets: ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA
//! (FIPS 205).
//!
//! These are constants copied from the standards, for capacity planning
//! (certificate, handshake, storage and message sizes). Nothing here
//! implements or calls cryptography; `aegisq bench sizes` cross-checks the
//! table against the output lengths of real providers.
//!
//! Sizes are in bytes. Secret keys are the encodings the standards define:
//! the expanded decapsulation key `dk` for ML-KEM (FIPS 203 §7.1), the
//! expanded `sk` (skEncode) for ML-DSA (FIPS 204 §7.2), and
//! `SK.seed || SK.prf || PK.seed || PK.root` for SLH-DSA (FIPS 205 §9.1).
//! Providers that store only a seed (32 bytes for ML-DSA, 64 for ML-KEM)
//! keep fewer bytes at rest.

use schemars::JsonSchema;
use serde::Serialize;

/// The post-quantum scheme a parameter set belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema)]
pub enum Scheme {
    /// Module-lattice key encapsulation (FIPS 203).
    #[serde(rename = "ML-KEM")]
    MlKem,
    /// Module-lattice signatures (FIPS 204).
    #[serde(rename = "ML-DSA")]
    MlDsa,
    /// Stateless hash-based signatures (FIPS 205).
    #[serde(rename = "SLH-DSA")]
    SlhDsa,
}

impl Scheme {
    /// The standard that defines the scheme, e.g. `FIPS 203`.
    pub fn standard(self) -> &'static str {
        match self {
            Scheme::MlKem => "FIPS 203",
            Scheme::MlDsa => "FIPS 204",
            Scheme::SlhDsa => "FIPS 205",
        }
    }
}

/// The published sizes of one parameter set, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ParamSizes {
    /// The parameter set's name as NIST and ACVP spell it, e.g. `ML-KEM-768`.
    pub name: &'static str,
    pub scheme: Scheme,
    /// Encapsulation key (ML-KEM) or public key (ML-DSA, SLH-DSA).
    pub public_key: usize,
    /// Decapsulation key (ML-KEM) or secret key (ML-DSA, SLH-DSA), in the
    /// encoding the standard defines (see the module documentation).
    pub secret_key: usize,
    /// ML-KEM only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ciphertext: Option<usize>,
    /// ML-KEM only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shared_secret: Option<usize>,
    /// ML-DSA and SLH-DSA only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<usize>,
}

const fn kem(name: &'static str, ek: usize, dk: usize, ct: usize) -> ParamSizes {
    ParamSizes {
        name,
        scheme: Scheme::MlKem,
        public_key: ek,
        secret_key: dk,
        ciphertext: Some(ct),
        shared_secret: Some(32),
        signature: None,
    }
}

const fn dsa(name: &'static str, pk: usize, sk: usize, sig: usize) -> ParamSizes {
    ParamSizes { name, scheme: Scheme::MlDsa, public_key: pk, secret_key: sk, ciphertext: None, shared_secret: None, signature: Some(sig) }
}

/// SLH-DSA with security parameter `n`: pk = 2n and sk = 4n (FIPS 205 §9.1).
const fn slh(name: &'static str, n: usize, sig: usize) -> ParamSizes {
    ParamSizes {
        name,
        scheme: Scheme::SlhDsa,
        public_key: 2 * n,
        secret_key: 4 * n,
        ciphertext: None,
        shared_secret: None,
        signature: Some(sig),
    }
}

/// ML-KEM, FIPS 203 Table 3 (the shared secret is 32 bytes for every
/// parameter set, §6).
pub const ML_KEM: [ParamSizes; 3] =
    [kem("ML-KEM-512", 800, 1632, 768), kem("ML-KEM-768", 1184, 2400, 1088), kem("ML-KEM-1024", 1568, 3168, 1568)];

/// ML-DSA, FIPS 204 Table 2.
pub const ML_DSA: [ParamSizes; 3] =
    [dsa("ML-DSA-44", 1312, 2560, 2420), dsa("ML-DSA-65", 1952, 4032, 3309), dsa("ML-DSA-87", 2592, 4896, 4627)];

/// SLH-DSA, FIPS 205 Table 2 (n and the signature size).
pub const SLH_DSA: [ParamSizes; 12] = [
    slh("SLH-DSA-SHA2-128s", 16, 7856),
    slh("SLH-DSA-SHA2-128f", 16, 17088),
    slh("SLH-DSA-SHA2-192s", 24, 16224),
    slh("SLH-DSA-SHA2-192f", 24, 35664),
    slh("SLH-DSA-SHA2-256s", 32, 29792),
    slh("SLH-DSA-SHA2-256f", 32, 49856),
    slh("SLH-DSA-SHAKE-128s", 16, 7856),
    slh("SLH-DSA-SHAKE-128f", 16, 17088),
    slh("SLH-DSA-SHAKE-192s", 24, 16224),
    slh("SLH-DSA-SHAKE-192f", 24, 35664),
    slh("SLH-DSA-SHAKE-256s", 32, 29792),
    slh("SLH-DSA-SHAKE-256f", 32, 49856),
];

/// Every parameter set: ML-KEM, then ML-DSA, then SLH-DSA, each in the
/// order above.
pub fn all() -> impl Iterator<Item = &'static ParamSizes> {
    ML_KEM.iter().chain(ML_DSA.iter()).chain(SLH_DSA.iter())
}

/// A parameter set by its exact name, e.g. `ML-DSA-65`.
pub fn lookup(name: &str) -> Option<&'static ParamSizes> {
    all().find(|p| p.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(name: &str) -> &'static ParamSizes {
        lookup(name).unwrap_or_else(|| panic!("{name} is missing"))
    }

    /// Spot checks against the standards' tables, including every value the
    /// 04-08 acceptance criteria name.
    #[test]
    fn published_values() {
        let k = get("ML-KEM-768");
        assert_eq!((k.public_key, k.secret_key, k.ciphertext, k.shared_secret), (1184, 2400, Some(1088), Some(32)));
        assert_eq!(get("ML-KEM-512").ciphertext, Some(768));
        assert_eq!((get("ML-KEM-1024").public_key, get("ML-KEM-1024").ciphertext), (1568, Some(1568)));
        let d = get("ML-DSA-65");
        assert_eq!((d.public_key, d.secret_key, d.signature), (1952, 4032, Some(3309)));
        assert_eq!(get("ML-DSA-44").signature, Some(2420));
        assert_eq!(get("ML-DSA-87").signature, Some(4627));
        assert_eq!(get("SLH-DSA-SHA2-128s").signature, Some(7856));
        assert_eq!(get("SLH-DSA-SHA2-128f").signature, Some(17088));
        assert_eq!(get("SLH-DSA-SHAKE-256f").signature, Some(49856));
        let s = get("SLH-DSA-SHAKE-192s");
        assert_eq!((s.public_key, s.secret_key, s.signature), (48, 96, Some(16224)));
    }

    #[test]
    fn every_set_is_listed_once_with_the_fields_of_its_scheme() {
        let names: Vec<_> = all().map(|p| p.name).collect();
        assert_eq!(names.len(), 18);
        for (i, n) in names.iter().enumerate() {
            assert!(!names[..i].contains(n), "{n} is listed twice");
        }
        for p in all() {
            assert!(p.name.starts_with(match p.scheme {
                Scheme::MlKem => "ML-KEM-",
                Scheme::MlDsa => "ML-DSA-",
                Scheme::SlhDsa => "SLH-DSA-",
            }));
            let kem = p.scheme == Scheme::MlKem;
            assert_eq!(p.ciphertext.is_some(), kem, "{}", p.name);
            assert_eq!(p.shared_secret.is_some(), kem, "{}", p.name);
            assert_eq!(p.signature.is_some(), !kem, "{}", p.name);
        }
        assert_eq!(lookup("ml-kem-768"), None, "names match exactly");
        assert_eq!(Scheme::SlhDsa.standard(), "FIPS 205");
    }

    /// SHA2 and SHAKE variants of the same level and speed share sizes.
    #[test]
    fn slh_dsa_hash_families_have_equal_sizes() {
        for p in SLH_DSA.iter().filter(|p| p.name.contains("SHA2")) {
            let twin = get(&p.name.replace("SHA2", "SHAKE"));
            assert_eq!((p.public_key, p.secret_key, p.signature), (twin.public_key, twin.secret_key, twin.signature));
        }
    }
}
