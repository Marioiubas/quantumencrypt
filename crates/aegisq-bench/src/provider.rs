//! The interface a cryptographic implementation offers to the harness.
//!
//! Every operation defaults to [`Answer::Unsupported`]. A provider overrides
//! only the operations its public API really offers, and says why the others
//! are missing: an unsupported test is reported as skipped with that reason,
//! never as passed.

/// What a provider returned for one operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer<T> {
    Value(T),
    /// The provider refused the input (for example, it rejected a key).
    Rejected(String),
    /// The provider's API has no way to perform this operation.
    Unsupported(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemParam {
    MlKem512,
    MlKem768,
    MlKem1024,
}

impl KemParam {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ML-KEM-512" => Some(KemParam::MlKem512),
            "ML-KEM-768" => Some(KemParam::MlKem768),
            "ML-KEM-1024" => Some(KemParam::MlKem1024),
            _ => None,
        }
    }

    /// Ciphertext size in bytes (FIPS 203, Table 3).
    pub fn ciphertext_len(self) -> usize {
        match self {
            KemParam::MlKem512 => 768,
            KemParam::MlKem768 => 1088,
            KemParam::MlKem1024 => 1568,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DsaParam {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl DsaParam {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ML-DSA-44" => Some(DsaParam::MlDsa44),
            "ML-DSA-65" => Some(DsaParam::MlDsa65),
            "ML-DSA-87" => Some(DsaParam::MlDsa87),
            _ => None,
        }
    }
}

/// How the message reaches ML-DSA (FIPS 204 §5.4 and §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsaInterface {
    /// ML-DSA.Sign / Verify: message plus context string (pure mode).
    External,
    /// ML-DSA.Sign_internal / Verify_internal: the formatted message M'.
    Internal,
    /// The caller supplies μ directly.
    ExternalMu,
}

pub struct SignInput<'a> {
    /// Expanded secret key (FIPS 204 skEncode).
    pub sk: &'a [u8],
    pub interface: DsaInterface,
    /// The message, or μ for [`DsaInterface::ExternalMu`].
    pub message: &'a [u8],
    pub context: &'a [u8],
    /// `None` for deterministic signing (rnd = 0^32); otherwise the 32-byte rnd.
    pub rnd: Option<&'a [u8]>,
    /// HashML-DSA pre-hash function, when the test uses one.
    pub pre_hash: Option<&'a str>,
}

pub struct VerifyInput<'a> {
    pub pk: &'a [u8],
    pub interface: DsaInterface,
    pub message: &'a [u8],
    pub context: &'a [u8],
    pub signature: &'a [u8],
    pub pre_hash: Option<&'a str>,
}

pub trait Provider: Sync {
    /// Short identifier, e.g. `aws-lc-rs`.
    fn name(&self) -> &'static str;
    /// One line on what this is and which version.
    fn about(&self) -> &'static str;

    /// ML-KEM.KeyGen_internal(d, z) → (ek, dk), dk in expanded form.
    fn ml_kem_keygen(&self, _p: KemParam, _d: &[u8], _z: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        Answer::Unsupported("not implemented by this provider")
    }
    /// ML-KEM.Encaps_internal(ek, m) → (c, K).
    fn ml_kem_encaps(&self, _p: KemParam, _ek: &[u8], _m: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        Answer::Unsupported("not implemented by this provider")
    }
    /// ML-KEM.Decaps(dk, c) → K, including implicit rejection.
    fn ml_kem_decaps(&self, _p: KemParam, _dk: &[u8], _c: &[u8]) -> Answer<Vec<u8>> {
        Answer::Unsupported("not implemented by this provider")
    }
    /// FIPS 203 §7.2 encapsulation key check: does the provider accept `ek`?
    fn ml_kem_accepts_ek(&self, _p: KemParam, _ek: &[u8]) -> Answer<bool> {
        Answer::Unsupported("not implemented by this provider")
    }
    /// FIPS 203 §7.3 decapsulation key check: does the provider accept `dk`?
    fn ml_kem_accepts_dk(&self, _p: KemParam, _dk: &[u8]) -> Answer<bool> {
        Answer::Unsupported("not implemented by this provider")
    }
    /// ML-DSA.KeyGen_internal(ξ) → (pk, sk), sk in expanded form.
    fn ml_dsa_keygen(&self, _p: DsaParam, _seed: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        Answer::Unsupported("not implemented by this provider")
    }
    fn ml_dsa_sign(&self, _p: DsaParam, _input: &SignInput<'_>) -> Answer<Vec<u8>> {
        Answer::Unsupported("not implemented by this provider")
    }
    /// `Value(false)` for any signature or key the provider rejects.
    fn ml_dsa_verify(&self, _p: DsaParam, _input: &VerifyInput<'_>) -> Answer<bool> {
        Answer::Unsupported("not implemented by this provider")
    }
}
