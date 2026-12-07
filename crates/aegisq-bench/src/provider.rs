//! The interface a cryptographic implementation offers to the harness.
//!
//! Every operation defaults to [`Answer::Unsupported`]. A provider overrides
//! only the operations its public API really offers, and says why the others
//! are missing: an unsupported test is reported as skipped with that reason,
//! never as passed.

use std::borrow::Cow;

/// What a provider returned for one operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer<T> {
    Value(T),
    /// The provider refused the input (for example, it rejected a key).
    Rejected(String),
    /// The provider's API has no way to perform this operation.
    Unsupported(Cow<'static, str>),
    /// The provider could not answer at all: for example, an out-of-process
    /// provider crashed, timed out or sent a malformed response. Always a
    /// failure.
    Failed(String),
}

impl<T> Answer<T> {
    /// Transform the value, keeping any other answer as it is.
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Answer<U> {
        match self {
            Answer::Value(v) => Answer::Value(f(v)),
            Answer::Rejected(e) => Answer::Rejected(e),
            Answer::Unsupported(why) => Answer::Unsupported(why),
            Answer::Failed(e) => Answer::Failed(e),
        }
    }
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

/// An SLH-DSA parameter set (FIPS 205, Table 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SlhParam {
    Sha2_128s,
    Sha2_128f,
    Sha2_192s,
    Sha2_192f,
    Sha2_256s,
    Sha2_256f,
    Shake128s,
    Shake128f,
    Shake192s,
    Shake192f,
    Shake256s,
    Shake256f,
}

impl SlhParam {
    /// Every parameter set, SHA2 before SHAKE, each by security level with
    /// the small ('s') variant before the fast ('f') one.
    pub const ALL: [SlhParam; 12] = [
        SlhParam::Sha2_128s,
        SlhParam::Sha2_128f,
        SlhParam::Sha2_192s,
        SlhParam::Sha2_192f,
        SlhParam::Sha2_256s,
        SlhParam::Sha2_256f,
        SlhParam::Shake128s,
        SlhParam::Shake128f,
        SlhParam::Shake192s,
        SlhParam::Shake192f,
        SlhParam::Shake256s,
        SlhParam::Shake256f,
    ];

    /// The ACVP name, e.g. `SLH-DSA-SHA2-128s`.
    pub fn name(self) -> &'static str {
        match self {
            SlhParam::Sha2_128s => "SLH-DSA-SHA2-128s",
            SlhParam::Sha2_128f => "SLH-DSA-SHA2-128f",
            SlhParam::Sha2_192s => "SLH-DSA-SHA2-192s",
            SlhParam::Sha2_192f => "SLH-DSA-SHA2-192f",
            SlhParam::Sha2_256s => "SLH-DSA-SHA2-256s",
            SlhParam::Sha2_256f => "SLH-DSA-SHA2-256f",
            SlhParam::Shake128s => "SLH-DSA-SHAKE-128s",
            SlhParam::Shake128f => "SLH-DSA-SHAKE-128f",
            SlhParam::Shake192s => "SLH-DSA-SHAKE-192s",
            SlhParam::Shake192f => "SLH-DSA-SHAKE-192f",
            SlhParam::Shake256s => "SLH-DSA-SHAKE-256s",
            SlhParam::Shake256f => "SLH-DSA-SHAKE-256f",
        }
    }

    /// Parse an ACVP parameter set name (exact match).
    pub fn parse(s: &str) -> Option<Self> {
        SlhParam::ALL.into_iter().find(|p| p.name() == s)
    }
}

/// How the message reaches SLH-DSA (FIPS 205 §9 and §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlhInterface {
    /// slh_sign / slh_verify: message plus context string (pure mode), or
    /// hash_slh_sign / hash_slh_verify when a pre-hash function is given.
    External,
    /// slh_sign_internal / slh_verify_internal: the formatted message M'.
    Internal,
}

pub struct SlhSignInput<'a> {
    /// Secret key (FIPS 205: SK.seed || SK.prf || PK.seed || PK.root).
    pub sk: &'a [u8],
    pub interface: SlhInterface,
    pub message: &'a [u8],
    pub context: &'a [u8],
    /// `None` for deterministic signing (opt_rand = PK.seed); otherwise the
    /// n-byte additional randomness.
    pub addrnd: Option<&'a [u8]>,
    /// HashSLH-DSA pre-hash function, when the test uses one.
    pub pre_hash: Option<&'a str>,
}

pub struct SlhVerifyInput<'a> {
    pub pk: &'a [u8],
    pub interface: SlhInterface,
    pub message: &'a [u8],
    pub context: &'a [u8],
    pub signature: &'a [u8],
    pub pre_hash: Option<&'a str>,
}

pub trait Provider: Sync {
    /// Short identifier, e.g. `aws-lc-rs`.
    fn name(&self) -> &str;
    /// One line on what this is and which version.
    fn about(&self) -> &str;

    /// ML-KEM.KeyGen_internal(d, z) → (ek, dk), dk in expanded form.
    fn ml_kem_keygen(&self, _p: KemParam, _d: &[u8], _z: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        Answer::Unsupported("not implemented by this provider".into())
    }
    /// The encapsulation key half of ML-KEM.KeyGen_internal(d, z), for a
    /// provider that holds decapsulation keys only in seed form and so cannot
    /// give the expanded dk. Asked only when [`Provider::ml_kem_keygen`] is
    /// unsupported; the report labels such cases "keyGen (ek only)".
    fn ml_kem_keygen_ek(&self, _p: KemParam, _d: &[u8], _z: &[u8]) -> Answer<Vec<u8>> {
        Answer::Unsupported("not implemented by this provider".into())
    }
    /// ML-KEM.Encaps_internal(ek, m) → (c, K).
    fn ml_kem_encaps(&self, _p: KemParam, _ek: &[u8], _m: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        Answer::Unsupported("not implemented by this provider".into())
    }
    /// ML-KEM.Decaps(dk, c) → K, including implicit rejection.
    fn ml_kem_decaps(&self, _p: KemParam, _dk: &[u8], _c: &[u8]) -> Answer<Vec<u8>> {
        Answer::Unsupported("not implemented by this provider".into())
    }
    /// FIPS 203 §7.2 encapsulation key check: does the provider accept `ek`?
    fn ml_kem_accepts_ek(&self, _p: KemParam, _ek: &[u8]) -> Answer<bool> {
        Answer::Unsupported("not implemented by this provider".into())
    }
    /// FIPS 203 §7.3 decapsulation key check: does the provider accept `dk`?
    fn ml_kem_accepts_dk(&self, _p: KemParam, _dk: &[u8]) -> Answer<bool> {
        Answer::Unsupported("not implemented by this provider".into())
    }
    /// ML-DSA.KeyGen_internal(ξ) → (pk, sk), sk in expanded form.
    fn ml_dsa_keygen(&self, _p: DsaParam, _seed: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        Answer::Unsupported("not implemented by this provider".into())
    }
    fn ml_dsa_sign(&self, _p: DsaParam, _input: &SignInput<'_>) -> Answer<Vec<u8>> {
        Answer::Unsupported("not implemented by this provider".into())
    }
    /// `Value(false)` for any signature or key the provider rejects.
    fn ml_dsa_verify(&self, _p: DsaParam, _input: &VerifyInput<'_>) -> Answer<bool> {
        Answer::Unsupported("not implemented by this provider".into())
    }
    /// SLH-DSA.keygen_internal(SK.seed, SK.prf, PK.seed) → (pk, sk).
    fn slh_dsa_keygen(&self, _p: SlhParam, _sk_seed: &[u8], _sk_prf: &[u8], _pk_seed: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        Answer::Unsupported("not implemented by this provider".into())
    }
    fn slh_dsa_sign(&self, _p: SlhParam, _input: &SlhSignInput<'_>) -> Answer<Vec<u8>> {
        Answer::Unsupported("not implemented by this provider".into())
    }
    /// `Value(false)` for any signature or key the provider rejects.
    fn slh_dsa_verify(&self, _p: SlhParam, _input: &SlhVerifyInput<'_>) -> Answer<bool> {
        Answer::Unsupported("not implemented by this provider".into())
    }
}
