//! Algorithm taxonomy: what an algorithm is, how strong it is classically,
//! and what a cryptographically relevant quantum computer (CRQC) does to it.
//!
//! This module never performs cryptography. It only classifies names that
//! appear in code, configuration, certificates and manifests.

mod names;

use names::canonical_curve;
pub use names::{identify_all, identify_suite, tls_group_list, GroupList};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// CycloneDX 1.6 `algorithmProperties.primitive` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Primitive {
    Drbg,
    Mac,
    BlockCipher,
    StreamCipher,
    Signature,
    Hash,
    Pke,
    Xof,
    Kdf,
    KeyAgree,
    Kem,
    Ae,
    Combiner,
    Other,
    Unknown,
}

impl Primitive {
    pub fn as_cdx(self) -> &'static str {
        match self {
            Primitive::Drbg => "drbg",
            Primitive::Mac => "mac",
            Primitive::BlockCipher => "block-cipher",
            Primitive::StreamCipher => "stream-cipher",
            Primitive::Signature => "signature",
            Primitive::Hash => "hash",
            Primitive::Pke => "pke",
            Primitive::Xof => "xof",
            Primitive::Kdf => "kdf",
            Primitive::KeyAgree => "key-agree",
            Primitive::Kem => "kem",
            Primitive::Ae => "ae",
            Primitive::Combiner => "combiner",
            Primitive::Other => "other",
            Primitive::Unknown => "unknown",
        }
    }
}

/// Algorithm family. Parameters (key size, curve, mode) live on [`Algorithm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Family {
    Rsa,
    Dsa,
    Dh,
    Ecdsa,
    Ecdh,
    EdDsa,
    Xdh,
    MlKem,
    MlDsa,
    SlhDsa,
    FnDsa,
    HybridKem,
    Aes,
    ChaCha20,
    Des,
    TripleDes,
    Rc4,
    Blowfish,
    Md5,
    Sha1,
    Sha2,
    Sha3,
    Blake,
    Hmac,
    Kdf,
    Other,
}

/// What a CRQC (or today's classical cryptanalysis) does to an algorithm.
///
/// Ordered from most to least urgent so that sorting puts the worst first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum QuantumStatus {
    /// Broken or deprecated under *classical* attack today (MD5, SHA-1, DES,
    /// RC4, RSA-1024, AES-ECB...). Fix regardless of quantum timelines.
    ClassicallyBroken,
    /// Broken in polynomial time by Shor's algorithm on a CRQC
    /// (RSA, finite-field DH/DSA, all elliptic-curve schemes).
    QuantumVulnerable,
    /// Survives known quantum attacks but with a reduced margin; review
    /// against policy (e.g. AES-128 where CNSA 2.0-style AES-256 is required).
    ReducedMargin,
    /// Classical + post-quantum hybrid (e.g. X25519MLKEM768).
    Hybrid,
    /// Post-quantum algorithm standardised by NIST (FIPS 203, 204, 205) or
    /// selected for a standard not yet published (FN-DSA), or symmetric/hash
    /// primitive with adequate margin against Grover-type attacks.
    QuantumResistant,
    /// Not enough information to classify.
    Unknown,
}

impl QuantumStatus {
    pub fn label(self) -> &'static str {
        match self {
            QuantumStatus::ClassicallyBroken => "classically-broken",
            QuantumStatus::QuantumVulnerable => "quantum-vulnerable",
            QuantumStatus::ReducedMargin => "reduced-margin",
            QuantumStatus::Hybrid => "hybrid-pq",
            QuantumStatus::QuantumResistant => "quantum-resistant",
            QuantumStatus::Unknown => "unknown",
        }
    }

    /// True for anything that is safe against a CRQC (resistant or hybrid).
    pub fn is_pq_safe(self) -> bool {
        matches!(self, QuantumStatus::Hybrid | QuantumStatus::QuantumResistant)
    }
}

/// A classified algorithm instance.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct Algorithm {
    /// Display name, e.g. `RSA-2048`, `ECDSA-P256`, `ML-KEM-768`.
    pub name: String,
    pub family: Family,
    pub primitive: Primitive,
    /// Parameter set: key size, digest size, or FIPS parameter-set name.
    pub parameter_set: Option<String>,
    /// Elliptic curve name, where relevant.
    pub curve: Option<String>,
    /// Block-cipher mode (CycloneDX `mode`), where relevant.
    pub mode: Option<String>,
    /// Approximate classical security in bits (NIST SP 800-57 style).
    pub classical_bits: Option<u16>,
    /// NIST PQC security category 1-5. 0 means that none is met, or that no
    /// source states one; [`Algorithm::nist_category`] tells them apart.
    pub nist_quantum_level: u8,
    pub status: QuantumStatus,
    pub oid: Option<String>,
}

impl Algorithm {
    fn new(name: impl Into<String>, family: Family, primitive: Primitive, status: QuantumStatus) -> Self {
        Algorithm {
            name: name.into(),
            family,
            primitive,
            parameter_set: None,
            curve: None,
            mode: None,
            classical_bits: None,
            nist_quantum_level: 0,
            status,
            oid: None,
        }
    }

    fn params(mut self, p: impl Into<String>) -> Self {
        self.parameter_set = Some(p.into());
        self
    }
    fn curve(mut self, c: impl Into<String>) -> Self {
        self.curve = Some(c.into());
        self
    }
    fn mode(mut self, m: impl Into<String>) -> Self {
        self.mode = Some(m.into());
        self
    }
    fn bits(mut self, b: u16) -> Self {
        self.classical_bits = Some(b);
        self
    }
    fn level(mut self, l: u8) -> Self {
        self.nist_quantum_level = l;
        self
    }
    fn oid(mut self, o: &str) -> Self {
        self.oid = Some(o.to_string());
        self
    }

    /// Stable lowercase identifier, used for CBOM `bom-ref`s and de-duplication.
    pub fn id(&self) -> String {
        self.name.to_ascii_lowercase()
    }

    /// True for public-key algorithms that Shor's algorithm breaks.
    pub fn is_shor_breakable(&self) -> bool {
        self.status == QuantumStatus::QuantumVulnerable
            || matches!(self.family, Family::Rsa | Family::Dsa | Family::Dh | Family::Ecdsa | Family::Ecdh | Family::EdDsa | Family::Xdh)
    }

    /// The NIST security category, 0 for none, or `None` where nothing states
    /// one: CycloneDX reads a 0 as "none of the categories are met", which is
    /// not what is known of BLAKE2 or of SLH-DSA without a parameter set.
    pub fn nist_category(&self) -> Option<u8> {
        let stated = self.nist_quantum_level > 0
            || self.is_shor_breakable()
            || self.status == QuantumStatus::ClassicallyBroken
            || matches!(self.family, Family::Sha1 | Family::Sha2 | Family::Sha3) && self.status == QuantumStatus::ReducedMargin
            || self.family == Family::Hmac && self.status == QuantumStatus::ReducedMargin;
        stated.then_some(self.nist_quantum_level)
    }
}

// ---------------------------------------------------------------------------
// Constructors for specific algorithms
// ---------------------------------------------------------------------------

pub fn rsa(bits: Option<u32>) -> Algorithm {
    match bits {
        Some(b) => {
            let classical = modulus_classical_bits(b);
            let status = if b < 2048 { QuantumStatus::ClassicallyBroken } else { QuantumStatus::QuantumVulnerable };
            let mut a = Algorithm::new(format!("RSA-{b}"), Family::Rsa, Primitive::Pke, status).params(b.to_string());
            a.classical_bits = classical;
            a.oid("1.2.840.113549.1.1.1")
        }
        None => Algorithm::new("RSA", Family::Rsa, Primitive::Pke, QuantumStatus::QuantumVulnerable).oid("1.2.840.113549.1.1.1"),
    }
}

/// Comparable strengths of a modulus: SP 800-57 Part 1 Rev. 5 Table 2 for
/// 1024, 7680 and 15360, SP 800-56B Rev. 2 Tables 2 and 4 for the others. A
/// size between two entries gets the lower one. `None` below 1024, where
/// neither gives a value.
fn modulus_classical_bits(bits: u32) -> Option<u16> {
    Some(match bits {
        0..=1023 => return None,
        1024..=2047 => 80,
        2048..=3071 => 112,
        3072..=4095 => 128,
        4096..=6143 => 152,
        6144..=7679 => 176,
        7680..=8191 => 192,
        8192..=15359 => 200,
        _ => 256,
    })
}

pub fn dsa() -> Algorithm {
    // FIPS 186-5 no longer approves DSA for signature generation.
    Algorithm::new("DSA", Family::Dsa, Primitive::Signature, QuantumStatus::ClassicallyBroken).oid("1.2.840.10040.4.1")
}

pub fn dh(bits: Option<u32>) -> Algorithm {
    match bits {
        Some(b) => {
            let status = if b < 2048 { QuantumStatus::ClassicallyBroken } else { QuantumStatus::QuantumVulnerable };
            let mut a = Algorithm::new(format!("FFDH-{b}"), Family::Dh, Primitive::KeyAgree, status).params(b.to_string());
            a.classical_bits = modulus_classical_bits(b);
            a
        }
        None => Algorithm::new("FFDH", Family::Dh, Primitive::KeyAgree, QuantumStatus::QuantumVulnerable),
    }
}

/// Below 112 bits (P-192, sect163k1) a curve is disallowed like RSA-1024
/// (SP 800-131A Rev. 2).
fn curve_status(c: &names::Curve) -> QuantumStatus {
    if c.bits < 112 {
        QuantumStatus::ClassicallyBroken
    } else {
        QuantumStatus::QuantumVulnerable
    }
}

pub fn ecdsa(curve: Option<&str>) -> Algorithm {
    match curve.and_then(canonical_curve) {
        Some(c) => Algorithm::new(format!("ECDSA-{}", c.display), Family::Ecdsa, Primitive::Signature, curve_status(c))
            .curve(c.cdx)
            .bits(c.bits)
            .oid("1.2.840.10045.2.1"),
        None => Algorithm::new("ECDSA", Family::Ecdsa, Primitive::Signature, QuantumStatus::QuantumVulnerable).oid("1.2.840.10045.2.1"),
    }
}

pub fn ecdh(curve: Option<&str>) -> Algorithm {
    match curve.and_then(canonical_curve) {
        Some(c) => {
            Algorithm::new(format!("ECDH-{}", c.display), Family::Ecdh, Primitive::KeyAgree, curve_status(c)).curve(c.cdx).bits(c.bits)
        }
        None => Algorithm::new("ECDH", Family::Ecdh, Primitive::KeyAgree, QuantumStatus::QuantumVulnerable),
    }
}

/// An EC public key whose use (ECDSA vs ECDH) is unknown, e.g. a certificate SPKI.
pub fn ec_public_key(curve_oid_or_name: &str) -> Algorithm {
    let mut a = ecdsa(Some(curve_oid_or_name));
    if a.curve.is_none() {
        a.name = "EC".into();
    }
    a
}

/// SM2 (GB/T 32918), whose name covers a signature, a key exchange and an
/// encryption on the curve sm2p256v1.
pub fn sm2() -> Algorithm {
    Algorithm::new("SM2", Family::Ecdsa, Primitive::Signature, QuantumStatus::QuantumVulnerable).curve("other/sm2p256v1").bits(128)
}

/// EdDSA with an unknown curve: the JOSE name covers Ed25519 and Ed448
/// (RFC 8037; deprecated for that reason by RFC 9864).
pub fn eddsa() -> Algorithm {
    Algorithm::new("EdDSA", Family::EdDsa, Primitive::Signature, QuantumStatus::QuantumVulnerable)
}

/// XDH with an unknown curve (JCA `XDH` covers X25519 and X448).
pub fn xdh() -> Algorithm {
    Algorithm::new("XDH", Family::Xdh, Primitive::KeyAgree, QuantumStatus::QuantumVulnerable)
}

pub fn ed25519() -> Algorithm {
    Algorithm::new("Ed25519", Family::EdDsa, Primitive::Signature, QuantumStatus::QuantumVulnerable)
        .curve("other/Ed25519")
        .bits(128)
        .oid("1.3.101.112")
}
pub fn ed448() -> Algorithm {
    Algorithm::new("Ed448", Family::EdDsa, Primitive::Signature, QuantumStatus::QuantumVulnerable)
        .curve("other/Ed448")
        .bits(224)
        .oid("1.3.101.113")
}
pub fn x25519() -> Algorithm {
    Algorithm::new("X25519", Family::Xdh, Primitive::KeyAgree, QuantumStatus::QuantumVulnerable)
        .curve("other/Curve25519")
        .bits(128)
        .oid("1.3.101.110")
}
pub fn x448() -> Algorithm {
    Algorithm::new("X448", Family::Xdh, Primitive::KeyAgree, QuantumStatus::QuantumVulnerable)
        .curve("other/Curve448")
        .bits(224)
        .oid("1.3.101.111")
}

/// ML-KEM with parameter set 512, 768 or 1024; any other number is no set of
/// FIPS 203 and gives ML-KEM without one.
pub fn ml_kem(set: u16) -> Algorithm {
    let (level, bits, oid) = match set {
        512 => (1, 128, "2.16.840.1.101.3.4.4.1"),
        768 => (3, 192, "2.16.840.1.101.3.4.4.2"),
        1024 => (5, 256, "2.16.840.1.101.3.4.4.3"),
        _ => return Algorithm::new("ML-KEM", Family::MlKem, Primitive::Kem, QuantumStatus::QuantumResistant),
    };
    Algorithm::new(format!("ML-KEM-{set}"), Family::MlKem, Primitive::Kem, QuantumStatus::QuantumResistant)
        .params(set.to_string())
        .bits(bits)
        .level(level)
        .oid(oid)
}

/// ML-DSA with parameter set 44, 65 or 87; any other number is no set of
/// FIPS 204 and gives ML-DSA without one.
pub fn ml_dsa(set: u16) -> Algorithm {
    let (level, bits, oid) = match set {
        44 => (2, 128, "2.16.840.1.101.3.4.3.17"),
        65 => (3, 192, "2.16.840.1.101.3.4.3.18"),
        87 => (5, 256, "2.16.840.1.101.3.4.3.19"),
        _ => return Algorithm::new("ML-DSA", Family::MlDsa, Primitive::Signature, QuantumStatus::QuantumResistant),
    };
    Algorithm::new(format!("ML-DSA-{set}"), Family::MlDsa, Primitive::Signature, QuantumStatus::QuantumResistant)
        .params(set.to_string())
        .bits(bits)
        .level(level)
        .oid(oid)
}

/// HashML-DSA, the pre-hash version of FIPS 204: same keys and strength, but a
/// different signature with an OID of its own.
fn hash_ml_dsa(set: u16) -> Algorithm {
    let mut a = ml_dsa(set);
    a.oid = match set {
        44 => Some("2.16.840.1.101.3.4.3.32".into()),
        65 => Some("2.16.840.1.101.3.4.3.33".into()),
        87 => Some("2.16.840.1.101.3.4.3.34".into()),
        _ => None,
    };
    a.name = format!("Hash{}", a.name);
    a
}

/// A scheme from before its standard (Kyber, Dilithium, SPHINCS+, Falcon). It
/// does not interoperate with the FIPS algorithm that came of it, so it keeps
/// its own name and gets no FIPS OID or category, and it is `reduced-margin`:
/// no quantum attack is known, but it has to be replaced.
fn draft(name: String, family: Family, primitive: Primitive) -> Algorithm {
    Algorithm::new(name, family, primitive, QuantumStatus::ReducedMargin)
}

fn sized(name: &str, set: Option<u16>) -> String {
    set.map(|s| format!("{name}{s}")).unwrap_or_else(|| name.trim_end_matches('-').to_string())
}

fn kyber(set: Option<u16>) -> Algorithm {
    draft(sized("Kyber", set), Family::MlKem, Primitive::Kem)
}
fn dilithium(set: Option<u16>) -> Algorithm {
    draft(sized("Dilithium", set), Family::MlDsa, Primitive::Signature)
}
fn sphincs(set: Option<&str>) -> Algorithm {
    let name = set.map(|s| format!("SPHINCS+-{s}")).unwrap_or_else(|| "SPHINCS+".into());
    draft(name, Family::SlhDsa, Primitive::Signature)
}
fn falcon(set: Option<u16>) -> Algorithm {
    draft(sized("Falcon-", set), Family::FnDsa, Primitive::Signature)
}

/// `set` is a FIPS 205 parameter set such as `SHA2-128s` or `SHAKE-256f`;
/// `None` when only the family is known.
pub fn slh_dsa(set: Option<&str>) -> Algorithm {
    match set {
        Some(set) => {
            let level = if set.contains("256") {
                5
            } else if set.contains("192") {
                3
            } else {
                1
            };
            let bits = match level {
                5 => 256,
                3 => 192,
                _ => 128,
            };
            Algorithm::new(format!("SLH-DSA-{set}"), Family::SlhDsa, Primitive::Signature, QuantumStatus::QuantumResistant)
                .params(set.to_string())
                .bits(bits)
                .level(level)
        }
        None => Algorithm::new("SLH-DSA", Family::SlhDsa, Primitive::Signature, QuantumStatus::QuantumResistant),
    }
}

/// FN-DSA (Falcon), selected by NIST and not yet standardised: IR 8547 says
/// that the FIPS is in development. Levels are those of the submission.
pub fn fn_dsa(set: u16) -> Algorithm {
    let level = match set {
        512 => 1,
        1024 => 5,
        _ => return Algorithm::new("FN-DSA", Family::FnDsa, Primitive::Signature, QuantumStatus::QuantumResistant),
    };
    Algorithm::new(format!("FN-DSA-{set}"), Family::FnDsa, Primitive::Signature, QuantumStatus::QuantumResistant)
        .params(set.to_string())
        .level(level)
}

pub fn hybrid_kem(name: &str, level: u8) -> Algorithm {
    Algorithm::new(name, Family::HybridKem, Primitive::Kem, QuantumStatus::Hybrid).level(level)
}

/// A hybrid with a draft of ML-KEM, such as X25519Kyber768Draft00, which IANA
/// lists as obsolete: a peer of today falls back to a classical group.
fn draft_hybrid_kem(name: &str) -> Algorithm {
    draft(name.to_string(), Family::HybridKem, Primitive::Kem)
}

/// A post-quantum signature `a` made together with the classical `c`.
fn composite_signature(mut a: Algorithm, c: &Algorithm) -> Algorithm {
    // A bare curve reads as ECDH, but this one signs.
    a.name = format!("{}+{}", a.name, c.name.replace("ECDH", "ECDSA"));
    if a.status == QuantumStatus::QuantumResistant {
        a.status = QuantumStatus::Hybrid;
    }
    a.oid = None;
    a
}

/// SIKE and Rainbow, broken by classical attacks in 2022.
fn broken_post_quantum(name: &str, primitive: Primitive) -> Algorithm {
    Algorithm::new(name, Family::Other, primitive, QuantumStatus::ClassicallyBroken)
}

pub fn aes(key_bits: Option<u16>, mode: Option<&str>) -> Algorithm {
    let mode = mode.map(|m| m.to_ascii_lowercase());
    let mut name = match key_bits {
        Some(k) => format!("AES-{k}"),
        None => "AES".to_string(),
    };
    if let Some(m) = &mode {
        name.push('-');
        name.push_str(&m.to_ascii_uppercase());
    }
    let ecb = mode.as_deref() == Some("ecb");
    let (status, level) = match (ecb, key_bits) {
        (true, _) => (QuantumStatus::ClassicallyBroken, 0),
        (false, Some(128)) => (QuantumStatus::ReducedMargin, 1),
        (false, Some(192)) => (QuantumStatus::QuantumResistant, 3),
        (false, Some(256)) => (QuantumStatus::QuantumResistant, 5),
        (false, _) => (QuantumStatus::Unknown, 0),
    };
    let primitive = match mode.as_deref() {
        Some("gcm") | Some("ccm") | Some("ocb") | Some("siv") | Some("gcm-siv") => Primitive::Ae,
        _ => Primitive::BlockCipher,
    };
    let mut a = Algorithm::new(name, Family::Aes, primitive, status).level(level);
    if let Some(k) = key_bits {
        a = a.params(k.to_string()).bits(k);
    }
    if let Some(m) = mode {
        let cdx = match m.as_str() {
            "cbc" | "ecb" | "ccm" | "gcm" | "cfb" | "ofb" | "ctr" => m.clone(),
            _ => "other".to_string(),
        };
        a = a.mode(cdx);
    }
    a
}

pub fn chacha20_poly1305() -> Algorithm {
    Algorithm::new("ChaCha20-Poly1305", Family::ChaCha20, Primitive::Ae, QuantumStatus::QuantumResistant).params("256").bits(256).level(5)
}

pub fn des() -> Algorithm {
    Algorithm::new("DES", Family::Des, Primitive::BlockCipher, QuantumStatus::ClassicallyBroken).params("56").bits(56)
}
pub fn triple_des() -> Algorithm {
    // NIST SP 800-131A Rev. 2 disallows 3DES encryption after 2023.
    Algorithm::new("3DES", Family::TripleDes, Primitive::BlockCipher, QuantumStatus::ClassicallyBroken).params("168").bits(112)
}
pub fn rc4() -> Algorithm {
    Algorithm::new("RC4", Family::Rc4, Primitive::StreamCipher, QuantumStatus::ClassicallyBroken)
}
pub fn blowfish() -> Algorithm {
    Algorithm::new("Blowfish", Family::Blowfish, Primitive::BlockCipher, QuantumStatus::ClassicallyBroken)
}
/// An obsolete cipher with a block of `block` bits, such as RC2 or IDEA: like
/// 3DES and Blowfish, too short for more than a few gigabytes under one key.
fn old_cipher(name: &str, block: u16) -> Algorithm {
    debug_assert!(block <= 64);
    Algorithm::new(name, Family::Other, Primitive::BlockCipher, QuantumStatus::ClassicallyBroken)
}
/// A cipher outside the NIST standards. A 128-bit key gets the status of
/// AES-128; anything else is left to the reader.
fn other_cipher(name: &str, key_bits: Option<u16>) -> Algorithm {
    let label = match (name, key_bits) {
        ("Camellia" | "ARIA", Some(k)) => format!("{name}-{k}"),
        _ => name.to_string(),
    };
    let status = if key_bits == Some(128) { QuantumStatus::ReducedMargin } else { QuantumStatus::Unknown };
    let mut a = Algorithm::new(label, Family::Other, Primitive::BlockCipher, status);
    a.parameter_set = key_bits.map(|k| k.to_string());
    a.classical_bits = key_bits;
    a
}
/// A cipher suite that does not encrypt (`TLS_RSA_WITH_NULL_SHA256`).
pub fn no_encryption() -> Algorithm {
    Algorithm::new("NULL cipher", Family::Other, Primitive::Other, QuantumStatus::ClassicallyBroken)
}
pub fn md2() -> Algorithm {
    Algorithm::new("MD2", Family::Md5, Primitive::Hash, QuantumStatus::ClassicallyBroken).params("128").oid("1.2.840.113549.2.2")
}
pub fn md5() -> Algorithm {
    Algorithm::new("MD5", Family::Md5, Primitive::Hash, QuantumStatus::ClassicallyBroken).params("128").oid("1.2.840.113549.2.5")
}
pub fn md4() -> Algorithm {
    Algorithm::new("MD4", Family::Md5, Primitive::Hash, QuantumStatus::ClassicallyBroken).params("128")
}
pub fn sha1() -> Algorithm {
    Algorithm::new("SHA-1", Family::Sha1, Primitive::Hash, QuantumStatus::ClassicallyBroken).params("160").oid("1.3.14.3.2.26")
}

pub fn sha2(bits: u16) -> Algorithm {
    let (status, level, cbits, oid) = match bits {
        // Collision category "<1" in NIST IR 8547 Table 8.
        224 => (QuantumStatus::ReducedMargin, 0, 112, "2.16.840.1.101.3.4.2.4"),
        384 => (QuantumStatus::QuantumResistant, 4, 192, "2.16.840.1.101.3.4.2.2"),
        512 => (QuantumStatus::QuantumResistant, 5, 256, "2.16.840.1.101.3.4.2.3"),
        _ => (QuantumStatus::QuantumResistant, 2, 128, "2.16.840.1.101.3.4.2.1"),
    };
    let bits = if matches!(bits, 224 | 256 | 384 | 512) { bits } else { 256 };
    Algorithm::new(format!("SHA-{bits}"), Family::Sha2, Primitive::Hash, status).params(bits.to_string()).bits(cbits).level(level).oid(oid)
}

/// SHA-512/224 and SHA-512/256: SHA-512 cut to `bits`, with the strength of
/// that length (NIST IR 8547 Table 8).
pub fn sha512_t(bits: u16) -> Algorithm {
    let (status, level, oid) = match bits {
        224 => (QuantumStatus::ReducedMargin, 0, "2.16.840.1.101.3.4.2.5"),
        _ => (QuantumStatus::QuantumResistant, 2, "2.16.840.1.101.3.4.2.6"),
    };
    Algorithm::new(format!("SHA-512/{bits}"), Family::Sha2, Primitive::Hash, status)
        .params(format!("512/{bits}"))
        .bits(bits / 2)
        .level(level)
        .oid(oid)
}

/// SHA-3 of 224, 256, 384 or 512 bits, the sizes of FIPS 202.
pub fn sha3(bits: u16) -> Algorithm {
    let level = match bits {
        // Collision category "<1" in NIST IR 8547 Table 8.
        224 => 0,
        384 => 4,
        512 => 5,
        _ => 2,
    };
    let status = if bits == 224 { QuantumStatus::ReducedMargin } else { QuantumStatus::QuantumResistant };
    Algorithm::new(format!("SHA3-{bits}"), Family::Sha3, Primitive::Hash, status).params(bits.to_string()).bits(bits / 2).level(level)
}

/// Levels: NIST IR 8547 Table 8, which assumes an output that is long enough.
/// SHAKE128 has at most 128 bits of preimage resistance (FIPS 202 Appendix
/// A), as AES-128 has of key, and gets the same status.
pub fn shake(bits: u16) -> Algorithm {
    let (status, level) = if bits >= 256 { (QuantumStatus::QuantumResistant, 5) } else { (QuantumStatus::ReducedMargin, 2) };
    Algorithm::new(format!("SHAKE{bits}"), Family::Sha3, Primitive::Xof, status).params(bits.to_string()).bits(bits).level(level)
}

/// The status of a digest of `bits` bits by the work to find a collision,
/// for digests no NIST table lists.
fn digest_status(bits: u16) -> QuantumStatus {
    match bits / 2 {
        0..=111 => QuantumStatus::ClassicallyBroken,
        112..=127 => QuantumStatus::ReducedMargin,
        _ => QuantumStatus::QuantumResistant,
    }
}

/// RIPEMD of 128 or 160 bits. The 256- and 320-bit versions have no more
/// strength than these two, so their length says nothing.
fn ripemd(bits: Option<u16>) -> Algorithm {
    let name = bits.map(|b| format!("RIPEMD-{b}")).unwrap_or_else(|| "RIPEMD".into());
    Algorithm::new(name, Family::Other, Primitive::Hash, QuantumStatus::ClassicallyBroken)
}

/// BLAKE2, with its output length when that is less than 256 bits.
fn blake2(bits: Option<u16>) -> Algorithm {
    match bits.filter(|b| *b < 256) {
        Some(b) => {
            Algorithm::new(format!("BLAKE2-{b}"), Family::Blake, Primitive::Hash, digest_status(b)).params(b.to_string()).bits(b / 2)
        }
        None => Algorithm::new("BLAKE2", Family::Blake, Primitive::Hash, QuantumStatus::QuantumResistant),
    }
}
fn blake3() -> Algorithm {
    Algorithm::new("BLAKE3", Family::Blake, Primitive::Hash, QuantumStatus::QuantumResistant)
}

pub fn hmac(hash: &Algorithm) -> Algorithm {
    // HMAC security rests on PRF properties, not collision resistance, so
    // HMAC-SHA1 is not classically broken; it is still deprecated in most
    // policies and therefore reported as reduced-margin.
    let status = match hash.family {
        Family::Md5 => QuantumStatus::ClassicallyBroken,
        Family::Sha1 => QuantumStatus::ReducedMargin,
        _ => hash.status,
    };
    let mut a = Algorithm::new(format!("HMAC-{}", hash.name), Family::Hmac, Primitive::Mac, status);
    a.parameter_set = hash.parameter_set.clone();
    a.nist_quantum_level = hash.nist_quantum_level;
    a
}

/// UMAC (RFC 4418). The number is the length of the tag; the key is that of
/// AES-128 unless something else is said (section 3), and OpenSSH uses it so.
fn umac(tag_bits: Option<u32>) -> Algorithm {
    let name = tag_bits.map(|b| format!("UMAC-{b}")).unwrap_or_else(|| "UMAC".into());
    Algorithm::new(name, Family::Other, Primitive::Mac, QuantumStatus::ReducedMargin)
}

/// A key derivation function and its digest, if the name gives one. Like
/// HMAC, it does not rest on collision resistance.
fn kdf(name: &str, hash: Option<&Algorithm>) -> Algorithm {
    let Some(mac) = hash.map(hmac) else {
        // Without a digest nothing more is known of a bare `KDF` or `PBE`.
        let status = if matches!(name, "KDF" | "PBE") { QuantumStatus::Unknown } else { QuantumStatus::QuantumResistant };
        return Algorithm::new(name, Family::Kdf, Primitive::Kdf, status);
    };
    let label = if name == "PBKDF2" { format!("{name}-{}", mac.name) } else { format!("{name}-{}", &mac.name["HMAC-".len()..]) };
    let mut a = Algorithm::new(label, Family::Kdf, Primitive::Kdf, mac.status);
    a.parameter_set = mac.parameter_set;
    a.nist_quantum_level = mac.nist_quantum_level;
    a
}

fn unknown(name: &str, family: Family, primitive: Primitive) -> Algorithm {
    Algorithm::new(name, family, primitive, QuantumStatus::Unknown)
}

/// A signature whose algorithm is decided by the key at runtime (e.g. Node's
/// `createSign('SHA256')`), so it cannot be classified statically.
pub fn key_dependent_signature() -> Algorithm {
    unknown("Signature (key-dependent)", Family::Other, Primitive::Signature)
}

/// A name that says something about cryptography that AegisQ does not
/// understand, such as a digest next to an unknown signature scheme.
pub fn unrecognised_name() -> Algorithm {
    unknown("Unrecognised algorithm name", Family::Other, Primitive::Unknown)
}

/// The key exchange of a TLS suite whose name does not say one AegisQ knows.
fn unrecognised_key_exchange() -> Algorithm {
    unknown("Unrecognised key exchange", Family::Other, Primitive::KeyAgree)
}

/// `a`, from a name that says more than AegisQ understands.
fn unrecognised_variant(a: Algorithm) -> Algorithm {
    unknown(&format!("{} (unrecognised variant)", a.name), a.family, a.primitive)
}

// ---------------------------------------------------------------------------
// Name and OID identification
// ---------------------------------------------------------------------------

/// Identify the primary algorithm named in `raw`.
pub fn identify(raw: &str) -> Option<Algorithm> {
    identify_all(raw).into_iter().next()
}

/// Map an X.509 / PKIX signature or key algorithm OID to an algorithm.
pub fn from_oid(oid: &str) -> Option<Vec<Algorithm>> {
    let v = match oid {
        // RSA (RFC 8017 appendix A). RSASSA-PSS (.10) names its digest in its
        // parameters, which an OID does not show.
        "1.2.840.113549.1.1.1" => vec![rsa(None)],
        "1.2.840.113549.1.1.2" => vec![rsa(None), md2()],
        "1.2.840.113549.1.1.3" => vec![rsa(None), md4()],
        "1.2.840.113549.1.1.4" => vec![rsa(None), md5()],
        "1.2.840.113549.1.1.5" => vec![rsa(None), sha1()],
        "1.2.840.113549.1.1.7" => vec![rsa(None)],
        "1.2.840.113549.1.1.10"
        | "1.2.840.113549.1.1.11"
        | "1.2.840.113549.1.1.12"
        | "1.2.840.113549.1.1.13"
        | "1.2.840.113549.1.1.14"
        | "1.2.840.113549.1.1.15"
        | "1.2.840.113549.1.1.16" => vec![rsa(None)],
        // The OIW names of md5 and sha1 with RSA, in certificates of the 1990s.
        "1.3.14.3.2.3" => vec![rsa(None), md5()],
        "1.3.14.3.2.15" | "1.3.14.3.2.29" => vec![rsa(None), sha1()],
        // Elliptic curves (RFC 5480, RFC 5758)
        "1.2.840.10045.2.1" => vec![ec_public_key("")],
        "1.2.840.10045.4.1" => vec![ecdsa(None), sha1()],
        "1.2.840.10045.4.3.1" | "1.2.840.10045.4.3.2" | "1.2.840.10045.4.3.3" | "1.2.840.10045.4.3.4" => vec![ecdsa(None)],
        // DSA and finite-field DH (RFC 3279)
        "1.2.840.10040.4.1" => vec![dsa()],
        "1.2.840.10040.4.3" | "1.3.14.3.2.13" | "1.3.14.3.2.27" => vec![dsa(), sha1()],
        "1.3.14.3.2.12" => vec![dsa()],
        // SM2 as a key and SM2 with SM3.
        "1.2.156.10197.1.301" | "1.2.156.10197.1.501" => vec![sm2()],
        "1.2.840.113549.1.3.1" | "1.2.840.10046.2.1" => vec![dh(None)],
        // Edwards / Montgomery
        "1.3.101.110" => vec![x25519()],
        "1.3.101.111" => vec![x448()],
        "1.3.101.112" => vec![ed25519()],
        "1.3.101.113" => vec![ed448()],
        // ML-KEM (FIPS 203)
        "2.16.840.1.101.3.4.4.1" => vec![ml_kem(512)],
        "2.16.840.1.101.3.4.4.2" => vec![ml_kem(768)],
        "2.16.840.1.101.3.4.4.3" => vec![ml_kem(1024)],
        _ => {
            // NIST sigAlgs, 2.16.840.1.101.3.4.3 (Computer Security Objects Register)
            let arc = oid.strip_prefix("2.16.840.1.101.3.4.3.")?;
            let n: u32 = arc.parse().ok()?;
            let slh = |set: &str| vec![slh_dsa(Some(set))];
            let prehash = |set: &str| {
                let mut a = slh_dsa(Some(set));
                a.name = format!("HashSLH-DSA-{set}");
                vec![a]
            };
            match n {
                1..=8 => vec![dsa()],
                9..=12 => vec![ecdsa(None)],
                13..=16 => vec![rsa(None)],
                17 => vec![ml_dsa(44)],
                18 => vec![ml_dsa(65)],
                19 => vec![ml_dsa(87)],
                20..=31 => slh(SLH_DSA_SETS[(n - 20) as usize]),
                32 => vec![hash_ml_dsa(44)],
                33 => vec![hash_ml_dsa(65)],
                34 => vec![hash_ml_dsa(87)],
                35..=46 => prehash(SLH_DSA_SETS[(n - 35) as usize]),
                _ => return None,
            }
        }
    };
    Some(v)
}

/// The parameter sets of FIPS 205 in the order of their OIDs.
const SLH_DSA_SETS: [&str; 12] = [
    "SHA2-128s",
    "SHA2-128f",
    "SHA2-192s",
    "SHA2-192f",
    "SHA2-256s",
    "SHA2-256f",
    "SHAKE-128s",
    "SHAKE-128f",
    "SHAKE-192s",
    "SHAKE-192f",
    "SHAKE-256s",
    "SHAKE-256f",
];

/// The digest an OID names, as in the parameters of RSASSA-PSS (RFC 8017
/// appendix A.2.3) or in a `DigestInfo`.
pub fn hash_from_oid(oid: &str) -> Option<Algorithm> {
    Some(match oid {
        "1.2.840.113549.2.2" => md2(),
        "1.2.840.113549.2.4" => md4(),
        "1.2.840.113549.2.5" => md5(),
        "1.3.14.3.2.26" => sha1(),
        "2.16.840.1.101.3.4.2.1" => sha2(256),
        "2.16.840.1.101.3.4.2.2" => sha2(384),
        "2.16.840.1.101.3.4.2.3" => sha2(512),
        "2.16.840.1.101.3.4.2.4" => sha2(224),
        "2.16.840.1.101.3.4.2.5" => sha512_t(224),
        "2.16.840.1.101.3.4.2.6" => sha512_t(256),
        "2.16.840.1.101.3.4.2.7" => sha3(224),
        "2.16.840.1.101.3.4.2.8" => sha3(256),
        "2.16.840.1.101.3.4.2.9" => sha3(384),
        "2.16.840.1.101.3.4.2.10" => sha3(512),
        "2.16.840.1.101.3.4.2.11" => shake(128),
        "2.16.840.1.101.3.4.2.12" => shake(256),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(raw: &str) -> Vec<String> {
        identify_all(raw).into_iter().map(|a| a.name).collect()
    }

    #[test]
    fn classical_public_key() {
        assert_eq!(names("RSA-2048"), ["RSA-2048"]);
        assert_eq!(identify("RSA-1024").unwrap().status, QuantumStatus::ClassicallyBroken);
        assert_eq!(identify("rsa-4096").unwrap().status, QuantumStatus::QuantumVulnerable);
        assert_eq!(names("prime256v1"), ["ECDH-P256"]);
        assert_eq!(names("secp256k1"), ["ECDH-secp256k1"]);
        assert_eq!(names("Ed25519"), ["Ed25519"]);
        assert_eq!(names("X25519"), ["X25519"]);
    }

    #[test]
    fn jca_strings() {
        assert_eq!(names("SHA256withECDSA"), ["ECDSA"]);
        assert_eq!(names("SHA1withRSA"), ["RSA", "SHA-1"]);
        assert_eq!(names("AES/ECB/PKCS5Padding"), ["AES-ECB"]);
        assert_eq!(identify("AES/ECB/PKCS5Padding").unwrap().status, QuantumStatus::ClassicallyBroken);
        assert_eq!(names("AES/GCM/NoPadding"), ["AES-GCM"]);
        assert_eq!(names("DESede/CBC/PKCS5Padding"), ["3DES"]);
    }

    /// DA-4: `sha384` contains `sha3` but is SHA-2-384, not a "SHA3-84".
    #[test]
    fn a_digest_size_is_not_an_rsa_key_size() {
        for n in ["RSA/ECB/OAEPWithSHA-512AndMGF1Padding", "RSA-SHA512", "rsa-sha512", "RSA_PSS_SHA512", "RSA-OAEP-512"] {
            assert!(identify_all(n).iter().all(|a| a.name != "RSA-512"), "{n}");
            assert_eq!(identify_all(n)[0].name, "RSA", "{n}");
        }
        for (n, want) in
            [("rsa512", "RSA-512"), ("RSA-2048", "RSA-2048"), ("RSA_4096", "RSA-4096"), ("rsa:3072", "RSA-3072"), ("rsa4096", "RSA-4096")]
        {
            assert_eq!(identify_all(n)[0].name, want, "{n}");
        }
    }

    #[test]
    fn sha384_is_sha2_not_sha3() {
        for n in ["sha384", "SHA384", "hmac-sha384", "HmacSHA384", "SHA-384", "sha2-384", "TLS_AES_256_GCM_SHA384"] {
            let found = identify_all(n);
            assert!(found.iter().all(|a| a.family != Family::Sha3 && !a.name.contains("SHA3")), "{n}: {found:?}");
        }
        for n in ["sha384", "SHA384", "SHA-384", "sha2-384"] {
            assert_eq!(names(n), ["SHA-384"], "{n}");
        }
        for n in ["hmac-sha384", "HmacSHA384"] {
            assert_eq!(names(n), ["HMAC-SHA-384"], "{n}");
        }
        for (n, want) in
            [("sha3-384", "SHA3-384"), ("SHA3_256", "SHA3-256"), ("sha3256", "SHA3-256"), ("sha3", "SHA3-256"), ("sha3-512", "SHA3-512")]
        {
            assert_eq!(names(n), [want], "{n}");
        }
        // C1-F11: a size no standard defines makes no algorithm.
        for n in ["sha3842", "sha3-1", "SHA3-84", "SHA-512/160", "SHA-1024"] {
            let found = identify_all(n);
            assert!(!found.is_empty() && found.iter().all(|a| a.status == QuantumStatus::Unknown), "{n}: {found:?}");
        }
    }

    #[test]
    fn post_quantum_and_hybrid() {
        let h = identify("X25519MLKEM768").unwrap();
        assert_eq!(h.status, QuantumStatus::Hybrid);
        assert_eq!(h.name, "X25519MLKEM768");
        assert_eq!(identify("SecP256r1MLKEM768").unwrap().name, "SecP256r1MLKEM768");
        assert_eq!(identify("mlkem768x25519-sha256").unwrap().status, QuantumStatus::Hybrid);
        assert_eq!(identify("sntrup761x25519-sha512@openssh.com").unwrap().status, QuantumStatus::Hybrid);
        assert_eq!(identify("ML-KEM-1024").unwrap().nist_quantum_level, 5);
        assert_eq!(identify("ML-DSA-44").unwrap().nist_quantum_level, 2);
        assert_eq!(identify("SLH-DSA-SHA2-128s").unwrap().name, "SLH-DSA-SHA2-128s");
    }

    #[test]
    fn ssh_names() {
        assert_eq!(names("curve25519-sha256@libssh.org"), ["X25519"]);
        assert_eq!(names("ecdh-sha2-nistp256"), ["ECDH-P256"]);
        assert_eq!(names("diffie-hellman-group14-sha1"), ["FFDH-2048", "SHA-1"]);
        assert_eq!(identify("diffie-hellman-group1-sha1").unwrap().status, QuantumStatus::ClassicallyBroken);
        assert_eq!(names("ssh-ed25519"), ["Ed25519"]);
        assert_eq!(names("rsa-sha2-512"), ["RSA"]);
        assert_eq!(names("chacha20-poly1305@openssh.com"), ["ChaCha20-Poly1305"]);
        assert_eq!(names("aes256-gcm@openssh.com"), ["AES-256-GCM"]);
        assert_eq!(names("hmac-sha2-256-etm@openssh.com"), ["HMAC-SHA-256"]);
    }

    #[test]
    fn tls_suites() {
        assert_eq!(names("ECDHE-RSA-AES128-GCM-SHA256"), ["ECDH", "RSA", "AES-128-GCM"]);
        assert_eq!(names("TLS_AES_256_GCM_SHA384"), ["AES-256-GCM"]);
        assert_eq!(names("TLS_CHACHA20_POLY1305_SHA256"), ["ChaCha20-Poly1305"]);
        assert_eq!(names("DES-CBC3-SHA"), ["RSA", "3DES", "HMAC-SHA-1"]);
        assert_eq!(names("ECDHE-ECDSA-AES256-GCM-SHA384"), ["ECDH", "ECDSA", "AES-256-GCM"]);
    }

    #[test]
    fn jose() {
        assert_eq!(names("ES256K"), ["ECDSA-secp256k1"]);
        assert_eq!(names("RS256"), ["RSA"]);
        assert_eq!(names("HS256"), ["HMAC-SHA-256"]);
    }

    #[test]
    fn hashes_and_symmetric() {
        assert_eq!(identify("md5").unwrap().status, QuantumStatus::ClassicallyBroken);
        assert_eq!(identify("sha256").unwrap().status, QuantumStatus::QuantumResistant);
        assert_eq!(identify("aes-128-cbc").unwrap().status, QuantumStatus::ReducedMargin);
        assert_eq!(identify("aes-256-gcm").unwrap().status, QuantumStatus::QuantumResistant);
        assert_eq!(identify("rc4").unwrap().status, QuantumStatus::ClassicallyBroken);
    }

    #[test]
    fn oids() {
        assert_eq!(from_oid("2.16.840.1.101.3.4.3.18").unwrap()[0].name, "ML-DSA-65");
        assert_eq!(from_oid("2.16.840.1.101.3.4.3.21").unwrap()[0].name, "SLH-DSA-SHA2-128f");
        assert_eq!(from_oid("1.2.840.113549.1.1.5").unwrap().len(), 2);
        assert!(from_oid("1.2.3.4").is_none());
    }

    fn status(raw: &str) -> Option<QuantumStatus> {
        identify(raw).map(|a| a.status)
    }

    /// C1-F1: openssl-ciphers(1), "CIPHER SUITE NAMES": a name without a key
    /// exchange means RSA. The names of TLS 1.3 have none on purpose.
    #[test]
    fn openssl_suites_without_a_prefix_use_rsa() {
        assert_eq!(names("AES256-GCM-SHA384"), ["RSA", "AES-256-GCM"]);
        assert_eq!(names("AES128-SHA"), ["RSA", "AES-128", "HMAC-SHA-1"]);
        assert_eq!(names("RC4-MD5"), ["RSA", "RC4", "HMAC-MD5"]);
        assert_eq!(names("NULL-SHA256"), ["RSA", "NULL cipher"]);
        assert_eq!(names("AES256-CCM"), ["RSA", "AES-256-CCM"]);
        assert_eq!(names("CAMELLIA256-SHA256"), ["RSA", "Camellia-256"]);
        assert_eq!(names("ADH-AES256-GCM-SHA384"), ["FFDH", "AES-256-GCM"]);
        assert_eq!(names("AECDH-AES256-SHA"), ["ECDH", "AES-256", "HMAC-SHA-1"]);
        assert_eq!(names("DH-DSS-AES256-GCM-SHA384"), ["FFDH", "DSA", "AES-256-GCM"]);
        assert_eq!(names("SRP-RSA-AES-256-CBC-SHA"), ["SRP", "RSA", "AES-256-CBC", "HMAC-SHA-1"]);
        // PSK needs no public key.
        assert_eq!(names("PSK-AES256-GCM-SHA384"), ["AES-256-GCM"]);
        // Not suites: TLS 1.3, SSH, Kerberos, EVP and plain cipher names.
        for (n, want) in [
            ("TLS_AES_128_CCM_8_SHA256", "AES-128-CCM"),
            ("aes256-gcm@openssh.com", "AES-256-GCM"),
            ("aes-256-cbc-hmac-sha256", "AES-256-CBC"),
            ("aes256-cts-hmac-sha384-192", "AES-256"),
            ("AES-256-GCM", "AES-256-GCM"),
        ] {
            assert_eq!(names(n), [want], "{n}");
        }
        // In lower case it could be an IPsec proposal, so it is not RSA; a
        // cipher list says which it is.
        assert_eq!(names("aes256-sha256"), ["Unrecognised key exchange", "AES-256"]);
        let list: Vec<String> = identify_suite("aes256-sha256").into_iter().map(|a| a.name).collect();
        assert_eq!(list, ["RSA", "AES-256"]);
    }

    /// C1-F2: SSL_CTX_set1_groups_list(3) of OpenSSL 3.5.
    #[test]
    fn openssl_group_lists() {
        let read = |raw: &str| tls_group_list(raw).names.join(" ");
        assert_eq!(read("X25519MLKEM768 / X25519"), "X25519MLKEM768 X25519");
        assert_eq!(read("?*X25519MLKEM768 / ?*X25519:?secp256r1"), "X25519MLKEM768 X25519 secp256r1");
        assert_eq!(read("DEFAULT:-X25519MLKEM768"), "X25519 secp256r1 X448 secp384r1 secp521r1 ffdhe2048 ffdhe3072");
        // Removal by another spelling, of what is not there, and an add after it.
        assert_eq!(read("P-256:X448:-prime256v1:-ffdhe2048"), "X448");
        assert_eq!(read("X25519:-X25519:X25519"), "X25519");
        assert_eq!(read("X25519:*DEFAULT").split(' ').filter(|n| *n == "X25519").count(), 1);
        // An unknown group is not taken for another unknown group.
        assert_eq!(read("fooA:fooB:-fooA"), "fooB");
        // DEFAULT takes no other prefix.
        assert_eq!(tls_group_list("X25519:-DEFAULT:?DEFAULT:*").not_read, ["-DEFAULT", "?DEFAULT", "*"]);
        assert_eq!(names("DEFAULT:-X25519MLKEM768")[0], "X25519");
        assert_eq!(names("X25519MLKEM768 / X25519"), ["X25519MLKEM768", "X25519"]);
    }

    /// Lines of scanned files reach these functions.
    #[test]
    fn long_input_is_read_in_linear_time() {
        let start = std::time::Instant::now();
        let mut groups: String = (0..20_000).map(|i| format!("g{i}:")).collect();
        groups.extend((0..20_000).map(|i| format!("-g{i}:")));
        assert!(tls_group_list(&groups).names.is_empty());
        assert_eq!(status(&"sha256".repeat(20_000)), Some(QuantumStatus::QuantumResistant));
        assert!(identify(&"x".repeat(200_000)).is_none());
        assert!(start.elapsed().as_secs() < 30, "{:?}", start.elapsed());
    }

    /// C1-F3: a digest never speaks for a public-key part that is not
    /// understood.
    #[test]
    fn an_unknown_public_key_part_is_not_the_digest() {
        for n in ["SHA256withFOO", "FOOwithSHA256", "gss-foo-sha256-abc", "Noise_XX_foo_SHA256", "fooSHA512", "SHA-256 mit Unbekannt"] {
            let found = identify_all(n);
            assert!(!found.is_empty() && found.iter().all(|a| a.status == QuantumStatus::Unknown), "{n}: {found:?}");
        }
        for n in [
            "gss-group14-sha256-toWM5Slw5Ew8Mqkay+al2g==",
            "ECCDHwithSHA384KDF",
            "SHA256withSM2",
            "ECIESwithSHA256",
            "sha256RSA",
            "SHA-256 with RSA",
        ] {
            assert_eq!(status(n), Some(QuantumStatus::QuantumVulnerable), "{n}");
        }
        assert_eq!(names("DSAWithSHA256"), ["DSA"]);
        assert_eq!(names("NONEwithDSA"), ["DSA"]);
        // What is broken in a name that is not understood is still reported.
        assert_eq!(names("SHA1withFOO"), ["SHA-1", "Unrecognised algorithm name"]);
        assert_eq!(names("HMAC_SHA1_FOR_LEGACY_USE_ONLY"), ["HMAC-SHA-1"]);
        assert_eq!(names("CurveP384"), ["ECDH-P384"], "Go, crypto/tls");
        assert_eq!(identify("ML-KEM-768-foo").unwrap().status, QuantumStatus::Unknown);
    }

    /// C1-F4, C1-F5, C1-F6.
    #[test]
    fn single_des_and_macs() {
        assert_eq!(names("EDH-RSA-DES-CBC-SHA"), ["FFDH", "RSA", "DES", "HMAC-SHA-1"]);
        assert_eq!(status("PBKDF2WithHmacSHA1"), Some(QuantumStatus::ReducedMargin));
        assert_eq!(status("HKDF-SHA1"), Some(QuantumStatus::ReducedMargin));
        assert_eq!(status("umac-128-etm@openssh.com"), Some(QuantumStatus::ReducedMargin));
    }

    /// C1-F7: the drafts are not the FIPS algorithms.
    #[test]
    fn drafts_keep_their_names() {
        for (n, want) in [
            ("Kyber768", "Kyber768"),
            ("dilithium3", "Dilithium3"),
            ("sphincs+-sha256-192f", "SPHINCS+-SHA2-192f"),
            ("X25519Kyber768Draft00", "X25519Kyber768Draft00"),
        ] {
            let a = identify(n).unwrap();
            assert_eq!((a.name.as_str(), a.status, a.oid), (want, QuantumStatus::ReducedMargin, None), "{n}");
        }
        for (n, want) in [("ML-KEM", "ML-KEM"), ("ML-DSA", "ML-DSA"), ("ML-KEM-999", "ML-KEM")] {
            let a = identify(n).unwrap();
            assert_eq!((a.name.as_str(), a.parameter_set, a.oid, a.nist_quantum_level), (want, None, None, 0), "{n}");
        }
    }

    /// C1-F8, C1-F9, C1-F10.
    #[test]
    fn older_names_and_truncated_digests() {
        for n in ["EC", "ElGamal", "XDH", "DiffieHellman"] {
            assert_eq!(status(n), Some(QuantumStatus::QuantumVulnerable), "{n}");
        }
        for n in ["MD2", "RC2", "SHA", "RIPEMD160", "IDEA", "CAST5", "secp192r1"] {
            assert_eq!(status(n), Some(QuantumStatus::ClassicallyBroken), "{n}");
        }
        assert_eq!(names("SHA"), ["SHA-1"]);
        let level = |n: &str| identify(n).unwrap().nist_quantum_level;
        assert_eq!((names("SHA-512/256"), level("SHA-512/256")), (vec!["SHA-512/256".to_string()], 2));
        assert_eq!((names("SHA-512/224"), level("SHA-512/224")), (vec!["SHA-512/224".to_string()], 0));
        assert_eq!((level("SHA-224"), level("SHA3-224")), (0, 0));
        assert_eq!(status("SHAKE128"), Some(QuantumStatus::ReducedMargin));
        assert_eq!(status("SHA-256/64"), Some(QuantumStatus::Unknown));
    }

    /// C1-F12.
    #[test]
    fn hybrids_keep_their_classical_half() {
        assert_eq!(names("p521_mlkem1024"), ["Hybrid-EC-MLKEM1024"]);
        assert_eq!(names("ecdsa-p256-mldsa44"), ["ML-DSA-44+ECDSA-P256"]);
        assert_eq!(status("mldsa65_rsa3072"), Some(QuantumStatus::Hybrid));
        assert_eq!(names("brainpoolP256t1"), ["ECDH-brainpoolP256t1"]);
        assert_eq!(names("P-256K"), ["ECDH-secp256k1"]);
        assert_eq!(names("curveSM2"), ["ECDH-sm2p256v1"]);
    }

    /// U6-F11: a name that only contains the name of a hybrid or a composite
    /// is not one; every word of it has to be understood.
    #[test]
    fn a_look_alike_of_a_hybrid_is_unknown() {
        let safe = |raw: &str| identify_all(raw).iter().any(|a| a.status.is_pq_safe());
        for name in ["X25519MLKEM768", "SecP384r1MLKEM1024", "sntrup761x25519-sha512@openssh.com", "MLDSA65-ECDSA-P256-SHA512"] {
            assert!(safe(name), "{name}");
        }
        for name in [
            "notX25519MLKEM768",
            "NoMLKEM1024",
            "X25519MLKEM768-broken",
            "fake-sntrup761x25519-sha512",
            "sntrup761x25519-sha512-broken",
            "notMLDSA65-ECDSA-P256-SHA512",
            "X25519MLKEM768-r3",
        ] {
            assert!(!safe(name), "{name}");
            assert!(!identify_all(name).is_empty(), "{name} is still reported");
        }
        // Kyber's third round, as AWS and Open Quantum Safe shipped it.
        assert_eq!(names("x25519-kyber-512r3-sha256-d00@amazon.com"), ["Hybrid-X25519-Kyber512"]);
    }

    /// C1-F15: SP 800-56B Rev. 2, Table 4.
    #[test]
    fn classical_strength_of_rsa() {
        assert_eq!(rsa(Some(4096)).classical_bits, Some(152));
        assert_eq!(rsa(Some(8192)).classical_bits, Some(200));
        assert_eq!(rsa(Some(3072)).classical_bits, Some(128));
    }

    /// U1-F3: the RSA OIDs of MD2 and MD4.
    #[test]
    fn oids_name_their_digest() {
        let of = |oid: &str| from_oid(oid).unwrap().into_iter().map(|a| a.name).collect::<Vec<_>>();
        assert_eq!(of("1.2.840.113549.1.1.2"), ["RSA", "MD2"]);
        assert_eq!(of("1.2.840.113549.1.1.3"), ["RSA", "MD4"]);
        assert_eq!(of("1.3.14.3.2.29"), ["RSA", "SHA-1"]);
        assert_eq!(hash_from_oid("1.3.14.3.2.26").unwrap().name, "SHA-1");
        assert!(hash_from_oid("1.2.3").is_none());
    }

    #[test]
    fn unknown_names_are_ignored() {
        assert!(identify("banana").is_none());
        assert!(identify("").is_none());
    }
}
