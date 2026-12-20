//! Algorithm taxonomy: what an algorithm is, how strong it is classically,
//! and what a cryptographically relevant quantum computer (CRQC) does to it.
//!
//! This module never performs cryptography. It only classifies names that
//! appear in code, configuration, certificates and manifests.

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
    /// Standardised post-quantum algorithm, or symmetric/hash primitive with
    /// adequate margin against Grover-type attacks.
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
    /// NIST PQC security category 1-5; 0 means no quantum security.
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
        matches!(self.family, Family::Rsa | Family::Dsa | Family::Dh | Family::Ecdsa | Family::Ecdh | Family::EdDsa | Family::Xdh)
    }
}

// ---------------------------------------------------------------------------
// Constructors for specific algorithms
// ---------------------------------------------------------------------------

pub fn rsa(bits: Option<u32>) -> Algorithm {
    match bits {
        Some(b) => {
            let classical = rsa_classical_bits(b);
            let status = if b < 2048 { QuantumStatus::ClassicallyBroken } else { QuantumStatus::QuantumVulnerable };
            Algorithm::new(format!("RSA-{b}"), Family::Rsa, Primitive::Pke, status)
                .params(b.to_string())
                .bits(classical)
                .oid("1.2.840.113549.1.1.1")
        }
        None => Algorithm::new("RSA", Family::Rsa, Primitive::Pke, QuantumStatus::QuantumVulnerable).oid("1.2.840.113549.1.1.1"),
    }
}

/// NIST SP 800-57 Part 1 comparable strengths (4096 interpolated).
fn rsa_classical_bits(bits: u32) -> u16 {
    match bits {
        0..=1023 => 0,
        1024..=2047 => 80,
        2048..=3071 => 112,
        3072..=4095 => 128,
        4096..=7679 => 140,
        7680..=15359 => 192,
        _ => 256,
    }
}

pub fn dsa() -> Algorithm {
    // FIPS 186-5 no longer approves DSA for signature generation.
    Algorithm::new("DSA", Family::Dsa, Primitive::Signature, QuantumStatus::ClassicallyBroken).oid("1.2.840.10040.4.1")
}

pub fn dh(bits: Option<u32>) -> Algorithm {
    match bits {
        Some(b) => {
            let status = if b < 2048 { QuantumStatus::ClassicallyBroken } else { QuantumStatus::QuantumVulnerable };
            Algorithm::new(format!("FFDH-{b}"), Family::Dh, Primitive::KeyAgree, status).params(b.to_string()).bits(rsa_classical_bits(b))
        }
        None => Algorithm::new("FFDH", Family::Dh, Primitive::KeyAgree, QuantumStatus::QuantumVulnerable),
    }
}

/// Canonical curve: (display, cdx curve name, classical bits, OID).
fn canonical_curve(raw: &str) -> Option<(&'static str, &'static str, u16, &'static str)> {
    let s = raw.to_ascii_lowercase().replace(['_', ' '], "-");
    let s = s.as_str();
    if s.contains("brainpoolp256r1") {
        return Some(("brainpoolP256r1", "brainpool/brainpoolP256r1", 128, "1.3.36.3.3.2.8.1.1.7"));
    }
    if s.contains("brainpoolp384r1") {
        return Some(("brainpoolP384r1", "brainpool/brainpoolP384r1", 192, "1.3.36.3.3.2.8.1.1.11"));
    }
    if s.contains("secp256k1") || s == "k256" || s == "k-256" {
        return Some(("secp256k1", "secg/secp256k1", 128, "1.3.132.0.10"));
    }
    if s.contains("p-256") || s.contains("p256") || s.contains("secp256r1") || s.contains("prime256v1") || s.contains("nistp256") {
        return Some(("P256", "nist/P-256", 128, "1.2.840.10045.3.1.7"));
    }
    if s.contains("p-384") || s.contains("p384") || s.contains("secp384r1") || s.contains("nistp384") {
        return Some(("P384", "nist/P-384", 192, "1.3.132.0.34"));
    }
    if s.contains("p-521") || s.contains("p521") || s.contains("secp521r1") || s.contains("nistp521") {
        return Some(("P521", "nist/P-521", 256, "1.3.132.0.35"));
    }
    if s.contains("p-224") || s.contains("p224") || s.contains("secp224r1") {
        return Some(("P224", "nist/P-224", 112, "1.3.132.0.33"));
    }
    None
}

pub fn ecdsa(curve: Option<&str>) -> Algorithm {
    match curve.and_then(canonical_curve) {
        Some((disp, cdx, bits, _)) => {
            Algorithm::new(format!("ECDSA-{disp}"), Family::Ecdsa, Primitive::Signature, QuantumStatus::QuantumVulnerable)
                .curve(cdx)
                .bits(bits)
                .oid("1.2.840.10045.2.1")
        }
        None => Algorithm::new("ECDSA", Family::Ecdsa, Primitive::Signature, QuantumStatus::QuantumVulnerable).oid("1.2.840.10045.2.1"),
    }
}

pub fn ecdh(curve: Option<&str>) -> Algorithm {
    match curve.and_then(canonical_curve) {
        Some((disp, cdx, bits, _)) => {
            Algorithm::new(format!("ECDH-{disp}"), Family::Ecdh, Primitive::KeyAgree, QuantumStatus::QuantumVulnerable)
                .curve(cdx)
                .bits(bits)
        }
        None => Algorithm::new("ECDH", Family::Ecdh, Primitive::KeyAgree, QuantumStatus::QuantumVulnerable),
    }
}

/// An EC public key whose use (ECDSA vs ECDH) is unknown, e.g. a certificate SPKI.
pub fn ec_public_key(curve_oid_or_name: &str) -> Algorithm {
    let by_oid = match curve_oid_or_name {
        "1.2.840.10045.3.1.7" => Some("P-256"),
        "1.3.132.0.34" => Some("P-384"),
        "1.3.132.0.35" => Some("P-521"),
        "1.3.132.0.10" => Some("secp256k1"),
        "1.3.132.0.33" => Some("P-224"),
        _ => None,
    };
    let mut a = ecdsa(Some(by_oid.unwrap_or(curve_oid_or_name)));
    if a.curve.is_none() {
        a.name = "EC".into();
    }
    a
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

pub fn ml_kem(set: u16) -> Algorithm {
    let (level, bits, oid) = match set {
        512 => (1, 128, "2.16.840.1.101.3.4.4.1"),
        1024 => (5, 256, "2.16.840.1.101.3.4.4.3"),
        _ => (3, 192, "2.16.840.1.101.3.4.4.2"),
    };
    let set = if matches!(set, 512 | 768 | 1024) { set } else { 768 };
    Algorithm::new(format!("ML-KEM-{set}"), Family::MlKem, Primitive::Kem, QuantumStatus::QuantumResistant)
        .params(set.to_string())
        .bits(bits)
        .level(level)
        .oid(oid)
}

pub fn ml_dsa(set: u16) -> Algorithm {
    let (level, bits, oid) = match set {
        44 => (2, 128, "2.16.840.1.101.3.4.3.17"),
        87 => (5, 256, "2.16.840.1.101.3.4.3.19"),
        _ => (3, 192, "2.16.840.1.101.3.4.3.18"),
    };
    let set = if matches!(set, 44 | 65 | 87) { set } else { 65 };
    Algorithm::new(format!("ML-DSA-{set}"), Family::MlDsa, Primitive::Signature, QuantumStatus::QuantumResistant)
        .params(set.to_string())
        .bits(bits)
        .level(level)
        .oid(oid)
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

pub fn fn_dsa(set: u16) -> Algorithm {
    let level = if set >= 1024 { 5 } else { 1 };
    Algorithm::new(format!("FN-DSA-{set}"), Family::FnDsa, Primitive::Signature, QuantumStatus::QuantumResistant)
        .params(set.to_string())
        .level(level)
}

pub fn hybrid_kem(name: &str, level: u8) -> Algorithm {
    Algorithm::new(name, Family::HybridKem, Primitive::Kem, QuantumStatus::Hybrid).level(level)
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
        224 => (QuantumStatus::ReducedMargin, 1, 112, "2.16.840.1.101.3.4.2.4"),
        384 => (QuantumStatus::QuantumResistant, 4, 192, "2.16.840.1.101.3.4.2.2"),
        512 => (QuantumStatus::QuantumResistant, 5, 256, "2.16.840.1.101.3.4.2.3"),
        _ => (QuantumStatus::QuantumResistant, 2, 128, "2.16.840.1.101.3.4.2.1"),
    };
    let bits = if matches!(bits, 224 | 256 | 384 | 512) { bits } else { 256 };
    Algorithm::new(format!("SHA-{bits}"), Family::Sha2, Primitive::Hash, status).params(bits.to_string()).bits(cbits).level(level).oid(oid)
}

pub fn sha3(bits: u16) -> Algorithm {
    let level = match bits {
        224 => 1,
        384 => 4,
        512 => 5,
        _ => 2,
    };
    let status = if bits == 224 { QuantumStatus::ReducedMargin } else { QuantumStatus::QuantumResistant };
    Algorithm::new(format!("SHA3-{bits}"), Family::Sha3, Primitive::Hash, status).params(bits.to_string()).bits(bits / 2).level(level)
}

pub fn shake(bits: u16) -> Algorithm {
    Algorithm::new(format!("SHAKE{bits}"), Family::Sha3, Primitive::Xof, QuantumStatus::QuantumResistant)
        .params(bits.to_string())
        .bits(bits)
        .level(if bits >= 256 { 5 } else { 1 })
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

fn unknown(name: &str, family: Family, primitive: Primitive) -> Algorithm {
    Algorithm::new(name, family, primitive, QuantumStatus::Unknown)
}

/// A signature whose algorithm is decided by the key at runtime (e.g. Node's
/// `createSign('SHA256')`), so it cannot be classified statically.
pub fn key_dependent_signature() -> Algorithm {
    unknown("Signature (key-dependent)", Family::Other, Primitive::Signature)
}

// ---------------------------------------------------------------------------
// Name identification
// ---------------------------------------------------------------------------

fn first_number(s: &str) -> Option<u32> {
    let mut digits = String::new();
    for c in s.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
        } else if !digits.is_empty() {
            break;
        }
    }
    digits.parse().ok()
}

/// Extract an RSA modulus size: a number that follows `rsa` directly or
/// after one separator (`rsa2048`, `rsa-4096`, `rsa:3072`). Any other number
/// in the name is not a key size: in `rsa/ecb/oaepwithsha-512...` and
/// `rsa-sha512` it is the digest size (DA-5).
fn rsa_key_bits(s: &str) -> Option<u32> {
    s.match_indices("rsa").find_map(|(i, _)| {
        let rest = &s[i + 3..];
        let rest = rest.strip_prefix(['-', ':', '/', ' ']).unwrap_or(rest);
        let digits = &rest[..rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len())];
        digits.parse().ok().filter(|b| *b >= 512)
    })
}

/// Extract the AES key size, accepting `aes128`, `aes-256`, `aes_192`.
fn aes_key_bits(s: &str) -> Option<u16> {
    let idx = s.find("aes")?;
    let rest = s[idx + 3..].trim_start_matches(['-', '_']);
    if rest.starts_with("128") {
        Some(128)
    } else if rest.starts_with("192") {
        Some(192)
    } else if rest.starts_with("256") {
        Some(256)
    } else {
        None
    }
}

fn aes_mode(s: &str) -> Option<&'static str> {
    for m in ["gcm-siv", "gcm", "ccm", "cbc", "ecb", "ctr", "cfb", "ofb", "ocb", "siv", "xts", "kw"] {
        let hit = s.split(|c: char| !c.is_ascii_alphanumeric() && c != '-').any(|tok| tok == m)
            || s.contains(&format!("-{m}"))
            || s.contains(&format!("/{m}"))
            || s.contains(&format!("_{m}"))
            || s.ends_with(m);
        if hit {
            return Some(m);
        }
    }
    None
}

fn sha2_bits(s: &str) -> Option<u16> {
    for (pat, bits) in [
        ("sha512", 512u16),
        ("sha-512", 512),
        ("sha2-512", 512),
        ("sha384", 384),
        ("sha-384", 384),
        ("sha2-384", 384),
        ("sha256", 256),
        ("sha-256", 256),
        ("sha2-256", 256),
        ("sha224", 224),
        ("sha-224", 224),
        ("sha2-224", 224),
    ] {
        if s.contains(pat) {
            return Some(bits);
        }
    }
    None
}

/// The SHA-3 output size named in `s`, if `s` names SHA-3: `sha3` followed
/// by a non-digit (`sha3-256`, `sha3`) or by a SHA-3 size written without a
/// separator (`sha3256`). `sha384` is SHA-2-384, not a "SHA3-84" (DA-4).
fn sha3_in(s: &str) -> Option<u16> {
    for (i, _) in s.match_indices("sha3") {
        let rest = &s[i + 4..];
        let digits = &rest[..rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len())];
        match digits {
            "" => return Some(first_number(rest).map(|n| n as u16).unwrap_or(256)),
            "224" | "256" | "384" | "512" => return digits.parse().ok(),
            _ => {}
        }
    }
    None
}

fn hash_in(s: &str) -> Option<Algorithm> {
    if let Some(bits) = sha3_in(s) {
        return Some(sha3(bits));
    }
    if let Some(b) = sha2_bits(s) {
        return Some(sha2(b));
    }
    if s.contains("sha1") || s.contains("sha-1") {
        return Some(sha1());
    }
    if s.contains("md5") {
        return Some(md5());
    }
    None
}

/// Identify every algorithm named in `raw`.
///
/// Handles plain names (`RSA-2048`, `secp256k1`, `ML-KEM-768`), JCA strings
/// (`SHA256withECDSA`, `AES/ECB/PKCS5Padding`), OpenSSL / IANA TLS cipher
/// suites (`ECDHE-RSA-AES128-GCM-SHA256`, `TLS_AES_256_GCM_SHA384`), TLS
/// group names (`X25519MLKEM768`), SSH algorithm names
/// (`curve25519-sha256`, `sntrup761x25519-sha512@openssh.com`) and JOSE
/// identifiers (`RS256`, `ES256K`, `EdDSA`).
pub fn identify_all(raw: &str) -> Vec<Algorithm> {
    let s = raw.trim().trim_matches(|c| c == '"' || c == '\'').to_ascii_lowercase().replace('_', "-");
    let s = s.as_str();
    if s.is_empty() {
        return vec![];
    }

    // --- Post-quantum and hybrid (check first: names embed classical curves) ---
    if s.contains("mlkem") || s.contains("ml-kem") || s.contains("kyber") {
        let set = if s.contains("1024") {
            1024
        } else if s.contains("512") {
            512
        } else {
            768
        };
        let classical = s.contains("x25519")
            || s.contains("secp256r1")
            || s.contains("p256")
            || s.contains("secp384r1")
            || s.contains("p384")
            || s.contains("x448");
        if classical {
            let name = if s.contains("x25519") && set == 768 {
                "X25519MLKEM768".to_string()
            } else if (s.contains("secp256r1") || s.contains("p256")) && set == 768 {
                "SecP256r1MLKEM768".to_string()
            } else if (s.contains("secp384r1") || s.contains("p384")) && set == 1024 {
                "SecP384r1MLKEM1024".to_string()
            } else {
                format!("Hybrid-{}-MLKEM{}", if s.contains("x25519") { "X25519" } else { "EC" }, set)
            };
            let level = match set {
                512 => 1,
                1024 => 5,
                _ => 3,
            };
            return vec![hybrid_kem(&name, level)];
        }
        return vec![ml_kem(set)];
    }
    if s.contains("sntrup761x25519") {
        return vec![hybrid_kem("sntrup761x25519-sha512", 1)];
    }
    if s.contains("ml-dsa") || s.contains("mldsa") || s.contains("dilithium") {
        let n = first_number(&s[s.find("dsa").or_else(|| s.find("dilithium")).unwrap()..]).unwrap_or(65);
        let set = match n {
            2 | 44 => 44,
            5 | 87 => 87,
            _ => 65,
        };
        return vec![ml_dsa(set)];
    }
    if s.contains("slh-dsa") || s.contains("slhdsa") || s.contains("sphincs") {
        return vec![slh_dsa(slh_param(s).as_deref())];
    }
    if s.contains("falcon") || s.contains("fn-dsa") {
        return vec![fn_dsa(if s.contains("1024") { 1024 } else { 512 })];
    }

    // --- JCA "XwithY" signature strings ---
    if let Some(pos) = s.find("with") {
        let (left, right) = (&s[..pos], &s[pos + 4..]);
        let mut out = Vec::new();
        if right.starts_with("rsa") {
            out.push(rsa(None));
        } else if right.starts_with("ecdsa") {
            out.push(ecdsa(None));
        } else if right.starts_with("dsa") {
            out.push(dsa());
        } else if right.starts_with("ed25519") {
            out.push(ed25519());
        }
        if !out.is_empty() {
            if let Some(h) = hash_in(left) {
                if h.status == QuantumStatus::ClassicallyBroken {
                    out.push(h);
                }
            }
            return out;
        }
    }

    // --- JOSE / JWT algorithm identifiers ---
    match s {
        "rs256" | "rs384" | "rs512" | "ps256" | "ps384" | "ps512" => return vec![rsa(None)],
        "es256" => return vec![ecdsa(Some("P-256"))],
        "es384" => return vec![ecdsa(Some("P-384"))],
        "es512" => return vec![ecdsa(Some("P-521"))],
        "es256k" => return vec![ecdsa(Some("secp256k1"))],
        "eddsa" | "ed25519" => return vec![ed25519()],
        "ed448" => return vec![ed448()],
        "hs256" => return vec![hmac(&sha2(256))],
        "hs384" => return vec![hmac(&sha2(384))],
        "hs512" => return vec![hmac(&sha2(512))],
        _ => {}
    }

    // --- SSH key-exchange / host-key names ---
    if s.starts_with("curve25519-sha256") {
        return vec![x25519()];
    }
    if s.starts_with("curve448-sha512") {
        return vec![x448()];
    }
    if let Some(rest) = s.strip_prefix("ecdh-sha2-") {
        return vec![ecdh(Some(rest))];
    }
    if s.starts_with("diffie-hellman-group") {
        let bits = if s.starts_with("diffie-hellman-group1-") {
            Some(1024)
        } else if s.starts_with("diffie-hellman-group14") {
            Some(2048)
        } else if s.starts_with("diffie-hellman-group16") {
            Some(4096)
        } else if s.starts_with("diffie-hellman-group18") {
            Some(8192)
        } else {
            None // group-exchange: size negotiated at runtime
        };
        let mut out = vec![dh(bits)];
        if s.ends_with("-sha1") {
            out.push(sha1());
        }
        return out;
    }
    if s.starts_with("ecdsa-sha2-") || s.starts_with("sk-ecdsa-sha2-") {
        return vec![ecdsa(Some(s))];
    }
    if s == "ssh-ed25519" || s.starts_with("sk-ssh-ed25519") || s.starts_with("ssh-ed25519-cert") {
        return vec![ed25519()];
    }
    if s == "ssh-ed448" {
        return vec![ed448()];
    }
    if s == "ssh-rsa" || s.starts_with("rsa-sha2-") || s.starts_with("ssh-rsa-cert") {
        let mut out = vec![rsa(None)];
        if s == "ssh-rsa" {
            out.push(sha1());
        }
        return out;
    }
    if s == "ssh-dss" {
        return vec![dsa()];
    }
    if s.starts_with("ffdhe") {
        return vec![dh(first_number(s))];
    }
    if s.starts_with("modp") {
        return vec![dh(first_number(s))];
    }

    // --- TLS cipher suites (OpenSSL and IANA spellings) ---
    let legacy_suite = s.matches('-').count() >= 2
        && (s.ends_with("-sha") || s.ends_with("-md5"))
        && (s.contains("des") || s.contains("rc4") || s.contains("aes") || s.contains("camellia"));
    if legacy_suite
        || s.starts_with("tls-")
        || s.matches('-').count() >= 2
            && (s.contains("ecdhe") || s.contains("dhe-") || s.contains("-rsa-") || s.starts_with("rsa-") || s.starts_with("ecdhe"))
            && !s.starts_with("rsa-sha2")
    {
        let parsed = parse_cipher_suite(s);
        if !parsed.is_empty() {
            return parsed;
        }
    }

    // --- Plain classical public-key names ---
    if s.contains("ed25519") {
        return vec![ed25519()];
    }
    if s.contains("ed448") {
        return vec![ed448()];
    }
    if s.contains("x25519") || s.contains("curve25519") {
        return vec![x25519()];
    }
    if s.contains("x448") || s.contains("curve448") {
        return vec![x448()];
    }
    if s.contains("ecdsa") {
        return vec![ecdsa(Some(s))];
    }
    if s.contains("ecdh") {
        return vec![ecdh(Some(s))];
    }
    if canonical_curve(s).is_some() && !s.contains("aes") {
        // A bare curve name; most often an ECDHE group in TLS/SSH config.
        return vec![ecdh(Some(s))];
    }
    if s.starts_with("rsa") || s.contains("-rsa") || s.contains("rsaencryption") || s == "rsa" {
        let bits = rsa_key_bits(s);
        let mut out = vec![rsa(bits)];
        if let Some(h) = hash_in(s) {
            if h.status == QuantumStatus::ClassicallyBroken {
                out.push(h);
            }
        }
        return out;
    }
    if s == "dsa" || s.starts_with("dsa-") {
        return vec![dsa()];
    }
    if s == "dh" || s == "dhe" || s == "diffiehellman" || s == "diffie-hellman" {
        return vec![dh(None)];
    }

    // --- Symmetric ciphers ---
    if s.contains("chacha20") {
        return vec![chacha20_poly1305()];
    }
    if s.contains("aes") {
        return vec![aes(aes_key_bits(s), aes_mode(s))];
    }
    if s.contains("3des")
        || s.contains("des-ede3")
        || s.contains("desede")
        || s.contains("triple-des")
        || s.contains("tripledes")
        || s.contains("des3")
    {
        return vec![triple_des()];
    }
    if s == "des" || s.starts_with("des-") || s.starts_with("des/") || s.starts_with("des.") || s == "descbc" {
        return vec![des()];
    }
    if s.contains("rc4") || s.contains("arcfour") {
        return vec![rc4()];
    }
    if s.contains("blowfish") || s.starts_with("bf-") {
        return vec![blowfish()];
    }

    // --- MACs ---
    if let Some(rest) = s.strip_prefix("hmac") {
        let rest = rest.trim_start_matches(['-', '/']);
        if let Some(h) = hash_in(rest) {
            return vec![hmac(&h)];
        }
        if rest.starts_with("md5") {
            return vec![hmac(&md5())];
        }
        return vec![unknown("HMAC", Family::Hmac, Primitive::Mac)];
    }
    if s.starts_with("umac-64") {
        let mut a = unknown("UMAC-64", Family::Other, Primitive::Mac);
        a.status = QuantumStatus::ReducedMargin;
        return vec![a];
    }
    if s.starts_with("umac-128") {
        let mut a = unknown("UMAC-128", Family::Other, Primitive::Mac);
        a.status = QuantumStatus::QuantumResistant;
        return vec![a];
    }

    // --- Hashes / XOFs ---
    if s.starts_with("shake128") || s == "shake-128" {
        return vec![shake(128)];
    }
    if s.starts_with("shake256") || s == "shake-256" {
        return vec![shake(256)];
    }
    if s.contains("md4") {
        return vec![md4()];
    }
    if s.contains("blake2") || s.contains("blake3") {
        let mut a = unknown(if s.contains("blake3") { "BLAKE3" } else { "BLAKE2" }, Family::Blake, Primitive::Hash);
        a.status = QuantumStatus::QuantumResistant;
        return vec![a];
    }
    if let Some(h) = hash_in(s) {
        return vec![h];
    }
    if s.contains("pbkdf2") || s.contains("hkdf") || s.contains("scrypt") || s.contains("argon2") {
        let mut a = unknown(&raw.trim().to_ascii_uppercase(), Family::Kdf, Primitive::Kdf);
        a.status = QuantumStatus::QuantumResistant;
        return vec![a];
    }

    vec![]
}

/// Identify the primary algorithm named in `raw`.
pub fn identify(raw: &str) -> Option<Algorithm> {
    identify_all(raw).into_iter().next()
}

fn slh_param(s: &str) -> Option<String> {
    let hash = if s.contains("shake") {
        "SHAKE"
    } else if s.contains("sha2") || s.contains("sha256") {
        "SHA2"
    } else {
        return None;
    };
    let size = ["128", "192", "256"].into_iter().find(|n| s.contains(n))?;
    let variant = if s.ends_with('f') || s.contains(&format!("{size}f")) { "f" } else { "s" };
    Some(format!("{hash}-{size}{variant}"))
}

/// Parse a TLS cipher suite into its key exchange, authentication, cipher and
/// MAC components. TLS 1.3 suites (`TLS_AES_128_GCM_SHA256`) carry only the
/// AEAD and hash; key exchange is negotiated separately via groups.
fn parse_cipher_suite(s: &str) -> Vec<Algorithm> {
    let s = s.trim_start_matches("tls-");
    let parts: Vec<&str> = s.split(['-']).filter(|p| !p.is_empty()).collect();
    let mut out = Vec::new();
    let has = |t: &str| parts.contains(&t);

    // Key exchange
    if has("ecdhe") || has("ecdh") {
        out.push(ecdh(None));
    } else if has("dhe") || has("dh") || has("edh") {
        out.push(dh(None));
    } else if has("rsa") && !has("with") {
        // Static RSA key transport (no forward secrecy) when RSA is the first token.
        if parts.first() == Some(&"rsa") {
            out.push(rsa(None));
        }
    }
    // Authentication
    if has("ecdsa") {
        out.push(ecdsa(None));
    } else if has("rsa") && !out.iter().any(|a| a.family == Family::Rsa) {
        out.push(rsa(None));
    }
    // Bulk cipher
    let joined = parts.join("-");
    if joined.contains("chacha20") {
        out.push(chacha20_poly1305());
    } else if joined.contains("aes") {
        out.push(aes(aes_key_bits(&joined), aes_mode(&joined)));
    } else if joined.contains("3des") || joined.contains("des-cbc3") || joined.contains("des-ede3") {
        out.push(triple_des());
    } else if joined.contains("rc4") {
        out.push(rc4());
    }
    // MAC / PRF hash: only report it when it is weak.
    if parts.last() == Some(&"sha") || parts.last() == Some(&"sha1") {
        out.push(sha1());
    } else if parts.last() == Some(&"md5") {
        out.push(md5());
    }
    out
}

/// Map an X.509 / PKIX signature or key algorithm OID to an algorithm.
pub fn from_oid(oid: &str) -> Option<Vec<Algorithm>> {
    let v = match oid {
        // RSA
        "1.2.840.113549.1.1.1" => vec![rsa(None)],
        "1.2.840.113549.1.1.4" => vec![rsa(None), md5()],
        "1.2.840.113549.1.1.5" => vec![rsa(None), sha1()],
        "1.2.840.113549.1.1.10" | "1.2.840.113549.1.1.11" | "1.2.840.113549.1.1.12" | "1.2.840.113549.1.1.13" | "1.2.840.113549.1.1.14" => {
            vec![rsa(None)]
        }
        // ECDSA
        "1.2.840.10045.4.1" => vec![ecdsa(None), sha1()],
        "1.2.840.10045.4.3.1" | "1.2.840.10045.4.3.2" | "1.2.840.10045.4.3.3" | "1.2.840.10045.4.3.4" => vec![ecdsa(None)],
        // DSA
        "1.2.840.10040.4.1" | "2.16.840.1.101.3.4.3.1" | "2.16.840.1.101.3.4.3.2" => vec![dsa()],
        "1.2.840.10040.4.3" => vec![dsa(), sha1()],
        // Edwards / Montgomery
        "1.3.101.110" => vec![x25519()],
        "1.3.101.111" => vec![x448()],
        "1.3.101.112" => vec![ed25519()],
        "1.3.101.113" => vec![ed448()],
        // ML-DSA (FIPS 204)
        "2.16.840.1.101.3.4.3.17" => vec![ml_dsa(44)],
        "2.16.840.1.101.3.4.3.18" => vec![ml_dsa(65)],
        "2.16.840.1.101.3.4.3.19" => vec![ml_dsa(87)],
        // ML-KEM (FIPS 203)
        "2.16.840.1.101.3.4.4.1" => vec![ml_kem(512)],
        "2.16.840.1.101.3.4.4.2" => vec![ml_kem(768)],
        "2.16.840.1.101.3.4.4.3" => vec![ml_kem(1024)],
        _ => {
            // SLH-DSA (FIPS 205): 2.16.840.1.101.3.4.3.20 .. .31
            let arc = oid.strip_prefix("2.16.840.1.101.3.4.3.")?;
            let n: u32 = arc.parse().ok()?;
            let set = match n {
                20 => "SHA2-128s",
                21 => "SHA2-128f",
                22 => "SHA2-192s",
                23 => "SHA2-192f",
                24 => "SHA2-256s",
                25 => "SHA2-256f",
                26 => "SHAKE-128s",
                27 => "SHAKE-128f",
                28 => "SHAKE-192s",
                29 => "SHAKE-192f",
                30 => "SHAKE-256s",
                31 => "SHAKE-256f",
                _ => return None,
            };
            vec![slh_dsa(Some(set))]
        }
    };
    Some(v)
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
            let a = hash_in(&n.to_ascii_lowercase().replace('_', "-")).unwrap();
            assert_eq!((a.name.as_str(), a.family), ("SHA-384", Family::Sha2), "{n}");
        }
        for (n, want) in
            [("sha3-384", "SHA3-384"), ("SHA3_256", "SHA3-256"), ("sha3256", "SHA3-256"), ("sha3", "SHA3-256"), ("sha3-512", "SHA3-512")]
        {
            assert_eq!(hash_in(&n.to_ascii_lowercase().replace('_', "-")).unwrap().name, want, "{n}");
        }
        assert!(hash_in("sha3842").is_none_or(|a| a.family != Family::Sha3));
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
        assert_eq!(identify("dilithium3").unwrap().name, "ML-DSA-65");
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
        assert_eq!(names("DES-CBC3-SHA"), ["3DES", "SHA-1"]);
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

    #[test]
    fn unknown_names_are_ignored() {
        assert!(identify("banana").is_none());
        assert!(identify("").is_none());
    }
}
