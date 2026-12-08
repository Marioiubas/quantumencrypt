//! The discovery data model: what was found, where, and with what confidence.

use crate::algorithm::Algorithm;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// What the cryptography is *used for*. This, not the algorithm alone,
/// decides which quantum threat applies:
///
/// * confidentiality uses (key establishment, encryption) are exposed to
///   *harvest now, decrypt later*: traffic recorded today is broken later;
/// * authentication uses (signatures) are exposed only while a vulnerable key
///   is still trusted after a CRQC exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Usage {
    /// Key agreement / key transport (TLS, SSH, VPN handshakes, key wrapping).
    KeyEstablishment,
    /// Encryption of data at rest or in transit.
    DataEncryption,
    /// Digital signatures for authentication (certificates, tokens, mTLS).
    Authentication,
    /// Signatures that authorise value transfer (payments, blockchain transactions).
    TransactionSigning,
    /// Code, firmware or document signing with long-lived verification needs.
    CodeOrDocumentSigning,
    /// Hashing / integrity.
    Integrity,
    /// Not determinable from the evidence.
    Unknown,
}

impl Usage {
    pub fn label(self) -> &'static str {
        match self {
            Usage::KeyEstablishment => "key-establishment",
            Usage::DataEncryption => "data-encryption",
            Usage::Authentication => "authentication",
            Usage::TransactionSigning => "transaction-signing",
            Usage::CodeOrDocumentSigning => "code-or-document-signing",
            Usage::Integrity => "integrity",
            Usage::Unknown => "unknown",
        }
    }

    /// True when the threat is retroactive (harvest now, decrypt later).
    pub fn is_confidentiality(self) -> bool {
        matches!(self, Usage::KeyEstablishment | Usage::DataEncryption)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord, JsonSchema)]
pub struct Location {
    /// Path relative to the scan root, with `/` separators.
    pub path: String,
    /// 1-based line number, when applicable.
    pub line: Option<usize>,
}

impl std::fmt::Display for Location {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.line {
            Some(l) => write!(f, "{}:{}", self.path, l),
            None => write!(f, "{}", self.path),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CertificateInfo {
    pub subject: String,
    pub issuer: String,
    /// RFC 3339.
    pub not_before: String,
    /// RFC 3339.
    pub not_after: String,
    /// Years from scan time until expiry; negative when already expired.
    pub remaining_years: f64,
    pub is_ca: bool,
    pub self_signed: bool,
    pub signature_algorithm: Option<Algorithm>,
    pub public_key_algorithm: Option<Algorithm>,
    /// Public key size in bits, where meaningful.
    pub public_key_bits: Option<u32>,
    pub format: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProtocolInfo {
    /// `tls` or `ssh`.
    pub protocol: String,
    /// The directive the evidence came from, e.g. `ssl_ecdh_curve`, `KexAlgorithms`.
    pub directive: String,
    /// Raw values offered by the configuration, in order.
    pub offered: Vec<String>,
    /// Whether any post-quantum or hybrid option is offered.
    pub pq_offered: bool,
    /// Whether any quantum-vulnerable option is still offered.
    pub classical_offered: bool,
    /// Protocol versions offered that are deprecated today (SSLv3, TLS 1.0/1.1).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub weak_versions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LibraryInfo {
    pub ecosystem: String,
    pub name: String,
    pub version: Option<String>,
    /// Package URL, when derivable.
    pub purl: Option<String>,
    pub description: String,
    /// The library is explicitly not intended to protect production data.
    pub experimental: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum KeyMaterialKind {
    PrivateKey,
    PublicKey,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum AssetKind {
    /// An algorithm used in code or configuration.
    Algorithm,
    /// An X.509 certificate.
    Certificate(Box<CertificateInfo>),
    /// A protocol configuration (TLS groups, SSH key exchange...).
    Protocol(ProtocolInfo),
    /// Key material found on disk. Private key *contents* are never read
    /// beyond the PEM/OpenSSH header line.
    KeyMaterial { kind: KeyMaterialKind, format: String },
    /// A cryptographic library dependency.
    Library(LibraryInfo),
}

impl AssetKind {
    pub fn label(&self) -> &'static str {
        match self {
            AssetKind::Algorithm => "algorithm",
            AssetKind::Certificate(_) => "certificate",
            AssetKind::Protocol(_) => "protocol",
            AssetKind::KeyMaterial { .. } => "key-material",
            AssetKind::Library(_) => "library",
        }
    }
}

/// A single discovered cryptographic asset occurrence.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Finding {
    pub asset: AssetKind,
    /// Primary algorithm, when one applies.
    pub algorithm: Option<Algorithm>,
    pub usage: Usage,
    pub location: Location,
    /// Short, redacted excerpt of the evidence. Never contains key material.
    pub evidence: String,
    /// Identifier of the rule or parser that produced the finding.
    pub detector: String,
    pub confidence: Confidence,
    /// The asset is only a fallback, e.g. a classical group listed after a
    /// hybrid one in a TLS configuration.
    pub fallback: bool,
    pub notes: Vec<String>,
    /// Set when the finding was suppressed with an `aegisq:ignore` comment.
    /// Holds the reason given (possibly empty). Suppressed findings stay in
    /// the inventory but are excluded from priorities, summaries and CI gates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppressed: Option<String>,
    /// Live probes only: the one IP address `aegisq probe` contacted for the
    /// target in `location` (docs/ALLOWLIST.md). Not part of the fingerprint,
    /// so a target whose name resolves elsewhere keeps its findings' identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 64))]
    pub address: Option<String>,
}

impl Finding {
    pub fn new(asset: AssetKind, algorithm: Option<Algorithm>, usage: Usage, location: Location, detector: &str) -> Self {
        Finding {
            asset,
            algorithm,
            usage,
            location,
            evidence: String::new(),
            detector: detector.to_string(),
            confidence: Confidence::High,
            fallback: false,
            notes: Vec::new(),
            suppressed: None,
            address: None,
        }
    }

    pub fn with_evidence(mut self, e: &str) -> Self {
        self.evidence = redact(e);
        self
    }

    pub fn with_confidence(mut self, c: Confidence) -> Self {
        self.confidence = c;
        self
    }

    pub fn with_note(mut self, n: impl Into<String>) -> Self {
        self.notes.push(n.into());
        self
    }

    /// Display name of the asset.
    pub fn name(&self) -> String {
        match &self.asset {
            AssetKind::Certificate(c) => format!("certificate {}", short_dn(&c.subject)),
            AssetKind::Protocol(p) => format!("{} {}", p.protocol.to_uppercase(), p.directive),
            AssetKind::Library(l) => format!("{} {}", l.ecosystem, l.name),
            AssetKind::KeyMaterial { kind, format } => match kind {
                KeyMaterialKind::PrivateKey => format!("private key ({format})"),
                KeyMaterialKind::PublicKey => format!("public key ({format})"),
            },
            AssetKind::Algorithm => self.algorithm.as_ref().map(|a| a.name.clone()).unwrap_or_else(|| "unknown".into()),
        }
    }
}

impl Finding {
    /// The identity of a finding for comparison across scans. It
    /// deliberately leaves out the line number, so that unrelated edits that
    /// move code do not make a finding look resolved and re-introduced.
    pub fn identity_key(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            self.location.path,
            self.detector,
            self.name(),
            self.algorithm.as_ref().map(|a| a.id()).unwrap_or_default(),
            self.usage.label()
        )
    }
}

/// Stable fingerprint: 64-bit FNV-1a of an identity key and its occurrence
/// index among findings with the same key in the same file, as 16 hex digits.
pub fn fingerprint(identity_key: &str, occurrence: usize) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in identity_key.bytes().chain(b"#".iter().copied()).chain(occurrence.to_string().bytes()) {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

fn short_dn(dn: &str) -> String {
    dn.split(',')
        .map(str::trim)
        .find(|p| p.starts_with("CN="))
        .map(|p| p.trim_start_matches("CN=").to_string())
        .unwrap_or_else(|| dn.to_string())
}

/// Redact an evidence excerpt: trim, cap its length and mask long runs of
/// base64 / hex that could be embedded keys or secrets.
pub fn redact(s: &str) -> String {
    let s = s.trim();
    let mut out = String::with_capacity(s.len().min(200));
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if run.len() >= 24 && run.chars().any(|c| c.is_ascii_digit()) && run.chars().any(|c| c.is_ascii_alphabetic()) {
            out.push_str("[REDACTED]");
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for c in s.chars() {
        // Evidence comes from untrusted files: drop control characters so an
        // excerpt cannot inject terminal escape sequences into reports.
        let c = if c.is_control() { ' ' } else { c };
        if c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=' {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    if out.chars().count() > 160 {
        out = out.chars().take(157).collect::<String>() + "...";
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_long_secrets() {
        let r = redact(r#"key = "MIIEowIBAAKCAQEA7bq9x0aZ3kq2c4v""#);
        assert!(r.contains("[REDACTED]"), "{r}");
        assert!(!r.contains("MIIE"));
    }

    #[test]
    fn keeps_code() {
        let r = redact("rsa.generate_private_key(public_exponent=65537, key_size=2048)");
        assert_eq!(r, "rsa.generate_private_key(public_exponent=65537, key_size=2048)");
    }

    #[test]
    fn strips_control_characters() {
        let r = redact("md5(x) \u{1b}[2J\u{1b}]0;pwned\u{7}");
        assert!(!r.chars().any(|c| c.is_control()), "{r:?}");
    }

    #[test]
    fn caps_length() {
        let long = "x ".repeat(200);
        assert!(redact(&long).chars().count() <= 160);
    }

    #[test]
    fn fingerprints_ignore_line_numbers_but_not_identity() {
        let at = |line| {
            Finding::new(
                AssetKind::Algorithm,
                Some(crate::algorithm::md5()),
                Usage::Integrity,
                Location { path: "a.py".into(), line: Some(line) },
                "py.md5",
            )
        };
        assert_eq!(at(3).identity_key(), at(90).identity_key());
        let k = at(3).identity_key();
        assert_eq!(fingerprint(&k, 0), fingerprint(&k, 0));
        assert_ne!(fingerprint(&k, 0), fingerprint(&k, 1));
        assert_eq!(fingerprint(&k, 0).len(), 16);
        let mut other = at(3);
        other.location.path = "b.py".into();
        assert_ne!(fingerprint(&other.identity_key(), 0), fingerprint(&k, 0));
    }
}
