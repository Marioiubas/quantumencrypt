//! The discovery data model: what was found, where, and with what confidence.

use crate::algorithm::Algorithm;
use crate::untrusted::{redact_from, safe_field, safe_identifier, safe_message, safe_name, Context, MAX_NAME};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use crate::untrusted::redact;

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

/// The most characters kept of one value a configuration offers, which can
/// be a whole list of cipher suites.
const MAX_OFFERED: usize = 4096;

impl AssetKind {
    /// The same asset with every text that may come from the scanned file or
    /// the probed server made safe to store and show ([`crate::untrusted`]).
    fn made_safe(mut self) -> Self {
        let id = |s: &mut String| *s = safe_identifier(s, MAX_NAME);
        match &mut self {
            AssetKind::Algorithm => {}
            AssetKind::Certificate(c) => {
                // A distinguished name can be longer than a name.
                for s in [&mut c.subject, &mut c.issuer] {
                    *s = safe_identifier(s, 4 * MAX_NAME);
                }
                c.signature_algorithm = c.signature_algorithm.take().map(safe_algorithm);
                c.public_key_algorithm = c.public_key_algorithm.take().map(safe_algorithm);
            }
            AssetKind::Protocol(p) => {
                p.directive = safe_name(&p.directive);
                for s in p.offered.iter_mut().chain(&mut p.weak_versions) {
                    *s = safe_field(s, MAX_OFFERED);
                }
            }
            AssetKind::KeyMaterial { format, .. } => *format = safe_name(format),
            AssetKind::Library(l) => {
                id(&mut l.name);
                l.version.iter_mut().chain(&mut l.purl).for_each(id);
                l.description = safe_message(&l.description);
            }
        }
        self
    }
}

/// An algorithm's name can be one a file or a server gave.
fn safe_algorithm(mut a: Algorithm) -> Algorithm {
    a.name = safe_name(&a.name);
    a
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
    /// Text in `asset` and `algorithm` is made safe to show here, so that no
    /// parser has to. The path stays exact: it names a file, and the writers
    /// clean it where they show it.
    pub fn new(asset: AssetKind, algorithm: Option<Algorithm>, usage: Usage, location: Location, detector: &str) -> Self {
        Finding {
            asset: asset.made_safe(),
            algorithm: algorithm.map(safe_algorithm),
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

    /// [`Self::with_evidence`] for the part of `text` from byte `start` on,
    /// so that a secret the excerpt would start in the middle of is seen.
    pub fn with_evidence_from(mut self, text: &str, start: usize) -> Self {
        self.evidence = redact_from(text, start);
        self
    }

    /// [`Self::with_evidence_from`] for a `text` that stands at byte `origin`
    /// of the file `context` was made from.
    pub fn with_evidence_in(mut self, context: &Context, text: &str, origin: usize, start: usize) -> Self {
        self.evidence = context.redact(text, origin, start);
        self
    }

    pub fn with_confidence(mut self, c: Confidence) -> Self {
        self.confidence = c;
        self
    }

    pub fn with_note(mut self, n: impl Into<String>) -> Self {
        self.notes.push(safe_message(&n.into()));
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
    fn names_from_outside_are_made_safe_when_stored() {
        let at = || Location { path: "a.pem".into(), line: None };
        let hostile = "CN=a\u{1b}]0;x\u{7}\u{202e}b, O=https://u:tigerlily@h.example";
        let cert = CertificateInfo {
            subject: hostile.into(),
            issuer: hostile.into(),
            not_before: String::new(),
            not_after: String::new(),
            remaining_years: 1.0,
            is_ca: false,
            self_signed: true,
            signature_algorithm: None,
            public_key_algorithm: None,
            public_key_bits: None,
            format: "PEM".into(),
        };
        let protocol = ProtocolInfo {
            protocol: "tls".into(),
            directive: hostile.into(),
            offered: vec![hostile.into()],
            pq_offered: false,
            classical_offered: true,
            weak_versions: vec![],
        };
        let library = LibraryInfo {
            ecosystem: "npm".into(),
            name: hostile.into(),
            version: Some(hostile.into()),
            purl: Some(hostile.into()),
            description: hostile.into(),
            experimental: false,
        };
        for asset in [
            AssetKind::Certificate(Box::new(cert)),
            AssetKind::Protocol(protocol),
            AssetKind::Library(library),
            AssetKind::KeyMaterial { kind: KeyMaterialKind::PublicKey, format: hostile.into() },
        ] {
            let f = Finding::new(asset, None, Usage::Unknown, at(), "t").with_note(hostile).with_evidence(hostile);
            let json = serde_json::to_string(&f).unwrap();
            assert!(!json.contains("\\u001b") && !json.contains('\u{202e}') && !json.contains("tigerlily"), "{json}");
            assert!(!f.name().contains(crate::untrusted::is_unsafe_char), "{:?}", f.name());
        }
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
