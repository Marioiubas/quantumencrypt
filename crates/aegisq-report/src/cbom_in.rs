//! Reading CycloneDX 1.6 CBOMs back into a [`Snapshot`], so `aegisq diff`
//! and `aegisq policy check` accept a CBOM wherever they accept AegisQ's
//! native JSON.
//!
//! A CBOM is untrusted input, possibly written by another tool:
//!
//! * it is refused above [`MAX_CBOM_BYTES`], [`MAX_OBJECTS`] and
//!   [`MAX_VALUES`] before it is parsed, and above [`MAX_FINDINGS`] and
//!   [`MAX_FINDING_BYTES`] before its findings are made: an occurrence of
//!   three bytes repeats everything its component says;
//! * it is parsed by `serde_json` (whose recursion limit bounds nesting)
//!   into typed structures that name only the fields AegisQ uses. Fields
//!   that can carry key bytes, `relatedCryptoMaterialProperties.value` above
//!   all, and also `id`, `securedBy` and an occurrence's
//!   `additionalContext`, are not in those structures, so they are skipped
//!   unread and nothing read from a CBOM can echo them. An object is read
//!   only from an object, and an error names a line and never a value
//!   ([`crate::json_in`]), so they are not echoed from the wrong place either;
//! * every string kept is capped at [`MAX_STRING_CHARS`] characters, with
//!   control and other invisible characters replaced by spaces.
//!
//! **AegisQ's own CBOMs** carry each finding's identity and assessment in
//! per-occurrence properties ([`crate::cbom::OCCURRENCE_PROPERTY`]), so they
//! read back as the same findings, with the same fingerprints, as the native
//! JSON of the same scan.
//!
//! **Other CBOMs** (and AegisQ CBOMs from before 0.5) have no such
//! properties. They are read *best effort*: each occurrence of a
//! cryptographic asset becomes a finding whose identity is the component's
//! `bom-ref`, its algorithm and the occurrence's location; algorithms are
//! classified by this AegisQ's taxonomy and findings assessed with the
//! default assumptions, usage unknown (so the worst case). Whatever a
//! component says about its algorithm counts, and the worst of it decides:
//! the name, the OID, the primitive and the components it refers to. A
//! reference to nothing is an unknown algorithm.
//!
//! **What is left out** is said in the snapshot's notes: assets without
//! occurrences, related material other than public and private keys, and
//! components that are not cryptographic assets. A private key is never left
//! out: without an occurrence it is a finding at its component's `bom-ref`.
//! A kind of asset that CycloneDX 1.6 does not define is an error.

use crate::cbom::{OccurrenceIdentity, OCCURRENCE_PROPERTY, POLICY_ORIGIN_PROPERTY};
use crate::diff::{InputFormat, Snapshot};
use crate::json_in::{json_error, Obj};
use aegisq_core::algorithm::{aes, chacha20_poly1305, from_oid, hash_from_oid, hmac, sha1, sha2};
use aegisq_core::untrusted::{is_unsafe_char, safe_name};
use aegisq_core::{
    fingerprint, identify_all, Algorithm, AssetKind, CertificateInfo, Confidence, Family, Finding, KeyMaterialKind, LibraryInfo, Location,
    Primitive, ProtocolInfo, QuantumStatus, Usage,
};
use aegisq_policy::{assess, worst_status, AssessedFinding, Assessment, EvidenceCoverage, Policy, PolicyOrigin, Priority};
use serde::de::{IgnoredAny, IntoDeserializer};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// CBOMs larger than this are refused before they are parsed.
pub const MAX_CBOM_BYTES: usize = 32 * 1024 * 1024;
/// CBOMs with more JSON objects than this are refused before they are
/// parsed: `{}` is a component, and in memory a hundred times as large. A
/// CBOM of AegisQ has three objects per finding.
pub const MAX_OBJECTS: usize = 500_000;
/// The same for the values of every kind together.
pub const MAX_VALUES: usize = 4_000_000;
/// CBOMs with more occurrences than this are refused.
pub const MAX_FINDINGS: usize = 200_000;
/// The most bytes the findings of a CBOM may hold together: each occurrence
/// is a finding with its own copy of the asset.
pub const MAX_FINDING_BYTES: usize = 128 * 1024 * 1024;
/// Strings read from a CBOM are cut to this many characters (plus an
/// ellipsis).
pub const MAX_STRING_CHARS: usize = 1024;
/// The characters of a component's name that are classified. Past them a
/// name can say anything, so a longer one is unknown at best.
const MAX_CLASSIFIED_CHARS: usize = 256;
/// The CycloneDX version AegisQ reads.
pub const SPEC_VERSION: &str = "1.6";
/// The detector recorded on findings read from a CBOM.
pub const DETECTOR: &str = "cbom";

/// Why a CBOM could not be read.
#[derive(Debug)]
pub enum CbomError {
    TooLarge { len: usize, limit: usize },
    Json(serde_json::Error),
    Unsupported(String),
    Invalid(String),
}

impl std::fmt::Display for CbomError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CbomError::TooLarge { len, limit } => {
                write!(f, "the CBOM is {len} bytes, larger than the {limit}-byte limit for CBOM input; nothing was read")
            }
            CbomError::Json(e) => write!(f, "not a readable CycloneDX JSON document: {}", json_error(e)),
            CbomError::Unsupported(s) => write!(f, "{s}"),
            CbomError::Invalid(s) => write!(f, "invalid CBOM: {s}"),
        }
    }
}

impl std::error::Error for CbomError {}

// ---------------------------------------------------------------------------
// The parts of CycloneDX 1.6 that are read. Anything not named here,
// including every key-material `value`, is skipped by serde unread.

#[derive(Deserialize)]
struct Bom {
    #[serde(rename = "bomFormat")]
    bom_format: String,
    #[serde(rename = "specVersion")]
    spec_version: String,
    #[serde(default)]
    metadata: Option<Obj<Metadata>>,
    #[serde(default)]
    components: Vec<Obj<Component>>,
}

#[derive(Deserialize)]
struct Metadata {
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default)]
    tools: Option<Tools>,
    /// What the CBOM describes. It can hold components of its own.
    #[serde(default)]
    component: Option<Obj<Component>>,
    #[serde(default)]
    properties: Vec<Obj<Property>>,
}

/// `metadata.tools`: an object with `components` (CycloneDX 1.5 and later)
/// or the legacy array of tools.
#[derive(Deserialize)]
#[serde(untagged)]
enum Tools {
    Components {
        #[serde(default)]
        components: Vec<Obj<Tool>>,
    },
    Legacy(Vec<Obj<Tool>>),
}

#[derive(Deserialize)]
struct Tool {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
}

#[derive(Deserialize)]
struct Component {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(rename = "bom-ref", default)]
    bom_ref: Option<String>,
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    purl: Option<String>,
    #[serde(rename = "cryptoProperties", default)]
    crypto: Option<Box<Obj<CryptoProperties>>>,
    #[serde(default)]
    evidence: Option<Obj<Evidence>>,
    #[serde(default)]
    properties: Vec<Obj<Property>>,
    /// Nested components (CycloneDX allows a tree); read as a flat list.
    #[serde(default)]
    components: Vec<Obj<Component>>,
}

#[derive(Deserialize)]
struct CryptoProperties {
    #[serde(rename = "assetType", default)]
    asset_type: String,
    #[serde(rename = "algorithmProperties", default)]
    algorithm: Option<Obj<AlgorithmProperties>>,
    #[serde(rename = "certificateProperties", default)]
    certificate: Option<Obj<CertificateProperties>>,
    #[serde(rename = "relatedCryptoMaterialProperties", default)]
    material: Option<Obj<MaterialProperties>>,
    #[serde(rename = "protocolProperties", default)]
    protocol: Option<Obj<ProtocolProperties>>,
    #[serde(default)]
    oid: Option<String>,
}

#[derive(Deserialize)]
struct AlgorithmProperties {
    #[serde(default)]
    primitive: Option<String>,
    #[serde(rename = "parameterSetIdentifier", default)]
    parameter_set: Option<String>,
    #[serde(default)]
    curve: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(rename = "classicalSecurityLevel", default)]
    classical_bits: Option<u64>,
    #[serde(rename = "nistQuantumSecurityLevel", default)]
    nist_level: Option<u64>,
}

#[derive(Deserialize)]
struct CertificateProperties {
    #[serde(rename = "subjectName", default)]
    subject: Option<String>,
    #[serde(rename = "issuerName", default)]
    issuer: Option<String>,
    #[serde(rename = "notValidBefore", default)]
    not_before: Option<String>,
    #[serde(rename = "notValidAfter", default)]
    not_after: Option<String>,
    #[serde(rename = "signatureAlgorithmRef", default)]
    signature_algorithm: Option<String>,
    #[serde(rename = "subjectPublicKeyRef", default)]
    public_key: Option<String>,
    #[serde(rename = "certificateFormat", default)]
    format: Option<String>,
}

/// `relatedCryptoMaterialProperties`, deliberately without `value`, `id`
/// and `securedBy`.
#[derive(Deserialize)]
struct MaterialProperties {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(rename = "algorithmRef", default)]
    algorithm: Option<String>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    format: Option<String>,
}

#[derive(Deserialize)]
struct ProtocolProperties {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(rename = "cryptoRefArray", default)]
    crypto_refs: Vec<String>,
    #[serde(rename = "cipherSuites", default)]
    suites: Vec<Obj<Suite>>,
    /// Not read in detail: what is in it is unknown.
    #[serde(rename = "ikev2TransformTypes", default)]
    ikev2: Option<IgnoredAny>,
}

/// One of a protocol's `cipherSuites`.
#[derive(Deserialize)]
struct Suite {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    algorithms: Vec<String>,
}

#[derive(Deserialize)]
struct Evidence {
    #[serde(default)]
    occurrences: Vec<Obj<Occurrence>>,
}

/// An occurrence, deliberately without `additionalContext`.
#[derive(Deserialize)]
struct Occurrence {
    #[serde(default)]
    location: String,
    #[serde(default)]
    line: Option<u64>,
}

#[derive(Deserialize)]
struct Property {
    #[serde(default)]
    name: String,
    #[serde(default)]
    value: Option<String>,
}

// ---------------------------------------------------------------------------

/// Refuse a document whose parts would take far more memory than its bytes.
/// A comma or an opening bracket outside a string stands for a value; a
/// document that is not valid JSON fails in the parser.
fn check_parts(bytes: &[u8]) -> Result<(), CbomError> {
    let (mut objects, mut values, mut in_string, mut escaped) = (0usize, 0usize, false, false);
    for b in bytes {
        match b {
            _ if escaped => escaped = false,
            b'\\' if in_string => escaped = true,
            b'"' => in_string = !in_string,
            _ if in_string => {}
            b'{' => {
                objects += 1;
                values += 1;
            }
            b'[' | b',' => values += 1,
            _ => {}
        }
    }
    for (n, limit, what) in [(objects, MAX_OBJECTS, "objects"), (values, MAX_VALUES, "values")] {
        if n > limit {
            return Err(CbomError::Unsupported(format!(
                "the CBOM has {n} JSON {what}, more than the limit of {limit} for CBOM input; nothing was read"
            )));
        }
    }
    Ok(())
}

/// A string from the CBOM, safe to keep: control and other invisible
/// characters replaced and at most [`MAX_STRING_CHARS`] characters (then an
/// ellipsis).
fn clean(s: &str) -> String {
    let mut out: String = s.chars().take(MAX_STRING_CHARS).map(|c| if is_unsafe_char(c) { ' ' } else { c }).collect();
    if s.chars().nth(MAX_STRING_CHARS).is_some() {
        out.push('…');
    }
    out
}

fn clean_opt(s: &Option<String>) -> Option<String> {
    s.as_deref().map(clean)
}

fn flatten<'a>(components: &'a [Obj<Component>], out: &mut Vec<&'a Component>) {
    for c in components {
        out.push(c);
        flatten(&c.components, out);
    }
}

fn property<'a>(c: &'a Component, name: &str) -> Option<&'a str> {
    c.properties.iter().find(|p| p.name == name).and_then(|p| p.value.as_deref())
}

fn component_ref(c: &Component) -> String {
    clean(c.bom_ref.as_deref().unwrap_or(&c.name))
}

fn parse_usage(s: &str) -> Option<Usage> {
    Usage::deserialize(s.into_deserializer()).map_err(|_: serde::de::value::Error| ()).ok()
}

fn parse_status(s: &str) -> Option<QuantumStatus> {
    [
        QuantumStatus::ClassicallyBroken,
        QuantumStatus::QuantumVulnerable,
        QuantumStatus::ReducedMargin,
        QuantumStatus::Hybrid,
        QuantumStatus::QuantumResistant,
        QuantumStatus::Unknown,
    ]
    .into_iter()
    .find(|q| q.label() == s)
}

fn parse_primitive(s: &str) -> Primitive {
    Primitive::deserialize(s.into_deserializer()).map_err(|_: serde::de::value::Error| ()).unwrap_or(Primitive::Unknown)
}

/// The algorithms an OID names, `Some` and empty for one that is known and
/// says no more than a name does. `None`: an OID this AegisQ does not know.
fn oid_algorithms(oid: &str) -> Option<Vec<Algorithm>> {
    if let Some(found) = from_oid(oid).or_else(|| hash_from_oid(oid).map(|h| vec![h])) {
        return Some(found);
    }
    // AES by key size and mode (NIST Computer Security Objects Register,
    // 2.16.840.1.101.3.4.1).
    if let Some(n) = oid.strip_prefix("2.16.840.1.101.3.4.1.").and_then(|n| n.parse::<u16>().ok()) {
        let bits = [128, 192, 256].get(usize::from(n / 20))?;
        let mode = ["ecb", "cbc", "ofb", "cfb", "kw", "gcm", "ccm", "kwp"].get(usize::from(n % 20).checked_sub(1)?)?;
        return Some(vec![aes(Some(*bits), Some(mode))]);
    }
    Some(match oid {
        // HMAC (RFC 8018 appendix B.1.2).
        "1.2.840.113549.2.7" => vec![hmac(&sha1())],
        "1.2.840.113549.2.8" => vec![hmac(&sha2(224))],
        "1.2.840.113549.2.9" => vec![hmac(&sha2(256))],
        "1.2.840.113549.2.10" => vec![hmac(&sha2(384))],
        "1.2.840.113549.2.11" => vec![hmac(&sha2(512))],
        // RFC 8103.
        "1.2.840.113549.1.9.16.3.18" => vec![chacha20_poly1305()],
        // PBKDF2 (RFC 8018) and HKDF with a digest (RFC 8619).
        "1.2.840.113549.1.5.12" | "1.2.840.113549.1.9.16.3.28" | "1.2.840.113549.1.9.16.3.29" | "1.2.840.113549.1.9.16.3.30" => vec![],
        _ => return None,
    })
}

/// What an algorithm is for, as far as a contradiction can be told.
#[derive(PartialEq, Clone, Copy)]
enum Purpose {
    Signature,
    KeyEstablishment,
    Symmetric,
}

fn purpose(p: Primitive) -> Option<Purpose> {
    Some(match p {
        Primitive::Signature => Purpose::Signature,
        Primitive::Pke | Primitive::KeyAgree | Primitive::Kem => Purpose::KeyEstablishment,
        Primitive::Drbg
        | Primitive::Mac
        | Primitive::BlockCipher
        | Primitive::StreamCipher
        | Primitive::Hash
        | Primitive::Xof
        | Primitive::Kdf
        | Primitive::Ae => Purpose::Symmetric,
        Primitive::Combiner | Primitive::Other | Primitive::Unknown => return None,
    })
}

/// The algorithm an `algorithm` component describes. The name, the OID, the
/// primitive and an `aegisq:quantumStatus` property each say what it is, and
/// the worst of them is its status: a safe name does not outweigh the OID of
/// a broken algorithm, and a part that is not understood makes the whole
/// `unknown` at best. A name this AegisQ classifies to an algorithm of the
/// same name keeps that classification's parameters where nothing disagrees.
fn algorithm_of(c: &Component) -> Algorithm {
    let name = clean(&c.name);
    let crypto = c.crypto.as_ref();
    let props = crypto.and_then(|p| p.algorithm.as_ref());
    let oid = crypto.and_then(|p| clean_opt(&p.oid));
    let head: String = name.chars().take(MAX_CLASSIFIED_CHARS).collect();
    let named = identify_all(&head);
    let by_oid = oid.as_deref().map(|o| oid_algorithms(o.trim()));
    let unknown_oid = matches!(by_oid, Some(None));
    let by_oid = by_oid.flatten().unwrap_or_default();
    let stated = props.and_then(|p| p.primitive.as_deref()).map(parse_primitive).unwrap_or(Primitive::Unknown);

    let candidates = || named.iter().chain(&by_oid);
    let contradicted = purpose(stated).is_some_and(|p| {
        let mut known = candidates().filter_map(|a| purpose(a.primitive)).peekable();
        known.peek().is_some() && !known.any(|k| k == p)
    });
    let unclear = head.len() < name.len() || unknown_oid || contradicted;
    let status = worst_status(
        candidates()
            .map(|a| a.status)
            .chain(unclear.then_some(QuantumStatus::Unknown))
            .chain(property(c, "aegisq:quantumStatus").and_then(parse_status)),
    );

    let id = name.to_ascii_lowercase();
    if let Some(exact) = candidates().find(|a| a.id() == id && a.status == status) {
        return exact.clone();
    }
    // The name leads, unless the OID is what makes the status worse.
    let of = |v: &[Algorithm]| worst_status(v.iter().map(|a| a.status));
    let oid_leads = named.is_empty() || !by_oid.is_empty() && of(&named) != of(&by_oid) && of(&by_oid) == status;
    let lead = if oid_leads { by_oid.first().or(named.first()) } else { named.first() };
    Algorithm {
        family: lead.map(|a| a.family).unwrap_or(Family::Other),
        primitive: stated,
        parameter_set: props.and_then(|p| clean_opt(&p.parameter_set)),
        curve: props.and_then(|p| clean_opt(&p.curve)),
        mode: props.and_then(|p| clean_opt(&p.mode)),
        classical_bits: props.and_then(|p| p.classical_bits).and_then(|b| u16::try_from(b).ok()),
        // A level is a claim of the CBOM's, so it stays only on what is safe.
        nist_quantum_level: props
            .filter(|_| status.is_pq_safe() || status == QuantumStatus::ReducedMargin)
            .and_then(|p| p.nist_level)
            .and_then(|l| u8::try_from(l).ok())
            .unwrap_or(0),
        status,
        oid,
        name,
    }
}

/// Components by `bom-ref`, and the algorithms of the algorithm components.
struct Index<'a> {
    components: BTreeMap<&'a str, &'a Component>,
    algorithms: BTreeMap<&'a str, Algorithm>,
}

impl<'a> Index<'a> {
    /// A `bom-ref` must be unique in a BOM (CycloneDX 1.6); a duplicate is
    /// refused rather than resolved first-wins (AQ-06).
    fn new(all: &[&'a Component]) -> Result<Self, CbomError> {
        let mut components = BTreeMap::new();
        let mut algorithms = BTreeMap::new();
        for c in all {
            let Some(r) = c.bom_ref.as_deref() else { continue };
            if components.insert(r, *c).is_some() {
                return Err(CbomError::Invalid(format!("bom-ref {:?} appears more than once", clean(r))));
            }
            if c.crypto.as_ref().is_some_and(|p| p.asset_type == "algorithm") && !algorithms.contains_key(r) {
                algorithms.insert(r, algorithm_of(c));
            }
        }
        Ok(Index { components, algorithms })
    }

    fn algorithm(&self, r: Option<&str>) -> Option<Algorithm> {
        r.and_then(|r| self.algorithms.get(r)).cloned()
    }

    fn crypto(&self, r: &str) -> Option<&CryptoProperties> {
        self.components.get(r).and_then(|c| c.crypto.as_ref()).map(|p| &p.0)
    }

    /// The public-key algorithm and size behind a certificate's
    /// `subjectPublicKeyRef`: a key component, or the algorithm itself.
    fn public_key(&self, r: Option<&str>) -> (Option<Algorithm>, Option<u32>) {
        match r.and_then(|r| self.crypto(r)).and_then(|p| p.material.as_ref()) {
            Some(m) => (self.algorithm(m.algorithm.as_deref()), m.size.and_then(|s| u32::try_from(s).ok())),
            None => (self.algorithm(r), None),
        }
    }

    /// The algorithms a protocol's reference stands for: an algorithm, or
    /// those of a certificate or a key. `None` is one that is not known,
    /// such as the algorithm of a component that is not there.
    fn referenced(&self, r: &str) -> Vec<Option<Algorithm>> {
        let Some(p) = self.crypto(r) else { return vec![None] };
        match (p.asset_type.as_str(), &p.certificate, &p.material) {
            ("algorithm", ..) => vec![self.algorithm(Some(r))],
            ("certificate", Some(c), _) => {
                vec![self.algorithm(c.signature_algorithm.as_deref()), self.public_key(c.public_key.as_deref()).0]
            }
            (_, _, Some(m)) => match m.kind.as_deref() {
                Some("private-key" | "public-key") => vec![self.algorithm(m.algorithm.as_deref())],
                // A nonce or a tag is no algorithm.
                _ => vec![],
            },
            _ => vec![None],
        }
    }
}

/// Every `bom-ref` a component's cryptoProperties name.
fn references(c: &Component) -> Vec<&str> {
    let Some(p) = &c.crypto else { return Vec::new() };
    let mut out: Vec<&str> = Vec::new();
    if let Some(cp) = &p.certificate {
        out.extend(cp.signature_algorithm.as_deref().into_iter().chain(cp.public_key.as_deref()));
    }
    out.extend(p.material.as_ref().and_then(|m| m.algorithm.as_deref()));
    if let Some(pp) = &p.protocol {
        out.extend(pp.crypto_refs.iter().chain(pp.suites.iter().flat_map(|s| &s.algorithms)).map(String::as_str));
    }
    out
}

/// The protocol version of a `protocolProperties`, when it is one that is
/// deprecated: SSL, TLS 1.0 and 1.1 (RFC 8996, RFC 7568) and SSH 1.
fn weak_version(protocol: &str, version: &str) -> Option<String> {
    let v: String = version.to_ascii_lowercase().chars().filter(|c| !c.is_whitespace() && !matches!(c, '-' | '_')).collect();
    let number = v.trim_start_matches(|c: char| c.is_ascii_alphabetic());
    let weak = match protocol {
        "tls" | "ssl" => v.starts_with("ssl") || matches!(number, "1" | "1.0" | "10" | "1.1" | "11" | "2" | "2.0" | "3" | "3.0"),
        "ssh" => number == "1" || number.starts_with("1."),
        _ => false,
    };
    weak.then(|| format!("{} {}", protocol.to_uppercase(), clean(version)))
}

/// The most entries kept of what is broken in one protocol.
const MAX_WEAK: usize = 16;

/// A `protocol` component, from everything it refers to. What is broken in
/// it stands in `weak_versions`, whatever is offered beside it, and it is
/// post-quantum only when every part of it is known.
fn protocol_of(c: &Component, index: &Index) -> ProtocolInfo {
    let pp = c.crypto.as_ref().and_then(|p| p.protocol.as_ref());
    let protocol = pp.and_then(|pp| clean_opt(&pp.kind)).unwrap_or_else(|| "unknown".into()).to_ascii_lowercase();
    let name = clean(&c.name);
    let directive = name.strip_prefix(&format!("{} ", protocol.to_uppercase())).map(str::to_string).unwrap_or(name);

    let mut parts: Vec<Option<Algorithm>> = Vec::new();
    let mut weak_versions = Vec::new();
    if let Some(pp) = pp {
        weak_versions.extend(pp.version.as_deref().and_then(|v| weak_version(&protocol, v)));
        parts.extend(pp.crypto_refs.iter().flat_map(|r| index.referenced(r)));
        for s in &pp.suites {
            parts.extend(s.algorithms.iter().flat_map(|r| index.referenced(r)));
            if let Some(name) = &s.name {
                let named = identify_all(&name.chars().take(MAX_CLASSIFIED_CHARS).collect::<String>());
                let known = !named.is_empty();
                parts.extend(named.into_iter().map(Some).chain((!known).then_some(None)));
            }
        }
        parts.extend(pp.ikev2.is_some().then_some(None));
    }
    let known = || parts.iter().flatten();
    for a in known().filter(|a| a.status == QuantumStatus::ClassicallyBroken) {
        if !weak_versions.contains(&a.name) && weak_versions.len() < MAX_WEAK {
            weak_versions.push(a.name.clone());
        }
    }
    let unclear = parts.iter().any(|a| a.as_ref().is_none_or(|a| a.status == QuantumStatus::Unknown));
    let classical_offered = known().any(Algorithm::is_shor_breakable);
    ProtocolInfo {
        protocol,
        directive,
        offered: vec![],
        pq_offered: !unclear && known().any(|a| a.status.is_pq_safe() && matches!(a.family, Family::HybridKem | Family::MlKem)),
        classical_offered,
        weak_versions,
    }
}

const PRIVATE_KEY: &str = "private-key";

/// The kinds of asset and of related material in CycloneDX 1.6.
const ASSET_TYPES: [&str; 4] = ["algorithm", "certificate", "protocol", "related-crypto-material"];
const MATERIAL_TYPES: [&str; 19] = [
    PRIVATE_KEY,
    "public-key",
    "secret-key",
    "key",
    "ciphertext",
    "signature",
    "digest",
    "initialization-vector",
    "nonce",
    "seed",
    "salt",
    "shared-secret",
    "tag",
    "additional-data",
    "password",
    "credential",
    "token",
    "other",
    "unknown",
];

/// Refuse a kind of asset that is not one of CycloneDX 1.6: `Private-Key`
/// would be passed over as something AegisQ does not report.
fn check_kinds(c: &Component) -> Result<(), CbomError> {
    let bad = |field: &str, value: &str| {
        Err(CbomError::Invalid(format!(
            "component {:?} has {field} {:?}, which CycloneDX {SPEC_VERSION} does not define",
            component_ref(c),
            clean(value)
        )))
    };
    let Some(p) = &c.crypto else { return Ok(()) };
    if !ASSET_TYPES.contains(&p.asset_type.as_str()) {
        return bad("assetType", &p.asset_type);
    }
    match p.material.as_ref().and_then(|m| m.kind.as_deref()) {
        Some(kind) if !MATERIAL_TYPES.contains(&kind) => bad("a relatedCryptoMaterialProperties type", kind),
        _ => Ok(()),
    }
}

/// What kind of finding a component is, if any.
fn asset_of(c: &Component, index: &Index) -> Option<AssetKind> {
    if c.kind == "library" {
        let r = c.bom_ref.as_deref().unwrap_or("");
        let ecosystem = r
            .strip_prefix("library/")
            .and_then(|rest| rest.split('/').next())
            .or_else(|| c.purl.as_deref().and_then(|p| p.strip_prefix("pkg:")).and_then(|rest| rest.split('/').next()))
            .unwrap_or("unknown");
        return Some(AssetKind::Library(LibraryInfo {
            ecosystem: clean(ecosystem),
            name: clean(&c.name),
            version: clean_opt(&c.version),
            purl: clean_opt(&c.purl),
            description: c.description.as_deref().map(clean).unwrap_or_default(),
            experimental: false,
        }));
    }
    if c.kind != "cryptographic-asset" {
        return None;
    }
    let p = c.crypto.as_ref()?;
    match p.asset_type.as_str() {
        "algorithm" => Some(AssetKind::Algorithm),
        "certificate" => {
            let cp = p.certificate.as_ref();
            let get = |f: fn(&CertificateProperties) -> &Option<String>| cp.and_then(|cp| clean_opt(f(cp)));
            let subject = get(|cp| &cp.subject).unwrap_or_else(|| clean(&c.name));
            let issuer = get(|cp| &cp.issuer).unwrap_or_default();
            let (public_key_algorithm, public_key_bits) = index.public_key(cp.and_then(|cp| cp.public_key.as_deref()));
            Some(AssetKind::Certificate(Box::new(CertificateInfo {
                self_signed: !issuer.is_empty() && subject == issuer,
                subject,
                issuer,
                not_before: get(|cp| &cp.not_before).unwrap_or_default(),
                not_after: get(|cp| &cp.not_after).unwrap_or_default(),
                // The CBOM does not say when it was made relative to the
                // validity window; lifetimes are not assessed from it.
                remaining_years: 0.0,
                is_ca: false,
                signature_algorithm: index.algorithm(cp.and_then(|cp| cp.signature_algorithm.as_deref())),
                public_key_algorithm,
                public_key_bits,
                format: get(|cp| &cp.format).unwrap_or_else(|| "X.509".into()),
            })))
        }
        "protocol" => Some(AssetKind::Protocol(protocol_of(c, index))),
        "related-crypto-material" => {
            let m = p.material.as_ref()?;
            let kind = match m.kind.as_deref() {
                Some(PRIVATE_KEY) => KeyMaterialKind::PrivateKey,
                Some("public-key") => KeyMaterialKind::PublicKey,
                _ => return None,
            };
            Some(AssetKind::KeyMaterial { kind, format: clean_opt(&m.format).unwrap_or_else(|| "format not given".into()) })
        }
        _ => None,
    }
}

/// The primary algorithm of a component's findings, for best-effort reads.
fn primary_algorithm(c: &Component, asset: &AssetKind, index: &Index) -> Option<Algorithm> {
    match asset {
        AssetKind::Algorithm => index.algorithm(c.bom_ref.as_deref()).or_else(|| Some(algorithm_of(c))),
        AssetKind::Certificate(info) => info.public_key_algorithm.clone().or_else(|| info.signature_algorithm.clone()),
        AssetKind::KeyMaterial { .. } => {
            index.algorithm(c.crypto.as_ref().and_then(|p| p.material.as_ref()).and_then(|m| m.algorithm.as_deref()))
        }
        AssetKind::Protocol(_) | AssetKind::Library(_) => None,
    }
}

fn location(o: &Occurrence) -> Location {
    Location { path: clean(&o.location), line: o.line.and_then(|l| usize::try_from(l).ok()) }
}

/// Counts findings before they are made, against [`MAX_FINDINGS`] and
/// [`MAX_FINDING_BYTES`].
#[derive(Default)]
struct Budget {
    findings: usize,
    bytes: usize,
}

impl Budget {
    fn take(&mut self, n: usize, of: &Finding) -> Result<(), CbomError> {
        self.findings += n;
        if self.findings > MAX_FINDINGS {
            return Err(CbomError::Unsupported(format!("the CBOM has more than {MAX_FINDINGS} occurrences, the limit for CBOM input")));
        }
        let size = serde_json::to_string(of).map_or(usize::MAX, |s| s.len());
        self.bytes = self.bytes.saturating_add(size.saturating_mul(n));
        if self.bytes > MAX_FINDING_BYTES {
            return Err(CbomError::Unsupported(format!(
                "the occurrences of the CBOM repeat more than {MAX_FINDING_BYTES} bytes of their components, the limit for CBOM input"
            )));
        }
        Ok(())
    }
}

fn is_private_key(asset: &AssetKind) -> bool {
    matches!(asset, AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, .. })
}

/// The identity of a best-effort finding: the component, its algorithm and
/// the path, exactly as the CBOM has them. Each is hashed with its length,
/// so that no two sets of fields give one identity by where they are cut or
/// by what [`clean`] replaces.
struct Identity(Sha256);

impl Identity {
    fn new(c: &Component, algorithm: Option<&Algorithm>) -> Self {
        let mut h = Sha256::new();
        h.update(b"cbom");
        let mut id = Identity(h);
        id.field(c.bom_ref.as_deref().unwrap_or(&c.name));
        id.field(&algorithm.map(Algorithm::id).unwrap_or_default());
        id
    }

    fn field(&mut self, s: &str) {
        self.0.update((s.len() as u64).to_le_bytes());
        self.0.update(s.as_bytes());
    }

    fn at(&self, path: &str) -> String {
        let mut id = Identity(self.0.clone());
        id.field(path);
        id.0.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// The findings of one component read best effort, one per occurrence, each
/// with its identity. A private key without an occurrence is one finding, at
/// the component's `bom-ref`.
fn best_effort_findings(
    c: &Component,
    asset: AssetKind,
    index: &Index,
    policy: &Policy,
    budget: &mut Budget,
) -> Result<Vec<(String, AssessedFinding)>, CbomError> {
    let occurrences = c.evidence.as_ref().map(|e| e.occurrences.as_slice()).unwrap_or_default();
    let algorithm = primary_algorithm(c, &asset, index);
    let identity = Identity::new(c, algorithm.as_ref());
    let nowhere = Location { path: component_ref(c), line: None };
    let mut f = Finding::new(asset, algorithm, Usage::Unknown, nowhere, DETECTOR).with_confidence(Confidence::Medium);
    if occurrences.is_empty() {
        f = f.with_note("The CBOM does not say where this is; the location is the component's bom-ref.");
    }
    let assessment = assess(&f, policy);
    budget.take(occurrences.len().max(1), &f)?;
    let base = AssessedFinding { finding: f, assessment, fingerprint: String::new() };
    if occurrences.is_empty() {
        return Ok(vec![(identity.at(""), base)]);
    }
    let at = |o: &Obj<Occurrence>| {
        let mut f = base.clone();
        f.finding.location = location(o);
        (identity.at(&o.location), f)
    };
    Ok(occurrences.iter().map(at).collect())
}

/// Number findings that share an identity by line, as native fingerprints
/// do.
fn with_fingerprints(found: Vec<(String, AssessedFinding)>) -> Vec<AssessedFinding> {
    let mut groups: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, (key, _)) in found.iter().enumerate() {
        groups.entry(key.as_str()).or_default().push(i);
    }
    let mut fingerprints = vec![String::new(); found.len()];
    for (key, mut idx) in groups {
        idx.sort_by_key(|&i| (found[i].1.finding.location.line, i));
        for (n, i) in idx.into_iter().enumerate() {
            fingerprints[i] = fingerprint(key, n);
        }
    }
    found.into_iter().zip(fingerprints).map(|((_, f), fingerprint)| AssessedFinding { fingerprint, ..f }).collect()
}

fn is_fingerprint(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Findings of a CBOM with AegisQ's per-occurrence identities.
fn exact(all: &[&Component], index: &Index, notes: &mut Vec<String>) -> Result<Vec<AssessedFinding>, CbomError> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut unidentified = 0;
    let mut budget = Budget::default();
    let mut keys = Vec::new();
    // What the identified components stand on: their algorithms and keys
    // have no occurrence of their own.
    let mut used: BTreeSet<&str> = BTreeSet::new();
    let mut unused: Vec<&Component> = Vec::new();
    for c in all {
        let occurrences = c.evidence.as_ref().map(|e| e.occurrences.as_slice()).unwrap_or_default();
        let ids: Vec<&str> =
            c.properties.iter().filter(|p| p.name == OCCURRENCE_PROPERTY).map(|p| p.value.as_deref().unwrap_or("")).collect();
        if ids.is_empty() {
            // A reportable asset without identities in a CBOM that has them
            // elsewhere cannot be compared, and leaving it out would read
            // its findings as resolved (AQ-06).
            if !occurrences.is_empty() && c.kind == "cryptographic-asset" && asset_of(c, index).is_some() {
                return Err(CbomError::Invalid(format!(
                    "component {:?} has occurrences but no {OCCURRENCE_PROPERTY}, while other components have one; \
                     a CBOM is read either with every occurrence identified or with none",
                    component_ref(c)
                )));
            }
            unidentified += usize::from(!occurrences.is_empty());
            if c.kind == "cryptographic-asset" {
                match asset_of(c, index) {
                    Some(asset) if is_private_key(&asset) => {
                        keys.extend(best_effort_findings(c, asset, index, &Policy::default(), &mut budget)?)
                    }
                    _ => unused.push(c),
                }
            }
            continue;
        }
        used.extend(references(c));
        let what = component_ref(c);
        if ids.len() != occurrences.len() {
            return Err(CbomError::Invalid(format!(
                "component {what:?} has {} occurrences but {} {OCCURRENCE_PROPERTY} properties",
                occurrences.len(),
                ids.len()
            )));
        }
        let asset = asset_of(c, index).ok_or_else(|| {
            CbomError::Invalid(format!("component {what:?} has occurrence identities but is not an asset AegisQ reports"))
        })?;
        let base = Finding::new(asset.clone(), None, Usage::Unknown, Location { path: String::new(), line: None }, DETECTOR);
        budget.take(occurrences.len(), &base)?;
        for (o, raw) in occurrences.iter().zip(ids) {
            let Obj(id): Obj<OccurrenceIdentity> = serde_json::from_str(raw)
                .map_err(|e| CbomError::Invalid(format!("component {what:?}: {OCCURRENCE_PROPERTY} is not valid: {}", json_error(&e))))?;
            let bad = |field: &str, value: &str| CbomError::Invalid(format!("component {what:?}: unknown {field} {:?}", clean(value)));
            if !is_fingerprint(&id.fingerprint) {
                return Err(bad("fingerprint", &id.fingerprint));
            }
            let usage = parse_usage(&id.usage).ok_or_else(|| bad("usage", &id.usage))?;
            let priority = Priority::parse(&id.priority).ok_or_else(|| bad("priority", &id.priority))?;
            let status = parse_status(&id.status).ok_or_else(|| bad("status", &id.status))?;
            let algorithm = match &asset {
                AssetKind::Algorithm => primary_algorithm(c, &asset, index),
                _ => index.algorithm(id.algorithm.as_deref()),
            };
            used.extend(id.algorithm.as_deref().and_then(|r| index.components.get_key_value(r)).map(|(r, _)| *r));
            let mut f = Finding { usage, location: location(o), ..base.clone() };
            f.algorithm = algorithm;
            f.suppressed = clean_opt(&id.suppressed);
            let assessment = Assessment {
                priority,
                score: id.score,
                status,
                exposure: None,
                scope: clean_opt(&id.scope),
                rationale: String::new(),
                recommendation: String::new(),
            };
            let fingerprint = id.fingerprint.to_ascii_lowercase();
            if !seen.insert(fingerprint.clone()) {
                // Two findings under one fingerprint would collapse into one
                // when compared (AQ-06).
                return Err(CbomError::Invalid(format!("fingerprint {fingerprint:?} appears more than once")));
            }
            out.push(AssessedFinding { finding: f, assessment, fingerprint });
        }
    }
    for f in with_fingerprints(keys) {
        if !seen.insert(f.fingerprint.clone()) {
            return Err(CbomError::Invalid(format!("fingerprint {:?} appears more than once", f.fingerprint)));
        }
        out.push(f);
    }
    if unidentified > 0 {
        notes.push(format!("{unidentified} CBOM component(s) with occurrences but no {OCCURRENCE_PROPERTY} identity were not compared."));
    }
    // What those stand on in turn, such as the algorithm of a certificate's
    // key.
    let mut todo: Vec<&str> = used.iter().copied().collect();
    while let Some(r) = todo.pop() {
        let next = index.components.get(r).map(|c| references(c)).unwrap_or_default();
        todo.extend(next.into_iter().filter(|r| used.insert(r)));
    }
    unused.retain(|c| c.bom_ref.as_deref().is_none_or(|r| !used.contains(r)));
    if !unused.is_empty() {
        let names: Vec<String> = unused.iter().take(5).map(|c| format!("{:?}", safe_name(&component_ref(c)))).collect();
        let more = if unused.len() > names.len() { ", ..." } else { "" };
        notes.push(format!(
            "{} cryptographic asset(s) of a CBOM have neither an occurrence nor a finding that refers to them and were not compared or \
             checked: {}{more}.",
            unused.len(),
            names.join(", ")
        ));
    }
    Ok(out)
}

/// Findings of a CBOM without per-occurrence identities: one per occurrence
/// of a cryptographic asset, identified by the component's bom-ref, its
/// algorithm and the occurrence's path, numbered by line.
fn best_effort(all: &[&Component], index: &Index, notes: &mut Vec<String>) -> Result<Vec<AssessedFinding>, CbomError> {
    let policy = Policy::default();
    let mut budget = Budget::default();
    let mut out: Vec<(String, AssessedFinding)> = Vec::new();
    let (mut no_occurrences, mut other_material, mut vague_material, mut not_crypto) = (0, 0, 0, 0);
    for c in all {
        if c.kind != "cryptographic-asset" {
            not_crypto += 1;
            continue;
        }
        let Some(asset) = asset_of(c, index) else {
            // A `key` can be a private key: it is not said.
            let kind = c.crypto.as_ref().and_then(|p| p.material.as_ref()).and_then(|m| m.kind.as_deref());
            match kind {
                None | Some("key" | "other" | "unknown") => vague_material += 1,
                Some(_) => other_material += 1,
            }
            continue;
        };
        if !is_private_key(&asset) && c.evidence.as_ref().is_none_or(|e| e.occurrences.is_empty()) {
            no_occurrences += 1;
            continue;
        }
        out.extend(best_effort_findings(c, asset, index, &policy, &mut budget)?);
    }
    let mut skipped = Vec::new();
    for (n, what) in [
        (no_occurrences, "cryptographic asset(s) without evidence.occurrences"),
        (other_material, "cryptographic asset(s) of a kind AegisQ does not report (secret keys, nonces and other related material)"),
        (vague_material, "cryptographic asset(s) that do not say whether they hold a private key (type key, other, unknown or none)"),
        (not_crypto, "component(s) that are not cryptographic assets (libraries, applications...)"),
    ] {
        if n > 0 {
            skipped.push(format!("{n} {what}"));
        }
    }
    if !skipped.is_empty() {
        notes.push(format!("Read from a CBOM best effort; not compared: {}.", skipped.join("; ")));
    }
    Ok(with_fingerprints(out))
}

/// The coverage AegisQ wrote into a CBOM's metadata, if it did. Anything but
/// `true` is incomplete.
fn coverage_of(properties: &[Obj<Property>]) -> Option<EvidenceCoverage> {
    let values = |name: &'static str| properties.iter().filter(move |p| p.name == name).map(|p| p.value.as_deref().unwrap_or_default());
    values("aegisq:coverage.complete").next()?;
    let complete = values("aegisq:coverage.complete").all(|v| v == "true");
    Some(EvidenceCoverage::new(complete, values("aegisq:coverage.failure").map(str::to_string)))
}

/// Read a CycloneDX 1.6 CBOM (JSON) into a [`Snapshot`].
pub fn read(bytes: &[u8]) -> Result<Snapshot, CbomError> {
    if bytes.len() > MAX_CBOM_BYTES {
        return Err(CbomError::TooLarge { len: bytes.len(), limit: MAX_CBOM_BYTES });
    }
    check_parts(bytes)?;
    let Obj(bom): Obj<Bom> = serde_json::from_slice(bytes).map_err(CbomError::Json)?;
    if bom.bom_format != "CycloneDX" {
        return Err(CbomError::Unsupported(format!("bomFormat {:?} is not CycloneDX", clean(&bom.bom_format))));
    }
    if bom.spec_version != SPEC_VERSION {
        return Err(CbomError::Unsupported(format!(
            "CycloneDX specVersion {:?} is not supported; AegisQ reads CycloneDX {SPEC_VERSION} CBOMs",
            clean(&bom.spec_version)
        )));
    }
    let mut all = Vec::new();
    flatten(&bom.components, &mut all);
    let metadata = bom.metadata.as_ref();
    let described = metadata.and_then(|m| m.component.as_ref());
    if let Some(c) = described {
        // The application described is no finding of its own, but it can be
        // an asset, and it can hold some.
        if c.kind == "cryptographic-asset" || c.crypto.is_some() {
            all.push(c);
        }
        flatten(&c.components, &mut all);
    }
    // A component that carries cryptoProperties but whose type is not
    // `cryptographic-asset` (a misspelt type, for instance) would be skipped
    // and its findings would read as resolved (AQ-06).
    if let Some(c) = all.iter().find(|c| c.kind != "cryptographic-asset" && c.crypto.is_some()) {
        return Err(CbomError::Invalid(format!(
            "component {:?} has cryptoProperties but type {:?}, not \"cryptographic-asset\"",
            component_ref(c),
            clean(&c.kind)
        )));
    }
    all.iter().try_for_each(|c| check_kinds(c))?;
    let index = Index::new(&all)?;
    let identified = all.iter().any(|c| c.properties.iter().any(|p| p.name == OCCURRENCE_PROPERTY));
    let mut notes = Vec::new();
    let findings = if identified { exact(&all, &index, &mut notes)? } else { best_effort(&all, &index, &mut notes)? };
    let dangling = all.iter().flat_map(|c| references(c)).filter(|r| !index.components.contains_key(r)).count();
    if dangling > 0 {
        notes.push(format!("{dangling} reference(s) of a CBOM name no component of it; what they stand for is unknown."));
    }

    let properties = metadata.map(|m| m.properties.as_slice()).unwrap_or_default();
    let origin = properties.iter().find(|p| p.name == POLICY_ORIGIN_PROPERTY).and_then(|p| p.value.as_deref());
    let tools: &[Obj<Tool>] = match metadata.and_then(|m| m.tools.as_ref()) {
        Some(Tools::Components { components }) => components,
        Some(Tools::Legacy(tools)) => tools,
        None => &[],
    };
    let version = tools.iter().find(|t| t.name.as_deref() == Some("aegisq")).and_then(|t| clean_opt(&t.version)).unwrap_or_default();
    Ok(Snapshot {
        schema_version: None,
        subject: described.map(|c| clean(&c.name)).unwrap_or_default(),
        generated: metadata.and_then(|m| clean_opt(&m.timestamp)).unwrap_or_default(),
        version,
        assumptions: serde_json::Value::Null,
        coverage: coverage_of(properties),
        policy_source: None,
        policy_origin: origin.and_then(PolicyOrigin::parse),
        findings,
        ai_assets: None,
        format: InputFormat::Cbom,
        best_effort: !identified,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_caps_and_strips() {
        assert_eq!(clean("a\u{1b}b"), "a b");
        let long = "x".repeat(MAX_STRING_CHARS + 5);
        let c = clean(&long);
        assert_eq!(c.chars().count(), MAX_STRING_CHARS + 1);
        assert!(c.ends_with('…'));
        assert_eq!(clean(&"y".repeat(MAX_STRING_CHARS)).chars().count(), MAX_STRING_CHARS);
    }

    #[test]
    fn labels_parse() {
        assert_eq!(parse_usage("key-establishment"), Some(Usage::KeyEstablishment));
        assert_eq!(parse_usage("nope"), None);
        assert_eq!(parse_status("hybrid-pq"), Some(QuantumStatus::Hybrid));
        assert_eq!(parse_status("hybrid"), None);
        assert_eq!(parse_primitive("key-agree"), Primitive::KeyAgree);
        assert_eq!(parse_primitive("?"), Primitive::Unknown);
    }

    #[test]
    fn fingerprints_are_hex() {
        assert!(is_fingerprint("0e034097cfd2321b"));
        assert!(!is_fingerprint(""));
        assert!(!is_fingerprint("zz"));
        assert!(!is_fingerprint(&"a".repeat(65)));
    }
}
