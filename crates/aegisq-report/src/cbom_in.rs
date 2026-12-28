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
//! the name, the OID, the primitive, the size, the curve, the mode, the
//! security level, the size of a key and the components it refers to. A
//! reference to nothing is an unknown algorithm, and so is one with a
//! property that is not understood or does not fit.
//!
//! **Components are read wherever CycloneDX has them**: in `components` and
//! `metadata.component`, and, when they are cryptographic assets, also in
//! `metadata.tools`, `formulation`, `declarations.targets` and a component's
//! `pedigree`. A CBOM whose `compositions` call a part incomplete is read as
//! one of an incomplete scan.
//!
//! **An asset without an occurrence** is a finding at its component's
//! `bom-ref`, and a note says how many there are: `evidence.occurrences` is
//! optional in CycloneDX. An algorithm or a public key that a certificate, a
//! key or a protocol refers to is a part of that finding and none of its own.
//! An asset that has no `cryptoProperties` is classified by its name.
//!
//! **What is left out** is said in the snapshot's notes, with the place of
//! the first few: related material other than public and private keys. So is
//! the number of components that are not cryptographic assets.
//! A kind of asset or a top-level field that CycloneDX 1.6 does not define
//! is an error.
//!
//! **Messages name a place** in the CBOM (`components[3]`) and never quote
//! what stands there.

use crate::cbom::{OccurrenceIdentity, ASSUMPTIONS_PROPERTY, OCCURRENCE_PROPERTY, POLICY_ORIGIN_PROPERTY, WEAK_VERSIONS_PROPERTY};
use crate::diff::{FromCbom, InputFormat, OfComponent, Snapshot};
use crate::json_in::{json_error, Obj};
use aegisq_core::recognised::{named, oid_algorithms, recognised};
use aegisq_core::untrusted::{is_unsafe_char, safe_name, MAX_NAME};
use aegisq_core::{
    fingerprint, identify_all, Algorithm, AssetKind, CertificateInfo, Confidence, Family, Finding, KeyMaterialKind, LibraryInfo, Location,
    Primitive, ProtocolInfo, QuantumStatus, Usage,
};
use aegisq_policy::beside::{as_in_a_name, beside, leaves_size_open, says, sized, sized_by, without_group};
use aegisq_policy::{assess, worst_status, AssessedFinding, Assessment, DeclaredScope, EvidenceCoverage, Policy, PolicyOrigin, Priority};
use serde::de::{IgnoredAny, IntoDeserializer};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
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
/// The characters of a component's name that are classified, as many as a
/// finding keeps. Past them a name can say anything, so a longer one is
/// unknown at best.
const MAX_CLASSIFIED_CHARS: usize = MAX_NAME;
/// Below this strength a public-key algorithm is broken today
/// (SP 800-131A).
const MIN_CLASSICAL_BITS: u64 = 112;
/// How many places a note names.
const NAMED_PLACES: usize = 5;
/// The CycloneDX version AegisQ reads.
pub const SPEC_VERSION: &str = "1.6";
/// The detector recorded on findings read from a CBOM.
pub const DETECTOR: &str = aegisq_policy::rules::CBOM_DETECTOR;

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

/// The names of the fields below, for [`crate::attest::check_signed_report`].
#[cfg(feature = "signing")]
pub(crate) const FIELDS: &[&str] = &[
    "aggregate",
    "algorithmProperties",
    "algorithmRef",
    "algorithms",
    "ancestors",
    "annotations",
    "assetType",
    "bom-ref",
    "bomFormat",
    "certificateFormat",
    "certificateProperties",
    "cipherSuites",
    "classicalSecurityLevel",
    "component",
    "components",
    "compositions",
    "cryptoProperties",
    "cryptoRefArray",
    "curve",
    "declarations",
    "definitions",
    "dependencies",
    "descendants",
    "description",
    "evidence",
    "externalReferences",
    "format",
    "formulation",
    "ikev2TransformTypes",
    "issuerName",
    "line",
    "location",
    "metadata",
    "mode",
    "name",
    "nistQuantumSecurityLevel",
    "notValidAfter",
    "notValidBefore",
    "occurrences",
    "oid",
    "parameterSetIdentifier",
    "pedigree",
    "primitive",
    "properties",
    "protocolProperties",
    "purl",
    "relatedCryptoMaterialProperties",
    "serialNumber",
    "services",
    "signature",
    "signatureAlgorithmRef",
    "size",
    "specVersion",
    "subjectName",
    "subjectPublicKeyRef",
    "targets",
    "timestamp",
    "tools",
    "type",
    "value",
    "variants",
    "version",
    "vulnerabilities",
];

/// Every top-level field of CycloneDX 1.6, so that a misspelt `Components`
/// is an error and not a CBOM without components.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct Bom {
    #[serde(rename = "bomFormat")]
    bom_format: String,
    #[serde(rename = "specVersion")]
    spec_version: String,
    #[serde(default)]
    metadata: Option<Obj<Metadata>>,
    #[serde(default)]
    components: Vec<Obj<Component>>,
    #[serde(default)]
    compositions: Vec<Obj<Composition>>,
    #[serde(default)]
    formulation: Vec<Obj<Formula>>,
    #[serde(default)]
    declarations: Option<Obj<Declarations>>,
    #[serde(rename = "$schema", default)]
    schema: Option<IgnoredAny>,
    #[serde(rename = "serialNumber", default)]
    serial_number: Option<IgnoredAny>,
    #[serde(default)]
    version: Option<IgnoredAny>,
    #[serde(default)]
    services: Option<IgnoredAny>,
    #[serde(rename = "externalReferences", default)]
    external_references: Option<IgnoredAny>,
    #[serde(default)]
    dependencies: Option<IgnoredAny>,
    #[serde(default)]
    vulnerabilities: Option<IgnoredAny>,
    #[serde(default)]
    annotations: Option<IgnoredAny>,
    #[serde(default)]
    definitions: Option<IgnoredAny>,
    #[serde(default)]
    properties: Option<IgnoredAny>,
    #[serde(default)]
    signature: Option<IgnoredAny>,
}

/// One of the `compositions`: how complete a part of the BOM is.
#[derive(Deserialize)]
struct Composition {
    #[serde(default)]
    aggregate: Option<String>,
}

/// One of the `formulation`: how something was made, with components.
#[derive(Deserialize)]
struct Formula {
    #[serde(default)]
    components: Vec<Obj<Component>>,
}

#[derive(Deserialize)]
struct Declarations {
    #[serde(default)]
    targets: Option<Obj<Targets>>,
}

#[derive(Deserialize)]
struct Targets {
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
        components: Vec<Obj<Component>>,
    },
    Legacy(Vec<Obj<Component>>),
}

impl Tools {
    fn list(&self) -> &[Obj<Component>] {
        match self {
            Tools::Components { components } => components,
            Tools::Legacy(tools) => tools,
        }
    }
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
    #[serde(default)]
    pedigree: Option<Box<Obj<Pedigree>>>,
}

/// The components that a component was made from, or that were made from it.
#[derive(Deserialize)]
struct Pedigree {
    #[serde(default)]
    ancestors: Vec<Obj<Component>>,
    #[serde(default)]
    descendants: Vec<Obj<Component>>,
    #[serde(default)]
    variants: Vec<Obj<Component>>,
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

/// One of a protocol's `cipherSuites`. Its `identifiers` are not read: a
/// suite that gives nothing else is unknown.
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

/// Where a component stands, for a message: the steps from the document.
type Steps = Vec<(&'static str, usize)>;

/// Call `see` with every component of the CBOM, where it stands, and whether
/// it is a part of what the CBOM describes. The others are what it was made
/// from or with.
fn visit<'a>(bom: &'a Bom, see: &mut impl FnMut(&'a Component, &Steps, bool)) {
    fn list<'a>(
        of: &'a [Obj<Component>],
        name: &'static str,
        part: bool,
        steps: &mut Steps,
        see: &mut impl FnMut(&'a Component, &Steps, bool),
    ) {
        for (i, c) in of.iter().enumerate() {
            steps.push((name, i));
            one(c, part, steps, see);
            steps.pop();
        }
    }
    fn one<'a>(c: &'a Component, part: bool, steps: &mut Steps, see: &mut impl FnMut(&'a Component, &Steps, bool)) {
        see(c, steps, part);
        list(&c.components, "components", part, steps, see);
        if let Some(p) = &c.pedigree {
            for (of, name) in
                [(&p.ancestors, "pedigree.ancestors"), (&p.descendants, "pedigree.descendants"), (&p.variants, "pedigree.variants")]
            {
                list(of, name, false, steps, see);
            }
        }
    }
    let mut steps = Steps::new();
    list(&bom.components, "components", true, &mut steps, see);
    if let Some(m) = &bom.metadata {
        if let Some(c) = &m.component {
            steps.push(("metadata.component", usize::MAX));
            one(c, true, &mut steps, see);
            steps.pop();
        }
        if let Some(tools) = &m.tools {
            list(tools.list(), "metadata.tools.components", false, &mut steps, see);
        }
    }
    for (i, f) in bom.formulation.iter().enumerate() {
        steps.push(("formulation", i));
        list(&f.components, "components", false, &mut steps, see);
        steps.pop();
    }
    if let Some(t) = bom.declarations.as_ref().and_then(|d| d.targets.as_ref()) {
        list(&t.components, "declarations.targets.components", false, &mut steps, see);
    }
}

/// Where `c` stands in the CBOM, as `components[3].components[0]`.
fn place(bom: &Bom, c: &Component) -> String {
    let mut found = String::new();
    visit(bom, &mut |other, steps, _| {
        if std::ptr::eq(other, c) {
            let step = |(name, i): &(&str, usize)| if *i == usize::MAX { name.to_string() } else { format!("{name}[{i}]") };
            found = steps.iter().map(step).collect::<Vec<_>>().join(".");
        }
    });
    found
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

/// What the size, the curve, the mode and the strengths given beside a name
/// add to it. Each is classified together with the name, as `AES-256` with
/// the mode `ecb`, and counts like the name does.
#[derive(Default)]
struct Stated {
    algorithms: Vec<Algorithm>,
    /// Something in them is not understood, or does not fit.
    unclear: bool,
}

fn stated(name: &str, named: &[Algorithm], by_oid: &[Algorithm], props: &AlgorithmProperties) -> Stated {
    let mut out = Stated::default();
    // What the fields belong to is in the OID when the name says nothing (X4-5).
    let (name, named) = match by_oid.first() {
        Some(o) if named.is_empty() => (o.name.as_str(), by_oid),
        _ => (name, named),
    };
    let lead = named.first();
    let mut add = |text: &str, joined: &str, own: Option<&str>, open: bool| {
        let text: String = as_in_a_name(text).chars().take(MAX_CLASSIFIED_CHARS).collect();
        if text.is_empty() || own.is_some_and(|o| o.eq_ignore_ascii_case(&text)) || says(name, &text) {
            return;
        }
        let mut found = identify_all(&format!("{name}{joined}{text}"));
        // A number beside RSA is its size, however RSA is spelled and whatever
        // the size is (X4-2).
        found.extend(sized_by(&text, named, &found));
        // `ML-KEM-512` beside `ML-KEM` is a whole name.
        found.extend(identify_all(&text).into_iter().filter(|a| lead.is_some_and(|l| l.family == a.family)));
        let fits = lead.is_none_or(|l| found.iter().any(|a| a.family == l.family));
        // SHA3-256 beside `HMAC-SHA3` is what that is read as, and from 256 on
        // the length of a BLAKE2 is no part of its name.
        let known = open && own.is_some_and(|o| says(&text, o))
            || lead.is_some_and(|l| l.family == Family::Blake) && matches!(text.as_str(), "256" | "384" | "512");
        // Another value than the name's, or one that changes nothing.
        out.unclear |= !open && own.is_some_and(|o| !o.is_empty()) || !fits || found == named && !known;
        // Alone it can name something that the name hides.
        out.algorithms.extend(identify_all(&text).into_iter().filter(|a| a.status == QuantumStatus::ClassicallyBroken));
        out.algorithms.extend(found);
    };
    let set = lead.and_then(|a| a.parameter_set.as_deref());
    let open = lead.is_some_and(|a| leaves_size_open(name, a));
    add(props.parameter_set.as_deref().unwrap_or_default(), "-", set, open);
    let curve = props.curve.as_deref().unwrap_or_default();
    add(without_group(curve), " ", lead.and_then(|a| a.curve.as_deref()), false);
    let mode = props.mode.as_deref().unwrap_or_default();
    if !matches!(mode, "other" | "unknown") {
        add(mode, "-", lead.and_then(|a| a.mode.as_deref()).filter(|m| *m != "other"), false);
    }
    // Below 112 bits (SP 800-131A) and below what the name stands for. For a
    // public-key algorithm that is a key size ([`algorithm_of`]).
    let known = lead.and_then(|a| a.classical_bits).unwrap_or(u16::MAX);
    out.unclear |= props.classical_bits.is_some_and(|b| b < MIN_CLASSICAL_BITS && b < u64::from(known));
    out
}

/// The algorithm an `algorithm` component describes. The name, the OID, the
/// primitive, the other properties and an `aegisq:quantumStatus` property
/// each say what it is, and the worst of them is its status: a safe name does
/// not outweigh the OID of a broken algorithm, and a part that is not
/// understood makes the whole `unknown` at best. A name this AegisQ
/// classifies to an algorithm of the same name keeps that classification's
/// parameters where nothing disagrees.
fn algorithm_of(c: &Component) -> Algorithm {
    let name = clean(&c.name);
    let crypto = c.crypto.as_ref();
    let props = crypto.and_then(|p| p.algorithm.as_ref());
    let oid = crypto.and_then(|p| clean_opt(&p.oid));
    let head: String = name.chars().take(MAX_CLASSIFIED_CHARS).collect();
    let named = named(&head);
    let by_oid = oid.as_deref().map(|o| oid_algorithms(o.trim()));
    let unknown_oid = matches!(by_oid, Some(None));
    let by_oid = by_oid.flatten().unwrap_or_default();
    let primitive = props.and_then(|p| p.primitive.as_deref()).map(parse_primitive).unwrap_or(Primitive::Unknown);
    let Stated { algorithms: mut by_property, unclear } = props.map(|p| stated(&head, &named, &by_oid, p)).unwrap_or_default();

    let candidates = || named.iter().chain(&by_oid);
    // RSA of 80 bits is RSA-1024, whatever else the component says.
    if props.and_then(|p| p.classical_bits).is_some_and(|b| b < MIN_CLASSICAL_BITS) {
        by_property.extend(
            candidates().find(|a| a.is_shor_breakable()).map(|a| Algorithm { status: QuantumStatus::ClassicallyBroken, ..a.clone() }),
        );
    }
    let contradicted = purpose(primitive).is_some_and(|p| {
        let mut known = candidates().filter_map(|a| purpose(a.primitive)).peekable();
        known.peek().is_some() && !known.any(|k| k == p)
    });
    // A finding keeps no more of a name than this, and no secret in it.
    let kept = safe_name(&head) == name;
    let of = |v: &[Algorithm]| worst_status(v.iter().map(|a| a.status));
    let base = worst_status(candidates().map(|a| a.status));
    // Level 0 is the claim that it meets no category.
    let denied = base.is_pq_safe() && props.is_some_and(|p| p.nist_level == Some(0));
    let unclear = unclear || !kept || unknown_oid || contradicted || denied;
    let status = worst_status(
        by_property
            .iter()
            .map(|a| a.status)
            .chain([base])
            .chain(unclear.then_some(QuantumStatus::Unknown))
            .chain(property(c, "aegisq:quantumStatus").and_then(parse_status)),
    );

    let bits = props.and_then(|p| p.classical_bits).and_then(|b| u16::try_from(b).ok());
    // A level is a claim of the CBOM's, so it stays only on what is safe.
    let level = props
        .filter(|_| status.is_pq_safe() || status == QuantumStatus::ReducedMargin)
        .and_then(|p| p.nist_level)
        .and_then(|l| u8::try_from(l).ok());
    let id = name.to_ascii_lowercase();
    if let Some(exact) = candidates().find(|a| a.id() == id && a.status == status) {
        // Its own OID and parameters, but for what it says of them itself:
        // the name `AES` is exact and has the 128 beside it (GX-1).
        let said = |of: fn(&AlgorithmProperties) -> &Option<String>| props.and_then(|p| clean_opt(of(p)));
        return Algorithm {
            oid: oid.or(exact.oid.clone()),
            parameter_set: said(|p| &p.parameter_set).or(exact.parameter_set.clone()),
            curve: said(|p| &p.curve).or(exact.curve.clone()),
            mode: said(|p| &p.mode).or(exact.mode.clone()),
            // Fewer bits than the name stands for are a claim to compare later;
            // of a modulus each table says something else.
            classical_bits: match exact.family {
                Family::Rsa | Family::Dh | Family::Dsa => exact.classical_bits.or(bits),
                _ => exact.classical_bits.into_iter().chain(bits).min(),
            },
            // The same holds for a level (PB-2), but for a name without a size:
            // what `AES` and `ML-KEM` stand for is only the least of them.
            nist_quantum_level: match (level, exact.nist_quantum_level) {
                (Some(l), _) if exact.parameter_set.is_none() => l,
                (l, of_name) => l.unwrap_or(of_name).min(of_name),
            },
            ..exact.clone()
        };
    }
    // The name leads, unless the OID or a property is what makes the status
    // worse.
    let oid_leads = named.is_empty() || !by_oid.is_empty() && of(&named) != of(&by_oid) && of(&by_oid) == status;
    let property_leads = base != status;
    let lead = by_property.iter().find(|a| property_leads && a.status == status).or(if oid_leads {
        by_oid.first().or(named.first())
    } else {
        named.first()
    });
    Algorithm {
        family: lead.map(|a| a.family).unwrap_or(Family::Other),
        primitive,
        parameter_set: props.and_then(|p| clean_opt(&p.parameter_set)),
        curve: props.and_then(|p| clean_opt(&p.curve)),
        mode: props.and_then(|p| clean_opt(&p.mode)),
        classical_bits: bits,
        nist_quantum_level: level.unwrap_or(0),
        status,
        oid,
        name,
    }
}

/// `a` with a key of `size` bits, which the family decides and not the name.
/// The size stands in the parameter set, where the rules and `diff` look, also
/// when the status stays the same (U89A-1); `RSA`, `DH` and `DSA` get it in the
/// name (`RSA-1024`). Where `a` says a size of its own, the smaller one counts.
/// A key below 112 bits of security makes the status "broken" in every case.
fn with_size(a: &Algorithm, size: u32) -> Algorithm {
    let found = recognised(a);
    let mut known: Vec<Algorithm> = found.by_name.into_iter().chain(found.by_oid).collect();
    let families = [a.family].into_iter().chain(known.iter().map(|k| k.family));
    let Some(sized) = families.into_iter().find_map(|f| sized(f, size)) else {
        // The size of a key says nothing about the parameters of ML-KEM. Of an
        // algorithm that is not known it is kept, so that `diff` sees it fall.
        let set = a.parameter_set.clone().or_else(|| (a.family == Family::Other).then(|| size.to_string()));
        return Algorithm { parameter_set: set, ..a.clone() };
    };
    let status = worst_status([a.status, sized.status]);
    known.extend(beside(a).map(|b| b.algorithms).unwrap_or_default());
    let smaller = known.iter().filter(|k| k.family == sized.family).any(|k| match k.family {
        Family::Rsa | Family::Dh | Family::Dsa => {
            k.parameter_set.as_deref().and_then(|p| p.parse::<u32>().ok()).is_some_and(|own| own <= size)
        }
        _ => k.classical_bits.zip(sized.classical_bits).is_some_and(|(own, by_size)| own <= by_size),
    });
    if smaller {
        // The size of the key is kept beside a name that says another one: it
        // can fall while the name stays.
        let of_name = |k: &&Algorithm| k.family == sized.family && k.parameter_set.is_some() && k.parameter_set != sized.parameter_set;
        let modulus = matches!(sized.family, Family::Rsa | Family::Dh | Family::Dsa);
        let by_name = named(&a.name).iter().find(of_name).and_then(|k| k.parameter_set.clone()).filter(|_| modulus);
        let beside = by_name.is_some() && (a.parameter_set.is_none() || a.parameter_set == by_name);
        let parameter_set = if beside { sized.parameter_set } else { a.parameter_set.clone() };
        return Algorithm { status, parameter_set, ..a.clone() };
    }
    // `RSA`, `DH` or `RSA-2048`, and not `SHA1withRSA`.
    let base = a.name.trim_end_matches(|c: char| c.is_ascii_digit() || matches!(c, '-' | '_' | ' '));
    let plain = ["rsa", "dh", "ffdh", "dsa"].contains(&base.to_ascii_lowercase().as_str());
    // What the parameter set says beside a size is kept: the digest of PSS.
    let set = a.parameter_set.as_deref().filter(|s| !plain && s.contains(char::is_alphabetic));
    Algorithm {
        parameter_set: Some(set.map_or_else(|| size.to_string(), |s| format!("{size} {s}"))),
        name: if plain { sized.name } else { a.name.clone() },
        classical_bits: sized.classical_bits,
        status,
        ..a.clone()
    }
}

/// Components by `bom-ref`, and the algorithms of the algorithm components.
struct Index<'a> {
    bom: &'a Bom,
    components: BTreeMap<&'a str, &'a Component>,
    algorithms: BTreeMap<&'a str, Known>,
    /// The algorithms of keys that say their size, with it, and of those that
    /// refer to none.
    keys: BTreeMap<&'a str, Known>,
    /// The keys that say something of themselves which their reference does not.
    own: BTreeMap<&'a str, Known>,
}

/// An algorithm component, and the names of everything recognised in it.
#[derive(Clone)]
struct Known {
    algorithm: Algorithm,
    names: Vec<String>,
}

impl Known {
    fn new(algorithm: Algorithm) -> Self {
        let found = recognised(&algorithm);
        // Also under the name that its size, curve and mode make of it.
        let beside = beside(&algorithm).map(|b| b.algorithms).unwrap_or_default();
        Known { names: found.by_name.into_iter().chain(found.by_oid).chain(beside).map(|a| a.name).collect(), algorithm }
    }
}

impl<'a> Index<'a> {
    /// A `bom-ref` must be unique in a BOM (CycloneDX 1.6); a duplicate is
    /// refused rather than resolved first-wins (AQ-06).
    fn new(bom: &'a Bom, all: &[&'a Component]) -> Result<Self, CbomError> {
        let mut components = BTreeMap::new();
        let mut algorithms = BTreeMap::new();
        for c in all {
            let Some(r) = c.bom_ref.as_deref() else { continue };
            if let Some(first) = components.insert(r, *c) {
                return Err(CbomError::Invalid(format!(
                    "a bom-ref appears more than once: {} has the one of {}",
                    place(bom, c),
                    place(bom, first)
                )));
            }
            // Without cryptoProperties its name is all there is.
            let algorithm = c.crypto.as_ref().is_none_or(|p| p.asset_type == "algorithm");
            if c.kind == "cryptographic-asset" && algorithm && !algorithms.contains_key(r) {
                algorithms.insert(r, Known::new(algorithm_of(c)));
            }
        }
        let mut index = Index { bom, components, algorithms, keys: BTreeMap::new(), own: BTreeMap::new() };
        let sized = |(r, c): (&&'a str, &&'a Component)| Some((*r, Known::new(index.algorithm_of_key(c)?)));
        let keys = index.components.iter().filter_map(sized).collect();
        index.keys = keys;
        let own = index.components.iter().filter_map(|(r, c)| Some((*r, index.own_algorithm_of_key(c)?))).collect();
        index.own = own;
        Ok(index)
    }

    /// The algorithm of a key that says more than the component it refers to:
    /// its size. A key that refers to none has its own name and OID, since
    /// `algorithmRef` is optional (XP-5).
    fn algorithm_of_key(&self, c: &Component) -> Option<Algorithm> {
        let m = c.crypto.as_ref()?.material.as_ref()?;
        if m.algorithm.is_none() {
            return self.named_key(c, key_size(m)).map(|(own, _)| own);
        }
        let by_ref = &self.known(m.algorithm.as_deref())?.algorithm;
        key_size(m).map(|size| with_size(by_ref, size))
    }

    /// The algorithm of the key `c`, with its size, whether or not it has a
    /// `bom-ref` to look it up by: CycloneDX does not ask for one.
    fn key(&self, c: &Component) -> Option<Cow<'_, Known>> {
        let m = c.crypto.as_ref()?.material.as_ref()?;
        if c.bom_ref.is_none() {
            if let Some(a) = self.algorithm_of_key(c) {
                return Some(Cow::Owned(Known::new(a)));
            }
        }
        self.of_key(c.bom_ref.as_deref(), m).map(Cow::Borrowed)
    }

    /// What a key says of itself beside an `algorithmRef` that leads to
    /// something else (RX-2): to no known algorithm, which a library, another
    /// key or nothing at all is too, or to one that is not worse for having
    /// another family, size or curve. It counts besides what the reference
    /// says, and never in the place of it, so it can take nothing back: what is
    /// safe by its name alone is `unknown` here, with the name that the rules ask
    /// for (`ML-KEM-512` in `cnsa-2.0`), and so is a name with more in it than
    /// that (`server-ML-KEM-512`). Of a key whose name says nothing, and
    /// that refers to no known algorithm, it is the size.
    fn own_algorithm_of_key(&self, c: &Component) -> Option<Known> {
        let m = c.crypto.as_ref()?.material.as_ref()?;
        m.algorithm.as_ref()?;
        let size = key_size(m);
        let cipher = cipher_of_key(c);
        let Some((mut own, recognised)) = self.named_key(c, size) else { return cipher.map(Known::new) };
        let by_ref = self.key(c);
        if !recognised && by_ref.is_none() && size.is_some() {
            return Some(Known::new(own));
        }
        let (status, names) = by_ref.as_ref().map_or((QuantumStatus::Unknown, &[][..]), |k| (k.algorithm.status, &k.names));
        let worse = own.status != status && worst_status([own.status, status]) == own.status;
        if !recognised {
            return cipher.map(Known::new).filter(|k| k.names.iter().any(|n| !names.contains(n)));
        }
        // `server-ML-KEM-512`, or `ML-KEM-512` with an OID that is not known: only
        // what is another algorithm than that of the reference counts.
        let unknown = own.status == QuantumStatus::Unknown;
        if own.status.is_pq_safe() && own.status != status && !worse {
            own.status = QuantumStatus::Unknown;
            own.nist_quantum_level = 0;
        }
        let own = Known::new(own);
        // `RSA` as the name of a key says nothing that `RSA-2048` does not, but
        // it does beside `SHA-1`. `EC` is said of every curve.
        let elliptic = |f: Family| matches!(f, Family::Ecdsa | Family::Ecdh | Family::Xdh | Family::EdDsa);
        let known: Vec<Algorithm> = names.iter().flat_map(|n| named(n)).collect();
        let other_family = |f: Family| !known.iter().any(|g| g.family == f || (elliptic(g.family) && elliptic(f)));
        // The parts of a hybrid are in its name alone.
        let other_hybrid = |a: &Algorithm| a.family == Family::HybridKem && !known.iter().any(|k| k.name == a.name);
        let says_more = |n: &String| {
            let more = |a: &Algorithm| a.parameter_set.is_some() || a.curve.is_some() || other_family(a.family) || other_hybrid(a);
            !names.contains(n) && named(n).iter().any(more)
        };
        if unknown {
            // `ML-KEM-1024 (unrecognised variant)`, which is what such a name is
            // read as, and `ML-KEM` are nothing beside `ML-KEM-1024`. HashML-DSA
            // has the keys of ML-DSA.
            let plain = |a: &Algorithm| a.name.split(" (").next().unwrap_or_default().trim_start_matches("Hash").to_string();
            let within = |a: &str, b: &str| b.strip_prefix(a).is_some_and(|rest| rest.is_empty() || rest.starts_with('-'));
            let other = |a: &Algorithm| of_pair(a) && !known.iter().any(|k| a.family == k.family && within(&plain(a), &plain(k)));
            let others: Vec<Algorithm> = own.names.iter().filter(|n| !names.contains(n)).flat_map(|n| named(n)).filter(other).collect();
            // `server-ML-DSA-87` with a reference to `ML-DSA` says which one it is,
            // as `ML-DSA-87` does, and is rated like that.
            let exact = |a: &Algorithm| {
                let general = known.iter().any(|k| a.family == k.family && within(&plain(k), &plain(a)));
                named(&plain(a)).into_iter().next().filter(|x| general && x.status == status && x.status.is_pq_safe())
            };
            let rated: Option<Vec<Algorithm>> = others.iter().map(exact).collect();
            if let Some(x) = rated.and_then(|r| r.into_iter().next()) {
                let level = x.nist_quantum_level;
                return Some(Known::new(Algorithm { status, nist_quantum_level: level, ..own.algorithm }));
            }
            return (!others.is_empty()).then_some(own);
        }
        (worse || own.names.iter().any(says_more)).then_some(own)
    }

    /// The algorithm of a key by its own name and OID, with its size, and whether
    /// these name one that a key can be of.
    fn named_key(&self, c: &Component, size: Option<u32>) -> Option<(Algorithm, bool)> {
        let m = c.crypto.as_ref()?.material.as_ref()?;
        if key_kind(c).is_none() && !is_key(m) {
            return None;
        }
        // A name that says nothing is that of the key and not of an algorithm.
        let mut own = algorithm_of(c);
        let found = recognised(&own);
        if found.by_name.is_empty() && found.by_oid.is_empty() && size.is_none() {
            return None;
        }
        // The SHA-256 in the name of a public key is no algorithm of the key.
        let mut named = found.by_name.iter().chain(&found.by_oid);
        let recognised = if key_kind(c).is_some() { named.any(of_pair) } else { named.next().is_some() };
        if key_kind(c).is_some() && !recognised {
            own.status = worst_status([own.status, QuantumStatus::Unknown]);
            own.nist_quantum_level = 0;
        }
        Some((size.map_or_else(|| own.clone(), |s| with_size(&own, s)), recognised))
    }

    fn known(&self, r: Option<&str>) -> Option<&Known> {
        r.and_then(|r| self.algorithms.get(r))
    }

    fn algorithm(&self, r: Option<&str>) -> Option<Algorithm> {
        self.known(r).map(|k| k.algorithm.clone())
    }

    fn place(&self, c: &Component) -> String {
        place(self.bom, c)
    }

    fn crypto(&self, r: &str) -> Option<&CryptoProperties> {
        self.components.get(r).and_then(|c| c.crypto.as_ref()).map(|p| &p.0)
    }

    /// The public-key algorithm and size behind a certificate's
    /// `subjectPublicKeyRef`: a key component, or the algorithm itself.
    fn public_key(&self, r: Option<&str>) -> (Option<&Known>, Option<u32>) {
        match r.and_then(|r| self.crypto(r)).and_then(|p| p.material.as_ref()) {
            Some(m) => (self.of_key(r, m), m.size.and_then(|s| u32::try_from(s).ok())),
            None => (self.known(r), None),
        }
    }

    /// The algorithm of the key `r`, with its size.
    fn of_key(&self, r: Option<&str>, m: &MaterialProperties) -> Option<&Known> {
        r.and_then(|r| self.keys.get(r)).or_else(|| self.known(m.algorithm.as_deref()))
    }

    /// The algorithms a protocol's reference stands for: an algorithm, or
    /// those of a certificate or a key, whichever kind of key. `None` is one
    /// that is not known, such as the algorithm of a component that is not
    /// there. Nothing is copied: a file can refer to one component a million
    /// times.
    fn referenced(&self, r: &str) -> impl Iterator<Item = Option<&Known>> {
        let own = |r: Option<&str>| r.and_then(|r| self.own.get(r)).map(Some);
        let all = match self.crypto(r) {
            None => [Some(self.known(Some(r))), None, None],
            Some(p) => match (p.asset_type.as_str(), &p.certificate, &p.material) {
                ("algorithm", ..) => [Some(self.known(Some(r))), None, None],
                ("certificate", Some(c), _) => {
                    let key = c.public_key.as_deref();
                    [Some(self.known(c.signature_algorithm.as_deref())), Some(self.public_key(key).0), own(key)]
                }
                (_, _, Some(m)) if m.algorithm.is_some() || is_key(m) => [Some(self.of_key(Some(r), m)), own(Some(r)), None],
                // A nonce or a tag is no algorithm.
                (_, _, Some(_)) => [None, None, None],
                _ => [Some(None), None, None],
            },
        };
        all.into_iter().flatten()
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

/// The protocols CycloneDX 1.6 names, and SSL.
const PROTOCOLS: [&str; 9] = ["tls", "ssh", "ipsec", "ike", "sstp", "wpa", "other", "unknown", "ssl"];

/// What the text of a protocol version says: which of the versions in it are
/// deprecated (SSL, TLS 1.0 and 1.1 by RFC 7568 and RFC 8996, and SSH 1), and
/// whether all of it is understood. The text can be a list or a range (`1.0,
/// 1.3`, `TLSv1.0-1.2`); `<= 1.2` is not understood.
#[derive(Debug, PartialEq, Clone)]
struct Versions {
    /// The deprecated ones, each once, as [`ProtocolInfo::weak_versions`] has
    /// them.
    weak: Vec<&'static str>,
    understood: bool,
}

fn versions(protocol: &str, text: &str) -> Versions {
    let mut out = Versions { weak: Vec::new(), understood: true };
    if !matches!(protocol, "tls" | "ssl" | "ssh") {
        return out;
    }
    let text: Vec<char> = text.chars().take(MAX_CLASSIFIED_CHARS + 1).map(|c| c.to_ascii_lowercase()).collect();
    out.understood &= text.len() <= MAX_CLASSIFIED_CHARS;
    // `TLSv1_2` and `TLS-1-2` are one number: one digit on each side.
    let digit = |i: Option<usize>| i.and_then(|i| text.get(i)).is_some_and(char::is_ascii_digit);
    let numeric = |i: Option<usize>| i.and_then(|i| text.get(i)).is_some_and(|c| c.is_ascii_digit() || *c == '.');
    let joins = |i: usize| digit(i.checked_sub(1)) && digit(Some(i + 1)) && !numeric(i.checked_sub(2)) && !numeric(Some(i + 2));
    // Each word, and whether a dash stands before it.
    let mut words = vec![(String::new(), false)];
    let end_word = |words: &mut Vec<(String, bool)>| {
        if words.last().is_some_and(|(w, _)| !w.is_empty()) {
            words.push((String::new(), false));
        }
    };
    for (i, c) in text.iter().enumerate() {
        match c {
            '-' | '_' if joins(i) => words.last_mut().expect("never empty").0.push('.'),
            c if c.is_ascii_alphanumeric() || *c == '.' => words.last_mut().expect("never empty").0.push(*c),
            c if c.is_whitespace() || matches!(c, ',' | ';' | '/' | '|' | '&' | '-' | '_' | '+' | '\u{2013}' | '\u{2014}') => {
                end_word(&mut words);
                words.last_mut().expect("never empty").1 |= matches!(c, '-' | '\u{2013}' | '\u{2014}');
            }
            _ => {
                out.understood = false;
                end_word(&mut words);
            }
        }
    }
    // By age, so that a range has what is between its ends as well.
    const BY_AGE: [&str; 4] = ["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"];
    let mut weak = |v: &'static str| {
        if !out.weak.contains(&v) {
            out.weak.push(v);
        }
    };
    let mut ssl = false;
    // The version just read, and the one that a range starts with.
    let (mut before, mut from) = (None, None);
    for (word, dash) in words.iter().filter(|(w, _)| !w.is_empty()) {
        ssl |= word.starts_with("ssl");
        let last: Option<usize> = before.take();
        if *dash || word == "to" {
            from = last.or(from);
        }
        let number = word.trim_start_matches(|c: char| c.is_ascii_alphabetic());
        let prefix = &word[..word.len() - number.len()];
        out.understood &= match number.is_empty() {
            true => matches!(prefix, "tls" | "ssl" | "ssh" | "version" | "v" | "and" | "or" | "to"),
            false => matches!(prefix, "" | "tls" | "ssl" | "ssh" | "v" | "tlsv" | "sslv" | "sshv"),
        };
        if number.is_empty() {
            continue;
        }
        let end = number.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(number.len());
        out.understood &= end == number.len();
        let parts: Option<Vec<u32>> = number[..end].trim_matches('.').split('.').map(|p| p.parse().ok()).collect();
        let Some(parts) = parts else {
            out.understood = false;
            continue;
        };
        let rest_is_zero = parts.iter().skip(2).all(|p| *p == 0);
        let age = match (protocol, parts[0], parts.get(1).copied()) {
            ("ssh", 1, _) => {
                weak("SSHv1");
                continue;
            }
            ("ssh", 2, None | Some(0)) => continue,
            ("ssh", ..) => None,
            (_, 2, None | Some(0)) => Some(0),
            (_, 3, None | Some(0)) => Some(1),
            (_, 1, None | Some(0)) | (_, 10, None) => Some(2),
            (_, 1, Some(1)) | (_, 11, None) => Some(3),
            (_, 1, Some(2)) if rest_is_zero => Some(4),
            (_, 1, Some(3)) if rest_is_zero => Some(5),
            (_, 12, None) => Some(4),
            (_, 13, None) => Some(5),
            _ => None,
        };
        let Some(age) = age else {
            out.understood = false;
            continue;
        };
        let start = from.take().unwrap_or(age);
        (start.min(age)..=start.max(age)).filter_map(|a| BY_AGE.get(a)).for_each(|v| weak(v));
        before = Some(age);
    }
    // `SSL` without a version.
    if ssl && !out.weak.iter().any(|w| w.starts_with("SSLv")) {
        out.weak.push("SSL");
    }
    out
}

/// The deprecated versions, the oldest first; `SSL` alone can be both of SSL.
const DEPRECATED: [&str; 6] = ["SSLv2", "SSL", "SSLv3", "TLSv1.0", "TLSv1.1", "SSHv1"];

/// The deprecated versions in one entry of [`ProtocolInfo::weak_versions`], by
/// their place in [`DEPRECATED`], whatever their spelling: `TLSv1` is TLSv1.0.
/// `None` when it is something else: a broken algorithm, or a suite, of which
/// `TLS_RSA_WITH_3DES_EDE_CBC_SHA` starts like a version and has a 3.
pub(crate) fn weak_versions_of(entry: &str) -> Option<Vec<usize>> {
    let start = entry.trim_start();
    let protocol = ["tls", "ssl", "ssh"].into_iter().find(|p| start.get(..3).is_some_and(|s| s.eq_ignore_ascii_case(p)))?;
    let v = Some(versions(protocol, entry)).filter(|v| v.understood && !v.weak.is_empty())?;
    Some(v.weak.iter().filter_map(|w| DEPRECATED.iter().position(|d| d == w)).collect())
}

/// The versions of SSL, TLS or SSH that a name gives (`TLSv1.0 listener`):
/// the text after the protocol's name as far as it can be versions.
fn versions_in(name: &str) -> Vec<(&'static str, String)> {
    let lower = name.to_ascii_lowercase();
    let mut out = Vec::new();
    for protocol in ["tls", "ssl", "ssh"] {
        for (at, _) in lower.match_indices(protocol) {
            let rest = lower[at + protocol.len()..].trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '-' | '_'));
            let rest = rest.strip_prefix("version").unwrap_or(rest);
            let run = |c: char| c.is_ascii_digit() || c.is_whitespace() || matches!(c, '.' | '-' | '_' | ',' | '/' | '+' | 'v');
            let end = rest.find(|c| !run(c)).unwrap_or(rest.len());
            if rest[..end].contains(|c: char| c.is_ascii_digit()) {
                out.push((protocol, rest[..end].trim().to_string()));
            }
        }
    }
    out
}

/// The most entries kept of what is broken in one protocol. One that is not
/// kept is not seen by `diff`, so this is far above what a server offers.
const MAX_WEAK: usize = 256;

/// What a protocol offers, gathered from everything it refers to.
#[derive(Default)]
struct Offer {
    weak: Vec<String>,
    unclear: bool,
    pq: bool,
    classical: bool,
    /// The recognised names of what is offered, for the rules of a policy.
    names: Vec<String>,
    seen: BTreeSet<String>,
}

impl Offer {
    fn weak(&mut self, what: String) {
        if self.weak.len() < MAX_WEAK && !self.weak.contains(&what) {
            self.weak.push(what);
        }
    }

    fn refer(&mut self, k: Option<&Known>) {
        match k {
            None => self.unclear = true,
            Some(k) => {
                self.add(&k.algorithm);
                k.names.iter().for_each(|n| self.name(n));
            }
        }
    }

    fn add(&mut self, a: &Algorithm) {
        self.unclear |= a.status == QuantumStatus::Unknown;
        self.pq |= a.status.is_pq_safe() && matches!(a.family, Family::HybridKem | Family::MlKem);
        self.classical |= a.is_shor_breakable();
        if a.status == QuantumStatus::ClassicallyBroken {
            self.weak(a.name.clone());
        }
    }

    fn name(&mut self, name: &str) {
        if !self.seen.contains(name) {
            self.seen.insert(name.to_string());
            self.names.push(name.to_string());
        }
    }

    fn version(&mut self, protocol: &str, text: &str) {
        let v = versions(protocol, text);
        v.weak.iter().for_each(|w| self.weak((*w).to_string()));
        self.unclear |= !v.understood;
    }
}

/// A `protocol` component, from everything it refers to. What is broken in
/// it stands in `weak_versions`, whatever is offered beside it, and it is
/// post-quantum only when every part of it is known.
fn protocol_of(c: &Component, index: &Index) -> ProtocolInfo {
    let pp = c.crypto.as_ref().and_then(|p| p.protocol.as_ref());
    let given = pp.and_then(|pp| clean_opt(&pp.kind)).unwrap_or_else(|| "unknown".into()).to_ascii_lowercase();
    let mut offer = Offer::default();
    // `tlsv1` is no type of CycloneDX, but it says a protocol and a version.
    let base = ["tls", "ssl", "ssh"].into_iter().find(|p| given.starts_with(p) && !PROTOCOLS.contains(&given.as_str()));
    let protocol = match base {
        Some(base) => {
            offer.version(base, &given[base.len()..]);
            base.to_string()
        }
        None => {
            offer.unclear |= !PROTOCOLS.contains(&given.as_str());
            given
        }
    };
    let name = clean(&c.name);
    for (of, text) in versions_in(&name) {
        if !versions(of, &text).weak.is_empty() {
            offer.version(of, &text);
        }
    }
    let directive = name.strip_prefix(&format!("{} ", protocol.to_uppercase())).map(str::to_string).unwrap_or(name);

    if let Some(pp) = pp {
        match &pp.version {
            Some(v) => offer.version(&protocol, v),
            None if protocol == "ssl" => offer.weak("SSL".into()),
            None => {}
        }
        for r in pp.crypto_refs.iter().chain(pp.suites.iter().flat_map(|s| &s.algorithms)) {
            index.referenced(r).for_each(|k| offer.refer(k));
        }
        for s in &pp.suites {
            let name = s.name.as_deref().map(str::trim).unwrap_or_default();
            let named = identify_all(&name.chars().take(MAX_CLASSIFIED_CHARS).collect::<String>());
            // A suite by its number alone, or by a name that says nothing.
            offer.unclear |= named.is_empty() && !(name.is_empty() && !s.algorithms.is_empty());
            for a in &named {
                offer.add(a);
                offer.name(&a.name);
            }
        }
        offer.unclear |= pp.ikev2.is_some();
    }
    ProtocolInfo {
        protocol,
        directive,
        offered: offer.names,
        pq_offered: offer.pq && !offer.unclear,
        classical_offered: offer.classical,
        weak_versions: offer.weak,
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

/// The types of component in CycloneDX 1.6.
const COMPONENT_TYPES: [&str; 13] = [
    "application",
    "framework",
    "library",
    "container",
    "platform",
    "operating-system",
    "device",
    "device-driver",
    "firmware",
    "file",
    "machine-learning-model",
    "data",
    "cryptographic-asset",
];

/// Refuse a kind of asset that is not one of CycloneDX 1.6: `Private-Key`
/// would be passed over as something AegisQ does not report. So would a
/// private key on a component that says it is something else.
fn check_kinds(bom: &Bom, c: &Component) -> Result<(), CbomError> {
    let bad = |what: &str| Err(CbomError::Invalid(format!("{} {what}", place(bom, c))));
    // `Cryptographic-Asset`, or no type, would be passed over as a library
    // (U68A-7).
    if !COMPONENT_TYPES.contains(&c.kind.as_str()) {
        return bad(if c.kind.is_empty() { "has no type" } else { "has a type that CycloneDX 1.6 does not define" });
    }
    let Some(p) = &c.crypto else { return Ok(()) };
    if !ASSET_TYPES.contains(&p.asset_type.as_str()) {
        return bad("has an assetType that CycloneDX 1.6 does not define");
    }
    match p.material.as_ref().and_then(|m| m.kind.as_deref()) {
        Some(kind) if !MATERIAL_TYPES.contains(&kind) => {
            bad("has a relatedCryptoMaterialProperties type that CycloneDX 1.6 does not define")
        }
        Some(PRIVATE_KEY) if p.asset_type != "related-crypto-material" => {
            bad("holds a private-key, but its assetType is not related-crypto-material")
        }
        _ => Ok(()),
    }
}

/// The size of a key, if it is given: 0 is none.
fn key_size(m: &MaterialProperties) -> Option<u32> {
    m.size.and_then(|s| u32::try_from(s).ok()).filter(|s| *s > 0)
}

/// Whether the type of a material says that it is a key.
fn is_key(m: &MaterialProperties) -> bool {
    matches!(m.kind.as_deref(), Some(PRIVATE_KEY | "public-key" | "secret-key" | "key"))
}

/// Whether a public or private key can be one of `a`.
fn of_pair(a: &Algorithm) -> bool {
    matches!(purpose(a.primitive), Some(Purpose::Signature | Purpose::KeyEstablishment))
}

/// The cipher that a public or private key says it is of, which none is. By its
/// OID, or by a name with nothing else in it than `key` and the like: `AES-128
/// key`, but not `v1.0-rc2`, `seed key` or `TLS_AES_128_GCM_SHA256 server key`. A
/// hash in the name is mostly that of its fingerprint.
fn cipher_of_key(c: &Component) -> Option<Algorithm> {
    const KEY: &[&str] = &["key", "keys", "kek", "dek", "public", "private", "secret"];
    // Also words, or parts of a name.
    const WORDS: &[&str] = &["seed", "aria", "idea", "magma", "serpent", "ascon"];
    key_kind(c)?;
    let cipher = |a: &Algorithm| matches!(a.primitive, Primitive::BlockCipher | Primitive::StreamCipher | Primitive::Ae);
    let own = algorithm_of(c);
    let status = |a: Algorithm| Algorithm { status: worst_status([a.status, QuantumStatus::Unknown]), nist_quantum_level: 0, ..a };
    if recognised(&own).by_oid.iter().any(cipher) {
        return Some(status(own));
    }
    let head: String = c.name.chars().take(MAX_CLASSIFIED_CHARS).collect();
    let words: Vec<&str> = head.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).collect();
    let is = |w: &&str, list: &[&str]| list.iter().any(|k| w.eq_ignore_ascii_case(k));
    let rest: Vec<&str> = words.into_iter().filter(|w| !is(w, KEY)).collect();
    if matches!(rest.as_slice(), [one] if is(one, WORDS)) {
        return None;
    }
    named(&rest.join("-")).into_iter().find(|a| cipher(a) && only_names(&a.name, &rest.concat())).map(status)
}

/// Whether `text` is nothing but `cipher`, as others spell it too: `TripleDES`,
/// `ARC4`, `RC4-128`, `aes128key`, `DES-EDE3-CBC`.
fn only_names(cipher: &str, text: &str) -> bool {
    const SPELT: &[(&str, &str)] = &[
        ("tripledes", "3des"),
        ("desede3", "3des"),
        ("desede", "3des"),
        ("des3", "3des"),
        ("tdes", "3des"),
        ("tdea", "3des"),
        ("arcfour", "rc4"),
        ("arc4", "rc4"),
        ("xchacha", "chacha"),
    ];
    const MORE: &[&str] = &["bit", "bits", "cbc", "ecb", "ctr", "cfb", "ofb", "gcm", "ccm"];
    const SIZES: &[&str] = &["40", "56", "64", "80", "112", "128", "168", "192", "256"];
    let plain = |s: &str| s.chars().filter(|c| c.is_alphanumeric()).collect::<String>().to_lowercase();
    let (cipher, text) = (plain(cipher), plain(text));
    let text = text.strip_suffix("key").unwrap_or(&text);
    let spelt = SPELT.iter().find_map(|(from, to)| text.strip_prefix(from).map(|rest| format!("{to}{rest}")));
    let Some(rest) = spelt.as_deref().unwrap_or(text).strip_prefix(cipher.as_str()) else { return false };
    let rest = SIZES.iter().find_map(|n| rest.strip_prefix(n)).unwrap_or(rest);
    rest.is_empty() || MORE.contains(&rest)
}

/// The kind of key a component is, if it is one that AegisQ reports. A type
/// that leaves it open does not hide a private key whose name says that it is
/// one (GX-6).
fn key_kind(c: &Component) -> Option<KeyMaterialKind> {
    let p = c.crypto.as_ref().filter(|p| p.asset_type == "related-crypto-material" || p.material.is_some())?;
    match p.material.as_ref().and_then(|m| m.kind.as_deref()) {
        Some(PRIVATE_KEY) => Some(KeyMaterialKind::PrivateKey),
        Some("public-key") => Some(KeyMaterialKind::PublicKey),
        None | Some("key" | "secret-key" | "other" | "unknown") if named_private_key(&c.name) => Some(KeyMaterialKind::PrivateKey),
        _ => None,
    }
}

/// Whether a name ends in "private key", but for a number or a bracket:
/// `RSA private key (2048)`, and not `private key ID`.
fn named_private_key(name: &str) -> bool {
    let end = name.trim_end_matches(|c: char| !c.is_alphabetic());
    let letters: Vec<char> = end.chars().rev().filter(|c| c.is_alphanumeric()).take(10).flat_map(char::to_lowercase).collect();
    letters.iter().rev().collect::<String>() == "privatekey"
}

/// Whether [`asset_of`] makes something of a cryptographic asset, without
/// making it.
fn is_reported(c: &Component) -> bool {
    c.crypto.as_ref().is_none_or(|p| match p.asset_type.as_str() {
        "related-crypto-material" => key_kind(c).is_some(),
        t => ASSET_TYPES.contains(&t),
    })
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
    // The type alone says that it is one; its name says which.
    let Some(p) = c.crypto.as_ref() else { return Some(AssetKind::Algorithm) };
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
                public_key_algorithm: public_key_algorithm.map(|k| k.algorithm.clone()),
                public_key_bits,
                format: get(|cp| &cp.format).unwrap_or_else(|| "X.509".into()),
            })))
        }
        "protocol" => Some(AssetKind::Protocol(protocol_of(c, index))),
        "related-crypto-material" => {
            let format = p.material.as_ref().and_then(|m| clean_opt(&m.format)).unwrap_or_else(|| "format not given".into());
            Some(AssetKind::KeyMaterial { kind: key_kind(c)?, format })
        }
        _ => None,
    }
}

/// The primary algorithm of a component's findings, for best-effort reads.
fn primary_algorithm(c: &Component, asset: &AssetKind, index: &Index) -> Option<Algorithm> {
    match asset {
        AssetKind::Algorithm => index.algorithm(c.bom_ref.as_deref()).or_else(|| Some(algorithm_of(c))),
        AssetKind::Certificate(info) => info.public_key_algorithm.clone().or_else(|| info.signature_algorithm.clone()),
        AssetKind::KeyMaterial { .. } => index.key(c).map(|k| k.algorithm.clone()),
        AssetKind::Protocol(_) | AssetKind::Library(_) => None,
    }
}

/// The same asset as its key describes itself, where the reference of the key
/// says something else ([`Index::own_algorithm_of_key`]).
fn by_own_name(c: &Component, asset: &AssetKind, index: &Index) -> Option<(AssetKind, Algorithm)> {
    let p = c.crypto.as_ref()?;
    let key = match asset {
        AssetKind::KeyMaterial { .. } => c.bom_ref.as_deref(),
        AssetKind::Certificate(_) => Some(p.certificate.as_ref()?.public_key.as_deref()?),
        _ => return None,
    };
    let own = match key {
        Some(r) => index.own.get(r)?.algorithm.clone(),
        None => index.own_algorithm_of_key(c)?.algorithm,
    };
    let mut asset = asset.clone();
    if let AssetKind::Certificate(info) = &mut asset {
        info.public_key_algorithm = Some(own.clone());
    }
    Some((asset, own))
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
            return Err(CbomError::Unsupported(format!(
                "the occurrences of the CBOM give more than {MAX_FINDINGS} findings, the limit for CBOM input"
            )));
        }
        self.hold(serde_json::to_string(of).map_or(usize::MAX, |s| s.len()).saturating_mul(n))
    }

    /// One more copy of an algorithm that a finding refers to.
    fn copy(&mut self, a: &Algorithm) -> Result<(), CbomError> {
        let text = [&a.parameter_set, &a.curve, &a.mode, &a.oid].into_iter().flatten().map(String::len).sum::<usize>();
        self.hold(std::mem::size_of::<Algorithm>() + a.name.len() + text)
    }

    fn hold(&mut self, bytes: usize) -> Result<(), CbomError> {
        self.bytes = self.bytes.saturating_add(bytes);
        if self.bytes > MAX_FINDING_BYTES {
            return Err(CbomError::Unsupported(format!(
                "the occurrences of the CBOM repeat more than {MAX_FINDING_BYTES} bytes of their components, the limit for CBOM input"
            )));
        }
        Ok(())
    }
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

fn occurrences(c: &Component) -> &[Obj<Occurrence>] {
    c.evidence.as_ref().map(|e| e.occurrences.as_slice()).unwrap_or_default()
}

/// A component for [`FromCbom`], by its exact `bom-ref`, or by its name,
/// which is never the `bom-ref` of another one.
fn component_id(c: &Component) -> [u8; 32] {
    let (kind, id) = c.bom_ref.as_deref().map_or(("name", c.name.as_str()), |r| ("ref", r));
    Sha256::new().chain_update(kind).chain_update([0]).chain_update(id).finalize().into()
}

/// The component of a finding, for [`FromCbom`]. `best_effort` is what was
/// read of a finding without an identity.
fn of_component(c: &Component, placed: bool, best_effort: Option<&Finding>) -> OfComponent {
    let content = |f: &Finding| serde_json::to_vec(&(&f.asset, &f.algorithm)).ok().map(|v| Sha256::digest(v).into());
    OfComponent { id: component_id(c), by_ref: c.bom_ref.is_some(), placed, content: best_effort.and_then(content) }
}

/// The component of each of [`best_effort_findings`]. All occurrences of one
/// algorithm say the same.
fn of_component_each(c: &Component, found: &[(String, AssessedFinding)]) -> Vec<OfComponent> {
    let n = occurrences(c).len();
    let of = |f: &[(String, AssessedFinding)]| std::iter::repeat_n(of_component(c, n > 0, f.first().map(|(_, f)| &f.finding)), f.len());
    found.chunks(n.max(1)).flat_map(of).collect()
}

/// The components that the findings of `of` hold already: the algorithms
/// they refer to, and the key of a certificate. An algorithm refers to
/// nothing, and a key only to an algorithm, so nothing covers itself.
fn covered<'a>(of: &[&'a Component], index: &Index) -> BTreeSet<&'a str> {
    let mut out = BTreeSet::new();
    for c in of.iter().filter(|c| c.kind == "cryptographic-asset" && is_reported(c)) {
        let Some(p) = c.crypto.as_ref().filter(|p| p.asset_type != "algorithm") else { continue };
        out.extend(references(c).into_iter().filter(|r| index.algorithms.contains_key(r)));
        let key = p.certificate.as_ref().filter(|_| p.asset_type == "certificate").and_then(|cp| cp.public_key.as_deref());
        let is_public = |r: &&str| index.components.get(r).and_then(|c| key_kind(c)) == Some(KeyMaterialKind::PublicKey);
        out.extend(key.filter(is_public));
    }
    out
}

/// The places of the first few of `of`.
fn places(of: &[&Component], index: &Index) -> String {
    let mut names: Vec<String> = of.iter().take(NAMED_PLACES).map(|c| index.place(c)).collect();
    if of.len() > names.len() {
        names.push("...".into());
    }
    names.join(", ")
}

/// What is said of the assets that are findings without a location.
fn nowhere_note(of: &[&Component], index: &Index) -> Option<String> {
    (!of.is_empty()).then(|| {
        format!(
            "{} cryptographic asset(s) of a CBOM have no evidence.occurrences, so where they are is not known; each is listed once, at \
             its bom-ref: {}.",
            of.len(),
            places(of, index)
        )
    })
}

/// The findings of one component read best effort, one per occurrence, each
/// with its identity. An asset without an occurrence is one finding, at the
/// component's `bom-ref`. A key that says something else of itself than its
/// reference has as many again.
fn best_effort_findings(
    c: &Component,
    asset: AssetKind,
    index: &Index,
    policy: &Policy,
    budget: &mut Budget,
) -> Result<Vec<(String, AssessedFinding)>, CbomError> {
    let algorithm = primary_algorithm(c, &asset, index);
    let own = by_own_name(c, &asset, index);
    let mut out = findings_of(c, asset, algorithm, policy, budget)?;
    if let Some((asset, algorithm)) = own {
        out.extend(findings_of(c, asset, Some(algorithm), policy, budget)?);
    }
    Ok(out)
}

/// The findings of `c` as `asset` with `algorithm`, one per occurrence.
fn findings_of(
    c: &Component,
    asset: AssetKind,
    algorithm: Option<Algorithm>,
    policy: &Policy,
    budget: &mut Budget,
) -> Result<Vec<(String, AssessedFinding)>, CbomError> {
    let occurrences = occurrences(c);
    let identity = Identity::new(c, algorithm.as_ref());
    // No path: `crypto/**` does not select `crypto/algorithm/rsa-1024@1.2.840`.
    let nowhere = Location { path: format!("bom-ref:{}", component_ref(c)), line: None };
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

/// Findings of a CBOM with AegisQ's per-occurrence identities. `from_cbom`
/// gets the digests of their evidence, as far as it has them.
fn exact(all: &[&Component], index: &Index, notes: &mut Vec<String>, from_cbom: &mut FromCbom) -> Result<Vec<AssessedFinding>, CbomError> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut unidentified = 0;
    let mut budget = Budget::default();
    let mut nowhere = Vec::new();
    // What the identified components stand on: their algorithms and keys
    // have no occurrence of their own.
    let mut used: BTreeSet<&str> = BTreeSet::new();
    let mut unused: Vec<&Component> = Vec::new();
    for c in all {
        let occurrences = occurrences(c);
        let ids: Vec<&str> =
            c.properties.iter().filter(|p| p.name == OCCURRENCE_PROPERTY).map(|p| p.value.as_deref().unwrap_or("")).collect();
        if ids.is_empty() {
            // A reportable asset without identities in a CBOM that has them
            // elsewhere cannot be compared, and leaving it out would read
            // its findings as resolved (AQ-06).
            if !occurrences.is_empty() && c.kind == "cryptographic-asset" && asset_of(c, index).is_some() {
                return Err(CbomError::Invalid(format!(
                    "{} has occurrences but no {OCCURRENCE_PROPERTY}, while other components have one; \
                     a CBOM is read either with every occurrence identified or with none",
                    index.place(c)
                )));
            }
            unidentified += usize::from(!occurrences.is_empty());
            if c.kind == "cryptographic-asset" {
                unused.push(c);
            }
            continue;
        }
        used.extend(references(c));
        if ids.len() != occurrences.len() {
            return Err(CbomError::Invalid(format!(
                "{} has {} occurrences but {} {OCCURRENCE_PROPERTY} properties",
                index.place(c),
                occurrences.len(),
                ids.len()
            )));
        }
        let mut asset = asset_of(c, index).ok_or_else(|| {
            CbomError::Invalid(format!("{} has occurrence identities but is not an asset AegisQ reports", index.place(c)))
        })?;
        if let AssetKind::Protocol(p) = &mut asset {
            // Each of these is a finding of its own in a report of AegisQ.
            p.offered.clear();
            if let Some(weak) = property(c, WEAK_VERSIONS_PROPERTY) {
                for v in clean(weak).split(',').map(str::trim).filter(|v| !v.is_empty()) {
                    if !p.weak_versions.iter().any(|w| w == v) {
                        p.weak_versions.push(v.to_string());
                    }
                }
            }
        }
        // AegisQ calls the uses it could not classify "unknown": no name.
        let own = primary_algorithm(c, &asset, index).filter(|a| matches!(asset, AssetKind::Algorithm) && a.name != "unknown");
        let base = Finding::new(asset.clone(), own, Usage::Unknown, Location { path: String::new(), line: None }, DETECTOR);
        budget.take(occurrences.len(), &base)?;
        for (o, raw) in occurrences.iter().zip(ids) {
            let Obj(id): Obj<OccurrenceIdentity> = serde_json::from_str(raw)
                .map_err(|e| CbomError::Invalid(format!("{}: {OCCURRENCE_PROPERTY} is not valid: {}", index.place(c), json_error(&e))))?;
            let bad =
                |field: &str| CbomError::Invalid(format!("{}: the {field} of an occurrence is not one AegisQ writes", index.place(c)));
            if !is_fingerprint(&id.fingerprint) {
                return Err(bad("fingerprint"));
            }
            let usage = parse_usage(&id.usage).ok_or_else(|| bad("usage"))?;
            let priority = Priority::parse(&id.priority).ok_or_else(|| bad("priority"))?;
            let status = parse_status(&id.status).ok_or_else(|| bad("status"))?;
            used.extend(id.algorithm.as_deref().and_then(|r| index.components.get_key_value(r)).map(|(r, _)| *r));
            let mut f = Finding { usage, location: location(o), ..base.clone() };
            if !matches!(asset, AssetKind::Algorithm) {
                if let Some(k) = index.known(id.algorithm.as_deref()) {
                    budget.copy(&k.algorithm)?;
                    f.algorithm = Some(k.algorithm.clone());
                }
            }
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
                return Err(CbomError::Invalid(format!("a fingerprint appears more than once, the second time in {}", index.place(c))));
            }
            from_cbom.components.push(of_component(c, true, None));
            from_cbom.evidence.push(id.evidence.filter(|e| is_fingerprint(e)));
            out.push(AssessedFinding { finding: f, assessment, fingerprint });
        }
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
    // A private key is never a part of something else.
    let private = |c: &Component| key_kind(c) == Some(KeyMaterialKind::PrivateKey);
    unused.retain(|c| c.bom_ref.as_deref().is_none_or(|r| !used.contains(r)) || private(c));
    let held = covered(&unused, index);
    unused.retain(|c| c.bom_ref.as_deref().is_none_or(|r| !held.contains(r)));
    let (listed, left_out): (Vec<&Component>, Vec<&Component>) = unused.into_iter().partition(|c| is_reported(c));
    for c in &listed {
        let Some(asset) = asset_of(c, index) else { continue };
        let found = best_effort_findings(c, asset, index, &Policy::default(), &mut budget)?;
        from_cbom.components.extend(of_component_each(c, &found));
        nowhere.extend(found);
        from_cbom.unplaced.insert(component_id(c));
    }
    for f in with_fingerprints(nowhere) {
        if !seen.insert(f.fingerprint.clone()) {
            return Err(CbomError::Invalid("the fingerprint of an asset without an identity appears more than once".into()));
        }
        out.push(f);
    }
    notes.extend(nowhere_note(&listed, index));
    if !left_out.is_empty() {
        notes.push(format!(
            "{} cryptographic asset(s) of a CBOM have neither an occurrence nor a finding that refers to them and were not compared or \
             checked: {}.",
            left_out.len(),
            places(&left_out, index)
        ));
    }
    Ok(out)
}

/// Findings of a CBOM without per-occurrence identities: one per occurrence
/// of a cryptographic asset, identified by the component's bom-ref, its
/// algorithm and the occurrence's path, numbered by line, and one for each
/// asset without an occurrence that no other finding holds.
fn best_effort(
    all: &[&Component],
    index: &Index,
    notes: &mut Vec<String>,
    from_cbom: &mut FromCbom,
) -> Result<Vec<AssessedFinding>, CbomError> {
    let policy = Policy::default();
    let mut budget = Budget::default();
    let mut out: Vec<(String, AssessedFinding)> = Vec::new();
    let held = covered(all, index);
    let (mut nowhere, mut other_material, mut vague_material, mut not_crypto) = (Vec::new(), Vec::new(), Vec::new(), 0);
    for c in all {
        if c.kind != "cryptographic-asset" {
            not_crypto += 1;
            continue;
        }
        if occurrences(c).is_empty() {
            from_cbom.unplaced.insert(component_id(c));
        }
        let Some(asset) = asset_of(c, index) else {
            // Its place is not what the later CBOM leaves out.
            from_cbom.unplaced.insert(component_id(c));
            // A `key` can be a private key: it is not said.
            let kind = c.crypto.as_ref().and_then(|p| p.material.as_ref()).and_then(|m| m.kind.as_deref());
            match kind {
                None | Some("key" | "other" | "unknown") => vague_material.push(*c),
                Some(_) => other_material.push(*c),
            }
            continue;
        };
        if occurrences(c).is_empty() {
            if c.bom_ref.as_deref().is_some_and(|r| held.contains(r)) {
                continue;
            }
            nowhere.push(*c);
        }
        let found = best_effort_findings(c, asset, index, &policy, &mut budget)?;
        from_cbom.components.extend(of_component_each(c, &found));
        out.extend(found);
    }
    notes.extend(nowhere_note(&nowhere, index));
    let mut skipped = Vec::new();
    for (of, what) in [
        (other_material, "cryptographic asset(s) of a kind AegisQ does not report (secret keys, nonces and other related material)"),
        (vague_material, "cryptographic asset(s) that do not say whether they hold a private key (type key, other, unknown or none)"),
    ] {
        if !of.is_empty() {
            skipped.push(format!("{} {what}: {}", of.len(), places(&of, index)));
        }
    }
    if not_crypto > 0 {
        skipped.push(format!("{not_crypto} component(s) that are not cryptographic assets (libraries, applications...)"));
    }
    if !skipped.is_empty() {
        notes.push(format!("Read from a CBOM best effort; not compared: {}.", skipped.join("; ")));
    }
    Ok(with_fingerprints(out))
}

/// The values of `compositions[].aggregate` in CycloneDX 1.6 that call a
/// part of the BOM incomplete, and the others.
const INCOMPLETE: [&str; 7] = [
    "incomplete",
    "incomplete_first_party_only",
    "incomplete_first_party_proprietary_only",
    "incomplete_first_party_opensource_only",
    "incomplete_third_party_only",
    "incomplete_third_party_proprietary_only",
    "incomplete_third_party_opensource_only",
];
const OTHER_AGGREGATES: [&str; 3] = ["complete", "unknown", "not_specified"];

/// The coverage AegisQ wrote into a CBOM's metadata, if it did, and what the
/// `compositions` of any tool say, and what is `missing` from it.
fn coverage_of(properties: &[Obj<Property>], bom: &Bom, missing: Option<String>) -> Result<Option<EvidenceCoverage>, CbomError> {
    let mut incomplete = 0;
    for (i, c) in bom.compositions.iter().enumerate() {
        match c.aggregate.as_deref() {
            Some(a) if INCOMPLETE.contains(&a) => incomplete += 1,
            Some(a) if !OTHER_AGGREGATES.contains(&a) => {
                return Err(CbomError::Invalid(format!("compositions[{i}] has an aggregate that CycloneDX 1.6 does not define")));
            }
            _ => {}
        }
    }
    let said = (incomplete > 0).then(|| format!("{incomplete} of the CBOM's compositions are incomplete"));
    let values = |name: &'static str| properties.iter().filter(move |p| p.name == name).map(|p| p.value.as_deref().unwrap_or_default());
    let coverage = EvidenceCoverage::from_properties(
        values("aegisq:coverage.complete"),
        values("aegisq:coverage.evidenceStatus"),
        values("aegisq:coverage.failure").chain(said.as_deref()).chain(missing.as_deref()),
    );
    // One that is there twice says nothing.
    let one = |name| {
        let mut v = values(name);
        v.next().filter(|_| v.next().is_none())
    };
    let scope = one("aegisq:coverage.scope")
        .and_then(DeclaredScope::from_statement)
        .map(|s| s.with_target(one("aegisq:coverage.target"), one("aegisq:coverage.targetPath"), one("aegisq:coverage.kmsExports")));
    Ok(coverage.map(|c| EvidenceCoverage { scope, ..c }))
}

/// The assumptions AegisQ writes into a CBOM, under their names in the
/// native report; `Null` when there are none. The scopes are not among them.
fn assumptions_of(properties: &[Obj<Property>]) -> serde_json::Value {
    let mut out = serde_json::Map::new();
    for (name, key) in [
        ("aegisq:mosca.dataLifetimeYears", "data_lifetime_years"),
        ("aegisq:mosca.migrationYears", "migration_years"),
        ("aegisq:mosca.signatureValidityYears", "signature_validity_years"),
        ("aegisq:mosca.crqcCdf", "crqc_cdf"),
        ("aegisq:mosca.crqcCdfIsIllustrativeDefault", "crqc_cdf_is_illustrative_default"),
    ] {
        // One that is not JSON is kept as `null`, which equals no assumption.
        for p in properties.iter().filter(|p| p.name == name) {
            let v = serde_json::from_str(p.value.as_deref().unwrap_or_default()).unwrap_or_default();
            out.insert(key.into(), v);
        }
    }
    if out.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::Value::Object(out)
    }
}

/// Read a CycloneDX 1.6 CBOM (JSON) into a [`Snapshot`].
pub fn read(bytes: &[u8]) -> Result<Snapshot, CbomError> {
    if bytes.len() > MAX_CBOM_BYTES {
        return Err(CbomError::TooLarge { len: bytes.len(), limit: MAX_CBOM_BYTES });
    }
    check_parts(bytes)?;
    let Obj(bom): Obj<Bom> = serde_json::from_slice(bytes).map_err(CbomError::Json)?;
    if bom.bom_format != "CycloneDX" {
        return Err(CbomError::Unsupported("the bomFormat is not CycloneDX".into()));
    }
    if bom.spec_version != SPEC_VERSION {
        return Err(CbomError::Unsupported(format!(
            "the specVersion of the CBOM is not supported; AegisQ reads CycloneDX {SPEC_VERSION} CBOMs"
        )));
    }
    let metadata = bom.metadata.as_ref();
    let described = metadata.and_then(|m| m.component.as_ref());
    let mut all = Vec::new();
    // The application described is no finding of its own, but it can be an
    // asset, and it can hold some. The same goes for what was used to make
    // it and for what it was made from.
    // The older form of `metadata.tools` has tools, which have no type.
    let legacy = metadata.and_then(|m| m.tools.as_ref()).is_some_and(|t| matches!(t, Tools::Legacy(_)));
    visit(&bom, &mut |c, steps, part| {
        let counted = part && !described.is_some_and(|d| std::ptr::eq(&d.0, c));
        let tool = legacy && c.kind.is_empty() && matches!(steps[..], [("metadata.tools.components", _)]);
        let known = tool || COMPONENT_TYPES.contains(&c.kind.as_str()) && c.kind != "cryptographic-asset";
        if counted || !known || c.crypto.is_some() {
            all.push(c);
        }
    });
    // A component that carries cryptoProperties but whose type is not
    // `cryptographic-asset` (a misspelt type, for instance) would be skipped
    // and its findings would read as resolved (AQ-06).
    if let Some(c) = all.iter().find(|c| c.kind != "cryptographic-asset" && c.crypto.is_some()) {
        return Err(CbomError::Invalid(format!("{} has cryptoProperties but type is not \"cryptographic-asset\"", place(&bom, c))));
    }
    all.iter().try_for_each(|c| check_kinds(&bom, c))?;
    let index = Index::new(&bom, &all)?;
    let identified = all.iter().any(|c| c.properties.iter().any(|p| p.name == OCCURRENCE_PROPERTY));
    let tools = metadata.and_then(|m| m.tools.as_ref()).map(Tools::list).unwrap_or_default();
    let aegisq = tools.iter().find(|t| t.name == "aegisq");
    // A scan of AegisQ without a finding has no occurrence to identify.
    let own = identified || aegisq.is_some() && all.iter().all(|c| occurrences(c).is_empty());
    let mut notes = Vec::new();
    let subject = described.map(|c| clean(&c.name)).unwrap_or_default();
    let mut from_cbom = FromCbom { subject_altered: described.is_some_and(|c| c.name != subject), ..FromCbom::default() };
    let findings =
        if own { exact(&all, &index, &mut notes, &mut from_cbom)? } else { best_effort(&all, &index, &mut notes, &mut from_cbom)? };
    let dangling = all.iter().flat_map(|c| references(c)).filter(|r| !index.components.contains_key(r)).count();

    // The key of a certificate or the suite of a protocol is not there, so
    // nothing about it was checked: the CBOM is not whole (V11-2).
    let missing =
        (dangling > 0).then(|| format!("{dangling} reference(s) of the CBOM name no component of it, so what they stand for is unknown"));
    let properties = metadata.map(|m| m.properties.as_slice()).unwrap_or_default();
    let origin = properties.iter().find(|p| p.name == POLICY_ORIGIN_PROPERTY).and_then(|p| p.value.as_deref());
    let version = aegisq.and_then(|t| clean_opt(&t.version)).unwrap_or_default();
    let mut digests = properties.iter().filter(|p| p.name == ASSUMPTIONS_PROPERTY).map(|p| p.value.as_deref());
    from_cbom.assumptions_sha256 = digests.next().flatten().filter(|d| is_fingerprint(d) && digests.next().is_none()).map(str::to_string);
    let mut snapshot = Snapshot {
        schema_version: None,
        subject,
        generated: metadata.and_then(|m| clean_opt(&m.timestamp)).unwrap_or_default(),
        version,
        assumptions: assumptions_of(properties),
        coverage: coverage_of(properties, &bom, missing)?,
        policy_source: None,
        policy_origin: origin.and_then(PolicyOrigin::parse),
        findings,
        ai_assets: None,
        format: InputFormat::Cbom,
        best_effort: !own,
        notes,
        from_cbom,
    };
    snapshot.settle();
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// U89A-2: a list and a range are the same versions.
    #[test]
    fn the_versions_of_a_range_are_named() {
        for (text, weak, understood) in [
            ("1.0-1.2", &["TLSv1.0", "TLSv1.1"][..], true),
            ("1.2-1.0", &["TLSv1.0", "TLSv1.1"], true),
            ("SSLv2 \u{2013} TLSv1.3", &["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"], true),
            ("1.0\u{a0}-\u{3000}1.2", &["TLSv1.0", "TLSv1.1"], true),
            ("1-0, 1-2", &["TLSv1.0"], true),
            ("1.0, 1.2", &["TLSv1.0"], true),
            ("ssl", &["SSL"], true),
            ("<= 1.2", &[], false),
        ] {
            let v = versions("tls", text);
            assert_eq!((v.weak.as_slice(), v.understood), (weak, understood), "{text}");
        }
        for (entry, want) in [
            ("SSH 1.99", &["SSHv1"][..]),
            ("TLSv1", &["TLSv1.0"]),
            ("SSL", &["SSL"]),
            ("TLS 1.0-1.2", &["TLSv1.0", "TLSv1.1"]),
            ("3DES", &[]),
            ("TLSv1.2", &[]),
            ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", &[]),
            ("SSL_RSA_WITH_DES_CBC_SHA", &[]),
            ("SSL_CK_DES_192_EDE3_CBC_WITH_MD5", &[]),
            ("tls\u{e9} 1.0", &[]),
        ] {
            let ages = weak_versions_of(entry).unwrap_or_default();
            assert_eq!(ages.iter().map(|i| DEPRECATED[*i]).collect::<Vec<_>>(), want, "{entry}");
        }
    }

    #[cfg(feature = "signing")]
    /// Every field that is read stands in [`FIELDS`], or a signed CBOM could
    /// have it in another case.
    #[test]
    fn the_list_of_fields_is_whole() {
        let source = include_str!("cbom_in.rs");
        let types = source.split_once("deny_unknown_fields)]").unwrap().1.split_once("/// Refuse a document").unwrap().0;
        let (mut renamed, mut seen) = (None, 0);
        for line in types.lines().map(str::trim) {
            if let Some((_, r)) = line.split_once("rename = \"") {
                renamed = r.split('"').next();
            } else if let Some((name, _)) =
                line.split_once(": ").filter(|(n, _)| n.chars().all(|c| c.is_ascii_lowercase() || "_0123456789".contains(c)))
            {
                let name = renamed.take().unwrap_or(name);
                assert!(name == "$schema" || FIELDS.contains(&name), "{name}");
                seen += 1;
            }
        }
        assert!(seen >= FIELDS.len(), "{seen}");
    }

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
