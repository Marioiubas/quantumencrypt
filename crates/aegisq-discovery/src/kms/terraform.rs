//! KMS keys declared in Terraform `.tf` files (workstream 07-04, THREAT_MODEL
//! T33), and in Terraform state (`*.tfstate`) when `--include-tfstate` asks
//! for it.
//!
//! `.tf` files are parsed with hcl-rs (`hcl::edit`, whose parser caps
//! nesting at 64 levels), and only `resource` blocks of four types are read,
//! through an attribute allow-list per type ([`ALLOWED`]):
//!
//! | Resource | Attributes read |
//! |---|---|
//! | `aws_kms_key` | `key_spec`, `customer_master_key_spec`, `key_usage`, `enable_key_rotation` |
//! | `google_kms_crypto_key` | `purpose`, `rotation_period`, `version_template.algorithm` |
//! | `azurerm_key_vault_key` | `key_type`, `key_size`, `curve`, `key_opts` |
//! | `tls_private_key` | `algorithm`, `rsa_bits`, `ecdsa_curve` |
//!
//! Every other attribute, block and value is dropped before a finding is
//! built. An allow-listed value is kept only when it is a literal that looks
//! like a key-spec name (at most 64 characters of letters, digits and
//! `_.:+-`), a whole number or a boolean; an expression (`var.spec`, a
//! template, a function call) or any other literal is reported as such,
//! without its text. Resource names are kept only when they look like
//! Terraform identifiers.
//!
//! Terraform state is JSON that can hold secrets and private keys in plain
//! text (`tls_private_key.private_key_pem`, database passwords, provider
//! tokens). It is skipped by default (see `crate::scan_bytes_in`). With
//! `--include-tfstate` it is deserialised into typed structures that name
//! only the allow-listed attributes ([`StateAttrs`]), so no other value is
//! ever retained, and no other rule (PEM, source, configuration) reads it.
//!
//! Parse errors become a warning that names the line and column only, never
//! the offending text.

use crate::binary::{Scanned, Session};
use aegisq_core::kms_names::{self, KmsProvider};
use aegisq_core::{Algorithm, AssetKind, Confidence, Finding, Location, Usage};
use hcl::edit::expr::Expression;
use hcl::edit::structure::{Block, BlockLabel, Body, Structure};
use hcl::edit::Span;
use serde::Deserialize;

/// The `by_kind` label of a Terraform file.
pub const KIND: &str = "terraform";
/// The `by_kind` label of a Terraform state file read with `--include-tfstate`.
pub const STATE_KIND: &str = "terraform-state";

/// The resource types read, with their allow-listed attributes. A dotted
/// name is an attribute of a nested block (`version_template.algorithm`).
pub const ALLOWED: [(&str, &[&str]); 4] = [
    ("aws_kms_key", &["key_spec", "customer_master_key_spec", "key_usage", "enable_key_rotation"]),
    ("google_kms_crypto_key", &["purpose", "rotation_period", "version_template.algorithm"]),
    ("azurerm_key_vault_key", &["key_type", "key_size", "curve", "key_opts"]),
    ("tls_private_key", &["algorithm", "rsa_bits", "ecdsa_curve"]),
];

/// At most this many resources are reported per file.
pub const MAX_RESOURCES: usize = 10_000;
/// The longest list attribute (`key_opts`) read; a longer one is dropped.
const MAX_LIST: usize = 16;
/// The longest value kept as a key-spec name.
const MAX_NAME: usize = 64;

/// Whether a file name is Terraform state: `*.tfstate` or `*.tfstate.backup`.
pub fn is_state_file(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    lower.ends_with(".tfstate") || lower.ends_with(".tfstate.backup")
}

/// A value read from an allow-listed attribute.
#[derive(Debug, Clone, PartialEq)]
enum Value {
    /// A literal string that looks like a key-spec name.
    Name(String),
    /// A literal whole number.
    Int(u64),
    Bool(bool),
    /// A literal list of key-spec names.
    Names(Vec<String>),
    /// Not a literal: a variable, reference, template or function call.
    Expression,
    /// A literal that is not a plausible key-spec value; its text is dropped.
    Dropped,
}

impl Value {
    fn name(&self) -> Option<&str> {
        match self {
            Value::Name(n) => Some(n),
            _ => None,
        }
    }

    fn int(&self) -> Option<u64> {
        match self {
            Value::Int(n) => Some(*n),
            _ => None,
        }
    }

    fn render(&self) -> String {
        match self {
            Value::Name(n) => format!("\"{n}\""),
            Value::Int(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Names(v) => format!("[{}]", v.iter().map(|n| format!("\"{n}\"")).collect::<Vec<_>>().join(", ")),
            Value::Expression => "(expression)".into(),
            Value::Dropped => "(value dropped)".into(),
        }
    }
}

/// Whether a value looks like a key-spec name: at most 64 characters of
/// letters, digits and `_.:+-`, starting with a letter or digit. Also used
/// by [`super::cli_json`].
pub(super) fn plausible_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:+-".contains(&b))
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
}

fn name_value(s: &str) -> Value {
    if plausible_name(s) {
        Value::Name(s.to_string())
    } else {
        Value::Dropped
    }
}

fn names_value<'a>(items: impl Iterator<Item = Option<&'a str>>) -> Value {
    let mut out = Vec::new();
    for item in items {
        match item {
            Some(s) if plausible_name(s) && out.len() < MAX_LIST => out.push(s.to_string()),
            _ => return Value::Dropped,
        }
    }
    Value::Names(out)
}

/// One declared key: a resource of a type in [`ALLOWED`], with only its
/// allow-listed attributes.
#[derive(Debug, Clone, PartialEq)]
struct Declared {
    rtype: &'static str,
    /// `aws_kms_key.signing`, or the type alone when the name is not an identifier.
    address: String,
    line: Option<usize>,
    attrs: Vec<(&'static str, Value)>,
}

impl Declared {
    fn get(&self, attr: &str) -> Option<&Value> {
        self.attrs.iter().find(|(k, _)| *k == attr).map(|(_, v)| v)
    }
}

fn allowed_attrs(rtype: &str) -> Option<(&'static str, &'static [&'static str])> {
    ALLOWED.iter().find(|(t, _)| *t == rtype).copied()
}

fn address(rtype: &str, name: &str) -> String {
    let ident = !name.is_empty() && name.len() <= MAX_NAME && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b));
    if ident {
        format!("{rtype}.{name}")
    } else {
        rtype.to_string()
    }
}

// ---------------------------------------------------------------------------
// .tf files
// ---------------------------------------------------------------------------

/// Scan a `.tf` file. `None` when it does not parse as HCL (with a warning);
/// otherwise the findings for its key resources, possibly none.
pub(crate) fn scan(_file_name: &str, rel_path: &str, text: &str, session: &mut Session) -> Option<Scanned> {
    let body = match hcl::edit::parser::parse_body(text) {
        Ok(b) => b,
        Err(e) => {
            let at = e.location();
            session.warn(
                rel_path,
                format_args!(
                    "not a readable Terraform file (HCL parse error at line {}, column {}); key specs not read",
                    at.line(),
                    at.column()
                ),
            );
            return None;
        }
    };
    let declared = declared_in(&body, text);
    if declared.len() > MAX_RESOURCES {
        session.warn(rel_path, format_args!("more than {MAX_RESOURCES} key resources; the rest are not reported"));
    }
    let findings = declared.iter().take(MAX_RESOURCES).map(|d| finding(rel_path, d, false)).collect();
    Some(Scanned { kind: KIND, findings })
}

/// The key resources of a parsed body, in file order.
fn declared_in(body: &Body, text: &str) -> Vec<Declared> {
    let mut out = Vec::new();
    let mut lines = Lines::new(text);
    for block in body.blocks().filter(|b| b.ident.as_str() == "resource") {
        let [rtype, name] = block.labels.as_slice() else { continue };
        let Some((rtype, allowed)) = allowed_attrs(label(rtype)) else { continue };
        let line = block.span().map(|s| lines.line_of(s.start));
        let mut attrs = Vec::new();
        for attr in allowed {
            let value = match attr.split_once('.') {
                Some((nested, key)) => nested_attribute(&block.body, nested, key),
                None => block.body.get_attribute(attr).map(|a| expression_value(&a.value)),
            };
            if let Some(v) = value {
                attrs.push((*attr, v));
            }
        }
        out.push(Declared { rtype, address: address(rtype, label(name)), line, attrs });
        if out.len() > MAX_RESOURCES {
            break;
        }
    }
    out
}

fn label(l: &BlockLabel) -> &str {
    match l {
        BlockLabel::Ident(i) => i.as_str(),
        BlockLabel::String(s) => s.as_str(),
    }
}

/// `key` in the first `nested { }` block of `body`.
fn nested_attribute(body: &Body, nested: &str, key: &str) -> Option<Value> {
    let block: &Block = body.get_blocks(nested).next()?;
    block.body.iter().find_map(|s| match s {
        Structure::Attribute(a) if a.key.as_str() == key => Some(expression_value(&a.value)),
        _ => None,
    })
}

fn expression_value(e: &Expression) -> Value {
    match e {
        Expression::String(s) => name_value(s.as_str()),
        Expression::Number(n) => n.as_u64().map(Value::Int).unwrap_or(Value::Dropped),
        Expression::Bool(b) => Value::Bool(*b.value()),
        Expression::Array(a) => names_value(a.iter().map(|e| match e {
            Expression::String(s) => Some(s.as_str()),
            _ => None,
        })),
        Expression::Null(_) | Expression::Object(_) => Value::Dropped,
        _ => Value::Expression,
    }
}

/// 1-based lines of increasing byte offsets, counted incrementally so that
/// locating every block of a file reads it once.
struct Lines<'a> {
    text: &'a [u8],
    offset: usize,
    line: usize,
}

impl<'a> Lines<'a> {
    fn new(text: &'a str) -> Self {
        Lines { text: text.as_bytes(), offset: 0, line: 1 }
    }

    /// The line of `offset`. An offset before the previous one (never seen
    /// from the parser, which reports blocks in order) restarts the count.
    fn line_of(&mut self, offset: usize) -> usize {
        let end = offset.min(self.text.len());
        if end < self.offset {
            self.offset = 0;
            self.line = 1;
        }
        self.line += self.text[self.offset..end].iter().filter(|b| **b == b'\n').count();
        self.offset = end;
        self.line
    }
}

// ---------------------------------------------------------------------------
// Terraform state
// ---------------------------------------------------------------------------

/// Terraform state (format version 4): only the resource list is read.
#[derive(Debug, Deserialize)]
struct State {
    #[serde(default)]
    version: Option<u64>,
    #[serde(default)]
    resources: Vec<StateResource>,
}

#[derive(Debug, Deserialize)]
struct StateResource {
    #[serde(default)]
    mode: Scalar,
    #[serde(rename = "type", default)]
    rtype: Scalar,
    #[serde(default)]
    name: Scalar,
    #[serde(default)]
    instances: Vec<StateInstance>,
}

#[derive(Debug, Deserialize)]
struct StateInstance {
    #[serde(default)]
    attributes: StateAttrs,
}

/// The allow-listed attributes of every type in [`ALLOWED`]. serde skips
/// every other field (`private_key_pem`, `password`, `tags`...) without
/// keeping its value.
#[derive(Debug, Default, Deserialize)]
struct StateAttrs {
    #[serde(default)]
    key_spec: Option<Scalar>,
    #[serde(default)]
    customer_master_key_spec: Option<Scalar>,
    #[serde(default)]
    key_usage: Option<Scalar>,
    #[serde(default)]
    enable_key_rotation: Option<Scalar>,
    #[serde(default)]
    purpose: Option<Scalar>,
    #[serde(default)]
    rotation_period: Option<Scalar>,
    #[serde(default)]
    version_template: Option<List<VersionTemplate>>,
    #[serde(default)]
    key_type: Option<Scalar>,
    #[serde(default)]
    key_size: Option<Scalar>,
    #[serde(default)]
    curve: Option<Scalar>,
    #[serde(default)]
    key_opts: Option<List<Scalar>>,
    #[serde(default)]
    algorithm: Option<Scalar>,
    #[serde(default)]
    rsa_bits: Option<Scalar>,
    #[serde(default)]
    ecdsa_curve: Option<Scalar>,
}

#[derive(Debug, Deserialize)]
struct VersionTemplate {
    #[serde(default)]
    algorithm: Option<Scalar>,
}

/// A JSON scalar; anything else (an object, a float, null) is skipped.
#[derive(Debug, Default, Deserialize)]
#[serde(untagged)]
enum Scalar {
    Str(String),
    Int(u64),
    Bool(bool),
    #[default]
    #[serde(skip)]
    Missing,
    Other(serde::de::IgnoredAny),
}

impl Scalar {
    fn as_str(&self) -> &str {
        match self {
            Scalar::Str(s) => s,
            _ => "",
        }
    }

    fn value(&self) -> Value {
        match self {
            Scalar::Str(s) => name_value(s),
            Scalar::Int(n) => Value::Int(*n),
            Scalar::Bool(b) => Value::Bool(*b),
            Scalar::Missing | Scalar::Other(_) => Value::Dropped,
        }
    }
}

/// A JSON list; anything else is skipped.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum List<T> {
    Items(Vec<T>),
    Other(serde::de::IgnoredAny),
}

impl StateAttrs {
    fn get(&self, attr: &str) -> Option<Value> {
        let scalar = match attr {
            "key_spec" => &self.key_spec,
            "customer_master_key_spec" => &self.customer_master_key_spec,
            "key_usage" => &self.key_usage,
            "enable_key_rotation" => &self.enable_key_rotation,
            "purpose" => &self.purpose,
            "rotation_period" => &self.rotation_period,
            "key_type" => &self.key_type,
            "key_size" => &self.key_size,
            "curve" => &self.curve,
            "algorithm" => &self.algorithm,
            "rsa_bits" => &self.rsa_bits,
            "ecdsa_curve" => &self.ecdsa_curve,
            "version_template.algorithm" => {
                return match &self.version_template {
                    Some(List::Items(v)) => v.first().and_then(|t| t.algorithm.as_ref()).map(Scalar::value),
                    Some(List::Other(_)) => Some(Value::Dropped),
                    None => None,
                };
            }
            "key_opts" => {
                return match &self.key_opts {
                    Some(List::Items(v)) => Some(names_value(v.iter().map(|s| match s {
                        Scalar::Str(s) => Some(s.as_str()),
                        _ => None,
                    }))),
                    Some(List::Other(_)) => Some(Value::Dropped),
                    None => None,
                };
            }
            _ => return None,
        };
        // Terraform writes unset optional attributes as null or "".
        match scalar.as_ref()? {
            Scalar::Str(s) if s.is_empty() => None,
            s => Some(s.value()),
        }
    }
}

/// Scan Terraform state read with `--include-tfstate`. `None` when it is not
/// readable as state (with a warning).
pub(crate) fn scan_state(rel_path: &str, text: &str, session: &mut Session) -> Option<Scanned> {
    let state: State = match serde_json::from_str(text) {
        Ok(s) => s,
        Err(e) => {
            // serde_json's message can quote the input: report its position only.
            session.warn(
                rel_path,
                format_args!(
                    "not readable as Terraform state (JSON error at line {}, column {}); key specs not read",
                    e.line(),
                    e.column()
                ),
            );
            return None;
        }
    };
    if state.version.is_some_and(|v| v != 4) {
        session.warn(rel_path, "Terraform state format other than version 4; key specs not read");
        return Some(Scanned { kind: STATE_KIND, findings: Vec::new() });
    }
    let mut findings = Vec::new();
    'resources: for r in &state.resources {
        if r.mode.as_str() != "managed" {
            continue;
        }
        let Some((rtype, allowed)) = allowed_attrs(r.rtype.as_str()) else { continue };
        let base = address(rtype, r.name.as_str());
        let many = r.instances.len() > 1;
        for (i, inst) in r.instances.iter().enumerate() {
            if findings.len() >= MAX_RESOURCES {
                session.warn(rel_path, format_args!("more than {MAX_RESOURCES} key resources; the rest are not reported"));
                break 'resources;
            }
            let attrs = allowed.iter().filter_map(|a| inst.attributes.get(a).map(|v| (*a, v))).collect();
            let address = if many { format!("{base}[{i}]") } else { base.clone() };
            findings.push(finding(rel_path, &Declared { rtype, address, line: None, attrs }, true));
        }
    }
    Some(Scanned { kind: STATE_KIND, findings })
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

/// What a declared key is: its algorithm, usage, confidence and notes.
struct Classified {
    algorithm: Option<Algorithm>,
    usage: Usage,
    confidence: Confidence,
    notes: Vec<String>,
}

fn finding(rel_path: &str, d: &Declared, from_state: bool) -> Finding {
    let c = classify(d, from_state);
    let mut evidence = d.address.clone();
    if from_state {
        evidence.push_str(" (state)");
    }
    let rendered: Vec<String> = d.attrs.iter().map(|(k, v)| format!("{k} = {}", v.render())).collect();
    if !rendered.is_empty() {
        evidence.push_str(": ");
        evidence.push_str(&rendered.join(", "));
    }
    let detector = format!("terraform.{}", d.rtype);
    let location = Location { path: rel_path.to_string(), line: d.line };
    let mut f = Finding::new(AssetKind::Algorithm, c.algorithm, c.usage, location, &detector)
        .with_evidence(&evidence)
        .with_confidence(c.confidence);
    for n in c.notes {
        f = f.with_note(n);
    }
    f
}

/// The key spec of a resource: the attribute's literal value, or the provider
/// default when it is unset. `None` when it cannot be read; a note says why.
fn spec_or_default(d: &Declared, attrs: &[&str], default: Option<&'static str>, notes: &mut Vec<String>) -> Option<String> {
    for attr in attrs {
        match d.get(attr) {
            Some(Value::Name(n)) => return Some(n.clone()),
            Some(Value::Expression) => {
                notes.push(format!("{attr} is set by an expression, so the key spec is not known from this file"));
                return None;
            }
            Some(_) => {
                notes.push(format!("{attr} is not a key-spec name; its value was dropped"));
                return None;
            }
            None => {}
        }
    }
    match default {
        Some(def) => {
            notes.push(format!("{} not set: the provider default {def} is assumed", attrs.join(" or ")));
            Some(def.to_string())
        }
        None => {
            notes.push(format!("{} not set", attrs.join(" or ")));
            None
        }
    }
}

fn usage_or_default(d: &Declared, attr: &str, provider: KmsProvider, default: &str) -> Usage {
    match d.get(attr) {
        Some(Value::Name(n)) => kms_names::usage(provider, n).unwrap_or(Usage::Unknown),
        Some(_) => Usage::Unknown,
        None => kms_names::usage(provider, default).unwrap_or(Usage::Unknown),
    }
}

fn classify(d: &Declared, from_state: bool) -> Classified {
    let mut notes = Vec::new();
    let mut defaulted = false;
    let (algorithm, usage, spec) = match d.rtype {
        "aws_kms_key" => {
            let usage = usage_or_default(d, "key_usage", KmsProvider::Aws, "ENCRYPT_DECRYPT");
            let n = notes.len();
            let spec = spec_or_default(d, &["key_spec", "customer_master_key_spec"], Some("SYMMETRIC_DEFAULT"), &mut notes);
            defaulted = notes.len() > n && spec.is_some();
            let alg = spec.as_deref().and_then(|s| kms_names::identify(KmsProvider::Aws, s)).map(|a| kms_names::for_usage(a, usage));
            notes.extend(spec.as_deref().and_then(|s| kms_names::note(KmsProvider::Aws, s)).map(str::to_string));
            (alg, usage, spec)
        }
        "google_kms_crypto_key" => {
            let usage = usage_or_default(d, "purpose", KmsProvider::Gcp, "ENCRYPT_DECRYPT");
            // Only a symmetric key (purpose ENCRYPT_DECRYPT, the default) has
            // a default algorithm.
            let symmetric = d.get("purpose").is_none() || d.get("purpose").and_then(Value::name) == Some("ENCRYPT_DECRYPT");
            let default = symmetric.then_some("GOOGLE_SYMMETRIC_ENCRYPTION");
            let n = notes.len();
            let spec = spec_or_default(d, &["version_template.algorithm"], default, &mut notes);
            defaulted = notes.len() > n && spec.is_some();
            let alg = spec.as_deref().and_then(|s| kms_names::identify(KmsProvider::Gcp, s));
            (alg, usage, spec)
        }
        "azurerm_key_vault_key" => {
            let usage = match d.get("key_opts") {
                Some(Value::Names(ops)) => kms_names::azure_usage(ops.iter().map(String::as_str)).unwrap_or(Usage::Unknown),
                _ => Usage::Unknown,
            };
            let spec = spec_or_default(d, &["key_type"], None, &mut notes);
            let size = d.get("key_size").and_then(Value::int).and_then(|n| u32::try_from(n).ok());
            let curve = d.get("curve").and_then(Value::name);
            let alg = spec.as_deref().and_then(|kty| kms_names::azure_key(kty, size, curve)).map(|a| kms_names::for_usage(a, usage));
            (alg, usage, spec)
        }
        _ => {
            // tls_private_key: the key is generated by Terraform itself.
            notes.push(
                "Terraform generates this private key and stores it unencrypted in its state; \
                 protect the state, and prefer a key generated and held in a KMS or HSM"
                    .to_string(),
            );
            let spec = spec_or_default(d, &["algorithm"], None, &mut notes);
            let alg = spec.as_deref().and_then(|a| {
                let upper = a.to_ascii_uppercase();
                let bits = match d.get("rsa_bits") {
                    Some(Value::Int(n)) => u32::try_from(*n).ok(),
                    Some(_) => None,
                    None if upper == "RSA" => {
                        defaulted = true;
                        notes.push("rsa_bits not set: the provider default 2048 is assumed".to_string());
                        Some(2048)
                    }
                    None => None,
                };
                let curve = match d.get("ecdsa_curve") {
                    Some(Value::Name(c)) => Some(c.as_str()),
                    Some(_) => None,
                    None if upper == "ECDSA" => {
                        defaulted = true;
                        notes.push("ecdsa_curve not set: the provider default P224 is assumed".to_string());
                        Some("P224")
                    }
                    None => None,
                };
                kms_names::tls_private_key(a, bits, curve)
            });
            (alg, Usage::Authentication, spec)
        }
    };
    if let (Some(spec), None) = (&spec, &algorithm) {
        notes.push(format!("key spec {spec} is not in AegisQ's KMS name table, so it is not classified"));
    }
    if from_state {
        notes.push("read from Terraform state (--include-tfstate): only allow-listed attributes are read".to_string());
    }
    let confidence = match (&algorithm, defaulted) {
        (Some(_), false) => Confidence::High,
        (Some(_), true) => Confidence::Medium,
        (None, _) => Confidence::Low,
    };
    Classified { algorithm, usage, confidence, notes }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::Limits;

    fn session() -> Session {
        Session::new(time::OffsetDateTime::UNIX_EPOCH, false, Limits::default())
    }

    fn tf(text: &str) -> (Vec<Finding>, Vec<String>) {
        let mut s = session();
        let found = scan("main.tf", "main.tf", text, &mut s).map(|f| f.findings).unwrap_or_default();
        (found, s.warnings)
    }

    /// (detector, algorithm name, usage, line) of each finding.
    fn rows(f: &[Finding]) -> Vec<(String, String, &'static str, Option<usize>)> {
        f.iter()
            .map(|f| {
                (f.detector.clone(), f.algorithm.as_ref().map(|a| a.name.clone()).unwrap_or_default(), f.usage.label(), f.location.line)
            })
            .collect()
    }

    fn row(d: &str, a: &str, u: &'static str, line: Option<usize>) -> (String, String, &'static str, Option<usize>) {
        (d.to_string(), a.to_string(), u, line)
    }

    #[test]
    fn aws_gcp_azure_and_tls_resources_yield_key_spec_findings() {
        let text = r#"
resource "aws_kms_key" "signing" {
  description              = "payments signing"
  customer_master_key_spec = "ECC_NIST_P256"
  key_usage                = "SIGN_VERIFY"
}

resource "google_kms_crypto_key" "decrypt" {
  name     = "k"
  key_ring = google_kms_key_ring.r.id
  purpose  = "ASYMMETRIC_DECRYPT"
  version_template {
    algorithm        = "RSA_DECRYPT_OAEP_3072_SHA256"
    protection_level = "HSM"
  }
}

resource "azurerm_key_vault_key" "wrap" {
  name     = "wrap"
  key_type = "RSA-HSM"
  key_size = 4096
  key_opts = ["unwrapKey", "wrapKey"]
}

resource "tls_private_key" "ssh" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P384"
}
"#;
        let (f, w) = tf(text);
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(
            rows(&f),
            [
                row("terraform.aws_kms_key", "ECDSA-P256", "authentication", Some(2)),
                row("terraform.google_kms_crypto_key", "RSA-3072", "data-encryption", Some(8)),
                row("terraform.azurerm_key_vault_key", "RSA-4096", "key-establishment", Some(18)),
                row("terraform.tls_private_key", "ECDSA-P384", "authentication", Some(25)),
            ]
        );
        assert_eq!(f[0].evidence, r#"aws_kms_key.signing: customer_master_key_spec = "ECC_NIST_P256", key_usage = "SIGN_VERIFY""#);
        assert_eq!(
            f[1].evidence,
            r#"google_kms_crypto_key.decrypt: purpose = "ASYMMETRIC_DECRYPT", version_template.algorithm = "RSA_DECRYPT_OAEP_3072_SHA256""#
        );
        assert_eq!(
            f[2].evidence,
            r#"azurerm_key_vault_key.wrap: key_type = "RSA-HSM", key_size = 4096, key_opts = ["unwrapKey", "wrapKey"]"#
        );
        assert!(f.iter().take(3).all(|f| f.confidence == Confidence::High && f.notes.is_empty()), "{f:?}");
        assert!(f[3].notes[0].contains("stores it unencrypted in its state"), "{:?}", f[3].notes);
        for f in &f {
            for dropped in ["payments signing", "description", "protection_level", "= \"HSM\"", "key_ring", "name ="] {
                assert!(!f.evidence.contains(dropped), "{dropped} in {}", f.evidence);
            }
        }
    }

    #[test]
    fn defaults_are_assumed_and_noted() {
        let (f, _) = tf("resource \"aws_kms_key\" \"k\" {}\nresource \"google_kms_crypto_key\" \"g\" {\n  key_ring = \"r\"\n}\nresource \"tls_private_key\" \"t\" {\n  algorithm = \"RSA\"\n}\n");
        assert_eq!(
            rows(&f),
            [
                row("terraform.aws_kms_key", "AES-256-GCM", "data-encryption", Some(1)),
                row("terraform.google_kms_crypto_key", "AES-256-GCM", "data-encryption", Some(2)),
                row("terraform.tls_private_key", "RSA-2048", "authentication", Some(5)),
            ]
        );
        assert!(f.iter().all(|f| f.confidence == Confidence::Medium), "{f:?}");
        assert!(f[0].notes.iter().any(|n| n.contains("provider default SYMMETRIC_DEFAULT")), "{:?}", f[0].notes);
        assert_eq!(f[0].evidence, "aws_kms_key.k");
    }

    #[test]
    fn key_agreement_ec_keys_are_ecdh_and_unknown_specs_are_unclassified() {
        let (f, _) = tf(r#"
resource "aws_kms_key" "agree" {
  key_spec  = "ECC_NIST_P384"
  key_usage = "KEY_AGREEMENT"
}
resource "aws_kms_key" "sm2" {
  key_spec = "SM2"
}
resource "aws_kms_key" "pq" {
  key_spec  = "ML_DSA_65"
  key_usage = "SIGN_VERIFY"
}
"#);
        assert_eq!(f[0].algorithm.as_ref().unwrap().name, "ECDH-P384");
        assert_eq!(f[0].usage, Usage::KeyEstablishment);
        assert!(f[1].algorithm.is_none());
        assert_eq!(f[1].confidence, Confidence::Low);
        assert!(f[1].notes.iter().any(|n| n.contains("SM2 is not in AegisQ's KMS name table")), "{:?}", f[1].notes);
        assert_eq!(f[2].algorithm.as_ref().unwrap().name, "ML-DSA-65");
    }

    #[test]
    fn values_outside_the_allow_list_never_reach_a_finding() {
        let text = r#"
resource "tls_private_key" "t" {
  algorithm = "RSA"
  rsa_bits  = 4096
  secret    = "AEGISQ-FAKE-SECRET-hunter2"
}
resource "aws_kms_key" "k" {
  key_spec = "AEGISQ FAKE SECRET in a spec field"
  policy   = jsonencode({ Statement = [{ Sid = "AEGISQ-FAKE-POLICY" }] })
  tags     = { owner = "AEGISQ-FAKE-TAG" }
}
resource "aws_kms_key" "v" {
  customer_master_key_spec = var.spec
  key_usage                = "${var.usage}"
}
resource "aws_s3_bucket" "b" {
  bucket = "AEGISQ-FAKE-BUCKET"
}
data "aws_kms_key" "d" {
  key_id = "AEGISQ-FAKE-DATA"
}
"#;
        let (f, w) = tf(text);
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(f.len(), 3, "{f:?}");
        let all = format!("{f:?}");
        assert!(!all.contains("AEGISQ"), "{all}");
        assert!(!all.contains("var.spec") && !all.contains("var.usage"), "{all}");
        assert_eq!(f[0].algorithm.as_ref().unwrap().name, "RSA-4096");
        assert_eq!(f[1].evidence, "aws_kms_key.k: key_spec = (value dropped)");
        assert!(f[1].algorithm.is_none() && f[1].confidence == Confidence::Low);
        assert_eq!(f[2].evidence, "aws_kms_key.v: customer_master_key_spec = (expression), key_usage = (expression)");
        assert!(f[2].notes.iter().any(|n| n.contains("set by an expression")), "{:?}", f[2].notes);
        assert_eq!(f[2].usage, Usage::Unknown);
    }

    #[test]
    fn strings_and_comments_that_name_resources_are_not_findings() {
        let (f, w) = tf(r#"
# resource "aws_kms_key" "commented" { key_spec = "RSA_2048" }
/* resource "tls_private_key" "x" { algorithm = "RSA" } */
locals {
  note = "resource \"aws_kms_key\" \"in_a_string\" { key_spec = \"RSA_2048\" }"
}
module "kms" {
  source = "./kms"
}
"#);
        assert!(f.is_empty(), "{f:?}");
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn malformed_hcl_is_a_warning_without_the_offending_text() {
        for text in
            ["resource \"aws_kms_key\" \"k\" {\n  key_spec = \"AEGISQ-FAKE-SECRET\n", "resource {{{", "= = =", "a = [[[[", "\"unterminated"]
        {
            let mut s = session();
            assert!(scan("bad.tf", "bad.tf", text, &mut s).is_none(), "{text:?}");
            assert_eq!(s.warnings.len(), 1, "{text:?}");
            let w = &s.warnings[0];
            assert!(w.starts_with("bad.tf: not a readable Terraform file (HCL parse error at line "), "{w}");
            assert!(!w.contains("AEGISQ") && !w.contains("{{{") && !w.contains('\n'), "{w}");
        }
    }

    #[test]
    fn deep_nesting_is_rejected_by_the_parser_without_overflowing_the_stack() {
        // Runs on a test thread's 2 MiB stack.
        for open in ["[", "{a = ", "(", "\"${"] {
            let text = format!("a = {}", open.repeat(100_000));
            let mut s = session();
            assert!(scan("deep.tf", "deep.tf", &text, &mut s).is_none());
        }
        let mut blocks = String::new();
        for _ in 0..10_000 {
            blocks.push_str("b {\n");
        }
        assert!(scan("deep.tf", "deep.tf", &blocks, &mut session()).is_none());
    }

    /// Regression for an hcl fuzz finding (campaign run 1): two shapes whose
    /// parse time doubled with every nesting level in the parser as published
    /// (vendor/README.md). At this depth either would run for years.
    #[test]
    fn unclosed_nesting_parses_in_time_proportional_to_its_depth() {
        for open in ["a+b+f[", "a+b+\"${", "-b.c[", "-b.c[a[", "!a[*][{"] {
            for end in ["", "\n", "}\n"] {
                let started = std::time::Instant::now();
                let mut s = session();
                assert!(scan("deep.tf", "deep.tf", &format!("n = {}{end}", open.repeat(40)), &mut s).is_none(), "{open:?}");
                assert_eq!(s.warnings.len(), 1, "{open:?}");
                assert!(started.elapsed() < std::time::Duration::from_secs(10), "{open:?} {end:?}: {:?}", started.elapsed());
            }
        }
    }

    #[test]
    fn many_resources_are_capped_and_located_in_one_pass() {
        let text = "resource \"tls_private_key\" \"k\" {\n  algorithm = \"ED25519\"\n}\n".repeat(MAX_RESOURCES + 5);
        let started = std::time::Instant::now();
        let (f, w) = tf(&text);
        assert_eq!(f.len(), MAX_RESOURCES);
        assert_eq!(f[1].location.line, Some(4));
        assert_eq!(f[MAX_RESOURCES - 1].location.line, Some(3 * (MAX_RESOURCES - 1) + 1));
        assert_eq!(w, [format!("main.tf: more than {MAX_RESOURCES} key resources; the rest are not reported")]);
        assert!(started.elapsed() < std::time::Duration::from_secs(30), "{:?}", started.elapsed());
        let mut lines = Lines::new("a\nb\nc\n");
        assert_eq!((lines.line_of(0), lines.line_of(2), lines.line_of(4), lines.line_of(1), lines.line_of(99)), (1, 2, 3, 1, 4));
    }

    #[test]
    fn resource_names_that_are_not_identifiers_are_dropped() {
        let (f, _) = tf("resource \"tls_private_key\" \"AEGISQ FAKE secret.label\" {\n  algorithm = \"ED25519\"\n}\n");
        assert_eq!(f[0].evidence, "tls_private_key: algorithm = \"ED25519\"");
    }

    const STATE: &str = r#"{
  "version": 4,
  "terraform_version": "1.9.0",
  "resources": [
    {"mode": "managed", "type": "tls_private_key", "name": "ssh", "provider": "x",
     "instances": [{"attributes": {"algorithm": "RSA", "rsa_bits": 4096, "ecdsa_curve": "P224",
       "private_key_pem": "-----BEGIN RSA PRIVATE KEY-----\nQUVHSVNRLUZBS0UtUlNBLUJPRFktTk9ULUEtS0VZ\n-----END RSA PRIVATE KEY-----\n",
       "private_key_openssh": "AEGISQ-FAKE-OPENSSH"}, "sensitive_attributes": []}]},
    {"mode": "managed", "type": "aws_kms_key", "name": "k",
     "instances": [{"attributes": {"key_spec": "RSA_3072", "customer_master_key_spec": "RSA_3072", "key_usage": "ENCRYPT_DECRYPT",
       "enable_key_rotation": false, "policy": "AEGISQ-FAKE-POLICY", "tags": {"owner": "AEGISQ-FAKE-TAG"}}},
       {"attributes": {"key_spec": "HMAC_256", "key_usage": "GENERATE_VERIFY_MAC"}}]},
    {"mode": "managed", "type": "google_kms_crypto_key", "name": "g",
     "instances": [{"attributes": {"purpose": "ASYMMETRIC_SIGN", "rotation_period": "",
       "version_template": [{"algorithm": "EC_SIGN_P384_SHA384", "protection_level": "SOFTWARE"}]}}]},
    {"mode": "managed", "type": "azurerm_key_vault_key", "name": "a",
     "instances": [{"attributes": {"key_type": "EC", "curve": "P-256K", "key_size": null, "key_opts": ["sign", "verify"],
       "n": "AEGISQ-FAKE-MODULUS", "x": "AEGISQ-FAKE-X"}}]},
    {"mode": "managed", "type": "aws_db_instance", "name": "db",
     "instances": [{"attributes": {"password": "AEGISQ-FAKE-PASSWORD"}}]},
    {"mode": "data", "type": "aws_kms_key", "name": "d", "instances": [{"attributes": {"key_spec": "RSA_2048"}}]}
  ]
}"#;

    #[test]
    fn state_is_read_through_the_same_allow_list() {
        let mut s = session();
        let found = scan_state("terraform.tfstate", STATE, &mut s).expect("state");
        assert!(s.warnings.is_empty(), "{:?}", s.warnings);
        assert_eq!(found.kind, STATE_KIND);
        assert_eq!(
            rows(&found.findings),
            [
                row("terraform.tls_private_key", "RSA-4096", "authentication", None),
                row("terraform.aws_kms_key", "RSA-3072", "data-encryption", None),
                row("terraform.aws_kms_key", "HMAC-SHA-256", "integrity", None),
                row("terraform.google_kms_crypto_key", "ECDSA-P384", "authentication", None),
                row("terraform.azurerm_key_vault_key", "ECDSA-secp256k1", "authentication", None),
            ]
        );
        let all = format!("{:?}", found.findings);
        for leak in ["AEGISQ", "QUVHSVNR", "BEGIN", "PRIVATE KEY", "password", "policy", "SOFTWARE"] {
            assert!(!all.contains(leak), "{leak} in {all}");
        }
        assert_eq!(found.findings[1].evidence, "aws_kms_key.k[0] (state): key_spec = \"RSA_3072\", customer_master_key_spec = \"RSA_3072\", key_usage = \"ENCRYPT_DECRYPT\", enable_key_rotation = false");
        assert!(found.findings[0].notes.iter().any(|n| n.contains("--include-tfstate")));
    }

    #[test]
    fn unreadable_state_is_a_warning_without_the_offending_text() {
        for text in
            ["{\"version\": 4, \"resources\": [{\"type\": \"AEGISQ-FAKE\"", "not json AEGISQ", "[1, 2]", "{\"resources\": \"AEGISQ\"}"]
        {
            let mut s = session();
            assert!(scan_state("x.tfstate", text, &mut s).is_none(), "{text:?}");
            assert_eq!(s.warnings.len(), 1);
            assert!(s.warnings[0].starts_with("x.tfstate: not readable as Terraform state (JSON error at line "), "{:?}", s.warnings);
            assert!(!s.warnings[0].contains("AEGISQ"), "{:?}", s.warnings);
        }
        let mut s = session();
        let found = scan_state("x.tfstate", "{\"version\": 3, \"modules\": []}", &mut s).unwrap();
        assert!(found.findings.is_empty());
        assert_eq!(s.warnings.len(), 1);
        // Odd shapes under allow-listed names are dropped, not errors.
        let odd = r#"{"version": 4, "resources": [{"mode": "managed", "type": "aws_kms_key", "name": "k",
            "instances": [{"attributes": {"key_spec": {"AEGISQ": 1}, "key_usage": 1.5}}]},
            {"mode": "managed", "type": "azurerm_key_vault_key", "name": "a",
            "instances": [{"attributes": {"key_type": "RSA", "key_opts": "AEGISQ", "key_size": -1}}]}]}"#;
        let mut s = session();
        let found = scan_state("x.tfstate", odd, &mut s).unwrap();
        assert!(s.warnings.is_empty(), "{:?}", s.warnings);
        assert_eq!(found.findings.len(), 2);
        assert!(!format!("{:?}", found.findings).contains("AEGISQ"));
    }

    #[test]
    fn state_file_names() {
        assert!(is_state_file("terraform.tfstate"));
        assert!(is_state_file("prod.TFSTATE"));
        assert!(is_state_file("terraform.tfstate.backup"));
        assert!(!is_state_file("main.tf"));
        assert!(!is_state_file("tfstate.md"));
    }
}
