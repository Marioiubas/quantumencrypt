//! KMS keys declared in Terraform and OpenTofu files (workstream 07-04,
//! THREAT_MODEL T33), and in Terraform state (`*.tfstate`) when
//! `--include-tfstate` asks for it.
//!
//! `.tf` and `.tofu` files are parsed with hcl-rs (`hcl::edit`, whose parser
//! caps nesting at 64 levels), `.tf.json` and `.tofu.json` files as JSON
//! (nesting capped at 128 levels). Only `resource` and `ephemeral` blocks of
//! the types in [`ALLOWED`] are read, through an attribute allow-list per
//! type:
//!
//! | Resource | Attributes read |
//! |---|---|
//! | `aws_kms_key`, `aws_kms_external_key`, `awscc_kms_key` | `key_spec`, `customer_master_key_spec`, `key_usage`, `enable_key_rotation` |
//! | `aws_kms_replica_key`, `aws_kms_replica_external_key` | none: the key has the spec of its primary |
//! | `google_kms_crypto_key` | `purpose`, `rotation_period`, `version_template.algorithm` |
//! | `azurerm_key_vault_key`, `azurerm_key_vault_managed_hardware_security_module_key` | `key_type`, `key_size`, `curve`, `key_opts` |
//! | `azurerm_key_vault_certificate` | `key_type`, `key_size`, `curve` of `certificate_policy.key_properties` |
//! | `tls_private_key` | `algorithm`, `rsa_bits`, `ecdsa_curve` |
//!
//! Every other attribute, block and value is dropped before a finding is
//! built. An allow-listed value is kept only when it is a literal of the
//! attribute's kind: a key-spec name (at most 64 characters of letters,
//! digits and `_.:+-`), a key size, a boolean or a list of names. An
//! expression (`var.spec`, a template, a function call) or any other literal
//! is reported as such, without its text. Resource names are kept only when
//! they look like Terraform identifiers.
//!
//! Not covered: a key that a module creates (its files are read where they
//! are in the tree, but its inputs are not followed; a call that sets one of
//! [`MODULE_SPECS`] counts as not analysed), and resources of other types. Variable values (`*.tfvars`) and `terragrunt.hcl` are not read and
//! count as not analysed ([`unread_input`]).
//!
//! Terraform state is JSON that can hold secrets and private keys in plain
//! text (`tls_private_key.private_key_pem`, database passwords, provider
//! tokens). It is skipped by default (see `crate::scan_bytes_in`). With
//! `--include-tfstate` it is deserialised so that only the names in
//! [`ALLOWED`] are kept ([`Allowed`]): no other value is ever retained, and
//! no other rule (PEM, source, configuration) reads it. Terraform writes
//! every attribute into state, so a missing one is unknown there and never
//! the provider's default.
//!
//! Parse errors become a warning that names the line and column only, never
//! the offending text.

use super::Outcome;
use crate::binary::{Scanned, Session};
use aegisq_core::finding::redact;
use aegisq_core::kms_names::{self, KmsProvider};
use aegisq_core::{Algorithm, AssetKind, Confidence, Finding, Location, Usage};
use hcl::edit::expr::Expression;
use hcl::edit::structure::{BlockLabel, Body};
use hcl::edit::template::Element;
use hcl::edit::Span;
use serde::de::{DeserializeSeed, Deserializer, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use std::fmt;

/// The `by_kind` label of a Terraform file.
pub const KIND: &str = "terraform";
/// The `by_kind` label of a Terraform state file read with `--include-tfstate`.
pub const STATE_KIND: &str = "terraform-state";

/// The resource types read, with their allow-listed attributes. A dotted
/// name is an attribute of a nested block (`version_template.algorithm`).
pub const ALLOWED: [(&str, &[&str]); 10] = [
    ("aws_kms_key", AWS),
    ("aws_kms_external_key", AWS),
    ("aws_kms_replica_key", &[]),
    ("aws_kms_replica_external_key", &[]),
    ("awscc_kms_key", AWS),
    ("google_kms_crypto_key", &["purpose", "rotation_period", "version_template.algorithm"]),
    ("azurerm_key_vault_key", AZURE),
    ("azurerm_key_vault_managed_hardware_security_module_key", AZURE),
    (
        "azurerm_key_vault_certificate",
        &[
            "certificate_policy.key_properties.key_type",
            "certificate_policy.key_properties.key_size",
            "certificate_policy.key_properties.curve",
        ],
    ),
    ("tls_private_key", &["algorithm", "rsa_bits", "ecdsa_curve"]),
];
const AWS: &[&str] = &["key_spec", "customer_master_key_spec", "key_usage", "enable_key_rotation"];
const AZURE: &[&str] = &["key_type", "key_size", "curve", "key_opts"];

/// At most this many resources are reported per file.
pub const MAX_RESOURCES: usize = 10_000;
/// The longest list attribute (`key_opts`) read; a longer one is dropped.
const MAX_LIST: usize = 16;
/// The longest value kept as a key-spec name.
const MAX_NAME: usize = 64;

/// Arguments that, in a module call, can only be the spec of a key.
const MODULE_SPECS: [&str; 4] = ["key_spec", "customer_master_key_spec", "rsa_bits", "ecdsa_curve"];

/// The largest number kept as a key size; no provider takes a larger one.
const MAX_SIZE: u64 = 65_536;

/// Whether a file name is Terraform state: `.tfstate` followed by nothing or
/// by a separator (`terraform.tfstate.1700000000.backup`, as `terraform state
/// mv` writes, `.tfstate.bak`, `.tfstate~`), unless the name ends as code
/// that Terraform or a rule of AegisQ reads.
pub fn is_state_file(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    let named = lower.match_indices(".tfstate").any(|(at, m)| !lower[at + m.len()..].starts_with(|c: char| c.is_ascii_alphanumeric()));
    let code = || lower.rsplit_once('.').is_some_and(|(_, ext)| crate::source::Lang::from_extension(ext).is_some());
    named && !is_source(&lower) && !code()
}

/// Whether Terraform or OpenTofu reads a file of this name as configuration.
pub fn is_source(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    [".tf", ".tofu", ".tf.json", ".tofu.json"].iter().any(|end| lower.ends_with(end))
}

/// Why a file that can set a key's spec for a configuration is not read.
pub fn unread_input(file_name: &str) -> Option<&'static str> {
    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".tfvars") || lower.ends_with(".tfvars.json") {
        Some("Terraform variable values are not read: a key spec that is set by a variable is not known")
    } else if lower == "terragrunt.hcl" || lower == "terragrunt.hcl.json" {
        Some("Terragrunt files are not read: a key spec that is set by an input is not known")
    } else {
        None
    }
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

/// `v` when it is of the kind `attr` takes: a name, a size, a boolean or a
/// list of names. Terraform converts a quoted number or boolean, so those
/// count; anything else could be a value of another kind in the wrong place.
fn conform(attr: &str, v: Value) -> Value {
    let kept = match (attr.rsplit('.').next().unwrap_or(attr), v) {
        (_, Value::Expression) => return Value::Expression,
        ("rsa_bits" | "key_size", Value::Int(n)) => Some(Value::Int(n)),
        ("rsa_bits" | "key_size", Value::Name(n)) => n.parse().ok().map(Value::Int),
        ("enable_key_rotation", Value::Bool(b)) => Some(Value::Bool(b)),
        ("enable_key_rotation", Value::Name(n)) => n.parse().ok().map(Value::Bool),
        ("key_opts", Value::Names(n)) => Some(Value::Names(n)),
        ("rsa_bits" | "key_size" | "enable_key_rotation" | "key_opts", _) => None,
        (_, Value::Name(n)) => Some(Value::Name(n)),
        _ => None,
    };
    kept.filter(|v| !matches!(v, Value::Int(n) if !(1..=MAX_SIZE).contains(n))).unwrap_or(Value::Dropped)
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
    /// The value of an attribute, by the last part of its name.
    fn get(&self, attr: &str) -> Option<&Value> {
        self.attrs.iter().find(|(k, _)| k.rsplit('.').next() == Some(attr)).map(|(_, v)| v)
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

/// Scan a configuration file ([`is_source`]). Nothing is `scanned` when it
/// does not parse (with a warning); otherwise the findings for its key
/// resources, possibly none.
pub(crate) fn scan(file_name: &str, rel_path: &str, text: &str, session: &mut Session) -> Outcome {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let json = file_name.to_ascii_lowercase().ends_with(".json");
    let declared = if json { declared_in_json(text) } else { parse_hcl(text) };
    let Source { declared, module_specs } = match declared {
        Ok(source) => source,
        Err((line, column)) => {
            let what = if json { "JSON" } else { "HCL" };
            session.warn(
                rel_path,
                format_args!("not a readable Terraform file ({what} parse error at line {line}, column {column}); key specs not read"),
            );
            return Outcome { scanned: None, unread: true };
        }
    };
    let mut unread = module_specs > 0;
    if unread {
        session.warn(
            rel_path,
            format_args!("{module_specs} module call(s) set a key spec: module inputs are not followed, so these keys are not reported"),
        );
    }
    if declared.len() > MAX_RESOURCES {
        unread = true;
        session.warn(rel_path, format_args!("more than {MAX_RESOURCES} key resources; the rest are not reported"));
    }
    let findings = declared.iter().take(MAX_RESOURCES).map(|d| finding(rel_path, d, false)).collect();
    Outcome { scanned: Some(Scanned { kind: KIND, findings }), unread }
}

/// What a configuration file declares.
struct Source {
    declared: Vec<Declared>,
    /// Module calls that set one of [`MODULE_SPECS`].
    module_specs: usize,
}

/// An HCL file, or the line and column of the error.
fn parse_hcl(text: &str) -> Result<Source, (usize, usize)> {
    let body = hcl::edit::parser::parse_body(text).map_err(|e| (e.location().line(), e.location().column()))?;
    let sets_spec = |b: &Body| MODULE_SPECS.iter().any(|a| b.get_attribute(a).is_some());
    let module_specs = body.get_blocks("module").filter(|b| sets_spec(&b.body)).count();
    Ok(Source { declared: declared_in(&body, text), module_specs })
}

/// Whether a block of this type declares a key. An `ephemeral` one is made
/// for a single run and is not stored, but the run uses it.
fn declares(block: &str) -> bool {
    matches!(block, "resource" | "ephemeral")
}

/// The key resources of a parsed body, in file order.
fn declared_in(body: &Body, text: &str) -> Vec<Declared> {
    let mut out = Vec::new();
    let mut lines = Lines::new(text);
    for block in body.blocks().filter(|b| declares(b.ident.as_str())) {
        let [rtype, name] = block.labels.as_slice() else { continue };
        let Some((rtype, allowed)) = allowed_attrs(label(rtype)) else { continue };
        let line = block.span().map(|s| lines.line_of(s.start));
        let value = |attr: &&'static str| attribute(&block.body, attr).map(|v| (*attr, conform(attr, v)));
        let attrs = allowed.iter().filter_map(value).collect();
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

/// The value at `path`: an attribute of `body`, or of the first block of
/// that name in it that sets one, `dynamic` blocks included.
fn attribute(body: &Body, path: &str) -> Option<Value> {
    let Some((nested, rest)) = path.split_once('.') else {
        return expression_value(&body.get_attribute(path)?.value);
    };
    let dynamic = body.get_blocks("dynamic").filter(|b| b.labels.first().is_some_and(|l| label(l) == nested));
    let dynamic = dynamic.flat_map(|b| b.body.get_blocks("content"));
    body.get_blocks(nested).chain(dynamic).find_map(|b| attribute(&b.body, rest))
}

/// `None` for `null`, which is how an attribute is left unset.
fn expression_value(e: &Expression) -> Option<Value> {
    Some(match e {
        Expression::Null(_) => return None,
        Expression::String(s) => name_value(s.as_str()),
        Expression::Number(n) => n.as_u64().map(Value::Int).unwrap_or(Value::Dropped),
        Expression::Bool(b) => Value::Bool(*b.value()),
        Expression::Array(a) => names_value(a.iter().map(|e| match e {
            Expression::String(s) => Some(s.as_str()),
            _ => None,
        })),
        Expression::Object(_) => Value::Dropped,
        Expression::Parenthesis(p) => return expression_value(p.inner()),
        // `"${"RSA_2048"}"`: a template that is one constant.
        Expression::StringTemplate(t) => {
            let mut parts = t.iter();
            match (parts.next(), parts.next()) {
                (Some(Element::Interpolation(i)), None) => return expression_value(&i.expr),
                _ => Value::Expression,
            }
        }
        _ => Value::Expression,
    })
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

/// A JSON value: what a `.tf.json` file or a state file holds at an
/// allow-listed place. Objects keep repeated names, which Terraform reads as
/// repeated blocks.
#[derive(Debug, Default, Clone, PartialEq)]
enum Json {
    #[default]
    Null,
    Bool(bool),
    Int(u64),
    Str(String),
    List(Vec<Json>),
    Map(Vec<(String, Json)>),
    /// A string too long to be a value read here, or a number that is not a
    /// whole one.
    Other,
}

/// Reads a [`Json`]; in state, only the parts of the names in [`ALLOWED`]:
/// any other field (`private_key_pem`, `password`, `tags`...) is skipped by
/// the parser and its value never kept.
#[derive(Clone, Copy)]
struct Seed {
    allowed_only: bool,
}

impl<'de> DeserializeSeed<'de> for Seed {
    type Value = Json;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Json, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Seed {
    type Value = Json;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_unit<E: Error>(self) -> Result<Json, E> {
        Ok(Json::Null)
    }
    fn visit_bool<E: Error>(self, b: bool) -> Result<Json, E> {
        Ok(Json::Bool(b))
    }
    fn visit_u64<E: Error>(self, n: u64) -> Result<Json, E> {
        Ok(Json::Int(n))
    }
    fn visit_i64<E: Error>(self, _: i64) -> Result<Json, E> {
        Ok(Json::Other)
    }
    fn visit_f64<E: Error>(self, _: f64) -> Result<Json, E> {
        Ok(Json::Other)
    }
    fn visit_str<E: Error>(self, s: &str) -> Result<Json, E> {
        Ok(if s.len() <= MAX_JSON_STRING { Json::Str(s.to_string()) } else { Json::Other })
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Json, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = seq.next_element_seed(self)? {
            out.push(v);
        }
        Ok(Json::List(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
        let mut out = Vec::new();
        while let Some(name) = map.next_key::<String>()? {
            if self.allowed_only && !allowed_name(&name) {
                map.next_value::<IgnoredAny>()?;
            } else {
                out.push((name, map.next_value_seed(self)?));
            }
        }
        Ok(Json::Map(out))
    }
}

/// The longest JSON string kept: a value over [`MAX_NAME`] is dropped later,
/// and whether a template is one shows at its start or not at all.
const MAX_JSON_STRING: usize = 512;

/// Whether `name` is a part of a name in [`ALLOWED`].
fn allowed_name(name: &str) -> bool {
    ALLOWED.iter().flat_map(|(_, attrs)| attrs.iter()).any(|a| a.split('.').any(|part| part == name))
}

impl Json {
    /// The objects here: Terraform's JSON syntax takes a list of objects
    /// wherever it takes one.
    fn objects(&self) -> Vec<&Vec<(String, Json)>> {
        match self {
            Json::Map(m) => vec![m],
            Json::List(l) => l.iter().filter_map(|j| if let Json::Map(m) = j { Some(m) } else { None }).collect(),
            _ => Vec::new(),
        }
    }

    /// `None` for `null`. `templates`: a string is an HCL template, as in
    /// configuration (in state it is the value).
    fn value(&self, templates: bool) -> Option<Value> {
        Some(match self {
            Json::Null => return None,
            Json::Bool(b) => Value::Bool(*b),
            Json::Int(n) => Value::Int(*n),
            Json::Str(s) if templates && (s.contains("${") || s.contains("%{")) => Value::Expression,
            Json::Str(s) => name_value(s),
            Json::List(l) => names_value(l.iter().map(|j| if let Json::Str(s) = j { Some(s.as_str()) } else { None })),
            Json::Map(_) | Json::Other => Value::Dropped,
        })
    }
}

/// The value at `path` in `attrs`, as [`attribute`] finds it in HCL.
fn json_attribute(attrs: &[(String, Json)], path: &str, templates: bool) -> Option<Value> {
    let named = |name: &'static str| attrs.iter().filter(move |(k, _)| k == name).map(|(_, v)| v);
    let Some((nested, rest)) = path.split_once('.') else {
        return attrs.iter().filter(|(k, _)| k == path).find_map(|(_, v)| v.value(templates));
    };
    let direct = attrs.iter().filter(|(k, _)| k == nested).flat_map(|(_, v)| v.objects());
    let dynamic = named("dynamic").flat_map(Json::objects).flatten().filter(|(k, _)| k == nested).flat_map(|(_, v)| v.objects());
    let content = dynamic.flatten().filter(|(k, _)| k == "content").flat_map(|(_, v)| v.objects());
    direct.chain(content).find_map(|m| json_attribute(m, rest, templates))
}

/// A file in Terraform's JSON syntax, or the line and column of the error.
fn declared_in_json(text: &str) -> Result<Source, (usize, usize)> {
    let mut json = serde_json::Deserializer::from_str(text);
    let at = |e: serde_json::Error| (e.line(), e.column());
    let top = Seed { allowed_only: false }.deserialize(&mut json).map_err(at)?;
    json.end().map_err(at)?;
    if !matches!(top, Json::Map(_)) {
        return Err((1, 1));
    }
    let modules = top.objects().into_iter().flatten().filter(|(k, _)| k == "module").flat_map(|(_, v)| v.objects());
    let calls = modules.flatten().flat_map(|(_, call)| call.objects());
    let module_specs = calls.filter(|call| call.iter().any(|(k, _)| MODULE_SPECS.contains(&k.as_str()))).count();
    let mut out = Vec::new();
    let blocks = top.objects().into_iter().flatten().filter(|(k, _)| declares(k)).flat_map(|(_, v)| v.objects());
    for (rtype, named) in blocks.flatten() {
        let Some((rtype, allowed)) = allowed_attrs(rtype) else { continue };
        for (name, body) in named.objects().into_iter().flatten() {
            for body in body.objects() {
                let value = |attr: &&'static str| json_attribute(body, attr, true).map(|v| (*attr, conform(attr, v)));
                let attrs = allowed.iter().filter_map(value).collect();
                out.push(Declared { rtype, address: address(rtype, name), line: None, attrs });
                if out.len() > MAX_RESOURCES {
                    return Ok(Source { declared: out, module_specs });
                }
            }
        }
    }
    Ok(Source { declared: out, module_specs })
}

/// Terraform state (format version 4): only the resource list is read.
#[derive(Debug, Deserialize)]
struct State {
    #[serde(default)]
    version: Option<u64>,
    #[serde(default)]
    resources: Option<Vec<StateResource>>,
}

#[derive(Debug, Deserialize)]
struct StateResource {
    #[serde(default)]
    mode: Text,
    #[serde(rename = "type", default)]
    rtype: Text,
    #[serde(default)]
    name: Text,
    #[serde(default)]
    instances: Vec<StateInstance>,
}

#[derive(Debug, Deserialize)]
struct StateInstance {
    #[serde(default)]
    attributes: Allowed,
    /// The attributes of a resource last written by a provider from before
    /// Terraform 0.12: `version_template.0.algorithm`, all as strings.
    #[serde(default)]
    attributes_flat: Flat,
}

/// A JSON string; anything else reads as an empty one.
#[derive(Debug, Default)]
struct Text(String);

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Text(match (Seed { allowed_only: true }).deserialize(d)? {
            Json::Str(s) => s,
            _ => String::new(),
        }))
    }
}

/// The allow-listed attributes of every type in [`ALLOWED`].
#[derive(Debug, Default)]
struct Allowed(Json);

impl<'de> Deserialize<'de> for Allowed {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Seed { allowed_only: true }.deserialize(d).map(Allowed)
    }
}

/// The same from `attributes_flat`: names without their indexes.
#[derive(Debug, Default)]
struct Flat(Vec<(String, String)>);

impl<'de> Deserialize<'de> for Flat {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Flat;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an object or null")
            }
            fn visit_unit<E: Error>(self) -> Result<Flat, E> {
                Ok(Flat::default())
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Flat, A::Error> {
                let mut out = Vec::new();
                while let Some(name) = map.next_key::<String>()? {
                    let path: Vec<&str> = name.split('.').filter(|p| p.parse::<u64>().is_err()).collect();
                    let path = path.join(".");
                    if out.len() < MAX_FLAT && ALLOWED.iter().any(|(_, attrs)| attrs.contains(&path.as_str())) {
                        out.push((path, map.next_value::<Text>()?.0));
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(Flat(out))
            }
        }
        d.deserialize_any(V)
    }
}

/// More than the attributes of any type in [`ALLOWED`], lists included.
const MAX_FLAT: usize = 64;

impl StateInstance {
    fn get(&self, attr: &'static str) -> Option<Value> {
        let own = self.attributes.0.objects().into_iter().find_map(|m| json_attribute(m, attr, false));
        let flat = || {
            let mut values = self.attributes_flat.0.iter().filter(|(k, _)| k == attr).map(|(_, v)| v.as_str());
            if attr == "key_opts" {
                Some(names_value(values.map(Some))).filter(|v| *v != Value::Names(Vec::new()))
            } else {
                values.next().map(name_or_unset)
            }
        };
        // Terraform writes unset optional attributes as null or "".
        let unset =
            |s: &str| self.attributes.0.objects().into_iter().any(|m| m.iter().any(|(k, v)| k == s && *v == Json::Str(String::new())));
        let own = own.filter(|_| !unset(attr));
        own.or_else(|| flat().filter(|v| *v != Value::Name(String::new()))).map(|v| conform(attr, v))
    }
}

/// [`name_value`], with the empty string (unset) kept apart.
fn name_or_unset(s: &str) -> Value {
    if s.is_empty() {
        Value::Name(String::new())
    } else {
        name_value(s)
    }
}

/// Scan Terraform state read with `--include-tfstate`. When it is not
/// readable as state, a warning says so.
pub(crate) fn scan_state(rel_path: &str, text: &str, session: &mut Session) -> Outcome {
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
            return Outcome { scanned: None, unread: true };
        }
    };
    // Encrypted OpenTofu state has neither field.
    let (Some(4), Some(resources)) = (state.version, &state.resources) else {
        session.warn(rel_path, "not Terraform state of format version 4 (it may be encrypted, or older); key specs not read");
        return Outcome { scanned: None, unread: true };
    };
    let mut findings = Vec::new();
    let mut unread = false;
    'resources: for r in resources {
        if r.mode.0 != "managed" {
            continue;
        }
        let Some((rtype, allowed)) = allowed_attrs(&r.rtype.0) else { continue };
        let base = address(rtype, &r.name.0);
        let many = r.instances.len() > 1;
        for (i, inst) in r.instances.iter().enumerate() {
            if findings.len() >= MAX_RESOURCES {
                session.warn(rel_path, format_args!("more than {MAX_RESOURCES} key resources; the rest are not reported"));
                unread = true;
                break 'resources;
            }
            let attrs = allowed.iter().filter_map(|a| inst.get(a).map(|v| (*a, v))).collect();
            let address = if many { format!("{base}[{i}]") } else { base.clone() };
            findings.push(finding(rel_path, &Declared { rtype, address, line: None, attrs }, true));
        }
    }
    Outcome { scanned: Some(Scanned { kind: STATE_KIND, findings }), unread }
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

/// `default` of `None`: what an unset attribute means is not known.
fn usage_or_default(d: &Declared, attr: &str, provider: KmsProvider, default: Option<&str>) -> Usage {
    match d.get(attr) {
        Some(Value::Name(n)) => kms_names::usage(provider, n).unwrap_or(Usage::Unknown),
        Some(_) => Usage::Unknown,
        None => default.and_then(|d| kms_names::usage(provider, d)).unwrap_or(Usage::Unknown),
    }
}

/// A size or curve that cannot be read: the family alone, with a note.
fn unknown<T>(attr: &str, defaulted: &mut bool, notes: &mut Vec<String>) -> Option<T> {
    *defaulted = true;
    notes.push(format!("{attr} is not known from this file"));
    None
}

fn classify(d: &Declared, from_state: bool) -> Classified {
    let mut notes = Vec::new();
    // Something the classification rests on is assumed or missing.
    let mut defaulted = false;
    // State holds every attribute: one that is missing is not known.
    let default = |name: &'static str| (!from_state).then_some(name);
    let (algorithm, usage, spec) = match d.rtype {
        "aws_kms_replica_key" | "aws_kms_replica_external_key" => {
            notes.push("a replica has the key spec of its primary key, which is not followed".to_string());
            (None, Usage::Unknown, None)
        }
        "aws_kms_key" | "aws_kms_external_key" | "awscc_kms_key" => {
            let usage = usage_or_default(d, "key_usage", KmsProvider::Aws, default("ENCRYPT_DECRYPT"));
            let n = notes.len();
            // Two names for one attribute. AWS refuses two different values;
            // the one that is not the default is what someone chose.
            let symmetric = |a: &str| d.get(a).and_then(Value::name) == Some("SYMMETRIC_DEFAULT");
            let mut names = ["key_spec", "customer_master_key_spec"];
            if symmetric(names[0]) && d.get(names[1]).is_some() && !symmetric(names[1]) {
                names.swap(0, 1);
                notes.push("key_spec and customer_master_key_spec differ".to_string());
            }
            let spec = spec_or_default(d, &names, default("SYMMETRIC_DEFAULT"), &mut notes);
            defaulted = notes.len() > n && spec.is_some();
            let alg = spec.as_deref().and_then(|s| kms_names::identify(KmsProvider::Aws, s)).map(|a| kms_names::for_usage(a, usage));
            notes.extend(spec.as_deref().and_then(|s| kms_names::note(KmsProvider::Aws, s)).map(str::to_string));
            (alg, usage, spec)
        }
        "google_kms_crypto_key" => {
            let usage = usage_or_default(d, "purpose", KmsProvider::Gcp, default("ENCRYPT_DECRYPT"));
            // Only a symmetric key (purpose ENCRYPT_DECRYPT, the default) has
            // a default algorithm.
            let symmetric = d.get("purpose").is_none() || d.get("purpose").and_then(Value::name) == Some("ENCRYPT_DECRYPT");
            let default = default("GOOGLE_SYMMETRIC_ENCRYPTION").filter(|_| symmetric);
            let n = notes.len();
            let spec = spec_or_default(d, &["algorithm"], default, &mut notes);
            defaulted = notes.len() > n && spec.is_some();
            let alg = spec.as_deref().and_then(|s| kms_names::identify(KmsProvider::Gcp, s));
            (alg, usage, spec)
        }
        "azurerm_key_vault_key" | "azurerm_key_vault_managed_hardware_security_module_key" | "azurerm_key_vault_certificate" => {
            let usage = match d.get("key_opts") {
                _ if d.rtype == "azurerm_key_vault_certificate" => Usage::Authentication,
                Some(Value::Names(ops)) => kms_names::azure_usage(ops.iter().map(String::as_str)).unwrap_or(Usage::Unknown),
                _ => Usage::Unknown,
            };
            let spec = spec_or_default(d, &["key_type"], None, &mut notes);
            let size = d.get("key_size").and_then(Value::int).and_then(|n| u32::try_from(n).ok());
            let curve = d.get("curve").and_then(Value::name);
            let alg = spec.as_deref().and_then(|kty| kms_names::azure_key(kty, size, curve)).map(|a| kms_names::for_usage(a, usage));
            if let (Some(kty), Some(_)) = (&spec, &alg) {
                let missing = if kty.to_ascii_uppercase().starts_with("EC") {
                    curve.is_none().then_some("curve")
                } else {
                    size.is_none().then_some("key_size")
                };
                if let Some(attr) = missing {
                    unknown::<()>(attr, &mut defaulted, &mut notes);
                }
            }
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
                    Some(_) if upper == "RSA" => unknown("rsa_bits", &mut defaulted, &mut notes),
                    None if upper == "RSA" && from_state => unknown("rsa_bits", &mut defaulted, &mut notes),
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
                    Some(_) if upper == "ECDSA" => unknown("ecdsa_curve", &mut defaulted, &mut notes),
                    None if upper == "ECDSA" && from_state => unknown("ecdsa_curve", &mut defaulted, &mut notes),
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
        // As in the evidence: a name that looks like a token is redacted.
        notes.push(format!("key spec {} is not in AegisQ's KMS name table, so it is not classified", redact(spec)));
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
        let found = scan("main.tf", "main.tf", text, &mut s).scanned.map(|f| f.findings).unwrap_or_default();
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
            assert!(scan("bad.tf", "bad.tf", text, &mut s).scanned.is_none(), "{text:?}");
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
            assert!(scan("deep.tf", "deep.tf", &text, &mut s).scanned.is_none());
        }
        let mut blocks = String::new();
        for _ in 0..10_000 {
            blocks.push_str("b {\n");
        }
        assert!(scan("deep.tf", "deep.tf", &blocks, &mut session()).scanned.is_none());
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
                assert!(scan("deep.tf", "deep.tf", &format!("n = {}{end}", open.repeat(40)), &mut s).scanned.is_none(), "{open:?}");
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
        let found = scan_state("terraform.tfstate", STATE, &mut s).scanned.expect("state");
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
            assert!(scan_state("x.tfstate", text, &mut s).scanned.is_none(), "{text:?}");
            assert_eq!(s.warnings.len(), 1);
            assert!(s.warnings[0].starts_with("x.tfstate: not readable as Terraform state (JSON error at line "), "{:?}", s.warnings);
            assert!(!s.warnings[0].contains("AEGISQ"), "{:?}", s.warnings);
        }
        let mut s = session();
        let old = scan_state("x.tfstate", "{\"version\": 3, \"modules\": []}", &mut s);
        assert!(old.scanned.is_none() && old.unread);
        assert_eq!(s.warnings.len(), 1);
        // Odd shapes under allow-listed names are dropped, not errors.
        let odd = r#"{"version": 4, "resources": [{"mode": "managed", "type": "aws_kms_key", "name": "k",
            "instances": [{"attributes": {"key_spec": {"AEGISQ": 1}, "key_usage": 1.5}}]},
            {"mode": "managed", "type": "azurerm_key_vault_key", "name": "a",
            "instances": [{"attributes": {"key_type": "RSA", "key_opts": "AEGISQ", "key_size": -1}}]}]}"#;
        let mut s = session();
        let found = scan_state("x.tfstate", odd, &mut s).scanned.unwrap();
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
