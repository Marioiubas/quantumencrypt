//! KMS keys declared in Terraform and OpenTofu files (workstream 07-04,
//! THREAT_MODEL T33), and in Terraform state (`*.tfstate`, and state known by
//! its content) when `--include-tfstate` asks for it.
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
//! [`MODULE_SPECS`] counts as not analysed), and resources of other types.
//! Variable values (`*.tfvars`), Terragrunt and Terraform Stacks files and
//! `terraform show -json` output are not read and count as not analysed
//! ([`unread_input`], [`unread_text`]).
//!
//! A block that Terraform may or may not create (`dynamic`), or that is there
//! more than once, is not resolved: the key is reported once for each variant,
//! at medium confidence.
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
use aegisq_core::kms_names::{self, KmsProvider};
use aegisq_core::{Algorithm, AssetKind, Confidence, Finding, Location, Usage};
use hcl::edit::expr::{Expression, ObjectKey};
use hcl::edit::structure::{BlockLabel, Body};
use hcl::edit::template::Element;
use hcl::edit::Span;
use serde::de::{DeserializeSeed, Deserializer, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use std::collections::HashSet;
use std::fmt;

/// The `by_kind` label of a Terraform file.
pub const KIND: &str = "terraform";
/// The `by_kind` label of a Terraform state file read with `--include-tfstate`.
pub const STATE_KIND: &str = "terraform-state";

/// The resource types read, with their allow-listed attributes. A dotted
/// name is an attribute of a nested block (`version_template.algorithm`).
pub const ALLOWED: [(&str, &[&str]); 12] = [
    ("aws_kms_key", AWS),
    ("aws_kms_external_key", AWS),
    ("aws_kms_replica_key", &[]),
    ("aws_kms_replica_external_key", &[]),
    ("awscc_kms_key", AWS),
    ("awscc_kms_replica_key", &[]),
    ("google_kms_crypto_key", &["purpose", "rotation_period", "version_template.algorithm"]),
    (GOOGLE_VERSION, &["algorithm"]),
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
/// A version of a Google key. Its algorithm is set by the provider, so only
/// state shows it: a configuration file has nothing to read there.
const GOOGLE_VERSION: &str = "google_kms_crypto_key_version";
/// The operations of an Azure key (`key_opts`, `key_ops`).
pub(super) const AZURE_OPS: &[&str] =
    &["encrypt", "decrypt", "sign", "verify", "wrapKey", "unwrapKey", "deriveKey", "deriveBits", "import", "export", "release"];

/// At most this many resources are reported per file.
pub const MAX_RESOURCES: usize = 10_000;
/// The longest list attribute (`key_opts`) read; a longer one is dropped.
const MAX_LIST: usize = 16;
/// The longest value kept as a key-spec name.
const MAX_NAME: usize = 64;

/// Arguments that, in a module call, can only be the spec of a key, alone or
/// at the end of a longer name (`signing_key_algorithm`). `key_algorithm` is
/// the input of Google's own KMS module.
const MODULE_SPECS: [&str; 5] = ["key_spec", "customer_master_key_spec", "key_algorithm", "rsa_bits", "ecdsa_curve"];
/// Arguments that are the spec of a key in some modules (Azure's take a map
/// of keys with these) and something else in others (`key_type = "HASH"`):
/// they count unless their value can be no part of a key spec.
const MODULE_SHARED: [&str; 3] = ["key_type", "key_size", "curve"];

/// The largest number kept as a key size; no provider takes a larger one.
const MAX_SIZE: u64 = 65_536;

/// Whether a file name is Terraform state: `.tfstate` followed by nothing or
/// by a separator (`terraform.tfstate.1700000000.backup`, as `terraform state
/// mv` writes, `.tfstate.bak`, `.tfstate~`) or a digit
/// (`.tfstate20240101`), unless the name ends as code that Terraform or a
/// rule of AegisQ reads. `tfstate` and `tfstate-prev` are the members of a
/// saved plan (`terraform plan -out`), a zip file.
pub fn is_state_file(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    if lower == "tfstate" || lower == "tfstate-prev" {
        return true;
    }
    let named = lower.match_indices(".tfstate").any(|(at, m)| !lower[at + m.len()..].starts_with(|c: char| c.is_ascii_alphabetic()));
    let code = || lower.rsplit_once('.').is_some_and(|(_, ext)| crate::source::Lang::from_extension(ext).is_some());
    named && !is_source(&lower) && !code()
}

/// Whether the text of a file that is not named as state is state:
/// `terraform state pull > state.json` writes it under any name. The rules
/// for other files still read it, so that nobody hides a file from them by
/// giving it these three fields.
pub(super) fn is_state_text(text: &str) -> bool {
    text.trim_start_matches('\u{feff}').trim_ascii_start().starts_with('{')
        && ["\"lineage\"", "\"serial\"", "\"version\""].iter().all(|k| text.contains(k))
        && serde_json::from_str::<StateShape>(text.trim_start_matches('\u{feff}')).is_ok()
}

/// The fields that every Terraform and OpenTofu state has at its top level.
#[derive(Deserialize)]
#[allow(dead_code)]
struct StateShape {
    version: u64,
    serial: u64,
    lineage: IgnoredAny,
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
    } else if ["terragrunt.hcl", "terragrunt.hcl.json", "root.hcl", "root.hcl.json", "terragrunt.stack.hcl", "terragrunt.values.hcl"]
        .contains(&lower.as_str())
    {
        Some("Terragrunt files are not read: a key spec that is set by an input is not known")
    } else if ["tfstack", "tfcomponent", "tfdeploy"]
        .iter()
        .any(|kind| lower.strip_suffix(".hcl").or(lower.strip_suffix(".json")).is_some_and(|n| n.ends_with(&format!(".{kind}"))))
    {
        Some("Terraform Stacks files are not read: a key spec that is set by an input is not known")
    } else {
        None
    }
}

/// Why a file that names keys in a form no reader here takes is not read:
/// another `.hcl` file that sets a key spec (one that a Terragrunt file
/// includes can have any name), or the output of `terraform show -json`.
pub(super) fn unread_text(ext: Option<&str>, text: &str) -> Option<&'static str> {
    match ext {
        Some("hcl") => {
            let set = |name: &&str| {
                let mut after = text.match_indices(*name).map(|(at, m)| text[at + m.len()..].trim_start_matches(['"', ' ', '\t']));
                after.any(|r| r.starts_with(['=', ':']) && !r.starts_with("=="))
            };
            MODULE_SPECS
                .iter()
                .any(set)
                .then_some("sets a key spec in an HCL file that is not Terraform's: not read, so the key is not known")
        }
        Some("json") => {
            let shown = ["\"format_version\"", "\"terraform_version\""].iter().all(|k| text.contains(k));
            let named = || ALLOWED.iter().any(|(t, _)| text.contains(&format!("\"{t}\"")));
            (shown && named()).then_some(
                "terraform show -json output is not read for key specs; \
                 scan the .tf files, or the state with --include-tfstate",
            )
        }
        _ => None,
    }
}

/// Whether Terraform merges a file of this name over the blocks of the
/// directory's other files: what is not set in it is set there.
fn is_override(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    let stem = [".tf", ".tofu", ".tf.json", ".tofu.json"].iter().find_map(|end| lower.strip_suffix(end));
    stem.is_some_and(|s| s == "override" || s.ends_with("_override"))
}

/// A value read from an allow-listed attribute.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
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
    /// The attribute is there more than once, with more than one value.
    Several,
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
            Value::Several => "(more than one value)".into(),
        }
    }
}

/// Whether a value is a plain word: at most 64 characters of letters, digits
/// and `_-`, starting with a letter or digit.
fn plausible_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
}

/// Whether a value looks like the name of a key spec: no provider has one
/// that starts with a digit (as an account number does) or holds a colon or
/// a dot (as an ARN and a host do). Also used by [`super::cli_json`].
pub(super) fn spec_name(s: &str) -> bool {
    plausible_name(s) && s.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
}

/// `7776000s`: how `rotation_period` is written.
fn period(s: &str) -> bool {
    s.strip_suffix('s').is_some_and(|n| !n.is_empty() && n.len() <= 12 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// `v` when it is of the kind `attr` takes: a name, a size, a boolean or a
/// list of names. Terraform converts a quoted number or boolean, so those
/// count; anything else could be a value of another kind in the wrong place.
/// A usage or an operation is kept only when it is one the provider has.
fn conform(attr: &str, v: Value) -> Value {
    let kept = match (attr.rsplit('.').next().unwrap_or(attr), v) {
        (_, v @ (Value::Expression | Value::Several)) => return v,
        ("rsa_bits" | "key_size", Value::Int(n)) => Some(Value::Int(n)),
        ("rsa_bits" | "key_size", Value::Name(n)) => n.parse().ok().map(Value::Int),
        ("enable_key_rotation", Value::Bool(b)) => Some(Value::Bool(b)),
        ("enable_key_rotation", Value::Name(n)) => n.parse().ok().map(Value::Bool),
        ("key_opts", Value::Names(n)) => {
            let known = |o: &String| AZURE_OPS.iter().any(|k| k.eq_ignore_ascii_case(o));
            Some(Value::Names(n)).filter(|v| matches!(v, Value::Names(n) if n.iter().all(known)))
        }
        ("rsa_bits" | "key_size" | "enable_key_rotation" | "key_opts", _) => None,
        ("rotation_period", Value::Name(n)) => Some(Value::Name(n)).filter(|v| v.name().is_some_and(period)),
        ("key_usage", Value::Name(n)) => kms_names::usage(KmsProvider::Aws, &n).map(|_| Value::Name(n)),
        ("purpose", Value::Name(n)) => kms_names::usage(KmsProvider::Gcp, &n).map(|_| Value::Name(n)),
        (_, Value::Name(n)) => Some(Value::Name(n)).filter(|v| v.name().is_some_and(spec_name)),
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
/// allow-listed attributes. A resource that can have one of several nested
/// blocks gives one for each.
#[derive(Debug, Clone, PartialEq)]
struct Declared {
    rtype: &'static str,
    /// `aws_kms_key.signing`, or the type alone when the name is not an identifier.
    address: String,
    line: Option<usize>,
    attrs: Vec<(&'static str, Value)>,
    source: Read,
    /// Why the attributes may not be the key's.
    doubt: Option<&'static str>,
}

/// Where a [`Declared`] was read, which says what a missing attribute means.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Read {
    /// The provider's default holds.
    Config,
    /// The file it overrides may set it ([`is_override`]).
    Override,
    /// State holds every attribute, so it is not known.
    State,
    /// As in state, for a data source: a key that is used, not managed.
    Data,
}

impl Read {
    fn state(self) -> bool {
        matches!(self, Read::State | Read::Data)
    }
}

const DOUBT_DYNAMIC: &str = "the key spec is in a dynamic block, which Terraform may leave out";
const DOUBT_SEVERAL: &str =
    "the resource has more than one block that sets the key spec; which one holds is not known from this file, so each is reported";

const DOUBT_CONTRADICTED: &str = "key_spec and customer_master_key_spec differ; each is reported";

/// The attribute values of one [`Declared`], and why they may not hold.
type Variant = (Vec<(&'static str, Value)>, Option<&'static str>);

/// The variants of a resource: its own attributes with those of each block
/// `nested` finds at the path before the last dot (whether it comes from a
/// `dynamic` block is said beside it). Two `dynamic` blocks with opposite
/// conditions are how Terraform chooses a block, so the first is not the
/// key's (U4b-3).
fn variants<B>(
    allowed: &[&'static str],
    own: impl Fn(&str) -> Option<Value>,
    nested: impl Fn(&'static str) -> Vec<(B, bool)>,
    inner: impl Fn(&B, &str) -> Option<Value>,
) -> Vec<Variant> {
    let of = |block: Option<&B>| -> Vec<(&'static str, Value)> {
        let value = |a: &&'static str| match (a.rsplit_once('.'), block) {
            (None, _) => own(a),
            (Some((_, last)), Some(b)) => inner(b, last),
            (Some(_), None) => None,
        };
        allowed.iter().filter_map(|a| value(a).map(|v| (*a, conform(a, v)))).collect()
    };
    let bare = of(None);
    // Every type has its nested attributes in one kind of block.
    let Some((path, _)) = allowed.iter().find_map(|a| a.rsplit_once('.')) else { return contradicted(bare) };
    let mut dynamic = false;
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (block, conditional) in nested(path) {
        dynamic |= conditional;
        let attrs = of(Some(&block));
        // A block that sets none of them says nothing about the key.
        if attrs.len() > bare.len() && seen.insert(attrs.clone()) {
            out.push((attrs, None));
        }
        if out.len() > MAX_RESOURCES {
            break;
        }
    }
    let doubt = match out.len() {
        0 | 1 => dynamic.then_some(DOUBT_DYNAMIC),
        _ => Some(DOUBT_SEVERAL),
    };
    if out.is_empty() {
        out.push((bare, None));
    }
    out.iter_mut().for_each(|v| v.1 = doubt);
    out
}

/// AWS's two names of the key spec ([`AWS`]) with two values, neither of
/// them the default: AWS refuses that, so none is known to be the key's and
/// each is reported.
fn contradicted(attrs: Vec<(&'static str, Value)>) -> Vec<Variant> {
    let names = [AWS[0], AWS[1]];
    let named = |a: &str| attrs.iter().find(|(k, _)| *k == a).and_then(|(_, v)| v.name());
    let two = match (named(names[0]), named(names[1])) {
        (Some(a), Some(b)) => !a.eq_ignore_ascii_case(b) && a != "SYMMETRIC_DEFAULT" && b != "SYMMETRIC_DEFAULT",
        _ => false,
    };
    if !two {
        return vec![(attrs, None)];
    }
    let without = |a: &str| attrs.iter().filter(|(k, _)| *k != a).cloned().collect();
    vec![(without(names[1]), Some(DOUBT_CONTRADICTED)), (without(names[0]), Some(DOUBT_CONTRADICTED))]
}

/// One value of the ones an attribute is given: a name given twice is an
/// error to Terraform, so which one was meant is not known.
fn one(values: impl Iterator<Item = Value>) -> Option<Value> {
    values.reduce(|a, b| if a == b { a } else { Value::Several })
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
    let read = if is_override(file_name) { Read::Override } else { Read::Config };
    let declared = if json { declared_in_json(text, read) } else { parse_hcl(text, read) };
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
    let findings = declared.iter().take(MAX_RESOURCES).map(|d| finding(rel_path, d)).collect();
    Outcome { scanned: Some(Scanned { kind: KIND, findings }), unread }
}

/// What a configuration file declares.
struct Source {
    declared: Vec<Declared>,
    /// Module calls that set a key spec ([`module_spec`]).
    module_specs: usize,
}

/// An HCL file, or the line and column of the error.
fn parse_hcl(text: &str, read: Read) -> Result<Source, (usize, usize)> {
    let body = hcl::edit::parser::parse_body(text).map_err(|e| (e.location().line(), e.location().column()))?;
    let sets_spec = |b: &Body| b.attributes().any(|a| argument_sets_spec(a.key.as_str(), &a.value));
    let module_specs = body.get_blocks("module").filter(|b| sets_spec(&b.body)).count();
    Ok(Source { declared: declared_in(&body, text, read), module_specs })
}

/// Whether the argument `name` of a module call, with this value of its own
/// (`None`: a list, an object or `null`), sets the spec of a key. The value
/// decides too: a name AegisQ does not know that is given `RSA_2048` does.
fn module_spec(name: &str, value: Option<&Value>) -> bool {
    let lower = name.to_ascii_lowercase();
    if MODULE_SPECS.iter().any(|s| lower.ends_with(s)) {
        return true;
    }
    // Free text, which may well name a spec, sets none.
    if lower.ends_with("description") {
        return false;
    }
    let shared = MODULE_SHARED.iter().any(|s| lower.ends_with(s));
    match value {
        Some(Value::Name(n)) => {
            // The name of a spec, or in a shared argument of a part of one.
            let spec = [KmsProvider::Aws, KmsProvider::Gcp].iter().any(|p| kms_names::identify(*p, n).is_some());
            let part = || {
                kms_names::identify(KmsProvider::Azure, n).is_some()
                    || kms_names::identify(KmsProvider::TerraformTls, n).is_some()
                    || kms_names::azure_key("EC", None, Some(n)).is_some()
                    || kms_names::tls_private_key("ECDSA", None, Some(n)).is_some()
                    || n.parse::<u64>().is_ok_and(|n| (1..=MAX_SIZE).contains(&n))
            };
            spec || (shared && part())
        }
        Some(Value::Int(n)) => shared && (1..=MAX_SIZE).contains(n),
        Some(Value::Expression) => shared,
        _ => false,
    }
}

/// [`module_spec`] for an HCL value, and for everything in its lists and
/// objects: Azure's module and others take a map of keys. The parser caps
/// the nesting.
fn argument_sets_spec(name: &str, e: &Expression) -> bool {
    let inside = |e: &Expression| argument_sets_spec("", e);
    match e {
        Expression::Array(a) => module_spec(name, None) || a.iter().any(inside),
        Expression::Object(o) => {
            module_spec(name, None)
                || o.iter().any(|(k, v)| {
                    let key = match k {
                        ObjectKey::Ident(i) => i.as_str(),
                        ObjectKey::Expression(Expression::String(s)) => s.as_str(),
                        ObjectKey::Expression(Expression::Variable(v)) => v.as_str(),
                        ObjectKey::Expression(_) => "",
                    };
                    argument_sets_spec(key, v.expr())
                })
        }
        Expression::Parenthesis(p) => argument_sets_spec(name, p.inner()),
        Expression::FuncCall(f) => module_spec(name, Some(&Value::Expression)) || f.args.iter().any(inside),
        Expression::Conditional(c) => module_spec(name, Some(&Value::Expression)) || inside(&c.true_expr) || inside(&c.false_expr),
        _ => module_spec(name, expression_value(e).as_ref()),
    }
}

/// Whether a block of this type declares a key. An `ephemeral` one is made
/// for a single run and is not stored, but the run uses it.
fn declares(block: &str) -> bool {
    matches!(block, "resource" | "ephemeral")
}

/// The key resources of a parsed body, in file order.
fn declared_in(body: &Body, text: &str, read: Read) -> Vec<Declared> {
    let mut out = Vec::new();
    let mut lines = Lines::new(text);
    for block in body.blocks().filter(|b| declares(b.ident.as_str())) {
        let [rtype, name] = block.labels.as_slice() else { continue };
        let Some((rtype, allowed)) = allowed_attrs(label(rtype)).filter(|(t, _)| *t != GOOGLE_VERSION) else { continue };
        let line = block.span().map(|s| lines.line_of(s.start));
        let address = address(rtype, label(name));
        let found = variants(allowed, |a| attribute(&block.body, a), |p| nested(&block.body, p), |b, a| attribute(b, a));
        out.extend(found.into_iter().map(|(attrs, doubt)| Declared { rtype, address: address.clone(), line, attrs, source: read, doubt }));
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

/// The value of an attribute of `body`.
fn attribute(body: &Body, name: &str) -> Option<Value> {
    one(body.attributes().filter(|a| a.key.as_str() == name).filter_map(|a| expression_value(&a.value)))
}

/// The blocks at `path` (`certificate_policy.key_properties`) in `body`, and
/// whether each is made by a `dynamic` block.
fn nested<'a>(body: &'a Body, path: &'static str) -> Vec<(&'a Body, bool)> {
    let mut at = vec![(body, false)];
    for name in path.split('.') {
        at = at
            .into_iter()
            .flat_map(|(body, conditional)| {
                let dynamic = body.get_blocks("dynamic").filter(move |b| b.labels.first().is_some_and(|l| label(l) == name));
                let made = dynamic.flat_map(|b| b.body.get_blocks("content")).map(|b| (&b.body, true));
                body.get_blocks(name).map(move |b| (&b.body, conditional)).chain(made)
            })
            .collect();
    }
    at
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

/// The value of a field, as [`attribute`] finds it in HCL. In state an unset
/// attribute is written as `null` or `""`.
fn json_attribute(attrs: &[(String, Json)], name: &str, templates: bool) -> Option<Value> {
    let unset = |v: &&Json| !templates && matches!(v, Json::Str(s) if s.is_empty());
    let values = attrs.iter().filter(|(k, _)| k == name).map(|(_, v)| v).filter(|v| !unset(v));
    one(values.filter_map(|v| v.value(templates)))
}

/// The blocks at `path` in `attrs`, as [`nested`] finds them in HCL.
fn json_nested<'a>(attrs: &'a [(String, Json)], path: &str) -> Vec<(&'a Vec<(String, Json)>, bool)> {
    fn named<'a, 'n>(attrs: &'a [(String, Json)], name: &'n str) -> impl Iterator<Item = &'a Vec<(String, Json)>> + use<'a, 'n> {
        attrs.iter().filter(move |(k, _)| k == name).flat_map(|(_, v)| v.objects())
    }
    let mut at: Vec<(&'a [(String, Json)], bool)> = vec![(attrs, false)];
    let mut found = Vec::new();
    for name in path.split('.') {
        found = at
            .into_iter()
            .flat_map(|(attrs, conditional)| {
                let made = named(attrs, "dynamic").flat_map(|d| named(d, name)).flat_map(|b| named(b, "content")).map(|b| (b, true));
                named(attrs, name).map(|b| (b, conditional)).chain(made).collect::<Vec<_>>()
            })
            .collect();
        at = found.iter().map(|(b, c)| (b.as_slice(), *c)).collect();
    }
    found
}

/// [`argument_sets_spec`] in JSON, whose strings are templates.
fn json_sets_spec(name: &str, v: &Json) -> bool {
    match v {
        Json::List(l) => module_spec(name, None) || l.iter().any(|v| json_sets_spec("", v)),
        Json::Map(m) => module_spec(name, None) || m.iter().any(|(k, v)| json_sets_spec(k, v)),
        _ => module_spec(name, v.value(true).as_ref()),
    }
}

/// A file in Terraform's JSON syntax, or the line and column of the error.
fn declared_in_json(text: &str, read: Read) -> Result<Source, (usize, usize)> {
    let mut json = serde_json::Deserializer::from_str(text);
    let at = |e: serde_json::Error| (e.line(), e.column());
    let top = Seed { allowed_only: false }.deserialize(&mut json).map_err(at)?;
    json.end().map_err(at)?;
    if !matches!(top, Json::Map(_)) {
        return Err((1, 1));
    }
    let modules = top.objects().into_iter().flatten().filter(|(k, _)| k == "module").flat_map(|(_, v)| v.objects());
    let calls = modules.flatten().flat_map(|(_, call)| call.objects());
    let module_specs = calls.filter(|call| call.iter().any(|(k, v)| json_sets_spec(k, v))).count();
    let mut out = Vec::new();
    let blocks = top.objects().into_iter().flatten().filter(|(k, _)| declares(k)).flat_map(|(_, v)| v.objects());
    for (rtype, named) in blocks.flatten() {
        let Some((rtype, allowed)) = allowed_attrs(rtype).filter(|(t, _)| *t != GOOGLE_VERSION) else { continue };
        for (name, body) in named.objects().into_iter().flatten() {
            for body in body.objects() {
                let address = address(rtype, name);
                let found =
                    variants(allowed, |a| json_attribute(body, a, true), |p| json_nested(body, p), |b, a| json_attribute(b, a, true));
                out.extend(found.into_iter().map(|(attrs, doubt)| Declared {
                    rtype,
                    address: address.clone(),
                    line: None,
                    attrs,
                    source: read,
                    doubt,
                }));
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
    fn variants(&self, allowed: &'static [&'static str]) -> Vec<Variant> {
        let own = |a: &str| one(self.attributes.0.objects().into_iter().filter_map(|m| json_attribute(m, a, false)));
        let blocks = |p: &str| self.attributes.0.objects().into_iter().flat_map(|m| json_nested(m, p)).collect();
        let mut found = variants(allowed, own, blocks, |b, a| json_attribute(b, a, false));
        for (attrs, _) in &mut found {
            for attr in allowed {
                if !attrs.iter().any(|(k, _)| k == attr) {
                    attrs.extend(self.flat(attr).map(|v| (*attr, conform(attr, v))));
                }
            }
            attrs.sort_by_key(|(k, _)| allowed.iter().position(|a| a == k));
        }
        found
    }

    /// The value in `attributes_flat`, whose lists are one entry per item.
    fn flat(&self, attr: &str) -> Option<Value> {
        let values = self.attributes_flat.0.iter().filter(|(k, v)| k == attr && !v.is_empty()).map(|(_, v)| v.as_str());
        if attr == "key_opts" {
            Some(names_value(values.map(Some))).filter(|v| *v != Value::Names(Vec::new()))
        } else {
            one(values.map(name_value))
        }
    }
}

/// Scan Terraform state read with `--include-tfstate`. When it is not
/// readable as state, a warning says so.
pub(crate) fn scan_state(rel_path: &str, text: &str, session: &mut Session) -> Outcome {
    let state: State = match serde_json::from_str(text.trim_start_matches('\u{feff}')) {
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
        // A data source shows the spec of a key that is made elsewhere and
        // used here.
        let source = match r.mode.0.as_str() {
            "managed" => Read::State,
            "data" => Read::Data,
            _ => continue,
        };
        let Some((rtype, allowed)) = allowed_attrs(&r.rtype.0) else { continue };
        let base = address(rtype, &r.name.0);
        let many = r.instances.len() > 1;
        for (i, inst) in r.instances.iter().enumerate() {
            let address = if many { format!("{base}[{i}]") } else { base.clone() };
            for (attrs, doubt) in inst.variants(allowed) {
                if findings.len() >= MAX_RESOURCES {
                    session.warn(rel_path, format_args!("more than {MAX_RESOURCES} key resources; the rest are not reported"));
                    unread = true;
                    break 'resources;
                }
                findings.push(finding(rel_path, &Declared { rtype, address: address.clone(), line: None, attrs, source, doubt }));
            }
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
    /// The key spec, when it stands for no algorithm AegisQ knows.
    unknown: Option<String>,
    notes: Vec<String>,
}

fn finding(rel_path: &str, d: &Declared) -> Finding {
    let c = classify(d);
    let mut evidence = d.address.clone();
    match d.source {
        Read::State => evidence.push_str(" (state)"),
        Read::Data => evidence.push_str(" (data source in state)"),
        Read::Config | Read::Override => {}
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
    if let Some(spec) = c.unknown {
        let note = super::not_in_table(&spec, &f.evidence);
        f = f.with_note(note);
    }
    if d.source.state() {
        f = f.with_note("read from Terraform state (--include-tfstate): only allow-listed attributes are read");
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
            Some(Value::Several) => {
                notes.push(format!("{attr} is set more than once, so the key spec is not known"));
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
        None if d.source == Read::Override => {
            notes.push(format!(
                "{} not set in this override file, whose blocks Terraform merges into the files beside it: see the finding there",
                attrs.join(" or ")
            ));
            None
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

const NOTE_TEMPLATE: &str = "version_template holds for new versions of the key only: if the key exists already, \
     its versions can have another algorithm (gcloud kms keys versions list shows them)";

fn classify(d: &Declared) -> Classified {
    let mut notes = Vec::new();
    // Whether what is not set has the provider's default.
    let defaults = d.source == Read::Config;
    // Something the classification rests on is assumed or missing.
    let mut defaulted = false;
    // State holds every attribute, and an override file only some: one that
    // is missing is not known.
    let default = |name: &'static str| defaults.then_some(name);
    let (algorithm, usage, spec) = match d.rtype {
        "aws_kms_replica_key" | "aws_kms_replica_external_key" | "awscc_kms_replica_key" => {
            notes.push("a replica has the key spec of its primary key, which is not followed".to_string());
            (None, Usage::Unknown, None)
        }
        "aws_kms_key" | "aws_kms_external_key" | "awscc_kms_key" => {
            let usage = usage_or_default(d, "key_usage", KmsProvider::Aws, default("ENCRYPT_DECRYPT"));
            let n = notes.len();
            // Two names for one attribute. AWS refuses two different values;
            // the one that is not the default is what someone chose. Of two
            // others neither is known to hold ([`contradicted`]).
            let symmetric = |a: &str| d.get(a).and_then(Value::name) == Some("SYMMETRIC_DEFAULT");
            let mut names = ["key_spec", "customer_master_key_spec"];
            if d.get(names[0]).is_some() && d.get(names[1]).is_some() && d.get(names[0]) != d.get(names[1]) {
                if symmetric(names[0]) {
                    names.swap(0, 1);
                }
                notes.push("key_spec and customer_master_key_spec differ".to_string());
            }
            // The default key encrypts: with another usage AWS refuses it.
            let encrypts = d.get("key_usage").and_then(Value::name).is_none_or(|u| u.eq_ignore_ascii_case("ENCRYPT_DECRYPT"));
            if defaults && !encrypts && names.iter().all(|a| d.get(a).is_none()) {
                notes.push("key_usage does not go with the provider's default key spec, so the key spec is not known".to_string());
            }
            let spec = spec_or_default(d, &names, default("SYMMETRIC_DEFAULT").filter(|_| encrypts), &mut notes);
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
            // Provider documentation of google_kms_crypto_key, as Google's
            // REST reference ([`super::cli_json`]): `version_template` is "a
            // template describing settings for new crypto key versions".
            if spec.as_deref().is_some_and(|s| s != "GOOGLE_SYMMETRIC_ENCRYPTION") {
                defaulted = true;
                notes.push(NOTE_TEMPLATE.to_string());
            }
            (alg, usage, spec)
        }
        GOOGLE_VERSION => {
            let spec = spec_or_default(d, &["algorithm"], None, &mut notes);
            (spec.as_deref().and_then(|s| kms_names::identify(KmsProvider::Gcp, s)), Usage::Unknown, spec)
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
                    None if upper == "RSA" && !defaults => unknown("rsa_bits", &mut defaulted, &mut notes),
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
                    None if upper == "ECDSA" && !defaults => unknown("ecdsa_curve", &mut defaulted, &mut notes),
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
    if let Some(doubt) = d.doubt {
        defaulted = true;
        notes.push(doubt.to_string());
    }
    let confidence = match (&algorithm, defaulted) {
        (Some(_), false) => Confidence::High,
        (Some(_), true) => Confidence::Medium,
        (None, _) => Confidence::Low,
    };
    let unknown = spec.filter(|_| algorithm.is_none());
    Classified { algorithm, usage, confidence, unknown, notes }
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
        assert!([0, 2].iter().all(|i| f[*i].confidence == Confidence::High && f[*i].notes.is_empty()), "{f:?}");
        // A version template holds for new versions only (U4b-4).
        assert!(f[1].confidence == Confidence::Medium && f[1].notes[0].contains("new versions of the key only"), "{f:?}");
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
                row("terraform.aws_kms_key", "RSA-2048", "unknown", None),
            ]
        );
        assert_eq!(found.findings[5].evidence, "aws_kms_key.d (data source in state): key_spec = \"RSA_2048\"");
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
        // U4b-7: the members of a saved plan, and a date without a separator.
        for name in ["tfstate", "tfstate-prev", "x.tfstate20240101"] {
            assert!(is_state_file(name), "{name}");
        }
        assert!(!is_state_file("x.tfstateful") && !is_state_file("x.tfstate.tf"));
    }

    fn named(name: &str, text: &str) -> (Vec<Finding>, Vec<String>, bool) {
        let mut s = session();
        let ext = name.rsplit_once('.').map(|(_, e)| e);
        let o = super::super::scan(name, ext, name, text, &mut s);
        (o.scanned.map(|f| f.findings).unwrap_or_default(), s.warnings, o.unread)
    }

    fn algorithms(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.algorithm.as_ref().map_or("-", |a| a.name.as_str())).collect()
    }

    /// U4b-3: of two conditional blocks the first counted, with high
    /// confidence, and the other was shown nowhere.
    #[test]
    fn every_conditional_block_is_reported() {
        let hcl = r#"
resource "google_kms_crypto_key" "k" {
  purpose = "ASYMMETRIC_SIGN"
  dynamic "version_template" {
    for_each = var.pq ? [1] : []
    content { algorithm = "PQ_SIGN_ML_DSA_65" }
  }
  dynamic "version_template" {
    for_each = var.pq ? [] : [1]
    content { algorithm = "RSA_SIGN_PSS_2048_SHA256" }
  }
}
"#;
        let json = r#"{"resource": {"google_kms_crypto_key": {"k": {"purpose": "ASYMMETRIC_SIGN", "dynamic": [
            {"version_template": {"for_each": "${var.a}", "content": {"algorithm": "PQ_SIGN_ML_DSA_65"}}},
            {"version_template": {"for_each": "${var.b}", "content": [{"algorithm": "RSA_SIGN_PSS_2048_SHA256"}]}}]}}}}"#;
        for (name, text) in [("main.tf", hcl), ("main.tf.json", json)] {
            let (f, w, unread) = named(name, text);
            assert!(w.is_empty() && !unread, "{w:?}");
            assert_eq!(algorithms(&f), ["ML-DSA-65", "RSA-2048"], "{name}");
            for f in &f {
                assert_eq!(f.confidence, Confidence::Medium, "{f:?}");
                assert!(f.notes.iter().any(|n| n.contains("more than one block")), "{f:?}");
            }
        }
        // One conditional block: it may be left out.
        let one = r#"
resource "google_kms_crypto_key" "k" {
  dynamic "version_template" {
    for_each = var.x
    content { algorithm = "AES_256_GCM" }
  }
}
"#;
        let (f, _, _) = named("main.tf", one);
        assert_eq!(f.len(), 1);
        assert!(f[0].confidence == Confidence::Medium && f[0].notes.iter().any(|n| n.contains("dynamic block")), "{f:?}");
        // The attributes of one block stay together.
        let azure = r#"
resource "azurerm_key_vault_certificate" "c" {
  dynamic "certificate_policy" {
    for_each = var.rsa
    content {
      key_properties {
        key_type = "RSA"
        key_size = 2048
      }
    }
  }
  certificate_policy {
    key_properties {
      key_type = "EC"
      curve    = "P-384"
    }
  }
}
"#;
        let (f, _, _) = named("main.tf", azure);
        let mut names = algorithms(&f);
        names.sort_unstable();
        assert_eq!(names, ["ECDSA-P384", "RSA-2048"], "{f:?}");
        // The same name twice with two values: which one is meant is not known.
        let twice = r#"{"resource": {"aws_kms_key": {"k": {"key_spec": "ML_DSA_65", "key_spec": "RSA_2048"}}}}"#;
        let (f, _, _) = named("main.tf.json", twice);
        assert_eq!(algorithms(&f), ["-"]);
        assert!(f[0].notes.iter().any(|n| n.contains("more than once")), "{f:?}");
    }

    /// U4b-3: AWS's two names of the spec, both set to something else.
    #[test]
    fn two_names_with_two_specs_are_both_reported() {
        let (f, _) = tf("resource \"aws_kms_key\" \"k\" {\n  key_spec = \"ML_DSA_65\"\n  customer_master_key_spec = \"RSA_2048\"\n}\n");
        assert_eq!(algorithms(&f), ["ML-DSA-65", "RSA-2048"]);
        assert!(f.iter().all(|f| f.confidence == Confidence::Medium && f.notes.iter().any(|n| n.contains("differ"))), "{f:?}");
    }

    /// U4b-4: state shows the algorithm of a version; the template of the
    /// key holds for new ones only.
    #[test]
    fn a_version_in_state_shows_its_own_algorithm() {
        let state = r#"{"version": 4, "resources": [
          {"mode": "managed", "type": "google_kms_crypto_key", "name": "k", "instances": [{"attributes": {"purpose": "ASYMMETRIC_SIGN",
            "version_template": [{"algorithm": "PQ_SIGN_ML_DSA_65"}]}}]},
          {"mode": "managed", "type": "google_kms_crypto_key_version", "name": "v1", "instances": [{"attributes": {
            "algorithm": "RSA_SIGN_PSS_2048_SHA256"}}]}]}"#;
        let mut s = session();
        let f = scan_state("terraform.tfstate", state, &mut s).scanned.unwrap().findings;
        assert_eq!(algorithms(&f), ["ML-DSA-65", "RSA-2048"]);
        assert_eq!((f[0].confidence, f[1].confidence), (Confidence::Medium, Confidence::High), "{f:?}");
        // A configuration cannot set it: nothing to report there.
        assert!(tf("resource \"google_kms_crypto_key_version\" \"v\" {\n  crypto_key = \"k\"\n}\n").0.is_empty());
    }

    /// U4b-5: a module call that sets a key spec counts, whatever the
    /// module calls it and however deep it is.
    #[test]
    fn module_calls_that_set_a_key_spec_are_counted() {
        for argument in [
            r#"key_algorithm = "RSA_SIGN_PSS_2048_SHA256""#,
            "key_algorithm = var.alg",
            r#"signing_key_algorithm = "x""#,
            "customer_master_key_spec = null",
            r#"key_type = "RSA""#,
            "key_type = var.kind",
            "key_size = 2048",
            r#"key_size = "2048""#,
            r#"curve = "P-256""#,
            r#"ecdsa_curve = "P384""#,
            r#"spec = "RSA_2048""#,
            r#"keys = { a = { key_type = "RSA" } }"#,
            r#"keys = [{ "key_spec" = "RSA_2048" }]"#,
            "keys = (var.x ? { key_size = 2048 } : {})",
            r#"keys = merge({ a = { key_type = "EC" } }, var.more)"#,
        ] {
            let (f, w, unread) = named("main.tf", &format!("module \"m\" {{\n  source = \"x\"\n  {argument}\n}}\n"));
            assert!(f.is_empty() && unread && w.len() == 1, "{argument}: {w:?}");
        }
        for argument in [
            r#"key_type = "HASH""#,
            r#"key_type = "S""#,
            "key_size = 0",
            r#"name = "RSA key""#,
            "size = 2048",
            r#"source_key = "a""#,
            r#"tags = { kind = "RSA" }"#,
            r#"description = "RSA_2048""#,
        ] {
            let (_, w, unread) = named("main.tf", &format!("module \"m\" {{\n  source = \"x\"\n  {argument}\n}}\n"));
            assert!(w.is_empty() && !unread, "{argument}: {w:?}");
        }
        let json = r#"{"module": {"a": {"source": "x", "keys": {"k": {"key_type": "RSA"}}}, "b": {"source": "x", "key_type": "HASH"}}}"#;
        let (_, w, unread) = named("main.tf.json", json);
        assert!(unread && w[0].contains('1'), "{w:?}");
    }

    /// U4b-6: a value that is masked in the evidence stood in the note.
    #[test]
    fn a_masked_value_is_in_no_note() {
        for value in ["correct-horse-battery-staple", "hunter2-hunter2-hunter2"] {
            let (f, w) = tf(&format!("resource \"aws_kms_key\" \"k\" {{\n  key_spec = \"{value}\"\n}}\n"));
            assert_eq!(f[0].notes.iter().any(|n| n.contains(value)), f[0].evidence.contains(value), "{f:?}");
            assert!(f[0].algorithm.is_none() && w.is_empty());
        }
        // Names that no provider has, in fields with a closed set of values.
        let text = r#"
resource "aws_kms_key" "k" {
  key_spec  = "arn:aws:kms:eu-west-1:000000000000:key/x"
  key_usage = "canary-usage"
}
resource "google_kms_crypto_key" "g" {
  purpose         = "canary-purpose"
  rotation_period = "canary-period"
}
resource "azurerm_key_vault_key" "a" {
  key_type = "RSA"
  key_size = 2048
  key_opts = ["canary-op"]
}
resource "aws_kms_key" "n" {
  key_spec = "000000000000"
}
"#;
        let (f, _) = tf(text);
        assert_eq!(f.len(), 4);
        let all = format!("{f:?}");
        assert!(!all.contains("canary") && !all.contains("000000000000") && !all.contains("arn:"), "{all}");
        // What the providers take stays.
        let (f, _) =
            tf("resource \"google_kms_crypto_key\" \"g\" {\n  purpose = \"ENCRYPT_DECRYPT\"\n  rotation_period = \"7776000s\"\n}\n");
        assert_eq!(f[0].evidence, r#"google_kms_crypto_key.g: purpose = "ENCRYPT_DECRYPT", rotation_period = "7776000s""#);
    }

    /// U4b-7: files that set a key spec and that no reader takes count.
    #[test]
    fn files_that_are_not_read_are_counted() {
        for (name, text) in [
            ("terragrunt.hcl", "inputs = {}"),
            ("root.hcl", "inputs = {}"),
            ("terragrunt.stack.hcl", "unit \"a\" {}"),
            ("terragrunt.values.hcl", ""),
            ("a.tfstack.hcl", ""),
            ("a.tfcomponent.hcl", ""),
            ("a.tfdeploy.hcl", ""),
            ("a.tfdeploy.json", "{}"),
            ("common.hcl", "inputs = {\n  key_spec = \"RSA_2048\"\n}\n"),
            ("plan.json", r#"{"format_version": "1.2", "terraform_version": "1.9.0", "values": {"type": "aws_kms_key"}}"#),
        ] {
            let (f, w, unread) = named(name, text);
            assert!(f.is_empty() && unread && w.len() == 1, "{name}: {w:?}");
        }
        for (name, text) in [
            ("policy.hcl", "path \"secret/*\" {\n  capabilities = [\"read\"]\n}\n"),
            ("other.hcl", "a = b.key_spec == 1\n"),
            ("plan.json", r#"{"format_version": "1.2", "terraform_version": "1.9.0", "values": {"type": "aws_s3_bucket"}}"#),
        ] {
            let (f, w, unread) = named(name, text);
            assert!(f.is_empty() && !unread && w.is_empty(), "{name}: {w:?}");
        }
        let (f, w, _) = named("main.tf", "resource \"awscc_kms_replica_key\" \"r\" {\n  primary_key_arn = \"a\"\n}\n");
        assert!(w.is_empty());
        assert!(f.len() == 1 && f[0].algorithm.is_none(), "{f:?}");
    }

    /// U4b-7: state under another name.
    #[test]
    fn state_is_known_by_its_content_too() {
        let text = STATE.replacen("\"version\": 4,", "\"version\": 4, \"serial\": 1, \"lineage\": \"l\",", 1);
        let (f, w, unread) = named("state.json", &text);
        assert!(f.is_empty() && unread && w.len() == 1 && w[0].contains("--include-tfstate"), "{w:?}");
        assert!(!w[0].contains("AEGISQ"));
        let mut s = session();
        s.include_tfstate = true;
        let o = super::super::scan("pulled", None, "pulled", &text, &mut s);
        assert_eq!(o.scanned.unwrap().findings.len(), 6);
        // The rules for other files still see a private key in it.
        let mut stats = crate::ScanStats::default();
        let f = crate::scan_bytes_in("state.json", text.as_bytes(), &mut stats, &mut session());
        assert!(f.iter().any(|f| f.detector == "pem.private-key"), "{f:?}");
        assert_eq!(stats.skipped_unreadable, 1);
        // Another file has some of these fields, not all.
        let (_, w, unread) = named("a.json", r#"{"version": 4, "serial": 1, "resources": []}"#);
        assert!(w.is_empty() && !unread);
    }

    /// U4b-7: an override file without a spec gave a false AES-256 finding.
    #[test]
    fn defaults_are_not_assumed_where_they_do_not_hold() {
        let text = "resource \"aws_kms_key\" \"k\" {\n  enable_key_rotation = true\n}\n";
        for name in ["override.tf", "prod_override.tf", "x_override.tofu"] {
            let (f, _, _) = named(name, text);
            assert_eq!(algorithms(&f), ["-"], "{name}");
            assert!(f[0].notes.iter().any(|n| n.contains("override file")), "{f:?}");
        }
        assert_eq!(algorithms(&named("overrides.tf", text).0), ["AES-256-GCM"]);
        // A spec that is set there still counts.
        let set = "resource \"aws_kms_key\" \"k\" {\n  key_spec = \"RSA_2048\"\n}\n";
        assert_eq!(algorithms(&named("override.tf", set).0), ["RSA-2048"]);
        // AWS's default key does not sign.
        let (f, _) = tf("resource \"aws_kms_key\" \"k\" {\n  key_usage = \"SIGN_VERIFY\"\n}\n");
        assert_eq!(algorithms(&f), ["-"]);
    }

    #[test]
    fn many_blocks_and_modules_are_read_in_linear_time() {
        let started = std::time::Instant::now();
        let blocks = "  dynamic \"version_template\" {\n    content {\n      algorithm = \"A\"\n    }\n  }\n".repeat(20_000);
        let (f, _) = tf(&format!("resource \"google_kms_crypto_key\" \"k\" {{\n{blocks}}}\n"));
        assert_eq!(f.len(), 1);
        let (_, w) = tf(&"module \"m\" {\n  a = [{ b = 1 }, 2, \"RSA\"]\n}\n".repeat(40_000));
        assert!(w.is_empty(), "{w:?}");
        let resources = "{\"mode\": \"data\"},".repeat(100_000);
        let state = format!("{{\"version\": 4, \"serial\": 1, \"lineage\": 1, \"resources\": [{resources}{{}}]}}");
        assert!(named("s.json", &state).2);
        named("a.hcl", &"key_spec ".repeat(220_000));
        named("a.hcl", &format!("key_spec{}", " ".repeat(2_000_000)));
        assert!(started.elapsed() < std::time::Duration::from_secs(40), "{:?}", started.elapsed());
    }
}
