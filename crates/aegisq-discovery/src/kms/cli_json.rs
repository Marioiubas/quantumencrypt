//! KMS keys in cloud CLI JSON exports (workstream 07-05, THREAT_MODEL T33),
//! recognised by shape:
//!
//! | Export | Shape | Fields read ([`ALLOWED`]) |
//! |---|---|---|
//! | `aws kms describe-key`, alone or as a list (list-keys plus describe) | `{"KeyMetadata": {...}}`, or the metadata object itself | `KeySpec`, `CustomerMasterKeySpec`, `KeyUsage`, `Origin`, `KeyState` |
//! | `gcloud kms keys list --format=json` (and `describe`) | objects whose `name` holds `/cryptoKeys/` | `purpose`, and `algorithm`, `protectionLevel` and `state` of `primary` and `versionTemplate` (both when they differ; the template holds for new versions only, [`GcpSource`]) |
//! | `az keyvault key show` (alone or as a list) | `{"key": {"kty": ...}}`, or the JWK itself with a Key Vault `kid` | `kty`, `crv`, `key_size`, `key_ops` (`keyOps`), and `enabled` of the `attributes` beside it |
//!
//! `--query` and `--format` can leave out what tells the shapes apart. Without
//! the key's identifier an object of AWS or Google counts when it has a key
//! spec that the provider has beside a usage, purpose or state that it has, and
//! one of Google also when its `versionTemplate` or `primary` has such a spec.
//! One of Azure counts when an operation that Azure has stands beside a type
//! that only Azure has (`RSA-HSM`) or a `key_size`, which a JSON Web Key does
//! not have. An EC key without its `kid` looks like any JSON Web Key, and is
//! read as an Azure key only in a file named with `--kms-export`, in the member
//! `key`. A list of bare values or a field under another name is not
//! recognised, nor are the YAML and table outputs of these programs.
//!
//! Besides those fields, the key's identifier is read to tell keys apart:
//! the AWS `KeyId`, the Google key ring and key name from `name`, and the
//! Azure key name from `kid`. Each is kept only when it looks like an
//! identifier (letters, digits, `-` and `_`, at most 64 characters); the
//! account, project and vault host around it are dropped.
//!
//! The JSON is deserialised by `serde_json` (recursion capped at 128 levels)
//! into typed structures that name only those fields, so every other field
//! (`Plaintext`, `CiphertextBlob`, a JWK's `d`, `p`, `q`, `dp`, `dq`, `qi`,
//! `k` and `n`, descriptions, tags, labels) is skipped by the parser and
//! never retained. An allow-listed string is copied only when it is at most
//! 512 bytes, and reaches a finding only when it looks like a key-spec name;
//! anything else is reported as `(value dropped)`. At most [`MAX_KEYS`] keys
//! are reported per file.
//!
//! `aws kms list-keys` and `list-aliases` and `az keyvault key list` output,
//! and Google resource names without an algorithm, name keys without their
//! specs: such a file gives a warning that says which command reads them, no
//! findings for those keys, and counts as not read, unless the same file also
//! holds what the key is. So does a Google key
//! whose version template is post-quantum and whose versions are not shown.
//!
//! A file may hold several outputs one after the other (a shell loop over
//! `describe-key` writes them so), and an output may be wrapped in objects of
//! any other shape. `gcloud kms keys versions list` output is read as well.
//!
//! [`scan`] runs on every `.json`, `.jsonl` and `.ndjson` file and is silent
//! on JSON of any other shape; a file that names one of the shapes' fields and does not parse
//! counts as not read. [`scan_export`] reads a file named with
//! `aegisq scan --kms-export` whatever its name or encoding (UTF-8, or UTF-16
//! with a byte-order mark, as PowerShell writes), and warns when it is not
//! an export. A parse error is reported by line and column only, never with
//! the input (serde_json's message can quote it).

use super::Outcome;
use crate::binary::{Scanned, Session};
use aegisq_core::kms_names::{self, KmsProvider};
use aegisq_core::{AssetKind, Confidence, Finding, Location, Usage};
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use std::collections::HashSet;
use std::fmt;

/// The `by_kind` label of a recognised export.
pub const KIND: &str = "kms-cli";
/// Detectors, per provider.
pub const DETECTOR_AWS: &str = "kms-cli.aws";
pub const DETECTOR_GCP: &str = "kms-cli.gcp";
pub const DETECTOR_AZURE: &str = "kms-cli.azure";

/// The fields that can reach a finding's evidence, per detector.
pub const ALLOWED: [(&str, &[&str]); 3] = [
    (DETECTOR_AWS, &["KeySpec", "CustomerMasterKeySpec", "KeyUsage", "Origin", "KeyState"]),
    (DETECTOR_GCP, &["purpose", "algorithm", "protectionLevel", "state"]),
    (DETECTOR_AZURE, &["kty", "crv", "key_size", "key_ops", "enabled"]),
];

/// At most this many keys are reported per file.
pub const MAX_KEYS: usize = 10_000;
/// The longest allow-listed string copied out of the parser; a longer one is
/// skipped without a copy.
const MAX_STRING: usize = 512;
/// The longest `key_ops` list read; a longer one is dropped.
const MAX_LIST: usize = 16;
/// The largest key size kept; no provider has a larger one.
const MAX_SIZE: u64 = 65_536;
/// The longest identifier kept.
const MAX_ID: usize = 64;

// ---------------------------------------------------------------------------
// Typed structures: only allow-listed fields
// ---------------------------------------------------------------------------

/// A JSON scalar from an allow-listed field. Objects, arrays, floats,
/// negative numbers and long strings are skipped without being kept.
#[derive(Debug, Default, Clone, PartialEq)]
enum Scalar {
    /// Missing, or `null`.
    #[default]
    Absent,
    Str(String),
    Int(u64),
    Bool(bool),
    /// A string over [`MAX_STRING`] bytes that could name a key ([`long`]).
    LongName,
    /// Present, but not a value that is kept.
    Dropped,
}

impl Scalar {
    fn present(&self) -> bool {
        *self != Scalar::Absent
    }

    fn str(&self) -> Option<&str> {
        match self {
            Scalar::Str(s) => Some(s),
            _ => None,
        }
    }

    /// The value when it looks like a key-spec name.
    fn name(&self) -> Option<&str> {
        self.str().filter(|s| super::terraform::spec_name(s))
    }

    fn int(&self) -> Option<u32> {
        match self {
            Scalar::Int(n) => u32::try_from(*n).ok(),
            _ => None,
        }
    }

    fn render(&self) -> String {
        match self {
            Scalar::Str(_) => match self.name() {
                Some(n) => format!("\"{n}\""),
                None => "(value dropped)".into(),
            },
            Scalar::Int(_) | Scalar::Bool(_) | Scalar::LongName | Scalar::Absent | Scalar::Dropped => "(value dropped)".into(),
        }
    }

    /// As [`Self::render`], for a field that holds a key size: only there is
    /// a number a value of the right kind.
    fn render_size(&self) -> String {
        match self {
            Scalar::Int(n) if (1..=MAX_SIZE).contains(n) => n.to_string(),
            _ => "(value dropped)".into(),
        }
    }
}

/// A string over [`MAX_STRING`] bytes: not kept, but for whether it could be
/// the name of a Google or Azure key, which decides what the object is.
fn long(s: &str) -> Scalar {
    if s.contains("/cryptoKeys/") || (s.starts_with("https://") && s.contains("/keys/")) {
        Scalar::LongName
    } else {
        Scalar::Dropped
    }
}

/// AWS `KeyMetadata`.
#[derive(Debug, Default, Clone)]
struct AwsKey {
    key_id: Scalar,
    /// `KeyArn`, or the `Arn` of `KeyMetadata`: only for the key's identifier.
    arn: Scalar,
    key_spec: Scalar,
    cmk_spec: Scalar,
    key_usage: Scalar,
    origin: Scalar,
    key_state: Scalar,
    /// The export gives the spec twice, with two values ([`Self::differs`]).
    contradicted: bool,
}

impl AwsKey {
    fn has_spec(&self) -> bool {
        self.key_spec.present() || self.cmk_spec.present()
    }

    fn has_arn(&self) -> bool {
        self.arn.str().is_some_and(|a| a.starts_with("arn:") && a.contains(":kms:"))
    }

    /// Whether this is a key by its values alone: a spec that AWS has beside
    /// another value of its own (V7-5).
    fn has_known_spec(&self) -> bool {
        let spec =
            |s: &Scalar| s.name().is_some_and(|n| kms_names::identify(KmsProvider::Aws, n).is_some() || n.eq_ignore_ascii_case("SM2"));
        let usage = self.key_usage.name().is_some_and(|u| kms_names::usage(KmsProvider::Aws, u).is_some());
        let one_of = |v: &Scalar, known: &[&str]| v.str().is_some_and(|v| known.contains(&v));
        (spec(&self.key_spec) || spec(&self.cmk_spec)) && (usage || one_of(&self.origin, ORIGINS) || one_of(&self.key_state, STATES))
    }

    /// Whether both names of the spec are there with two values.
    fn differs(&self) -> bool {
        let same = match (self.key_spec.str(), self.cmk_spec.str()) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        };
        self.key_spec.present() && self.cmk_spec.present() && !same
    }
}

/// A Google `CryptoKeyVersion` or `CryptoKeyVersionTemplate`.
#[derive(Debug, Default)]
struct GcpVersion {
    algorithm: Scalar,
    protection_level: Scalar,
    state: Scalar,
}

impl GcpVersion {
    fn known(&self) -> bool {
        self.algorithm.name().is_some_and(|n| kms_names::identify(KmsProvider::Gcp, n).is_some())
    }
}

/// An Azure JSON web key: only its type, curve, size and operations, and
/// its `kid` for the key name. The private members (`d`, `p`, `q`, `dp`,
/// `dq`, `qi`, `k`) and the public ones (`n`, `e`, `x`, `y`) are skipped.
#[derive(Debug, Default)]
struct Jwk {
    kid: Scalar,
    kty: Scalar,
    crv: Scalar,
    key_size: Scalar,
    key_ops: Option<Ops>,
    /// Of the `attributes` beside the key.
    enabled: Scalar,
}

impl Jwk {
    /// Whether this is an Azure key by its values alone.
    fn of_vault(&self) -> bool {
        let kty = self.kty.name().filter(|k| kms_names::identify(KmsProvider::Azure, k).is_some()).map(str::to_ascii_uppercase);
        let own = kty.is_some_and(|k| k.ends_with("-HSM") || self.key_size.int().is_some());
        let known = |o: &Scalar| o.str().is_some_and(|o| super::terraform::AZURE_OPS.iter().any(|k| k.eq_ignore_ascii_case(o)));
        own && self.key_ops.as_ref().is_some_and(|o| o.items.iter().any(known))
    }
}

/// A list: its first [`MAX_LIST`] scalars, and how many items it has.
#[derive(Debug, Default)]
struct Ops {
    items: Vec<Scalar>,
    total: usize,
}

/// One JSON object, read for the fields of every shape at once (the shapes
/// use different field names), so the file is parsed once.
#[derive(Debug, Default)]
struct Entry {
    // aws kms describe-key
    key_metadata: Option<Box<Entry>>,
    // A bare KeyMetadata object (`--query KeyMetadata`), or an entry of
    // aws kms list-keys.
    aws: AwsKey,
    /// `KeyArn` is there: list-keys names a key by it and `KeyId`.
    key_arn: bool,
    // aws kms list-aliases
    alias: bool,
    target_key: Scalar,
    // gcloud kms keys list / describe, and keys versions list
    name: Scalar,
    purpose: Scalar,
    version_template: Option<Box<Entry>>,
    primary: Option<Box<Entry>>,
    version: GcpVersion,
    // az keyvault key show / list, or the JWK itself (`--query key`)
    key: Option<Box<Entry>>,
    jwk: Jwk,
    attributes: Option<Box<Entry>>,
    /// The fields met so far, by [`Field`].
    seen: u32,
    /// A field came twice, or `KeyMetadata` is not an object: what was read
    /// may not be what another reader takes.
    odd: bool,
    /// What the file held before this object ([`Read::total`]).
    before: usize,
}

/// The fields of [`Entry`].
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
enum Field {
    KeyMetadata,
    Keys,
    KeyId,
    KeyArn,
    Arn,
    KeySpec,
    CustomerMasterKeySpec,
    KeyUsage,
    Origin,
    KeyState,
    AliasName,
    AliasArn,
    TargetKeyId,
    #[serde(rename = "name")]
    Name,
    #[serde(rename = "purpose")]
    Purpose,
    #[serde(rename = "versionTemplate")]
    VersionTemplate,
    #[serde(rename = "primary")]
    Primary,
    #[serde(rename = "algorithm")]
    Algorithm,
    #[serde(rename = "protectionLevel")]
    ProtectionLevel,
    #[serde(rename = "state")]
    State,
    #[serde(rename = "key")]
    Key,
    #[serde(rename = "attributes")]
    Attributes,
    #[serde(rename = "enabled")]
    Enabled,
    #[serde(rename = "kid")]
    Kid,
    #[serde(rename = "kty")]
    Kty,
    #[serde(rename = "crv")]
    Crv,
    #[serde(rename = "key_size")]
    KeySize,
    #[serde(rename = "key_ops", alias = "keyOps")]
    KeyOps,
    #[serde(other)]
    Other,
}

/// What stands at a place in the JSON. An object is handed to the one that
/// holds it, which knows whether it is a part of its own shape; the items of
/// a list and everything below an object have been recognised by then.
enum Node {
    Scalar(Scalar),
    Map(Box<Entry>),
    List(Ops),
}

/// Reads a JSON value for the [`Read`] of the whole file.
struct Into<'a> {
    read: &'a mut Read,
    /// The value of a field of [`Entry`], so its scalars are kept.
    kept: bool,
    /// The value of `Keys`: an item that only names a key counts as one
    /// listed by `aws kms list-keys`.
    keys: bool,
}

impl<'a> Into<'a> {
    fn new(read: &'a mut Read) -> Self {
        Into { read, kept: false, keys: false }
    }
}

impl<'de> DeserializeSeed<'de> for Into<'_> {
    type Value = Node;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Node, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Into<'_> {
    type Value = Node;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Node, A::Error> {
        // On the heap: objects nest, and this one is large.
        let mut e = Box::new(Entry { before: self.read.total(), ..Entry::default() });
        while let Some(field) = map.next_key::<Field>()? {
            if field == Field::Other {
                let node = map.next_value_seed(Into::new(self.read))?;
                self.read.settle(node, false);
                continue;
            }
            let bit = 1 << field as u32;
            e.odd |= e.seen & bit != 0;
            e.seen |= bit;
            let node = map.next_value_seed(Into { read: self.read, kept: true, keys: field == Field::Keys })?;
            // The fields that hold an object of the shape. One given twice
            // is read twice.
            let slot = match field {
                Field::KeyMetadata => Some(&mut e.key_metadata),
                Field::VersionTemplate => Some(&mut e.version_template),
                Field::Primary => Some(&mut e.primary),
                Field::Key => Some(&mut e.key),
                Field::Attributes => Some(&mut e.attributes),
                _ => None,
            };
            if let Some(slot) = slot {
                let new = if let Node::Map(m) = node { Some(m) } else { None };
                if let Some(old) = std::mem::replace(slot, new) {
                    self.read.settle(Node::Map(old), false);
                }
                continue;
            }
            if field == Field::KeyOps {
                e.jwk.key_ops = match node {
                    Node::List(l) => Some(l),
                    other => {
                        self.read.settle(other, false);
                        None
                    }
                };
                continue;
            }
            // Any other field holds a scalar. An object in its place is
            // something else under the same name, as in `{"Keys": {...}}` or
            // `{"name": {"KeyMetadata": ...}}`: it is searched like the
            // value of an unknown field, never dropped (U4b-2).
            let v = match node {
                Node::Scalar(v) => v,
                other => {
                    self.read.settle(other, false);
                    Scalar::Dropped
                }
            };
            match field {
                Field::KeyId => e.aws.key_id = v,
                Field::KeyArn => {
                    e.key_arn = true;
                    e.aws.arn = v;
                }
                Field::Arn if !e.key_arn => e.aws.arn = v,
                Field::KeySpec => e.aws.key_spec = v,
                Field::CustomerMasterKeySpec => e.aws.cmk_spec = v,
                Field::KeyUsage => e.aws.key_usage = v,
                Field::Origin => e.aws.origin = v,
                Field::KeyState => e.aws.key_state = v,
                Field::AliasName | Field::AliasArn => e.alias |= v.present(),
                Field::TargetKeyId => e.target_key = v,
                Field::Name => e.name = v,
                Field::Purpose => e.purpose = v,
                Field::Algorithm => e.version.algorithm = v,
                Field::ProtectionLevel => e.version.protection_level = v,
                Field::State => e.version.state = v,
                Field::Enabled => e.jwk.enabled = v,
                Field::Kid => e.jwk.kid = v,
                Field::Kty => e.jwk.kty = v,
                Field::Crv => e.jwk.crv = v,
                Field::KeySize => e.jwk.key_size = v,
                _ => {}
            }
        }
        Ok(Node::Map(e))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Node, A::Error> {
        let mut list = Ops::default();
        while let Some(node) = seq.next_element_seed(Into { read: self.read, kept: self.kept && list.total < MAX_LIST, keys: false })? {
            list.total += 1;
            let item = match node {
                Node::Scalar(v) => v,
                other => {
                    self.read.settle(other, self.keys);
                    Scalar::Dropped
                }
            };
            if list.items.len() < MAX_LIST {
                list.items.push(item);
            }
        }
        Ok(Node::List(list))
    }
    fn visit_str<E: de::Error>(self, s: &str) -> Result<Node, E> {
        Ok(Node::Scalar(match self.kept {
            true if s.len() <= MAX_STRING => Scalar::Str(s.to_owned()),
            true => long(s),
            false => Scalar::Dropped,
        }))
    }
    fn visit_u64<E: de::Error>(self, n: u64) -> Result<Node, E> {
        Ok(Node::Scalar(Scalar::Int(n)))
    }
    fn visit_i64<E: de::Error>(self, n: i64) -> Result<Node, E> {
        Ok(Node::Scalar(u64::try_from(n).map(Scalar::Int).unwrap_or(Scalar::Dropped)))
    }
    fn visit_f64<E: de::Error>(self, n: f64) -> Result<Node, E> {
        Ok(Node::Scalar(super::terraform::whole(n).map_or(Scalar::Dropped, Scalar::Int)))
    }
    fn visit_bool<E: de::Error>(self, b: bool) -> Result<Node, E> {
        Ok(Node::Scalar(Scalar::Bool(b)))
    }
    fn visit_unit<E: de::Error>(self) -> Result<Node, E> {
        Ok(Node::Scalar(Scalar::Absent))
    }
}

// ---------------------------------------------------------------------------
// Recognising the shapes
// ---------------------------------------------------------------------------

/// A key read from an export.
enum Key {
    Aws(AwsKey),
    Gcp { name: Scalar, purpose: Scalar, version: GcpVersion, from: GcpSource },
    Azure(Jwk),
}

/// Where the algorithm of a Google key was read.
///
/// Cloud KMS REST reference, `projects.locations.keyRings.cryptoKeys`
/// (<https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys>,
/// read on 2026-12-24): `versionTemplate` is "a template describing settings
/// for new CryptoKeyVersion instances", so versions that exist keep the
/// algorithm they were made with; "keys with purpose ENCRYPT_DECRYPT may have
/// a primary. For other keys, this field will be omitted." The list of keys
/// therefore does not show what an asymmetric key signs or decrypts with.
#[derive(Debug, Clone, Copy, PartialEq)]
enum GcpSource {
    /// A version: `primary`, or an entry of `gcloud kms keys versions list`.
    Version,
    /// `versionTemplate`.
    Template,
    /// An `algorithm` beside the key's name, as a `--format` with a
    /// projection writes it: a version's or the template's.
    Flat,
}

/// What a file holds.
#[derive(Default)]
struct Read {
    keys: Vec<Key>,
    /// Keys beyond [`MAX_KEYS`], not reported.
    more: usize,
    /// Keys named by `aws kms list-keys` (and metadata without a spec),
    /// without specs.
    aws_listed: Vec<Scalar>,
    /// Keys named by `aws kms list-aliases`, without specs.
    aws_aliased: Vec<Scalar>,
    /// Google keys or versions named without an algorithm.
    gcp_listed: Vec<Scalar>,
    /// Keys named by `az keyvault key list`, without types.
    azure_listed: Vec<Scalar>,
    /// The keys whose spec was read, those over [`MAX_KEYS`] too: one that is
    /// also listed is known (V7-7). By [`aws_id`], a Google name and
    /// [`vault_key`].
    described: HashSet<String>,
    /// Objects of a known shape that could not be read as one.
    odd: usize,
    /// Where the JSON stops being JSON, if it does.
    error: Option<(usize, usize)>,
}

impl Read {
    /// How many keys the file names so far, with or without a spec.
    fn total(&self) -> usize {
        let listed = [&self.aws_listed, &self.aws_aliased, &self.gcp_listed, &self.azure_listed];
        self.keys.len() + self.more + listed.iter().map(|l| l.len()).sum::<usize>()
    }

    /// How many of the keys that are only named the file does not describe
    /// elsewhere. `id` gives the forms a name can be described under.
    fn without_spec<'s>(&self, listed: &'s [Scalar], id: impl Fn(&'s str) -> Option<&'s str>) -> usize {
        let described = |s: &&'s Scalar| s.str().and_then(&id).is_some_and(|id| self.described.contains(id));
        listed.iter().filter(|s| !described(s)).count()
    }

    fn recognised(&self) -> bool {
        self.total() + self.odd > 0
    }

    fn push(&mut self, k: Key) {
        let described = match &k {
            Key::Aws(a) if a.has_spec() => a.key_id.str().or(a.arn.str()).and_then(aws_id).map(str::to_string),
            Key::Gcp { name, version, .. } if version.algorithm.present() => {
                // A version answers for its key: that is what the warning
                // on a key without an algorithm asks for.
                let name = name.str();
                self.described.extend(name.and_then(|n| n.split_once("/cryptoKeyVersions/")).map(|(key, _)| key.to_string()));
                name.map(str::to_string)
            }
            Key::Azure(j) => j.kid.str().and_then(vault_key).map(str::to_string),
            _ => None,
        };
        self.described.extend(described);
        if self.keys.len() < MAX_KEYS {
            self.keys.push(k);
        } else {
            self.more += 1;
        }
    }

    /// `KeySpec` and `CustomerMasterKeySpec` are two names of one value. No
    /// AWS output has two values there; a file that does gives both.
    fn push_aws(&mut self, mut a: AwsKey) {
        a.contradicted = a.differs();
        if a.contradicted {
            let older = AwsKey { key_spec: Scalar::Absent, ..a.clone() };
            a.cmk_spec = Scalar::Absent;
            self.push(Key::Aws(a));
            self.push(Key::Aws(older));
        } else {
            self.push(Key::Aws(a));
        }
    }

    /// Take an object that is no part of the one that holds it as an export
    /// of its own. `in_keys`: it is an item of a `Keys` list.
    fn settle(&mut self, node: Node, in_keys: bool) {
        let Node::Map(e) = node else { return };
        let metadata = e.seen & (1 << Field::KeyMetadata as u32) != 0;
        let odd = e.odd || (metadata && e.key_metadata.is_none());
        let total = self.total();
        self.recognise(*e, in_keys);
        self.odd += usize::from(odd && (total < self.total() || metadata));
    }

    /// A child whose fields were taken as a part of its parent's shape: the
    /// rest of it is searched too.
    fn rest(&mut self, mut child: Box<Entry>) {
        self.odd += usize::from(std::mem::take(&mut child.odd));
        self.settle(Node::Map(child), false);
    }

    /// Every shape that `e` has. One object can have more than one, when a
    /// script joined two outputs: none of them hides another.
    fn recognise(&mut self, mut e: Entry, in_keys: bool) {
        // What the attributes of an Azure key say of it; the rest of them,
        // and those of anything else, are searched.
        let mut enabled = Scalar::Absent;
        if let Some(mut attributes) = e.attributes.take() {
            if e.key.as_ref().is_some_and(|k| k.jwk.kty.present()) {
                enabled = std::mem::take(&mut attributes.jwk.enabled);
                self.rest(attributes);
            } else {
                self.settle(Node::Map(attributes), false);
            }
        }
        let nested = self.total() > e.before;
        if let Some(mut meta) = e.key_metadata {
            let aws = std::mem::take(&mut meta.aws);
            meta.key_arn = false;
            self.push_aws(aws);
            self.rest(meta);
        }
        if (e.aws.key_id.present() || e.aws.has_arn()) && e.aws.has_spec() {
            self.push_aws(e.aws);
        } else if e.aws.key_id.present() && (in_keys || e.aws.has_arn()) {
            self.aws_listed.push(e.aws.key_id);
        } else if e.aws.has_known_spec() {
            self.push_aws(e.aws);
        }
        if e.alias && e.target_key.present() {
            self.aws_aliased.push(e.target_key);
        }

        let (version, key) = google_name(&e.name);
        // A projection without the full name: a purpose that Google has
        // beside an algorithm that it has (V7-5), or such an algorithm in one
        // of Google's own members.
        let has = |v: &Option<Box<Entry>>| v.as_ref().is_some_and(|v| v.version.known());
        let purpose = e.purpose.name().is_some_and(|p| kms_names::usage(KmsProvider::Gcp, p).is_some());
        let projected = !key && ((purpose && e.version.known()) || has(&e.primary) || has(&e.version_template));
        let key = key || projected;
        let version_of = |child: Option<Box<Entry>>, read: &mut Read| {
            let mut child = child?;
            if !key || version {
                read.settle(Node::Map(child), false);
                return None;
            }
            child.name = Scalar::Absent;
            let v = std::mem::take(&mut child.version);
            read.rest(child);
            Some(v)
        };
        let primary = version_of(e.primary, self);
        let template = version_of(e.version_template, self);
        if version {
            if e.version.algorithm.present() {
                self.push(Key::Gcp { name: e.name, purpose: e.purpose, version: e.version, from: GcpSource::Version });
            } else if !nested && plain_google_name(&e.name) {
                self.gcp_listed.push(e.name);
            }
        } else if key {
            let primary = primary.filter(|v| v.algorithm.present());
            let differs = match (&primary, &template) {
                (Some(p), Some(t)) => t.algorithm.present() && t.algorithm != p.algorithm,
                _ => false,
            };
            if let Some(v) = primary {
                // New versions, automatic rotation included, are made from
                // the template: when it differs, both are reported.
                let next = template.filter(|_| differs).map(|t| (e.name.clone(), e.purpose.clone(), t));
                self.push(Key::Gcp { name: e.name, purpose: e.purpose, version: v, from: GcpSource::Version });
                if let Some((name, purpose, version)) = next {
                    self.push(Key::Gcp { name, purpose, version, from: GcpSource::Template });
                }
            } else if e.version.algorithm.present() && template.as_ref().is_none_or(|t| !t.algorithm.present()) {
                self.push(Key::Gcp { name: e.name, purpose: e.purpose, version: e.version, from: GcpSource::Flat });
            } else if e.purpose.present() || template.is_some() {
                let version = template.unwrap_or_default();
                self.push(Key::Gcp { name: e.name, purpose: e.purpose, version, from: GcpSource::Template });
            } else if !nested && plain_google_name(&e.name) {
                self.gcp_listed.push(e.name);
            }
        } else if e.version.known() {
            // A version without its name: an algorithm that Google has beside
            // a state or a protection level that it has.
            let one_of = |v: &Scalar, known: &[&str]| v.str().is_some_and(|v| known.contains(&v));
            if one_of(&e.version.state, VERSION_STATES) || one_of(&e.version.protection_level, PROTECTION_LEVELS) {
                self.push(Key::Gcp { name: e.name, purpose: e.purpose, version: e.version, from: GcpSource::Flat });
            }
        }

        if let Some(mut key) = e.key {
            if key.jwk.kty.present() {
                let mut jwk = std::mem::take(&mut key.jwk);
                jwk.enabled = enabled;
                self.push(Key::Azure(jwk));
                self.rest(key);
            } else {
                self.settle(Node::Map(key), false);
            }
        }
        if is_vault_key(&e.jwk.kid) || e.jwk.of_vault() {
            if e.jwk.kty.present() {
                self.push(Key::Azure(e.jwk));
            } else if !nested {
                self.azure_listed.push(e.jwk.kid);
            }
        }
    }
}

/// Whether `name` is that of a Google key version, and of a key or one of
/// its versions.
fn google_name(name: &Scalar) -> (bool, bool) {
    match name {
        Scalar::Str(n) => (n.contains("/cryptoKeyVersions/") && n.contains("/cryptoKeys/"), n.contains("/cryptoKeys/")),
        Scalar::LongName => (false, true),
        _ => (false, false),
    }
}

/// Whether nothing but the resource name of a Google key or version stands
/// there: a text that only mentions one is no list of keys.
fn plain_google_name(name: &Scalar) -> bool {
    match name {
        Scalar::Str(n) => {
            let after = n.split_once("/keyRings/").and_then(|(_, r)| r.split_once("/cryptoKeys/")).map(|(_, k)| k);
            after.is_some_and(|k| !k.is_empty()) && !n.contains(char::is_whitespace)
        }
        _ => *name == Scalar::LongName,
    }
}

/// Whether `kid` is an Azure key identifier. That does not depend on whether
/// the key's name can be shown: Azure allows names of 127 characters.
fn is_vault_key(kid: &Scalar) -> bool {
    match kid {
        Scalar::Str(k) => k
            .strip_prefix("https://")
            .and_then(|r| r.split_once("/keys/"))
            .is_some_and(|(_, k)| !k.is_empty() && !k.contains(char::is_whitespace)),
        _ => *kid == Scalar::LongName,
    }
}

/// The part of an Azure key identifier before the version, which `az keyvault
/// key list` leaves out.
fn vault_key(kid: &str) -> Option<&str> {
    let keys = kid.find("/keys/")? + "/keys/".len();
    Some(kid[keys..].find('/').map_or(kid, |end| &kid[..keys + end]))
}

/// The identifier in an AWS `KeyId`, which can be the ARN of the key.
fn aws_id(id: &str) -> Option<&str> {
    id.rsplit_once(":key/").map_or(Some(id), |(_, id)| Some(id)).filter(|id| !id.is_empty())
}

/// The key name in an Azure key identifier
/// (`https://<vault>.vault.azure.net/keys/<name>[/<version>]`).
fn vault_key_name(kid: &Scalar) -> Option<&str> {
    let kid = kid.str()?;
    let rest = kid.strip_prefix("https://")?;
    let (_, path) = rest.split_once("/keys/")?;
    path.split('/').next().filter(|n| identifier(n))
}

/// The key ring and key of a Google key name
/// (`projects/<p>/locations/<l>/keyRings/<ring>/cryptoKeys/<key>`, and
/// `/cryptoKeyVersions/<version>` after it for one version).
fn gcp_key_name(name: &Scalar) -> Option<String> {
    let name = name.str()?;
    let (head, key) = name.split_once("/cryptoKeys/")?;
    let ring = head.rsplit_once("/keyRings/")?.1;
    let (key, version) = key.split_once("/cryptoKeyVersions/").map_or((key, None), |(k, v)| (k, Some(v)));
    let known = identifier(ring) && identifier(key) && version.is_none_or(identifier);
    known.then(|| version.map_or_else(|| format!("{ring}/{key}"), |v| format!("{ring}/{key}/{v}")))
}

fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ID
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
}

/// Parse `text` as one export or several in a row. What comes before a JSON
/// error is kept.
fn read(text: &str) -> Read {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut read = Read::default();
    // Where each value ends, first: asking the reader of the values whether
    // one more follows builds an error each time, which counts the lines from
    // the start of the text.
    let mut values = serde_json::Deserializer::from_str(text).into_iter::<serde::de::IgnoredAny>();
    loop {
        let start = values.byte_offset();
        let Some(value) = values.next() else { return read };
        let end = if value.is_ok() { values.byte_offset() } else { text.len() };
        let json = &mut serde_json::Deserializer::from_str(&text[start..end]);
        let node = Into::new(&mut read).deserialize(json);
        let node = node.map(|n| read.settle(n, false));
        let error = match (node, value) {
            (Err(e), _) => {
                let before = &text[..start];
                let column = if e.line() == 1 { before.len() - before.rfind('\n').map_or(0, |i| i + 1) } else { 0 };
                Some((before.matches('\n').count() + e.line(), column + e.column()))
            }
            (Ok(_), Err(e)) => Some((e.line(), e.column())),
            (Ok(_), Ok(_)) => None,
        };
        if error.is_some() {
            read.error = error;
            return read;
        }
    }
}

/// Words one of the three shapes must contain (a `/` may be written `\/`);
/// other JSON files are not parsed, unless escapes could spell one of them.
const MARKERS: [&str; 7] =
    ["\"KeyMetadata\"", "\"KeyId\"", "/cryptoKeys", "\"kid\"", "\"KeySpec\"", "\"CustomerMasterKeySpec\"", "\"TargetKeyId\""];
/// Words of which a projection of a Google or an Azure key must contain one.
/// Many other files do, so one that does not parse is no failure.
const HINTS: [&str; 2] = ["\"algorithm\"", "\"kty\""];

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

/// Scan a `.json` file. Nothing is `scanned` when it is not a recognised
/// export, which is no failure: most JSON files are not exports.
pub(crate) fn scan(_file_name: &str, rel_path: &str, text: &str, session: &mut Session) -> Outcome {
    let named = MARKERS.iter().any(|m| text.contains(m));
    if !named && !HINTS.iter().any(|h| text.contains(h)) && !text.contains("\\u") {
        return Outcome::default();
    }
    let mut read = read(text);
    if !named {
        // `{"key": {"kty": ...}}` is also how others write a JSON Web Key,
        // which has rules of its own. Beside a key that is clearly one of a
        // provider it counts too: the file is an export then.
        if read.keys.iter().all(|k| matches!(k, Key::Azure(j) if !j.of_vault() && !is_vault_key(&j.kid))) {
            read.keys.clear();
        }
        if read.total() == 0 && !text.contains(HINTS[0]) && !text.contains("\\u") {
            read.odd = 0;
        }
    }
    match read.error {
        _ if read.recognised() => report(rel_path, read, session),
        Some(at) if named => unreadable(rel_path, at, session),
        _ => Outcome::default(),
    }
}

/// Scan a file named with `--kms-export`, whatever its name. Nothing is
/// `scanned`, with a warning, when it is not a recognised export.
pub fn scan_export(rel_path: &str, bytes: &[u8], session: &mut Session) -> Outcome {
    let (text, nul) = crate::json_text(bytes);
    let read = read(&text);
    match read.error {
        _ if read.recognised() => {
            if nul {
                session.warn(rel_path, crate::NUL_IN_JSON);
            }
            let outcome = report(rel_path, read, session);
            Outcome { unread: outcome.unread || nul, ..outcome }
        }
        Some(at) => unreadable(rel_path, at, session),
        None => {
            session.warn(rel_path, "not a recognised AWS, Google Cloud or Azure KMS CLI export; key specs not read");
            Outcome { scanned: None, unread: true }
        }
    }
}

fn unreadable(rel_path: &str, (line, column): (usize, usize), session: &mut Session) -> Outcome {
    session
        .warn(rel_path, format_args!("not readable as a KMS CLI export (JSON error at line {line}, column {column}); key specs not read"));
    Outcome { scanned: None, unread: true }
}

fn keys(n: usize) -> String {
    if n == 1 {
        "1 key".into()
    } else {
        format!("{n} keys")
    }
}

/// The Google keys whose version template is post-quantum and whose versions
/// the file does not show: they may still be classical, so what the key does
/// today is not known.
fn versions_unknown(read: &Read) -> usize {
    let shown: HashSet<&str> = read
        .keys
        .iter()
        .filter_map(|k| match k {
            Key::Gcp { name, from: GcpSource::Version, .. } => name.str()?.split_once("/cryptoKeyVersions/").map(|(key, _)| key),
            _ => None,
        })
        .collect();
    let unknown = |k: &&Key| {
        let Key::Gcp { name, version, from: GcpSource::Template | GcpSource::Flat, .. } = k else { return false };
        let algorithm = version.algorithm.name().and_then(|n| kms_names::identify(KmsProvider::Gcp, n));
        algorithm.is_some_and(|a| super::post_quantum(a.family)) && !name.str().is_some_and(|n| shown.contains(n))
    };
    read.keys.iter().filter(unknown).count()
}

fn report(rel_path: &str, read: Read, session: &mut Session) -> Outcome {
    let templates = versions_unknown(&read);
    let aws_listed = read.without_spec(&read.aws_listed, aws_id);
    let aws_aliased = read.without_spec(&read.aws_aliased, aws_id);
    let gcp_listed = read.without_spec(&read.gcp_listed, Some);
    let azure_listed = read.without_spec(&read.azure_listed, vault_key);
    let named = aws_listed + aws_aliased + gcp_listed + azure_listed;
    let unread = read.error.is_some() || read.odd + named + read.more + templates > 0;
    if let Some((line, column)) = read.error {
        session.warn(rel_path, format_args!("JSON error at line {line}, column {column}: the keys after it were not read"));
    }
    if read.odd > 0 {
        session.warn(
            rel_path,
            format_args!("{} with a field that is repeated or not of the expected kind: read in part only", keys(read.odd)),
        );
    }
    if aws_listed > 0 {
        session.warn(
            rel_path,
            format_args!(
                "aws kms list-keys output names {} but not their key specs; run aws kms describe-key for each key to read them",
                keys(aws_listed)
            ),
        );
    }
    if aws_aliased > 0 {
        session.warn(
            rel_path,
            format_args!(
                "aws kms list-aliases output names {} but not their key specs; run aws kms describe-key for each key to read them",
                keys(aws_aliased)
            ),
        );
    }
    if gcp_listed > 0 {
        session.warn(
            rel_path,
            format_args!(
                "gcloud kms output names {} or key versions without their algorithms; \
                 run gcloud kms keys versions list --format=json for each key to read them",
                keys(gcp_listed)
            ),
        );
    }
    if templates > 0 {
        session.warn(
            rel_path,
            format_args!(
                "the version template of {} is post-quantum, which says nothing about the versions that exist; \
                 run gcloud kms keys versions list --format=json for each key to read them",
                keys(templates)
            ),
        );
    }
    if azure_listed > 0 {
        session.warn(
            rel_path,
            format_args!(
                "az keyvault key list output names {} but not their types; run az keyvault key show for each key to read them",
                keys(azure_listed)
            ),
        );
    }
    if read.more > 0 {
        session.warn(rel_path, format_args!("more than {MAX_KEYS} keys; the rest are not reported"));
    }
    let findings: Vec<Finding> = read.keys.iter().enumerate().map(|(i, k)| finding(rel_path, i + 1, k)).collect();
    // One that is reported without an algorithm is not analysed either.
    let unknown = findings.iter().filter(|f| f.algorithm.is_none()).count();
    if unknown > 0 {
        session.warn(
            rel_path,
            format_args!("the key spec of {} is missing, unclear or not one that AegisQ knows, so it is not classified", keys(unknown)),
        );
    }
    let unread = unread || unknown > 0;
    Outcome { scanned: Some(Scanned { kind: KIND, findings }), unread }
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

/// A key's detector, identifier, allow-listed fields as read, algorithm,
/// usage and notes.
struct Classified {
    detector: &'static str,
    id: Option<String>,
    fields: Vec<(&'static str, String)>,
    algorithm: Option<aegisq_core::Algorithm>,
    usage: Usage,
    /// Whether the export lacks a size or curve the algorithm needs, or does
    /// not say for certain that the algorithm is the key's.
    partial: bool,
    /// The key spec, when it stands for no algorithm AegisQ knows.
    unknown: Option<String>,
    notes: Vec<String>,
}

fn field(fields: &mut Vec<(&'static str, String)>, name: &'static str, v: &Scalar) {
    if v.present() {
        fields.push((name, v.render()));
    }
}

/// [`field`] for one that takes a few names only: any other text (an ARN, a
/// token) is no value of it and is dropped, since nothing would tell that it
/// is a secret (U4b-6).
fn enumerated(fields: &mut Vec<(&'static str, String)>, name: &'static str, v: &Scalar, known: impl Fn(&str) -> bool) {
    let known = v.name().is_some_and(known);
    field(fields, name, if known || !v.present() { v } else { &Scalar::Dropped });
}

/// AWS KMS API Reference, KeyMetadata: `Origin` and `KeyState`.
const ORIGINS: &[&str] = &["AWS_KMS", "EXTERNAL", "AWS_CLOUDHSM", "EXTERNAL_KEY_STORE"];
const STATES: &[&str] =
    &["Creating", "Enabled", "Disabled", "PendingDeletion", "PendingImport", "PendingReplicaDeletion", "Unavailable", "Updating"];
/// Cloud KMS REST reference, CryptoKeyVersionState.
const VERSION_STATES: &[&str] = &[
    "CRYPTO_KEY_VERSION_STATE_UNSPECIFIED",
    "PENDING_GENERATION",
    "ENABLED",
    "DISABLED",
    "DESTROYED",
    "DESTROY_SCHEDULED",
    "PENDING_IMPORT",
    "IMPORT_FAILED",
    "GENERATION_FAILED",
    "PENDING_EXTERNAL_DESTRUCTION",
    "EXTERNAL_DESTRUCTION_FAILED",
];
/// Cloud KMS REST reference, ProtectionLevel.
const PROTECTION_LEVELS: &[&str] = &["PROTECTION_LEVEL_UNSPECIFIED", "SOFTWARE", "HSM", "EXTERNAL", "EXTERNAL_VPC", "HSM_SINGLE_TENANT"];

const NOTE_CONTRADICTED: &str = "KeySpec and CustomerMasterKeySpec differ in the export; each is reported";
/// See [`GcpSource`].
const NOTE_TEMPLATE: &str = "this is the algorithm of the key's version template, which only new versions get: \
     versions that exist can have another one (gcloud kms keys versions list shows them)";
const NOTE_FLAT: &str = "the export does not say whether this is the algorithm of a version or of the version template, \
     which only new versions get (gcloud kms keys versions list shows the versions)";

/// The key spec from `v`, with a note when it is missing or dropped.
fn spec<'a>(name: &str, v: &'a Scalar, notes: &mut Vec<String>) -> Option<&'a str> {
    match (v, v.name()) {
        (_, Some(n)) => Some(n),
        (Scalar::Absent, _) => {
            notes.push(format!("{name} is not in the export, so the key is not classified"));
            None
        }
        _ => {
            notes.push(format!("{name} is not a key-spec name; its value was dropped"));
            None
        }
    }
}

fn classify(k: &Key) -> Classified {
    let mut notes = Vec::new();
    let mut fields = Vec::new();
    let mut partial = false;
    let (detector, id, spec_name, algorithm, usage) = match k {
        Key::Aws(a) => {
            let id = match a.key_id.str() {
                None if !a.key_id.present() && a.has_arn() => a.arn.str().and_then(|a| a.rsplit_once(":key/")).map(|(_, id)| id),
                id => id,
            };
            // Twelve digits are an account number, never a key's identifier.
            let account = |s: &str| s.len() == 12 && s.bytes().all(|b| b.is_ascii_digit());
            let id = id.filter(|s| identifier(s) && !account(s)).map(str::to_string);
            let spec_field = if a.key_spec.present() || !a.cmk_spec.present() {
                ("KeySpec", &a.key_spec)
            } else {
                ("CustomerMasterKeySpec", &a.cmk_spec)
            };
            field(&mut fields, spec_field.0, spec_field.1);
            enumerated(&mut fields, "KeyUsage", &a.key_usage, |u| kms_names::usage(KmsProvider::Aws, u).is_some());
            enumerated(&mut fields, "Origin", &a.origin, |o| ORIGINS.contains(&o));
            enumerated(&mut fields, "KeyState", &a.key_state, |s| STATES.contains(&s));
            let usage = a.key_usage.name().and_then(|u| kms_names::usage(KmsProvider::Aws, u)).unwrap_or(Usage::Unknown);
            let spec = spec(spec_field.0, spec_field.1, &mut notes);
            let alg = spec.and_then(|s| kms_names::identify(KmsProvider::Aws, s)).map(|a| kms_names::for_usage(a, usage));
            notes.extend(spec.and_then(|s| kms_names::note(KmsProvider::Aws, s)).map(str::to_string));
            if let Some(state) = STATES.iter().find(|s| a.key_state.str() == Some(s) && **s != "Enabled") {
                notes.push(format!("key state is {state} when the export was taken"));
            }
            if a.contradicted {
                partial = true;
                notes.push(NOTE_CONTRADICTED.into());
            }
            (DETECTOR_AWS, id, spec, alg, usage)
        }
        Key::Gcp { name, purpose, version, from } => {
            enumerated(&mut fields, "purpose", purpose, |p| kms_names::usage(KmsProvider::Gcp, p).is_some());
            field(&mut fields, "algorithm", &version.algorithm);
            enumerated(&mut fields, "protectionLevel", &version.protection_level, |l| PROTECTION_LEVELS.contains(&l));
            // Said only when the version cannot be used as usual.
            if version.state.present() && version.state.str() != Some("ENABLED") {
                enumerated(&mut fields, "state", &version.state, |s| VERSION_STATES.contains(&s));
                notes.push(match VERSION_STATES.iter().find(|s| version.state.str() == Some(s)) {
                    Some(state) => format!("the state of the key version is {state} when the export was taken"),
                    None => "the state of the key version is not one that AegisQ knows".to_string(),
                });
            }
            let usage = purpose.name().and_then(|p| kms_names::usage(KmsProvider::Gcp, p)).unwrap_or(Usage::Unknown);
            let spec = spec("algorithm", &version.algorithm, &mut notes);
            let alg = spec.and_then(|s| kms_names::identify(KmsProvider::Gcp, s));
            // Every version of a key for ENCRYPT_DECRYPT has the same kind of
            // algorithm; any other key can have versions of several.
            if spec.is_some_and(|s| s != "GOOGLE_SYMMETRIC_ENCRYPTION") && *from != GcpSource::Version {
                partial = true;
                notes.push(if *from == GcpSource::Template { NOTE_TEMPLATE } else { NOTE_FLAT }.into());
            }
            (DETECTOR_GCP, gcp_key_name(name), spec, alg, usage)
        }
        Key::Azure(j) => {
            field(&mut fields, "kty", &j.kty);
            field(&mut fields, "crv", &j.crv);
            if j.key_size.present() {
                fields.push(("key_size", j.key_size.render_size()));
            }
            let known =
                |o: &Scalar| super::terraform::AZURE_OPS.iter().copied().find(|k| o.str().is_some_and(|o| o.eq_ignore_ascii_case(k)));
            let read = |l: &Ops| (l.total <= MAX_LIST).then(|| l.items.iter().map(known).collect::<Option<Vec<&str>>>()).flatten();
            let ops = j.key_ops.as_ref().and_then(read);
            match &ops {
                Some(ops) => {
                    let list = ops.iter().map(|o| format!("\"{o}\"")).collect::<Vec<_>>().join(", ");
                    fields.push(("key_ops", format!("[{list}]")));
                }
                None if j.key_ops.is_some() => fields.push(("key_ops", "(value dropped)".into())),
                None => {}
            }
            if j.enabled == Scalar::Bool(false) {
                fields.push(("enabled", "false".into()));
                notes.push("the key is disabled (attributes.enabled is false) when the export was taken".into());
            }
            let usage = ops.and_then(kms_names::azure_usage).unwrap_or(Usage::Unknown);
            let spec = spec("kty", &j.kty, &mut notes);
            let size = j.key_size.int();
            let curve = j.crv.name();
            let alg = spec.and_then(|kty| match kms_names::azure_key(kty, size, curve) {
                None => super::family_alone(kms_names::azure_key(kty, None, None), "key_size or crv", &mut partial, &mut notes),
                known => known,
            });
            let alg = alg.map(|a| kms_names::for_usage(a, usage));
            if let (Some(kty), Some(_)) = (spec, &alg) {
                let upper = kty.to_ascii_uppercase();
                if size.is_none() && (upper.starts_with("RSA") || upper.starts_with("OCT")) {
                    partial = true;
                    notes.push(
                        "the key size is not in the export (az keyvault key show prints an RSA key's public modulus, \
                         which AegisQ does not read)"
                            .into(),
                    );
                }
                if curve.is_none() && upper.starts_with("EC") {
                    partial = true;
                    notes.push("the curve (crv) is not in the export".into());
                }
            }
            (DETECTOR_AZURE, vault_key_name(&j.kid).map(str::to_string), spec, alg, usage)
        }
    };
    let unknown = spec_name.filter(|_| algorithm.is_none()).map(str::to_string);
    Classified { detector, id, fields, algorithm, usage, partial, unknown, notes }
}

fn finding(rel_path: &str, index: usize, k: &Key) -> Finding {
    let c = classify(k);
    let mut evidence = match &c.id {
        Some(id) => format!("key {id}"),
        None => format!("key #{index}"),
    };
    if !c.fields.is_empty() {
        let rendered: Vec<String> = c.fields.iter().map(|(k, v)| format!("{k} = {v}")).collect();
        evidence.push_str(": ");
        evidence.push_str(&rendered.join(", "));
    }
    let confidence = match (&c.algorithm, c.partial) {
        (Some(_), false) => Confidence::High,
        (Some(_), true) => Confidence::Medium,
        (None, _) => Confidence::Low,
    };
    let location = Location { path: rel_path.to_string(), line: None };
    let mut f =
        Finding::new(AssetKind::Algorithm, c.algorithm, c.usage, location, c.detector).with_evidence(&evidence).with_confidence(confidence);
    for n in c.notes {
        f = f.with_note(n);
    }
    if let Some(spec) = c.unknown {
        let note = super::not_in_table(&spec, &f.evidence);
        f = f.with_note(note);
    }
    f.with_note("read from a KMS CLI export: only allow-listed fields are read, and the export shows the key as it was when it was taken")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::Limits;

    fn session() -> Session {
        Session::new(time::OffsetDateTime::UNIX_EPOCH, false, Limits::default())
    }

    fn auto(text: &str) -> (Option<Vec<Finding>>, Vec<String>) {
        let mut s = session();
        let found = scan("k.json", "k.json", text, &mut s).scanned.map(|f| f.findings);
        (found, s.warnings)
    }

    fn forced(bytes: &[u8]) -> (Option<Vec<Finding>>, Vec<String>) {
        let mut s = session();
        let found = scan_export("k.out", bytes, &mut s).scanned.map(|f| f.findings);
        (found, s.warnings)
    }

    /// (detector, algorithm, usage, evidence) of each finding.
    fn rows(f: &[Finding]) -> Vec<(String, String, &'static str, String)> {
        f.iter()
            .map(|f| {
                (f.detector.clone(), f.algorithm.as_ref().map(|a| a.name.clone()).unwrap_or_default(), f.usage.label(), f.evidence.clone())
            })
            .collect()
    }

    fn row(d: &str, a: &str, u: &'static str, e: &str) -> (String, String, &'static str, String) {
        (d.to_string(), a.to_string(), u, e.to_string())
    }

    /// U4b-1: whether another value follows was asked in a way that read the
    /// text from its start each time. Positions of errors stay those of the
    /// whole text.
    #[test]
    fn many_values_in_a_row_are_read_in_linear_time() {
        let started = std::time::Instant::now();
        let text = format!("{}{{\"KeyMetadata\": {{\"KeyId\": \"k\", \"KeySpec\": \"RSA_2048\"}}}}", "{}\n".repeat(700_000));
        let r = read(&text);
        assert!(r.recognised() && r.error.is_none());
        assert!(started.elapsed() < std::time::Duration::from_secs(20), "{:?}", started.elapsed());
        for (text, at) in [("{}\n{} {\"a\" 1}", (2, 9)), ("{} {\"a\" 1}", (1, 9)), ("{}\n\n {\n\"a\" 1}", (4, 5)), ("{", (1, 1))] {
            assert_eq!(read(text).error, Some(at), "{text:?}");
        }
        assert_eq!(read(" {} \n[] ").error, None);
    }

    #[test]
    fn aws_describe_key_alone_bare_and_as_a_list() {
        let one = r#"{"KeyMetadata": {"KeyId": "k-1", "KeySpec": "ECC_NIST_P384", "KeyUsage": "SIGN_VERIFY", "Origin": "AWS_CLOUDHSM",
            "KeyState": "Enabled", "Description": "AEGISQ-FAKE", "Arn": "arn:aws:kms:eu-west-1:000000000000:key/k-1"}}"#;
        let (f, w) = auto(one);
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(
            rows(&f.unwrap()),
            [row(
                DETECTOR_AWS,
                "ECDSA-P384",
                "authentication",
                r#"key k-1: KeySpec = "ECC_NIST_P384", KeyUsage = "SIGN_VERIFY", Origin = "AWS_CLOUDHSM", KeyState = "Enabled""#
            )]
        );
        // --query KeyMetadata, and the deprecated spec field alone.
        let (f, _) = auto(r#"{"KeyId": "k-2", "CustomerMasterKeySpec": "RSA_2048", "KeyUsage": "ENCRYPT_DECRYPT"}"#);
        assert_eq!(
            rows(&f.unwrap()),
            [row(
                DETECTOR_AWS,
                "RSA-2048",
                "data-encryption",
                r#"key k-2: CustomerMasterKeySpec = "RSA_2048", KeyUsage = "ENCRYPT_DECRYPT""#
            )]
        );
        let list = r#"[{"KeyMetadata": {"KeyId": "a", "KeySpec": "ML_KEM_768", "KeyUsage": "ENCAPSULATE_DECAPSULATE"}},
            {"KeyMetadata": {"KeySpec": "ECC_NIST_P256", "KeyUsage": "KEY_AGREEMENT"}}, 7, "x", null]"#;
        let (f, _) = auto(list);
        assert_eq!(
            rows(&f.unwrap()),
            [
                row(
                    DETECTOR_AWS,
                    "ML-KEM-768",
                    "key-establishment",
                    r#"key a: KeySpec = "ML_KEM_768", KeyUsage = "ENCAPSULATE_DECAPSULATE""#
                ),
                row(DETECTOR_AWS, "ECDH-P256", "key-establishment", r#"key #2: KeySpec = "ECC_NIST_P256", KeyUsage = "KEY_AGREEMENT""#),
            ]
        );
    }

    #[test]
    fn gcp_keys_list_reads_primary_then_the_template() {
        let text = r#"[
          {"name": "projects/p/locations/l/keyRings/ring/cryptoKeys/dek", "purpose": "ENCRYPT_DECRYPT",
           "primary": {"algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION", "protectionLevel": "HSM", "name": "AEGISQ-FAKE"},
           "versionTemplate": {"algorithm": "AES_256_GCM", "protectionLevel": "SOFTWARE"}, "labels": {"a": "AEGISQ-FAKE"}},
          {"name": "projects/p/locations/l/keyRings/ring/cryptoKeys/sig", "purpose": "ASYMMETRIC_SIGN",
           "versionTemplate": {"algorithm": "RSA_SIGN_PSS_3072_SHA256", "protectionLevel": "EXTERNAL"}},
          {"name": "projects/p/locations/l/keyRings/ring/cryptoKeys/kem", "purpose": "KEY_ENCAPSULATION",
           "versionTemplate": {"algorithm": "ML_KEM_1024"}}
        ]"#;
        let (f, w) = auto(text);
        // The versions of `kem` may still be of a classical algorithm.
        assert!(w.len() == 1 && w[0].contains("the version template of 1 key is post-quantum"), "{w:?}");
        let f = f.unwrap();
        assert_eq!(
            rows(&f),
            [
                row(
                    DETECTOR_GCP,
                    "AES-256-GCM",
                    "data-encryption",
                    r#"key ring/dek: purpose = "ENCRYPT_DECRYPT", algorithm = "GOOGLE_SYMMETRIC_ENCRYPTION", protectionLevel = "HSM""#
                ),
                row(
                    DETECTOR_GCP,
                    "AES-256-GCM",
                    "data-encryption",
                    r#"key ring/dek: purpose = "ENCRYPT_DECRYPT", algorithm = "AES_256_GCM", protectionLevel = "SOFTWARE""#
                ),
                row(
                    DETECTOR_GCP,
                    "RSA-3072",
                    "authentication",
                    r#"key ring/sig: purpose = "ASYMMETRIC_SIGN", algorithm = "RSA_SIGN_PSS_3072_SHA256", protectionLevel = "EXTERNAL""#
                ),
                row(
                    DETECTOR_GCP,
                    "ML-KEM-1024",
                    "key-establishment",
                    r#"key ring/kem: purpose = "KEY_ENCAPSULATION", algorithm = "ML_KEM_1024""#
                ),
            ]
        );
        assert_eq!(f[0].confidence, Confidence::High);
        for f in &f[1..] {
            assert!(f.confidence == Confidence::Medium && f.notes.iter().any(|n| n.contains("only new versions get")), "{f:?}");
        }
        assert!(!format!("{f:?}").contains("AEGISQ"));
    }

    #[test]
    fn azure_show_jwk_and_list() {
        let show = r#"{"key": {"kty": "EC-HSM", "crv": "P-384", "keyOps": ["sign", "verify"], "d": "AEGISQ-FAKE-D",
            "x": "AEGISQ-FAKE-X", "kid": "https://v.vault.azure.net/keys/signer/0123"}, "tags": {"t": "AEGISQ-FAKE"}}"#;
        let (f, w) = auto(show);
        assert!(w.is_empty(), "{w:?}");
        let f = f.unwrap();
        assert_eq!(
            rows(&f),
            [row(
                DETECTOR_AZURE,
                "ECDSA-P384",
                "authentication",
                r#"key signer: kty = "EC-HSM", crv = "P-384", key_ops = ["sign", "verify"]"#
            )]
        );
        assert_eq!(f[0].confidence, Confidence::High);
        // `--query key`: the JWK itself, with a Key Vault kid and key_ops spelled as in RFC 7517.
        let jwk = r#"{"kid": "https://v.vault.azure.net/keys/kek", "kty": "RSA", "key_size": 3072, "key_ops": ["wrapKey"], "n": "AEGISQ"}"#;
        let (f, _) = auto(jwk);
        assert_eq!(
            rows(&f.unwrap()),
            [row(DETECTOR_AZURE, "RSA-3072", "key-establishment", r#"key kek: kty = "RSA", key_size = 3072, key_ops = ["wrapKey"]"#)]
        );
        // A JWK without a Key Vault kid is not an export.
        assert!(auto(r#"{"kid": "my-key", "kty": "RSA", "d": "AEGISQ"}"#).0.is_none());
        assert!(auto(r#"{"kid": "https://example.com/other/k", "kty": "RSA"}"#).0.is_none());
        let (f, w) = auto(r#"[{"kid": "https://v.vault.azure.net/keys/a", "name": "a"}, {"kid": "https://v.vault.azure.net/keys/b"}]"#);
        assert!(f.unwrap().is_empty());
        assert_eq!(
            w,
            ["k.json: az keyvault key list output names 2 keys but not their types; run az keyvault key show for each key to read them"]
        );
    }

    #[test]
    fn aws_list_keys_names_keys_only() {
        let (f, w) = auto(r#"{"Keys": [{"KeyId": "a", "KeyArn": "arn:aws:kms:x"}], "Truncated": false}"#);
        assert!(f.unwrap().is_empty());
        assert_eq!(
            w,
            ["k.json: aws kms list-keys output names 1 key but not their key specs; run aws kms describe-key for each key to read them"]
        );
        // A "Keys" list of something else is not list-keys output.
        assert!(auto(r#"{"Keys": ["a", {"Id": "b"}], "KeyId": "x"}"#).0.is_none());
    }

    #[test]
    fn unknown_missing_and_dropped_specs_are_unclassified_with_a_note() {
        let text = r#"[
            {"KeyMetadata": {"KeyId": "sm2", "KeySpec": "SM2", "KeyUsage": "SIGN_VERIFY"}},
            {"KeyMetadata": {"KeyId": "none", "KeyUsage": "SIGN_VERIFY"}},
            {"KeyMetadata": {"KeyId": "AEGISQ FAKE id", "KeySpec": "AEGISQ FAKE SECRET in a spec", "KeyUsage": {"x": "AEGISQ"},
             "Origin": ["AEGISQ"], "KeyState": 1.5}},
            {"KeyMetadata": {"KeyId": "pending", "KeySpec": "RSA_4096", "KeyUsage": "ENCRYPT_DECRYPT", "KeyState": "PendingDeletion"}}
        ]"#;
        let (f, w) = auto(text);
        // U45X-4: a key without an algorithm is not analysed.
        assert!(w.len() == 1 && w[0].contains("the key spec of 3 keys is missing, unclear or not one"), "{w:?}");
        let f = f.unwrap();
        assert!(f[0].algorithm.is_none() && f[0].confidence == Confidence::Low);
        assert!(f[0].notes.iter().any(|n| n.contains("SM2 is not in AegisQ's KMS name table")), "{:?}", f[0].notes);
        assert!(f[1].notes.iter().any(|n| n.contains("KeySpec is not in the export")), "{:?}", f[1].notes);
        assert_eq!(
            f[2].evidence,
            "key #3: KeySpec = (value dropped), KeyUsage = (value dropped), Origin = (value dropped), KeyState = (value dropped)"
        );
        assert_eq!(f[2].usage, Usage::Unknown);
        assert!(f[3].notes.iter().any(|n| n.contains("key state is PendingDeletion")), "{:?}", f[3].notes);
        assert!(!format!("{f:?}").contains("AEGISQ"));
    }

    /// T33: key material and every field outside the allow-list never reach a finding.
    #[test]
    fn fields_outside_the_allow_list_never_reach_a_finding() {
        let text = r#"{"KeyMetadata": {"KeyId": "k", "KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY",
            "Plaintext": "AEGISQ-FAKE-PLAINTEXT", "CiphertextBlob": "AEGISQ-FAKE-BLOB", "Description": "AEGISQ-FAKE"},
            "Plaintext": "AEGISQ-FAKE-PLAINTEXT", "CiphertextBlob": "AEGISQ-FAKE-BLOB",
            "key": {"kty": "oct", "k": "AEGISQ-FAKE-K", "d": "AEGISQ-FAKE-D", "p": "AEGISQ-FAKE-P", "q": "AEGISQ-FAKE-Q"}}"#;
        let (f, _) = auto(text);
        let f = f.unwrap();
        assert_eq!(f.len(), 2, "KeyMetadata does not hide the key beside it: {f:?}");
        let all = format!("{f:?}");
        for leak in ["AEGISQ", "Plaintext", "CiphertextBlob", "Description"] {
            assert!(!all.contains(leak), "{leak} in {all}");
        }
    }

    #[test]
    fn json_of_other_shapes_is_not_an_export() {
        for text in [
            "{}",
            "[]",
            "\"KeyMetadata\"",
            r#"{"name": "x", "description": "{\"KeyMetadata\": {\"KeyId\": \"k\", \"KeySpec\": \"RSA_2048\"}}"}"#,
            r#"{"KeyId": "only an id"}"#,
            r#"{"name": "docs mention /cryptoKeys/ here"}"#,
            r#"{"dependencies": {"KeyId": "1"}}"#,
        ] {
            let (f, w) = auto(text);
            assert!(f.is_none(), "{text}: {f:?}");
            assert!(w.is_empty(), "{text}: {w:?}");
        }
        // Not parsed at all without one of the shapes' field names.
        assert!(auto(r#"{"KeySpec": "RSA_2048"}"#).0.is_none());
    }

    #[test]
    fn malformed_json_with_an_exports_fields_is_a_warning() {
        for text in ["{\"KeyMetadata\": {\"KeySpec\": \"AEGISQ-FAKE", "[{\"KeyId\": 1,]", "{\"kid\" AEGISQ}", "not json AEGISQ \"KeyId\""] {
            for (name, (f, w)) in [("k.json", auto(text)), ("k.out", forced(text.as_bytes()))] {
                assert!(f.is_none(), "{text}");
                assert_eq!(w.len(), 1, "{text}");
                let want = format!("{name}: not readable as a KMS CLI export (JSON error at line 1, column ");
                assert!(w[0].starts_with(&want), "{w:?}");
                assert!(!w[0].contains("AEGISQ"), "{w:?}");
            }
        }
        // Without one of the fields it is no concern of this module.
        assert!(auto("{\"a\": ").1.is_empty());
        let (f, w) = forced(b"{\"a\": 1}");
        assert!(f.is_none());
        assert_eq!(w, ["k.out: not a recognised AWS, Google Cloud or Azure KMS CLI export; key specs not read"]);
    }

    #[test]
    fn named_exports_are_read_in_utf8_or_utf16_with_a_byte_order_mark() {
        let text = r#"{"KeyMetadata": {"KeyId": "k", "KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY"}}"#;
        let mut le = vec![0xff, 0xfe];
        le.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        let mut be = vec![0xfe, 0xff];
        be.extend(text.encode_utf16().flat_map(u16::to_be_bytes));
        let mut bom = vec![0xef, 0xbb, 0xbf];
        bom.extend_from_slice(text.as_bytes());
        for bytes in [text.as_bytes().to_vec(), le, be, bom.clone()] {
            let (f, w) = forced(&bytes);
            assert!(w.is_empty(), "{w:?}");
            assert_eq!(f.unwrap()[0].algorithm.as_ref().unwrap().name, "RSA-2048");
        }
        // A UTF-8 byte-order mark is also accepted when auto-detected.
        assert!(auto(&String::from_utf8(bom).unwrap()).0.is_some());
    }

    #[test]
    fn deep_nesting_and_many_keys_are_bounded() {
        // Runs on a test thread's 2 MiB stack; serde_json stops at 128 levels.
        for open in ["[", "{\"KeyId\": "] {
            let text = format!("{{\"KeyMetadata\": {}", open.repeat(100_000));
            assert!(forced(text.as_bytes()).0.is_none());
        }
        let one = r#"{"KeyMetadata": {"KeySpec": "HMAC_256", "KeyUsage": "GENERATE_VERIFY_MAC"}}"#;
        let text = format!("[{}]", vec![one; MAX_KEYS + 3].join(","));
        let (f, w) = auto(&text);
        assert_eq!(f.unwrap().len(), MAX_KEYS);
        assert_eq!(w, [format!("k.json: more than {MAX_KEYS} keys; the rest are not reported")]);
        // Long values are skipped without being copied, lists are capped.
        let long = format!(r#"{{"KeyId": "k", "KeySpec": "{}", "KeyUsage": "SIGN_VERIFY"}}"#, "A".repeat(MAX_STRING + 1));
        assert_eq!(auto(&long).0.unwrap()[0].evidence, r#"key k: KeySpec = (value dropped), KeyUsage = "SIGN_VERIFY""#);
        let ops = vec!["\"sign\""; MAX_LIST + 1].join(",");
        let jwk = format!(r#"{{"kid": "https://v.vault.azure.net/keys/k", "kty": "EC", "crv": "P-256", "key_ops": [{ops}]}}"#);
        let f = auto(&jwk).0.unwrap();
        assert_eq!(f[0].evidence, r#"key k: kty = "EC", crv = "P-256", key_ops = (value dropped)"#);
        assert_eq!(f[0].usage, Usage::Unknown);
    }

    #[test]
    fn identifiers() {
        assert_eq!(vault_key_name(&Scalar::Str("https://v.vault.azure.net/keys/k-1/abc".into())), Some("k-1"));
        assert_eq!(vault_key_name(&Scalar::Str("https://h.managedhsm.azure.net/keys/k".into())), Some("k"));
        assert_eq!(vault_key_name(&Scalar::Str("https://v.vault.azure.net/keys/a b".into())), None);
        assert_eq!(vault_key_name(&Scalar::Str("/keys/k".into())), None);
        assert_eq!(gcp_key_name(&Scalar::Str("projects/p/locations/l/keyRings/r/cryptoKeys/k".into())).as_deref(), Some("r/k"));
        assert_eq!(gcp_key_name(&Scalar::Str("projects/p/keyRings/r/cryptoKeys/k/x".into())), None);
        assert!(identifier("1c2d3e4f-0000-4000-8000-000000000001"));
        assert!(!identifier("-x") && !identifier("") && !identifier(&"a".repeat(MAX_ID + 1)));
    }

    fn names(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.algorithm.as_ref().map_or("-", |a| a.name.as_str())).collect()
    }

    /// U4b-2: the value of a field with a name of one shape was not searched
    /// for keys of another.
    #[test]
    fn a_known_field_name_hides_no_key() {
        let key = r#"{"KeyMetadata": {"KeyId": "k", "KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY"}}"#;
        for field in [
            "Keys",
            "key",
            "primary",
            "versionTemplate",
            "name",
            "KeyId",
            "Origin",
            "algorithm",
            "kid",
            "kty",
            "key_ops",
            "purpose",
            "KeyMetadata",
            "AliasName",
            "TargetKeyId",
            "Arn",
            "other",
        ] {
            for text in [
                format!(r#"{{"{field}": {key}}}"#),
                format!(r#"{{"{field}": [{key}]}}"#),
                format!(r#"{{"{field}": {{"a": [[{key}]]}}}}"#),
                format!(r#"{{"{field}": {key}, "{field}": 1}}"#),
            ] {
                let (f, _) = auto(&text);
                let f = f.unwrap_or_else(|| panic!("{text}"));
                assert!(names(&f).contains(&"RSA-2048"), "{text}: {f:?}");
            }
        }
        // A key inside the metadata of another, and several shapes in one object.
        let text = r#"{"KeyMetadata": {"KeyId": "a", "KeySpec": "RSA_3072", "Origin": {"KeyId": "b", "KeySpec": "ECC_NIST_P256"}},
            "key": {"kid": "https://v.vault.azure.net/keys/c", "kty": "RSA", "key_size": 4096},
            "name": "projects/p/locations/l/keyRings/r/cryptoKeys/d", "primary": {"algorithm": "AES_256_GCM"}}"#;
        let f = auto(text).0.unwrap();
        let mut found = names(&f);
        found.sort_unstable();
        assert_eq!(found, ["AES-256-GCM", "ECDSA-P256", "RSA-3072", "RSA-4096"]);
    }

    /// U4b-4: the template of a key says nothing about its versions.
    #[test]
    fn a_post_quantum_template_does_not_rate_the_key() {
        let key = r#"{"name": "projects/p/locations/l/keyRings/r/cryptoKeys/sig", "purpose": "ASYMMETRIC_SIGN",
            "versionTemplate": {"algorithm": "PQ_SIGN_ML_DSA_65", "protectionLevel": "SOFTWARE"}}"#;
        let version = r#"{"name": "projects/p/locations/l/keyRings/r/cryptoKeys/sig/cryptoKeyVersions/1",
            "algorithm": "RSA_SIGN_PSS_2048_SHA256", "protectionLevel": "SOFTWARE", "state": "ENABLED"}"#;
        let mut s = session();
        let o = scan("k.json", "k.json", key, &mut s);
        assert!(o.unread, "the versions are not known");
        let f = o.scanned.unwrap().findings;
        assert!(f[0].confidence == Confidence::Medium && f[0].notes.iter().any(|n| n.contains("only new versions get")), "{f:?}");
        assert!(s.warnings[0].contains("gcloud kms keys versions list"), "{:?}", s.warnings);
        // With the versions in the file nothing is missing.
        let mut s = session();
        let o = scan("k.json", "k.json", &format!("[{key}, {version}]"), &mut s);
        assert!(!o.unread && s.warnings.is_empty(), "{:?}", s.warnings);
        let f = o.scanned.unwrap().findings;
        assert_eq!(names(&f), ["ML-DSA-65", "RSA-2048"]);
        assert_eq!((f[0].confidence, f[1].confidence), (Confidence::Medium, Confidence::High));
        // A projection that does not say what the algorithm is of.
        let (f, w) = auto(r#"{"name": "projects/p/locations/l/keyRings/r/cryptoKeys/a", "algorithm": "RSA_SIGN_PSS_2048_SHA256"}"#);
        let f = f.unwrap();
        assert!(w.is_empty() && f[0].confidence == Confidence::Medium && names(&f) == ["RSA-2048"], "{f:?} {w:?}");
        // A key for encryption has one kind of algorithm, primary or not.
        let plain = r#"{"name": "projects/p/locations/l/keyRings/r/cryptoKeys/e", "purpose": "ENCRYPT_DECRYPT",
            "versionTemplate": {"algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION"}}"#;
        let (f, w) = auto(plain);
        assert!(w.is_empty() && f.unwrap()[0].confidence == Confidence::High);
    }

    /// U4b-6: text of the file in a note, or in a field with a closed set of
    /// values.
    #[test]
    fn no_value_reaches_a_note_or_a_closed_field() {
        for spec in ["correct-horse-battery-staple", "SM2"] {
            let (f, _) = auto(&format!(r#"{{"KeyMetadata": {{"KeyId": "k", "KeySpec": "{spec}"}}}}"#));
            let f = f.unwrap();
            assert_eq!(f[0].notes.iter().any(|n| n.contains(spec)), f[0].evidence.contains(spec), "{f:?}");
        }
        let text = r#"[{"KeyMetadata": {"KeyId": "000000000000", "KeySpec": "arn:aws:kms:eu-west-1:000000000000:key/canary",
              "KeyUsage": "canary-u", "Origin": "arn:aws:kms:eu-west-1:000000000000:key/canary", "KeyState": "canary-s"}},
            {"name": "projects/p/locations/l/keyRings/r/cryptoKeys/k", "purpose": "canary-p",
              "primary": {"algorithm": "RSA_SIGN_PSS_2048_SHA256", "protectionLevel": "canary-l"}},
            {"key": {"kty": "RSA", "key_size": 2048, "key_ops": ["sign", "canary-o"]}}]"#;
        let (f, w) = auto(text);
        let f = f.unwrap();
        assert_eq!(f.len(), 3);
        let all = format!("{f:?} {w:?}");
        assert!(!all.contains("canary") && !all.contains("000000000000") && !all.contains("arn:"), "{all}");
    }

    /// U4b-7: keys that a file names without what they are.
    #[test]
    fn keys_named_without_a_spec_are_counted() {
        let long = "a".repeat(100);
        let long_name = format!(r#"[{{"kid": "https://v.vault.azure.net/keys/{long}"}}]"#);
        for (text, wants) in [
            (
                r#"{"Aliases": [{"AliasName": "alias/a", "AliasArn": "arn:aws:kms:x", "TargetKeyId": "1"}, {"AliasName": "alias/aws/s3"}]}"#,
                "list-aliases output names 1 key",
            ),
            (r#"[{"KeyId": "1", "KeyArn": "arn:aws:kms:eu-west-1:0:key/1"}]"#, "list-keys output names 1 key"),
            (r#"[{"name": "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1", "state": "ENABLED"}]"#, "names 1 key"),
            (r#"[{"name": "projects/p/locations/l/keyRings/r/cryptoKeys/k"}]"#, "names 1 key"),
            (long_name.as_str(), "list output names 1 key"),
            (r#"{"key": {"kid": "https://v.vault.azure.net/keys/a"}}"#, "list output names 1 key"),
        ] {
            let mut s = session();
            let o = scan("k.json", "k.json", text, &mut s);
            assert!(o.unread && s.warnings.len() == 1 && s.warnings[0].contains(wants), "{text}: {:?}", s.warnings);
        }
        // The key is reported, only its name is not shown.
        for kid in [long, "a".repeat(600)] {
            let (f, w) = auto(&format!(r#"{{"kid": "https://v.vault.azure.net/keys/{kid}", "kty": "RSA", "key_size": 2048}}"#));
            assert!(w.is_empty());
            let f = f.unwrap();
            assert!(f[0].evidence.starts_with("key #1: kty") && names(&f) == ["RSA-2048"], "{f:?}");
        }
        // Without KeyId, by the ARN.
        let (f, _) = auto(r#"{"Arn": "arn:aws:kms:eu-west-1:000000000000:key/k-9", "KeySpec": "RSA_2048"}"#);
        let f = f.unwrap();
        assert!(f[0].evidence.starts_with("key k-9: ") && !f[0].evidence.contains("0000"), "{f:?}");
        // Another service's object with both names is no key.
        assert!(auto(r#"{"Arn": "arn:aws:s3:::b", "KeySpec": "RSA_2048"}"#).0.is_none());
    }

    #[test]
    fn two_names_with_two_specs_are_both_reported() {
        let (f, _) = auto(r#"{"KeyMetadata": {"KeyId": "k", "KeySpec": "ML_DSA_65", "CustomerMasterKeySpec": "RSA_2048"}}"#);
        let f = f.unwrap();
        assert_eq!(names(&f), ["ML-DSA-65", "RSA-2048"]);
        assert!(f.iter().all(|f| f.confidence == Confidence::Medium), "{f:?}");
    }

    /// JSON Lines and UTF-16 without a mark (U4b-7), through the scan.
    #[test]
    fn other_encodings_and_json_lines_are_read() {
        let one = r#"{"KeyMetadata": {"KeyId": "k", "KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY"}}"#;
        let le: Vec<u8> = one.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let be: Vec<u8> = one.encode_utf16().flat_map(u16::to_be_bytes).collect();
        let lines = format!("{one}\n{one}\n");
        let nul = format!("{one}\0");
        // UTF-16 whose first two characters do not tell: read, and counted.
        let blank: Vec<u8> = format!("\n{one}").encode_utf16().flat_map(u16::to_le_bytes).collect();
        let pem = "\n{\"k\": \"-----BEGIN PRIVATE KEY-----\"}";
        let pem: Vec<u8> = pem.encode_utf16().flat_map(u16::to_le_bytes).collect();
        for (name, bytes, keys, unread) in [
            ("a.json", le.as_slice(), 1, 0),
            ("b.json", be.as_slice(), 1, 0),
            ("c.jsonl", lines.as_bytes(), 2, 0),
            ("d.ndjson", lines.as_bytes(), 2, 0),
            ("e.json", nul.as_bytes(), 1, 1),
            ("f.json", blank.as_slice(), 1, 1),
            ("g.json", pem.as_slice(), 1, 1),
            ("h.json", b"\0\x01\x02", 0, 1),
            // A NUL byte in the middle, found by fuzzing: the reader for named
            // exports lost the keys after it.
            ("i.jsonl", format!("{one}\n{{\"a\": \"b\0\"}}\n{one}").as_bytes(), 2, 1),
        ] {
            let mut stats = crate::ScanStats::default();
            let f = crate::scan_bytes_in(name, bytes, &mut stats, &mut session());
            assert_eq!((f.len(), stats.skipped_unreadable), (keys, unread), "{name}: {f:?}");
            // Named with `--kms-export`, whatever its encoding.
            let named = scan_export("keys.out", bytes, &mut session());
            let exported = f.iter().filter(|f| f.detector.starts_with("kms-cli.")).count();
            assert_eq!((named.scanned.map_or(0, |s| s.findings.len()), usize::from(named.unread)), (exported, unread), "{name}");
        }
    }

    #[test]
    fn hostile_json_is_read_in_linear_time() {
        let started = std::time::Instant::now();
        let deep = format!("{}1{},", "{\"key\": ".repeat(120), "}".repeat(120));
        let name = r#"{"name": "projects/p/locations/l/keyRings/r/cryptoKeys/k"},"#;
        for text in [
            format!("[{}{{\"KeyId\": 1}}]", deep.repeat(1_700)),
            format!("[{}1]", name.repeat(30_000)),
            format!("{{{}\"KeyId\": 1}}", r#""key": {"kty": 1},"#.repeat(100_000)),
            format!("{{\"Keys\": [{}1]}}", r#"{"KeyId": "a"},"#.repeat(120_000)),
            format!("{{\"key_ops\": [{}1], \"KeyId\": 1}}", "[],".repeat(600_000)),
        ] {
            auto(&text);
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(40), "{:?}", started.elapsed());
    }

    /// V7-4: a key that is destroyed or disabled was shown as one in use.
    #[test]
    fn the_state_of_google_and_azure_keys_is_noted() {
        let version = |state: &str| {
            format!(
                r#"{{"name": "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1", "algorithm": "RSA_SIGN_PSS_2048_SHA256", "state": {state}}}"#
            )
        };
        for (state, note) in [
            ("\"DESTROYED\"", Some("is DESTROYED when")),
            ("\"DESTROY_SCHEDULED\"", Some("is DESTROY_SCHEDULED when")),
            ("\"DISABLED\"", Some("is DISABLED when")),
            ("\"canary-state\"", Some("not one that AegisQ knows")),
            ("\"ENABLED\"", None),
            ("null", None),
        ] {
            let (f, w) = auto(&version(state));
            let f = f.unwrap();
            assert!(w.is_empty() && names(&f) == ["RSA-2048"], "{f:?} {w:?}");
            assert_eq!(f[0].notes.iter().any(|n| note.is_some_and(|w| n.contains(w))), note.is_some(), "{state}: {f:?}");
            assert_eq!(f[0].evidence.contains("state = "), note.is_some(), "{f:?}");
            assert!(!format!("{f:?}").contains("canary"), "{f:?}");
        }
        // The primary version of a key.
        let primary = r#"{"name": "projects/p/locations/l/keyRings/r/cryptoKeys/k", "purpose": "ENCRYPT_DECRYPT",
            "primary": {"algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION", "state": "DISABLED"}}"#;
        assert!(auto(primary).0.unwrap()[0].notes.iter().any(|n| n.contains("DISABLED")));
        for (attributes, noted) in [
            (r#"{"enabled": false, "expires": null}"#, true),
            (r#"{"enabled": true}"#, false),
            (r#"{"enabled": "canary"}"#, false),
            (r#"["enabled"]"#, false),
        ] {
            for text in [
                format!(r#"{{"attributes": {attributes}, "key": {{"kid": "k", "kty": "RSA", "key_size": 2048}}}}"#),
                format!(r#"{{"key": {{"kid": "k", "kty": "RSA", "key_size": 2048}}, "attributes": {attributes}}}"#),
            ] {
                let f = auto(&text).0.unwrap();
                assert_eq!(f[0].notes.iter().any(|n| n.contains("is disabled")), noted, "{f:?}");
                assert_eq!(f[0].evidence.contains("enabled = false"), noted, "{f:?}");
                assert!(!format!("{f:?}").contains("canary"), "{f:?}");
            }
        }
        // A key below `attributes` of something else is still found, and a
        // name given twice there is no concern of this module.
        let held = r#"{"attributes": {"KeyMetadata": {"KeyId": "k", "KeySpec": "RSA_2048"}}}"#;
        assert_eq!(names(&auto(held).0.unwrap()), ["RSA-2048"]);
        assert!(auto(r#"{"KeyId": 1, "attributes": {"name": "a", "name": "b"}}"#).0.is_none());
    }

    /// V7-5: what `--query` and `--format` leave of an export.
    #[test]
    fn projections_without_the_identifier_are_read() {
        for (text, algorithm) in [
            (r#"[{"KeySpec":"RSA_2048","KeyUsage":"SIGN_VERIFY","Origin":"AWS_KMS","KeyState":"Enabled"}]"#, "RSA-2048"),
            (r#"{"CustomerMasterKeySpec":"RSA_2048","KeyUsage":"SIGN_VERIFY"}"#, "RSA-2048"),
            (r#"{"KeySpec":"ECC_NIST_P256","KeyState":"Enabled"}"#, "ECDSA-P256"),
            (r#"{"KeySpec":"SM2","KeyUsage":"SIGN_VERIFY"}"#, "-"),
            (r#"[{"name":"k","purpose":"ASYMMETRIC_SIGN","versionTemplate":{"algorithm":"RSA_SIGN_PSS_2048_SHA256"}}]"#, "RSA-2048"),
            (r#"[{"purpose":"ASYMMETRIC_SIGN","versionTemplate":{"algorithm":"RSA_SIGN_PSS_2048_SHA256"}}]"#, "RSA-2048"),
            (r#"[{"purpose":"ASYMMETRIC_SIGN","algorithm":"RSA_SIGN_PSS_2048_SHA256"}]"#, "RSA-2048"),
            (r#"[{"purpose":"ENCRYPT_DECRYPT","primary":{"algorithm":"AES_128_CBC"}}]"#, "AES-128-CBC"),
            (r#"[{"algorithm":"RSA_SIGN_PSS_2048_SHA256","state":"ENABLED"}]"#, "RSA-2048"),
            (r#"[{"name":"k","versionTemplate":{"algorithm":"RSA_SIGN_PSS_2048_SHA256","protectionLevel":"HSM"}}]"#, "RSA-2048"),
        ] {
            let (f, w) = auto(text);
            assert_eq!(names(&f.unwrap_or_else(|| panic!("{text}"))), [algorithm], "{text}");
            // A spec that is not in the table counts as not analysed.
            assert_eq!(w.is_empty(), algorithm != "-", "{text}: {w:?}");
        }
        for text in [
            r#"{"KeySpec": "RSA_2048"}"#,
            r#"{"KeySpec": "other", "KeyUsage": "SIGN_VERIFY"}"#,
            r#"{"KeySpec": "RSA_2048", "KeyUsage": "other"}"#,
            r#"{"purpose": "ASYMMETRIC_SIGN", "algorithm": "other"}"#,
            r#"{"purpose": "sig", "algorithm": "RSA_SIGN_PSS_2048_SHA256"}"#,
            r#"{"algorithm": "RS256", "state": "ENABLED"}"#,
            r#"{"algorithm": "RS256", "#,
        ] {
            let (f, w) = auto(text);
            assert!(f.is_none() && w.is_empty(), "{text}: {f:?} {w:?}");
        }
    }

    fn unread(text: &str) -> (bool, Vec<String>) {
        let mut s = session();
        (scan("k.json", "k.json", text, &mut s).unread, s.warnings)
    }

    /// V7-6: metadata without its spec and without what wraps it.
    #[test]
    fn metadata_without_a_spec_is_counted() {
        let (missing, w) = unread(r#"{"KeyId":"k","Arn":"arn:aws:kms:eu-west-1:0:key/k","KeyUsage":"SIGN_VERIFY","KeyState":"Enabled"}"#);
        assert!(missing && w.len() == 1 && w[0].contains("describe-key"), "{w:?}");
        let (missing, w) = unread(r#"{"KeyId":"k","Arn":"arn:aws:s3:::k"}"#);
        assert!(!missing && w.is_empty(), "{w:?}");
    }

    /// V7-7: the output that the warning asks for did not end the warning.
    #[test]
    fn a_key_that_is_listed_and_described_is_read() {
        const G: &str = "projects/p/locations/l/keyRings/r/cryptoKeys";
        const V: &str = "https://v.vault.azure.net/keys";
        for (listed, described, other) in [
            (
                r#"{"Keys": [{"KeyId": "a-1", "KeyArn": "arn:aws:kms:eu-west-1:0:key/a-1"}]}"#.to_string(),
                r#"{"KeyMetadata": {"KeyId": "a-1", "KeySpec": "RSA_2048"}}"#.to_string(),
                r#"{"KeyMetadata": {"KeyId": "a-2", "KeySpec": "RSA_2048"}}"#.to_string(),
            ),
            (
                r#"{"Aliases": [{"AliasName": "alias/a", "TargetKeyId": "a-1"}]}"#.to_string(),
                r#"{"KeyId": "arn:aws:kms:eu-west-1:0:key/a-1", "KeySpec": "RSA_2048"}"#.to_string(),
                // Described, but still without its spec.
                r#"{"KeyMetadata": {"KeyId": "a-1"}}"#.to_string(),
            ),
            (
                format!(r#"[{{"name": "{G}/k"}}]"#),
                format!(r#"[{{"name": "{G}/k/cryptoKeyVersions/1", "algorithm": "RSA_SIGN_PSS_2048_SHA256"}}]"#),
                format!(r#"[{{"name": "{G}/kk/cryptoKeyVersions/1", "algorithm": "RSA_SIGN_PSS_2048_SHA256"}}]"#),
            ),
            (
                format!(r#"[{{"kid": "{V}/k", "name": "k"}}]"#),
                format!(r#"{{"key": {{"kid": "{V}/k/0123", "kty": "RSA", "key_size": 2048}}}}"#),
                r#"{"key": {"kid": "https://w.vault.azure.net/keys/k/0123", "kty": "RSA", "key_size": 2048}}"#.to_string(),
            ),
        ] {
            for text in [format!("{listed}\n{described}"), format!("{described}\n{listed}")] {
                let (missing, w) = unread(&text);
                assert!(!missing && w.is_empty(), "{text}: {w:?}");
            }
            for text in [listed.clone(), format!("{listed}\n{other}")] {
                let (missing, w) = unread(&text);
                // The key that is described without its spec counts too.
                let undescribed = text.contains(r#"{"KeyMetadata": {"KeyId": "a-1"}}"#);
                assert!(missing && w.len() == 1 + usize::from(undescribed) && w[0].contains("names 1 key"), "{text}: {w:?}");
            }
        }
        // Of two keys one is described.
        let two = r#"{"Keys": [{"KeyId": "a"}, {"KeyId": "b"}]} {"KeyMetadata": {"KeyId": "a", "KeySpec": "RSA_2048"}}"#;
        assert!(unread(two).1[0].contains("names 1 key"));
    }

    /// V7-8: a size that no provider has took the family away with it.
    #[test]
    fn an_unknown_size_leaves_the_family() {
        for (key, algorithm) in [
            (r#"{"kty": "RSA", "key_size": 8192}"#, "RSA"),
            (r#"{"kty": "EC-HSM", "crv": "P-999"}"#, "ECDSA"),
            (r#"{"kty": "oct", "key_size": 512}"#, "AES"),
        ] {
            let f = auto(&format!(r#"{{"key": {key}, "x": {{"kid": ""}}}}"#)).0.unwrap();
            assert_eq!(names(&f), [algorithm], "{f:?}");
            assert!(f[0].confidence == Confidence::Medium && f[0].notes.iter().any(|n| n.contains("size is taken as unknown")), "{f:?}");
            assert!(!f[0].notes.iter().any(|n| n.contains("name table")), "{f:?}");
        }
    }

    #[test]
    fn listed_and_described_keys_are_compared_in_linear_time() {
        let make = |n: usize| {
            let listed: String = (0..n).map(|i| format!(r#"{{"KeyId": "k{i}", "KeyArn": "arn:aws:kms:x:0:key/k{i}"}},"#)).collect();
            let described: String = (0..n)
                .map(|i| format!(r#"{{"attributes": {{"enabled": 1}}, "KeyMetadata": {{"KeyId": "k{i}", "KeySpec": "SM2"}}}},"#))
                .collect();
            format!(r#"[{{"Keys": [{listed}1]}}, {described}1]"#)
        };
        crate::growth::assert_linear("listed and described", 4_000, make, |text| {
            assert!(read(text).total() > 4_000);
        });
    }
}
