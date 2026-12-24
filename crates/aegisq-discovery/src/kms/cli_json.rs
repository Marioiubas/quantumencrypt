//! KMS keys in cloud CLI JSON exports (workstream 07-05, THREAT_MODEL T33),
//! recognised by shape:
//!
//! | Export | Shape | Fields read ([`ALLOWED`]) |
//! |---|---|---|
//! | `aws kms describe-key`, alone or as a list (list-keys plus describe) | `{"KeyMetadata": {...}}`, or the metadata object itself | `KeySpec`, `CustomerMasterKeySpec`, `KeyUsage`, `Origin`, `KeyState` |
//! | `gcloud kms keys list --format=json` (and `describe`) | objects whose `name` holds `/cryptoKeys/` | `purpose`, and `algorithm` and `protectionLevel` of `primary` or else `versionTemplate` |
//! | `az keyvault key show` (alone or as a list) | `{"key": {"kty": ...}}`, or the JWK itself with a Key Vault `kid` | `kty`, `crv`, `key_size`, `key_ops` (`keyOps`) |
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
//! `aws kms list-keys` and `az keyvault key list` output name keys without
//! their specs: such a file gives a warning that says which command reads
//! them, no findings, and counts as not read.
//!
//! A file may hold several outputs one after the other (a shell loop over
//! `describe-key` writes them so), and an output may be wrapped in objects of
//! any other shape. `gcloud kms keys versions list` output is read as well.
//!
//! [`scan`] runs on every `.json` file and is silent on JSON of any other
//! shape; a file that names one of the shapes' fields and does not parse
//! counts as not read. [`scan_export`] reads a file named with
//! `aegisq scan --kms-export` whatever its name or encoding (UTF-8, or UTF-16
//! with a byte-order mark, as PowerShell writes), and warns when it is not
//! an export. A parse error is reported by line and column only, never with
//! the input (serde_json's message can quote it).

use super::Outcome;
use crate::binary::{Scanned, Session};
use aegisq_core::finding::redact;
use aegisq_core::kms_names::{self, KmsProvider};
use aegisq_core::{AssetKind, Confidence, Finding, Location, Usage};
use serde::de::{self, value::MapAccessDeserializer, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use std::fmt;
use std::marker::PhantomData;

/// The `by_kind` label of a recognised export.
pub const KIND: &str = "kms-cli";
/// Detectors, per provider.
pub const DETECTOR_AWS: &str = "kms-cli.aws";
pub const DETECTOR_GCP: &str = "kms-cli.gcp";
pub const DETECTOR_AZURE: &str = "kms-cli.azure";

/// The fields that can reach a finding's evidence, per detector.
pub const ALLOWED: [(&str, &[&str]); 3] = [
    (DETECTOR_AWS, &["KeySpec", "CustomerMasterKeySpec", "KeyUsage", "Origin", "KeyState"]),
    (DETECTOR_GCP, &["purpose", "algorithm", "protectionLevel"]),
    (DETECTOR_AZURE, &["kty", "crv", "key_size", "key_ops"]),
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
        self.str().filter(|s| super::terraform::plausible_name(s))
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
            Scalar::Int(_) | Scalar::Bool(_) | Scalar::Absent | Scalar::Dropped => "(value dropped)".into(),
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

/// Skip the rest of a sequence or map without keeping anything.
fn drain_seq<'de, A: SeqAccess<'de>>(mut seq: A) -> Result<(), A::Error> {
    while seq.next_element::<IgnoredAny>()?.is_some() {}
    Ok(())
}

fn drain_map<'de, A: MapAccess<'de>>(mut map: A) -> Result<(), A::Error> {
    while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
    Ok(())
}

impl<'de> Deserialize<'de> for Scalar {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Scalar;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<Scalar, E> {
                Ok(if s.len() <= MAX_STRING { Scalar::Str(s.to_owned()) } else { Scalar::Dropped })
            }
            fn visit_u64<E: de::Error>(self, n: u64) -> Result<Scalar, E> {
                Ok(Scalar::Int(n))
            }
            fn visit_i64<E: de::Error>(self, n: i64) -> Result<Scalar, E> {
                Ok(u64::try_from(n).map(Scalar::Int).unwrap_or(Scalar::Dropped))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Scalar, E> {
                Ok(Scalar::Dropped)
            }
            fn visit_bool<E: de::Error>(self, b: bool) -> Result<Scalar, E> {
                Ok(Scalar::Bool(b))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Scalar, E> {
                Ok(Scalar::Absent)
            }
            fn visit_none<E: de::Error>(self) -> Result<Scalar, E> {
                Ok(Scalar::Absent)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Scalar, A::Error> {
                drain_seq(seq).map(|_| Scalar::Dropped)
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Scalar, A::Error> {
                drain_map(map).map(|_| Scalar::Dropped)
            }
        }
        d.deserialize_any(V)
    }
}

/// `T` when the JSON value is an object; any other value is skipped.
#[derive(Debug)]
struct Obj<T>(Option<T>);

impl<T> Default for Obj<T> {
    fn default() -> Self {
        Obj(None)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Obj<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
            type Value = Obj<T>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Obj<T>, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(|t| Obj(Some(t)))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Obj<T>, A::Error> {
                drain_seq(seq).map(|_| Obj(None))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Obj<T>, E> {
                Ok(Obj(None))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Obj<T>, E> {
                Ok(Obj(None))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Obj<T>, E> {
                Ok(Obj(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Obj<T>, E> {
                Ok(Obj(None))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Obj<T>, E> {
                Ok(Obj(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Obj<T>, E> {
                Ok(Obj(None))
            }
        }
        d.deserialize_any(V(PhantomData))
    }
}

/// A JSON array, keeping at most `N` items and counting the rest. Any other
/// value is skipped (`is_list` false).
#[derive(Debug)]
struct List<T, const N: usize> {
    items: Vec<T>,
    total: usize,
    is_list: bool,
}

impl<T, const N: usize> Default for List<T, N> {
    fn default() -> Self {
        List { items: Vec::new(), total: 0, is_list: false }
    }
}

impl<'de, T: Deserialize<'de>, const N: usize> Deserialize<'de> for List<T, N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T, const N: usize>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for V<T, N> {
            type Value = List<T, N>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<List<T, N>, A::Error> {
                let mut list = List { items: Vec::new(), total: 0, is_list: true };
                loop {
                    let more = if list.items.len() < N {
                        seq.next_element::<T>()?.map(|t| list.items.push(t)).is_some()
                    } else {
                        seq.next_element::<IgnoredAny>()?.is_some()
                    };
                    if !more {
                        return Ok(list);
                    }
                    list.total += 1;
                }
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<List<T, N>, A::Error> {
                drain_map(map).map(|_| List::default())
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<List<T, N>, E> {
                Ok(List::default())
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<List<T, N>, E> {
                Ok(List::default())
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<List<T, N>, E> {
                Ok(List::default())
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<List<T, N>, E> {
                Ok(List::default())
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<List<T, N>, E> {
                Ok(List::default())
            }
            fn visit_unit<E: de::Error>(self) -> Result<List<T, N>, E> {
                Ok(List::default())
            }
        }
        d.deserialize_any(V::<T, N>(PhantomData))
    }
}

/// AWS `KeyMetadata`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct AwsKey {
    #[serde(rename = "KeyId")]
    key_id: Scalar,
    #[serde(rename = "KeySpec")]
    key_spec: Scalar,
    #[serde(rename = "CustomerMasterKeySpec")]
    cmk_spec: Scalar,
    #[serde(rename = "KeyUsage")]
    key_usage: Scalar,
    #[serde(rename = "Origin")]
    origin: Scalar,
    #[serde(rename = "KeyState")]
    key_state: Scalar,
}

/// An entry of `aws kms list-keys`: only whether it names a key.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct AwsListed {
    #[serde(rename = "KeyId")]
    key_id: Scalar,
}

/// A Google `CryptoKeyVersion` or `CryptoKeyVersionTemplate`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct GcpVersion {
    algorithm: Scalar,
    #[serde(rename = "protectionLevel")]
    protection_level: Scalar,
}

/// An Azure JSON web key: only its type, curve, size and operations, and
/// its `kid` for the key name. The private members (`d`, `p`, `q`, `dp`,
/// `dq`, `qi`, `k`) and the public ones (`n`, `e`, `x`, `y`) are skipped.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Jwk {
    kid: Scalar,
    kty: Scalar,
    crv: Scalar,
    key_size: Scalar,
    #[serde(alias = "keyOps")]
    key_ops: List<Scalar, MAX_LIST>,
}

/// One JSON object, read for the fields of every shape at once (the shapes
/// use different field names), so the file is parsed once.
#[derive(Debug, Default)]
struct Entry {
    // aws kms describe-key
    key_metadata: Obj<AwsKey>,
    // aws kms list-keys
    keys: List<Obj<AwsListed>, MAX_KEYS>,
    // A bare KeyMetadata object (`--query KeyMetadata`).
    aws: AwsKey,
    // gcloud kms keys list / describe, and keys versions list
    name: Scalar,
    purpose: Scalar,
    version_template: Obj<GcpVersion>,
    primary: Obj<GcpVersion>,
    version: GcpVersion,
    // az keyvault key show / list, or the JWK itself (`--query key`)
    key: Obj<Jwk>,
    jwk: Jwk,
    /// The fields met so far, by [`Field`].
    seen: u32,
    /// A field came twice, or `KeyMetadata` is not an object: what was read
    /// may not be what another reader takes.
    odd: bool,
}

/// The fields of [`Entry`].
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
enum Field {
    KeyMetadata,
    Keys,
    KeyId,
    KeySpec,
    CustomerMasterKeySpec,
    KeyUsage,
    Origin,
    KeyState,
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
    #[serde(rename = "key")]
    Key,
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

/// What a JSON value holds, read straight into a [`Read`]: each object is
/// recognised as it is parsed, inside whatever arrays and objects it comes,
/// and only the fields named here are kept. A JSON scalar reads as nothing.
impl<'de> Deserialize<'de> for Read {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut read = Read::default();
        Into(&mut read).deserialize(d)?;
        Ok(read)
    }
}

/// Reads a JSON value into the [`Read`] of the whole file.
struct Into<'a>(&'a mut Read);

impl<'de> DeserializeSeed<'de> for Into<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Into<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        // On the heap: objects nest, and this one is large.
        let mut e = Box::new(Entry::default());
        while let Some(field) = map.next_key::<Field>()? {
            if field == Field::Other {
                map.next_value_seed(Into(self.0))?;
                continue;
            }
            let bit = 1 << field as u32;
            e.odd |= e.seen & bit != 0;
            e.seen |= bit;
            match field {
                Field::KeyMetadata => e.key_metadata = map.next_value()?,
                Field::Keys => e.keys = map.next_value()?,
                Field::KeyId => e.aws.key_id = map.next_value()?,
                Field::KeySpec => e.aws.key_spec = map.next_value()?,
                Field::CustomerMasterKeySpec => e.aws.cmk_spec = map.next_value()?,
                Field::KeyUsage => e.aws.key_usage = map.next_value()?,
                Field::Origin => e.aws.origin = map.next_value()?,
                Field::KeyState => e.aws.key_state = map.next_value()?,
                Field::Name => e.name = map.next_value()?,
                Field::Purpose => e.purpose = map.next_value()?,
                Field::VersionTemplate => e.version_template = map.next_value()?,
                Field::Primary => e.primary = map.next_value()?,
                Field::Algorithm => e.version.algorithm = map.next_value()?,
                Field::ProtectionLevel => e.version.protection_level = map.next_value()?,
                Field::Key => e.key = map.next_value()?,
                Field::Kid => e.jwk.kid = map.next_value()?,
                Field::Kty => e.jwk.kty = map.next_value()?,
                Field::Crv => e.jwk.crv = map.next_value()?,
                Field::KeySize => e.jwk.key_size = map.next_value()?,
                Field::KeyOps => e.jwk.key_ops = map.next_value()?,
                Field::Other => {}
            }
        }
        self.0.add(*e);
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(Into(self.0))?.is_some() {}
        Ok(())
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Recognising the shapes
// ---------------------------------------------------------------------------

/// A key read from an export.
enum Key {
    Aws(AwsKey),
    Gcp { name: Scalar, purpose: Scalar, version: GcpVersion },
    Azure(Jwk),
}

/// What a file holds.
#[derive(Default)]
struct Read {
    keys: Vec<Key>,
    /// Keys beyond [`MAX_KEYS`], not reported.
    more: usize,
    /// Keys named by `aws kms list-keys`, without specs.
    aws_listed: usize,
    /// Keys named by `az keyvault key list`, without types.
    azure_listed: usize,
    /// Objects of a known shape that could not be read as one.
    odd: usize,
    /// Where the JSON stops being JSON, if it does.
    error: Option<(usize, usize)>,
}

impl Read {
    fn recognised(&self) -> bool {
        !self.keys.is_empty() || self.aws_listed > 0 || self.azure_listed > 0 || self.odd > 0
    }

    fn push(&mut self, k: Key) {
        if self.keys.len() < MAX_KEYS {
            self.keys.push(k);
        } else {
            self.more += 1;
        }
    }

    fn add(&mut self, e: Entry) {
        let metadata = e.seen & (1 << Field::KeyMetadata as u32) != 0;
        let (keys, listed) = (self.keys.len() + self.more, self.aws_listed + self.azure_listed);
        let odd = e.odd || (metadata && e.key_metadata.0.is_none());
        self.recognise(e);
        let found = keys < self.keys.len() + self.more || listed < self.aws_listed + self.azure_listed;
        self.odd += usize::from(odd && (found || metadata));
    }

    fn recognise(&mut self, e: Entry) {
        if let Some(meta) = e.key_metadata.0 {
            return self.push(Key::Aws(meta));
        }
        if e.aws.key_id.present() && (e.aws.key_spec.present() || e.aws.cmk_spec.present()) {
            return self.push(Key::Aws(e.aws));
        }
        if e.keys.is_list {
            let named = e.keys.items.iter().filter(|k| k.0.as_ref().is_some_and(|k| k.key_id.present())).count();
            if named > 0 {
                self.aws_listed += named + (e.keys.total - e.keys.items.len());
                return;
            }
        }
        if e.name.str().is_some_and(|n| n.contains("/cryptoKeys/")) {
            if e.name.str().is_some_and(|n| n.contains("/cryptoKeyVersions/")) {
                if e.version.algorithm.present() {
                    self.push(Key::Gcp { name: e.name, purpose: e.purpose, version: e.version });
                }
                return;
            }
            if e.purpose.present() || e.version_template.0.is_some() || e.primary.0.is_some() {
                let version = e.primary.0.filter(|v| v.algorithm.present()).or(e.version_template.0).unwrap_or_default();
                return self.push(Key::Gcp { name: e.name, purpose: e.purpose, version });
            }
        }
        if let Some(jwk) = e.key.0.filter(|k| k.kty.present()) {
            return self.push(Key::Azure(jwk));
        }
        if vault_key_name(&e.jwk.kid).is_some() {
            if e.jwk.kty.present() {
                return self.push(Key::Azure(e.jwk));
            }
            self.azure_listed += 1;
        }
    }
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

/// Text with a UTF-8 or UTF-16 byte-order mark decoded; other bytes as UTF-8
/// (invalid sequences replaced).
fn decode(bytes: &[u8]) -> String {
    let utf16 = |be: bool| {
        let units = bytes[2..].as_chunks::<2>().0.iter().map(|&c| if be { u16::from_be_bytes(c) } else { u16::from_le_bytes(c) });
        char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)).collect()
    };
    match bytes {
        [0xff, 0xfe, ..] => utf16(false),
        [0xfe, 0xff, ..] => utf16(true),
        [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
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
        let error = match (Into(&mut read).deserialize(json), value) {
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
const MARKERS: [&str; 4] = ["\"KeyMetadata\"", "\"KeyId\"", "/cryptoKeys", "\"kid\""];

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

/// Scan a `.json` file. Nothing is `scanned` when it is not a recognised
/// export, which is no failure: most JSON files are not exports.
pub(crate) fn scan(_file_name: &str, rel_path: &str, text: &str, session: &mut Session) -> Outcome {
    let named = MARKERS.iter().any(|m| text.contains(m));
    if !named && !text.contains("\\u") {
        return Outcome::default();
    }
    let read = read(text);
    match read.error {
        _ if read.recognised() => report(rel_path, read, session),
        Some(at) if named => unreadable(rel_path, at, session),
        _ => Outcome::default(),
    }
}

/// Scan a file named with `--kms-export`, whatever its name. Nothing is
/// `scanned`, with a warning, when it is not a recognised export.
pub fn scan_export(rel_path: &str, bytes: &[u8], session: &mut Session) -> Outcome {
    let read = read(&decode(bytes));
    match read.error {
        _ if read.recognised() => report(rel_path, read, session),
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

fn report(rel_path: &str, read: Read, session: &mut Session) -> Outcome {
    let unread = read.error.is_some() || read.odd + read.aws_listed + read.azure_listed + read.more > 0;
    if let Some((line, column)) = read.error {
        session.warn(rel_path, format_args!("JSON error at line {line}, column {column}: the keys after it were not read"));
    }
    if read.odd > 0 {
        session.warn(
            rel_path,
            format_args!("{} with a field that is repeated or not of the expected kind: read in part only", keys(read.odd)),
        );
    }
    if read.aws_listed > 0 {
        session.warn(
            rel_path,
            format_args!(
                "aws kms list-keys output names {} but not their key specs; run aws kms describe-key for each key to read them",
                keys(read.aws_listed)
            ),
        );
    }
    if read.azure_listed > 0 {
        session.warn(
            rel_path,
            format_args!(
                "az keyvault key list output names {} but not their types; run az keyvault key show for each key to read them",
                keys(read.azure_listed)
            ),
        );
    }
    if read.more > 0 {
        session.warn(rel_path, format_args!("more than {MAX_KEYS} keys; the rest are not reported"));
    }
    let findings = read.keys.iter().enumerate().map(|(i, k)| finding(rel_path, i + 1, k)).collect();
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
    /// Whether the export lacks a size or curve the algorithm needs.
    partial: bool,
    notes: Vec<String>,
}

fn field(fields: &mut Vec<(&'static str, String)>, name: &'static str, v: &Scalar) {
    if v.present() {
        fields.push((name, v.render()));
    }
}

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
            let id = a.key_id.str().filter(|s| identifier(s)).map(str::to_string);
            let spec_field = if a.key_spec.present() || !a.cmk_spec.present() {
                ("KeySpec", &a.key_spec)
            } else {
                ("CustomerMasterKeySpec", &a.cmk_spec)
            };
            field(&mut fields, spec_field.0, spec_field.1);
            field(&mut fields, "KeyUsage", &a.key_usage);
            field(&mut fields, "Origin", &a.origin);
            field(&mut fields, "KeyState", &a.key_state);
            let usage = a.key_usage.name().and_then(|u| kms_names::usage(KmsProvider::Aws, u)).unwrap_or(Usage::Unknown);
            let spec = spec(spec_field.0, spec_field.1, &mut notes);
            let alg = spec.and_then(|s| kms_names::identify(KmsProvider::Aws, s)).map(|a| kms_names::for_usage(a, usage));
            notes.extend(spec.and_then(|s| kms_names::note(KmsProvider::Aws, s)).map(str::to_string));
            if let Some(state) = a.key_state.name().filter(|s| *s != "Enabled") {
                notes.push(format!("key state is {} when the export was taken", redact(state)));
            }
            (DETECTOR_AWS, id, spec, alg, usage)
        }
        Key::Gcp { name, purpose, version } => {
            field(&mut fields, "purpose", purpose);
            field(&mut fields, "algorithm", &version.algorithm);
            field(&mut fields, "protectionLevel", &version.protection_level);
            let usage = purpose.name().and_then(|p| kms_names::usage(KmsProvider::Gcp, p)).unwrap_or(Usage::Unknown);
            let spec = spec("algorithm", &version.algorithm, &mut notes);
            let alg = spec.and_then(|s| kms_names::identify(KmsProvider::Gcp, s));
            (DETECTOR_GCP, gcp_key_name(name), spec, alg, usage)
        }
        Key::Azure(j) => {
            field(&mut fields, "kty", &j.kty);
            field(&mut fields, "crv", &j.crv);
            if j.key_size.present() {
                fields.push(("key_size", j.key_size.render_size()));
            }
            let ops: Option<Vec<&str>> = j.key_ops.items.iter().map(Scalar::name).collect();
            match &ops {
                _ if !j.key_ops.is_list => {}
                Some(ops) if j.key_ops.total <= MAX_LIST => {
                    let list = ops.iter().map(|o| format!("\"{o}\"")).collect::<Vec<_>>().join(", ");
                    fields.push(("key_ops", format!("[{list}]")));
                }
                _ => fields.push(("key_ops", "(value dropped)".into())),
            }
            let usage = match (&ops, j.key_ops.total <= MAX_LIST) {
                (Some(ops), true) => kms_names::azure_usage(ops.iter().copied()).unwrap_or(Usage::Unknown),
                _ => Usage::Unknown,
            };
            let spec = spec("kty", &j.kty, &mut notes);
            let size = j.key_size.int();
            let curve = j.crv.name();
            let alg = spec.and_then(|kty| kms_names::azure_key(kty, size, curve)).map(|a| kms_names::for_usage(a, usage));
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
    if let (Some(spec), None) = (spec_name, &algorithm) {
        // As in the evidence: a name that looks like a token is redacted.
        notes.push(format!("key spec {} is not in AegisQ's KMS name table, so it is not classified", redact(spec)));
    }
    Classified { detector, id, fields, algorithm, usage, partial, notes }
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
        assert!(w.is_empty(), "{w:?}");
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
        assert!(f.iter().all(|f| f.confidence == Confidence::High));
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
        assert!(w.is_empty(), "{w:?}");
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
        assert_eq!(f.len(), 1, "KeyMetadata decides the shape: {f:?}");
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
            r#"{"name": "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1", "state": "ENABLED"}"#,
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
}
