//! Parser and validator of the unified data-policy document
//! (docs/design/data-policy.md section 12). Experimental and UNREVIEWED.
//!
//! Two document kinds share this format, both `schema_version = 2`:
//!
//! * `kind = "aegisq-policy"`: a data policy at `level = "org"` or
//!   `level = "project"`. Classes, categories, source bindings, built-in
//!   detector names, destinations with declared attributes that lapse, flows,
//!   modes, velocity limits, a kill-switch declaration, waivers (org files
//!   only), `[crypto]` and `[discovery.ai]`.
//! * `kind = "aegisq-policy-waivers"`: a separate waiver file whose SHA-256
//!   the org file pins in `[waivers] file_sha256`.
//!
//! The format is data only: no includes, no URLs that are fetched, no file
//! reads, no expressions and no code. Unknown keys are refused at every
//! level; the file is capped at [`MAX_POLICY_BYTES`], every list and string
//! is bounded and control characters are refused. Ids are
//! `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` (destination ids `[a-z0-9-]{1,64}`), and
//! `aegisq.*` is reserved. Hosts are exact: no wildcard, pattern or range is
//! accepted anywhere a host is named; the only named set is `*external`
//! (every destination whose kind is not `internal-model`) in flow and limit
//! matches.
//!
//! A waiver in a project file is refused, because the project is the party
//! being restricted (threat rows P25 and G10). `[kill_switch] operators` is
//! an org-only key for the same reason.
//!
//! What this module does not do: cross-references between a project and its
//! parent, and the checks of `aegisq policy lint`, are in
//! [`super::lint`]; inheritance resolution, which writes the documents of
//! `level = "effective"`, is in [`super::resolve`]; the decision engine is a
//! later workstream. Transform kinds `pseudonymize` and `tokenize`, `rehydrate_to`,
//! SPKI pins and per-destination TLS group requirements are deferred until
//! their reviews (G-CRYPTO or G-SEC) and are refused.
//!
//! No policy file holds a secret value: credentials are named by reference
//! (`credential_ref`), and nothing in this module copies a file's text into
//! an output other than the validated ids, names and dates it parsed. A file
//! holding credential-shaped text anywhere is refused, naming only the shape
//! and where it is, and parse errors give a key path and a fixed description,
//! never a value or a line of the file.

use crate::config::Policy as CryptoPolicy;
use crate::rules::{self, parse_date, sha256_hex, RuleSet};
use globset::{GlobBuilder, GlobMatcher};
use schemars::generate::SchemaSettings;
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Deserializer, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;
use time::{Date, Month};

/// The `schema_version` of the unified format.
pub const DATA_POLICY_SCHEMA_VERSION: u32 = 2;
/// The `kind` of a data policy.
pub const POLICY_KIND: &str = "aegisq-policy";
/// The `kind` of an org-pinned waiver file.
pub const WAIVERS_KIND: &str = "aegisq-policy-waivers";
/// Files larger than this are refused before they are parsed.
pub const MAX_POLICY_BYTES: usize = 1024 * 1024;
/// Effective policies larger than this are refused. They repeat the org
/// policy they were resolved from (`resolved_from.parent`), so they may be
/// larger than the files a person writes.
pub const MAX_EFFECTIVE_BYTES: usize = 4 * MAX_POLICY_BYTES;
/// At most this many different glob patterns with a wildcard in one
/// document. Each is compiled once, when the document is read; a value
/// without a wildcard is compared as it is and does not count.
pub const MAX_GLOBS: usize = 4096;
/// At most this many entries in one array of tables (`[[flow]]`, ...).
pub const MAX_ENTRIES: usize = 4096;
/// At most this many values in one list.
pub const MAX_LIST: usize = 256;
/// At most this many org categories.
pub const MAX_CATEGORIES: usize = 64;
/// The default and largest allowed `[waivers] max_days`.
pub const DEFAULT_WAIVER_MAX_DAYS: u32 = 90;
/// Upper bound on `[waivers] max_days`.
pub const MAX_WAIVER_MAX_DAYS: u32 = 366;
/// The built-in category every credential detector adds.
pub const CREDENTIALS_CATEGORY: &str = "credentials";
/// The built-in category of content that gets no other category: a data
/// part no binding, detector or credential detector gives a category
/// carries it, and a flow covers it only by naming it (or by naming no
/// categories). Reserved: it cannot be declared, bound or added
/// (data-policy.md section 5.3; docs/PLAN_2.0.md W1-19a).
pub const UNCATEGORISED_CATEGORY: &str = "uncategorised";
/// The named set of every destination whose kind is not `internal-model`.
pub const EXTERNAL_SET: &str = "*external";
/// Ids with this prefix belong to AegisQ (built-in rules and invariants).
pub const RESERVED_PREFIX: &str = "aegisq.";

const MAX_ID: usize = 64;
const MAX_SHORT: usize = 256;
const MAX_TEXT: usize = 4096;
const MAX_URL: usize = 2048;

/// Built-in content detectors that recognise credentials. Every one of them
/// adds the built-in `credentials` category; the built-in invariant
/// `aegisq.credential-egress` acts on it (data-policy.md section 4.4).
/// The names are provisional until the detectors exist (W1 enforcement track).
pub const CREDENTIAL_DETECTORS: &[&str] = &[
    "aws-access-key-id",
    "bearer-token",
    "code-secret-assignment",
    "connection-string-password",
    "dotenv",
    "jwt",
    "openssh-private-key",
    "private-key-pem",
    "provider-api-key",
    "webhook-token",
];

/// Built-in content detectors for personal and financial data. Provisional
/// names, as for [`CREDENTIAL_DETECTORS`]. There are no user-defined
/// detectors (regular expressions) in this version of the format.
pub const DATA_DETECTORS: &[&str] =
    &["aba-routing", "bic", "date-of-birth", "email", "iban", "ip-address", "national-id", "payment-card", "phone"];

/// Whether `name` is a built-in detector.
pub fn is_builtin_detector(name: &str) -> bool {
    CREDENTIAL_DETECTORS.contains(&name) || DATA_DETECTORS.contains(&name)
}

// ---------------------------------------------------------------------------
// Enumerations

/// The four fixed data classes, in increasing order of sensitivity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(rename = "DataClass")]
pub enum Class {
    Public,
    Internal,
    Confidential,
    Restricted,
}

impl Class {
    pub const ALL: [Class; 4] = [Class::Public, Class::Internal, Class::Confidential, Class::Restricted];

    pub fn label(self) -> &'static str {
        match self {
            Class::Public => "public",
            Class::Internal => "internal",
            Class::Confidential => "confidential",
            Class::Restricted => "restricted",
        }
    }
}

/// Level of a data policy. Only two levels of inheritance exist in this
/// version (the environment level is deferred). `effective` marks the output
/// of `aegisq policy resolve`: an org policy with one project's tightenings
/// applied, naming the SHA-256 of both files in `resolved_from`. An
/// effective policy is never a parent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(rename = "PolicyLevel")]
pub enum Level {
    Org,
    Project,
    Effective,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Level::Org => "org",
            Level::Project => "project",
            Level::Effective => "effective",
        }
    }
}

/// Enforcement mode, in increasing order of strictness.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(rename = "EnforcementMode")]
pub enum Mode {
    Observe,
    Warn,
    Transform,
    FailClosed,
}

impl Mode {
    pub fn label(self) -> &'static str {
        match self {
            Mode::Observe => "observe",
            Mode::Warn => "warn",
            Mode::Transform => "transform",
            Mode::FailClosed => "fail-closed",
        }
    }
}

/// Outcome of a flow rule. [`Outcome::restrictiveness`] orders them:
/// `deny > reroute > allow-with-transform > warn > allow`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(rename = "FlowOutcome")]
pub enum Outcome {
    Allow,
    Warn,
    AllowWithTransform,
    Reroute,
    Deny,
}

impl Outcome {
    /// Higher is more restrictive.
    pub fn restrictiveness(self) -> u8 {
        match self {
            Outcome::Allow => 0,
            Outcome::Warn => 1,
            Outcome::AllowWithTransform => 2,
            Outcome::Reroute => 3,
            Outcome::Deny => 4,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Outcome::Allow => "allow",
            Outcome::Warn => "warn",
            Outcome::AllowWithTransform => "allow-with-transform",
            Outcome::Reroute => "reroute",
            Outcome::Deny => "deny",
        }
    }
}

/// Operations a flow can name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "Operation")]
pub enum Operation {
    #[serde(rename = "llm.chat")]
    LlmChat,
    #[serde(rename = "llm.embed")]
    LlmEmbed,
    #[serde(rename = "mcp.tool_call")]
    McpToolCall,
    #[serde(rename = "tool.result")]
    ToolResult,
    #[serde(rename = "rag.retrieve")]
    RagRetrieve,
}

/// Kind of destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(rename = "DestinationKind")]
pub enum DestinationKind {
    Llm,
    Embedding,
    McpServer,
    ToolHttp,
    VectorDb,
    InternalModel,
}

/// Wire schema the gateway parses for a destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(rename = "DestinationApi")]
pub enum Api {
    OpenaiChat,
    OpenaiResponses,
    AnthropicMessages,
    GeminiGenerate,
    Mcp,
}

/// Declared training use of data sent to a destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(rename = "TrainingUse")]
pub enum TrainingUse {
    ExcludedByContract,
    OptOutConfigured,
    Unknown,
}

impl TrainingUse {
    pub fn label(self) -> &'static str {
        match self {
            TrainingUse::ExcludedByContract => "excluded-by-contract",
            TrainingUse::OptOutConfigured => "opt-out-configured",
            TrainingUse::Unknown => "unknown",
        }
    }
}

/// Whether a destination must run in a trusted execution environment.
/// `required` is P2: until attestation is designed and approved, such a
/// destination is unreachable (fail closed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(rename = "TeeRequirement")]
pub enum Tee {
    #[default]
    None,
    Required,
}

/// Transform kinds this version accepts. `pseudonymize` and `tokenize` are
/// deferred until their G-CRYPTO review and are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(rename = "TransformKind")]
pub enum TransformKind {
    Redact,
    DropField,
}

impl TransformKind {
    pub fn label(self) -> &'static str {
        match self {
            TransformKind::Redact => "redact",
            TransformKind::DropField => "drop-field",
        }
    }

    fn parse(s: &str) -> Result<TransformKind, String> {
        match s {
            "redact" => Ok(TransformKind::Redact),
            "drop-field" => Ok(TransformKind::DropField),
            "pseudonymize" | "tokenize" => Err("transform kinds pseudonymize and tokenize are deferred until their G-CRYPTO review \
                 (docs/design/data-policy.md section 14); this version accepts redact and drop-field"
                .into()),
            _ => Err("unknown transform kind; this version accepts redact and drop-field".into()),
        }
    }
}

/// What a velocity limit does when exceeded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(rename = "LimitAction")]
pub enum OnExceed {
    Deny,
    Warn,
    Reroute,
    Kill,
}

/// What a waiver loosens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(rename = "WaiverLoosens")]
pub enum Loosens {
    Flow,
    Mode,
    Limit,
    Destination,
}

/// Minimum TLS version for `[crypto.tls]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "TlsVersion")]
pub enum TlsVersion {
    #[serde(rename = "1.2")]
    V1_2,
    #[serde(rename = "1.3")]
    V1_3,
}

// ---------------------------------------------------------------------------
// Scalars with their own syntax

/// A calendar date: a TOML local date (`2027-06-30`) or a string of the same
/// form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PolicyDate(pub Date);

impl<'de> Deserialize<'de> for PolicyDate {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        const EXPECTED: &str = "expected a date YYYY-MM-DD (a TOML local date, or a string), without a time or offset";
        match toml::Value::deserialize(d)? {
            toml::Value::Datetime(dt) => match (dt.date, dt.time, dt.offset) {
                (Some(day), None, None) => {
                    let month = Month::try_from(day.month).map_err(|_| D::Error::custom(EXPECTED))?;
                    Date::from_calendar_date(i32::from(day.year), month, day.day)
                        .map(PolicyDate)
                        .map_err(|_| D::Error::custom("the date is not a calendar date"))
                }
                _ => Err(D::Error::custom(EXPECTED)),
            },
            // parse_date's message quotes its input; this one does not.
            toml::Value::String(s) => parse_date(&s).map(PolicyDate).map_err(|_| D::Error::custom(EXPECTED)),
            _ => Err(D::Error::custom(EXPECTED)),
        }
    }
}

impl JsonSchema for PolicyDate {
    fn schema_name() -> Cow<'static, str> {
        "PolicyDate".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        schemars::json_schema!({
            "description": "A calendar date, YYYY-MM-DD. In TOML, a local date (2027-06-30) or a string (\"2027-06-30\").",
            "type": "string",
            "format": "date",
            "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
        })
    }
}

/// Declared retention: `zdr-contracted`, `days:N` or `unknown`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retention {
    ZdrContracted,
    Days(u32),
    Unknown,
}

impl Retention {
    pub fn label(self) -> String {
        match self {
            Retention::ZdrContracted => "zdr-contracted".into(),
            Retention::Days(n) => format!("days:{n}"),
            Retention::Unknown => "unknown".into(),
        }
    }

    fn parse(s: &str) -> Result<Retention, String> {
        match s {
            "zdr-contracted" => Ok(Retention::ZdrContracted),
            "unknown" => Ok(Retention::Unknown),
            _ => {
                let n = s.strip_prefix("days:").filter(|n| !n.is_empty() && n.len() <= 5 && n.bytes().all(|b| b.is_ascii_digit()));
                match n.and_then(|n| n.parse::<u32>().ok()) {
                    Some(n) => Ok(Retention::Days(n)),
                    None => Err("retention must be zdr-contracted, unknown or days:N (N at most 99999)".into()),
                }
            }
        }
    }
}

impl<'de> Deserialize<'de> for Retention {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Retention::parse(&s).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for Retention {
    fn schema_name() -> Cow<'static, str> {
        "Retention".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        schemars::json_schema!({
            "description": "Declared retention: zdr-contracted, unknown, or days:N. Operator-declared, never verified by AegisQ.",
            "type": "string",
            "pattern": "^(zdr-contracted|unknown|days:[0-9]{1,5})$"
        })
    }
}

/// A transform kind as written: accepted ones parse, deferred ones are
/// refused with a reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transform(pub TransformKind);

impl<'de> Deserialize<'de> for Transform {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        TransformKind::parse(&s).map(Transform).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for Transform {
    fn schema_name() -> Cow<'static, str> {
        "TransformKind".into()
    }

    fn json_schema(g: &mut SchemaGenerator) -> Schema {
        TransformKind::json_schema(g)
    }
}

/// A byte count: an integer, or a string such as `50MB` or `4MiB`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteCount(pub u64);

impl<'de> Deserialize<'de> for ByteCount {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        const MAX: u64 = 1 << 50;
        let bad =
            || D::Error::custom("expected a byte count: a positive integer, or a string like \"50MB\" (B, KB, MB, GB, KiB, MiB, GiB)");
        let n = match toml::Value::deserialize(d)? {
            toml::Value::Integer(i) => u64::try_from(i).map_err(|_| bad())?,
            toml::Value::String(s) => {
                let split = s.find(|c: char| !c.is_ascii_digit()).ok_or_else(bad)?;
                let (num, unit) = s.split_at(split);
                if num.is_empty() || num.len() > 12 {
                    return Err(bad());
                }
                let num: u64 = num.parse().map_err(|_| bad())?;
                let mult: u64 = match unit {
                    "B" => 1,
                    "KB" => 1000,
                    "MB" => 1000 * 1000,
                    "GB" => 1000 * 1000 * 1000,
                    "KiB" => 1 << 10,
                    "MiB" => 1 << 20,
                    "GiB" => 1 << 30,
                    _ => return Err(bad()),
                };
                num.checked_mul(mult).ok_or_else(bad)?
            }
            _ => return Err(bad()),
        };
        if n == 0 || n > MAX {
            return Err(D::Error::custom("a byte count must be between 1 and 2^50"));
        }
        Ok(ByteCount(n))
    }
}

impl JsonSchema for ByteCount {
    fn schema_name() -> Cow<'static, str> {
        "ByteCount".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        schemars::json_schema!({
            "description": "A byte count: a positive integer, or a string like \"50MB\" (B, KB, MB, GB, KiB, MiB, GiB).",
            "oneOf": [
                { "type": "integer", "minimum": 1 },
                { "type": "string", "pattern": "^[0-9]{1,12}(B|KB|MB|GB|KiB|MiB|GiB)$" }
            ]
        })
    }
}

/// A counting window: `N` followed by `s`, `m`, `h` or `d`, at most 31 days.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub seconds: u64,
}

impl<'de> Deserialize<'de> for Window {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let s = String::deserialize(d)?;
        let bad = || D::Error::custom("window must be a positive number followed by s, m, h or d (for example 1h), at most 31 days");
        // ASCII only before splitting: `split_at` takes a byte index, and a
        // multi-byte last character would put it inside that character.
        if s.is_empty() || s.len() > 8 || !s.is_ascii() {
            return Err(bad());
        }
        let (num, unit) = s.split_at(s.len() - 1);
        if num.is_empty() || num.len() > 7 || !num.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        let n: u64 = num.parse().map_err(|_| bad())?;
        let mult = match unit {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            "d" => 86400,
            _ => return Err(bad()),
        };
        let seconds = n * mult;
        if seconds == 0 || seconds > 31 * 86400 {
            return Err(bad());
        }
        Ok(Window { seconds })
    }
}

impl JsonSchema for Window {
    fn schema_name() -> Cow<'static, str> {
        "Window".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        schemars::json_schema!({
            "description": "A counting window: a positive number followed by s, m, h or d, at most 31 days.",
            "type": "string",
            "pattern": "^[0-9]{1,7}[smhd]$"
        })
    }
}

// ---------------------------------------------------------------------------
// The data policy, as parsed

/// A unified data policy (`kind = "aegisq-policy"`, `schema_version = 2`).
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "PolicyFile")]
pub struct PolicyFile {
    /// Version of the format. Always 2.
    #[schemars(extend("const" = 2))]
    pub schema_version: u32,
    /// Always "aegisq-policy".
    #[schemars(extend("const" = "aegisq-policy"))]
    pub kind: String,
    /// "org" or "project". An org policy has no parent; a project policy names its parent's SHA-256 in `extends`. "effective" is written only by `aegisq policy resolve`.
    pub level: Level,
    /// A name for people, shown in every output.
    #[serde(default)]
    pub name: Option<String>,
    /// What the policy is for.
    #[serde(default)]
    pub description: Option<String>,
    /// Project policies: the SHA-256 of the org policy file. The parent is given to AegisQ as a file and never fetched.
    #[serde(default)]
    pub extends: Option<Extends>,
    /// Project and effective policies: the project's name, as in mode scopes and waiver scopes.
    #[serde(default)]
    pub project: Option<String>,
    /// Effective policies only: the SHA-256 of the org and project files they were resolved from.
    #[serde(default)]
    pub resolved_from: Option<ResolvedFrom>,
    /// Project policies only: org destinations this project does not use. A destination that an org flow or limit reroutes to, or that the org kill switch falls back to, cannot be hidden.
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub hide_destinations: Option<Vec<String>>,
    /// The class of data no other source classifies. Every org policy must set it (lint); a project may only raise it.
    #[serde(default)]
    pub default_class: Option<Class>,
    /// Descriptions and settings of the four fixed classes.
    #[serde(default)]
    pub class: Classes,
    /// Org categories (tags beside the class). `credentials` is built in.
    #[serde(default)]
    pub categories: Option<Categories>,
    /// Which principals may assert labels, and how labels map to classes.
    #[serde(default)]
    pub labels: Option<Labels>,
    /// Source bindings: data from a matching source gets this class and these categories.
    #[serde(default)]
    #[schemars(length(max = 4096))]
    pub source: Vec<SourceBinding>,
    /// Built-in detectors and the class they raise to.
    #[serde(default)]
    #[schemars(length(max = 4096))]
    pub detector: Vec<DetectorConfig>,
    /// Declared destinations.
    #[serde(default)]
    #[schemars(length(max = 4096))]
    pub destination: Vec<Destination>,
    /// Flow rules (class x destination x transform x outcome).
    #[serde(default)]
    #[schemars(length(max = 4096))]
    pub flow: Vec<Flow>,
    /// Enforcement modes.
    #[serde(default)]
    pub mode: Option<ModeSettings>,
    /// Velocity limits.
    #[serde(default)]
    #[schemars(length(max = 4096))]
    pub limit: Vec<Limit>,
    /// Who may set the kill switch, and the fallback per destination.
    #[serde(default)]
    pub kill_switch: Option<KillSwitch>,
    /// Org policies: waiver settings.
    #[serde(default)]
    pub waivers: Option<WaiverSettings>,
    /// Org policies: waivers. Refused in a project policy.
    #[serde(default)]
    #[schemars(length(max = 4096))]
    pub waiver: Vec<Waiver>,
    /// Crypto posture: the `aegisq.toml` keys and `policy check` rules, with the same meaning.
    #[serde(default)]
    pub crypto: Option<Crypto>,
    /// Discovery settings.
    #[serde(default)]
    pub discovery: Option<Discovery>,
}

/// The pin of a project's parent.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Extends")]
pub struct Extends {
    /// SHA-256 of the org policy file, 64 hexadecimal digits.
    #[schemars(regex(pattern = r"^[0-9a-fA-F]{64}$"))]
    pub sha256: String,
}

/// The files an effective policy was resolved from. The org policy is
/// carried whole: the engine decides every request by it too, so that the
/// effective policy can never be looser, whatever the rest of it says.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "ResolvedFrom")]
pub struct ResolvedFrom {
    /// SHA-256 of the org policy file, 64 hexadecimal digits.
    #[schemars(regex(pattern = r"^[0-9a-fA-F]{64}$"))]
    pub parent_sha256: String,
    /// SHA-256 of the project policy file, 64 hexadecimal digits.
    #[schemars(regex(pattern = r"^[0-9a-fA-F]{64}$"))]
    pub child_sha256: String,
    /// The org policy file, byte for byte; its SHA-256 is `parent_sha256`.
    pub parent: String,
}

/// The four classes. No other class exists.
#[derive(Debug, Default, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Classes")]
pub struct Classes {
    #[serde(default)]
    pub public: Option<ClassSettings>,
    #[serde(default)]
    pub internal: Option<ClassSettings>,
    #[serde(default)]
    pub confidential: Option<ClassSettings>,
    #[serde(default)]
    pub restricted: Option<ClassSettings>,
}

impl Classes {
    pub fn get(&self, c: Class) -> Option<&ClassSettings> {
        match c {
            Class::Public => self.public.as_ref(),
            Class::Internal => self.internal.as_ref(),
            Class::Confidential => self.confidential.as_ref(),
            Class::Restricted => self.restricted.as_ref(),
        }
    }
}

/// Settings of one class.
#[derive(Debug, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "ClassSettings")]
pub struct ClassSettings {
    /// What the class means in this org.
    #[serde(default)]
    pub description: Option<String>,
    /// Whether waivers may name this class (default true; `false` is recommended for restricted).
    #[serde(default)]
    pub waivable: Option<bool>,
    /// Transform kinds that may lower this class for a destination check. Left out: none may.
    #[serde(default)]
    #[schemars(length(max = 256))]
    pub declassifiable_by: Option<Vec<Transform>>,
    /// Destination attributes every flow for this class requires.
    #[serde(default)]
    pub require: Option<Require>,
}

/// Org categories.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Categories")]
pub struct Categories {
    /// Category names: 1-64 of `a-z 0-9 -`, starting with a letter or digit.
    #[schemars(length(max = 64))]
    pub names: Vec<String>,
    /// Org policies only: for a category, the detectors that find all of it. The entry says that content of this category
    /// consists of nothing but values that these detectors find, so that a redaction of what they find may lower its class.
    /// Each detector must have a `[[detector]]` entry that adds the category. `uncategorised` and `credentials` cannot be declared.
    #[serde(default)]
    pub detected_by: Option<BTreeMap<String, Vec<String>>>,
}

/// Label asserters and the label map.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Labels")]
pub struct Labels {
    /// Principals (`spiffe://...` or `oidc:...`) allowed to assert labels. Asserted labels only raise a class.
    #[serde(default)]
    #[schemars(length(max = 256))]
    pub label_asserters: Option<Vec<String>>,
    /// Label value to class.
    #[serde(default)]
    pub map: Option<BTreeMap<String, Class>>,
}

/// A source binding.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "SourceBinding")]
pub struct SourceBinding {
    /// Unique id. `aegisq.*` is reserved.
    #[schemars(regex(pattern = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"))]
    pub id: String,
    /// Which sources the binding covers. Every key given must match; within a key, any glob may.
    #[serde(rename = "match")]
    pub matcher: SourceMatch,
    /// The class of data from these sources.
    pub class: Class,
    /// Categories added to data from these sources.
    #[serde(default)]
    #[schemars(length(max = 256))]
    pub categories: Option<Vec<String>>,
}

/// What a source binding matches: globs over source names (never over hosts).
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "SourceMatch")]
pub struct SourceMatch {
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub mcp_server: Option<Vec<String>>,
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub tool: Option<Vec<String>>,
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub path: Option<Vec<String>>,
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub db: Option<Vec<String>>,
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub schema: Option<Vec<String>>,
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub table: Option<Vec<String>>,
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub column: Option<Vec<String>>,
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub bucket: Option<Vec<String>>,
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub collection: Option<Vec<String>>,
}

impl SourceMatch {
    /// Every key with its globs, in a fixed order.
    pub fn keys(&self) -> [(&'static str, &Option<Vec<String>>); 9] {
        [
            ("mcp_server", &self.mcp_server),
            ("tool", &self.tool),
            ("path", &self.path),
            ("db", &self.db),
            ("schema", &self.schema),
            ("table", &self.table),
            ("column", &self.column),
            ("bucket", &self.bucket),
            ("collection", &self.collection),
        ]
    }
}

/// A built-in detector and what a hit does.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "DetectorConfig")]
pub struct DetectorConfig {
    /// A built-in detector name. There are no user-defined detectors in this version.
    pub name: String,
    /// The class a hit raises the part to (never lowers).
    pub raises_to: Class,
    /// Categories a hit adds.
    #[serde(default)]
    #[schemars(length(max = 256))]
    pub adds: Option<Vec<String>>,
}

/// A declared destination. Contractual attributes are operator-declared,
/// never verified, and count from `declared_on` to `review_by`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Destination")]
pub struct Destination {
    /// Stable id: 1-64 of `a-z 0-9 -`.
    #[schemars(regex(pattern = r"^[a-z0-9-]{1,64}$"))]
    pub id: String,
    pub kind: DestinationKind,
    /// Free text for people (`openai`, `anthropic`, `self-hosted`, ...).
    pub provider: String,
    /// The wire schema the gateway parses.
    pub api: Api,
    /// Exact model or deployment ids. Required for `llm` and `embedding`.
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub deployments: Option<Vec<String>>,
    /// Exact `host:port`, optionally followed by a path prefix (`host:443/v1`). No wildcards, schemes or userinfo.
    #[schemars(length(min = 1, max = 256))]
    pub endpoints: Vec<String>,
    /// Expected TLS identity.
    pub tls: DestinationTls,
    /// Operator-declared processing region.
    pub region: String,
    /// Operator-declared legal jurisdictions.
    #[schemars(length(min = 1, max = 256))]
    pub jurisdictions: Vec<String>,
    /// Declared retention.
    pub retention: Retention,
    /// Declared training use.
    pub training_use: TrainingUse,
    /// `required` is unreachable until attestation is designed and approved.
    #[serde(default)]
    pub tee: Tee,
    /// Name of the credential the gateway injects; never a value.
    #[serde(default)]
    pub credential_ref: Option<String>,
    /// Who declared the contractual attributes.
    pub declared_by: String,
    /// When they were declared: before this date retention, training_use and jurisdictions read as unknown.
    pub declared_on: PolicyDate,
    /// After this date the declaration lapses: retention, training_use and jurisdictions read as unknown.
    pub review_by: PolicyDate,
    /// An https link to the contract, for people. Never fetched.
    #[serde(default)]
    pub evidence: Option<String>,
}

impl Destination {
    /// Whether the declaration has lapsed on `as_of` (strictly after `review_by`).
    pub fn lapsed(&self, as_of: Date) -> bool {
        as_of > self.review_by.0
    }

    /// Whether the declaration counts on `as_of`: from `declared_on` (V9-2)
    /// to `review_by`, both days included. A destination waiver keeps one
    /// that lapsed; nothing brings one forward that nobody has made yet.
    pub fn in_force(&self, as_of: Date) -> bool {
        self.declared_on.0 <= as_of && !self.lapsed(as_of)
    }

    /// The retention to use on `as_of`: `unknown` while the declaration is
    /// not in force.
    pub fn effective_retention(&self, as_of: Date) -> Retention {
        if self.in_force(as_of) {
            self.retention
        } else {
            Retention::Unknown
        }
    }

    /// The training use to use on `as_of`: `unknown` while the declaration
    /// is not in force.
    pub fn effective_training_use(&self, as_of: Date) -> TrainingUse {
        if self.in_force(as_of) {
            self.training_use
        } else {
            TrainingUse::Unknown
        }
    }

    /// The jurisdictions to use on `as_of`: none while the declaration is
    /// not in force (V9-3).
    pub fn effective_jurisdictions(&self, as_of: Date) -> &[String] {
        if self.in_force(as_of) {
            &self.jurisdictions
        } else {
            &[]
        }
    }

    /// Whether the destination is in the `*external` set.
    pub fn is_external(&self) -> bool {
        self.kind != DestinationKind::InternalModel
    }
}

/// A destination's TLS identity. SPKI pins and TLS group requirements are
/// deferred until their reviews and are refused.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "DestinationTls")]
pub struct DestinationTls {
    /// Expected certificate names: exact DNS names, no wildcards.
    #[schemars(length(min = 1, max = 256))]
    pub server_names: Vec<String>,
}

/// Destination attributes a flow or class requires.
#[derive(Debug, Default, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Require")]
pub struct Require {
    /// The destination's retention must be one of these. `unknown` is also what a declaration says before and after the dates it holds for.
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub retention: Option<Vec<Retention>>,
    /// The destination must declare every one of these. It may declare others too: this does not say "only".
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub jurisdictions: Option<Vec<String>>,
    /// The destination's training use must be one of these. `unknown` is also what a declaration says before and after the dates it holds for.
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub training_use: Option<Vec<TrainingUse>>,
}

impl Require {
    /// Whether `d`'s declaration, as of `as_of`, meets every requirement.
    pub fn met_by(&self, d: &Destination, as_of: Date) -> bool {
        let retention = d.effective_retention(as_of);
        let training = d.effective_training_use(as_of);
        let jurisdictions = d.effective_jurisdictions(as_of);
        self.retention.as_ref().is_none_or(|r| r.contains(&retention))
            && self.training_use.as_ref().is_none_or(|t| t.contains(&training))
            && self.jurisdictions.as_ref().is_none_or(|j| j.iter().all(|x| jurisdictions.contains(x)))
    }
}

/// A flow rule.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Flow")]
pub struct Flow {
    /// Unique id. `aegisq.*` is reserved.
    #[schemars(regex(pattern = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"))]
    pub id: String,
    /// What the rule is for.
    #[serde(default)]
    pub description: Option<String>,
    /// Which requests the rule covers. Every key given must match; keys left out match anything.
    #[serde(rename = "match")]
    pub matcher: FlowMatch,
    /// Destination attributes the rule requires; if they are not met the rule denies.
    #[serde(default)]
    pub require: Option<Require>,
    /// Required with outcome allow-with-transform.
    #[serde(default)]
    pub transform: Option<FlowTransform>,
    /// The class used for the destination check after the transform. Never applies to session taint.
    #[serde(default)]
    pub declassifies_to: Option<Class>,
    /// Whether a transform or reroute rule may replace this rule's deny in `transform` mode. Off: the deny is final.
    #[serde(default)]
    pub transformable: bool,
    pub outcome: Outcome,
    /// Required with outcome reroute: a declared destination id.
    #[serde(default)]
    pub reroute_to: Option<String>,
}

/// What a flow matches.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "FlowMatch")]
pub struct FlowMatch {
    #[serde(default)]
    #[schemars(length(min = 1, max = 4))]
    pub class: Option<Vec<Class>>,
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub categories: Option<Vec<String>>,
    /// Destination ids, or `*external`.
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub destination: Option<Vec<String>>,
    #[serde(default)]
    #[schemars(length(min = 1, max = 5))]
    pub operation: Option<Vec<Operation>>,
    /// Source binding ids.
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub source: Option<Vec<String>>,
    /// Built-in detector names. A rule that allows on a detector alone is flagged by lint.
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub detected: Option<Vec<String>>,
}

/// The transform a flow applies.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "FlowTransform")]
pub struct FlowTransform {
    pub kind: Transform,
    /// Categories the transform applies to; left out: all.
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub categories: Option<Vec<String>>,
}

/// Enforcement modes.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "ModeSettings")]
pub struct ModeSettings {
    /// The mode of every scope no entry names.
    #[serde(default)]
    pub default: Option<Mode>,
    /// Per-scope modes; the strictest mode of the scopes a request falls in applies.
    #[serde(default)]
    #[schemars(length(max = 4096))]
    pub scopes: Option<Vec<ModeScope>>,
}

/// One scope's mode.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "ModeScope")]
pub struct ModeScope {
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub env: Option<String>,
    #[serde(default)]
    pub class: Option<Class>,
    /// A declared destination id.
    #[serde(default)]
    pub destination: Option<String>,
    pub mode: Mode,
}

/// A velocity limit.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Limit")]
pub struct Limit {
    /// Unique id. A project may reuse an org limit's id to lower it.
    #[schemars(regex(pattern = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"))]
    pub id: String,
    #[serde(rename = "match")]
    pub matcher: LimitMatch,
    pub window: Window,
    #[serde(default)]
    pub max_distinct_entities: Option<u64>,
    #[serde(default)]
    pub max_requests: Option<u64>,
    #[serde(default)]
    pub max_bytes: Option<ByteCount>,
    #[serde(default)]
    pub max_tool_calls: Option<u64>,
    pub on_exceed: OnExceed,
    /// Required with on_exceed = "reroute".
    #[serde(default)]
    pub reroute_to: Option<String>,
}

/// What a limit counts.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "LimitMatch")]
pub struct LimitMatch {
    #[serde(default)]
    #[schemars(length(min = 1, max = 4))]
    pub class: Option<Vec<Class>>,
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub categories: Option<Vec<String>>,
    /// Destination ids, or `*external`.
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub destination: Option<Vec<String>>,
    #[serde(default)]
    #[schemars(length(min = 1, max = 5))]
    pub operation: Option<Vec<Operation>>,
}

/// The kill-switch declaration. Its state lives outside the policy.
#[derive(Debug, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "KillSwitch")]
pub struct KillSwitch {
    /// Org policies only: principals that may set and lift a switch.
    #[serde(default)]
    #[schemars(length(max = 256))]
    pub operators: Option<Vec<String>>,
    /// Fallback while a switch is active: `default` and per-destination entries, each "deny" or a declared destination id.
    #[serde(default)]
    pub fallback: Option<BTreeMap<String, String>>,
}

/// Waiver settings (org policies only).
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "WaiverSettings")]
pub struct WaiverSettings {
    /// Longest allowed waiver, from granted_on to until (default 90, at most 366).
    #[serde(default)]
    #[schemars(range(min = 1, max = 366))]
    pub max_days: Option<u32>,
    /// SHA-256 of the separate waiver file, if waivers live there.
    #[serde(default)]
    #[schemars(regex(pattern = r"^[0-9a-fA-F]{64}$"))]
    pub file_sha256: Option<String>,
}

/// A waiver: the only way to loosen.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Waiver")]
pub struct Waiver {
    /// Unique id. `aegisq.*` is reserved.
    #[schemars(regex(pattern = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"))]
    pub id: String,
    pub loosens: Loosens,
    /// What the waiver allows.
    pub grant: Grant,
    /// Where it applies.
    #[serde(default)]
    pub scope: Option<WaiverScope>,
    /// The named human who approved it. Filled in by a person, never by a tool; a record, not authentication.
    pub approved_by: String,
    #[serde(default)]
    pub ticket: Option<String>,
    pub reason: String,
    /// When it was granted.
    pub granted_on: PolicyDate,
    /// The last date it applies; at most max_days after granted_on.
    pub until: PolicyDate,
}

/// What a waiver grants.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Grant")]
pub struct Grant {
    #[serde(default)]
    #[schemars(length(min = 1, max = 4))]
    pub class: Option<Vec<Class>>,
    /// Must name every category of a request the waiver applies to. Left out, it reaches every category except uncategorised, which only a grant that names it reaches.
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub categories: Option<Vec<String>>,
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub destination: Option<Vec<String>>,
    #[serde(default)]
    #[schemars(length(min = 1, max = 5))]
    pub operation: Option<Vec<Operation>>,
    /// loosens = "flow": the outcome granted (allow or warn; AQ-01).
    #[serde(default)]
    pub outcome: Option<Outcome>,
    /// loosens = "mode": the mode granted.
    #[serde(default)]
    pub mode: Option<Mode>,
    /// loosens = "limit": the limit id loosened.
    #[serde(default)]
    pub limit: Option<String>,
}

/// Where a waiver applies.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "WaiverScope")]
pub struct WaiverScope {
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub env: Option<String>,
}

/// Crypto posture, with the keys and meaning of `aegisq.toml` and the v1
/// rule file.
#[derive(Debug, Default, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Crypto")]
pub struct Crypto {
    /// As `[mosca]` in aegisq.toml.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mosca: Option<CryptoMosca>,
    /// As `[thresholds]` in aegisq.toml.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thresholds: Option<CryptoThresholds>,
    /// As `[[scope]]` in aegisq.toml.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 4096))]
    pub scope: Option<Vec<CryptoScope>>,
    /// Minimum TLS version and allowed groups for the gateway's own TLS.
    #[serde(default, skip_serializing)]
    pub tls: Option<CryptoTls>,
    /// As `[[rule]]` in a v1 rule file (schema aegisq-policy-rules.v1); `aegisq.private-key` still built in.
    #[serde(default, skip_serializing)]
    #[schemars(with = "Option<Vec<serde_json::Value>>", length(max = 4096))]
    pub rule: Option<Vec<toml::Table>>,
}

/// `[crypto.mosca]`.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "CryptoMosca")]
pub struct CryptoMosca {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_lifetime_years: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration_years: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_validity_years: Option<f64>,
    /// `[years, cumulative probability]` points.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 256))]
    pub crqc_cdf: Option<Vec<(f64, f64)>>,
}

/// `[crypto.thresholds]`.
#[derive(Debug, Deserialize, Serialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "CryptoThresholds")]
pub struct CryptoThresholds {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub high: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub medium: Option<f64>,
}

/// `[[crypto.scope]]`.
#[derive(Debug, Deserialize, Serialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "CryptoScope")]
pub struct CryptoScope {
    pub name: String,
    #[schemars(length(max = 256))]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_lifetime_years: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration_years: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_validity_years: Option<f64>,
}

/// `[crypto.tls]`. Group names are IANA TLS Supported Groups names; which
/// groups to allow, and what counts as hybrid, is a G-CRYPTO decision this
/// parser does not make.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "CryptoTls")]
pub struct CryptoTls {
    #[serde(default)]
    pub min_version: Option<TlsVersion>,
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub allowed_groups: Option<Vec<String>>,
}

/// `[discovery]`.
#[derive(Debug, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Discovery")]
pub struct Discovery {
    #[serde(default)]
    pub ai: Option<DiscoveryAi>,
}

/// `[discovery.ai]`: exact approved hosts and MCP servers. No wildcard or
/// pattern of any kind.
#[derive(Debug, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "DiscoveryAi")]
pub struct DiscoveryAi {
    #[serde(default)]
    #[schemars(length(max = 256))]
    pub approved_hosts: Option<Vec<String>>,
    #[serde(default)]
    #[schemars(length(max = 256))]
    pub approved_mcp_servers: Option<Vec<String>>,
}

/// An org-pinned waiver file (`kind = "aegisq-policy-waivers"`).
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "WaiverFile")]
pub struct WaiverFile {
    /// Version of the format. Always 2.
    #[schemars(extend("const" = 2))]
    pub schema_version: u32,
    /// Always "aegisq-policy-waivers".
    #[schemars(extend("const" = "aegisq-policy-waivers"))]
    pub kind: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    #[schemars(length(max = 4096))]
    pub waiver: Vec<Waiver>,
}

// ---------------------------------------------------------------------------
// Loaded documents

/// Why a document could not be used. Every variant is an exit-2 error in the
/// CLI.
#[derive(Debug, thiserror::Error)]
pub enum FormatError {
    #[error("cannot read data-policy file {0}: {1}")]
    Io(String, std::io::Error),
    #[error("data-policy file is larger than {limit} bytes")]
    TooLarge { limit: usize },
    #[error("invalid data-policy file: {0}")]
    Parse(String),
    #[error("invalid data-policy file: {0}")]
    Invalid(String),
}

fn invalid(msg: impl Into<String>) -> FormatError {
    FormatError::Invalid(msg.into())
}

/// A validated data policy.
#[derive(Debug)]
pub struct DataPolicy {
    /// Lower-case hex SHA-256 of the exact bytes read.
    pub sha256: String,
    pub file: PolicyFile,
    /// `[crypto]` mosca, thresholds and scopes as an `aegisq.toml` policy, when any is given.
    pub crypto_policy: Option<CryptoPolicy>,
    /// `[[crypto.rule]]` as a v1 rule set, when any rule is given.
    pub crypto_rules: Option<RuleSet>,
    /// The org policy an effective policy was resolved from
    /// (`resolved_from.parent`): `Some` exactly for `level = "effective"`.
    /// The engine decides every request by both.
    pub org: Option<Box<DataPolicy>>,
    /// The globs of `[[source]]`, compiled.
    pub(crate) globs: Globs,
}

/// The wildcard patterns of every source binding of a document, compiled
/// once when it is read. Before, the engine compiled them for every part of
/// every request (F14).
#[derive(Debug, Default)]
pub(crate) struct Globs(BTreeMap<String, GlobMatcher>);

/// Whether a glob has no special character, so that it matches itself only.
pub(crate) fn literal(glob: &str) -> bool {
    !glob.contains(['*', '?', '[', ']', '{', '}', '\\'])
}

impl Globs {
    /// Compile `pattern` unless it is a literal or already known.
    pub(crate) fn add(&mut self, what: &str, pattern: &str) -> Result<(), FormatError> {
        text(what, pattern, MAX_SHORT, false)?;
        if literal(pattern) || self.0.contains_key(pattern) {
            return Ok(());
        }
        if self.0.len() >= MAX_GLOBS {
            return Err(invalid(format!("the source bindings have more than {MAX_GLOBS} different patterns with a wildcard")));
        }
        self.0.insert(pattern.to_string(), glob(what, pattern)?);
        Ok(())
    }

    /// Whether one of `patterns`, which are of this document, matches `value`.
    pub(crate) fn matches(&self, patterns: &[String], value: &str) -> bool {
        patterns.iter().any(|g| if literal(g) { g == value } else { self.0.get(g).is_some_and(|m| m.is_match(value)) })
    }
}

impl DataPolicy {
    pub fn level(&self) -> Level {
        self.file.level
    }

    /// `[waivers] max_days`, or the default.
    pub fn waiver_max_days(&self) -> u32 {
        self.file.waivers.as_ref().and_then(|w| w.max_days).unwrap_or(DEFAULT_WAIVER_MAX_DAYS)
    }

    /// `[waivers] file_sha256`, lower-case.
    pub fn waiver_file_sha256(&self) -> Option<String> {
        self.file.waivers.as_ref().and_then(|w| w.file_sha256.as_ref()).map(|s| s.to_ascii_lowercase())
    }

    /// `extends.sha256`, lower-case.
    pub fn extends_sha256(&self) -> Option<String> {
        self.file.extends.as_ref().map(|e| e.sha256.to_ascii_lowercase())
    }

    pub fn destination(&self, id: &str) -> Option<&Destination> {
        self.file.destination.iter().find(|d| d.id == id)
    }

    /// Whether the org declares detectors that find all content of category
    /// `c` (`categories.detected_by`).
    pub fn detects_all_of(&self, c: &str) -> bool {
        self.file.categories.as_ref().and_then(|x| x.detected_by.as_ref()).is_some_and(|m| m.contains_key(c))
    }

    /// The org categories (without the built-in `credentials`).
    pub fn categories(&self) -> &[String] {
        self.file.categories.as_ref().map(|c| c.names.as_slice()).unwrap_or(&[])
    }
}

/// A validated waiver file.
#[derive(Debug)]
pub struct WaiverDocument {
    pub sha256: String,
    pub file: WaiverFile,
}

/// A parsed document of either kind.
#[derive(Debug)]
pub enum Document {
    Policy(Box<DataPolicy>),
    Waivers(WaiverDocument),
}

impl Document {
    pub fn sha256(&self) -> &str {
        match self {
            Document::Policy(p) => &p.sha256,
            Document::Waivers(w) => &w.sha256,
        }
    }
}

/// Only the keys that pick the document kind; everything else is checked by
/// the typed parse that follows.
#[derive(Deserialize)]
struct Header {
    #[serde(default)]
    schema_version: Option<toml::Value>,
    #[serde(default)]
    kind: Option<toml::Value>,
}

/// Read a document of at most [`MAX_POLICY_BYTES`], or an effective policy
/// of at most [`MAX_EFFECTIVE_BYTES`].
pub fn read_file(path: &Path) -> Result<Document, FormatError> {
    parse(&read_bytes(path)?)
}

/// Read the bytes of a document, refusing files over the cap without
/// reading past it.
pub fn read_bytes(path: &Path) -> Result<Vec<u8>, FormatError> {
    let io = |e| FormatError::Io(path.display().to_string(), e);
    let file = std::fs::File::open(path).map_err(io)?;
    let mut bytes = Vec::new();
    file.take(MAX_EFFECTIVE_BYTES as u64 + 1).read_to_end(&mut bytes).map_err(io)?;
    check_size(&bytes)?;
    Ok(bytes)
}

/// The size cap: the larger one only for a file with the line an effective
/// policy has. [`parse`] applies the smaller one again once the level is
/// known, so the line alone gains nothing.
fn check_size(bytes: &[u8]) -> Result<(), FormatError> {
    if bytes.len() <= MAX_POLICY_BYTES {
        return Ok(());
    }
    let effective = bytes.split(|b| *b == b'\n').any(|l| l.trim_ascii() == b"level = \"effective\"");
    let limit = if effective { MAX_EFFECTIVE_BYTES } else { MAX_POLICY_BYTES };
    if bytes.len() > limit {
        return Err(FormatError::TooLarge { limit });
    }
    Ok(())
}

/// Parse and validate a document's bytes.
pub fn parse(bytes: &[u8]) -> Result<Document, FormatError> {
    check_size(bytes)?;
    let sha256 = sha256_hex(bytes);
    let text = std::str::from_utf8(bytes).map_err(|_| FormatError::Parse("the file is not UTF-8".into()))?;
    refuse_credential_shapes(text)?;
    let header: Header = toml::from_str(text).map_err(|e| toml_error(text, &e))?;
    match header.schema_version {
        Some(toml::Value::Integer(2)) => {}
        Some(toml::Value::Integer(1)) => {
            return Err(invalid(
                "schema_version 1 is a `policy check` rule file; a data policy has schema_version = 2 and kind = \"aegisq-policy\"",
            ))
        }
        Some(_) => return Err(invalid("schema_version is not supported; this AegisQ reads data policies with schema_version = 2")),
        None => return Err(invalid("schema_version is missing; a data policy has schema_version = 2")),
    }
    match header.kind {
        Some(toml::Value::String(k)) if k == POLICY_KIND => {
            let file: PolicyFile = toml::from_str(text).map_err(|e| toml_error(text, &e))?;
            if file.level != Level::Effective && bytes.len() > MAX_POLICY_BYTES {
                return Err(FormatError::TooLarge { limit: MAX_POLICY_BYTES });
            }
            validate_policy(sha256, file).map(|p| Document::Policy(Box::new(p)))
        }
        Some(toml::Value::String(k)) if k == WAIVERS_KIND => {
            let file: WaiverFile = toml::from_str(text).map_err(|e| toml_error(text, &e))?;
            validate_waiver_file(&file)?;
            Ok(Document::Waivers(WaiverDocument { sha256, file }))
        }
        _ => Err(invalid(format!("kind must be \"{POLICY_KIND}\" or \"{WAIVERS_KIND}\""))),
    }
}

// ---------------------------------------------------------------------------
// Errors that never repeat the input
//
// A parse error names a key path (an entry by its validated id, or a list
// entry by its index) and a fixed description. It never quotes a value or a
// line of the file: an unquoted `credential_ref = sk-...` must not reach
// stderr or a CI log through the error that refuses it (pre-review finding
// PR-policy-parse-3).

/// Longest error description kept.
const MAX_ERROR_CHARS: usize = 512;

fn line_of(text: &str, offset: usize) -> usize {
    text.as_bytes()[..offset.min(text.len())].iter().filter(|b| **b == b'\n').count() + 1
}

/// What a serde or TOML error may say: a text chosen by the kind of the
/// error, with what the schema expects. The input stands in the middle of
/// such a message, between quotes it may itself contain, so nothing is kept
/// by where the quotes are (F11):
///
/// * serde's `KIND "INPUT", expected SCHEMA`: the text before the first
///   quote and after the last `, expected `, both serde's own;
/// * a missing field, which names a key of the schema and nothing else;
/// * `toml`'s duplicate and dotted keys, which name keys of the input: the
///   kind alone, also below a line such as `invalid table header`;
/// * a message without any quote, and a syntax error (`invalid ...`,
///   `expected ...`), which are fixed texts of `toml` or of this crate.
///
/// Anything else becomes one fixed text. The work is linear in the message
/// (F12), and the result is capped.
pub(crate) fn scrub(message: &str) -> String {
    const QUOTES: [char; 3] = ['"', '`', '\''];
    let ident = |s: &str| !s.is_empty() && s.len() <= MAX_ID && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
    let field = |kind: &str| message.strip_prefix(kind).and_then(|r| r.strip_suffix('`')).filter(|k| ident(k));
    let has_line = |kind: &str| message.lines().any(|l| l.trim_start().starts_with(kind));
    let of_serde = ["unknown field ", "unknown variant ", "invalid type: ", "invalid value: ", "invalid length "];
    let kept = if of_serde.iter().any(|k| message.starts_with(k)) {
        // `invalid type: integer `5``, `invalid length 3`: a number is a
        // value too, quoted or not.
        let end = message.find(|c: char| QUOTES.contains(&c) || c.is_ascii_digit() || c == ',').unwrap_or(message.len());
        let tail = [", expected ", ", there are no "].iter().find_map(|m| message.rfind(m).filter(|i| *i >= end).map(|i| &message[i..]));
        let value = if message[end..].starts_with(',') { "" } else { "(value)" };
        format!("{}{value}{}", &message[..end], tail.unwrap_or(""))
    } else if let Some(k) = field("missing field `") {
        format!("missing field `{k}`")
    } else if has_line("duplicate ") {
        "duplicate key".to_string()
    } else if has_line("dotted key ") {
        "a dotted key extends a value that is not a table".to_string()
    } else if !message.contains(QUOTES)
        || message.starts_with("invalid ")
        || (message.starts_with("expected ") && !message.contains("but was"))
    {
        message.to_string()
    } else {
        "it does not have the expected form".to_string()
    };
    let words: Vec<&str> = kept.split(|c: char| c.is_whitespace() || c.is_control()).filter(|w| !w.is_empty()).collect();
    if words.is_empty() {
        // The parser has no message for some characters that TOML forbids.
        return "it is not valid TOML (a control character, or a character out of place)".to_string();
    }
    words.join(" ").chars().take(MAX_ERROR_CHARS).collect()
}

/// A TOML error by its line and fixed text: `toml`'s `Display` would print
/// the offending source line.
fn toml_error(text: &str, e: &toml::de::Error) -> FormatError {
    let at = e.span().map(|s| format!(" (line {})", line_of(text, s.start))).unwrap_or_default();
    FormatError::Parse(format!("{}{at}", scrub(e.message())))
}

/// The error of the v1 rule loader, which reads text re-serialised from
/// this document. Its messages are fixed texts that name a rule by a valid
/// id or by its index; its line numbers are not those of the file.
fn rules_error(e: &rules::RulesError) -> FormatError {
    let full = e.to_string();
    let end = if matches!(e, rules::RulesError::Parse(_)) { full.rfind(" (line ").unwrap_or(full.len()) } else { full.len() };
    invalid(format!("crypto.rule: {}", full[..end].chars().take(MAX_ERROR_CHARS).collect::<String>()))
}

/// The error of the `aegisq.toml` loader for `[crypto]`. Its messages may
/// quote a scope's name, a pattern or a number, so only one without any of
/// them is kept, up to the value it read.
fn crypto_error(e: &crate::config::ConfigError) -> FormatError {
    match e {
        crate::config::ConfigError::Invalid(m) if !m.contains(['"', '`', '\'']) => {
            let fixed = m.split(", got ").next().unwrap_or_default();
            invalid(format!("crypto: {}", fixed.chars().take(MAX_ERROR_CHARS).collect::<String>()))
        }
        _ => invalid("crypto: mosca, thresholds or scope is not valid (check its numbers, dates and path patterns)"),
    }
}

/// Every key name the published schema has.
static SCHEMA_KEYS: LazyLock<BTreeSet<String>> = LazyLock::new(|| {
    fn walk(v: &serde_json::Value, out: &mut BTreeSet<String>) {
        match v {
            serde_json::Value::Object(o) => {
                if let Some(serde_json::Value::Object(p)) = o.get("properties") {
                    out.extend(p.keys().cloned());
                }
                o.values().for_each(|v| walk(v, out));
            }
            serde_json::Value::Array(a) => a.iter().for_each(|v| walk(v, out)),
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    if let Ok(v) = serde_json::from_str(&schema()) {
        walk(&v, &mut out);
    }
    out
});

/// A key path segment: a key of the format as it is, anything else (a label
/// value, an unknown key) as `(key)`: it is text of the file, which may be a
/// secret pasted in the wrong place (F11).
fn path_segment(k: &str) -> &str {
    if SCHEMA_KEYS.contains(k) {
        k
    } else {
        "(key)"
    }
}

/// Every credential shape in a decoded TOML value, with its key path.
fn value_shapes(v: &toml::Value, path: &str, out: &mut BTreeSet<(String, &'static str)>) {
    if out.len() >= 8 {
        return;
    }
    let at = |p: &str| if p.is_empty() { "(top level)".to_string() } else { p.to_string() };
    match v {
        toml::Value::String(s) => out.extend(super::fixture::credential_shapes(s).into_iter().map(|n| (at(path), n))),
        toml::Value::Array(a) => {
            for (i, v) in a.iter().enumerate() {
                value_shapes(v, &format!("{path}[{i}]"), out);
            }
        }
        toml::Value::Table(t) => {
            for (k, v) in t {
                out.extend(super::fixture::credential_shapes(k).into_iter().map(|n| (format!("a key in {}", at(path)), n)));
                let child = if path.is_empty() { path_segment(k).to_string() } else { format!("{path}.{}", path_segment(k)) };
                value_shapes(v, &child, out);
            }
        }
        _ => {}
    }
}

/// Refuse a document holding credential-shaped text anywhere (pre-review
/// finding PR-policy-parse-4): a data policy names credentials, it never
/// holds one. The raw text is scanned before any parser can quote it, and
/// every decoded string and key too (a TOML escape such as `\u0067` would
/// hide a shape from the raw scan). The error names the shape and where it
/// is (key path, or line when the file does not parse), never the text.
fn refuse_credential_shapes(text: &str) -> Result<(), FormatError> {
    let mut found = BTreeSet::new();
    if let Ok(v) = toml::from_str::<toml::Value>(text) {
        value_shapes(&v, "", &mut found);
    }
    if found.is_empty() && !super::fixture::credential_shapes(text).is_empty() {
        for (i, line) in text.split('\n').enumerate() {
            for n in super::fixture::credential_shapes(line) {
                found.insert((format!("line {}", i + 1), n));
            }
            if found.len() >= 8 {
                break;
            }
        }
        if found.is_empty() {
            // A shape that spans lines.
            found.extend(super::fixture::credential_shapes(text).into_iter().map(|n| ("the file".to_string(), n)));
        }
    }
    if found.is_empty() {
        return Ok(());
    }
    // A key path is made of plain keys, but nesting is deep enough to need a cap.
    let short =
        |at: &str| if at.chars().count() > 160 { format!("{}...", at.chars().take(157).collect::<String>()) } else { at.to_string() };
    let list: Vec<String> = found.iter().take(8).map(|(at, n)| format!("'{n}' at {}", short(at))).collect();
    Err(invalid(format!(
        "credential-shaped text ({}); a data policy names a credential (credential_ref), it never holds one",
        list.join(", ")
    )))
}

// ---------------------------------------------------------------------------
// Validation

/// Reject control characters (other than tab and newline where `multiline`),
/// empty text and over-long text.
fn text(what: &str, s: &str, max: usize, multiline: bool) -> Result<(), FormatError> {
    if s.trim().is_empty() {
        return Err(invalid(format!("{what} is empty")));
    }
    if s.chars().count() > max {
        return Err(invalid(format!("{what} is longer than {max} characters")));
    }
    if s.chars().any(|c| c.is_control() && !(multiline && (c == '\n' || c == '\t'))) {
        return Err(invalid(format!("{what} contains control characters")));
    }
    Ok(())
}

fn opt_text(what: &str, s: &Option<String>, max: usize, multiline: bool) -> Result<(), FormatError> {
    s.as_deref().map_or(Ok(()), |s| text(what, s, max, multiline))
}

/// A list given must be non-empty and bounded.
fn list<T>(what: &str, l: &Option<Vec<T>>) -> Result<(), FormatError> {
    match l {
        Some(v) if v.is_empty() => Err(invalid(format!("{what} is an empty list; leave it out to match anything"))),
        Some(v) if v.len() > MAX_LIST => Err(invalid(format!("{what} has more than {MAX_LIST} entries"))),
        _ => Ok(()),
    }
}

fn bounded<T>(what: &str, v: &[T], max: usize) -> Result<(), FormatError> {
    if v.len() > max {
        return Err(invalid(format!("more than {max} {what}")));
    }
    Ok(())
}

/// Ids of rules, bindings, limits and waivers.
pub fn valid_id(id: &str) -> bool {
    let b = id.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_ID
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// Destination ids.
pub fn valid_destination_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID && id.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// Category names (and region and jurisdiction tokens).
fn valid_token(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_ID
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn id(what: &str, id: &str) -> Result<(), FormatError> {
    if !valid_id(id) {
        return Err(invalid(format!("{what} id must be 1-{MAX_ID} of A-Z a-z 0-9 . _ - and start with a letter or digit")));
    }
    if id.to_ascii_lowercase().starts_with(RESERVED_PREFIX) {
        return Err(invalid(format!("{what} '{id}': ids starting with 'aegisq.' are reserved for built-in rules")));
    }
    Ok(())
}

fn unique<'a>(what: &str, ids: impl IntoIterator<Item = &'a str>) -> Result<(), FormatError> {
    let mut seen = BTreeSet::new();
    for i in ids {
        if !seen.insert(i) {
            return Err(invalid(format!("duplicate {what} id '{i}'")));
        }
    }
    Ok(())
}

fn hex64(what: &str, s: &str) -> Result<(), FormatError> {
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(invalid(format!("{what} must be 64 hexadecimal digits")))
    }
}

/// A principal: `spiffe://trust-domain/path` or `oidc:subject`.
fn principal(what: &str, p: &str) -> Result<(), FormatError> {
    let ok = (p.strip_prefix("spiffe://").is_some_and(|r| !r.is_empty() && !r.starts_with('/'))
        || p.strip_prefix("oidc:").is_some_and(|r| !r.is_empty()))
        && p.len() <= MAX_SHORT
        && !p.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '*' | '?' | '[' | ']' | '{' | '}'));
    if ok {
        Ok(())
    } else {
        Err(invalid(format!("{what} is not a principal (spiffe://trust-domain/path or oidc:subject; no spaces or wildcards)")))
    }
}

/// An exact DNS name (lower-case letters, digits, hyphens and dots), or an
/// IPv4 address of four decimal numbers. No wildcard, scheme, port, path or
/// trailing dot.
pub fn valid_host(h: &str) -> bool {
    // A last label that reads as a number makes the whole name an IPv4
    // address to a URL parser, in forms such as `127.1`, `0x7f.1` or
    // `2130706433`. Only the usual form is accepted, so that one address has
    // one spelling (F15).
    let last = h.rsplit('.').next().unwrap_or_default();
    let number =
        last.bytes().all(|b| b.is_ascii_digit()) || last.strip_prefix("0x").is_some_and(|x| x.bytes().all(|b| b.is_ascii_hexdigit()));
    if number && h.parse::<std::net::Ipv4Addr>().is_err() {
        return false;
    }
    if h.is_empty() || h.len() > 253 || h.starts_with('.') || h.ends_with('.') {
        return false;
    }
    h.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            && label.strip_prefix("xn--").is_none_or(encodes_a_name)
    })
}

/// Whether `s`, a label after `xn--`, is Punycode (RFC 3492) for text that
/// needs it. A label that is not has no name behind it, and readers differ
/// in what they make of it.
fn encodes_a_name(s: &str) -> bool {
    const BASE: u32 = 36;
    const T_MIN: u32 = 1;
    const T_MAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    let (plain, coded) = s.rsplit_once('-').unwrap_or(("", s));
    let (mut n, mut i, mut bias, mut count) = (128u32, 0u32, 72u32, plain.len() as u32);
    let mut digits = coded.bytes().map(|b| if b.is_ascii_digit() { u32::from(b - b'0') + 26 } else { u32::from(b.wrapping_sub(b'a')) });
    let mut any = false;
    while digits.len() > 0 {
        let (before, mut weight, mut k) = (i, 1u32, BASE);
        loop {
            let Some(d) = digits.next().filter(|d| *d < BASE) else { return false };
            let Some(next) = d.checked_mul(weight).and_then(|x| i.checked_add(x)) else { return false };
            i = next;
            let t = k.saturating_sub(bias).clamp(T_MIN, T_MAX);
            if d < t {
                break;
            }
            let Some(w) = weight.checked_mul(BASE - t) else { return false };
            weight = w;
            k += BASE;
        }
        count += 1;
        let mut delta = (i - before) / if any { 2 } else { DAMP };
        delta += delta / count;
        let mut k = 0;
        while delta > (BASE - T_MIN) * T_MAX / 2 {
            delta /= BASE - T_MIN;
            k += BASE;
        }
        bias = k + (BASE - T_MIN + 1) * delta / (delta + SKEW);
        let Some(c) = n.checked_add(i / count).filter(|c| char::from_u32(*c).is_some_and(|c| !c.is_control() && !c.is_whitespace())) else {
            return false;
        };
        n = c;
        i = i % count + 1;
        any = true;
    }
    any
}

/// `host:port` with an optional path prefix: exact host (or `[IPv6]`), port
/// 1-65535 without leading zeros, a path of printable ASCII characters
/// without `*`, `?`, `#`, `%`, `\` or spaces, and without empty, `.` or
/// `..` segments (one slash at the end is accepted, but not a path that is
/// one slash alone): each of them has a second spelling that a server or
/// proxy may read as the same path (F15). An IPv4 address is not written as
/// an IPv6 one.
pub fn valid_endpoint(e: &str) -> bool {
    if e.len() > MAX_SHORT || e.contains("://") || e.contains('@') {
        return false;
    }
    let (hostport, path) = match e.find('/') {
        Some(i) => (&e[..i], Some(&e[i..])),
        None => (e, None),
    };
    if let Some(p) = path {
        if !p.bytes().all(|c| c.is_ascii_graphic() && !matches!(c, b'*' | b'?' | b'#' | b'%' | b'\\')) {
            return false;
        }
        let segments = p[1..].strip_suffix('/').unwrap_or(&p[1..]);
        if segments.split('/').any(|s| matches!(s, "" | "." | "..")) {
            return false;
        }
    }
    let (host, port) = if let Some(rest) = hostport.strip_prefix('[') {
        let Some(end) = rest.find(']') else { return false };
        let (v6, tail) = (&rest[..end], &rest[end + 1..]);
        // The canonical text only (RFC 5952), so that an address has one
        // spelling here as well.
        if !v6.parse::<std::net::Ipv6Addr>().is_ok_and(|a| a.to_string() == v6 && a.to_ipv4_mapped().is_none()) {
            return false;
        }
        match tail.strip_prefix(':') {
            Some(port) => ("", port),
            None => return false,
        }
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) if valid_host(h) => (h, p),
            _ => return false,
        }
    };
    let _ = host;
    !port.is_empty()
        && port.len() <= 5
        && !port.starts_with('0')
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p != 0)
}

fn https_link(s: &str) -> bool {
    s.starts_with("https://")
        && s.len() > "https://".len()
        && s.len() <= MAX_URL
        && !s.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '"' | '`'))
}

fn glob(what: &str, pattern: &str) -> Result<GlobMatcher, FormatError> {
    GlobBuilder::new(pattern)
        .literal_separator(false)
        .build()
        .map(|g| g.compile_matcher())
        // globset's error quotes the pattern: give a fixed description.
        .map_err(|_| invalid(format!("{what}: invalid glob (check its brackets, braces and escapes)")))
}

fn categories(what: &str, l: &Option<Vec<String>>) -> Result<(), FormatError> {
    list(what, l)?;
    for (i, c) in l.iter().flatten().enumerate() {
        if !valid_token(c) {
            return Err(invalid(format!("{what}[{i}] is not a category name (a-z 0-9 -, at most 64)")));
        }
    }
    Ok(())
}

/// Destination references: declared ids (checked by lint) or `*external`.
fn destination_refs(what: &str, l: &Option<Vec<String>>) -> Result<(), FormatError> {
    list(what, l)?;
    for (i, d) in l.iter().flatten().enumerate() {
        if d.starts_with('*') && d != EXTERNAL_SET {
            return Err(invalid(format!("{what}[{i}]: the only named set is {EXTERNAL_SET}; hosts and ids are never patterns")));
        }
        if d != EXTERNAL_SET && !valid_destination_id(d) {
            return Err(invalid(format!("{what}[{i}] is not a destination id (a-z 0-9 -, at most 64) or {EXTERNAL_SET}")));
        }
    }
    Ok(())
}

fn destination_ref(what: &str, d: &str) -> Result<(), FormatError> {
    if !valid_destination_id(d) {
        return Err(invalid(format!("{what} is not a destination id (a-z 0-9 -, at most 64)")));
    }
    Ok(())
}

fn tokens(what: &str, l: &Option<Vec<String>>) -> Result<(), FormatError> {
    list(what, l)?;
    for (i, t) in l.iter().flatten().enumerate() {
        if !valid_token(t) {
            return Err(invalid(format!("{what}[{i}] must be 1-64 of a-z 0-9 -")));
        }
    }
    Ok(())
}

fn require(what: &str, r: &Require) -> Result<(), FormatError> {
    list(&format!("{what}.retention"), &r.retention)?;
    list(&format!("{what}.training_use"), &r.training_use)?;
    tokens(&format!("{what}.jurisdictions"), &r.jurisdictions)?;
    if r.retention.is_none() && r.jurisdictions.is_none() && r.training_use.is_none() {
        return Err(invalid(format!("{what} requires nothing; leave it out")));
    }
    Ok(())
}

fn scope_name(what: &str, s: &Option<String>) -> Result<(), FormatError> {
    match s {
        Some(s) if !valid_id(s) => Err(invalid(format!("{what} must be 1-64 of A-Z a-z 0-9 . _ -"))),
        _ => Ok(()),
    }
}

fn validate_classes(c: &Classes) -> Result<(), FormatError> {
    for class in Class::ALL {
        let Some(s) = c.get(class) else { continue };
        let ctx = format!("class.{}", class.label());
        opt_text(&format!("{ctx}.description"), &s.description, MAX_TEXT, true)?;
        if let Some(d) = &s.declassifiable_by {
            if d.len() > MAX_LIST {
                return Err(invalid(format!("{ctx}.declassifiable_by has more than {MAX_LIST} entries")));
            }
        }
        if let Some(r) = &s.require {
            require(&format!("{ctx}.require"), r)?;
        }
    }
    Ok(())
}

fn validate_source(s: &SourceBinding, globs: &mut Globs) -> Result<(), FormatError> {
    id("source", &s.id)?;
    let ctx = format!("source '{}'", s.id);
    let mut any = false;
    for (key, values) in s.matcher.keys() {
        let what = format!("{ctx}: match.{key}");
        list(&what, values)?;
        for v in values.iter().flatten() {
            globs.add(&what, v)?;
            any = true;
        }
    }
    if !any {
        return Err(invalid(format!("{ctx}: match names no source; give at least one key")));
    }
    categories(&format!("{ctx}: categories"), &s.categories)?;
    implicit(&format!("{ctx}: categories"), &s.categories)
}

/// `uncategorised` is what content carries when it gets no category, so a
/// binding or detector that gives it is refused.
fn implicit(what: &str, l: &Option<Vec<String>>) -> Result<(), FormatError> {
    if l.iter().flatten().any(|c| c == UNCATEGORISED_CATEGORY) {
        return Err(invalid(format!(
            "{what}: {UNCATEGORISED_CATEGORY} is built in and implicit (content with no other category carries it); leave it out"
        )));
    }
    Ok(())
}

fn validate_detector(d: &DetectorConfig) -> Result<(), FormatError> {
    if !is_builtin_detector(&d.name) {
        return Err(invalid("a detector name is not a built-in detector; user-defined detectors are not supported in this version"));
    }
    categories(&format!("detector '{}': adds", d.name), &d.adds)?;
    implicit(&format!("detector '{}': adds", d.name), &d.adds)
}

/// `categories.detected_by` (P0Ab-1): the org's statement that detectors find
/// everything of a category. A wrong entry lowers classes, so whatever does
/// not fit together is refused rather than ignored.
fn validate_detected_by(c: &Categories, level: Level, detectors: &[DetectorConfig]) -> Result<(), FormatError> {
    let Some(map) = &c.detected_by else { return Ok(()) };
    if level == Level::Project {
        return Err(invalid("categories.detected_by belongs to the org policy: it lets a transform lower a class"));
    }
    for (c_name, by) in map {
        if !c.names.contains(c_name) {
            return Err(invalid(
                "categories.detected_by names a category that categories.names does not (built-in ones cannot be declared)",
            ));
        }
        let what = format!("categories.detected_by.{c_name}");
        if by.is_empty() {
            return Err(invalid(format!("{what} is an empty list; name the detectors that find all of the category, or leave it out")));
        }
        for (i, d) in by.iter().enumerate() {
            if !DATA_DETECTORS.contains(&d.as_str()) {
                return Err(invalid(format!("{what}[{i}] is not a built-in data detector")));
            }
            if by[..i].contains(d) {
                return Err(invalid(format!("{what} lists detector '{d}' twice")));
            }
            let adds = detectors.iter().any(|x| x.name == *d && x.adds.iter().flatten().any(|a| a == c_name));
            if !adds {
                return Err(invalid(format!("{what} lists detector '{d}', but no [[detector]] entry of that name adds '{c_name}'")));
            }
        }
    }
    Ok(())
}

fn validate_destination(d: &Destination) -> Result<(), FormatError> {
    if !valid_destination_id(&d.id) {
        return Err(invalid(format!("destination id must be 1-{MAX_ID} of a-z 0-9 -")));
    }
    let ctx = format!("destination '{}'", d.id);
    text(&format!("{ctx}: provider"), &d.provider, MAX_SHORT, false)?;
    list(&format!("{ctx}: deployments"), &d.deployments)?;
    for dep in d.deployments.iter().flatten() {
        text(&format!("{ctx}: deployments"), dep, MAX_SHORT, false)?;
        if dep.contains(['*', '?', '[', ']', '{', '}']) || dep.chars().any(char::is_whitespace) {
            return Err(invalid(format!("{ctx}: deployments are exact ids, without spaces or wildcards")));
        }
    }
    if matches!(d.kind, DestinationKind::Llm | DestinationKind::Embedding) && d.deployments.is_none() {
        return Err(invalid(format!("{ctx}: an llm or embedding destination needs deployments (exact model or deployment ids)")));
    }
    list(&format!("{ctx}: endpoints"), &Some(d.endpoints.iter().collect::<Vec<_>>()))?;
    for (i, e) in d.endpoints.iter().enumerate() {
        if !valid_endpoint(e) {
            return Err(invalid(format!(
                "{ctx}: endpoints[{i}] must be an exact host:port with an optional path prefix (no scheme, userinfo or wildcard, \
                 no \"/\" alone as the path, and no IPv4 address in IPv6 form)"
            )));
        }
    }
    list(&format!("{ctx}: tls.server_names"), &Some(d.tls.server_names.iter().collect::<Vec<_>>()))?;
    for (i, n) in d.tls.server_names.iter().enumerate() {
        if !valid_host(n) {
            return Err(invalid(format!("{ctx}: tls.server_names[{i}] must be an exact DNS name, without wildcards")));
        }
    }
    if !valid_token(&d.region) {
        return Err(invalid(format!("{ctx}: region must be 1-64 of a-z 0-9 -")));
    }
    tokens(&format!("{ctx}: jurisdictions"), &Some(d.jurisdictions.clone()))?;
    if let Some(c) = &d.credential_ref {
        if !valid_id(c) {
            return Err(invalid(format!("{ctx}: credential_ref is a name (1-64 of A-Z a-z 0-9 . _ -), never a value")));
        }
        // A token such as `ghp_...` is a valid id: refuse the shapes by name
        // (PR-policy-parse-4). `parse` refuses them first for the whole file;
        // this keeps the check where the field is validated.
        let shapes = super::fixture::credential_shapes(c);
        if !shapes.is_empty() {
            return Err(invalid(format!(
                "{ctx}: credential_ref matches the credential shape '{}'; it is a name, never a value",
                shapes.join("', '")
            )));
        }
    }
    text(&format!("{ctx}: declared_by"), &d.declared_by, MAX_SHORT, false)?;
    if d.review_by < d.declared_on {
        return Err(invalid(format!("{ctx}: review_by is before declared_on")));
    }
    if let Some(e) = &d.evidence {
        if !https_link(e) {
            return Err(invalid(format!("{ctx}: evidence must be an https link of at most {MAX_URL} characters (never fetched)")));
        }
    }
    Ok(())
}

fn validate_flow(f: &Flow) -> Result<(), FormatError> {
    id("flow", &f.id)?;
    let ctx = format!("flow '{}'", f.id);
    opt_text(&format!("{ctx}: description"), &f.description, MAX_TEXT, true)?;
    let m = &f.matcher;
    list(&format!("{ctx}: match.class"), &m.class)?;
    categories(&format!("{ctx}: match.categories"), &m.categories)?;
    destination_refs(&format!("{ctx}: match.destination"), &m.destination)?;
    list(&format!("{ctx}: match.operation"), &m.operation)?;
    list(&format!("{ctx}: match.source"), &m.source)?;
    for (i, s) in m.source.iter().flatten().enumerate() {
        if !valid_id(s) {
            return Err(invalid(format!("{ctx}: match.source[{i}] is not a source binding id")));
        }
    }
    list(&format!("{ctx}: match.detected"), &m.detected)?;
    for (i, d) in m.detected.iter().flatten().enumerate() {
        if !is_builtin_detector(d) {
            return Err(invalid(format!("{ctx}: match.detected[{i}] is not a built-in detector")));
        }
    }
    if let Some(r) = &f.require {
        require(&format!("{ctx}: require"), r)?;
    }
    if let Some(t) = &f.transform {
        categories(&format!("{ctx}: transform.categories"), &t.categories)?;
    }
    match f.outcome {
        Outcome::AllowWithTransform if f.transform.is_none() => {
            return Err(invalid(format!("{ctx}: outcome allow-with-transform needs a transform")));
        }
        Outcome::AllowWithTransform => {}
        _ if f.transform.is_some() => {
            return Err(invalid(format!("{ctx}: a transform applies only with outcome allow-with-transform")));
        }
        _ => {}
    }
    if f.declassifies_to.is_some() && f.transform.is_none() {
        return Err(invalid(format!("{ctx}: declassifies_to needs a transform; only a transform can lower a class")));
    }
    match (f.outcome, &f.reroute_to) {
        (Outcome::Reroute, Some(r)) => destination_ref(&format!("{ctx}: reroute_to"), r)?,
        (Outcome::Reroute, None) => return Err(invalid(format!("{ctx}: outcome reroute needs reroute_to"))),
        (_, Some(_)) => return Err(invalid(format!("{ctx}: reroute_to applies only with outcome reroute"))),
        _ => {}
    }
    Ok(())
}

fn validate_mode(m: &ModeSettings) -> Result<(), FormatError> {
    let scopes = m.scopes.as_deref().unwrap_or(&[]);
    bounded("mode scopes", scopes, MAX_ENTRIES)?;
    for (i, s) in scopes.iter().enumerate() {
        let ctx = format!("mode.scopes[{i}]");
        scope_name(&format!("{ctx}.project"), &s.project)?;
        scope_name(&format!("{ctx}.env"), &s.env)?;
        if let Some(d) = &s.destination {
            destination_ref(&format!("{ctx}.destination"), d)?;
        }
        if s.project.is_none() && s.env.is_none() && s.class.is_none() && s.destination.is_none() {
            return Err(invalid(format!("{ctx} names no scope; use mode.default for every scope")));
        }
    }
    Ok(())
}

fn validate_limit(l: &Limit) -> Result<(), FormatError> {
    id("limit", &l.id)?;
    let ctx = format!("limit '{}'", l.id);
    list(&format!("{ctx}: match.class"), &l.matcher.class)?;
    categories(&format!("{ctx}: match.categories"), &l.matcher.categories)?;
    destination_refs(&format!("{ctx}: match.destination"), &l.matcher.destination)?;
    list(&format!("{ctx}: match.operation"), &l.matcher.operation)?;
    let maxima = [l.max_distinct_entities, l.max_requests, l.max_tool_calls];
    if maxima.iter().all(Option::is_none) && l.max_bytes.is_none() {
        return Err(invalid(format!("{ctx}: give at least one of max_distinct_entities, max_requests, max_bytes and max_tool_calls")));
    }
    if maxima.iter().flatten().any(|&n| n == 0 || n > 1 << 50) {
        return Err(invalid(format!("{ctx}: limits must be between 1 and 2^50")));
    }
    match (l.on_exceed, &l.reroute_to) {
        (OnExceed::Reroute, Some(r)) => destination_ref(&format!("{ctx}: reroute_to"), r)?,
        (OnExceed::Reroute, None) => return Err(invalid(format!("{ctx}: on_exceed = \"reroute\" needs reroute_to"))),
        (_, Some(_)) => return Err(invalid(format!("{ctx}: reroute_to applies only with on_exceed = \"reroute\""))),
        _ => {}
    }
    Ok(())
}

fn validate_kill_switch(k: &KillSwitch, level: Level) -> Result<(), FormatError> {
    if let Some(ops) = &k.operators {
        if level == Level::Project {
            return Err(invalid("kill_switch.operators belongs to the org policy; a project policy cannot name operators"));
        }
        if ops.len() > MAX_LIST {
            return Err(invalid(format!("kill_switch.operators has more than {MAX_LIST} entries")));
        }
        for o in ops {
            principal("kill_switch.operators", o)?;
        }
    }
    if let Some(fb) = &k.fallback {
        if fb.len() > MAX_ENTRIES {
            return Err(invalid(format!("kill_switch.fallback has more than {MAX_ENTRIES} entries")));
        }
        for (key, target) in fb {
            if key != "default" {
                destination_ref("kill_switch.fallback key", key)?;
            }
            if target != "deny" {
                destination_ref(&format!("kill_switch.fallback.{key}"), target)?;
            }
        }
    }
    Ok(())
}

fn validate_waiver(w: &Waiver) -> Result<(), FormatError> {
    id("waiver", &w.id)?;
    let ctx = format!("waiver '{}'", w.id);
    let g = &w.grant;
    list(&format!("{ctx}: grant.class"), &g.class)?;
    categories(&format!("{ctx}: grant.categories"), &g.categories)?;
    destination_refs(&format!("{ctx}: grant.destination"), &g.destination)?;
    list(&format!("{ctx}: grant.operation"), &g.operation)?;
    if let Some(l) = &g.limit {
        id(&format!("{ctx}: grant.limit"), l)?;
    }
    let need = |ok: bool, msg: &str| if ok { Ok(()) } else { Err(invalid(format!("{ctx}: {msg}"))) };
    match w.loosens {
        Loosens::Flow => {
            need(g.mode.is_none() && g.limit.is_none(), "a flow waiver grants an outcome, not a mode or limit")?;
            need(
                matches!(g.outcome, Some(Outcome::Allow | Outcome::Warn)),
                "a flow waiver needs grant.outcome allow or warn (a grant carries no transform, so \
                 allow-with-transform is refused; AQ-01)",
            )?;
        }
        Loosens::Mode => {
            need(g.mode.is_some(), "a mode waiver needs grant.mode")?;
            need(g.outcome.is_none() && g.limit.is_none(), "a mode waiver grants a mode only")?;
        }
        Loosens::Limit => {
            need(g.limit.is_some(), "a limit waiver needs grant.limit")?;
            need(g.outcome.is_none() && g.mode.is_none(), "a limit waiver names a limit only")?;
        }
        Loosens::Destination => {
            need(g.destination.is_some(), "a destination waiver needs grant.destination")?;
            need(g.outcome.is_none() && g.mode.is_none() && g.limit.is_none(), "a destination waiver names destinations only")?;
        }
    }
    if let Some(s) = &w.scope {
        scope_name(&format!("{ctx}: scope.project"), &s.project)?;
        scope_name(&format!("{ctx}: scope.env"), &s.env)?;
    }
    text(&format!("{ctx}: approved_by"), &w.approved_by, MAX_SHORT, false)?;
    opt_text(&format!("{ctx}: ticket"), &w.ticket, MAX_SHORT, false)?;
    text(&format!("{ctx}: reason"), &w.reason, MAX_TEXT, true)?;
    if w.until < w.granted_on {
        return Err(invalid(format!("{ctx}: until is before granted_on")));
    }
    Ok(())
}

/// `max_days` is the longest a waiver may run, `granted_on` to `until`: the
/// org policy's `[waivers] max_days`. A longer one is refused, not only
/// reported by lint: the engine would honour it (F15).
fn validate_waivers(ws: &[Waiver], max_days: u32) -> Result<(), FormatError> {
    bounded("waivers", ws, MAX_ENTRIES)?;
    for w in ws {
        validate_waiver(w)?;
        let days = (w.until.0 - w.granted_on.0).whole_days();
        if days > i64::from(max_days) {
            return Err(invalid(format!("waiver '{}': it runs {days} days from granted_on to until, more than {max_days}", w.id)));
        }
    }
    unique("waiver", ws.iter().map(|w| w.id.as_str()))
}

fn validate_waiver_file(f: &WaiverFile) -> Result<(), FormatError> {
    opt_text("name", &f.name, MAX_SHORT, false)?;
    opt_text("description", &f.description, MAX_TEXT, true)?;
    // The org policy that pins this file may set a shorter limit; lint checks
    // that with --parent.
    validate_waivers(&f.waiver, MAX_WAIVER_MAX_DAYS)
}

/// `[crypto]`: mosca, thresholds and scopes through the `aegisq.toml`
/// loader, rules through the v1 rule-file loader, so both keep exactly their
/// meaning and checks.
fn validate_crypto(c: &Crypto) -> Result<(Option<CryptoPolicy>, Option<RuleSet>), FormatError> {
    if let Some(m) = &c.mosca {
        if m.crqc_cdf.as_ref().is_some_and(|p| p.len() > MAX_LIST) {
            return Err(invalid(format!("crypto.mosca.crqc_cdf has more than {MAX_LIST} points")));
        }
    }
    let scopes = c.scope.as_deref().unwrap_or(&[]);
    bounded("crypto scopes", scopes, MAX_ENTRIES)?;
    for (i, s) in scopes.iter().enumerate() {
        text(&format!("crypto.scope[{i}].name"), &s.name, MAX_SHORT, false)?;
        bounded("paths in a crypto scope", &s.paths, MAX_LIST)?;
        for p in &s.paths {
            let what = format!("crypto.scope[{i}].paths");
            text(&what, p, MAX_SHORT, false)?;
            glob(&what, p)?;
        }
    }
    let policy = if c.mosca.is_some() || c.thresholds.is_some() || c.scope.is_some() {
        let toml = toml::to_string(c).map_err(|_| invalid("crypto: it cannot be read as an aegisq.toml policy"))?;
        Some(CryptoPolicy::from_toml(&toml).map_err(|e| crypto_error(&e))?)
    } else {
        None
    };
    if let Some(t) = &c.tls {
        list("crypto.tls.allowed_groups", &t.allowed_groups)?;
        for (i, g) in t.allowed_groups.iter().flatten().enumerate() {
            let ok = !g.is_empty() && g.len() <= MAX_ID && g.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
            if !ok {
                return Err(invalid(format!("crypto.tls.allowed_groups[{i}] is not a TLS group name (1-64 of A-Z a-z 0-9 _ -)")));
            }
        }
    }
    let rules = match &c.rule {
        Some(r) => {
            bounded("crypto rules", r, rules::MAX_RULES)?;
            let mut root = toml::Table::new();
            root.insert("schema_version".into(), toml::Value::Integer(i64::from(rules::RULES_SCHEMA_VERSION)));
            root.insert("rule".into(), toml::Value::Array(r.iter().cloned().map(toml::Value::Table).collect()));
            let text = toml::to_string(&root).map_err(|_| invalid("crypto.rule: it cannot be read as a rule file"))?;
            let set = RuleSet::from_bytes(text.as_bytes()).map_err(|e| rules_error(&e))?;
            // AI rule keys (feature `ai`) belong to the v1 rule file only;
            // AIBOM rules in a data policy are a later workstream.
            if set.uses_ai() {
                return Err(invalid("crypto.rule: a crypto rule cannot match AI assets"));
            }
            Some(set)
        }
        None => None,
    };
    Ok((policy, rules))
}

fn validate_discovery(d: &Discovery) -> Result<(), FormatError> {
    let Some(ai) = &d.ai else { return Ok(()) };
    for (i, h) in ai.approved_hosts.iter().flatten().enumerate() {
        if !valid_host(h) {
            return Err(invalid(format!(
                "discovery.ai.approved_hosts[{i}] must be an exact host name; wildcards and patterns are never approved"
            )));
        }
    }
    for s in ai.approved_mcp_servers.iter().flatten() {
        text("discovery.ai.approved_mcp_servers", s, MAX_SHORT, false)?;
        if s.contains(['*', '?', '[', ']', '{', '}']) || s.chars().any(char::is_whitespace) {
            return Err(invalid("discovery.ai.approved_mcp_servers are exact names; wildcards and patterns are never approved"));
        }
    }
    for (what, l) in [("approved_hosts", &ai.approved_hosts), ("approved_mcp_servers", &ai.approved_mcp_servers)] {
        if l.as_ref().is_some_and(|l| l.len() > MAX_LIST) {
            return Err(invalid(format!("discovery.ai.{what} has more than {MAX_LIST} entries")));
        }
    }
    Ok(())
}

/// The org policy an effective policy carries, checked against its SHA-256.
/// It must be an org policy, so nothing nests further.
fn resolved_parent(r: &ResolvedFrom) -> Result<Box<DataPolicy>, FormatError> {
    if sha256_hex(r.parent.as_bytes()) != r.parent_sha256.to_ascii_lowercase() {
        return Err(invalid(
            "resolved_from.parent does not have the SHA-256 resolved_from.parent_sha256; resolve the org and project files again",
        ));
    }
    if r.parent.len() > MAX_POLICY_BYTES {
        return Err(invalid("resolved_from.parent is larger than an org policy may be"));
    }
    // Looked at before the whole document is parsed: an effective policy
    // inside an effective policy would nest without end.
    #[derive(Deserialize)]
    struct Head {
        level: Option<toml::Value>,
    }
    let head = toml::from_str::<Head>(&r.parent).ok().and_then(|h| h.level);
    if head.as_ref().and_then(toml::Value::as_str) != Some(Level::Org.label()) {
        return Err(invalid("resolved_from.parent is not an org policy"));
    }
    match parse(r.parent.as_bytes()) {
        Ok(Document::Policy(p)) => Ok(p),
        Ok(Document::Waivers(_)) => Err(invalid("resolved_from.parent is not an org policy")),
        Err(e) => Err(invalid(format!("resolved_from.parent: {e}"))),
    }
}

fn validate_policy(sha256: String, f: PolicyFile) -> Result<DataPolicy, FormatError> {
    if f.schema_version != DATA_POLICY_SCHEMA_VERSION || f.kind != POLICY_KIND {
        return Err(invalid("schema_version must be 2 and kind \"aegisq-policy\""));
    }
    opt_text("name", &f.name, MAX_SHORT, false)?;
    opt_text("description", &f.description, MAX_TEXT, true)?;
    match (f.level, &f.extends, &f.project) {
        (Level::Org, Some(_), _) => return Err(invalid("an org policy has no parent; extends belongs to a project policy")),
        (Level::Org, _, Some(_)) => return Err(invalid("project names a project; an org policy has none")),
        (Level::Project, None, _) => {
            return Err(invalid("a project policy needs extends = { sha256 = \"...\" }, the SHA-256 of its org policy"))
        }
        (Level::Project, _, None) => return Err(invalid("a project policy needs project = \"<name>\"")),
        (Level::Effective, Some(_), _) => {
            return Err(invalid("an effective policy names its files in resolved_from; extends belongs to a project policy"))
        }
        (Level::Effective, _, None) => return Err(invalid("an effective policy needs project = \"<name>\"")),
        _ => {}
    }
    if let Some(e) = &f.extends {
        hex64("extends.sha256", &e.sha256)?;
    }
    let mut org = None;
    match (f.level, &f.resolved_from) {
        (Level::Effective, Some(r)) => {
            hex64("resolved_from.parent_sha256", &r.parent_sha256)?;
            hex64("resolved_from.child_sha256", &r.child_sha256)?;
            org = Some(resolved_parent(r)?);
        }
        (Level::Effective, None) => return Err(invalid("an effective policy needs resolved_from, the files aegisq policy resolve read")),
        (_, Some(_)) => return Err(invalid("resolved_from belongs to an effective policy, written by aegisq policy resolve")),
        _ => {}
    }
    if let Some(h) = &f.hide_destinations {
        if f.level != Level::Project {
            return Err(invalid("hide_destinations belongs to a project policy"));
        }
        destination_refs("hide_destinations", &f.hide_destinations)?;
        if h.iter().any(|d| d == EXTERNAL_SET) {
            return Err(invalid("hide_destinations names destination ids, not sets"));
        }
        unique("hidden destination", h.iter().map(String::as_str))?;
    }
    scope_name("project", &f.project)?;
    if f.level == Level::Project && (!f.waiver.is_empty() || f.waivers.is_some()) {
        return Err(invalid(
            "waivers are accepted only from the org policy or a waiver file it pins; a project policy cannot waive \
             the policy that restricts it",
        ));
    }
    validate_classes(&f.class)?;
    if let Some(c) = &f.categories {
        bounded("categories", &c.names, MAX_CATEGORIES)?;
        for (i, n) in c.names.iter().enumerate() {
            if !valid_token(n) {
                return Err(invalid(format!("categories.names[{i}] must be 1-64 of a-z 0-9 -")));
            }
            if n == CREDENTIALS_CATEGORY {
                return Err(invalid("categories.names: credentials is built in; leave it out"));
            }
            if n == UNCATEGORISED_CATEGORY {
                return Err(invalid("categories.names: uncategorised is built in; leave it out"));
            }
        }
        unique("category", c.names.iter().map(String::as_str))?;
        validate_detected_by(c, f.level, &f.detector)?;
    }
    if let Some(l) = &f.labels {
        for a in l.label_asserters.iter().flatten() {
            principal("labels.label_asserters", a)?;
        }
        if l.label_asserters.as_ref().is_some_and(|a| a.len() > MAX_LIST) {
            return Err(invalid(format!("labels.label_asserters has more than {MAX_LIST} entries")));
        }
        if let Some(m) = &l.map {
            if m.len() > MAX_ENTRIES {
                return Err(invalid(format!("labels.map has more than {MAX_ENTRIES} entries")));
            }
            for k in m.keys() {
                text("labels.map key", k, MAX_SHORT, false)?;
            }
        }
    }
    bounded("sources", &f.source, MAX_ENTRIES)?;
    let mut globs = Globs::default();
    for s in &f.source {
        validate_source(s, &mut globs)?;
    }
    unique("source", f.source.iter().map(|s| s.id.as_str()))?;
    bounded("detectors", &f.detector, MAX_ENTRIES)?;
    for d in &f.detector {
        validate_detector(d)?;
    }
    unique("detector", f.detector.iter().map(|d| d.name.as_str()))?;
    bounded("destinations", &f.destination, MAX_ENTRIES)?;
    for d in &f.destination {
        validate_destination(d)?;
    }
    unique("destination", f.destination.iter().map(|d| d.id.as_str()))?;
    bounded("flows", &f.flow, MAX_ENTRIES)?;
    for fl in &f.flow {
        validate_flow(fl)?;
    }
    unique("flow", f.flow.iter().map(|fl| fl.id.as_str()))?;
    if let Some(m) = &f.mode {
        validate_mode(m)?;
    }
    bounded("limits", &f.limit, MAX_ENTRIES)?;
    for l in &f.limit {
        validate_limit(l)?;
    }
    unique("limit", f.limit.iter().map(|l| l.id.as_str()))?;
    if let Some(k) = &f.kill_switch {
        validate_kill_switch(k, f.level)?;
    }
    if let Some(w) = &f.waivers {
        if let Some(d) = w.max_days {
            if d == 0 || d > MAX_WAIVER_MAX_DAYS {
                return Err(invalid(format!("waivers.max_days must be between 1 and {MAX_WAIVER_MAX_DAYS}")));
            }
        }
        if let Some(s) = &w.file_sha256 {
            hex64("waivers.file_sha256", s)?;
        }
    }
    validate_waivers(&f.waiver, f.waivers.as_ref().and_then(|w| w.max_days).unwrap_or(DEFAULT_WAIVER_MAX_DAYS))?;
    let (crypto_policy, crypto_rules) = match &f.crypto {
        Some(c) => validate_crypto(c)?,
        None => (None, None),
    };
    if let Some(org) = &org {
        // The engine decides by the org's part as well, but where a
        // destination leads, its server names, the crypto settings and who
        // may use the kill switch have no second reading (U10b-9).
        if let Some(r) = super::resolve::beyond_org(org, &f).first() {
            return Err(invalid(format!(
                "the policy goes beyond the org policy in resolved_from: {r}; resolve the org and project files again"
            )));
        }
    }
    if let Some(d) = &f.discovery {
        validate_discovery(d)?;
    }
    Ok(DataPolicy { sha256, file: f, crypto_policy, crypto_rules, org, globs })
}

// ---------------------------------------------------------------------------
// Published JSON Schema

/// The schema of both document kinds (`schemas/aegisq-policy.v2.schema.json`),
/// for tools that check data policies without AegisQ. TOML dates appear as
/// `YYYY-MM-DD` strings. `[[crypto.rule]]` entries refer to the v1 rule
/// definitions, copied in from the rule-file schema.
pub fn schema() -> String {
    let mut g = SchemaSettings::draft2020_12().for_deserialize().into_generator();
    let policy = g.subschema_for::<PolicyFile>();
    let waivers = g.subschema_for::<WaiverFile>();
    let mut defs = g.take_definitions(true);
    // The v1 rule definitions, unchanged, so a crypto rule validates exactly
    // as a rule in a v1 file does.
    let v1: serde_json::Value = serde_json::from_str(&rules::rules_schema()).expect("the v1 rule schema is JSON");
    for (name, def) in v1["$defs"].as_object().expect("the v1 rule schema has $defs") {
        if let Some(existing) = defs.get(name) {
            assert_eq!(existing, def, "definition {name} differs between the v1 rule schema and the data-policy schema");
        }
        defs.insert(name.clone(), def.clone());
    }
    let rule_items = defs.get_mut("Crypto").and_then(|c| c.pointer_mut("/properties/rule")).expect("Crypto.rule is in the schema");
    *rule_items = serde_json::json!({
        "description": "As [[rule]] in a v1 rule file (aegisq-policy-rules.v1); aegisq.private-key is still built in.",
        "type": "array",
        "maxItems": rules::MAX_RULES,
        "items": { "$ref": "#/$defs/Rule" }
    });
    let root = serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "AegisQ data policy, schema_version 2 (experimental, UNREVIEWED)",
        "description": "The TOML documents read by `aegisq policy lint`, `resolve` and `test` (feature experimental-data-policy), \
            described as JSON (TOML dates as YYYY-MM-DD strings): a data policy (kind aegisq-policy) or an org-pinned waiver \
            file (kind aegisq-policy-waivers). Unknown keys are rejected. AegisQ checks more than this schema can say \
            (exact hosts, id references, dates in order, waiver placement). Generated from the Rust types; outside the \
            stability contract until reviewed.",
        "oneOf": [policy, waivers],
        "$defs": defs,
    });
    serde_json::to_string_pretty(&root).expect("a schema serialises") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_are_exact() {
        for ok in ["api.example.invalid:443", "llm.internal.corp.invalid:8443/v1", "10.0.0.1:443", "[::1]:8443", "[2001:db8::1]:443/x"] {
            assert!(valid_endpoint(ok), "{ok}");
        }
        for bad in [
            "*.example.invalid:443",
            "api.example.invalid",
            "https://api.example.invalid:443",
            "user@api.example.invalid:443",
            "API.example.invalid:443",
            "api.example.invalid:0",
            "api.example.invalid:65536",
            "api.example.invalid:443/v1/*",
            "api.example.invalid:443/v1?x",
            "[::1]",
            "[::1]x:443",
            "api..example:443",
            "-a.example:443",
            "",
        ] {
            assert!(!valid_endpoint(bad), "{bad}");
        }
    }

    #[test]
    fn retention_windows_and_byte_counts_parse() {
        assert_eq!(Retention::parse("days:30"), Ok(Retention::Days(30)));
        assert!(Retention::parse("days:").is_err());
        assert!(Retention::parse("days:123456").is_err());
        assert!(Retention::parse("forever").is_err());
        #[derive(Deserialize)]
        struct W {
            w: Window,
            b: ByteCount,
        }
        let w: W = toml::from_str("w = \"1h\"\nb = \"50MB\"").unwrap();
        assert_eq!((w.w.seconds, w.b.0), (3600, 50_000_000));
        for bad in [
            "w = \"0h\"\nb = 1",
            "w = \"32d\"\nb = 1",
            "w = \"h\"\nb = 1",
            "w = \"1h\"\nb = 0",
            "w = \"1h\"\nb = \"5 MB\"",
            "w = \"1h\"\nb = -3",
        ] {
            assert!(toml::from_str::<W>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn principals_are_checked() {
        assert!(principal("x", "spiffe://corp/ns/a/sa/b").is_ok());
        assert!(principal("x", "oidc:security-oncall@corp.invalid").is_ok());
        for bad in ["spiffe://", "spiffe:///x", "corp/agent", "oidc:", "oidc:a b", "spiffe://corp/*"] {
            assert!(principal("x", bad).is_err(), "{bad}");
        }
    }
}
