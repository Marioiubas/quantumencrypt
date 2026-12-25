//! Policy as code: declarative rules evaluated over assessed findings
//! (`aegisq policy check`).
//!
//! ```toml
//! schema_version = 1
//! name = "Archive key transport"
//!
//! [[rule]]
//! id = "archive-rsa-key-transport"
//! description = "No RSA key transport in scope Archive after 2027-06-30"
//! scope = "Archive*"                       # glob over the policy scope name
//! match = { family = ["rsa"], usage = ["key-establishment"] }
//! after = 2027-06-30                       # deadline; violations only after it
//! severity = "high"
//! source = "https://example.org/standard"  # a link for people; never fetched
//! ```
//!
//! The format is data only: no includes, URLs that are fetched, file reads,
//! expressions or code. Unknown keys are rejected, the file is capped at
//! [`MAX_RULES_BYTES`], and every list and string is bounded.
//!
//! A `deny` rule (the default action) makes every finding it matches a
//! violation once its `after` deadline has passed (before that the match is
//! *pending*). A `waive` rule exempts the findings it matches from deny
//! rules, optionally `until` a date. Suppressed findings (`aegisq:ignore`)
//! are listed but are not violations.
//!
//! Private-key findings are always a violation of the built-in rule
//! [`PRIVATE_KEY_RULE_ID`], whatever the rules, the date, or a suppression
//! say. No rule can waive them: a waive rule that names key material is
//! rejected when the file is loaded, and no waiver or suppression is applied
//! to a private-key finding when rules are evaluated.
//!
//! Evaluation output names findings by location, asset, algorithm and
//! fingerprint only; it never copies a finding's evidence or notes.
//!
//! # AI assets (feature `ai`; experimental, UNREVIEWED)
//!
//! With the `ai` feature (aegisq-cli's `experimental-ai`), a rule file may
//! also match the AI assets of a report written by `aegisq scan --ai`
//! (docs/design/aibom.md, section 6):
//!
//! ```toml
//! [ai]
//! approved_hosts = ["ai-gateway.internal.example"]   # exact hosts only
//! approved_mcp_servers = ["@modelcontextprotocol/server-github"]
//!
//! [[rule]]
//! id = "ai.no-direct-provider"
//! description = "Code reaches AI providers only through the gateway"
//! paths = ["src/**"]
//! match = { asset = ["ai-endpoint"], approved = false }
//! severity = "high"
//! ```
//!
//! A rule matches AI assets only when its `match.asset` names an AI kind or
//! it uses one of the AI keys (`provider`, `host`, `route`, `approved`);
//! every other rule matches cryptographic findings only, exactly as before,
//! so a 1.x rule file means the same whether or not a report has AI assets.
//! A rule cannot match both, and `scope` (a crypto assessment) cannot be
//! used on an AI rule. Approval lists hold exact names: a wildcard or
//! pattern is refused when the file is loaded.
//!
//! Every `ai-credential` asset is a violation of the built-in rule
//! [`AI_CREDENTIAL_RULE_ID`] whenever the report carries AI assets. An inline
//! `aegisq:ignore` never clears it. Only a waive rule whose `match.asset`
//! names `ai-credential` explicitly, with `paths` and an `until` date (for
//! test fixtures), exempts one, and only until that date.
//!
//! Without the `ai` feature none of these keys exist: a rule file that uses
//! them is refused (an unknown key or value), as AegisQ 1.0 refuses it.

use crate::beside::beside;
use crate::config::{impossible_path, toml_message, unlikely_path};
use crate::evidence::{EvidenceCoverage, PolicyOrigin};
use crate::risk::{AssessedFinding, Priority};
use aegisq_core::recognised::{named, recognised};
use aegisq_core::untrusted::{json_document, safe_field};
use aegisq_core::{AiAsset, AiKind, AiRoute, Algorithm, AssetKind, Family, KeyMaterialKind, McpTransport, QuantumStatus, Usage};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use schemars::generate::SchemaSettings;
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use time::{Date, Month};

/// Version of the rule file format (`schema_version = 1`).
pub const RULES_SCHEMA_VERSION: u32 = 1;
/// Major version of the `policy check` JSON output.
pub const CHECK_SCHEMA_VERSION: &str = "1";
/// The `format` field of the `policy check` JSON output.
pub const CHECK_FORMAT: &str = "aegisq-policy-check";
/// Rule files larger than this are refused before they are parsed.
pub const MAX_RULES_BYTES: usize = 1024 * 1024;
/// At most this many `[[rule]]` entries.
pub const MAX_RULES: usize = 4096;
/// At most this many values in one list (`paths`, `family`, ...).
pub const MAX_LIST: usize = 256;
/// At most this many entries (a rule matching a finding) in one evaluation.
pub const MAX_ENTRIES: usize = 500_000;
/// At most this many bytes of text in all entries together: each is written
/// out with its rule's description and its finding.
pub const MAX_ENTRY_BYTES: usize = 256 * 1024 * 1024;
/// At most this many steps of matching in one evaluation (see [`Looks`]). A
/// step is about 5 ns for ordinary patterns, and up to 10 ns for the slowest
/// found (a release build, measured), so this is one minute or two at most.
/// It is a count, not a time, so what is refused does not depend on the
/// machine.
pub const MAX_STEPS: u64 = 10_000_000_000;
/// The built-in rule that makes every private-key finding a violation.
pub const PRIVATE_KEY_RULE_ID: &str = "aegisq.private-key";
const PRIVATE_KEY_DESCRIPTION: &str =
    "Private key material in the scanned files is always a violation; no rule, date or suppression can waive it";
/// The built-in rule that makes every AI credential found by
/// `aegisq scan --ai` a violation (feature `ai`).
pub const AI_CREDENTIAL_RULE_ID: &str = "aegisq.ai-credential";
const AI_CREDENTIAL_DESCRIPTION: &str = "An AI provider credential in the scanned files is always a violation; no inline \
     suppression clears it, only a path waiver with an until date (experimental, UNREVIEWED)";
/// Rule ids with this prefix belong to AegisQ.
const RESERVED_PREFIX: &str = "aegisq.";
const MAX_ID: usize = 64;
const MAX_SHORT: usize = 256;
const MAX_TEXT: usize = 4096;
const MAX_URL: usize = 2048;
const MAX_REASON: usize = 200;

// ---------------------------------------------------------------------------
// The file format, as parsed

/// A policy rule file for `aegisq policy check` (TOML).
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "RuleFile")]
struct RawRuleFile {
    /// Version of the rule file format. Always 1.
    #[schemars(extend("const" = 1))]
    schema_version: u32,
    /// A name for the rule set, shown in every output.
    #[serde(default)]
    name: Option<String>,
    /// What the rule set is for.
    #[serde(default)]
    description: Option<String>,
    /// The rules, in any order.
    #[serde(default)]
    #[schemars(length(max = 4096))]
    rule: Vec<RawRule>,
    /// Exact approved AI hosts and MCP servers (feature `ai`; experimental).
    #[cfg(feature = "ai")]
    #[serde(default)]
    #[schemars(skip)]
    ai: Option<RawAi>,
}

/// `[ai]`: what AI rules call approved. Exact names only: no wildcard or
/// pattern of any kind is accepted (docs/design/aibom.md, section 6).
#[cfg(feature = "ai")]
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "AiApprovals")]
struct RawAi {
    /// Exact host names (lower case; no wildcard, scheme, port or path) of approved AI endpoints, such as the AI gateway.
    #[serde(default)]
    #[schemars(length(max = 256), inner(regex(pattern = r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")))]
    approved_hosts: Option<Vec<String>>,
    /// Exact package names of approved MCP servers.
    #[serde(default)]
    #[schemars(length(max = 256))]
    approved_mcp_servers: Option<Vec<String>>,
}

/// One rule. `id` and `description` are required; a deny rule also needs a
/// `severity`, and every rule needs at least one of `scope`, `paths` and
/// `match`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Rule")]
struct RawRule {
    /// Unique identifier: 1-64 of `A-Z a-z 0-9 . _ -`, starting with a letter or digit. `aegisq.*` is reserved.
    #[schemars(length(min = 1, max = 64), regex(pattern = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"))]
    id: String,
    /// What the rule requires, for people.
    #[schemars(length(min = 1))]
    description: String,
    /// `deny` (default): matching findings are violations. `waive`: matching findings are exempt from deny rules.
    #[serde(default)]
    action: Action,
    /// Glob over the name of the policy scope (`aegisq.toml` `[[scope]]`) a finding fell into, case-insensitive. A finding outside every scope never matches.
    #[serde(default)]
    scope: Option<String>,
    /// Globs over the finding's path relative to the scan root; any may match.
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    paths: Option<Vec<String>>,
    /// What the finding must be. Every key given must match; within a key, any value may.
    #[serde(default, rename = "match")]
    matcher: Option<RawMatch>,
    /// Deny rules: the deadline. Matches are violations only on dates after it, and pending until then.
    #[serde(default)]
    after: Option<RuleDate>,
    /// Waive rules: the last date on which the waiver applies.
    #[serde(default)]
    until: Option<RuleDate>,
    /// Deny rules: the severity of a violation (required).
    #[serde(default)]
    severity: Option<Priority>,
    /// A link to the source of the rule, for people (http or https). Never fetched.
    #[serde(default)]
    source: Option<String>,
    /// When the source was read.
    #[serde(default)]
    retrieved: Option<RuleDate>,
    /// The sentence of the source the rule is based on.
    #[serde(default)]
    quote: Option<String>,
    /// Who checked the rule against its source. Filled in by a person, never by a tool.
    #[serde(default)]
    verified_by: Option<String>,
}

/// What a rule matches. Keys left out match anything.
#[derive(Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Match")]
struct RawMatch {
    /// Kind of asset. `key-material` means private and public keys.
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    asset: Option<Vec<AssetSelector>>,
    /// Algorithm family, as in the JSON report (`rsa`, `ecdh`, `ml-kem`, ...). Certificates match on their signature and key algorithms.
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    family: Option<Vec<Family>>,
    /// Globs over the algorithm name (`RSA-2048`, `ECDSA-P256`, `RSA*`), case-insensitive.
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    algorithm: Option<Vec<String>>,
    /// Effective quantum status, as in the JSON report (`quantum-vulnerable`, `hybrid`, ...).
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    status: Option<Vec<QuantumStatus>>,
    /// What the cryptography is used for (`key-establishment`, `authentication`, ...).
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    usage: Option<Vec<Usage>>,
    /// AI assets: globs over the attributed provider (`openai`, `anthropic`, ...), case-insensitive.
    #[cfg(feature = "ai")]
    #[serde(default)]
    #[schemars(skip)]
    provider: Option<Vec<String>>,
    /// AI assets: globs over the normalised endpoint host, case-insensitive.
    #[cfg(feature = "ai")]
    #[serde(default)]
    #[schemars(skip)]
    host: Option<Vec<String>>,
    /// AI SDK clients: where the client sends requests (`default-provider`, `gateway`, `provider`, `other-host`, `unresolved`).
    #[cfg(feature = "ai")]
    #[serde(default)]
    #[schemars(skip)]
    route: Option<Vec<AiRoute>>,
    /// AI assets: whether the endpoint host or MCP server is in the file's `[ai]` approved lists.
    #[cfg(feature = "ai")]
    #[serde(default)]
    #[schemars(skip)]
    approved: Option<bool>,
}

/// What a rule does with the findings it matches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    /// Matching findings are violations (after the deadline, if any).
    #[default]
    Deny,
    /// Matching findings are exempt from deny rules (until the expiry, if any).
    Waive,
}

/// Kinds of asset a rule can match.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum AssetSelector {
    Algorithm,
    Certificate,
    Protocol,
    /// Private and public keys.
    KeyMaterial,
    PrivateKey,
    PublicKey,
    Library,
    #[cfg(feature = "ai")]
    #[schemars(skip)]
    AiSdk,
    #[cfg(feature = "ai")]
    #[schemars(skip)]
    AgentFramework,
    #[cfg(feature = "ai")]
    #[schemars(skip)]
    VectorDb,
    #[cfg(feature = "ai")]
    #[schemars(skip)]
    McpServer,
    #[cfg(feature = "ai")]
    #[schemars(skip)]
    AiEndpoint,
    #[cfg(feature = "ai")]
    #[schemars(skip)]
    AiModel,
    #[cfg(feature = "ai")]
    #[schemars(skip)]
    AiCredential,
}

impl AssetSelector {
    /// The AI kind the selector names, if it names one.
    fn ai_kind(self) -> Option<AiKind> {
        match self {
            #[cfg(feature = "ai")]
            AssetSelector::AiSdk => Some(AiKind::AiSdk),
            #[cfg(feature = "ai")]
            AssetSelector::AgentFramework => Some(AiKind::AgentFramework),
            #[cfg(feature = "ai")]
            AssetSelector::VectorDb => Some(AiKind::VectorDb),
            #[cfg(feature = "ai")]
            AssetSelector::McpServer => Some(AiKind::McpServer),
            #[cfg(feature = "ai")]
            AssetSelector::AiEndpoint => Some(AiKind::AiEndpoint),
            #[cfg(feature = "ai")]
            AssetSelector::AiModel => Some(AiKind::AiModel),
            #[cfg(feature = "ai")]
            AssetSelector::AiCredential => Some(AiKind::AiCredential),
            _ => None,
        }
    }

    fn matches(self, asset: &AssetKind) -> bool {
        match (self, asset) {
            (AssetSelector::Algorithm, AssetKind::Algorithm)
            | (AssetSelector::Certificate, AssetKind::Certificate(_))
            | (AssetSelector::Protocol, AssetKind::Protocol(_))
            | (AssetSelector::KeyMaterial, AssetKind::KeyMaterial { .. })
            | (AssetSelector::Library, AssetKind::Library(_)) => true,
            (AssetSelector::PrivateKey, AssetKind::KeyMaterial { kind, .. }) => *kind == KeyMaterialKind::PrivateKey,
            (AssetSelector::PublicKey, AssetKind::KeyMaterial { kind, .. }) => *kind == KeyMaterialKind::PublicKey,
            _ => false,
        }
    }

    /// Whether the selector can select private-key findings.
    fn covers_private_keys(self) -> bool {
        matches!(self, AssetSelector::KeyMaterial | AssetSelector::PrivateKey)
    }
}

/// A calendar date in a rule file: a TOML local date (`2027-06-30`) or a
/// string of the same form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RuleDate(Date);

impl<'de> Deserialize<'de> for RuleDate {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        const EXPECTED: &str = "expected a date YYYY-MM-DD (a TOML local date, or a string), without a time or offset";
        match toml::Value::deserialize(d)? {
            toml::Value::Datetime(dt) => match (dt.date, dt.time, dt.offset) {
                (Some(day), None, None) => {
                    let month = Month::try_from(day.month).map_err(|_| D::Error::custom(EXPECTED))?;
                    Date::from_calendar_date(i32::from(day.year), month, day.day)
                        .map(RuleDate)
                        .map_err(|_| D::Error::custom("the date is not a calendar date"))
                }
                _ => Err(D::Error::custom(EXPECTED)),
            },
            // parse_date's message quotes its input; this one does not.
            toml::Value::String(s) => parse_date(&s).map(RuleDate).map_err(|_| D::Error::custom(EXPECTED)),
            _ => Err(D::Error::custom(EXPECTED)),
        }
    }
}

impl JsonSchema for RuleDate {
    fn schema_name() -> Cow<'static, str> {
        "Date".into()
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

/// Parse a date written `YYYY-MM-DD`.
pub fn parse_date(s: &str) -> Result<Date, String> {
    let bad = || format!("{s:?} is not a date of the form YYYY-MM-DD");
    let b = s.as_bytes();
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' || !digits(0..4) || !digits(5..7) || !digits(8..10) {
        return Err(bad());
    }
    let year: i32 = s[0..4].parse().map_err(|_| bad())?;
    let month: u8 = s[5..7].parse().map_err(|_| bad())?;
    let day: u8 = s[8..10].parse().map_err(|_| bad())?;
    let month = Month::try_from(month).map_err(|_| bad())?;
    Date::from_calendar_date(year, month, day).map_err(|_| format!("{s:?} is not a calendar date"))
}

/// A date as `YYYY-MM-DD`.
pub fn format_date(d: Date) -> String {
    format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
}

// ---------------------------------------------------------------------------
// Loaded rules

/// Why a rule file could not be used.
#[derive(Debug, thiserror::Error)]
pub enum RulesError {
    #[error("cannot read policy rule file {0}: {1}")]
    Io(String, std::io::Error),
    #[error("policy rule file is larger than {limit} bytes")]
    TooLarge { limit: usize },
    #[error("--policy-sha256 must be 64 hexadecimal digits, got {0:?}")]
    BadDigest(String),
    #[error("the policy rule file's SHA-256 is {actual}, not {expected} (--policy-sha256); nothing was evaluated")]
    Digest { expected: String, actual: String },
    #[error("invalid policy rule file: {0}")]
    Parse(String),
    #[error("invalid policy rule file: {0}")]
    Invalid(String),
    #[error(
        "the rules match the findings more than {MAX_ENTRIES} times, or with more than {MAX_ENTRY_BYTES} bytes of text; \
         nothing was decided (narrow the rules, or check parts of the tree on their own)"
    )]
    TooManyEntries,
    #[error(
        "matching the rules against the findings takes more than {MAX_STEPS} steps; nothing was decided \
         (use fewer or simpler patterns, or check parts of the tree on their own)"
    )]
    TooMuchWork,
}

/// A validated rule.
#[derive(Debug, Clone)]
pub struct Rule {
    pub id: String,
    pub description: String,
    pub action: Action,
    /// Deny rules only.
    pub severity: Option<Priority>,
    pub scope: Option<String>,
    pub paths: Vec<String>,
    /// Deny rules: violations only on dates after this one.
    pub after: Option<Date>,
    /// Waive rules: the last date the waiver applies.
    pub until: Option<Date>,
    pub source: Option<String>,
    pub retrieved: Option<Date>,
    pub quote: Option<String>,
    pub verified_by: Option<String>,
    /// The patterns of `match.algorithm`.
    algorithm: Vec<String>,
    /// Deny rules: what the names in `match.algorithm` are in AegisQ's own
    /// spelling (`SHA-1` for `SHA1`), in lower case. A finding of all the
    /// names of one entry is one the rule names.
    readings: Vec<Vec<String>>,
    criteria: Criteria,
}

#[derive(Debug, Clone, Default)]
struct Criteria {
    scope: Option<Patterns>,
    paths: Option<Patterns>,
    asset: Vec<AssetSelector>,
    family: Vec<Family>,
    algorithm: Option<Patterns>,
    status: Vec<QuantumStatus>,
    usage: Vec<Usage>,
    /// The rule matches AI assets (and never cryptographic findings).
    targets_ai: bool,
    ai_kinds: Vec<AiKind>,
    provider: Option<Patterns>,
    host: Option<Patterns>,
    route: Vec<AiRoute>,
    approved: Option<bool>,
}

/// The patterns of one key of a rule.
#[derive(Debug, Clone)]
struct Patterns {
    /// Those that `globset` looks up in a table.
    plain: GlobSet,
    /// Those it runs as regular expressions.
    open: GlobSet,
    /// The steps `open` takes for each byte of a text ([`rate`]).
    rate: u64,
    /// What a text starts with that one of `open` matches: `src/a/` for
    /// `src/a/*.py`. A rule file for a large tree has a rule or more for each
    /// directory, and most paths are in another one.
    heads: Vec<String>,
    /// The same for `plain`: `src/a/` for `src/a/**`.
    plain_heads: Vec<String>,
}

impl Patterns {
    /// The steps of a look at `plain`. The search for what a text starts with
    /// is the slow part of it (measured: 1.6 us, and 0.1 us for the rest). It
    /// runs for a text that has none of `plain_heads` only beside a pattern
    /// such as `*.rs`, which has to be tried on every text.
    fn table_steps(&self) -> u64 {
        let any = |empty: bool| self.plain_heads.iter().any(|h| h.is_empty() == empty);
        if any(true) && any(false) {
            300
        } else {
            LOOK_STEPS
        }
    }
}

/// Whether a pattern that starts with one of `heads` can match `text`. A
/// backslash is a separator to `globset` on some systems.
fn may_match(heads: &[String], text: &str) -> bool {
    heads.iter().any(|h| text.starts_with(h.as_str())) || (!heads.is_empty() && text.contains('\\'))
}

/// Whether `globset` looks `pattern` up in a table: exact text with at most
/// one `*` or `**`, at one end.
fn is_plain(pattern: &str) -> bool {
    let open = |s: &str| s.contains(['*', '?', '[', ']', '{', '}', '\\']);
    let front = pattern.strip_prefix("**/").or_else(|| pattern.strip_prefix('*'));
    let back = pattern.strip_suffix("/**").or_else(|| pattern.strip_suffix('*'));
    [Some(pattern), front, back].into_iter().flatten().any(|rest| !open(rest))
}

/// The steps that `patterns`, run together as one regular expression, take
/// for each byte of a text.
///
/// The engine builds a table of states as it goes, and then takes one look-up
/// for each byte. That fails when there is too much to remember: which of the
/// texts before a `*` inside a pattern have been seen, and where a `?` or a
/// class after a `*` began. Then it follows every place of every pattern at
/// each byte. Measured with globset 0.4 (V11-6): 7 ns a byte for one pattern
/// such as `**/vendor/*.rs`, 20 for four of them, and 1 to 9 for each byte and
/// character of the patterns once the table fails, with 600 more for `?`.
fn rate(patterns: &[&str]) -> u64 {
    let characters: u64 = patterns.iter().map(|p| p.len() as u64).sum();
    let (mut memory, mut single) = (0, false);
    for p in patterns {
        let mut star = false;
        let inner = p.trim_matches('*');
        star |= inner.len() < p.len() && p.starts_with('*');
        let mut last = ' ';
        for c in inner.chars() {
            match c {
                '*' => {
                    memory += u64::from(last != '*');
                    star = true;
                }
                '?' | '[' if star => {
                    memory += 1;
                    single = true;
                }
                _ => {}
            }
            last = c;
        }
    }
    if memory <= 10 {
        patterns.len() as u64 + 1
    } else if single {
        100 + 2 * characters
    } else {
        characters
    }
}

/// Which key of a rule a pattern belongs to.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    Scope,
    Algorithm,
    Provider,
    Host,
}

/// The patterns looked at in one evaluation, so that a text is matched once
/// against a rule however many findings share it, and the steps this took.
/// Past [`MAX_STEPS`] nothing matches any more and `over` is set; the
/// evaluation is then an error, never a result.
struct Looks<'a> {
    rules: usize,
    limit: u64,
    steps: u64,
    /// The path matched last, with each rule's answer: the findings are
    /// evaluated in the order of their paths.
    path: (&'a str, Vec<Option<bool>>),
    /// The answers for names, of which there are few. Those after the first
    /// [`MAX_REMEMBERED`] are matched, and counted, each time.
    names: HashMap<(Key, &'a str), Vec<Option<bool>>>,
    /// The answers for the algorithms of a finding ([`Subjects`]), which most
    /// findings share with others. Limited like `names`.
    subjects: HashMap<usize, Vec<Option<bool>>>,
}

const MAX_REMEMBERED: usize = 4096;
/// The steps of a rule that looks at a finding, patterns aside.
const RULE_STEPS: u64 = 10;
/// The steps of a look at a text, however short it is, and of one that is
/// remembered.
const LOOK_STEPS: u64 = 50;
const HEAD_STEPS: u64 = 5;
const REMEMBERED_STEPS: u64 = 10;

impl<'a> Looks<'a> {
    fn new(rules: usize) -> Self {
        Looks { rules, limit: MAX_STEPS, steps: 0, path: ("", vec![None; rules]), names: HashMap::new(), subjects: HashMap::new() }
    }

    fn over(&self) -> bool {
        self.steps > self.limit
    }

    /// Count `n` steps; whether the evaluation may go on.
    fn step(&mut self, n: u64) -> bool {
        self.steps = self.steps.saturating_add(n);
        !self.over()
    }

    fn look(&mut self, p: &Patterns, text: &str) -> bool {
        let n = text.len() as u64 + 1;
        // The starts are compared first, which for most of them is one look.
        if !self.step(HEAD_STEPS + n / 8 + (p.heads.len() + p.plain_heads.len()) as u64) {
            return false;
        }
        (may_match(&p.plain_heads, text) && self.step(p.table_steps() + n) && p.plain.is_match(text))
            || (may_match(&p.heads, text) && self.step(LOOK_STEPS + n.saturating_mul(p.rate)) && p.open.is_match(text))
    }

    fn path(&mut self, rule: usize, p: &Patterns, path: &'a str) -> bool {
        if self.path.0 != path {
            self.path.0 = path;
            self.path.1.fill(None);
        }
        if let Some(known) = self.path.1[rule] {
            return known;
        }
        let answer = self.look(p, path);
        self.path.1[rule] = Some(answer);
        answer
    }

    fn name(&mut self, rule: usize, key: Key, p: &Patterns, name: &'a str) -> bool {
        if !self.step(REMEMBERED_STEPS) {
            return false;
        }
        if let Some(known) = self.names.get(&(key, name)).and_then(|answers| answers[rule]) {
            return known;
        }
        let answer = self.look(p, name);
        if self.names.len() < MAX_REMEMBERED || self.names.contains_key(&(key, name)) {
            self.names.entry((key, name)).or_insert_with(|| vec![None; self.rules])[rule] = Some(answer);
        }
        answer
    }

    fn subject(&self, rule: usize, subject: &Subject) -> Option<bool> {
        self.subjects.get(&subject.id).and_then(|answers| answers[rule])
    }

    fn remember(&mut self, rule: usize, subject: &Subject, answer: bool) {
        if self.subjects.len() < MAX_REMEMBERED || self.subjects.contains_key(&subject.id) {
            self.subjects.entry(subject.id).or_insert_with(|| vec![None; self.rules])[rule] = Some(answer);
        }
    }
}

/// The approved lists of a rule file's `[ai]` table: exact, lower-case
/// hosts and exact MCP server package names.
#[derive(Debug, Clone, Default)]
struct Approvals {
    hosts: BTreeSet<String>,
    mcp_servers: BTreeSet<String>,
}

impl Approvals {
    fn host_approved(&self, host: &str) -> bool {
        self.hosts.contains(&host.to_ascii_lowercase())
    }

    /// Whether `a` is approved, where approval means something for its kind:
    /// an endpoint by its host, an MCP server by its package when it runs a
    /// command (and by the host of an address beside it) and by its remote
    /// host otherwise, an SDK client by its base URL host when it has one. `None` for every other asset, which an
    /// `approved` key then never matches. A package name read without the
    /// registry it comes from (the launcher is given by its path, another
    /// index is set) may stand for any package, so it approves nothing.
    fn approved(&self, a: &AiAsset) -> Option<bool> {
        let host = a.endpoint.as_ref().map(|e| e.host.as_str());
        match a.kind {
            AiKind::AiEndpoint => Some(self.host_approved(host.unwrap_or(&a.name))),
            AiKind::McpServer => {
                let certain = a.ecosystem.is_some() || a.pinned.is_none();
                let package = certain && a.package.as_deref().is_some_and(|p| self.mcp_servers.contains(p));
                let remote = a.command.is_none() && a.transport != Some(McpTransport::Stdio);
                Some(match host {
                    Some(h) => (package || remote) && self.host_approved(h),
                    None => package,
                })
            }
            AiKind::AiSdk => host.map(|h| self.host_approved(h)),
            _ => None,
        }
    }
}

/// The algorithms a finding is about: its primary algorithm and, for a
/// certificate, its signature and public-key algorithms.
fn algorithms(f: &AssessedFinding) -> Vec<&Algorithm> {
    let mut out: Vec<&Algorithm> = f.finding.algorithm.iter().collect();
    if let AssetKind::Certificate(c) = &f.finding.asset {
        out.extend(c.signature_algorithm.iter().chain(c.public_key_algorithm.iter()));
    }
    out
}

/// What a protocol of another tool's CBOM offers. A scan of AegisQ's own has
/// a finding for each algorithm that a protocol offers; a CBOM names them in
/// the protocol alone.
fn offered(f: &AssessedFinding) -> &[String] {
    match &f.finding.asset {
        AssetKind::Protocol(p) if f.finding.detector == CBOM_DETECTOR => &p.offered,
        _ => &[],
    }
}

/// The detector of findings read from a CBOM.
pub const CBOM_DETECTOR: &str = "cbom";

/// An algorithm that this taxonomy recognises in the name or the OID of one
/// of a finding's algorithms.
#[derive(Debug)]
struct Part {
    family: Family,
    name: String,
    kind: PartKind,
}

/// Where a [`Part`] is from, which decides what a waiver has to name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PartKind {
    /// The name, which says nothing else: the same letters and digits
    /// (`AES-128-GCM` for `AES128-GCM`). Or the OID, when no name says it.
    Spelling,
    /// The name, which says more (`RSA` and `SHA-1` in `SHA1withRSA`).
    Name,
    /// The OID.
    Oid,
    /// The name with what stands beside it ([`beside()`]).
    Beside,
    /// For deny rules alone: what the parts say already.
    Said,
}

/// What an algorithm of a report says.
#[derive(Debug)]
struct Seen {
    parts: Vec<Part>,
    /// What stands beside the name makes it another one (`RSA` with 1024 is
    /// RSA-1024), so a waiver has to name that one and not the bare name.
    replaced: bool,
}

/// The parts of every algorithm of a report, so that each is classified once.
#[derive(Default)]
struct Parts<'a>(HashMap<Named<'a>, Seen>);

/// An algorithm by name, family, OID and what a CBOM says beside the name, or
/// a name alone.
type Named<'a> = (&'a str, Option<Family>, Option<&'a str>, [Option<&'a str>; 3]);

fn key<'a>(f: &AssessedFinding, a: &'a Algorithm) -> Named<'a> {
    // Every name of AegisQ's own says all that its fields do.
    let from_cbom = f.finding.detector == CBOM_DETECTOR;
    let fields = [&a.parameter_set, &a.curve, &a.mode].map(|v| v.as_deref().filter(|_| from_cbom));
    (a.name.as_str(), Some(a.family), a.oid.as_deref(), fields)
}

impl<'a> Parts<'a> {
    fn of(findings: impl IntoIterator<Item = &'a AssessedFinding>) -> Self {
        let mut all = Parts::default();
        for f in findings {
            for a in algorithms(f) {
                all.0.entry(key(f, a)).or_insert_with(|| parts(a, f.finding.detector == CBOM_DETECTOR));
            }
            for name in offered(f) {
                let named = || named(name).into_iter().filter(understood);
                let part = |a: Algorithm| Part { family: a.family, name: a.name, kind: PartKind::Name };
                all.0
                    .entry((name.as_str(), None, None, [None; 3]))
                    .or_insert_with(|| Seen { parts: named().map(part).collect(), replaced: false });
            }
        }
        all
    }
}

/// The names of a finding's algorithms, and of what it offers.
fn names_of(f: &AssessedFinding) -> Vec<Named<'_>> {
    let own = algorithms(f).into_iter().map(|a| key(f, a));
    own.chain(offered(f).iter().map(|n| (n.as_str(), None, None, [None; 3]))).collect()
}

/// All that a rule can look at in the algorithms of a finding. The findings
/// of one report have few of these, and each rule answers once for each.
struct Subject<'a> {
    id: usize,
    /// Each name of the report, with its family there if it is that of an
    /// algorithm of the finding, and with what is recognised in it.
    names: Vec<(&'a str, Option<Family>, &'a Seen)>,
    /// Every algorithm of `names`, once.
    every: Vec<(Family, &'a str)>,
    /// The families of every name in `every`, by the name in lower case.
    families: HashMap<String, Vec<Family>>,
}

impl<'a> Subject<'a> {
    fn new(id: usize, names: &[Named<'a>], parts: &'a Parts<'a>) -> Self {
        let names: Vec<_> = names.iter().filter_map(|key| Some((key.0, key.1, parts.0.get(key)?))).collect();
        let own = names.iter().filter_map(|(name, family, _)| Some(((*family)?, *name)));
        let recognised = names.iter().flat_map(|(_, _, seen)| &seen.parts).map(|p| (p.family, p.name.as_str()));
        let (mut every, mut families) = (Vec::new(), HashMap::<String, Vec<Family>>::new());
        for (family, name) in own.chain(recognised) {
            let of_name = families.entry(name.to_ascii_lowercase()).or_default();
            if !of_name.contains(&family) {
                of_name.push(family);
                every.push((family, name));
            }
        }
        Subject { id, names, every, families }
    }

    /// What is recognised beside the names of the report.
    fn recognised(&self) -> Vec<String> {
        let parts = self.names.iter().flat_map(|(_, _, seen)| &seen.parts).filter(|p| p.kind != PartKind::Said);
        let mut out: Vec<String> = parts.map(|p| p.name.clone()).collect();
        out.sort();
        out.dedup();
        out
    }
}

/// The [`Subject`]s of a report, each once.
struct Subjects<'a> {
    parts: &'a Parts<'a>,
    ids: HashMap<Vec<Named<'a>>, usize>,
    list: Vec<Subject<'a>>,
}

impl<'a> Subjects<'a> {
    fn new(parts: &'a Parts<'a>) -> Self {
        Subjects { parts, ids: HashMap::new(), list: Vec::new() }
    }

    fn of(&mut self, f: &'a AssessedFinding) -> &Subject<'a> {
        let names = names_of(f);
        let id = match self.ids.get(&names) {
            Some(id) => *id,
            None => {
                let id = self.list.len();
                self.list.push(Subject::new(id, &names, self.parts));
                self.ids.insert(names, id);
                id
            }
        };
        &self.list[id]
    }
}

/// Not the name AegisQ gives to what it does not recognise.
fn understood(a: &Algorithm) -> bool {
    a.family != Family::Other || !a.name.starts_with("Unrecognised ")
}

/// What the name and the OID of `a` give, but for what `a` itself says, and
/// what its other fields add to the name when it is `from_cbom`.
fn parts(a: &Algorithm, from_cbom: bool) -> Seen {
    let found = recognised(a);
    let by_name = found.by_name.len();
    // The first of its family is `a` under the name it has here. The OID says
    // which that is only when the name says nothing.
    let first = if by_name == 0 { &found.by_oid } else { &found.by_name };
    let lead = first.iter().position(|r| r.family == a.family);
    // The curve half of `Hybrid-EC-MLKEM1024`, which no other hybrid names
    // apart.
    let half = |r: &Algorithm| a.family == Family::HybridKem && r.name == "EC";
    let alone = first.iter().filter(|r| understood(r) && !half(r)).count() == 1;
    // `rsa_2048` for RSA-2048, and not `SHA256withRSA`, which says more even
    // where nothing weak is recognised in the rest (U9A-1).
    let letters = |s: &str| s.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect::<String>();
    let own = letters(&a.name);
    let mut out: Vec<Part> = Vec::new();
    for (i, r) in found.by_name.iter().chain(&found.by_oid).enumerate() {
        let known = (r.family == a.family && r.name.eq_ignore_ascii_case(&a.name))
            || out.iter().any(|p| (p.family, &p.name) == (r.family, &r.name))
            || half(r)
            // An OID that only repeats the name: that of RSA beside RSA-2048.
            || (i >= by_name && found.by_name.iter().any(|n| n.family == r.family && n.name.starts_with(&r.name)));
        if !known && understood(r) {
            let kind = match () {
                _ if i >= by_name && by_name > 0 => PartKind::Oid,
                _ if lead == Some(i) && alone && (by_name == 0 || letters(&r.name) == own) => PartKind::Spelling,
                _ if i < by_name => PartKind::Name,
                _ => PartKind::Oid,
            };
            out.push(Part { family: r.family, name: r.name.clone(), kind });
        }
    }
    let Some(beside) = from_cbom.then_some(a).and_then(beside) else { return Seen { parts: out, replaced: false } };
    if beside.whole {
        // `AES-128` for `AES128` with the mode `gcm`: still named by a deny
        // rule on it.
        out.iter_mut().filter(|p| p.kind == PartKind::Spelling).for_each(|p| p.kind = PartKind::Said);
    }
    let kind = if beside.understood { PartKind::Said } else { PartKind::Beside };
    out.push(Part { family: a.family, name: beside.text, kind });
    for r in beside.algorithms.iter().filter(|r| understood(r)) {
        out.push(Part { family: r.family, name: r.name.clone(), kind: PartKind::Beside });
    }
    Seen { parts: out, replaced: beside.whole }
}

impl Rule {
    /// Whether the rule's criteria select `f` (dates aside). A rule that
    /// matches AI assets never matches a cryptographic finding.
    pub fn matches(&self, f: &AssessedFinding) -> bool {
        let parts = Parts::of([f]);
        let mut subjects = Subjects::new(&parts);
        self.selects(0, f, subjects.of(f), &mut Looks::new(1))
    }

    /// [`Rule::matches`] for the rule at `index` of its file.
    fn selects<'a>(&self, index: usize, f: &'a AssessedFinding, subject: &Subject<'a>, looks: &mut Looks<'a>) -> bool {
        self.selects_place(index, f, looks) && self.answer(index, subject, looks, Rule::names_one)
    }

    /// Whether this waive rule exempts `f`: it names every algorithm that the
    /// report has for it, and also everything else that is recognised in
    /// their names and OIDs. A waiver for ECDSA is none for the RSA-1024 key
    /// of a certificate that ECDSA signs, and one for RSA, or for `*RSA*`, is
    /// none for the SHA-1 in `SHA1withRSA`, and one for `SHA*` none for the
    /// RSA; one that gives that name in full is. One for `RSA-4096` is none
    /// for that name with the size 1024 beside it.
    fn waives<'a>(&self, index: usize, f: &'a AssessedFinding, subject: &Subject<'a>, looks: &mut Looks<'a>) -> bool {
        self.selects_place(index, f, looks) && self.answer(index, subject, looks, Rule::names_all)
    }

    /// `question` of the algorithms, asked once for each subject. A rule has
    /// one question only: [`Rule::selects`] or [`Rule::waives`].
    fn answer<'a>(
        &self,
        index: usize,
        subject: &Subject<'a>,
        looks: &mut Looks<'a>,
        question: fn(&Rule, usize, &Subject<'a>, &mut Looks<'a>) -> bool,
    ) -> bool {
        if self.criteria.family.is_empty() && self.criteria.algorithm.is_none() {
            return true;
        }
        if let Some(known) = looks.subject(index, subject) {
            return known;
        }
        let answer = question(self, index, subject, looks);
        looks.remember(index, subject, answer);
        answer
    }

    /// Whether the rule names one of the algorithms, or of what is recognised
    /// in them.
    fn names_one<'a>(&self, index: usize, subject: &Subject<'a>, looks: &mut Looks<'a>) -> bool {
        let family = |f: &Family| self.criteria.family.is_empty() || self.criteria.family.contains(f);
        // DSA has had its size in its name since 1.1.0-dev; a rule on `DSA` was
        // one on DSA of every size and stays so.
        let unsized_dsa = |f: Family, name: &str| f == Family::Dsa && name.starts_with("DSA-");
        subject
            .every
            .iter()
            .any(|(f, name)| self.names(index, *f, name, looks) || (unsized_dsa(*f, name) && self.names(index, *f, "DSA", looks)))
            || self.readings.iter().any(|names| {
                looks.step(REMEMBERED_STEPS * names.len() as u64)
                    && names.iter().all(|n| subject.families.contains_key(n))
                    && names.iter().filter_map(|n| subject.families.get(n)).flatten().any(family)
            })
    }

    /// Whether the rule names all of them.
    fn names_all<'a>(&self, index: usize, subject: &Subject<'a>, looks: &mut Looks<'a>) -> bool {
        subject.names.iter().any(|(_, family, _)| family.is_some())
            && subject.names.iter().all(|(name, family, seen)| {
                let own = seen.replaced || family.is_none_or(|f| self.names(index, f, name, looks));
                let in_full = looks.step(1 + self.algorithm.len() as u64) && self.algorithm.iter().any(|n| n == name);
                own && seen.parts.iter().all(|p| match p.kind {
                    PartKind::Spelling | PartKind::Said => true,
                    PartKind::Name if in_full => true,
                    PartKind::Name | PartKind::Oid | PartKind::Beside => self.names(index, p.family, &p.name, looks),
                })
            })
    }

    /// Whether `family` and `algorithm` hold for an algorithm of this family
    /// and name.
    fn names<'a>(&self, index: usize, family: Family, name: &'a str, looks: &mut Looks<'a>) -> bool {
        let c = &self.criteria;
        looks.step(1)
            && (c.family.is_empty() || c.family.contains(&family))
            && c.algorithm.as_ref().is_none_or(|g| looks.name(index, Key::Algorithm, g, name))
    }

    /// Whether everything but `family` and `algorithm` selects `f`.
    fn selects_place<'a>(&self, index: usize, f: &'a AssessedFinding, looks: &mut Looks<'a>) -> bool {
        let c = &self.criteria;
        if c.targets_ai || !looks.step(RULE_STEPS) {
            return false;
        }
        if let Some(scope) = &c.scope {
            match &f.assessment.scope {
                Some(name) if looks.name(index, Key::Scope, scope, name) => {}
                _ => return false,
            }
        }
        if c.paths.as_ref().is_some_and(|p| !looks.path(index, p, &f.finding.location.path)) {
            return false;
        }
        if !c.asset.is_empty() && !c.asset.iter().any(|a| a.matches(&f.finding.asset)) {
            return false;
        }
        if !c.status.is_empty() && !c.status.contains(&f.assessment.status) {
            return false;
        }
        if !c.usage.is_empty() && !c.usage.contains(&f.finding.usage) {
            return false;
        }
        true
    }

    /// Whether the rule matches AI assets (and so no cryptographic finding).
    pub fn targets_ai(&self) -> bool {
        self.criteria.targets_ai
    }

    /// Whether the rule selects the AI asset `a` (dates aside), with the
    /// approved lists of its file. A rule that matches cryptographic
    /// findings never matches an AI asset.
    fn matches_ai<'a>(&self, index: usize, a: &'a AiAsset, approvals: &Approvals, looks: &mut Looks<'a>) -> bool {
        let c = &self.criteria;
        if !c.targets_ai || !looks.step(RULE_STEPS) {
            return false;
        }
        if c.paths.as_ref().is_some_and(|p| !looks.path(index, p, &a.location.path)) {
            return false;
        }
        if !c.ai_kinds.is_empty() && !c.ai_kinds.contains(&a.kind) {
            return false;
        }
        if let Some(g) = &c.provider {
            if !a.provider.as_deref().is_some_and(|p| looks.name(index, Key::Provider, g, p)) {
                return false;
            }
        }
        if let Some(g) = &c.host {
            if !a.endpoint.as_ref().is_some_and(|e| looks.name(index, Key::Host, g, &e.host)) {
                return false;
            }
        }
        if !c.route.is_empty() && !a.route.is_some_and(|r| c.route.contains(&r)) {
            return false;
        }
        if let Some(want) = c.approved {
            if approvals.approved(a) != Some(want) {
                return false;
            }
        }
        true
    }

    /// Whether this waive rule exempts `a`. A credential is exempt only by a
    /// rule that names `ai-credential` explicitly (such a rule also has
    /// `paths` and `until`, checked when the file is loaded).
    fn waives_ai<'a>(&self, index: usize, a: &'a AiAsset, approvals: &Approvals, looks: &mut Looks<'a>) -> bool {
        if a.kind == AiKind::AiCredential && !self.criteria.ai_kinds.contains(&AiKind::AiCredential) {
            return false;
        }
        self.matches_ai(index, a, approvals, looks)
    }

    /// What is probably wrong with a rule that matched nothing, or with a
    /// part of one that matched something.
    fn hint(&self, matched: bool) -> Option<String> {
        if let Some(why) = self.paths.iter().find_map(|p| unlikely_path(p)) {
            return Some(format!("a pattern in paths {why}"));
        }
        if self.scope.as_ref().is_some_and(|s| s.trim() != s) {
            return Some("its scope starts or ends with a space".into());
        }
        if self.algorithm.iter().any(|a| a.trim() != a) {
            return Some("a name in match.algorithm starts or ends with a space".into());
        }
        // Both keys hold for one algorithm, or the rule does not match.
        let family = |name: &str| {
            let exact = name.split(['*', '?', '[', '{', '\\']).next().unwrap_or_default();
            aegisq_core::algorithm::identify(exact.trim_end_matches(['-', ' ', '_', '/'])).map(|a| a.family)
        };
        let excluded = |a: &String| family(a).is_some_and(|f| !self.criteria.family.contains(&f));
        if !self.criteria.family.is_empty() && self.algorithm.iter().any(excluded) && (matched || self.algorithm.iter().all(excluded)) {
            let which = if matched { "an algorithm named in match.algorithm is not" } else { "no algorithm named in match.algorithm is" };
            return Some(format!("{which} of a family in match.family, and a match needs both"));
        }
        // `dsa1[0-9]*` beside `dsa?1[0-9]*`: the other pattern has the name as
        // AegisQ writes it, and this one is there for more.
        let there: HashSet<String> =
            self.algorithm.iter().flat_map(|p| pieces(p)).map(|p| p.trim_end_matches(['-', ' ', '/']).to_ascii_lowercase()).collect();
        let covered = |p: &String| {
            let mut names = pieces(p).flat_map(written_piece).peekable();
            !is_name(p) && names.peek().is_some() && names.all(|n| there.contains(&n.to_ascii_lowercase()))
        };
        self.algorithm.iter().filter(|p| !covered(p)).find_map(|p| spelling_hint(p, self.action))
    }
}

/// Whether `pattern` is a name, without a character that is special in a
/// glob.
fn is_name(pattern: &str) -> bool {
    !pattern.contains(['*', '?', '[', ']', '{', '}', '\\'])
}

/// What AegisQ writes for `name`: more than one name for `SHA1withRSA`, and
/// none for what it does not recognise.
fn written(name: &str) -> Vec<String> {
    named(name).into_iter().filter(understood).map(|a| a.name).collect()
}

/// Whether every number in `name` is in `written` too. `SHA256withRSA` is
/// written `RSA`, which is less than it says.
fn says_as_much(name: &str, written: &[String]) -> bool {
    let numbers = |s: &str| -> Vec<String> { s.split(|c: char| !c.is_ascii_digit()).map(str::to_string).filter(|n| n.len() > 1).collect() };
    let kept: Vec<String> = written.iter().flat_map(|w| numbers(w)).collect();
    numbers(name).iter().all(|n| kept.contains(n))
}

/// The names of a deny rule in AegisQ's own spelling, where that is another
/// one, in lower case. Not for a name that says more than AegisQ would write:
/// a rule on `SHA256withRSA` is none on all of RSA. A waiver is never read in
/// this way.
fn readings(algorithm: &[String]) -> Vec<Vec<String>> {
    let reading = |p: &String| {
        let names = written(p);
        let same = names.len() == 1 && names[0].eq_ignore_ascii_case(p);
        (!names.is_empty() && !same && says_as_much(p, &names)).then(|| names.iter().map(|n| n.to_ascii_lowercase()).collect())
    };
    algorithm.iter().filter(|p| is_name(p)).filter_map(reading).collect()
}

/// The parts of a pattern between its special characters.
fn pieces(pattern: &str) -> impl Iterator<Item = &str> {
    pattern.split(['*', '?', '[', ']', '{', '}', '\\', ',']).filter(|p| p.len() > 1)
}

/// What AegisQ writes for a piece of a pattern.
fn written_piece(piece: &str) -> Vec<String> {
    written(piece.trim_matches(['-', ' ', '_', '/']))
}

/// The spelling AegisQ uses, for a pattern that names an algorithm in another
/// one.
fn spelling_hint(pattern: &str, action: Action) -> Option<String> {
    let says = |names: &[String]| Some(format!("for a name in match.algorithm, AegisQ writes {}", names.join(" and ")));
    if is_name(pattern) {
        let names = written(pattern);
        let same = names.iter().any(|n| n.eq_ignore_ascii_case(pattern));
        // One that a deny rule matches in either spelling is no mistake.
        let covered = action == Action::Deny && names.len() == 1 && says_as_much(pattern, &names);
        return if names.is_empty() || same || covered { None } else { says(&names) };
    }
    pieces(pattern).find_map(|piece| {
        let names = written_piece(piece);
        // `RSA` in `RSA-????` is written so; `RSA_` is not.
        let written_so = |n: &String| n.to_ascii_lowercase().contains(&piece.trim_end_matches(['-', '/', ' ']).to_ascii_lowercase());
        if names.is_empty() || names.iter().any(written_so) {
            None
        } else if piece.contains('_') && names.iter().any(|n| n.eq_ignore_ascii_case(&piece.trim_matches('_').replace('_', "-"))) {
            Some(format!("AegisQ writes '-', not '_', in the name of an algorithm ({})", names[0]))
        } else {
            says(&names)
        }
    })
}

/// A loaded, validated rule file.
#[derive(Debug, Clone)]
pub struct RuleSet {
    name: Option<String>,
    description: Option<String>,
    sha256: String,
    rules: Vec<Rule>,
    approvals: Approvals,
}

/// Lower-case hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Read a rule file of at most [`MAX_RULES_BYTES`]. With `expected_sha256`,
/// the file's SHA-256 must equal it, and that is checked before the file is
/// parsed.
pub fn read_file(path: &Path, expected_sha256: Option<&str>) -> Result<RuleSet, RulesError> {
    let expected = expected_sha256
        .map(|e| {
            let e = e.trim();
            if e.len() == 64 && e.bytes().all(|b| b.is_ascii_hexdigit()) {
                Ok(e.to_ascii_lowercase())
            } else {
                Err(RulesError::BadDigest(e.chars().take(80).collect()))
            }
        })
        .transpose()?;
    let io = |e| RulesError::Io(path.display().to_string(), e);
    let file = std::fs::File::open(path).map_err(io)?;
    let mut bytes = Vec::new();
    file.take(MAX_RULES_BYTES as u64 + 1).read_to_end(&mut bytes).map_err(io)?;
    if bytes.len() > MAX_RULES_BYTES {
        return Err(RulesError::TooLarge { limit: MAX_RULES_BYTES });
    }
    if let Some(expected) = expected {
        let actual = sha256_hex(&bytes);
        if actual != expected {
            return Err(RulesError::Digest { expected, actual });
        }
    }
    RuleSet::from_bytes(&bytes)
}

fn invalid(msg: impl Into<String>) -> RulesError {
    RulesError::Invalid(msg.into())
}

/// Reject control characters (other than tab and newline where `multiline`)
/// and over-long text.
fn check_text(what: &str, s: &str, max: usize, multiline: bool) -> Result<(), RulesError> {
    if s.chars().count() > max {
        return Err(invalid(format!("{what} is longer than {max} characters")));
    }
    if s.chars().any(|c| c.is_control() && !(multiline && (c == '\n' || c == '\t'))) {
        return Err(invalid(format!("{what} contains control characters")));
    }
    Ok(())
}

fn check_list<T>(what: &str, list: Option<Vec<T>>) -> Result<Vec<T>, RulesError> {
    match list {
        None => Ok(Vec::new()),
        Some(v) if v.is_empty() => Err(invalid(format!("{what} is an empty list; leave it out to match anything"))),
        Some(v) if v.len() > MAX_LIST => Err(invalid(format!("{what} has more than {MAX_LIST} entries"))),
        Some(v) => Ok(v),
    }
}

fn glob_set(what: &str, patterns: &[String], case_insensitive: bool) -> Result<Patterns, RulesError> {
    let (mut plain, mut open) = (GlobSetBuilder::new(), GlobSetBuilder::new());
    let (mut run, mut heads, mut plain_heads) = (Vec::new(), Vec::new(), Vec::new());
    for p in patterns {
        check_text(what, p, MAX_SHORT, false)?;
        if p.trim().is_empty() {
            return Err(invalid(format!("{what}: an empty pattern can match nothing")));
        }
        let g = GlobBuilder::new(p).case_insensitive(case_insensitive).build().map_err(|_| bad_glob(what))?;
        let head = p.split(['*', '?', '[', ']', '{', '}', '\\']).next().unwrap_or_default();
        // Without regard to case, `globset` has no tables.
        if !case_insensitive && is_plain(p) {
            plain.add(g);
            plain_heads.push(head.to_string());
            continue;
        }
        run.push(p.as_str());
        open.add(g);
        heads.push(if case_insensitive { String::new() } else { head.to_string() });
    }
    let build = |b: GlobSetBuilder| b.build().map_err(|_| bad_glob(what));
    Ok(Patterns { plain: build(plain)?, open: build(open)?, rate: rate(&run), heads, plain_heads })
}

/// An invalid glob, by key path only: `globset`'s message quotes the glob.
fn bad_glob(what: &str) -> RulesError {
    invalid(format!("{what}: invalid glob (check its brackets, braces and escapes)"))
}

/// How an error names a rule: by its id when that id is valid and matches
/// no credential shape, otherwise by its index, so a secret pasted as an id
/// never reaches an error.
fn rule_name(index: usize, id: &str) -> String {
    if valid_id(id) && crate::data::fixture::credential_shapes(id).is_empty() {
        format!("rule '{id}'")
    } else {
        format!("rule[{index}]")
    }
}

fn valid_id(id: &str) -> bool {
    let b = id.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_ID
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn valid_source(s: &str) -> bool {
    (s.starts_with("https://") || s.starts_with("http://"))
        && s.len() > "https://".len()
        && s.len() <= MAX_URL
        && !s.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '"' | '`'))
}

/// The AI keys of a rule's `match`, checked.
#[derive(Default)]
struct AiCriteria {
    provider: Option<Patterns>,
    host: Option<Patterns>,
    route: Vec<AiRoute>,
    approved: Option<bool>,
}

#[cfg(feature = "ai")]
fn ai_criteria(ctx: &impl Fn(&str) -> String, m: &mut RawMatch) -> Result<AiCriteria, RulesError> {
    let provider = check_list(&ctx("match.provider"), m.provider.take())?;
    let host = check_list(&ctx("match.host"), m.host.take())?;
    Ok(AiCriteria {
        provider: if provider.is_empty() { None } else { Some(glob_set(&ctx("match.provider"), &provider, true)?) },
        host: if host.is_empty() { None } else { Some(glob_set(&ctx("match.host"), &host, true)?) },
        route: check_list(&ctx("match.route"), m.route.take())?,
        approved: m.approved,
    })
}

#[cfg(not(feature = "ai"))]
fn ai_criteria(_: &impl Fn(&str) -> String, _: &mut RawMatch) -> Result<AiCriteria, RulesError> {
    Ok(AiCriteria::default())
}

#[cfg(feature = "ai")]
/// An exact name in an approval list: no wildcard, pattern, space or
/// control character.
fn exact_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars().count() <= MAX_SHORT
        && !s.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '*' | '?' | '[' | ']' | '{' | '}' | '!'))
}

/// The `[ai]` table: exact hosts (as data-policy destinations are) and
/// exact MCP server package names. A wildcard, a pattern or anything that is
/// not an exact host is refused, never read as a pattern: on multi-tenant
/// provider domains a wildcard would approve any tenant's resource
/// (docs/design/aibom.md section 6, threat rows P54 and G20).
#[cfg(feature = "ai")]
fn approvals(raw: Option<RawAi>) -> Result<Approvals, RulesError> {
    let Some(raw) = raw else { return Ok(Approvals::default()) };
    let mut out = Approvals::default();
    for (what, list) in [("ai.approved_hosts", &raw.approved_hosts), ("ai.approved_mcp_servers", &raw.approved_mcp_servers)] {
        if list.as_ref().is_some_and(|l| l.len() > MAX_LIST) {
            return Err(invalid(format!("{what} has more than {MAX_LIST} entries")));
        }
    }
    for (i, h) in raw.approved_hosts.into_iter().flatten().enumerate() {
        if !exact_name(&h) || !crate::data::format::valid_host(&h) {
            return Err(invalid(format!(
                "ai.approved_hosts[{i}] must be an exact lower-case host name (no wildcard, pattern, scheme, port or path); \
                 wildcards and patterns are never approved"
            )));
        }
        out.hosts.insert(h);
    }
    for (i, s) in raw.approved_mcp_servers.into_iter().flatten().enumerate() {
        if !exact_name(&s) {
            return Err(invalid(format!(
                "ai.approved_mcp_servers[{i}] must be an exact package name; wildcards and patterns are never approved"
            )));
        }
        out.mcp_servers.insert(s);
    }
    Ok(out)
}

fn validate(index: usize, raw: RawRule) -> Result<Rule, RulesError> {
    if !valid_id(&raw.id) {
        return Err(invalid(format!("rule[{index}]: id must be 1-{MAX_ID} of A-Z a-z 0-9 . _ - and start with a letter or digit")));
    }
    let id = raw.id;
    let name = rule_name(index, &id);
    let ctx = |what: &str| format!("{name}: {what}");
    if id.to_ascii_lowercase().starts_with(RESERVED_PREFIX) {
        return Err(invalid(ctx("ids starting with 'aegisq.' are reserved for built-in rules")));
    }
    if raw.description.trim().is_empty() {
        return Err(invalid(ctx("description is empty")));
    }
    check_text(&ctx("description"), &raw.description, MAX_TEXT, true)?;

    let mut m = raw.matcher.unwrap_or_default();
    let ai = ai_criteria(&ctx, &mut m)?;
    let paths = check_list(&ctx("paths"), raw.paths)?;
    let asset = check_list(&ctx("match.asset"), m.asset)?;
    let family = check_list(&ctx("match.family"), m.family)?;
    let algorithm = check_list(&ctx("match.algorithm"), m.algorithm)?;
    let status = check_list(&ctx("match.status"), m.status)?;
    let usage = check_list(&ctx("match.usage"), m.usage)?;

    if let Some(why) = paths.iter().find_map(|p| impossible_path(p)) {
        return Err(invalid(ctx(&format!("a pattern in paths {why}, so it can match nothing"))));
    }
    let scope = match &raw.scope {
        Some(s) => Some(glob_set(&ctx("scope"), std::slice::from_ref(s), true)?),
        None => None,
    };
    let criteria = Criteria {
        scope,
        paths: if paths.is_empty() { None } else { Some(glob_set(&ctx("paths"), &paths, false)?) },
        algorithm: if algorithm.is_empty() { None } else { Some(glob_set(&ctx("match.algorithm"), &algorithm, true)?) },
        asset,
        family,
        status,
        usage,
        targets_ai: false,
        ai_kinds: Vec::new(),
        provider: ai.provider,
        host: ai.host,
        route: ai.route,
        approved: ai.approved,
    };
    let mut c = criteria;
    // AI selectors and keys make an AI rule; crypto selectors and keys a
    // crypto rule. A rule cannot be both: it could never match anything.
    c.ai_kinds = c.asset.iter().filter_map(|a| a.ai_kind()).collect();
    let ai_keys = c.provider.is_some() || c.host.is_some() || !c.route.is_empty() || c.approved.is_some();
    c.targets_ai = !c.ai_kinds.is_empty() || ai_keys;
    let crypto_assets = c.asset.iter().any(|a| a.ai_kind().is_none());
    let crypto_keys = !c.family.is_empty() || c.algorithm.is_some() || !c.status.is_empty() || !c.usage.is_empty();
    if c.targets_ai && (crypto_assets || crypto_keys) {
        return Err(invalid(ctx(
            "a rule matches either cryptographic findings (crypto asset kinds, family, algorithm, status, usage) or AI assets \
             (AI asset kinds, provider, host, route, approved), not both",
        )));
    }
    if c.targets_ai && c.scope.is_some() {
        return Err(invalid(ctx("scope applies to cryptographic findings only; select AI assets with paths")));
    }
    let criteria = c;
    let c = &criteria;
    if c.scope.is_none()
        && c.paths.is_none()
        && c.asset.is_empty()
        && c.family.is_empty()
        && c.algorithm.is_none()
        && c.status.is_empty()
        && c.usage.is_empty()
        && !c.targets_ai
    {
        return Err(invalid(ctx("matches every finding; give at least one of scope, paths and match")));
    }

    match raw.action {
        Action::Deny => {
            if raw.severity.is_none() {
                return Err(invalid(ctx("a deny rule needs a severity (critical, high, medium, low, info)")));
            }
            if raw.until.is_some() {
                return Err(invalid(ctx("until applies only to waive rules; a deny rule's deadline is after")));
            }
        }
        Action::Waive => {
            // The invariant: private-key findings cannot be waived.
            if c.asset.iter().any(|a| a.covers_private_keys()) {
                return Err(invalid(ctx(
                    "private-key findings cannot be waived; a waive rule may not match the private-key or key-material asset",
                )));
            }
            if raw.severity.is_some() {
                return Err(invalid(ctx("a waive rule has no severity")));
            }
            if raw.after.is_some() {
                return Err(invalid(ctx("after applies only to deny rules; a waiver's expiry is until")));
            }
            // AI credentials: only an explicit, path-scoped, dated waiver.
            if c.ai_kinds.contains(&AiKind::AiCredential) && (c.paths.is_none() || raw.until.is_none()) {
                return Err(invalid(ctx(
                    "a waiver of AI credentials needs paths and an until date; it applies only to the paths it names, \
                     until that date",
                )));
            }
        }
    }
    if let Some(s) = &raw.source {
        if !valid_source(s) {
            return Err(invalid(ctx(&format!(
                "source must be an http or https link of at most {MAX_URL} characters, without spaces, quotes or angle brackets"
            ))));
        }
    }
    if let Some(q) = &raw.quote {
        check_text(&ctx("quote"), q, MAX_TEXT, true)?;
    }
    if let Some(v) = &raw.verified_by {
        check_text(&ctx("verified_by"), v, MAX_SHORT, false)?;
    }

    Ok(Rule {
        id,
        description: raw.description,
        action: raw.action,
        severity: raw.severity,
        scope: raw.scope,
        paths,
        after: raw.after.map(|d| d.0),
        until: raw.until.map(|d| d.0),
        source: raw.source,
        retrieved: raw.retrieved.map(|d| d.0),
        quote: raw.quote,
        verified_by: raw.verified_by,
        readings: if raw.action == Action::Deny { readings(&algorithm) } else { Vec::new() },
        algorithm,
        criteria,
    })
}

impl RuleSet {
    /// Parse and validate a rule file's bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<RuleSet, RulesError> {
        if bytes.len() > MAX_RULES_BYTES {
            return Err(RulesError::TooLarge { limit: MAX_RULES_BYTES });
        }
        let sha256 = sha256_hex(bytes);
        let text = std::str::from_utf8(bytes).map_err(|_| RulesError::Parse("the file is not UTF-8".into()))?;
        let raw: RawRuleFile = toml::from_str(text).map_err(|e| RulesError::Parse(toml_message(text, &e)))?;
        if raw.schema_version != RULES_SCHEMA_VERSION {
            return Err(invalid(format!(
                "schema_version {} is not supported; this AegisQ reads schema_version {RULES_SCHEMA_VERSION}",
                raw.schema_version
            )));
        }
        if let Some(n) = &raw.name {
            check_text("name", n, MAX_SHORT, false)?;
        }
        if let Some(d) = &raw.description {
            check_text("description", d, MAX_TEXT, true)?;
        }
        if raw.rule.len() > MAX_RULES {
            return Err(invalid(format!("more than {MAX_RULES} rules")));
        }
        #[cfg(feature = "ai")]
        let approvals = approvals(raw.ai)?;
        #[cfg(not(feature = "ai"))]
        let approvals = Approvals::default();
        let mut seen = BTreeSet::new();
        let mut rules = Vec::with_capacity(raw.rule.len());
        for (i, r) in raw.rule.into_iter().enumerate() {
            let rule = validate(i, r)?;
            if !seen.insert(rule.id.clone()) {
                return Err(invalid(format!("duplicate rule id: {}", rule_name(i, &rule.id))));
            }
            rules.push(rule);
        }
        Ok(RuleSet { name: raw.name, description: raw.description, sha256, rules, approvals })
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Whether any rule matches AI assets, or the file has an `[ai]` table
    /// with entries (feature `ai`).
    pub fn uses_ai(&self) -> bool {
        self.rules.iter().any(Rule::targets_ai) || !self.approvals.hosts.is_empty() || !self.approvals.mcp_servers.is_empty()
    }

    /// The ids of the rules that select findings by policy scope.
    pub fn scoped_rules(&self) -> Vec<&str> {
        self.rules.iter().filter(|r| r.scope.is_some()).map(|r| r.id.as_str()).collect()
    }

    /// The ids of the rules whose `scope` matches none of `names`. An error
    /// when that takes too long to find out ([`MAX_STEPS`]): a report can
    /// list any number of scopes.
    pub fn undefined_scopes(&self, names: &[&str]) -> Result<Vec<&str>, RulesError> {
        let mut looks = Looks::new(0);
        let mut undefined = Vec::new();
        for r in &self.rules {
            if r.criteria.scope.as_ref().is_some_and(|s| !names.iter().any(|n| looks.look(s, n))) {
                undefined.push(r.id.as_str());
            }
            if looks.over() {
                return Err(RulesError::TooMuchWork);
            }
        }
        Ok(undefined)
    }

    /// Lower-case hex SHA-256 of the exact bytes the rules were read from.
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }
}

// ---------------------------------------------------------------------------
// Evaluation

/// What a rule match amounts to on the evaluation date.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    /// The rule applies and its deadline (if any) has passed.
    Violation,
    /// The rule matches, but its deadline has not passed yet.
    Pending,
    /// A waive rule exempts the finding.
    Waived,
    /// The finding is suppressed with `aegisq:ignore` (never for private keys).
    Suppressed,
}

impl State {
    pub fn label(self) -> &'static str {
        match self {
            State::Violation => "violation",
            State::Pending => "pending",
            State::Waived => "waived",
            State::Suppressed => "suppressed",
        }
    }
}

/// The finding a rule matched, without its evidence or notes.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct FindingRef {
    /// The finding's fingerprint, as in the report.
    pub fingerprint: String,
    pub path: String,
    pub line: Option<usize>,
    /// Display name of the asset.
    pub asset: String,
    /// `algorithm`, `certificate`, `protocol`, `key-material` or `library`.
    pub asset_type: String,
    /// Name of the primary algorithm.
    pub algorithm: Option<String>,
    pub family: Option<Family>,
    /// What else is recognised in the names and OIDs of the finding's
    /// algorithms, such as the SHA-1 in `SHA1withRSA`. A deny rule matches
    /// each of these too, and a waive rule has to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recognised: Vec<String>,
    pub usage: Usage,
    /// Effective status, as assessed in the report.
    pub status: QuantumStatus,
    /// Priority, as assessed in the report.
    pub priority: Priority,
    /// Policy scope the finding fell into in the scan.
    pub scope: Option<String>,
    /// AI assets only (feature `ai`; experimental, UNREVIEWED): what an AI
    /// rule matched on. `asset_type` is then the AI kind, `usage` and
    /// `status` are `unknown` and `priority` is `info`: AI assets are not
    /// assessed. Absent for cryptographic findings.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(skip)]
    pub ai: Option<AiRef>,
}

/// The fields of an AI asset that AI rules match on. No evidence, notes,
/// suppression reason or value of any kind.
#[derive(Clone, Debug, Serialize)]
pub struct AiRef {
    pub kind: AiKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// The normalised endpoint host.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<AiRoute>,
    /// Whether the asset is in the rule file's `[ai]` approved lists; absent
    /// where approval does not apply to the asset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved: Option<bool>,
}

/// One rule matching one finding.
// The text of a rule and of a finding is shared between the entries they are
// part of, not copied into each.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Entry {
    pub state: State,
    pub rule_id: Arc<str>,
    pub severity: Priority,
    pub description: Arc<str>,
    /// The rule's source link.
    pub source: Option<Arc<str>>,
    /// The rule's deadline (`after`), YYYY-MM-DD.
    pub deadline: Option<Arc<str>>,
    /// The waive rule that exempts the finding.
    pub waived_by: Option<Arc<str>>,
    /// The `aegisq:ignore` reason, for suppressed findings (control characters replaced, capped at 200 characters).
    pub suppression_reason: Option<Arc<str>>,
    pub finding: Arc<FindingRef>,
}

/// Counts over the entries.
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct Summary {
    pub violations: usize,
    /// Violations per severity, every severity present.
    pub by_severity: BTreeMap<String, usize>,
    pub pending: usize,
    pub waived: usize,
    pub suppressed: usize,
}

/// A rule of the file that selected nothing in the report. For a deny rule
/// that is often the aim; it is also what a rule with a mistake in it does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct UnmatchedRule {
    pub id: String,
    /// What is probably wrong with the rule, when it can be told.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// The result of evaluating a rule set on one date.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Evaluation {
    /// The evaluation date, YYYY-MM-DD.
    pub as_of: String,
    pub summary: Summary,
    /// Violations first, then pending, waived and suppressed; most severe first.
    pub entries: Vec<Entry>,
    /// The rules, waivers included, that selected no finding, in file order.
    pub unmatched: Vec<UnmatchedRule>,
    /// Deny rules that selected a finding and have a part that never can, by
    /// id, with what is probably wrong with it.
    pub partly: Vec<(String, String)>,
}

const SEVERITIES: [Priority; 5] = [Priority::Critical, Priority::High, Priority::Medium, Priority::Low, Priority::Info];

impl Evaluation {
    /// Violations at or above `threshold`; every violation when it is `None`.
    pub fn violations_at_or_above(&self, threshold: Option<Priority>) -> usize {
        self.entries.iter().filter(|e| e.state == State::Violation && threshold.is_none_or(|t| e.severity <= t)).count()
    }
}

fn finding_ref(f: &AssessedFinding, recognised: Vec<String>) -> FindingRef {
    FindingRef {
        fingerprint: f.fingerprint.clone(),
        path: f.finding.location.path.clone(),
        line: f.finding.location.line,
        asset: f.finding.name(),
        asset_type: f.finding.asset.label().to_string(),
        algorithm: f.finding.algorithm.as_ref().map(|a| a.name.clone()),
        family: f.finding.algorithm.as_ref().map(|a| a.family),
        recognised,
        usage: f.finding.usage,
        status: f.assessment.status,
        priority: f.assessment.priority,
        scope: f.assessment.scope.clone(),
        ai: None,
    }
}

/// An AI asset as a rule match names it: kind, provider, host, route and
/// approval, never its evidence, notes or suppression reason.
fn ai_finding_ref(a: &AiAsset, approvals: &Approvals) -> FindingRef {
    FindingRef {
        fingerprint: a.fingerprint.clone(),
        path: a.location.path.clone(),
        line: a.location.line,
        asset: safe_field(&a.display_name(), MAX_SHORT),
        asset_type: a.kind.label().to_string(),
        algorithm: None,
        family: None,
        recognised: Vec::new(),
        usage: Usage::Unknown,
        status: QuantumStatus::Unknown,
        priority: Priority::Info,
        scope: None,
        ai: Some(AiRef {
            kind: a.kind,
            provider: a.provider.as_deref().map(|p| safe_field(p, 64)),
            host: a.endpoint.as_ref().map(|e| safe_field(&e.host, MAX_SHORT)),
            route: a.route,
            approved: approvals.approved(a),
        }),
    }
}

fn is_private_key(f: &AssessedFinding) -> bool {
    matches!(f.finding.asset, AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, .. })
}

/// The entries of one evaluation, within [`MAX_ENTRIES`] and
/// [`MAX_ENTRY_BYTES`].
#[derive(Default)]
struct Entries {
    list: Vec<Entry>,
    bytes: usize,
}

impl Entries {
    fn push(&mut self, e: Entry) -> Result<(), RulesError> {
        let f = &e.finding;
        let optional = [&e.source, &e.suppression_reason].into_iter().flatten().map(|s| s.len()).sum::<usize>();
        let finding = f.path.len()
            + f.asset.len()
            + f.algorithm.as_ref().map_or(0, String::len)
            + f.scope.as_ref().map_or(0, String::len)
            + f.recognised.iter().map(String::len).sum::<usize>();
        self.bytes += e.rule_id.len() + e.description.len() + optional + f.fingerprint.len() + finding;
        if self.list.len() >= MAX_ENTRIES || self.bytes > MAX_ENTRY_BYTES {
            return Err(RulesError::TooManyEntries);
        }
        self.list.push(e);
        Ok(())
    }
}

/// A rule with the text its entries share.
struct Shared<'a> {
    rule: &'a Rule,
    index: usize,
    id: Arc<str>,
    description: Arc<str>,
    source: Option<Arc<str>>,
    deadline: Option<Arc<str>>,
}

impl<'a> Shared<'a> {
    fn new(index: usize, rule: &'a Rule) -> Self {
        Shared {
            rule,
            index,
            id: rule.id.as_str().into(),
            description: rule.description.as_str().into(),
            source: rule.source.as_deref().map(Arc::from),
            deadline: rule.after.map(|d| format_date(d).into()),
        }
    }

    fn entry(&self, state: State, waived_by: Option<Arc<str>>, reason: Option<Arc<str>>, finding: &Arc<FindingRef>) -> Entry {
        Entry {
            state,
            rule_id: self.id.clone(),
            severity: self.rule.severity.unwrap_or(Priority::Info),
            description: self.description.clone(),
            source: self.source.clone(),
            deadline: self.deadline.clone(),
            waived_by,
            suppression_reason: reason,
            finding: finding.clone(),
        }
    }
}

/// Evaluate `rules` over `findings` as of `as_of`. An error means that the
/// rules match too often to hold the result, or take too long to match
/// ([`MAX_STEPS`]), never a partial one.
pub fn evaluate(rules: &RuleSet, findings: &[AssessedFinding], as_of: Date) -> Result<Evaluation, RulesError> {
    evaluate_all(rules, findings, None, as_of)
}

/// Evaluate `rules` over `findings` and, when the report carries them, the
/// AI assets of `aegisq scan --ai` (feature `ai`; experimental, UNREVIEWED).
/// With `ai_assets` present, every AI credential is a violation of the
/// built-in [`AI_CREDENTIAL_RULE_ID`] unless an explicit `ai-credential` path
/// waiver applies on `as_of`; an inline suppression never clears it.
#[cfg(feature = "ai")]
pub fn evaluate_with_ai(
    rules: &RuleSet,
    findings: &[AssessedFinding],
    ai_assets: Option<&[AiAsset]>,
    as_of: Date,
) -> Result<Evaluation, RulesError> {
    evaluate_all(rules, findings, ai_assets, as_of)
}

fn evaluate_all(
    rules: &RuleSet,
    findings: &[AssessedFinding],
    ai_assets: Option<&[AiAsset]>,
    as_of: Date,
) -> Result<Evaluation, RulesError> {
    evaluate_counted(rules, findings, ai_assets, as_of).map(|(result, _)| result)
}

/// The result, and the steps it took.
fn evaluate_counted(
    rules: &RuleSet,
    findings: &[AssessedFinding],
    ai_assets: Option<&[AiAsset]>,
    as_of: Date,
) -> Result<(Evaluation, u64), RulesError> {
    let of = |action: Action| -> Vec<Shared> {
        rules.rules.iter().enumerate().filter(|(_, r)| r.action == action).map(|(i, r)| Shared::new(i, r)).collect()
    };
    let deny = of(Action::Deny);
    let waive = of(Action::Waive);
    let in_force = |w: &&Shared| w.rule.until.is_none_or(|u| as_of <= u);
    let built_in = |id: &str, description: &str| -> (Arc<str>, Arc<str>) { (id.into(), description.into()) };
    let private_key = built_in(PRIVATE_KEY_RULE_ID, PRIVATE_KEY_DESCRIPTION);
    let ai_credential = built_in(AI_CREDENTIAL_RULE_ID, AI_CREDENTIAL_DESCRIPTION);
    let mut matched = vec![false; rules.rules.len()];
    let mut entries = Entries::default();
    let parts = Parts::of(findings);
    let mut subjects = Subjects::new(&parts);
    let mut looks = Looks::new(rules.rules.len());
    // By path, each of which is then matched once per rule. The entries are
    // sorted below; those that compare equal are of one path and keep the
    // order of the report.
    let mut findings: Vec<&AssessedFinding> = findings.iter().collect();
    findings.sort_by_key(|f| f.finding.location.path.as_str());
    for f in findings {
        let private = is_private_key(f);
        let subject = subjects.of(f);
        // Built once, when something matches.
        let mut shared: Option<Arc<FindingRef>> = None;
        let mut finding = || shared.get_or_insert_with(|| Arc::new(finding_ref(f, subject.recognised()))).clone();
        if private {
            entries.push(Entry {
                state: State::Violation,
                rule_id: private_key.0.clone(),
                severity: Priority::Critical,
                description: private_key.1.clone(),
                source: None,
                deadline: None,
                waived_by: None,
                suppression_reason: None,
                finding: finding(),
            })?;
        } else {
            for w in &waive {
                if !matched[w.index] {
                    matched[w.index] = w.rule.waives(w.index, f, subject, &mut looks);
                }
            }
        }
        // The same for every rule that selects this finding, so it is looked
        // for once.
        let mut waiver: Option<Option<&Shared>> = None;
        for rule in &deny {
            if !rule.rule.selects(rule.index, f, subject, &mut looks) {
                continue;
            }
            matched[rule.index] = true;
            let due = rule.rule.after.is_none_or(|after| as_of > after);
            let mut waived_by = None;
            let mut suppression_reason = None;
            let state = if !due {
                State::Pending
            } else if private {
                // No suppression or waiver applies to a private key.
                State::Violation
            } else if let Some(reason) = &f.finding.suppressed {
                suppression_reason = Some(safe_field(reason, MAX_REASON).into());
                State::Suppressed
            } else if let Some(w) =
                *waiver.get_or_insert_with(|| waive.iter().filter(in_force).find(|w| w.rule.waives(w.index, f, subject, &mut looks)))
            {
                waived_by = Some(w.id.clone());
                State::Waived
            } else {
                State::Violation
            };
            entries.push(rule.entry(state, waived_by, suppression_reason, &finding()))?;
        }
        if looks.over() {
            return Err(RulesError::TooMuchWork);
        }
    }
    let approvals = &rules.approvals;
    let mut ai_assets: Vec<&AiAsset> = ai_assets.unwrap_or_default().iter().collect();
    ai_assets.sort_by_key(|a| a.location.path.as_str());
    for a in ai_assets {
        let credential = a.kind == AiKind::AiCredential;
        let finding = Arc::new(ai_finding_ref(a, approvals));
        for w in &waive {
            if !matched[w.index] {
                matched[w.index] = w.rule.waives_ai(w.index, a, approvals, &mut looks);
            }
        }
        // A credential is exempt only by an explicit ai-credential path
        // waiver, never by `aegisq:ignore`.
        let credential_waiver =
            if credential { waive.iter().filter(in_force).find(|w| w.rule.waives_ai(w.index, a, approvals, &mut looks)) } else { None };
        let mut waiver: Option<Option<&Shared>> = None;
        if credential {
            entries.push(Entry {
                state: if credential_waiver.is_some() { State::Waived } else { State::Violation },
                rule_id: ai_credential.0.clone(),
                severity: Priority::High,
                description: ai_credential.1.clone(),
                source: None,
                deadline: None,
                waived_by: credential_waiver.map(|w| w.id.clone()),
                suppression_reason: None,
                finding: finding.clone(),
            })?;
        }
        for rule in &deny {
            if !rule.rule.matches_ai(rule.index, a, approvals, &mut looks) {
                continue;
            }
            matched[rule.index] = true;
            let due = rule.rule.after.is_none_or(|after| as_of > after);
            let mut waived_by = None;
            let mut suppression_reason = None;
            let state = if !due {
                State::Pending
            } else if credential {
                match credential_waiver {
                    Some(w) => {
                        waived_by = Some(w.id.clone());
                        State::Waived
                    }
                    None => State::Violation,
                }
            } else if let Some(reason) = &a.suppressed {
                suppression_reason = Some(safe_field(reason, MAX_REASON).into());
                State::Suppressed
            } else if let Some(w) =
                *waiver.get_or_insert_with(|| waive.iter().filter(in_force).find(|w| w.rule.waives_ai(w.index, a, approvals, &mut looks)))
            {
                waived_by = Some(w.id.clone());
                State::Waived
            } else {
                State::Violation
            };
            entries.push(rule.entry(state, waived_by, suppression_reason, &finding))?;
        }
        if looks.over() {
            return Err(RulesError::TooMuchWork);
        }
    }
    let unmatched = rules
        .rules
        .iter()
        .zip(&matched)
        .filter(|(_, m)| !**m)
        .map(|(r, _)| UnmatchedRule { id: r.id.clone(), hint: r.hint(false) })
        .collect();
    // One name of a deny rule that matches hides that another one never can.
    let misspelt = |r: &Rule| Some((r.id.clone(), r.hint(true)?));
    let partly =
        rules.rules.iter().zip(&matched).filter(|(r, m)| **m && r.action == Action::Deny).filter_map(|(r, _)| misspelt(r)).collect();
    let mut entries = entries.list;
    entries.sort_by(|a, b| {
        (a.state, a.severity, &a.rule_id, &a.finding.path, a.finding.line, &a.finding.fingerprint, &a.finding.asset).cmp(&(
            b.state,
            b.severity,
            &b.rule_id,
            &b.finding.path,
            b.finding.line,
            &b.finding.fingerprint,
            &b.finding.asset,
        ))
    });
    let mut summary = Summary::default();
    for s in SEVERITIES {
        summary.by_severity.insert(s.label().to_string(), 0);
    }
    for e in &entries {
        match e.state {
            State::Violation => {
                summary.violations += 1;
                *summary.by_severity.entry(e.severity.label().to_string()).or_default() += 1;
            }
            State::Pending => summary.pending += 1,
            State::Waived => summary.waived += 1,
            State::Suppressed => summary.suppressed += 1,
        }
    }
    Ok((Evaluation { as_of: format_date(as_of), summary, entries, unmatched, partly }, looks.steps))
}

// ---------------------------------------------------------------------------
// The `policy check` document

/// A rule as listed in the output.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct RuleInfo {
    pub id: String,
    pub action: Action,
    pub severity: Option<Priority>,
    pub description: String,
    pub scope: Option<String>,
    pub paths: Vec<String>,
    /// YYYY-MM-DD.
    pub after: Option<String>,
    /// YYYY-MM-DD.
    pub until: Option<String>,
    pub source: Option<String>,
}

/// The rule file that was evaluated.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PolicyInfo {
    /// The path given on the command line.
    pub path: Option<String>,
    /// SHA-256 of the exact bytes of the rule file.
    pub sha256: String,
    pub name: Option<String>,
    pub description: Option<String>,
    /// The rule file's schema_version.
    pub schema_version: u32,
    /// The rules of the file. The built-in `aegisq.private-key` rule always applies too.
    pub rules: Vec<RuleInfo>,
}

/// The report that was evaluated.
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct ReportInfo {
    pub subject: String,
    pub generated: String,
    /// Version of AegisQ that wrote the report.
    pub version: String,
    /// Whether the scan behind the report was complete. Absent when the
    /// report does not say (written before AegisQ 1.1 or by another
    /// tool).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<EvidenceCoverage>,
    /// Where the `aegisq.toml` that names the scopes came from. Absent when
    /// the report does not say, or was written without one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_origin: Option<PolicyOrigin>,
}

/// The JSON written by `aegisq policy check --format json`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PolicyCheck {
    #[schemars(extend("const" = "aegisq"))]
    pub tool: &'static str,
    /// [`CHECK_SCHEMA_VERSION`].
    #[schemars(description = "Major version of the format: \"1\". Adding a field keeps it; renaming or removing one raises it.")]
    #[schemars(extend("const" = "1"))]
    pub schema_version: &'static str,
    #[schemars(extend("const" = "aegisq-policy-check"))]
    pub format: &'static str,
    /// Version of AegisQ that ran the check.
    pub version: &'static str,
    pub policy: PolicyInfo,
    pub report: ReportInfo,
    /// The evaluation date, YYYY-MM-DD.
    pub as_of: String,
    /// `--fail-on`; null means any violation fails.
    pub fail_on: Option<Priority>,
    /// No violation at or above `fail_on`, in the report of a scan that did
    /// not call itself incomplete. An incomplete one never passes, also when
    /// `--allow-incomplete` keeps the exit status 0.
    pub passed: bool,
    pub summary: Summary,
    pub entries: Vec<Entry>,
    /// The rules, waivers included, that selected no finding; absent when
    /// every rule did.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unmatched_rules: Vec<UnmatchedRule>,
    /// What limits the result, for people; absent when nothing does.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// The report's AI assets were evaluated (feature `ai`), so the built-in
    /// [`AI_CREDENTIAL_RULE_ID`] applied. Not written to the JSON output.
    #[serde(skip)]
    #[schemars(skip)]
    pub ai_evaluated: bool,
}

impl PolicyCheck {
    pub fn new(
        rules: &RuleSet,
        path: Option<String>,
        report: ReportInfo,
        evaluation: Evaluation,
        fail_on: Option<Priority>,
    ) -> PolicyCheck {
        let mut warnings = Vec::new();
        let incomplete = report.coverage.as_ref().filter(|c| !c.complete);
        if let Some(c) = incomplete {
            warnings.push(format!("the report is from an incomplete scan, so the result is inconclusive: {}", c.why()));
        }
        if report.coverage.is_none() {
            warnings.push("the report does not say whether its scan was complete (written before AegisQ 1.1 or by another tool)".into());
        }
        if let Some(scope) = report.coverage.as_ref().and_then(|c| c.scope.as_ref()) {
            warnings.extend(scope.left_out());
        }
        let scoped = rules.scoped_rules().len();
        if scoped > 0 && report.policy_origin == Some(PolicyOrigin::ScannedTree) {
            warnings.push(format!(
                "{scoped} rule(s) select findings by scope, and the scopes come from an aegisq.toml in the scanned tree: \
                 whoever can change that tree decides what these rules match"
            ));
        }
        if report.coverage.as_ref().is_some_and(|c| c.scope.is_none()) {
            warnings.push(
                "the report does not say, in a form that this AegisQ reads, what its scan was asked to cover, so whether something was \
                 left out (--exclude, --no-syntax) is not known"
                    .into(),
            );
        }
        for (id, hint) in &evaluation.partly {
            warnings.push(format!("a part of rule {id} matches nothing: {hint}"));
        }
        for r in &evaluation.unmatched {
            if let Some(hint) = &r.hint {
                warnings.push(format!("rule {} matched nothing: {hint}", r.id));
            }
        }
        let passed = evaluation.violations_at_or_above(fail_on) == 0 && incomplete.is_none();
        PolicyCheck {
            tool: "aegisq",
            schema_version: CHECK_SCHEMA_VERSION,
            format: CHECK_FORMAT,
            version: aegisq_core::VERSION,
            policy: PolicyInfo {
                path,
                sha256: rules.sha256.clone(),
                name: rules.name.clone(),
                description: rules.description.clone(),
                schema_version: RULES_SCHEMA_VERSION,
                rules: rules
                    .rules
                    .iter()
                    .map(|r| RuleInfo {
                        id: r.id.clone(),
                        action: r.action,
                        severity: r.severity,
                        description: r.description.clone(),
                        scope: r.scope.clone(),
                        paths: r.paths.clone(),
                        after: r.after.map(format_date),
                        until: r.until.map(format_date),
                        source: r.source.clone(),
                    })
                    .collect(),
            },
            report,
            as_of: evaluation.as_of,
            fail_on,
            passed,
            summary: evaluation.summary,
            entries: evaluation.entries,
            unmatched_rules: evaluation.unmatched,
            warnings,
            ai_evaluated: false,
        }
    }

    /// Violations at or above `fail_on` (every violation when it is unset).
    pub fn gate_hits(&self) -> usize {
        self.entries.iter().filter(|e| e.state == State::Violation && self.fail_on.is_none_or(|t| e.severity <= t)).count()
    }

    pub fn to_json(&self) -> String {
        json_document(serde_json::to_string_pretty(self).expect("a policy check serialises"))
    }

    /// The built-in rule's description.
    pub fn private_key_rule_description() -> &'static str {
        PRIVATE_KEY_DESCRIPTION
    }

    /// The description of the built-in [`AI_CREDENTIAL_RULE_ID`].
    pub fn ai_credential_rule_description() -> &'static str {
        AI_CREDENTIAL_DESCRIPTION
    }
}

// ---------------------------------------------------------------------------
// Published JSON Schemas

fn render<T: JsonSchema>(settings: SchemaSettings, title: &str, description: &str) -> String {
    let mut schema = settings.into_generator().into_root_schema_for::<T>();
    schema.insert("title".into(), title.into());
    schema.insert("description".into(), description.into());
    serde_json::to_string_pretty(&schema).expect("a schema serialises") + "\n"
}

/// The schema of the rule file (`schemas/aegisq-policy-rules.v1.schema.json`),
/// for tools that check rule files without AegisQ. TOML dates appear as
/// `YYYY-MM-DD` strings.
pub fn rules_schema() -> String {
    render::<RawRuleFile>(
        SchemaSettings::draft2020_12().for_deserialize(),
        "AegisQ policy rule file, schema_version 1",
        "The TOML rule file read by `aegisq policy check --policy`, described as JSON (TOML dates as YYYY-MM-DD strings). \
         Unknown keys are rejected. Generated from the Rust types.",
    )
}

/// The schema of the `policy check` JSON output
/// (`schemas/aegisq-policy-check.v1.schema.json`).
pub fn check_schema() -> String {
    render::<PolicyCheck>(
        SchemaSettings::draft2020_12().for_serialize(),
        "AegisQ policy check, schema_version 1",
        "The JSON written by `aegisq policy check --format json`. Generated from the Rust types; adding a field keeps \
         schema_version 1, renaming or removing one raises it.",
    )
}

/// The schema of a rule file with the AI keys (feature `ai`):
/// `schemas/experimental/aegisq-policy-rules-ai.v1.schema.json`. It is the
/// published rule-file schema with the `[ai]` table, the AI asset kinds and
/// the `provider`, `host`, `route` and `approved` match keys added.
/// Experimental and UNREVIEWED; the published schema stays as in 1.0.
#[cfg(feature = "ai")]
pub fn rules_ai_schema() -> String {
    let mut root: serde_json::Value = serde_json::from_str(&rules_schema()).expect("the rule schema is JSON");
    let mut g = SchemaSettings::draft2020_12().for_deserialize().into_generator();
    let approvals = g.subschema_for::<RawAi>();
    let route = g.subschema_for::<AiRoute>();
    let defs = g.take_definitions(true);
    let root_defs = root["$defs"].as_object_mut().expect("the rule schema has $defs");
    for (name, def) in defs {
        root_defs.insert(name, def);
    }
    let kinds: Vec<&str> = AiKind::ALL.iter().map(|k| k.label()).collect();
    root_defs["AssetSelector"]["oneOf"].as_array_mut().expect("AssetSelector is a oneOf").push(serde_json::json!({
        "description": "AI assets of `aegisq scan --ai` (experimental). A rule that names one matches AI assets only.",
        "type": "string",
        "enum": kinds,
    }));
    let globs = |what: &str| {
        serde_json::json!({
            "description": what,
            "type": ["array", "null"],
            "items": { "type": "string" },
            "minItems": 1,
            "maxItems": MAX_LIST,
        })
    };
    let props = root_defs["Match"]["properties"].as_object_mut().expect("Match has properties");
    props.insert("provider".into(), globs("AI assets: globs over the attributed provider, case-insensitive."));
    props.insert("host".into(), globs("AI assets: globs over the normalised endpoint host, case-insensitive."));
    props.insert(
        "route".into(),
        serde_json::json!({
            "description": "AI SDK clients: where the client sends requests.",
            "type": ["array", "null"],
            "items": route,
            "minItems": 1,
            "maxItems": MAX_LIST,
        }),
    );
    props.insert(
        "approved".into(),
        serde_json::json!({
            "description": "AI assets: whether the endpoint host or MCP server is in the file's [ai] approved lists.",
            "type": ["boolean", "null"],
        }),
    );
    root["properties"]["ai"] = serde_json::json!({ "anyOf": [approvals, { "type": "null" }] });
    root["title"] = "AegisQ policy rule file with AI keys, schema_version 1 (experimental, UNREVIEWED)".into();
    root["description"] = "The TOML rule file read by `aegisq policy check --policy` in a build with the experimental-ai feature, \
        described as JSON (TOML dates as YYYY-MM-DD strings): the published rule-file schema plus the [ai] approved lists \
        (exact names only), the AI asset kinds and the provider, host, route and approved match keys. Unknown keys are \
        rejected. Generated from the Rust types."
        .into();
    serde_json::to_string_pretty(&root).expect("a schema serialises") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegisq_core::{Finding, Location, ProtocolInfo};

    /// Protocols as a CBOM of another tool has them: 300 suites each, of
    /// which some name what is recognised beside the key exchange.
    fn protocols(n: usize, same: bool) -> Vec<AssessedFinding> {
        let one = |i: usize| {
            let own = if same { 0 } else { i };
            let p = ProtocolInfo {
                protocol: "tls".into(),
                directive: String::new(),
                offered: (0..300).map(|k| format!("TLS_RSA_WITH_3DES_EDE_CBC_SHA_{own}_{k}")).collect(),
                pq_offered: false,
                classical_offered: true,
                weak_versions: Vec::new(),
            };
            let at = Location { path: "nginx.conf".into(), line: Some(i) };
            Finding::new(AssetKind::Protocol(p), None, Usage::Unknown, at, CBOM_DETECTOR)
        };
        crate::assess_all((0..n).map(one).collect(), &crate::Policy::default())
    }

    fn rules(n: usize, body: &str) -> RuleSet {
        let rule = |i: usize| format!("[[rule]]\nid='r{i}'\ndescription='d'\nmatch={{{body}}}\nseverity='low'\n");
        RuleSet::from_bytes(("schema_version = 1\n".to_string() + &(0..n).map(rule).collect::<String>()).as_bytes()).unwrap()
    }

    fn steps(rules: &RuleSet, findings: &[AssessedFinding]) -> u64 {
        let (result, steps) = evaluate_counted(rules, findings, None, Date::MIN).unwrap();
        assert!(result.entries.is_empty());
        steps
    }

    /// V11-4: a rule looks once at the names of a protocol, not once for each
    /// place the protocol is used in; and what it looks at is counted.
    #[test]
    fn the_names_in_a_report_are_looked_at_once_and_counted() {
        for body in ["family=['fn-dsa']", "algorithm=['zz']"] {
            let rs = rules(50, body);
            let (few, many) = (steps(&rs, &protocols(10, true)), steps(&rs, &protocols(200, true)));
            assert_eq!(many - few, 190 * 50 * RULE_STEPS, "{body}");
            let (few, many) = (steps(&rs, &protocols(10, false)), steps(&rs, &protocols(20, false)));
            assert!(many - few > 10 * 50 * RULE_STEPS, "{body}: other names, and none of them counted");
        }
    }

    /// Findings of these algorithm names, each in a file of its own.
    fn named_findings(names: &[&str]) -> Vec<AssessedFinding> {
        let one = |(i, n): (usize, &&str)| {
            let mut a = named(n).into_iter().next().unwrap_or_else(|| aegisq_core::algorithm::rsa(None));
            a.name = n.to_string();
            let at = Location { path: format!("src/f{i}.py"), line: Some(1) };
            Finding::new(AssetKind::Algorithm, Some(a), Usage::Unknown, at, CBOM_DETECTOR)
        };
        crate::assess_all(names.iter().enumerate().map(one).collect(), &crate::Policy::default())
    }

    /// U9A-8: which waiver covers a finding is looked for once, and not for
    /// every deny rule that selects it.
    #[test]
    fn a_waiver_is_looked_for_once_per_finding() {
        let rule = |id: String, action: &str, body: &str| {
            let severity = if action == "deny" { "severity='low'\n" } else { "" };
            format!("[[rule]]\nid='{id}'\ndescription='d'\naction='{action}'\nmatch={{{body}}}\n{severity}")
        };
        let set = |deny: usize| {
            let deny = (0..deny).map(|i| rule(format!("d{i}"), "deny", "family=['rsa']"));
            let waive = (0..60).map(|i| rule(format!("w{i}"), "waive", &format!("algorithm=['zz{i}']")));
            let text = "schema_version = 1\n".to_string() + &deny.chain(waive).collect::<String>();
            RuleSet::from_bytes(text.as_bytes()).unwrap()
        };
        let findings = named_findings(&["RSA-2048"; 50]);
        let steps = |deny: usize| {
            let (result, steps) = evaluate_counted(&set(deny), &findings, None, Date::MIN).unwrap();
            assert_eq!((result.entries.len(), result.summary.violations), (50 * deny, 50 * deny));
            steps
        };
        let (one, ten, twenty) = (steps(1), steps(10), steps(20));
        // Only the deny rules are more, and each is less than all waivers.
        assert_eq!(twenty - ten, (ten - one) / 9 * 10);
        assert!(ten < 2 * one, "{one} {ten}");
    }

    /// U9A-1: a pattern that covers the text of a name says nothing of what
    /// else the name has.
    #[test]
    fn a_wildcard_does_not_waive_what_it_does_not_name() {
        let state = |name: &str, waived: &str| {
            let text = format!(
                "schema_version = 1\n[[rule]]\nid='d'\ndescription='d'\npaths=['**']\nseverity='low'\n\
                 [[rule]]\nid='w'\ndescription='d'\naction='waive'\nmatch.algorithm=[{waived}]\n"
            );
            let set = RuleSet::from_bytes(text.as_bytes()).unwrap();
            evaluate(&set, &named_findings(&[name]), Date::MIN).unwrap().entries[0].state
        };
        for (name, waived) in [
            ("SHA256withRSA", "'SHA*'"),
            ("SHA1withRSA", "'SHA*'"),
            ("SHA256withRSA", "'*256*'"),
            ("AES-128 with RSA-1024", "'AES*'"),
            ("RSA-OAEP-SHA1", "'RSA*'"),
            ("TLS_RSA_WITH_RC4_128_MD5", "'TLS_*'"),
        ] {
            assert_eq!(state(name, waived), State::Violation, "{name} {waived}");
        }
        for (name, waived) in [
            ("SHA256withRSA", "'SHA256withRSA'"),
            ("SHA256withRSA", "'SHA*', '*RSA*'"),
            ("AES128-GCM", "'AES*'"),
            ("RSA-2048", "'RSA*'"),
            ("rsa_2048", "'rsa*'"),
            ("Frobnicate", "'Frob*'"),
        ] {
            assert_eq!(state(name, waived), State::Waived, "{name} {waived}");
        }
    }

    /// U9A-2: a pattern that can match nothing is named, also in a rule that
    /// matched by another one.
    #[test]
    fn a_misspelt_pattern_beside_one_that_matches_is_named() {
        let of = |patterns: &str, names: &[&str]| {
            let text = format!("schema_version = 1\n[[rule]]\nid='d'\ndescription='d'\nmatch.algorithm=[{patterns}]\nseverity='low'\n");
            let e = evaluate(&RuleSet::from_bytes(text.as_bytes()).unwrap(), &named_findings(names), Date::MIN).unwrap();
            (e.entries.len(), e.unmatched.len(), e.partly)
        };
        for (patterns, written) in [("'SHA1*', 'MD5'", "SHA-1"), ("'MD5', 'DES-EDE3*'", "3DES")] {
            let (entries, unmatched, partly) = of(patterns, &["MD5", "SHA-1"]);
            assert_eq!((entries, unmatched, partly.len()), (1, 0, 1), "{patterns}");
            assert!(partly[0].0 == "d" && partly[0].1.contains(written), "{partly:?}");
        }
        // One that could have matched another report is no mistake.
        for patterns in ["'SHA-1', 'MD5'", "'SHA-*', 'MD5'", "'MD5', 'RIPEMD*'", "'SHA1', 'MD5'"] {
            assert!(of(patterns, &["MD5", "SHA-1"]).2.is_empty(), "{patterns}");
        }
    }

    /// V11-6: the cost of a pattern follows what makes it slow.
    #[test]
    fn a_pattern_counts_by_what_it_has_to_remember() {
        for p in ["**/vendor12/*.rs", "*a*b*", "src/a/*.py", "**/[a-z]*/x.rs", "*a????z"] {
            assert_eq!(rate(&[p]), 2, "{p}");
        }
        assert!(rate(&[&format!("*b{}z", "?".repeat(250))]) > 500);
        assert!(rate(&[&format!("*b{}z", "[ab]".repeat(50))]) > 400);
        let many: Vec<String> = (0..64).map(|i| format!("**/a{i}/*.rs")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(rate(&many), many.iter().map(|p| p.len() as u64).sum::<u64>());
        assert_eq!(rate(&["*.rs", "*.py", "*.js"]), 4);
    }
}
