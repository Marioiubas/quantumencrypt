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

use crate::risk::{AssessedFinding, Priority};
use aegisq_core::{Algorithm, AssetKind, Family, KeyMaterialKind, QuantumStatus, Usage};
use globset::{GlobBuilder, GlobMatcher, GlobSet, GlobSetBuilder};
use schemars::generate::SchemaSettings;
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;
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
/// The built-in rule that makes every private-key finding a violation.
pub const PRIVATE_KEY_RULE_ID: &str = "aegisq.private-key";
const PRIVATE_KEY_DESCRIPTION: &str =
    "Private key material in the scanned files is always a violation; no rule, date or suppression can waive it";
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
#[derive(Deserialize, JsonSchema)]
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
}

impl AssetSelector {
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
                        .map_err(|_| D::Error::custom(format!("{dt} is not a calendar date")))
                }
                _ => Err(D::Error::custom(EXPECTED)),
            },
            toml::Value::String(s) => parse_date(&s).map(RuleDate).map_err(D::Error::custom),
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
    criteria: Criteria,
}

#[derive(Debug, Clone, Default)]
struct Criteria {
    scope: Option<GlobMatcher>,
    paths: Option<GlobSet>,
    asset: Vec<AssetSelector>,
    family: Vec<Family>,
    algorithm: Option<GlobSet>,
    status: Vec<QuantumStatus>,
    usage: Vec<Usage>,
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

impl Rule {
    /// Whether the rule's criteria select `f` (dates aside).
    pub fn matches(&self, f: &AssessedFinding) -> bool {
        let c = &self.criteria;
        if let Some(scope) = &c.scope {
            match &f.assessment.scope {
                Some(name) if scope.is_match(name) => {}
                _ => return false,
            }
        }
        if c.paths.as_ref().is_some_and(|p| !p.is_match(&f.finding.location.path)) {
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
        if c.family.is_empty() && c.algorithm.is_none() {
            return true;
        }
        algorithms(f)
            .into_iter()
            .any(|a| (c.family.is_empty() || c.family.contains(&a.family)) && c.algorithm.as_ref().is_none_or(|g| g.is_match(&a.name)))
    }
}

/// A loaded, validated rule file.
#[derive(Debug, Clone)]
pub struct RuleSet {
    name: Option<String>,
    description: Option<String>,
    sha256: String,
    rules: Vec<Rule>,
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

fn glob_set(what: &str, patterns: &[String], case_insensitive: bool) -> Result<GlobSet, RulesError> {
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        check_text(what, p, MAX_SHORT, false)?;
        let g = GlobBuilder::new(p)
            .case_insensitive(case_insensitive)
            .build()
            .map_err(|e| invalid(format!("{what}: invalid glob {p:?}: {e}")))?;
        b.add(g);
    }
    b.build().map_err(|e| invalid(format!("{what}: invalid glob: {e}")))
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

fn validate(raw: RawRule) -> Result<Rule, RulesError> {
    if !valid_id(&raw.id) {
        return Err(invalid(format!(
            "rule id {:?} must be 1-{MAX_ID} of A-Z a-z 0-9 . _ - and start with a letter or digit",
            raw.id.chars().take(80).collect::<String>()
        )));
    }
    let id = raw.id;
    let ctx = |what: &str| format!("rule '{id}': {what}");
    if id.to_ascii_lowercase().starts_with(RESERVED_PREFIX) {
        return Err(invalid(ctx("ids starting with 'aegisq.' are reserved for built-in rules")));
    }
    if raw.description.trim().is_empty() {
        return Err(invalid(ctx("description is empty")));
    }
    check_text(&ctx("description"), &raw.description, MAX_TEXT, true)?;

    let m = raw.matcher.unwrap_or(RawMatch { asset: None, family: None, algorithm: None, status: None, usage: None });
    let paths = check_list(&ctx("paths"), raw.paths)?;
    let asset = check_list(&ctx("match.asset"), m.asset)?;
    let family = check_list(&ctx("match.family"), m.family)?;
    let algorithm = check_list(&ctx("match.algorithm"), m.algorithm)?;
    let status = check_list(&ctx("match.status"), m.status)?;
    let usage = check_list(&ctx("match.usage"), m.usage)?;

    let scope = match &raw.scope {
        Some(s) => {
            check_text(&ctx("scope"), s, MAX_SHORT, false)?;
            let g =
                GlobBuilder::new(s).case_insensitive(true).build().map_err(|e| invalid(ctx(&format!("scope: invalid glob {s:?}: {e}"))))?;
            Some(g.compile_matcher())
        }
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
    };
    let c = &criteria;
    if c.scope.is_none()
        && c.paths.is_none()
        && c.asset.is_empty()
        && c.family.is_empty()
        && c.algorithm.is_none()
        && c.status.is_empty()
        && c.usage.is_empty()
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
        let raw: RawRuleFile = toml::from_str(text).map_err(|e| RulesError::Parse(e.to_string()))?;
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
        let mut seen = BTreeSet::new();
        let mut rules = Vec::with_capacity(raw.rule.len());
        for r in raw.rule {
            let rule = validate(r)?;
            if !seen.insert(rule.id.clone()) {
                return Err(invalid(format!("duplicate rule id '{}'", rule.id)));
            }
            rules.push(rule);
        }
        Ok(RuleSet { name: raw.name, description: raw.description, sha256, rules })
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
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
    pub usage: Usage,
    /// Effective status, as assessed in the report.
    pub status: QuantumStatus,
    /// Priority, as assessed in the report.
    pub priority: Priority,
    /// Policy scope the finding fell into in the scan.
    pub scope: Option<String>,
}

/// One rule matching one finding.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Entry {
    pub state: State,
    pub rule_id: String,
    pub severity: Priority,
    pub description: String,
    /// The rule's source link.
    pub source: Option<String>,
    /// The rule's deadline (`after`), YYYY-MM-DD.
    pub deadline: Option<String>,
    /// The waive rule that exempts the finding.
    pub waived_by: Option<String>,
    /// The `aegisq:ignore` reason, for suppressed findings (control characters replaced, capped at 200 characters).
    pub suppression_reason: Option<String>,
    pub finding: FindingRef,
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

/// The result of evaluating a rule set on one date.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Evaluation {
    /// The evaluation date, YYYY-MM-DD.
    pub as_of: String,
    pub summary: Summary,
    /// Violations first, then pending, waived and suppressed; most severe first.
    pub entries: Vec<Entry>,
}

const SEVERITIES: [Priority; 5] = [Priority::Critical, Priority::High, Priority::Medium, Priority::Low, Priority::Info];

impl Evaluation {
    /// Violations at or above `threshold`; every violation when it is `None`.
    pub fn violations_at_or_above(&self, threshold: Option<Priority>) -> usize {
        self.entries.iter().filter(|e| e.state == State::Violation && threshold.is_none_or(|t| e.severity <= t)).count()
    }
}

fn clean(s: &str, max: usize) -> String {
    let mut out: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(max).collect();
    if s.chars().count() > max {
        out.push('…');
    }
    out
}

fn finding_ref(f: &AssessedFinding) -> FindingRef {
    FindingRef {
        fingerprint: f.fingerprint.clone(),
        path: f.finding.location.path.clone(),
        line: f.finding.location.line,
        asset: f.finding.name(),
        asset_type: f.finding.asset.label().to_string(),
        algorithm: f.finding.algorithm.as_ref().map(|a| a.name.clone()),
        family: f.finding.algorithm.as_ref().map(|a| a.family),
        usage: f.finding.usage,
        status: f.assessment.status,
        priority: f.assessment.priority,
        scope: f.assessment.scope.clone(),
    }
}

fn is_private_key(f: &AssessedFinding) -> bool {
    matches!(f.finding.asset, AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, .. })
}

/// Evaluate `rules` over `findings` as of `as_of`.
pub fn evaluate(rules: &RuleSet, findings: &[AssessedFinding], as_of: Date) -> Evaluation {
    let waivers: Vec<&Rule> = rules.rules.iter().filter(|r| r.action == Action::Waive && r.until.is_none_or(|u| as_of <= u)).collect();
    let mut entries = Vec::new();
    for f in findings {
        let private = is_private_key(f);
        if private {
            entries.push(Entry {
                state: State::Violation,
                rule_id: PRIVATE_KEY_RULE_ID.to_string(),
                severity: Priority::Critical,
                description: PRIVATE_KEY_DESCRIPTION.to_string(),
                source: None,
                deadline: None,
                waived_by: None,
                suppression_reason: None,
                finding: finding_ref(f),
            });
        }
        for rule in rules.rules.iter().filter(|r| r.action == Action::Deny) {
            if !rule.matches(f) {
                continue;
            }
            let due = rule.after.is_none_or(|after| as_of > after);
            let mut waived_by = None;
            let mut suppression_reason = None;
            let state = if !due {
                State::Pending
            } else if private {
                // No suppression or waiver applies to a private key.
                State::Violation
            } else if let Some(reason) = &f.finding.suppressed {
                suppression_reason = Some(clean(reason, MAX_REASON));
                State::Suppressed
            } else if let Some(w) = waivers.iter().find(|w| w.matches(f)) {
                waived_by = Some(w.id.clone());
                State::Waived
            } else {
                State::Violation
            };
            entries.push(Entry {
                state,
                rule_id: rule.id.clone(),
                severity: rule.severity.unwrap_or(Priority::Info),
                description: rule.description.clone(),
                source: rule.source.clone(),
                deadline: rule.after.map(format_date),
                waived_by,
                suppression_reason,
                finding: finding_ref(f),
            });
        }
    }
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
    Evaluation { as_of: format_date(as_of), summary, entries }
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
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ReportInfo {
    pub subject: String,
    pub generated: String,
    /// Version of AegisQ that wrote the report.
    pub version: String,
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
    /// No violation at or above `fail_on`.
    pub passed: bool,
    pub summary: Summary,
    pub entries: Vec<Entry>,
}

impl PolicyCheck {
    pub fn new(
        rules: &RuleSet,
        path: Option<String>,
        report: ReportInfo,
        evaluation: Evaluation,
        fail_on: Option<Priority>,
    ) -> PolicyCheck {
        let passed = evaluation.violations_at_or_above(fail_on) == 0;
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
        }
    }

    /// Violations at or above `fail_on` (every violation when it is unset).
    pub fn gate_hits(&self) -> usize {
        self.entries.iter().filter(|e| e.state == State::Violation && self.fail_on.is_none_or(|t| e.severity <= t)).count()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("a policy check serialises")
    }

    /// The built-in rule's description.
    pub fn private_key_rule_description() -> &'static str {
        PRIVATE_KEY_DESCRIPTION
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
