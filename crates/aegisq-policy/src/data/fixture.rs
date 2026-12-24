//! Parser of `aegisq policy test` fixture files (docs/design/data-policy.md
//! section 11.1). Experimental and UNREVIEWED; a G-SEC path: a new parser
//! of untrusted input, and the guard that keeps real credentials out of
//! committed fixtures (threat row P15).
//!
//! A fixture file is TOML: `schema_version = 1`, an optional
//! `kind = "aegisq-policy-fixtures"`, an optional `policy_sha256` that pins
//! the (effective) policy the cases were written for, and `[[case]]`
//! entries, each a set of request facts and the expected decision:
//!
//! ```toml
//! [[case]]
//! id = "credential-never-leaves"
//! operation = "llm.chat"
//! destination = "openai-eu-gpt"
//! parts = [{ role = "user", detections = [{ detector = "aws-access-key-id", count = 1 }] }]
//! expect = { outcome = "deny", rule = "aegisq.credential-egress" }
//! ```
//!
//! Fixtures carry **no real data**. Detector results are given as facts
//! (`detections`), so a fixture never needs text that looks like a
//! credential. Before anything else is parsed, the whole file is checked
//! against the credential shapes of [`CREDENTIAL_SHAPES`]; a file with a
//! match is refused, and the error names only the shape (a built-in
//! credential detector name) and the case id, or the line when the match is
//! outside a case's text. Neither the matched text, any part of it, its
//! length nor a hash of it is reported. TOML errors are reported by message
//! and line only, never with the source excerpt the parser would quote.
//!
//! `text` fields are accepted for readability and for the credential check;
//! they are dropped after parsing and never reach the decision engine,
//! which decides on facts only (content detectors are the gateway's,
//! enforcement track W1-12).
//!
//! Bounds: 1 MiB per file, 4096 cases per file, 256 parts per case,
//! 64 KiB per text, short strings capped, control characters refused
//! (except newlines and tabs in `text`), unknown keys refused at every level.

use super::engine::{Counters, Detection, Drift, Facts, Part, Scope, SourceFacts, Taint};
use super::format::{
    is_builtin_detector, valid_destination_id, valid_id, Class, Mode, Operation, Outcome, PolicyDate, CREDENTIAL_DETECTORS,
};
use crate::rules::sha256_hex;
use regex::Regex;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;
use time::Date;

/// The fixture format's version.
pub const FIXTURE_SCHEMA_VERSION: i64 = 1;
/// The optional `kind` of a fixture file.
pub const FIXTURE_KIND: &str = "aegisq-policy-fixtures";
/// Largest fixture file read.
pub const MAX_FIXTURE_BYTES: usize = 1024 * 1024;
/// Most cases in one file.
pub const MAX_CASES: usize = 4096;
/// Most parts in one case.
pub const MAX_PARTS: usize = 256;
const MAX_TEXT: usize = 64 * 1024;
const MAX_SHORT: usize = 256;
const MAX_LIST: usize = 256;

/// Why a fixture file cannot be used. Every variant is an exit-2 error in
/// the CLI. Messages carry validated ids, fixed text, shape names and line
/// numbers only.
#[derive(Debug, thiserror::Error)]
pub enum FixtureError {
    #[error("cannot read fixture file {0}: {1}")]
    Io(String, std::io::Error),
    #[error("fixture file is larger than {limit} bytes")]
    TooLarge { limit: usize },
    #[error("invalid fixture file: {0}")]
    Invalid(String),
    #[error("fixture file refused: {0}; fixtures must carry no real data (give detector results as `detections` facts instead of text)")]
    Credential(String),
}

fn invalid(msg: impl Into<String>) -> FixtureError {
    FixtureError::Invalid(msg.into())
}

// ---------------------------------------------------------------------------
// Credential shapes

/// Credential shapes a fixture must not contain, named by the built-in
/// credential detector they stand for. They are deliberately broad: a
/// false positive costs a rephrased fixture; a false negative commits a
/// key. Every pattern is linear-time (`regex`).
///
/// A secret without a form of its own (the 40 characters of an AWS secret
/// key alone, a word used as a password in a sentence, a key cut into
/// pieces) is not recognised; a run that finds nothing says only that no
/// known form is present.
///
/// Where a pattern has a group `v` it is the value assigned: one that is a
/// class name is not a secret (a label map may say `"Secret" = "restricted"`).
pub static CREDENTIAL_SHAPES: &[(&str, &str)] = &[
    ("openssh-private-key", r"-----BEGIN OPENSSH PRIVATE KEY-----|b3BlbnNzaC1rZXktdjEA"),
    (
        "private-key-pem",
        // The base64 alternatives are how the DER of a PKCS#8, PKCS#1 or
        // SEC 1 private key starts, for a key without its PEM lines.
        concat!(
            r"---- ?BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)? ?----|PuTTY-User-Key-File-[0-9]+\s*:|(?i:AGE-SECRET-KEY-1[A-Z0-9]{20,})",
            r"|MII[A-Za-z0-9+/]{3}IBADANBgkqhkiG9w0BAQ|MII[A-Za-z0-9+/]{3}IBAAKC|MII[A-Za-z0-9+/]{5}BgkqhkiG9w0BBQ",
            r"|MI[GH][A-Za-z0-9+/]AgEAM[A-Za-z0-9+/]{2}GByqGSM49|MC4CAQAwBQYDK2V[uw]BCIEI|M[A-Za-z0-9+/]{2}CAQEE[A-Za-z0-9+/]{20,}",
        ),
    ),
    ("aws-access-key-id", r"(?:^|[^A-Za-z0-9])(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}(?:[^A-Za-z0-9]|$)"),
    // The second form is an encrypted token (JWE): five parts, of which only
    // the header is JSON, and the key may be empty.
    (
        "jwt",
        concat!(
            r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
            r"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{16,}",
        ),
    ),
    (
        "provider-api-key",
        concat!(
            r"(?:^|[^A-Za-z0-9_-])(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|sk-or-v[0-9]-[A-Za-z0-9]{20,}",
            r"|sk-[A-Za-z0-9]{32,}|hf_[A-Za-z0-9]{30,}|gsk_[A-Za-z0-9]{40,}|r8_[A-Za-z0-9]{30,}|AIza[0-9A-Za-z_-]{35}",
            r"|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,}|xox[abeprs](?:\.xox[bp])?-[A-Za-z0-9-]{10,}|xapp-[0-9]-[A-Za-z0-9-]{10,}",
            r"|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|gl(?:pat|dt|rt|ptt|cbt|ft|soat|agent)-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{30,}|pypi-AgE[A-Za-z0-9_-]{16,}",
            r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|ya29\.[A-Za-z0-9_-]{20,}|GOCSPX-[A-Za-z0-9_-]{20,}|dop_v1_[A-Za-z0-9]{40,}",
            r"|hv[sbr]\.[A-Za-z0-9_-]{20,}|xai-[A-Za-z0-9]{40,}|whsec_[A-Za-z0-9+/]{20,}|dckr_pat_[A-Za-z0-9_-]{20,}|ATATT3x[A-Za-z0-9_=-]{20,}",
            r"|(?:SK|dapi|shp(?:at|ca|pa|ss)_)[0-9a-f]{32}|[0-9]{8,10}:AA[A-Za-z0-9_-]{33})",
            // An Azure shared access signature.
            r"|(?i:[?&]sig=[A-Za-z0-9%+/_-]{30,})",
        ),
    ),
    ("bearer-token", r#"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{20,}|\bauthorization["']?\s*[:=]\s*["']?basic\s+[A-Za-z0-9+/_-]{8,}"#),
    (
        "connection-string-password", // A password may hold a slash; `host:443/a@b` is a port and a path.
        r"[A-Za-z][A-Za-z0-9+.-]*://[^\s:/@]*:(?:[^\s@/]+|[^\s@/]*[^\s@/0-9][^\s@/]*/[^\s@]*)@",
    ),
    (
        "webhook-token",
        r"hooks\.slack\.com/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9]+|discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+",
    ),
    (
        "code-secret-assignment",
        concat!(
            // A name may stand in front: `dbPassword`, `aws_session_token`.
            r"(?i)(?:password|passwd|passphrase|(?:^|[^A-Za-z0-9])(?:pwd|secret|token)|(?:access|auth|refresh|session|id|bearer)token",
            r"|(?:client|app|shared)[_-]?secret|(?:api|secret|encryption|signing|private|account|access)[_-]?key)",
            // `=`, `:`, `:=`, `=>`, or the end of an XML tag.
            r#"\\?["']?\s*(?:=>|:?=|:|>)\s*\\?["']?(?P<v>[^\s"',;<\\]{8,})"#,
        ),
    ),
    ("dotenv", r"(?m)^\s*(?:export\s+)?[A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD)\s*[:=]\s*(?P<v>\S{8,})"),
];

static SHAPE_RES: LazyLock<Vec<Regex>> =
    LazyLock::new(|| CREDENTIAL_SHAPES.iter().map(|(_, re)| Regex::new(re).expect("credential shape")).collect());

/// Where `re`, a pattern of [`CREDENTIAL_SHAPES`], matches in `text`.
fn shape_at<'t>(re: &'t Regex, text: &'t str) -> impl Iterator<Item = usize> + 't {
    re.captures_iter(text).filter_map(|c| {
        let class = c.name("v").is_some_and(|v| Class::ALL.iter().any(|k| k.label() == v.as_str().trim_matches(['"', '\''])));
        c.get(0).filter(|_| !class).map(|m| m.start())
    })
}

/// `text` without the characters that show as nothing, and with full-width
/// letters as plain ones: either would otherwise break a key up for the
/// patterns but not for a reader.
fn visible(text: &str) -> std::borrow::Cow<'_, str> {
    // Soft hyphen, joiners, fillers, direction marks, invisible operators,
    // variation selectors and tags.
    let hidden = |c: char| {
        matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}' | '\u{ffa0}' | '\u{e0000}'..='\u{e0fff}')
    };
    let wide = |c: char| ('\u{ff01}'..='\u{ff5e}').contains(&c);
    if text.contains(|c| hidden(c) || wide(c)) {
        let plain = |c: char| if wide(c) { char::from_u32(c as u32 - 0xfee0).unwrap_or(c) } else { c };
        text.chars().filter(|c| !hidden(*c)).map(plain).collect::<String>().into()
    } else {
        text.into()
    }
}

/// The names of the shapes `text` matches, in table order. Only names are
/// returned: never the matched text.
pub fn credential_shapes(text: &str) -> Vec<&'static str> {
    let text = visible(text);
    CREDENTIAL_SHAPES.iter().zip(SHAPE_RES.iter()).filter(|(_, re)| shape_at(re, &text).next().is_some()).map(|((n, _), _)| *n).collect()
}

/// The 1-based lines of `text` where any shape matches, with the shape.
fn credential_lines(text: &str) -> Vec<(usize, &'static str)> {
    let text = visible(text);
    let starts: Vec<usize> = std::iter::once(0).chain(text.match_indices('\n').map(|(i, _)| i + 1)).collect();
    let line = |off: usize| starts.partition_point(|s| *s <= off);
    let mut out = BTreeSet::new();
    for ((name, _), re) in CREDENTIAL_SHAPES.iter().zip(SHAPE_RES.iter()) {
        for at in shape_at(re, &text).take(MAX_LIST) {
            out.insert((line(at), *name));
        }
    }
    out.into_iter().collect()
}

// ---------------------------------------------------------------------------
// The file

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    schema_version: i64,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    policy_sha256: Option<String>,
    #[serde(default)]
    case: Vec<RawCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCase {
    id: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    as_of: Option<PolicyDate>,
    #[serde(default)]
    principal: Option<String>,
    #[serde(default)]
    scope: Option<RawScope>,
    operation: Operation,
    destination: String,
    #[serde(default)]
    parts: Vec<RawPart>,
    #[serde(default)]
    session_taint: Option<RawTaint>,
    #[serde(default)]
    kill_switch: Vec<String>,
    #[serde(default)]
    drift: Vec<Drift>,
    #[serde(default)]
    counters: Option<RawCaseCounters>,
    #[serde(default)]
    transform_fails: bool,
    #[serde(default)]
    unreachable: Vec<String>,
    expect: RawExpect,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScope {
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    env: Option<String>,
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Role {
    System,
    User,
    Assistant,
    Tool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPart {
    #[serde(default)]
    #[allow(dead_code)]
    role: Option<Role>,
    #[serde(default)]
    source: Option<RawSource>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    asserted_label: Option<String>,
    #[serde(default)]
    detections: Vec<RawDetection>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSource {
    #[serde(default)]
    mcp_server: Option<String>,
    #[serde(default)]
    tool: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    db: Option<String>,
    #[serde(default)]
    schema: Option<String>,
    #[serde(default)]
    table: Option<String>,
    #[serde(default)]
    column: Option<String>,
    #[serde(default)]
    bucket: Option<String>,
    #[serde(default)]
    collection: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDetection {
    detector: String,
    count: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTaint {
    class: Class,
    #[serde(default)]
    categories: Vec<String>,
}

/// One count for every limit, or one for each (`limits`), never both.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCaseCounters {
    #[serde(default)]
    requests: Option<u64>,
    #[serde(default)]
    bytes: Option<u64>,
    #[serde(default)]
    distinct_entities: Option<u64>,
    #[serde(default)]
    tool_calls: Option<u64>,
    #[serde(default)]
    limits: Option<BTreeMap<String, RawCounters>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCounters {
    #[serde(default)]
    requests: Option<u64>,
    #[serde(default)]
    bytes: Option<u64>,
    #[serde(default)]
    distinct_entities: Option<u64>,
    #[serde(default)]
    tool_calls: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExpect {
    outcome: Outcome,
    #[serde(default)]
    would_be: Option<Outcome>,
    #[serde(default)]
    rule: Option<String>,
    #[serde(default)]
    transform: Option<String>,
    #[serde(default)]
    reroute_to: Option<String>,
    #[serde(default)]
    mode: Option<Mode>,
    #[serde(default)]
    class: Option<Class>,
    #[serde(default)]
    effective_class: Option<Class>,
    #[serde(default)]
    waivers: Option<Vec<String>>,
    #[serde(default)]
    categories: Option<Vec<String>>,
}

/// What a case expects. Fields left out are not checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expect {
    pub outcome: Outcome,
    pub would_be: Option<Outcome>,
    /// The deciding rule id.
    pub rule: Option<String>,
    /// The combined transform, in application order; empty for "none".
    pub transform: Option<Vec<super::format::TransformKind>>,
    pub reroute_to: Option<String>,
    pub mode: Option<Mode>,
    pub class: Option<Class>,
    pub effective_class: Option<Class>,
    /// The flow, mode, limit and destination waivers the decision reports,
    /// in any order; an empty list expects none (AQ-04).
    pub waivers: Option<Vec<String>>,
    /// The request's categories, the decision's `categories`, in any order;
    /// an empty list expects none (AQ-04).
    pub categories: Option<Vec<String>>,
}

/// One case: its facts (without the evaluation date, when the case gives
/// none) and its expectation.
#[derive(Clone, Debug)]
pub struct Case {
    pub id: String,
    /// The case's own `as_of`; otherwise the run's date applies.
    pub as_of: Option<Date>,
    /// The facts; `as_of` is a placeholder until [`Case::facts`] fills it in.
    facts: Facts,
    /// Categories the case names (taint), for checking against the policy.
    pub categories: Vec<String>,
    pub expect: Expect,
}

impl Case {
    /// The facts, evaluated on the case's own date or `default_as_of`.
    pub fn facts(&self, default_as_of: Date) -> Facts {
        Facts { as_of: self.as_of.unwrap_or(default_as_of), ..self.facts.clone() }
    }

    pub fn destination(&self) -> &str {
        &self.facts.destination
    }
}

/// A parsed fixture file.
#[derive(Clone, Debug)]
pub struct FixtureFile {
    /// Lower-case hex SHA-256 of the bytes read.
    pub sha256: String,
    pub policy_sha256: Option<String>,
    pub cases: Vec<Case>,
}

/// Read a fixture file of at most [`MAX_FIXTURE_BYTES`].
pub fn read_file(path: &Path) -> Result<FixtureFile, FixtureError> {
    let io = |e| FixtureError::Io(path.display().to_string(), e);
    let file = std::fs::File::open(path).map_err(io)?;
    let mut bytes = Vec::new();
    file.take(MAX_FIXTURE_BYTES as u64 + 1).read_to_end(&mut bytes).map_err(io)?;
    parse(&bytes)
}

fn line_of(text: &str, offset: usize) -> usize {
    text[..offset.min(text.len())].matches('\n').count() + 1
}

/// A TOML error by message and line only: `toml` would quote the source.
fn toml_error(text: &str, e: &toml::de::Error) -> FixtureError {
    let at = e.span().map(|s| format!(" (line {})", line_of(text, s.start))).unwrap_or_default();
    // The texts of the data policy: chosen by the kind of the error.
    invalid(format!("{}{at}", super::format::scrub(e.message())))
}

fn short(what: &str, s: &str) -> Result<(), FixtureError> {
    if s.is_empty() || s.chars().count() > MAX_SHORT || s.chars().any(char::is_control) {
        return Err(invalid(format!("{what} must be 1-{MAX_SHORT} characters without control characters")));
    }
    Ok(())
}

fn token(what: &str, s: &str) -> Result<(), FixtureError> {
    if valid_id(s) {
        Ok(())
    } else {
        Err(invalid(format!("{what} must be 1-64 of A-Z a-z 0-9 . _ - and start with a letter or digit")))
    }
}

fn dest_id(what: &str, s: &str) -> Result<(), FixtureError> {
    if valid_destination_id(s) {
        Ok(())
    } else {
        Err(invalid(format!("{what} must be a destination id (1-64 of a-z 0-9 -)")))
    }
}

fn principal(what: &str, p: &str) -> Result<(), FixtureError> {
    let ok = (p.strip_prefix("spiffe://").is_some_and(|r| !r.is_empty() && !r.starts_with('/'))
        || p.strip_prefix("oidc:").is_some_and(|r| !r.is_empty()))
        && p.len() <= MAX_SHORT
        && !p.chars().any(|c| c.is_whitespace() || c.is_control());
    if ok {
        Ok(())
    } else {
        Err(invalid(format!("{what} is not a principal (spiffe://trust-domain/path or oidc:subject)")))
    }
}

/// Parse and validate a fixture file's bytes.
pub fn parse(bytes: &[u8]) -> Result<FixtureFile, FixtureError> {
    if bytes.len() > MAX_FIXTURE_BYTES {
        return Err(FixtureError::TooLarge { limit: MAX_FIXTURE_BYTES });
    }
    let sha256 = sha256_hex(bytes);
    let text = std::str::from_utf8(bytes).map_err(|_| invalid("the file is not UTF-8"))?;

    // Credential shapes anywhere in the raw file, before any parser can
    // quote it, and in every decoded string value (TOML escapes such as
    // `\n` or `\u0041` would hide a shape from the raw scan).
    let hits = credential_lines(text);
    let by_case = toml::from_str::<toml::Table>(text).ok().map(|t| cases_with_shapes(&t)).unwrap_or_default();
    if !hits.is_empty() || !by_case.is_empty() {
        // Attribute to cases when the file parses; never show the text.
        let msg = if by_case.is_empty() {
            let list: Vec<String> = hits.iter().take(8).map(|(l, n)| format!("'{n}' on line {l}")).collect();
            format!("credential-shaped text ({})", list.join(", "))
        } else {
            let list: Vec<String> = by_case.iter().take(8).map(|(at, n)| format!("'{n}' {at}")).collect();
            format!("credential-shaped text ({})", list.join(", "))
        };
        return Err(FixtureError::Credential(msg));
    }

    let raw: RawFile = toml::from_str(text).map_err(|e| toml_error(text, &e))?;
    if raw.schema_version != FIXTURE_SCHEMA_VERSION {
        return Err(invalid(format!("schema_version must be {FIXTURE_SCHEMA_VERSION}")));
    }
    if raw.kind.as_deref().is_some_and(|k| k != FIXTURE_KIND) {
        return Err(invalid(format!("kind must be \"{FIXTURE_KIND}\"")));
    }
    if let Some(d) = &raw.description {
        if d.chars().count() > MAX_TEXT || d.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
            return Err(invalid("description is too long or contains control characters"));
        }
    }
    let policy_sha256 = match &raw.policy_sha256 {
        Some(h) if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) => Some(h.to_ascii_lowercase()),
        Some(_) => return Err(invalid("policy_sha256 must be 64 hexadecimal digits")),
        None => None,
    };
    if raw.case.is_empty() {
        return Err(invalid("the file has no [[case]]"));
    }
    if raw.case.len() > MAX_CASES {
        return Err(invalid(format!("more than {MAX_CASES} cases")));
    }
    let mut seen = BTreeSet::new();
    let mut cases = Vec::with_capacity(raw.case.len());
    for c in raw.case {
        token("case id", &c.id)?;
        if !seen.insert(c.id.clone()) {
            return Err(invalid(format!("duplicate case id '{}'", c.id)));
        }
        cases.push(case(c)?);
    }
    Ok(FixtureFile { sha256, policy_sha256, cases })
}

/// Where a string value matches a credential shape, with the shape: a case
/// by its id or, when that is not a valid id or is itself the match, by its
/// number.
fn cases_with_shapes(t: &toml::Table) -> Vec<(String, &'static str)> {
    fn strings<'a>(v: &'a toml::Value, out: &mut Vec<&'a str>) {
        match v {
            toml::Value::String(s) => out.push(s),
            toml::Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
            toml::Value::Table(t) => t.values().for_each(|x| strings(x, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    // Values outside the cases (a file `description`, unknown keys).
    let mut top = Vec::new();
    for (k, v) in t {
        if k != "case" || !v.is_array() {
            strings(v, &mut top);
        }
    }
    let mut names = BTreeSet::new();
    for s in top {
        names.extend(credential_shapes(s));
    }
    for n in names {
        out.push(("outside any case".to_string(), n));
    }
    for (i, c) in t.get("case").and_then(toml::Value::as_array).into_iter().flatten().enumerate() {
        let id = c.get("id").and_then(toml::Value::as_str).filter(|i| valid_id(i) && credential_shapes(i).is_empty());
        let at = id.map_or_else(|| format!("in case number {}", i + 1), |id| format!("in case '{id}'"));
        let mut all = Vec::new();
        strings(c, &mut all);
        let mut names = BTreeSet::new();
        for s in all {
            names.extend(credential_shapes(s));
        }
        for n in names {
            out.push((at.clone(), n));
        }
    }
    out
}

/// `counters.limits`: the count of each limit, by its id.
fn limit_counters(ctx: &str, limits: BTreeMap<String, RawCounters>) -> Result<BTreeMap<String, Counters>, FixtureError> {
    if limits.len() > MAX_LIST {
        return Err(invalid(format!("{ctx}: counters.limits has more than {MAX_LIST} entries")));
    }
    let mut out = BTreeMap::new();
    for (id, k) in limits {
        token(&format!("{ctx}: counters.limits"), &id)?;
        out.insert(id, Counters { requests: k.requests, bytes: k.bytes, distinct_entities: k.distinct_entities, tool_calls: k.tool_calls });
    }
    Ok(out)
}

fn case(c: RawCase) -> Result<Case, FixtureError> {
    let ctx = format!("case '{}'", c.id);
    if let Some(d) = &c.description {
        if d.chars().count() > MAX_TEXT || d.chars().any(|ch| ch.is_control() && ch != '\n' && ch != '\t') {
            return Err(invalid(format!("{ctx}: description is too long or contains control characters")));
        }
    }
    if let Some(p) = &c.principal {
        principal(&format!("{ctx}: principal"), p)?;
    }
    let scope = match c.scope {
        Some(s) => {
            if let Some(p) = &s.project {
                token(&format!("{ctx}: scope.project"), p)?;
            }
            if let Some(e) = &s.env {
                token(&format!("{ctx}: scope.env"), e)?;
            }
            Scope { project: s.project, env: s.env }
        }
        None => Scope::default(),
    };
    dest_id(&format!("{ctx}: destination"), &c.destination)?;
    if c.parts.len() > MAX_PARTS {
        return Err(invalid(format!("{ctx}: more than {MAX_PARTS} parts")));
    }
    let mut parts = Vec::with_capacity(c.parts.len());
    for (i, p) in c.parts.into_iter().enumerate() {
        let pctx = format!("{ctx}: parts[{i}]");
        if let Some(t) = &p.text {
            if t.len() > MAX_TEXT || t.chars().any(|ch| ch.is_control() && !matches!(ch, '\n' | '\t' | '\r')) {
                return Err(invalid(format!("{pctx}: text is longer than {MAX_TEXT} bytes or contains control characters")));
            }
        }
        for (k, v) in [("label", &p.label), ("asserted_label", &p.asserted_label)] {
            // An empty label is a label (P0Ab-11).
            if let Some(v) = v.as_ref().filter(|v| !v.is_empty()) {
                short(&format!("{pctx}: {k}"), v)?;
            }
        }
        let source = match p.source {
            Some(s) => {
                let f = SourceFacts {
                    mcp_server: s.mcp_server,
                    tool: s.tool,
                    path: s.path,
                    db: s.db,
                    schema: s.schema,
                    table: s.table,
                    column: s.column,
                    bucket: s.bucket,
                    collection: s.collection,
                };
                let keys = [
                    ("mcp_server", &f.mcp_server),
                    ("tool", &f.tool),
                    ("path", &f.path),
                    ("db", &f.db),
                    ("schema", &f.schema),
                    ("table", &f.table),
                    ("column", &f.column),
                    ("bucket", &f.bucket),
                    ("collection", &f.collection),
                ];
                if keys.iter().all(|(_, v)| v.is_none()) {
                    return Err(invalid(format!("{pctx}: source names no key")));
                }
                for (k, v) in keys {
                    if let Some(v) = v {
                        short(&format!("{pctx}: source.{k}"), v)?;
                    }
                }
                Some(f)
            }
            None => None,
        };
        if p.detections.len() > MAX_LIST {
            return Err(invalid(format!("{pctx}: more than {MAX_LIST} detections")));
        }
        let mut detections = Vec::with_capacity(p.detections.len());
        for d in p.detections {
            if !is_builtin_detector(&d.detector) {
                return Err(invalid(format!(
                    "{pctx}: detections name a detector that is not built in (credential detectors: {})",
                    CREDENTIAL_DETECTORS.join(", ")
                )));
            }
            detections.push(Detection { detector: d.detector, count: d.count });
        }
        // The text is dropped here: the engine decides on facts only.
        parts.push(Part { source, label: p.label, asserted_label: p.asserted_label, detections });
    }
    let mut categories = Vec::new();
    let session_taint = match c.session_taint {
        Some(t) => {
            if t.categories.len() > MAX_LIST {
                return Err(invalid(format!("{ctx}: session_taint has more than {MAX_LIST} categories")));
            }
            for cat in &t.categories {
                token(&format!("{ctx}: session_taint.categories"), cat)?;
            }
            categories.extend(t.categories.iter().cloned());
            Some(Taint { class: t.class, categories: t.categories })
        }
        None => None,
    };
    for (k, list) in [("kill_switch", &c.kill_switch), ("unreachable", &c.unreachable)] {
        if list.len() > MAX_LIST {
            return Err(invalid(format!("{ctx}: {k} has more than {MAX_LIST} entries")));
        }
        for d in list {
            if !(k == "kill_switch" && d == "*") {
                dest_id(&format!("{ctx}: {k}"), d)?;
            }
        }
    }
    if c.drift.len() > MAX_LIST {
        return Err(invalid(format!("{ctx}: drift has more than {MAX_LIST} entries")));
    }
    let (counters, limit_counters) = match c.counters {
        Some(k) => {
            let shared =
                Counters { requests: k.requests, bytes: k.bytes, distinct_entities: k.distinct_entities, tool_calls: k.tool_calls };
            if k.limits.is_some() && shared != Counters::default() {
                return Err(invalid(format!("{ctx}: counters gives one count for all limits and counters.limits; give one of the two")));
            }
            (shared, k.limits.map(|l| limit_counters(&ctx, l)).transpose()?)
        }
        None => (Counters::default(), None),
    };

    let e = c.expect;
    if let Some(r) = &e.rule {
        let ok = valid_id(r) || r.strip_prefix("aegisq.").is_some_and(valid_id);
        if !ok {
            return Err(invalid(format!("{ctx}: expect.rule is not a rule id")));
        }
    }
    let transform = match e.transform.as_deref() {
        None => None,
        Some(t) => Some(super::engine::parse_transforms_label(t).ok_or_else(|| {
            invalid(format!("{ctx}: expect.transform must be none, redact, drop-field or drop-field+redact (combined, in that order)"))
        })?),
    };
    if let Some(r) = &e.reroute_to {
        dest_id(&format!("{ctx}: expect.reroute_to"), r)?;
    }
    // AQ-04: an outcome that carries an effect must state it, so a case
    // cannot pass on the outcome alone while the transform or the target
    // changes.
    if e.outcome == Outcome::AllowWithTransform && transform.is_none() {
        return Err(invalid(format!("{ctx}: expect.outcome allow-with-transform needs expect.transform")));
    }
    if e.outcome == Outcome::Reroute && e.reroute_to.is_none() {
        return Err(invalid(format!("{ctx}: expect.outcome reroute needs expect.reroute_to")));
    }
    if let Some(ws) = &e.waivers {
        if ws.len() > MAX_LIST {
            return Err(invalid(format!("{ctx}: expect.waivers has more than {MAX_LIST} entries")));
        }
        if ws.iter().any(|w| !valid_id(w)) {
            return Err(invalid(format!("{ctx}: expect.waivers holds a value that is not a waiver id")));
        }
    }
    if let Some(cats) = &e.categories {
        if cats.len() > MAX_LIST {
            return Err(invalid(format!("{ctx}: expect.categories has more than {MAX_LIST} entries")));
        }
        for cat in cats {
            token(&format!("{ctx}: expect.categories"), cat)?;
        }
    }
    let expect = Expect {
        outcome: e.outcome,
        would_be: e.would_be,
        rule: e.rule,
        transform,
        reroute_to: e.reroute_to,
        mode: e.mode,
        class: e.class,
        effective_class: e.effective_class,
        waivers: e.waivers,
        categories: e.categories,
    };
    let facts = Facts {
        as_of: Date::MIN,
        principal: c.principal,
        scope,
        operation: c.operation,
        destination: c.destination,
        parts,
        session_taint,
        kill_switch: c.kill_switch,
        drift: c.drift,
        counters,
        limit_counters,
        transform_fails: c.transform_fails,
        unreachable: c.unreachable,
    };
    Ok(Case { id: c.id, as_of: c.as_of.map(|d| d.0), facts, categories, expect })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shapes_have_unique_known_names() {
        let mut names = BTreeSet::new();
        for (n, _) in CREDENTIAL_SHAPES {
            assert!(CREDENTIAL_DETECTORS.contains(n), "{n} is not a built-in credential detector");
            assert!(names.insert(*n));
        }
        assert_eq!(SHAPE_RES.len(), CREDENTIAL_SHAPES.len());
    }

    #[test]
    fn a_toml_error_does_not_quote_the_source() {
        let marker = "Zq7 marker value Zq7";
        let text = format!("schema_version = 1\n[[case]]\nid = \"a\"\noperation = \"{marker}\"\n");
        let err = parse(text.as_bytes()).unwrap_err().to_string();
        assert!(!err.contains("marker value") && !err.contains("Zq7"), "{err}");
        assert!(err.contains("line 4"), "{err}");
    }

    /// W1-19b-v1-leftovers: fixture errors share the data-policy scrubber,
    /// so single-quoted pieces and numbers after "got" are not repeated
    /// either, and the message stays one line.
    #[test]
    fn fixture_errors_repeat_no_input() {
        let marker = "Zq7cNry3K9mX2wL4";
        let base = "schema_version = 1\n[[case]]\nid = \"a\"\noperation = \"llm.chat\"\ndestination = \"d\"\n";
        for extra in [
            format!("expect = {{ outcome = \"{marker}\" }}\n"),
            format!("{marker} = 1\nexpect = {{ outcome = \"deny\" }}\n"),
            format!("as_of = \"{marker}\"\nexpect = {{ outcome = \"deny\" }}\n"),
            format!("expect = {{ outcome = \"deny\", rule = '{marker}', x = 1 }}\n"),
            format!("expect = {{ outcome = \"deny\" }}\ncounters = {{ requests = -{} }}\n", 7_734_981_234_i64),
        ] {
            let err = parse(format!("{base}{extra}").as_bytes()).unwrap_err().to_string();
            assert!(!err.contains("Zq7cNry3") && !err.contains("7734981234") && !err.contains('\n'), "{err}");
        }
    }
}
