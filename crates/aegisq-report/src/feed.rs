//! The inventory feed (`aegisq scan --inventory-feed PATH`; experimental,
//! UNREVIEWED): the crypto and AI inventory of one scan as JSON Lines, one
//! record per cryptographic finding and per AI asset, for an inventory store
//! such as IntelligenceOS to upsert (docs/design/aibom.md, section 5).
//!
//! * `scan` writes the file and nothing else: it never sends it anywhere.
//!   Any upload is the operator's own tooling.
//! * `subject` and `fingerprint` together are the idempotency key for
//!   upserts; `fingerprint` is the fp1 of the native report, so a feed record
//!   joins the report, SARIF and `policy check` output by it. By default
//!   `subject` is the report's, the scanned directory's or image's own name,
//!   which two repositories can share (`orgA/payments`, `orgB/payments`);
//!   `scan --feed-subject NAME` sets a qualified one (for example
//!   `$GITHUB_REPOSITORY`), and `subject_explicit` says which a record
//!   carries, so a store can refuse to upsert on a name that is not unique
//!   (PR-outputs-4).
//! * No `evidence`, `notes` or suppression reason is written: the feed is for
//!   inventory and joins, not review, and holds less than the report. AI
//!   endpoints carry the normalised host and port only.
//! * Records come in the report's canonical order (findings, then AI assets)
//!   and each line's keys in a fixed order, so the same report gives the same
//!   bytes; with `--reproducible` the whole feed is byte-identical.
//!
//! Each line is described by `schemas/experimental/aegisq-inventory.v1.schema.json`.

use crate::Report;
use aegisq_core::untrusted::{json_document, safe_identifier};
use aegisq_core::{AiAsset, Confidence, QuantumStatus, Usage};
use aegisq_policy::AssessedFinding;
use schemars::JsonSchema;
use serde::Serialize;

/// Major version of the feed record format.
pub const FEED_SCHEMA_VERSION: &str = "1";

/// What a record is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RecordKind {
    /// A cryptographic finding (`findings` of the native report).
    Crypto,
    /// An AI asset (`ai_assets` of the native report, `scan --ai`).
    Ai,
}

/// An AI endpoint as the feed carries it: the normalised host and the
/// explicit port, nothing else.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct FeedEndpoint {
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// Takes `subject_explicit` out of the record schema's `required` list: the field is always written, but feed lines
/// written before it was added must stay valid against schema version 1.
fn subject_explicit_optional(schema: &mut schemars::Schema) {
    if let Some(serde_json::Value::Array(required)) = schema.get_mut("required") {
        required.retain(|name| name != "subject_explicit");
    }
}

/// One line of the inventory feed.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[schemars(rename = "InventoryRecord", transform = subject_explicit_optional)]
pub struct Record {
    /// [`FEED_SCHEMA_VERSION`].
    #[schemars(extend("const" = "1"))]
    pub schema_version: &'static str,
    pub record: RecordKind,
    /// The scan subject: the name given with `scan --feed-subject`, or else the report's (the scanned directory's or
    /// image's own name, which other repositories may share).
    pub subject: String,
    /// Whether `subject` was given explicitly (`scan --feed-subject`). When false it is only the scanned directory's or
    /// image's own name, and `subject` with `fingerprint` is not unique across repositories. Always written; optional in
    /// the schema so that records written before the field was added stay valid (read as false).
    #[schemars(extend("default" = false))]
    pub subject_explicit: bool,
    /// When the scan ran, RFC 3339, as in the report (from SOURCE_DATE_EPOCH when reproducible).
    pub generated: String,
    /// The fp1 fingerprint of the native report; with `subject`, the key for upserts.
    #[schemars(regex(pattern = r"^[0-9a-f]{16}$"))]
    pub fingerprint: String,
    /// Crypto: the asset type (`algorithm`, `certificate`, `protocol`, `key-material`, `library`). AI: the AI kind
    /// (`ai-sdk`, `ai-endpoint`, ...). New kinds may be added; treat an unknown kind as opaque.
    pub kind: String,
    /// Display name of the finding, or the AI asset's package, server, host or model name.
    pub name: String,
    /// AI records: the attributed provider (a name from the rule table, not a verified fact).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Crypto records: the primary algorithm's name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    /// Crypto records: the effective quantum status, as assessed in the report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<QuantumStatus>,
    /// Crypto records: what the cryptography is used for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    /// AI records: the normalised endpoint host and port.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<FeedEndpoint>,
    /// Path relative to the scan root (or the image path).
    pub path: String,
    /// 1-based line, when the finding has one.
    pub line: Option<usize>,
    pub confidence: Confidence,
    /// Suppressed with `aegisq:ignore` (the reason is not written). Suppressed items stay in the inventory.
    pub suppressed: bool,
}

/// The longest subject `scan --feed-subject` accepts, in characters.
pub const MAX_SUBJECT: usize = 256;

/// Whether `s` may be a feed subject: 1 to [`MAX_SUBJECT`] characters, no
/// control characters, not only whitespace, and no credential in it (the
/// address of a repository can hold one): every record repeats the subject.
pub fn valid_subject(s: &str) -> bool {
    let chars = s.chars().count();
    !s.trim().is_empty() && chars <= MAX_SUBJECT && !s.chars().any(char::is_control) && safe_identifier(s, MAX_SUBJECT) == s
}

/// The subject records carry, and whether it was given explicitly.
struct Subject<'a> {
    name: &'a str,
    explicit: bool,
}

fn crypto(report: &Report, subject: &Subject, f: &AssessedFinding) -> Record {
    Record {
        schema_version: FEED_SCHEMA_VERSION,
        record: RecordKind::Crypto,
        subject: subject.name.to_string(),
        subject_explicit: subject.explicit,
        generated: report.generated.clone(),
        fingerprint: f.fingerprint.clone(),
        kind: f.finding.asset.label().to_string(),
        name: f.finding.name(),
        provider: None,
        algorithm: f.finding.algorithm.as_ref().map(|a| a.name.clone()),
        status: Some(f.assessment.status),
        usage: Some(f.finding.usage),
        endpoint: None,
        path: f.finding.location.path.clone(),
        line: f.finding.location.line,
        confidence: f.finding.confidence,
        suppressed: f.finding.suppressed.is_some(),
    }
}

fn ai(report: &Report, subject: &Subject, a: &AiAsset) -> Record {
    Record {
        schema_version: FEED_SCHEMA_VERSION,
        record: RecordKind::Ai,
        subject: subject.name.to_string(),
        subject_explicit: subject.explicit,
        generated: report.generated.clone(),
        fingerprint: a.fingerprint.clone(),
        kind: a.kind.label().to_string(),
        name: a.name.clone(),
        provider: a.provider.clone(),
        algorithm: None,
        status: None,
        usage: None,
        endpoint: a.endpoint.as_ref().map(|e| FeedEndpoint { host: e.host.clone(), port: e.port }),
        path: a.location.path.clone(),
        line: a.location.line,
        confidence: a.confidence,
        suppressed: a.suppressed.is_some(),
    }
}

/// The records of `report`: every finding, then every AI asset, in the
/// report's canonical order. `subject` is the name given with
/// `scan --feed-subject` (checked with [`valid_subject`] by the caller);
/// `None` keeps the report's subject, marked as not explicit.
pub fn records(report: &Report, subject: Option<&str>) -> Vec<Record> {
    let subject = match subject {
        Some(name) => Subject { name, explicit: true },
        None => Subject { name: &report.subject, explicit: false },
    };
    report.findings.iter().map(|f| crypto(report, &subject, f)).chain(report.ai_assets().iter().map(|a| ai(report, &subject, a))).collect()
}

/// The feed as JSON Lines: one compact JSON object per line, each line ending
/// in a newline. An empty inventory is an empty file. `subject` as for
/// [`records`].
pub fn to_feed(report: &Report, subject: Option<&str>) -> String {
    let mut out = String::new();
    for r in records(report, subject) {
        out.push_str(&json_document(serde_json::to_string(&r).expect("a feed record serialises")));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegisq_core::{algorithm, AiEndpoint, AiKind, AssetKind, Finding, Location};
    use aegisq_policy::{assess_all, Policy};

    fn report() -> Report {
        let policy = Policy::default();
        let mut f = Finding::new(
            AssetKind::Algorithm,
            Some(algorithm::rsa(Some(2048))),
            Usage::KeyEstablishment,
            Location { path: "src/a.py".into(), line: Some(3) },
            "t",
        );
        f.evidence = "EVIDENCE-MARKER".into();
        f.notes = vec!["NOTE-MARKER".into()];
        f.suppressed = Some("REASON-MARKER".into());
        let r = Report::new(
            "subj".into(),
            "1970-01-01T00:00:00Z".into(),
            &policy,
            None,
            assess_all(vec![f], &policy),
            Default::default(),
            vec![],
        );
        let mut a = AiAsset::new(
            AiKind::AiEndpoint,
            "api.openai.com",
            Location { path: "src/a.py".into(), line: Some(4) },
            "ai.x",
            Confidence::High,
        );
        a.provider = Some("openai".into());
        a.endpoint = Some(AiEndpoint { scheme: "https".into(), host: "api.openai.com".into(), port: Some(8443) });
        a.notes = vec!["NOTE-MARKER".into()];
        r.with_ai_assets(vec![a])
    }

    #[test]
    fn one_line_per_finding_and_asset_without_evidence() {
        let r = report();
        let feed = to_feed(&r, None);
        let lines: Vec<&str> = feed.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(feed.ends_with('\n'));
        for m in ["EVIDENCE-MARKER", "NOTE-MARKER", "REASON-MARKER", "evidence", "notes"] {
            assert!(!feed.contains(m), "{m} in the feed");
        }
        let c: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(c["record"], "crypto");
        assert_eq!(c["fingerprint"], r.findings[0].fingerprint);
        assert_eq!(c["suppressed"], true);
        assert_eq!(c["algorithm"], "RSA-2048");
        let a: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(a["record"], "ai");
        assert_eq!(a["fingerprint"], r.ai_assets()[0].fingerprint);
        assert_eq!(a["endpoint"], serde_json::json!({"host": "api.openai.com", "port": 8443}));
        assert_eq!(a["subject"], "subj");
        assert_eq!((c["subject_explicit"].clone(), a["subject_explicit"].clone()), (false.into(), false.into()));
    }

    /// PR-outputs-4: two repositories with the same directory name give
    /// different upsert keys once each names itself, and every record says
    /// whether its subject was explicit.
    #[test]
    fn an_explicit_subject_keeps_repositories_apart() {
        let r = report();
        let key = |feed: &str| -> Vec<(String, String)> {
            feed.lines()
                .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
                .map(|v| (v["subject"].as_str().unwrap().to_string(), v["fingerprint"].as_str().unwrap().to_string()))
                .collect()
        };
        let a = to_feed(&r, Some("orgA/payments"));
        let b = to_feed(&r, Some("orgB/payments"));
        assert_ne!(key(&a), key(&b));
        assert_eq!(key(&to_feed(&r, None)), key(&to_feed(&r, None)));
        for line in a.lines() {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!((v["subject"].as_str(), v["subject_explicit"].as_bool()), (Some("orgA/payments"), Some(true)));
        }
        assert!(valid_subject("orgA/payments"));
        for bad in ["", "  ", "a\nb", "a\u{1b}[2J"] {
            assert!(!valid_subject(bad), "{bad:?}");
        }
        assert!(!valid_subject(&"x".repeat(MAX_SUBJECT + 1)));
        // U1b-13: an address with a password or a token in it.
        let token = format!("{}_{}", "ghp", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        for bad in [
            "https://bob:tigerlily@git.example/o/r".to_string(),
            format!("https://{token}@github.com/o/r"),
            "https://git.example/o/r?access_token=tigerlily7".into(),
        ] {
            assert!(!valid_subject(&bad), "{bad}");
        }
        for good in
            ["https://git.example/o/r.git", "git@git.example:o/r", "registry.example:5000/a/b@sha256", "Zahlungen \u{fc}ber alles", "a  b"]
        {
            assert!(valid_subject(good), "{good}");
        }
    }

    #[test]
    fn an_empty_inventory_is_an_empty_feed() {
        let policy = Policy::default();
        let r = Report::new("s".into(), "t".into(), &policy, None, vec![], Default::default(), vec![]);
        assert_eq!(to_feed(&r, None), "");
    }
}
