//! The inventory feed (`aegisq scan --inventory-feed PATH`; experimental,
//! UNREVIEWED): the crypto and AI inventory of one scan as JSON Lines, one
//! record per cryptographic finding and per AI asset, for an inventory store
//! such as IntelligenceOS to upsert (docs/design/aibom.md, section 5).
//!
//! * `scan` writes the file and nothing else: it never sends it anywhere.
//!   Any upload is the operator's own tooling.
//! * `subject` and `fingerprint` together are the idempotency key for
//!   upserts; `fingerprint` is the fp1 of the native report, so a feed record
//!   joins the report, SARIF and `policy check` output by it.
//! * No `evidence`, `notes` or suppression reason is written: the feed is for
//!   inventory and joins, not review, and holds less than the report. AI
//!   endpoints carry the normalised host and port only.
//! * Records come in the report's canonical order (findings, then AI assets)
//!   and each line's keys in a fixed order, so the same report gives the same
//!   bytes; with `--reproducible` the whole feed is byte-identical.
//!
//! Each line is described by `schemas/experimental/aegisq-inventory.v1.schema.json`.

use crate::Report;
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

/// One line of the inventory feed.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[schemars(rename = "InventoryRecord")]
pub struct Record {
    /// [`FEED_SCHEMA_VERSION`].
    #[schemars(extend("const" = "1"))]
    pub schema_version: &'static str,
    pub record: RecordKind,
    /// The scan subject (the scanned directory or image name), as in the report.
    pub subject: String,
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

fn crypto(report: &Report, f: &AssessedFinding) -> Record {
    Record {
        schema_version: FEED_SCHEMA_VERSION,
        record: RecordKind::Crypto,
        subject: report.subject.clone(),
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

fn ai(report: &Report, a: &AiAsset) -> Record {
    Record {
        schema_version: FEED_SCHEMA_VERSION,
        record: RecordKind::Ai,
        subject: report.subject.clone(),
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
/// report's canonical order.
pub fn records(report: &Report) -> Vec<Record> {
    report.findings.iter().map(|f| crypto(report, f)).chain(report.ai_assets().iter().map(|a| ai(report, a))).collect()
}

/// The feed as JSON Lines: one compact JSON object per line, each line ending
/// in a newline. An empty inventory is an empty file.
pub fn to_feed(report: &Report) -> String {
    let mut out = String::new();
    for r in records(report) {
        out.push_str(&serde_json::to_string(&r).expect("a feed record serialises"));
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
        let feed = to_feed(&r);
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
    }

    #[test]
    fn an_empty_inventory_is_an_empty_feed() {
        let policy = Policy::default();
        let r = Report::new("s".into(), "t".into(), &policy, None, vec![], Default::default(), vec![]);
        assert_eq!(to_feed(&r), "");
    }
}
