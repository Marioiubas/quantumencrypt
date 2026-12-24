//! What a report says about itself that decides how far a gate can trust
//! it: whether its scan was complete, and where its assumptions came from.
//!
//! `aegisq diff` and `aegisq policy check` work on a finished report. A
//! finding that is missing from it is good news only when the scan looked,
//! so both read the report's `coverage` and treat an incomplete one as
//! inconclusive, as `scan --fail-on` does.

use aegisq_core::untrusted::safe_message;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Reasons kept of an incomplete scan; the rest is counted.
const MAX_REASONS: usize = 16;

/// Whether the scan behind a report analysed everything in its declared
/// scope, as the report says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(from = "RawCoverage")]
#[schemars(!from)]
pub struct EvidenceCoverage {
    /// False when something in the declared scope was not analysed: what is
    /// missing from the report proves nothing about it.
    pub complete: bool,
    /// Why not, one line each; empty for a complete scan.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub incomplete_because: Vec<String>,
}

/// The `coverage` of a native report, as far as it is read.
#[derive(Deserialize)]
struct RawCoverage {
    complete: bool,
    #[serde(default)]
    coverage_failures: Vec<RawFailure>,
}

#[derive(Deserialize)]
struct RawFailure {
    #[serde(default)]
    detail: String,
}

impl From<RawCoverage> for EvidenceCoverage {
    fn from(r: RawCoverage) -> Self {
        EvidenceCoverage::new(r.complete, r.coverage_failures.into_iter().map(|f| f.detail))
    }
}

impl EvidenceCoverage {
    /// A report that calls itself complete and lists failures is read as
    /// incomplete.
    pub fn new(complete: bool, failures: impl IntoIterator<Item = String>) -> Self {
        let mut because: Vec<String> = Vec::new();
        let mut more = 0;
        for f in failures {
            if because.len() < MAX_REASONS {
                because.push(safe_message(&f));
            } else {
                more += 1;
            }
        }
        if more > 0 {
            because.push(format!("and {more} more"));
        }
        EvidenceCoverage { complete: complete && because.is_empty(), incomplete_because: because }
    }

    /// The reasons in one line, for a message.
    pub fn why(&self) -> String {
        match self.incomplete_because.is_empty() {
            true => "the report gives no reason".into(),
            false => self.incomplete_because.join("; "),
        }
    }
}

/// Where the `aegisq.toml` of a scan came from. Its scopes name the parts of
/// the tree that a rule's `scope` selects, so whoever writes it decides what
/// such a rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyOrigin {
    /// A file outside the scanned tree, named with `--config`.
    NamedFile,
    /// A file in the scanned tree: the author of a change under review can
    /// edit it in the same change.
    ScannedTree,
}

impl PolicyOrigin {
    pub fn label(self) -> &'static str {
        match self {
            PolicyOrigin::NamedFile => "named-file",
            PolicyOrigin::ScannedTree => "scanned-tree",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [PolicyOrigin::NamedFile, PolicyOrigin::ScannedTree].into_iter().find(|o| o.label() == s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_is_read_from_a_report_and_fails_closed() {
        let read = |s: &str| serde_json::from_str::<EvidenceCoverage>(s);
        assert!(read(r#"{"complete": true, "coverage_failures": [], "scope": {}}"#).unwrap().complete);
        let c =
            read(r#"{"complete": false, "coverage_failures": [{"kind": "x", "count": 1, "detail": "1 file\u001b[2J not read"}]}"#).unwrap();
        assert!(!c.complete);
        assert_eq!(c.incomplete_because, ["1 file [2J not read"]);
        // A failure listed under `complete: true` counts.
        assert!(!read(r#"{"complete": true, "coverage_failures": [{"detail": "x"}]}"#).unwrap().complete);
        assert!(read(r#"{"coverage_failures": []}"#).is_err(), "coverage that does not say");
        let many = EvidenceCoverage::new(false, (0..100).map(|i| i.to_string()));
        assert_eq!(many.incomplete_because.len(), MAX_REASONS + 1);
        assert_eq!(many.incomplete_because.last().unwrap(), "and 84 more");
    }
}
