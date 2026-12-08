//! SARIF 2.1.0 output, so findings show up in code-scanning UIs and CI.
//! Informational findings (post-quantum or hybrid, no action) are omitted.
//! Suppressed findings are included with an `inSource` suppression, so code
//! scanning shows them as dismissed with the reason given. Every result
//! carries a `partialFingerprints` entry that survives line moves.

use crate::Report;
use aegisq_core::QuantumStatus;
use aegisq_policy::Priority;
use serde_json::{json, Value};

fn rule(status: QuantumStatus) -> (&'static str, &'static str, &'static str) {
    match status {
        QuantumStatus::ClassicallyBroken => {
            ("AQ001", "classically-broken-cryptography", "Cryptography that is broken or deprecated under classical attack today.")
        }
        QuantumStatus::QuantumVulnerable => (
            "AQ002",
            "quantum-vulnerable-cryptography",
            "Public-key cryptography broken by Shor's algorithm on a cryptographically relevant quantum computer.",
        ),
        QuantumStatus::ReducedMargin => {
            ("AQ003", "reduced-quantum-margin", "Symmetric or hash primitive with a reduced security margin; review against policy.")
        }
        QuantumStatus::Unknown => ("AQ004", "unclassified-cryptography", "Cryptography that could not be classified automatically."),
        QuantumStatus::Hybrid | QuantumStatus::QuantumResistant => {
            ("AQ000", "post-quantum-cryptography", "Post-quantum or hybrid cryptography.")
        }
    }
}

fn level(p: Priority) -> &'static str {
    match p {
        Priority::Critical | Priority::High => "error",
        Priority::Medium => "warning",
        _ => "note",
    }
}

pub fn to_sarif(report: &Report) -> Value {
    // AQ000 is declared too: hybrid and post-quantum findings above the Info
    // priority are reported under it, and every result's ruleId must name a rule.
    let statuses = [
        QuantumStatus::Hybrid,
        QuantumStatus::ClassicallyBroken,
        QuantumStatus::QuantumVulnerable,
        QuantumStatus::ReducedMargin,
        QuantumStatus::Unknown,
    ];
    let rules: Vec<Value> = statuses
        .iter()
        .map(|s| {
            let (id, name, desc) = rule(*s);
            json!({"id": id, "name": name, "shortDescription": {"text": desc}, "helpUri": "https://csrc.nist.gov/projects/post-quantum-cryptography"})
        })
        .collect();

    let results: Vec<Value> = report
        .findings
        .iter()
        .filter(|f| f.assessment.priority != Priority::Info)
        .map(|f| {
            let (id, _, _) = rule(f.assessment.status);
            let mut region = json!({});
            if let Some(l) = f.finding.location.line {
                region = json!({"startLine": l});
            }
            let mut msg = format!(
                "{} ({}, {}): {}. {}",
                f.finding.name(),
                f.assessment.status.label(),
                f.finding.usage.label(),
                f.assessment.rationale,
                f.assessment.recommendation
            );
            if !msg.ends_with('.') {
                msg.push('.');
            }
            let mut result = json!({
                "ruleId": id,
                "level": level(f.assessment.priority),
                "message": {"text": msg},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.finding.location.path}, "region": region}}],
                "partialFingerprints": {"aegisqFindingHash/v1": f.fingerprint},
                "properties": {"priority": f.assessment.priority.label(), "score": f.assessment.score, "detector": f.finding.detector},
            });
            if let Some(reason) = &f.finding.suppressed {
                result["suppressions"] = json!([{"kind": "inSource", "justification": reason}]);
            }
            result
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "AegisQ", "version": report.version, "informationUri": "https://github.com/marioiubas/quantumencrypt", "rules": rules}},
            "results": results,
        }],
    })
}
