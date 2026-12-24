//! SARIF 2.1.0 output, so findings show up in code-scanning UIs and CI.
//! Informational findings (post-quantum or hybrid, no action) are omitted.
//! Suppressed findings are included with an `inSource` suppression, so code
//! scanning shows them as dismissed with the reason given. Every result
//! carries a `partialFingerprints` entry that survives line moves.
//!
//! With `aegisq scan --ai` (experimental, UNREVIEWED) the AI assets are
//! results too, under the rules AQ101 to AQ107, one per AI asset kind; those
//! rules are declared only when AI discovery ran, so the SARIF of a scan
//! without `--ai` is unchanged.

use crate::Report;
use aegisq_core::untrusted::sarif_text;
use aegisq_core::{AiAsset, AiKind, QuantumStatus};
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

fn ai_rules() -> Vec<Value> {
    let mut rules: Vec<(&str, &str, &str)> = AiKind::ALL.iter().map(|k| k.sarif_rule()).collect();
    rules.sort();
    rules
        .into_iter()
        .map(|(id, name, desc)| json!({"id": id, "name": name, "shortDescription": {"text": desc}, "helpUri": "https://github.com/marioiubas/quantumencrypt/blob/main/docs/design/aibom.md"}))
        .collect()
}

fn ai_result(a: &AiAsset) -> Value {
    let (id, _, _) = a.kind.sarif_rule();
    let mut region = json!({});
    if let Some(l) = a.location.line {
        region = json!({"startLine": l});
    }
    let provider = a.provider.as_deref().map(|p| format!(" (provider attribution: {p})")).unwrap_or_default();
    let msg = format!("{}{provider}: {}. Experimental AI discovery, UNREVIEWED.", a.display_name(), a.evidence);
    let level = if a.kind == AiKind::AiCredential { "warning" } else { "note" };
    let mut result = json!({
        "ruleId": id,
        "level": level,
        "message": {"text": sarif_text(&msg)},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": a.location.path}, "region": region}}],
        "partialFingerprints": {"aegisqFindingHash/v1": a.fingerprint},
        "properties": {"aiKind": a.kind.label(), "confidence": a.confidence, "detector": a.detector},
    });
    if let Some(reason) = &a.suppressed {
        result["suppressions"] = json!([{"kind": "inSource", "justification": reason}]);
    }
    result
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
    let mut rules: Vec<Value> = statuses
        .iter()
        .map(|s| {
            let (id, name, desc) = rule(*s);
            json!({"id": id, "name": name, "shortDescription": {"text": desc}, "helpUri": "https://csrc.nist.gov/projects/post-quantum-cryptography"})
        })
        .collect();

    let mut results: Vec<Value> = report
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
                "message": {"text": sarif_text(&msg)},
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
    if report.has_ai() {
        rules.extend(ai_rules());
        results.extend(report.ai_assets().iter().map(ai_result));
    }

    let mut run = json!({
        "tool": {"driver": {"name": "AegisQ", "version": report.version, "informationUri": "https://github.com/marioiubas/quantumencrypt", "rules": rules}},
        "results": results,
    });
    // An incomplete scan says so in the run (DA-1, DA-2): one warning
    // notification per coverage failure, and the coverage, its scope and
    // the gate in the run's properties.
    if let Some(c) = &report.coverage {
        let notes: Vec<Value> = c
            .incomplete_because()
            .map(|r| json!({"level": "warning", "message": {"text": sarif_text(&format!("Incomplete scan (evidence inconclusive): {r}"))}}))
            .collect();
        run["invocations"] = json!([{"executionSuccessful": true, "toolExecutionNotifications": notes}]);
        run["properties"] = json!({"aegisq:coverage": c});
    }
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    })
}
