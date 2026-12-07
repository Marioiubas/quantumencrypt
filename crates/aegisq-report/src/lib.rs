//! Report writers for AegisQ scans.
//!
//! * [`cbom`]: CycloneDX 1.6 Cryptography Bill of Materials (JSON).
//! * [`sarif`]: SARIF 2.1.0, for code-scanning dashboards and CI.
//! * [`markdown`]: a prioritised migration report for people.
//! * [`text`]: a terminal summary.
//! * [`diff`]: compares two scans, as evidence of migration progress.
//! * [`Report`] itself serialises to AegisQ's native JSON.

pub mod cbom;
pub mod diff;
pub mod markdown;
pub mod sarif;
pub mod text;

use aegisq_core::QuantumStatus;
use aegisq_policy::{AssessedFinding, Policy, Priority};
use serde::Serialize;
use std::collections::BTreeMap;

/// Mosca assumptions as they applied to the scan, for transparency.
#[derive(Debug, Clone, Serialize)]
pub struct Assumptions {
    pub data_lifetime_years: f64,
    pub migration_years: f64,
    pub signature_validity_years: f64,
    pub crqc_cdf: Vec<(f64, f64)>,
    pub crqc_cdf_is_illustrative_default: bool,
    pub thresholds: BTreeMap<String, f64>,
    pub scopes: Vec<ScopeSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopeSummary {
    pub name: String,
    pub paths: Vec<String>,
    pub data_lifetime_years: f64,
    pub migration_years: f64,
    pub signature_validity_years: f64,
}

impl Assumptions {
    pub fn from_policy(p: &Policy) -> Self {
        let mut thresholds = BTreeMap::new();
        thresholds.insert("high".into(), p.thresholds.high);
        thresholds.insert("medium".into(), p.thresholds.medium);
        Assumptions {
            data_lifetime_years: p.defaults.data_lifetime_years,
            migration_years: p.defaults.migration_years,
            signature_validity_years: p.defaults.signature_validity_years,
            crqc_cdf: p.cdf.points.clone(),
            crqc_cdf_is_illustrative_default: p.cdf_is_default,
            thresholds,
            scopes: p
                .scopes
                .iter()
                .map(|s| ScopeSummary {
                    name: s.name.clone(),
                    paths: s.patterns.clone(),
                    data_lifetime_years: s.inputs.data_lifetime_years,
                    migration_years: s.inputs.migration_years,
                    signature_validity_years: s.inputs.signature_validity_years,
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Summary {
    pub total: usize,
    pub by_priority: BTreeMap<String, usize>,
    pub by_status: BTreeMap<String, usize>,
    pub by_asset: BTreeMap<String, usize>,
    /// Findings broken by a CRQC (Shor) or already broken classically.
    pub action_required: usize,
    /// Hybrid or post-quantum, or symmetric/hash with adequate margin.
    pub pq_safe: usize,
    /// Findings suppressed with `aegisq:ignore`; not counted above.
    pub suppressed: usize,
}

impl Summary {
    pub fn of(findings: &[AssessedFinding]) -> Self {
        let active: Vec<&AssessedFinding> = findings.iter().filter(|f| f.is_active()).collect();
        let mut s = Summary { total: active.len(), suppressed: findings.len() - active.len(), ..Default::default() };
        for p in [Priority::Critical, Priority::High, Priority::Medium, Priority::Low, Priority::Info] {
            s.by_priority.insert(p.label().into(), 0);
        }
        for f in active {
            *s.by_priority.entry(f.assessment.priority.label().into()).or_default() += 1;
            *s.by_status.entry(f.assessment.status.label().into()).or_default() += 1;
            *s.by_asset.entry(f.finding.asset.label().into()).or_default() += 1;
            match f.assessment.status {
                QuantumStatus::ClassicallyBroken | QuantumStatus::QuantumVulnerable => s.action_required += 1,
                QuantumStatus::Hybrid | QuantumStatus::QuantumResistant => s.pq_safe += 1,
                _ => {}
            }
        }
        s
    }

    pub fn count(&self, p: Priority) -> usize {
        self.by_priority.get(p.label()).copied().unwrap_or(0)
    }
}

/// Everything a report writer needs.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub tool: &'static str,
    pub version: &'static str,
    /// RFC 3339.
    pub generated: String,
    /// Name of the scanned project (root directory name).
    pub subject: String,
    /// Policy file the assumptions came from; `None` means built-in defaults.
    pub policy_source: Option<String>,
    pub assumptions: Assumptions,
    pub summary: Summary,
    pub findings: Vec<AssessedFinding>,
    pub stats: serde_json::Value,
    pub warnings: Vec<String>,
    /// The findings come from live network probes (`aegisq probe`), not files.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub live_probe: bool,
}

impl Report {
    pub fn new(
        subject: String,
        generated: String,
        policy: &Policy,
        policy_source: Option<String>,
        findings: Vec<AssessedFinding>,
        stats: serde_json::Value,
        warnings: Vec<String>,
    ) -> Self {
        Report {
            tool: "aegisq",
            version: aegisq_core::VERSION,
            generated,
            subject,
            policy_source,
            assumptions: Assumptions::from_policy(policy),
            summary: Summary::of(&findings),
            findings,
            stats,
            warnings,
            live_probe: false,
        }
    }

    /// Findings that count: everything not suppressed.
    pub fn active(&self) -> impl Iterator<Item = &AssessedFinding> {
        self.findings.iter().filter(|f| f.is_active())
    }

    /// Findings suppressed with `aegisq:ignore`.
    pub fn suppressed(&self) -> impl Iterator<Item = &AssessedFinding> {
        self.findings.iter().filter(|f| !f.is_active())
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("report serialises")
    }
}

pub(crate) fn pct(p: f64) -> String {
    format!("{:.0}%", p * 100.0)
}
