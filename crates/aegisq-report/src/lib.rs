//! Report writers for AegisQ scans.
//!
//! * [`cbom`]: CycloneDX 1.6 Cryptography Bill of Materials (JSON).
//! * [`aibom`]: CycloneDX 1.6 AI Bill of Materials (JSON), from the AI
//!   assets of `aegisq scan --ai` (experimental, UNREVIEWED).
//! * [`sarif`]: SARIF 2.1.0, for code-scanning dashboards and CI.
//! * [`markdown`]: a prioritised migration report for people.
//! * [`text`]: a terminal summary.
//! * [`diff`]: compares two scans, as evidence of migration progress.
//! * [`feed`]: the crypto and AI inventory as JSON Lines
//!   (`aegisq scan --inventory-feed`; experimental, UNREVIEWED).
//! * [`cbom_in`]: reads a CBOM back (AegisQ's own exactly, other tools' best
//!   effort), so `diff` and `policy check` accept CBOM input.
//! * `attest` (feature `signing`, UNREVIEWED): in-toto statements over
//!   reports and verification of SSHSIG signatures made outside AegisQ.
//! * [`Report`] itself serialises to AegisQ's native JSON.
//!
//! Every collection in a report is in a canonical order (findings by
//! priority, score, location, name and fingerprint; CBOM components by
//! `bom-ref`), so the same input gives the same bytes. Only the clock and the
//! CBOM serial number vary between runs, and `aegisq scan --reproducible`
//! (or SOURCE_DATE_EPOCH) fixes both.

#![forbid(unsafe_code)]

pub mod aibom;
#[cfg(feature = "signing")]
pub mod attest;
pub mod cbom;
pub mod cbom_in;
pub mod diff;
pub mod feed;
#[doc(hidden)]
pub mod fuzz;
mod json_in;
pub mod markdown;
pub mod sarif;
pub mod schema;
pub mod text;

#[cfg(test)]
#[path = "../../../testing/growth.rs"]
mod growth;

pub use json_in::json_error;

use aegisq_core::untrusted::{json_document, safe_message, safe_text, safe_warning, MAX_MESSAGE};
use aegisq_core::{AiAsset, QuantumStatus};
use aegisq_policy::evidence::TargetKind;
use aegisq_policy::{AssessedFinding, Policy, PolicyOrigin, Priority};
use schemars::JsonSchema;
use serde::Serialize;
use std::collections::BTreeMap;

/// Major version of the native JSON formats (scan report, diff and bench
/// reports). Adding a field keeps it; renaming or removing one bumps it.
/// Reports without the field predate it (AegisQ before 0.4).
pub const SCHEMA_VERSION: &str = "1";

/// Mosca assumptions as they applied to the scan, for transparency.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Assumptions {
    pub data_lifetime_years: f64,
    pub migration_years: f64,
    pub signature_validity_years: f64,
    pub crqc_cdf: Vec<(f64, f64)>,
    pub crqc_cdf_is_illustrative_default: bool,
    pub thresholds: BTreeMap<String, f64>,
    pub scopes: Vec<ScopeSummary>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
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

#[derive(Debug, Clone, Default, Serialize, JsonSchema)]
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

/// What every AI section of a report says under it: the limits of AI
/// discovery (docs/design/aibom.md 1.2, threat row P79). A clean AI
/// inventory is not evidence that no AI is used.
pub const AI_LIMITS: [&str; 4] = [
    "AI discovery is experimental and UNREVIEWED. It cannot show the absence of AI use: an empty list means only that none of these rules matched these files. URLs built at run time, keys held in a secret store, binaries without source, browser use of AI products and AI features inside SaaS tools are invisible to it.",
    "It cannot prevent bypass. It is static detection; preventing direct calls to AI providers needs network controls outside AegisQ (egress policy, an egress gateway, DNS policy) and no provider credentials on workloads.",
    "It cannot verify anything about a provider. A provider is attributed by package or host name only; nothing is recorded or implied about data retention, region or training terms.",
    "Findings are heuristic. A gate on AI assets is a CI hygiene control, never the only bypass control.",
];

/// Counts of the AI assets of a report (`aegisq scan --ai`). Present only
/// when AI discovery ran, so an empty inventory is told apart from no AI
/// discovery at all.
#[derive(Debug, Clone, Default, Serialize, JsonSchema)]
pub struct AiSummary {
    /// Always `UNREVIEWED` until a human review of AI discovery is recorded:
    /// the AI fields are outside the stability contract.
    #[schemars(extend("const" = "UNREVIEWED"))]
    pub review_status: &'static str,
    /// Assets not suppressed.
    pub total: usize,
    /// Assets suppressed with `aegisq:ignore`; not counted above.
    pub suppressed: usize,
    pub by_kind: BTreeMap<String, usize>,
    /// Attributed provider (a name from the rule table, not a verified fact).
    pub by_provider: BTreeMap<String, usize>,
    pub by_confidence: BTreeMap<String, usize>,
}

impl AiSummary {
    pub fn of(assets: &[AiAsset]) -> Self {
        let mut s = AiSummary { review_status: "UNREVIEWED", ..Default::default() };
        for a in assets {
            if !a.is_active() {
                s.suppressed += 1;
                continue;
            }
            s.total += 1;
            *s.by_kind.entry(a.kind.label().into()).or_default() += 1;
            if let Some(p) = &a.provider {
                *s.by_provider.entry(p.clone()).or_default() += 1;
            }
            let c = serde_json::to_value(a.confidence).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
            *s.by_confidence.entry(c).or_default() += 1;
        }
        s
    }
}

/// The AI fields of a native report, for their own schema
/// (`schemas/experimental/aegisq-report-ai.v1.schema.json`). They are left
/// out of the published report schema, and out of the pinned set of
/// published schemas, while AI discovery is experimental, so that schema,
/// and every report written without `--ai`, stays as in 1.0.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct AiFields {
    pub ai_assets: Vec<AiAsset>,
    pub ai_summary: AiSummary,
}

/// Everything a report writer needs.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Report {
    #[schemars(extend("const" = "aegisq"))]
    pub tool: &'static str,
    /// [`SCHEMA_VERSION`].
    #[schemars(description = "Major version of the format: \"1\". Adding a field keeps it; renaming or removing one raises it.")]
    #[schemars(extend("const" = "1"))]
    pub schema_version: &'static str,
    /// Version of AegisQ that wrote the report.
    pub version: &'static str,
    /// RFC 3339.
    pub generated: String,
    /// Name of the scanned project (root directory name).
    pub subject: String,
    /// Policy file the assumptions came from; null means built-in defaults.
    pub policy_source: Option<String>,
    /// Where that file came from: `scanned-tree` when it lies in the tree
    /// that was scanned, so that a change under review can edit it, else
    /// `named-file`. Absent without a policy file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_origin: Option<PolicyOrigin>,
    pub assumptions: Assumptions,
    pub summary: Summary,
    pub findings: Vec<AssessedFinding>,
    /// Counters from discovery or probing (files scanned, endpoints probed...),
    /// as an object.
    #[schemars(extend("type" = "object"))]
    pub stats: serde_json::Value,
    pub warnings: Vec<String>,
    /// What a file scan analysed and what it left out (`aegisq scan`), or
    /// what a live probe could not determine (`aegisq probe`, since 1.1).
    /// When `complete` is false, the absence of a finding says nothing about
    /// what was left out.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<Coverage>,
    /// The findings come from live network probes (`aegisq probe`), not files.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub live_probe: bool,
    /// AI assets (`aegisq scan --ai`, experimental, UNREVIEWED), in
    /// canonical order. Absent unless AI discovery ran; described by
    /// [`AiFields`] and its own schema, not the published report schema.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(skip)]
    pub ai_assets: Option<Vec<AiAsset>>,
    /// Counts of `ai_assets`; present exactly when they are.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(skip)]
    pub ai_summary: Option<AiSummary>,
}

/// What a scan analysed and what it left out (DISCOVERY_ACCURACY_REPORT
/// DA-1 and DA-2), measured against a declared scope.
///
/// Completeness is measured against [`Scope`]: what the user asked to scan
/// and the documented defaults. Things the scope excludes are listed in
/// `scope_exclusions`; things it covers that were nevertheless not
/// analysed are `coverage_failures`, and any of them makes the scan
/// incomplete. Neither status is a security verdict: a complete scan is
/// not complete detection, and an incomplete one is inconclusive.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Coverage {
    /// False when anything inside the declared scope was not analysed
    /// (`coverage_failures` is not empty).
    pub complete: bool,
    /// What the evidence can support: `complete-for-declared-scope`, or
    /// `inconclusive` when the scan is incomplete. No flag changes it.
    pub evidence_status: EvidenceStatus,
    /// The scope against which completeness is measured.
    pub scope: Scope,
    /// Unexpected gaps inside the declared scope.
    pub coverage_failures: Vec<CoverageItem>,
    /// Intentional exclusions, each with the flag or documented default
    /// that declared it. Not analysed, but not failures.
    pub scope_exclusions: Vec<CoverageItem>,
    /// Uncertainty records (COMPLETENESS_MATRIX C16), one per kind: what
    /// was analysed but could not be resolved, such as an algorithm chosen
    /// at run time. Not findings and not coverage failures: they change
    /// neither `complete` nor the exit status. An uncertain use is unknown,
    /// never safe. Left out when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub uncertainties: Vec<CoverageItem>,
    /// Each call behind `uncertainties`, in path and line order. Left out
    /// when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub runtime_selections: Vec<RuntimeSelection>,
    /// The exit-status gate this run applied, when it is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gate: Option<Gate>,
}

/// What a scan's evidence can support.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceStatus {
    /// Everything inside the declared scope was analysed. Still not proof
    /// of security: the rules find only the patterns they match.
    CompleteForDeclaredScope,
    /// Something inside the declared scope was not analysed: a missing
    /// finding proves nothing about it.
    Inconclusive,
}

/// The scope a scan's completeness is measured against.
#[derive(Debug, Clone, Default, Serialize, JsonSchema)]
pub struct Scope {
    /// One line saying what the scope is.
    pub statement: String,
    /// `--include-vendored`: dependency and build directories are in scope.
    pub include_vendored: bool,
    /// `--exclude` patterns: paths they match are out of scope.
    pub exclude: Vec<String>,
    /// `--include-tfstate`: Terraform state is read.
    pub include_tfstate: bool,
    /// Syntax-aware analysis is on (no `--no-syntax`).
    pub syntax_analysis: bool,
    /// Source languages with rules; files in other languages are coverage
    /// failures.
    pub languages_with_rules: Vec<String>,
    /// What the scan was started on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<TargetKind>,
    /// Where a scanned directory or file is in its repository: the path from
    /// the root of the repository, `.` for the root itself. Left out when it
    /// is in none; never an absolute path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
    /// How many files `--kms-export` named, for a scan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kms_exports: Option<usize>,
}

/// One kind of thing a scan did not analyse.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CoverageItem {
    /// Stable, kebab-case (`unsupported-language`, `excluded-path`...).
    pub kind: String,
    pub count: usize,
    /// One human-readable line.
    pub detail: String,
    /// For a scope exclusion: the flag or documented default behind it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_by: Option<String>,
}

/// One call that selects a cryptographic algorithm at run time from a
/// value the scan did not resolve (`hashlib.new(name)`).
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct RuntimeSelection {
    /// `runtime-selected-algorithm`.
    pub kind: String,
    pub path: String,
    /// 1-based.
    pub line: usize,
    /// The selection API (`hashlib.new`, `JCA getInstance`...).
    pub api: String,
    /// The line, trimmed, with secrets masked and cut at 160 characters.
    pub evidence: String,
}

/// The exit-status gate a scan applied (`--fail-on`, `--fail-on-incomplete`,
/// `--allow-incomplete`).
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Gate {
    /// The `--fail-on` threshold, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fail_on: Option<String>,
    /// An incomplete scan trips the gate: implied by `--fail-on`, or given
    /// as `--fail-on-incomplete`, unless `--allow-incomplete`.
    pub fail_on_incomplete: bool,
    /// `--allow-incomplete` was given. It changes the exit status only:
    /// never `complete` or `evidence_status`.
    pub allow_incomplete: bool,
    pub outcome: GateOutcome,
    /// Why the gate tripped, one line each; empty unless it did.
    pub tripped_by: Vec<String>,
}

/// What the gate decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum GateOutcome {
    /// No gate flag: an exploratory scan, exit status 0 whatever it found.
    NotGated,
    /// Exit status 1.
    Tripped,
    /// No finding at or above the threshold, and the scan is complete for
    /// its declared scope. Not a proof of security.
    PassedForDeclaredScope,
    /// No finding at or above the threshold in what was analysed, but the
    /// scan is incomplete and `--allow-incomplete` let it exit 0: advisory
    /// only, never a pass.
    Inconclusive,
}

impl GateOutcome {
    pub fn label(self) -> &'static str {
        match self {
            GateOutcome::NotGated => "not gated",
            GateOutcome::Tripped => "tripped",
            GateOutcome::PassedForDeclaredScope => "passed for the declared scope",
            GateOutcome::Inconclusive => "inconclusive (incomplete scan allowed by --allow-incomplete; not a pass)",
        }
    }
}

impl Coverage {
    pub fn new(scope: Scope, coverage_failures: Vec<CoverageItem>, scope_exclusions: Vec<CoverageItem>) -> Self {
        let complete = coverage_failures.is_empty();
        Coverage {
            complete,
            evidence_status: if complete { EvidenceStatus::CompleteForDeclaredScope } else { EvidenceStatus::Inconclusive },
            scope,
            coverage_failures,
            scope_exclusions,
            uncertainties: Vec::new(),
            runtime_selections: Vec::new(),
            gate: None,
        }
    }

    /// With uncertainty records: neither `complete` nor `evidence_status`
    /// changes.
    pub fn with_uncertainties(mut self, uncertainties: Vec<CoverageItem>, mut sites: Vec<RuntimeSelection>) -> Self {
        sites.sort_by(|a, b| (&a.path, a.line).cmp(&(&b.path, b.line)));
        self.uncertainties = uncertainties;
        self.runtime_selections = sites;
        self
    }

    /// The failure lines: why the scan is incomplete.
    pub fn incomplete_because(&self) -> impl Iterator<Item = &str> {
        self.coverage_failures.iter().map(|c| c.detail.as_str())
    }
}

impl Report {
    pub fn new(
        subject: String,
        generated: String,
        policy: &Policy,
        policy_source: Option<String>,
        mut findings: Vec<AssessedFinding>,
        stats: serde_json::Value,
        warnings: Vec<String>,
    ) -> Self {
        canonical_order(&mut findings);
        Report {
            tool: "aegisq",
            schema_version: SCHEMA_VERSION,
            version: aegisq_core::VERSION,
            generated,
            subject: safe_text(&subject, MAX_MESSAGE),
            policy_source: policy_source.map(|p| safe_text(&p, MAX_MESSAGE)),
            policy_origin: None,
            assumptions: Assumptions::from_policy(policy),
            summary: Summary::of(&findings),
            findings,
            stats,
            warnings: warnings.iter().map(|w| safe_warning(w)).collect(),
            coverage: None,
            live_probe: false,
            ai_assets: None,
            ai_summary: None,
        }
    }

    /// Say where the policy file came from; nothing without one.
    pub fn with_policy_origin(mut self, origin: PolicyOrigin) -> Self {
        self.policy_origin = self.policy_source.is_some().then_some(origin);
        self
    }

    /// Attach what the scan analysed and left out.
    pub fn with_coverage(mut self, mut coverage: Coverage) -> Self {
        coverage.scope.statement = safe_message(&coverage.scope.statement);
        for c in [&mut coverage.coverage_failures, &mut coverage.scope_exclusions, &mut coverage.uncertainties].into_iter().flatten() {
            c.detail = safe_message(&c.detail);
        }
        self.coverage = Some(coverage);
        self
    }

    /// Record the exit-status gate applied to this report.
    pub fn with_gate(mut self, gate: Gate) -> Self {
        if let Some(c) = &mut self.coverage {
            c.gate = Some(gate);
        }
        self
    }

    /// The scan's coverage is known and incomplete.
    pub fn is_incomplete(&self) -> bool {
        self.coverage.as_ref().is_some_and(|c| !c.complete)
    }

    /// Attach the AI assets of `aegisq scan --ai` (an empty list when none
    /// was found), in canonical order, with their summary.
    pub fn with_ai_assets(mut self, mut assets: Vec<AiAsset>) -> Self {
        aegisq_core::ai::assign_fingerprints(&mut assets);
        self.ai_summary = Some(AiSummary::of(&assets));
        self.ai_assets = Some(assets);
        self
    }

    /// Whether AI discovery ran for this report.
    pub fn has_ai(&self) -> bool {
        self.ai_summary.is_some()
    }

    /// AI assets, empty when AI discovery did not run.
    pub fn ai_assets(&self) -> &[AiAsset] {
        self.ai_assets.as_deref().unwrap_or_default()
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
        pretty_json(self)
    }
}

/// `doc` as indented JSON, with the invisible characters that JSON lets
/// through escaped ([`json_document`]): how every JSON report is written.
pub fn pretty_json(doc: &impl Serialize) -> String {
    json_document(serde_json::to_string_pretty(doc).expect("a report serialises"))
}

/// Most urgent first, as [`aegisq_policy::assess_all`] sorts, with ties
/// broken by asset name and fingerprint so the order never depends on the
/// order in which findings were discovered.
fn canonical_order(findings: &mut [AssessedFinding]) {
    findings.sort_by_cached_key(|f| {
        (f.assessment.priority, std::cmp::Reverse(f.assessment.score), f.finding.location.clone(), f.finding.name(), f.fingerprint.clone())
    });
}

pub(crate) fn pct(p: f64) -> String {
    format!("{:.0}%", p * 100.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegisq_core::{algorithm, AssetKind, Finding, Location, Usage};
    use aegisq_policy::assess_all;

    fn report(findings: Vec<Finding>) -> Report {
        let policy = Policy::default();
        Report::new("s".into(), "t".into(), &policy, None, assess_all(findings, &policy), serde_json::Value::Null, vec![])
    }

    #[test]
    fn json_carries_schema_version() {
        let v: serde_json::Value = serde_json::from_str(&report(vec![]).to_json()).unwrap();
        assert_eq!(v["schema_version"], "1");
        assert_eq!(v["version"], aegisq_core::VERSION);
    }

    #[test]
    fn order_does_not_depend_on_discovery_order() {
        let at = |a: aegisq_core::Algorithm| {
            Finding::new(AssetKind::Algorithm, Some(a), Usage::Integrity, Location { path: "a.py".into(), line: Some(1) }, "t")
        };
        let one = vec![at(algorithm::md5()), at(algorithm::sha1())];
        let two = vec![at(algorithm::sha1()), at(algorithm::md5())];
        assert_eq!(report(one).to_json(), report(two).to_json());
    }
}
