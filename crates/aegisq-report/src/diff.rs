//! Compare two AegisQ scans.
//!
//! `aegisq diff before.json after.json` matches findings by fingerprint (see
//! [`aegisq_core::fingerprint`]): path, detector, asset, algorithm and usage,
//! but not the line number. The result is evidence of migration progress:
//! what was resolved, what is new, and what changed priority.
//!
//! Either side may also be a CycloneDX CBOM ([`crate::cbom_in`]). AegisQ's
//! own CBOMs carry each finding's fingerprint, so they compare exactly like
//! the native JSON of the same scan; other tools' CBOMs are matched best
//! effort, and the diff says so.
//!
//! Two limits are worth stating in every report. "Resolved" means *no longer
//! detected by static analysis*, not proven removed from production. And a
//! renamed file shows up as one resolved and one new finding.

use crate::cbom_in::{self, CbomError};
use crate::{Summary, SCHEMA_VERSION};
use aegisq_policy::{assign_fingerprints, AssessedFinding, Priority};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write;

/// The parts of an AegisQ JSON report that a diff needs.
///
/// Reading is lenient: a report without `schema_version` was written before
/// AegisQ 0.4 and is read as schema 1. A report with any other major version
/// is refused, because its fields may have been renamed or removed.
///
/// A snapshot can also come from a CycloneDX 1.6 CBOM ([`crate::cbom_in`]);
/// [`Snapshot::from_bytes`] tells the two apart by content.
#[derive(Debug, Clone, Deserialize)]
pub struct Snapshot {
    #[serde(default)]
    pub schema_version: Option<String>,
    pub subject: String,
    pub generated: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub assumptions: serde_json::Value,
    pub findings: Vec<AssessedFinding>,
    /// What the snapshot was read from.
    #[serde(skip)]
    pub format: InputFormat,
    /// The findings' identities are best effort: a CBOM without AegisQ's
    /// per-occurrence identity, matched by component and location.
    #[serde(skip)]
    pub best_effort: bool,
    /// Things the reader left out or had to assume, for the diff's warnings.
    #[serde(skip)]
    pub notes: Vec<String>,
}

/// The input formats a [`Snapshot`] is read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InputFormat {
    /// AegisQ's native JSON report.
    #[default]
    AegisqJson,
    /// A CycloneDX 1.6 CBOM, from AegisQ or another tool.
    Cbom,
}

/// Why a report or CBOM could not be read.
#[derive(Debug)]
pub enum SnapshotError {
    /// Not JSON, or not an AegisQ report of a supported schema_version.
    Json(serde_json::Error),
    /// A CBOM that cannot be read.
    Cbom(CbomError),
}

impl std::fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SnapshotError::Json(e) => write!(f, "not an AegisQ JSON report or a CycloneDX CBOM: {e}"),
            SnapshotError::Cbom(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SnapshotError {}

/// Just enough of a JSON document to tell a CBOM from a native report: the
/// presence of a top-level `bomFormat`. Everything else is skipped unread.
#[derive(Deserialize)]
struct Sniff {
    #[serde(rename = "bomFormat", default)]
    bom_format: Option<serde::de::IgnoredAny>,
}

impl Snapshot {
    /// Parse an AegisQ JSON report. Fingerprints are always recomputed, so
    /// reports from any version of the tool compare consistently.
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        let mut snap: Snapshot = serde_json::from_str(s)?;
        if let Some(v) = snap.schema_version.as_deref().filter(|v| *v != SCHEMA_VERSION) {
            return Err(serde::de::Error::custom(format!(
                "unsupported schema_version {v:?}: this AegisQ reads schema_version {SCHEMA_VERSION:?} and reports without one"
            )));
        }
        assign_fingerprints(&mut snap.findings);
        Ok(snap)
    }

    /// Parse an AegisQ JSON report or a CycloneDX CBOM, whichever `bytes`
    /// is: a document with a top-level `bomFormat` is a CBOM, read by
    /// [`crate::cbom_in::read`] with its size cap; anything else must be a
    /// native report ([`Snapshot::from_json`]).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SnapshotError> {
        let sniff: Sniff = serde_json::from_slice(bytes).map_err(SnapshotError::Json)?;
        if sniff.bom_format.is_some() {
            return cbom_in::read(bytes).map_err(SnapshotError::Cbom);
        }
        let text = std::str::from_utf8(bytes).map_err(|e| SnapshotError::Json(serde::de::Error::custom(e)))?;
        Snapshot::from_json(text).map_err(SnapshotError::Json)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Change {
    /// Present now, absent before.
    New,
    /// Present in both, at a more urgent priority now.
    Worsened,
    /// Suppressed before, active now.
    Unsuppressed,
    /// Newly suppressed with `aegisq:ignore`, whether or not it existed before.
    Suppressed,
    /// Present in both, at a less urgent priority now.
    Improved,
    /// Present before, no longer detected.
    Resolved,
    /// Present in both at the same priority.
    Unchanged,
}

impl Change {
    pub fn label(self) -> &'static str {
        match self {
            Change::New => "new",
            Change::Worsened => "worsened",
            Change::Unsuppressed => "unsuppressed",
            Change::Suppressed => "suppressed",
            Change::Improved => "improved",
            Change::Resolved => "resolved",
            Change::Unchanged => "unchanged",
        }
    }

    /// Changes that make the estate worse and can gate CI.
    pub fn is_regression(self) -> bool {
        matches!(self, Change::New | Change::Worsened | Change::Unsuppressed)
    }
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Entry {
    pub change: Change,
    pub fingerprint: String,
    pub asset: String,
    /// Location in the newer scan, or in the older one for resolved findings.
    pub location: String,
    pub status: String,
    pub priority_before: Option<Priority>,
    pub priority_after: Option<Priority>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppression_reason: Option<String>,
}

impl Entry {
    /// The priority that matters for this change: the current one, or the
    /// former one for resolved findings.
    pub fn priority(&self) -> Priority {
        self.priority_after.or(self.priority_before).unwrap_or(Priority::Info)
    }
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Side {
    pub subject: String,
    pub generated: String,
    pub summary: Summary,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Diff {
    #[schemars(extend("const" = "aegisq"))]
    pub tool: &'static str,
    /// [`SCHEMA_VERSION`].
    #[schemars(description = "Major version of the format: \"1\". Adding a field keeps it; renaming or removing one raises it.")]
    #[schemars(extend("const" = "1"))]
    pub schema_version: &'static str,
    /// Version of AegisQ that wrote the diff.
    pub version: &'static str,
    pub before: Side,
    pub after: Side,
    pub counts: BTreeMap<String, usize>,
    pub entries: Vec<Entry>,
    pub warnings: Vec<String>,
    /// At least one side is a CBOM without AegisQ's per-occurrence identity,
    /// so findings were matched by component and location, best effort.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub best_effort: bool,
}

fn entry(change: Change, f: &AssessedFinding, before: Option<Priority>, after: Option<Priority>) -> Entry {
    Entry {
        change,
        fingerprint: f.fingerprint.clone(),
        asset: f.finding.name(),
        location: f.finding.location.to_string(),
        status: f.assessment.status.label().to_string(),
        priority_before: before,
        priority_after: after,
        suppression_reason: f.finding.suppressed.clone(),
    }
}

/// Compare two snapshots. Unchanged findings are counted but only listed
/// when `include_unchanged` is set.
pub fn diff(before: &Snapshot, after: &Snapshot, include_unchanged: bool) -> Diff {
    let old: BTreeMap<&str, &AssessedFinding> = before.findings.iter().map(|f| (f.fingerprint.as_str(), f)).collect();
    let new: BTreeMap<&str, &AssessedFinding> = after.findings.iter().map(|f| (f.fingerprint.as_str(), f)).collect();
    let mut entries = Vec::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for c in
        [Change::New, Change::Worsened, Change::Unsuppressed, Change::Suppressed, Change::Improved, Change::Resolved, Change::Unchanged]
    {
        counts.insert(c.label().into(), 0);
    }

    for (fp, a) in &new {
        let pa = a.assessment.priority;
        let e = match old.get(fp) {
            None if a.is_active() => entry(Change::New, a, None, Some(pa)),
            None => entry(Change::Suppressed, a, None, Some(pa)),
            Some(b) => {
                let pb = b.assessment.priority;
                match (b.is_active(), a.is_active()) {
                    (true, false) => entry(Change::Suppressed, a, Some(pb), Some(pa)),
                    (false, true) => entry(Change::Unsuppressed, a, Some(pb), Some(pa)),
                    (false, false) => continue,
                    (true, true) if pa < pb => entry(Change::Worsened, a, Some(pb), Some(pa)),
                    (true, true) if pa > pb => entry(Change::Improved, a, Some(pb), Some(pa)),
                    (true, true) => entry(Change::Unchanged, a, Some(pb), Some(pa)),
                }
            }
        };
        *counts.entry(e.change.label().into()).or_default() += 1;
        if e.change != Change::Unchanged || include_unchanged {
            entries.push(e);
        }
    }
    for (fp, b) in &old {
        if !new.contains_key(fp) && b.is_active() {
            *counts.entry(Change::Resolved.label().into()).or_default() += 1;
            entries.push(entry(Change::Resolved, b, Some(b.assessment.priority), None));
        }
    }
    entries.sort_by(|x, y| {
        x.change
            .cmp(&y.change)
            .then(x.priority().cmp(&y.priority()))
            .then(x.location.cmp(&y.location))
            .then(x.asset.cmp(&y.asset))
            .then(x.fingerprint.cmp(&y.fingerprint))
    });

    let mut warnings = Vec::new();
    let best_effort = before.best_effort || after.best_effort;
    if best_effort {
        warnings.push(
            "This diff is best effort: at least one input is a CBOM without AegisQ's per-occurrence identity, so findings were matched by component bom-ref, algorithm and location, and were classified and assessed by this AegisQ with its default assumptions. A component whose bom-ref changes between the two CBOMs shows up as resolved and new."
                .into(),
        );
    }
    for note in before.notes.iter().chain(&after.notes) {
        if !warnings.contains(note) {
            warnings.push(note.clone());
        }
    }
    // A CBOM carries only part of the assumptions, so they are compared only
    // between native reports.
    let native = before.format == InputFormat::AegisqJson && after.format == InputFormat::AegisqJson;
    if native && before.assumptions != after.assumptions {
        warnings.push(
            "The two scans used different policy assumptions (lifetimes, scopes or CRQC curve). Priority changes may come from the policy, not the code."
                .into(),
        );
    }
    if !before.version.is_empty() && !after.version.is_empty() && before.version != after.version {
        warnings.push(format!(
            "The scans were made with different AegisQ versions ({} and {}). New or resolved findings may come from changed detection rules.",
            before.version, after.version
        ));
    }

    Diff {
        tool: "aegisq",
        schema_version: SCHEMA_VERSION,
        version: aegisq_core::VERSION,
        before: Side { subject: before.subject.clone(), generated: before.generated.clone(), summary: Summary::of(&before.findings) },
        after: Side { subject: after.subject.clone(), generated: after.generated.clone(), summary: Summary::of(&after.findings) },
        counts,
        entries,
        warnings,
        best_effort,
    }
}

impl Diff {
    pub fn count(&self, c: Change) -> usize {
        self.counts.get(c.label()).copied().unwrap_or(0)
    }

    /// Regressions (new, worsened, unsuppressed) at or above `threshold`.
    pub fn regressions_at_or_above(&self, threshold: Priority) -> usize {
        self.entries.iter().filter(|e| e.change.is_regression() && e.priority() <= threshold).count()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("diff serialises")
    }
}

fn movement(e: &Entry) -> String {
    match (e.priority_before, e.priority_after) {
        (Some(b), Some(a)) if a != b => format!("{} → {}", b.label(), a.label()),
        _ => e.priority().label().to_string(),
    }
}

const HEADLINE: [Priority; 4] = [Priority::Critical, Priority::High, Priority::Medium, Priority::Low];

fn delta(before: usize, after: usize) -> String {
    let d = after as i64 - before as i64;
    match d {
        0 => format!("{before} → {after}"),
        _ => format!("{before} → {after} ({d:+})"),
    }
}

/// Terminal rendering.
pub fn to_text(d: &Diff) -> String {
    let mut o = String::new();
    let (b, a) = (&d.before.summary, &d.after.summary);
    let _ = writeln!(
        o,
        "AegisQ diff {}: {} ({}) → {} ({})",
        d.version, d.before.subject, d.before.generated, d.after.subject, d.after.generated
    );
    let _ = writeln!(o);
    let _ = writeln!(o, "  need action   {}", delta(b.action_required, a.action_required));
    for p in HEADLINE {
        let _ = writeln!(o, "  {:<13} {}", p.label(), delta(b.count(p), a.count(p)));
    }
    let _ = writeln!(o, "  pq-safe       {}", delta(b.pq_safe, a.pq_safe));
    let _ = writeln!(o);
    let _ = writeln!(
        o,
        "  resolved {}   new {}   worsened {}   improved {}   suppressed {}   unsuppressed {}   unchanged {}",
        d.count(Change::Resolved),
        d.count(Change::New),
        d.count(Change::Worsened),
        d.count(Change::Improved),
        d.count(Change::Suppressed),
        d.count(Change::Unsuppressed),
        d.count(Change::Unchanged)
    );
    if !d.entries.is_empty() {
        let _ = writeln!(o);
        let _ = writeln!(o, "  {:<12} {:<20} {:<34} LOCATION", "CHANGE", "PRIORITY", "ASSET");
        for e in &d.entries {
            let asset: String =
                if e.asset.chars().count() > 34 { e.asset.chars().take(33).collect::<String>() + "…" } else { e.asset.clone() };
            let _ = writeln!(o, "  {:<12} {:<20} {:<34} {}", e.change.label(), movement(e), asset, e.location);
        }
    }
    for w in &d.warnings {
        let _ = writeln!(o, "\n  warning: {w}");
    }
    o
}

fn esc(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// Markdown rendering: a migration progress report.
pub fn to_markdown(d: &Diff) -> String {
    let mut o = String::new();
    let (b, a) = (&d.before.summary, &d.after.summary);
    let _ = writeln!(o, "# Post-quantum migration progress: {}\n", esc(&d.after.subject));
    let _ = writeln!(
        o,
        "Comparison of the AegisQ scan of **{}** ({}) with the scan of **{}** ({}).\n",
        esc(&d.before.subject),
        d.before.generated,
        esc(&d.after.subject),
        d.after.generated
    );
    for w in &d.warnings {
        let _ = writeln!(o, "> **Warning:** {}\n", esc(w));
    }
    let _ = writeln!(o, "## Estate\n");
    let _ = writeln!(o, "| | Before | After | Change |\n|---|---:|---:|---:|");
    let mut rows: Vec<(&str, usize, usize)> = vec![("Need action", b.action_required, a.action_required)];
    for p in HEADLINE {
        rows.push((p.label(), b.count(p), a.count(p)));
    }
    rows.push(("Post-quantum or hybrid", b.pq_safe, a.pq_safe));
    rows.push(("Suppressed", b.suppressed, a.suppressed));
    for (name, x, y) in rows {
        let _ = writeln!(o, "| {name} | {x} | {y} | {:+} |", y as i64 - x as i64);
    }
    let _ = writeln!(o);

    for (c, title, note) in [
        (
            Change::Resolved,
            "Resolved",
            "No longer detected. Confirm the old cryptography is also gone from deployed systems and that old keys were revoked.",
        ),
        (Change::Improved, "Improved", ""),
        (Change::New, "New", ""),
        (
            Change::Worsened,
            "Worsened",
            "Usually a policy change (lifetimes, CRQC curve) or a shorter-lived certificate replacing a longer one.",
        ),
        (Change::Unsuppressed, "No longer suppressed", ""),
        (Change::Suppressed, "Newly suppressed", "Excluded from the counts above by an `aegisq:ignore` comment. Check each reason."),
    ] {
        let items: Vec<&Entry> = d.entries.iter().filter(|e| e.change == c).collect();
        if items.is_empty() {
            continue;
        }
        let _ = writeln!(o, "## {title} ({})\n", items.len());
        if !note.is_empty() {
            let _ = writeln!(o, "{note}\n");
        }
        let _ = writeln!(o, "| Asset | Location | Status | Priority | Note |\n|---|---|---|---|---|");
        for e in items {
            let reason = e.suppression_reason.as_deref().map(|r| if r.is_empty() { "no reason given" } else { r }).unwrap_or("");
            let _ = writeln!(o, "| {} | `{}` | {} | {} | {} |", esc(&e.asset), esc(&e.location), e.status, movement(e), esc(reason));
        }
        let _ = writeln!(o);
    }
    let _ = writeln!(o, "## How to read this\n");
    let _ = writeln!(
        o,
        "- Findings are matched by path, detector, asset, algorithm and usage, not by line number, so moved code is not reported as changed. A renamed file appears as one resolved and one new finding.\n\
         - *Resolved* means not detected by static analysis in the newer scan. It is evidence of progress, not proof that the cryptography is gone from production.\n\
         - Priorities are as assessed by each scan's own policy; `before → after` is shown where a priority changed."
    );
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegisq_core::{algorithm, AssetKind, Finding, Location, Usage};
    use aegisq_policy::{assess_all, Policy};

    fn snap(findings: Vec<Finding>) -> Snapshot {
        Snapshot {
            schema_version: None,
            subject: "s".into(),
            generated: "t".into(),
            version: String::new(),
            assumptions: serde_json::Value::Null,
            findings: assess_all(findings, &Policy::default()),
            format: InputFormat::AegisqJson,
            best_effort: false,
            notes: vec![],
        }
    }

    fn f(a: aegisq_core::Algorithm, usage: Usage, path: &str, line: usize) -> Finding {
        Finding::new(AssetKind::Algorithm, Some(a), usage, Location { path: path.into(), line: Some(line) }, "t")
    }

    #[test]
    fn resolved_new_and_moved() {
        let before = snap(vec![
            f(algorithm::rsa(Some(2048)), Usage::KeyEstablishment, "a.py", 10),
            f(algorithm::md5(), Usage::Integrity, "b.py", 3),
        ]);
        let after = snap(vec![
            // RSA replaced by ML-KEM; MD5 moved down the file.
            f(algorithm::ml_kem(768), Usage::KeyEstablishment, "a.py", 10),
            f(algorithm::md5(), Usage::Integrity, "b.py", 40),
        ]);
        let d = diff(&before, &after, false);
        assert_eq!(d.count(Change::Resolved), 1);
        assert_eq!(d.count(Change::New), 1);
        assert_eq!(d.count(Change::Unchanged), 1);
        assert_eq!(d.entries.len(), 2);
        assert_eq!(d.entries[0].change, Change::New);
        assert_eq!(d.entries[0].priority(), Priority::Info);
        assert_eq!(d.regressions_at_or_above(Priority::Low), 0);
        assert_eq!(d.after.summary.action_required, 1);
        assert_eq!(d.before.summary.action_required, 2);
    }

    #[test]
    fn suppression_is_not_resolution() {
        let before = snap(vec![f(algorithm::sha1(), Usage::Integrity, "a.py", 1)]);
        let mut silenced = f(algorithm::sha1(), Usage::Integrity, "a.py", 1);
        silenced.suppressed = Some("test vector".into());
        let after = snap(vec![silenced]);
        let d = diff(&before, &after, false);
        assert_eq!(d.count(Change::Suppressed), 1);
        assert_eq!(d.count(Change::Resolved), 0);
        assert_eq!(d.entries[0].suppression_reason.as_deref(), Some("test vector"));
        let back = diff(&after, &before, false);
        assert_eq!(back.count(Change::Unsuppressed), 1);
        assert_eq!(back.regressions_at_or_above(Priority::Critical), 1);
    }

    #[test]
    fn new_regressions_gate() {
        let before = snap(vec![]);
        let after = snap(vec![f(algorithm::des(), Usage::DataEncryption, "x.go", 5)]);
        let d = diff(&before, &after, false);
        assert_eq!(d.regressions_at_or_above(Priority::Critical), 1);
        assert!(to_text(&d).contains("new"));
        assert!(to_markdown(&d).contains("## New (1)"));
    }

    fn report_json(schema_version: Option<&str>) -> String {
        let mut v = serde_json::json!({"subject": "s", "generated": "t", "version": "0.3.0", "findings": []});
        if let Some(sv) = schema_version {
            v["schema_version"] = sv.into();
        }
        v.to_string()
    }

    #[test]
    fn reads_reports_with_and_without_schema_version() {
        assert_eq!(Snapshot::from_json(&report_json(None)).unwrap().schema_version, None);
        assert_eq!(Snapshot::from_json(&report_json(Some("1"))).unwrap().schema_version.as_deref(), Some("1"));
        let e = Snapshot::from_json(&report_json(Some("2"))).unwrap_err().to_string();
        assert!(e.contains("unsupported schema_version \"2\""), "{e}");
        assert!(Snapshot::from_json(r#"{"schema_version": 1, "subject": "s", "generated": "t", "findings": []}"#).is_err());
    }

    #[test]
    fn diff_json_carries_schema_version() {
        let d = diff(&snap(vec![]), &snap(vec![]), false);
        let v: serde_json::Value = serde_json::from_str(&d.to_json()).unwrap();
        assert_eq!(v["schema_version"], "1");
    }

    #[test]
    fn policy_change_is_warned() {
        let mut before = snap(vec![]);
        before.assumptions = serde_json::json!({"migration_years": 5});
        let mut after = snap(vec![]);
        after.assumptions = serde_json::json!({"migration_years": 8});
        assert_eq!(diff(&before, &after, false).warnings.len(), 1);
    }
}
