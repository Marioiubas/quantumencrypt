//! The checks of `aegisq policy lint` (docs/design/data-policy.md section
//! 14). Experimental and UNREVIEWED.
//!
//! Lint runs on a document [`super::format`] has already parsed and
//! validated, optionally with its parent (the org policy of a project
//! policy, or the org policy that pins a waiver file). It reports:
//!
//! * errors (exit 1 in the CLI): references to destinations, categories,
//!   sources or limits that are not declared, waivers longer than
//!   `max_days` or naming a class that is not waivable, declassification a
//!   class does not allow, and an org policy without `default_class`;
//! * warnings: lapsed destination declarations (their `retention` and
//!   `training_use` read as `unknown`), allow rules that rest on a detector
//!   alone, unreachable rules, `restricted` declassification, redactions
//!   that lower the class of data no detector is declared to find whole
//!   (`categories.detected_by`; such data is denied), flows marked
//!   `transformable` (their deny may be replaced in `transform` mode),
//!   transform flows whose `transform.categories` is narrower than their
//!   `match.categories` (they cover less than they match), allowing flows
//!   without `match.categories` when no flow names `uncategorised` (they
//!   match content that gets no category but do not cover it, W1-19c),
//!   waivers without `grant.categories` when no waiver names
//!   `uncategorised` (they do not reach content that gets no category,
//!   W1-19d), expired and
//!   soon-expiring waivers, destinations that require a TEE (unreachable),
//!   a `require` that is met by more than its reader may think (a
//!   destination that declares other jurisdictions too, U10A-2, or none at
//!   all when it names `unknown`, U10A-3);
//! * notes: declarations that lapse within 30 days.
//!
//! A parent whose SHA-256 is not the one the child pins, or a waiver file
//! whose SHA-256 the org does not pin, is a [`LintError`] (exit 2): nothing
//! is linted against a parent that is not the pinned one.
//!
//! Every message is built from validated ids, names and dates and fixed
//! text; no other text of the documents reaches the output.

use super::format::{
    Class, DataPolicy, Destination, Document, Flow, FlowMatch, Level, Outcome, Retention, TrainingUse, TransformKind, Waiver,
    WaiverDocument, CREDENTIALS_CATEGORY, EXTERNAL_SET, UNCATEGORISED_CATEGORY,
};
use crate::rules::format_date;
use serde::Serialize;
use std::collections::BTreeSet;
use time::Date;

/// The `format` field of the lint JSON output.
pub const LINT_FORMAT: &str = "aegisq-policy-lint";
/// The `schema_version` of the lint JSON output (experimental; outside the
/// stability contract).
pub const LINT_SCHEMA_VERSION: &str = "1";
/// Waivers expiring within this many days are flagged.
pub const WAIVER_WARNING_DAYS: i64 = 14;
/// Declarations lapsing within this many days are noted.
pub const DECLARATION_NOTE_DAYS: i64 = 30;

/// How serious a lint finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    Error,
    Warning,
    Note,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Note => "note",
        }
    }
}

/// One lint finding.
#[derive(Clone, Debug, Serialize)]
pub struct LintFinding {
    pub severity: Severity,
    /// A stable kebab-case code, such as `unknown-destination`.
    pub code: &'static str,
    /// The element the finding is about, such as `flow 'x'`.
    pub location: String,
    pub message: String,
}

/// A destination's declaration as read on the lint date.
#[derive(Clone, Debug, Serialize)]
pub struct DestinationStatus {
    pub id: String,
    pub declared_by: String,
    pub review_by: String,
    /// True when the lint date is after `review_by`.
    pub lapsed: bool,
    pub declared_retention: String,
    /// `unknown` once the declaration lapsed, and before it is made.
    pub retention: String,
    pub declared_training_use: String,
    /// `unknown` once the declaration lapsed, and before it is made.
    pub training_use: String,
}

/// A waiver as read on the lint date.
#[derive(Clone, Debug, Serialize)]
pub struct WaiverStatus {
    pub id: String,
    pub approved_by: String,
    pub granted_on: String,
    pub until: String,
    /// True when the lint date is after `until`.
    pub expired: bool,
    /// Days from the lint date to `until` (negative once expired).
    pub days_left: i64,
}

/// The parent a document was linted against.
#[derive(Clone, Debug, Serialize)]
pub struct ParentInfo {
    pub file: Option<String>,
    pub sha256: String,
}

/// The result of `aegisq policy lint`.
#[derive(Clone, Debug, Serialize)]
pub struct LintReport {
    pub tool: &'static str,
    pub format: &'static str,
    pub schema_version: &'static str,
    /// Always `UNREVIEWED` until a human review of the data-policy format is recorded.
    pub status: &'static str,
    pub file: Option<String>,
    pub sha256: String,
    /// `aegisq-policy` or `aegisq-policy-waivers`.
    pub kind: &'static str,
    /// `org` or `project` for a data policy.
    pub level: Option<&'static str>,
    pub name: Option<String>,
    pub as_of: String,
    pub parent: Option<ParentInfo>,
    pub destinations: Vec<DestinationStatus>,
    pub waivers: Vec<WaiverStatus>,
    pub findings: Vec<LintFinding>,
    pub errors: usize,
    pub warnings: usize,
    pub notes: usize,
}

impl LintReport {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("a lint report serialises") + "\n"
    }
}

/// Why a document cannot be linted against the parent it was given.
#[derive(Debug, thiserror::Error)]
pub enum LintError {
    #[error("an org or effective policy has no parent; lint it without --parent")]
    OrgWithParent,
    #[error("--parent must be an org data policy (kind = \"aegisq-policy\", level = \"org\")")]
    ParentNotOrg,
    #[error("the parent's SHA-256 is {actual}, but the project pins {expected} in extends.sha256; nothing was linted")]
    ParentDigest { expected: String, actual: String },
    #[error("the waiver file's SHA-256 is {actual}, but the org policy pins {expected} in waivers.file_sha256; nothing was linted")]
    WaiverDigest { expected: String, actual: String },
    #[error("the org policy does not pin a waiver file (waivers.file_sha256); its waivers would not be accepted")]
    WaiverUnpinned,
}

struct Ctx<'a> {
    as_of: Date,
    findings: Vec<LintFinding>,
    /// The org policy: the document itself, or its parent.
    org: Option<&'a DataPolicy>,
}

impl Ctx<'_> {
    fn push(&mut self, severity: Severity, code: &'static str, location: impl Into<String>, message: impl Into<String>) {
        self.findings.push(LintFinding { severity, code, location: location.into(), message: message.into() });
    }
}

fn days_between(from: Date, to: Date) -> i64 {
    (to - from).whole_days()
}

/// Lint `doc`, optionally against `parent`, as of `as_of`.
pub fn lint(doc: &Document, parent: Option<&Document>, as_of: Date) -> Result<LintReport, LintError> {
    let parent_policy = match parent {
        None => None,
        Some(Document::Policy(p)) if p.level() == Level::Org => Some(&**p),
        Some(_) => return Err(LintError::ParentNotOrg),
    };
    let parent_info = parent_policy.map(|p| ParentInfo { file: None, sha256: p.sha256.clone() });
    let mut report = match doc {
        Document::Policy(p) => lint_policy(p, parent_policy, as_of)?,
        Document::Waivers(w) => lint_waiver_file(w, parent_policy, as_of)?,
    };
    report.parent = parent_info;
    report.errors = report.findings.iter().filter(|f| f.severity == Severity::Error).count();
    report.warnings = report.findings.iter().filter(|f| f.severity == Severity::Warning).count();
    report.notes = report.findings.iter().filter(|f| f.severity == Severity::Note).count();
    Ok(report)
}

fn empty_report(sha256: &str, kind: &'static str, level: Option<&'static str>, name: Option<String>, as_of: Date) -> LintReport {
    LintReport {
        tool: "aegisq",
        format: LINT_FORMAT,
        schema_version: LINT_SCHEMA_VERSION,
        status: "UNREVIEWED",
        file: None,
        sha256: sha256.into(),
        kind,
        level,
        name,
        as_of: format_date(as_of),
        parent: None,
        destinations: Vec::new(),
        waivers: Vec::new(),
        findings: Vec::new(),
        errors: 0,
        warnings: 0,
        notes: 0,
    }
}

fn lint_waiver_file(w: &WaiverDocument, org: Option<&DataPolicy>, as_of: Date) -> Result<LintReport, LintError> {
    let mut cx = Ctx { as_of, findings: Vec::new(), org };
    match org {
        Some(o) => match o.waiver_file_sha256() {
            None => return Err(LintError::WaiverUnpinned),
            Some(expected) if expected != w.sha256 => return Err(LintError::WaiverDigest { expected, actual: w.sha256.clone() }),
            Some(_) => {}
        },
        None => cx.push(
            Severity::Warning,
            "unchecked-pin",
            "file",
            "the org pin (waivers.file_sha256), max_days, waivable classes and references are checked only with --parent ORG.toml",
        ),
    }
    let mut report = empty_report(&w.sha256, super::format::WAIVERS_KIND, None, w.file.name.clone(), as_of);
    report.waivers = waivers(&mut cx, &w.file.waiver);
    report.findings = cx.findings;
    Ok(report)
}

fn lint_policy(p: &DataPolicy, parent: Option<&DataPolicy>, as_of: Date) -> Result<LintReport, LintError> {
    let org = match (p.level(), parent) {
        (Level::Org | Level::Effective, Some(_)) => return Err(LintError::OrgWithParent),
        // An effective policy is an org policy with a project's tightenings
        // applied: it is linted as one.
        (Level::Org | Level::Effective, None) => Some(p),
        (Level::Project, Some(parent)) => {
            let expected = p.extends_sha256().unwrap_or_default();
            if expected != parent.sha256 {
                return Err(LintError::ParentDigest { expected, actual: parent.sha256.clone() });
            }
            Some(parent)
        }
        (Level::Project, None) => None,
    };
    let mut cx = Ctx { as_of, findings: Vec::new(), org };
    let f = &p.file;

    if matches!(p.level(), Level::Org | Level::Effective) && f.default_class.is_none() {
        cx.push(
            Severity::Error,
            "missing-default-class",
            "default_class",
            "an org policy must set default_class, the class of data nothing else classifies (confidential is recommended)",
        );
    }
    if p.level() == Level::Project && org.is_none() {
        cx.push(
            Severity::Warning,
            "unchecked-references",
            "file",
            "references to org destinations, categories, sources and limits, and the parent pin, are checked only with --parent ORG.toml",
        );
    }

    references(&mut cx, p);
    flows(&mut cx, p);
    reroute_conflicts(&mut cx, p);
    declassification(&mut cx, p);
    requirements(&mut cx, p);

    let mut statuses = Vec::new();
    for d in &f.destination {
        statuses.push(destination_status(&mut cx, d));
    }
    if let (Level::Org | Level::Effective, Some(k)) = (p.level(), &f.kill_switch) {
        if k.operators.as_ref().is_none_or(Vec::is_empty) {
            cx.push(
                Severity::Warning,
                "kill-switch-no-operators",
                "kill_switch",
                "no operator is named, so nobody may set or lift a switch",
            );
        }
    }
    let waiver_statuses = waivers(&mut cx, &f.waiver);

    let mut report = empty_report(&p.sha256, super::format::POLICY_KIND, Some(p.level().label()), f.name.clone(), as_of);
    report.destinations = statuses;
    report.waivers = waiver_statuses;
    report.findings = cx.findings;
    Ok(report)
}

/// The names a document may refer to: its own and, with an org, the org's.
struct Known<'a> {
    destinations: Vec<&'a Destination>,
    categories: BTreeSet<&'a str>,
    sources: BTreeSet<&'a str>,
    limits: BTreeSet<&'a str>,
}

fn known<'a>(p: &'a DataPolicy, org: Option<&'a DataPolicy>) -> Known<'a> {
    let mut k = Known { destinations: Vec::new(), categories: BTreeSet::new(), sources: BTreeSet::new(), limits: BTreeSet::new() };
    k.categories.insert(CREDENTIALS_CATEGORY);
    k.categories.insert(UNCATEGORISED_CATEGORY);
    for doc in std::iter::once(p).chain(org.filter(|o| !std::ptr::eq(*o, p))) {
        k.destinations.extend(doc.file.destination.iter());
        k.categories.extend(doc.categories().iter().map(String::as_str));
        k.sources.extend(doc.file.source.iter().map(|s| s.id.as_str()));
        k.limits.extend(doc.file.limit.iter().map(|l| l.id.as_str()));
    }
    k
}

fn references(cx: &mut Ctx, p: &DataPolicy) {
    let Some(org) = cx.org else { return };
    let k = known(p, Some(org));
    let f = &p.file;
    let mut missing: Vec<(&'static str, String, String)> = Vec::new();
    let mut dest = |loc: &str, ids: &mut dyn Iterator<Item = &String>| {
        for id in ids {
            if id != EXTERNAL_SET && !k.destinations.iter().any(|d| &d.id == id) {
                missing.push(("unknown-destination", loc.to_string(), format!("destination '{id}' is not declared")));
            }
        }
    };
    for fl in &f.flow {
        let loc = format!("flow '{}'", fl.id);
        dest(&loc, &mut fl.matcher.destination.iter().flatten().chain(fl.reroute_to.iter()));
    }
    for l in &f.limit {
        let loc = format!("limit '{}'", l.id);
        dest(&loc, &mut l.matcher.destination.iter().flatten().chain(l.reroute_to.iter()));
    }
    if let Some(ks) = &f.kill_switch {
        for (key, target) in ks.fallback.iter().flatten() {
            let ids: Vec<String> = [key, target].into_iter().filter(|s| *s != "default" && *s != "deny").cloned().collect();
            dest("kill_switch.fallback", &mut ids.iter());
        }
    }
    for (i, s) in f.mode.iter().flat_map(|m| m.scopes.iter().flatten()).enumerate() {
        dest(&format!("mode.scopes[{i}]"), &mut s.destination.iter());
    }
    for w in &f.waiver {
        dest(&format!("waiver '{}'", w.id), &mut w.grant.destination.iter().flatten());
    }
    dest("hide_destinations", &mut f.hide_destinations.iter().flatten());

    let mut cat = |loc: &str, cats: &mut dyn Iterator<Item = &String>| {
        for c in cats {
            if !k.categories.contains(c.as_str()) {
                missing.push(("unknown-category", loc.to_string(), format!("category '{c}' is not declared in categories.names")));
            }
        }
    };
    for s in &f.source {
        cat(&format!("source '{}'", s.id), &mut s.categories.iter().flatten());
    }
    for d in &f.detector {
        cat(&format!("detector '{}'", d.name), &mut d.adds.iter().flatten());
    }
    for fl in &f.flow {
        let loc = format!("flow '{}'", fl.id);
        cat(&loc, &mut fl.matcher.categories.iter().flatten().chain(fl.transform.iter().flat_map(|t| t.categories.iter().flatten())));
    }
    for l in &f.limit {
        cat(&format!("limit '{}'", l.id), &mut l.matcher.categories.iter().flatten());
    }
    for w in &f.waiver {
        cat(&format!("waiver '{}'", w.id), &mut w.grant.categories.iter().flatten());
    }

    for fl in &f.flow {
        for s in fl.matcher.source.iter().flatten() {
            if !k.sources.contains(s.as_str()) {
                missing.push(("unknown-source", format!("flow '{}'", fl.id), format!("source binding '{s}' is not declared")));
            }
        }
    }
    for w in &f.waiver {
        if let Some(l) = &w.grant.limit {
            if !k.limits.contains(l.as_str()) {
                missing.push(("unknown-limit", format!("waiver '{}'", w.id), format!("limit '{l}' is not declared")));
            }
        }
    }
    for (code, loc, msg) in missing {
        cx.push(Severity::Error, code, loc, msg);
    }
}

/// The destinations a match names, resolving `*external` over `known`;
/// `None` when the match names no destination (any destination).
fn resolve<'a>(m: &Option<Vec<String>>, known: &[&'a Destination]) -> Option<Vec<&'a Destination>> {
    let ids = m.as_ref()?;
    let mut out: Vec<&Destination> = Vec::new();
    for d in known {
        if ids.iter().any(|i| *i == d.id || (i == EXTERNAL_SET && d.is_external())) && !out.iter().any(|o| o.id == d.id) {
            out.push(d);
        }
    }
    Some(out)
}

/// Whether every request `inner` matches is also matched by `outer`, judged
/// from the lists alone (a key `outer` leaves out matches anything).
fn covers(outer: &FlowMatch, inner: &FlowMatch, known: &[&Destination]) -> bool {
    fn sub<T: PartialEq>(outer: &Option<Vec<T>>, inner: &Option<Vec<T>>) -> bool {
        match (outer, inner) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(o), Some(i)) => i.iter().all(|x| o.contains(x)),
        }
    }
    let dest = match (&outer.destination, &inner.destination) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(o), Some(i)) => {
            i.iter().all(|x| o.contains(x) || (o.iter().any(|y| y == EXTERNAL_SET) && known.iter().any(|d| &d.id == x && d.is_external())))
        }
    };
    dest && sub(&outer.class, &inner.class)
        && sub(&outer.categories, &inner.categories)
        && sub(&outer.operation, &inner.operation)
        && sub(&outer.source, &inner.source)
        && sub(&outer.detected, &inner.detected)
}

fn is_allowing(o: Outcome) -> bool {
    matches!(o, Outcome::Allow | Outcome::Warn | Outcome::AllowWithTransform)
}

/// Whether a flow of `p` or of its org names `uncategorised` in
/// `match.categories`: only such a flow covers content that gets no
/// category (W1-19c).
fn names_uncategorised(p: &DataPolicy, org: Option<&DataPolicy>) -> bool {
    std::iter::once(p)
        .chain(org)
        .flat_map(|d| d.file.flow.iter())
        .any(|fl| fl.matcher.categories.as_ref().is_some_and(|l| l.iter().any(|c| c == UNCATEGORISED_CATEGORY)))
}

fn flows(cx: &mut Ctx, p: &DataPolicy) {
    let k = known(p, cx.org);
    let checked = cx.org.is_some();
    let f = &p.file;
    let uncategorised_named = names_uncategorised(p, cx.org);
    for fl in &f.flow {
        let loc = format!("flow '{}'", fl.id);
        let m = &fl.matcher;
        if is_allowing(fl.outcome) && m.categories.is_none() && !uncategorised_named {
            cx.push(
                Severity::Warning,
                "uncategorised-not-covered",
                &loc,
                "an allowing rule without match.categories does not cover content that gets no category (uncategorised), and no rule's \
                 match.categories names uncategorised, so such content falls to the default deny; add a rule that names uncategorised \
                 if it should be allowed",
            );
        }
        if is_allowing(fl.outcome) && m.detected.is_some() && m.class.is_none() && m.source.is_none() {
            cx.push(
                Severity::Warning,
                "detector-only-allow",
                &loc,
                "an allowing rule whose only condition on the data is match.detected makes a detector miss an allow; add match.class or match.source",
            );
        }
        if let Some(t) = fl.transform.as_ref().filter(|_| fl.outcome == Outcome::AllowWithTransform) {
            let narrower = match (&m.categories, &t.categories) {
                (_, None) => false,
                (None, Some(_)) => true,
                (Some(mc), Some(tc)) => mc.iter().any(|c| !tc.contains(c)),
            };
            if narrower {
                cx.push(
                    Severity::Warning,
                    "transform-narrower-than-match",
                    &loc,
                    "transform.categories leaves out categories match.categories accepts; the rule covers only the categories its transform \
                     names, so a request with the others falls to the default deny unless another rule covers them",
                );
            }
        }
        if fl.transformable {
            cx.push(
                Severity::Warning,
                "transformable-flow",
                &loc,
                "transformable = true: in transform mode, any matching transform or reroute rule may replace the deny this rule produces, even one that transforms another kind of data",
            );
        }
        if checked {
            if let (Some(req), Some(dests)) = (&fl.require, resolve(&m.destination, &k.destinations)) {
                if !dests.is_empty() && dests.iter().all(|d| !req.met_by(d, cx.as_of)) {
                    cx.push(
                        Severity::Warning,
                        "require-never-met",
                        &loc,
                        format!(
                            "no destination it matches meets its require on {} (a declaration that lapsed, or is not made yet, reads as unknown), so it only denies",
                            format_date(cx.as_of)
                        ),
                    );
                }
            }
            if let Some(target) = fl.reroute_to.as_ref().and_then(|t| k.destinations.iter().find(|d| &d.id == t)) {
                if target.tee == super::format::Tee::Required {
                    cx.push(
                        Severity::Warning,
                        "reroute-target-unreachable",
                        &loc,
                        format!("reroute target '{}' requires a TEE and is unreachable, so the reroute denies", target.id),
                    );
                }
                if resolve(&m.destination, &k.destinations).is_none_or(|ds| ds.iter().any(|d| d.id == target.id)) {
                    cx.push(
                        Severity::Warning,
                        "reroute-loop",
                        &loc,
                        format!(
                            "the rule can match its own reroute target '{}'; a rerouted request that would be rerouted again is denied",
                            target.id
                        ),
                    );
                }
            }
        }
        if is_allowing(fl.outcome) {
            if let Some(deny) = f.flow.iter().find(|d| d.outcome == Outcome::Deny && covers(&d.matcher, m, &k.destinations)) {
                cx.push(
                    Severity::Warning,
                    "unreachable-rule",
                    &loc,
                    format!("deny rule '{}' matches every request this rule matches, so this rule never decides", deny.id),
                );
            }
        }
    }
}

/// Whether two match lists can both hold for one request: either is left
/// out, or they share a value.
fn lists_overlap<T: PartialEq>(a: &Option<Vec<T>>, b: &Option<Vec<T>>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.iter().any(|x| b.contains(x)),
        _ => true,
    }
}

/// Reroute rules that can match one request and name different targets
/// (FP-4): the engine denies such a request (`aegisq.reroute-failed`)
/// rather than let file order choose. Categories, sources and detections
/// are matched any-of over a request's parts, so any two lists of them can
/// hold at once; class, destination (with `*external` taken as overlapping
/// every destination) and operation decide whether the rules can meet.
fn reroute_conflicts(cx: &mut Ctx, p: &DataPolicy) {
    let org: Vec<&Flow> = cx.org.filter(|o| !std::ptr::eq(*o, p)).map(|o| o.file.flow.iter().collect()).unwrap_or_default();
    let mine: Vec<&Flow> = p.file.flow.iter().collect();
    let dest_overlap = |a: &Option<Vec<String>>, b: &Option<Vec<String>>| {
        let ext = |l: &Option<Vec<String>>| l.as_ref().is_some_and(|l| l.iter().any(|d| d == "*external"));
        ext(a) || ext(b) || lists_overlap(a, b)
    };
    let mut found = Vec::new();
    for (i, b) in mine.iter().enumerate().filter(|(_, f)| f.outcome == Outcome::Reroute) {
        for a in org.iter().chain(&mine[..i]).filter(|f| f.outcome == Outcome::Reroute) {
            let (ma, mb) = (&a.matcher, &b.matcher);
            if a.reroute_to != b.reroute_to
                && lists_overlap(&ma.class, &mb.class)
                && lists_overlap(&ma.operation, &mb.operation)
                && dest_overlap(&ma.destination, &mb.destination)
            {
                found.push((
                    b.id.clone(),
                    a.id.clone(),
                    a.reroute_to.clone().unwrap_or_default(),
                    b.reroute_to.clone().unwrap_or_default(),
                ));
            }
        }
    }
    for (b, a, ta, tb) in found {
        cx.push(
            Severity::Warning,
            "reroute-conflict",
            format!("flow '{b}'"),
            format!(
                "this rule and rule '{a}' can match the same request and reroute it to different targets ('{tb}' and '{ta}'); such a request \
                 is denied (aegisq.reroute-failed), whatever the order of the rules"
            ),
        );
    }
}

/// Most destinations that one message names.
const MAX_NAMED: usize = 8;

/// What a `require` lets pass that its reader may not expect.
fn requirements(cx: &mut Ctx, p: &DataPolicy) {
    let k = known(p, cx.org);
    let of_classes =
        Class::ALL.iter().filter_map(|c| Some((format!("class.{}", c.label()), p.file.class.get(*c)?.require.as_ref()?, None)));
    let of_flows = p.file.flow.iter().filter_map(|f| Some((format!("flow '{}'", f.id), f.require.as_ref()?, Some(&f.matcher.destination))));
    for (loc, require, destination) in of_classes.chain(of_flows) {
        let unknown = [
            ("retention", require.retention.as_ref().is_some_and(|r| r.contains(&Retention::Unknown))),
            ("training_use", require.training_use.as_ref().is_some_and(|t| t.contains(&TrainingUse::Unknown))),
        ];
        for (key, _) in unknown.into_iter().filter(|(_, named)| *named) {
            cx.push(
                Severity::Warning,
                "require-met-by-unknown",
                &loc,
                format!(
                    "require.{key} names unknown, which is what every declaration says before declared_on and after review_by: one that has \
                     lapsed meets it, whatever it declared"
                ),
            );
        }
        let Some(wanted) = &require.jurisdictions else { continue };
        let wanted: BTreeSet<&String> = wanted.iter().collect();
        let reached = destination.and_then(|m| resolve(m, &k.destinations)).unwrap_or_else(|| k.destinations.clone());
        let more: Vec<&str> = reached
            .into_iter()
            .filter(|d| d.jurisdictions.iter().any(|j| !wanted.contains(j)) && wanted.iter().all(|j| d.jurisdictions.contains(j)))
            .map(|d| d.id.as_str())
            .collect();
        if !more.is_empty() {
            let rest = if more.len() > MAX_NAMED { format!(" and {} more", more.len() - MAX_NAMED) } else { String::new() };
            cx.push(
                Severity::Warning,
                "more-jurisdictions",
                &loc,
                format!(
                    "require.jurisdictions asks for all that it lists, not for these alone: {}{rest} meet it and declare another \
                     jurisdiction too",
                    more[..more.len().min(MAX_NAMED)].join(", ")
                ),
            );
        }
    }
}

fn declassification(cx: &mut Ctx, p: &DataPolicy) {
    // Class settings live in the org policy.
    let Some(org) = cx.org else { return };
    if org.file.class.restricted.as_ref().and_then(|r| r.declassifiable_by.as_ref()).is_some_and(|d| !d.is_empty()) && std::ptr::eq(org, p)
    {
        cx.push(
            Severity::Warning,
            "restricted-declassifiable",
            "class.restricted",
            "it lists a transform, but no transform lowers restricted data: the engine ignores the list, and restricted data stays \
             restricted",
        );
    }
    let mut out = Vec::new();
    for fl in &p.file.flow {
        let (Some(to), Some(t)) = (fl.declassifies_to, &fl.transform) else { continue };
        let classes: Vec<Class> = fl.matcher.class.clone().unwrap_or_else(|| Class::ALL.to_vec());
        for c in classes.into_iter().filter(|c| *c > to) {
            let allowed =
                org.file.class.get(c).and_then(|s| s.declassifiable_by.as_ref()).is_some_and(|d| d.iter().any(|k| k.0 == t.kind.0));
            let loc = format!("flow '{}'", fl.id);
            if !allowed {
                out.push((
                    Severity::Error,
                    "declassification-not-allowed",
                    loc,
                    format!(
                        "it lowers {} data to {} with {}, which class.{}.declassifiable_by does not list",
                        c.label(),
                        to.label(),
                        t.kind.0.label(),
                        c.label()
                    ),
                ));
            } else if c == Class::Restricted {
                out.push((
                    Severity::Warning,
                    "restricted-declassified",
                    loc,
                    "no transform lowers restricted data, so restricted data that this rule matches is denied (aegisq.class-not-lowered)"
                        .to_string(),
                ));
            }
        }
        // A redaction acts on what a detector finds. It lowers only a
        // category that the org declares to be found whole (P0Ab-1).
        if fl.outcome == Outcome::AllowWithTransform && t.kind.0 == TransformKind::Redact {
            let not_found = |c: &&String| !org.detects_all_of(c);
            let what = match &fl.matcher.categories {
                None => Some("it matches data of every category".to_string()),
                Some(l) => {
                    let l: Vec<&str> = l.iter().filter(not_found).map(String::as_str).collect();
                    (!l.is_empty()).then(|| format!("it matches {}, which categories.detected_by does not declare", l.join(", ")))
                }
            };
            if let Some(what) = what {
                out.push((
                    Severity::Warning,
                    "lowering-never-honoured",
                    format!("flow '{}'", fl.id),
                    format!(
                        "it redacts and lowers the class to {}, but {what}: a redaction changes only what a detector finds, so such data is \
                         denied (aegisq.class-not-lowered) unless a drop-field rule drops it. Leave declassifies_to out to let the data go \
                         redacted at its own class",
                        to.label()
                    ),
                ));
            }
        }
    }
    for (s, code, loc, msg) in out {
        cx.push(s, code, loc, msg);
    }
}

fn destination_status(cx: &mut Ctx, d: &Destination) -> DestinationStatus {
    let loc = format!("destination '{}'", d.id);
    let left = days_between(cx.as_of, d.review_by.0);
    if d.lapsed(cx.as_of) {
        cx.push(
            Severity::Warning,
            "declaration-lapsed",
            &loc,
            format!(
                "review_by {} has passed: retention, training_use and jurisdictions read as unknown, so rules that require them stop allowing it",
                format_date(d.review_by.0)
            ),
        );
    } else if left <= DECLARATION_NOTE_DAYS {
        cx.push(Severity::Note, "declaration-lapses-soon", &loc, format!("the declaration lapses after {}", format_date(d.review_by.0)));
    }
    if d.declared_on.0 > cx.as_of {
        cx.push(
            Severity::Warning,
            "declared-in-the-future",
            &loc,
            format!(
                "declared_on {} is after the date of this check: nobody has declared this yet, so until then retention, training_use \
                 and jurisdictions read as unknown",
                format_date(d.declared_on.0)
            ),
        );
    }
    // An `xn--` name is exact, but it may look like another one to a reader.
    let hosts = d.endpoints.iter().chain(&d.tls.server_names);
    if hosts.into_iter().any(|h| h.split(['.', ':', '/']).any(|label| label.starts_with("xn--"))) {
        cx.push(
            Severity::Warning,
            "internationalised-host",
            &loc,
            "a host has an xn-- label (an internationalised name): check that it is the name meant, since other letters may look the same",
        );
    }
    if d.tee == super::format::Tee::Required {
        cx.push(
            Severity::Warning,
            "tee-unreachable",
            &loc,
            "tee = \"required\" is unreachable until attestation is designed and approved; every request to it is denied",
        );
    }
    let retention = d.effective_retention(cx.as_of);
    let training = d.effective_training_use(cx.as_of);
    debug_assert!(d.in_force(cx.as_of) || (retention == Retention::Unknown && training == TrainingUse::Unknown));
    DestinationStatus {
        id: d.id.clone(),
        declared_by: d.declared_by.clone(),
        review_by: format_date(d.review_by.0),
        lapsed: d.lapsed(cx.as_of),
        declared_retention: d.retention.label(),
        retention: retention.label(),
        declared_training_use: d.training_use.label().into(),
        training_use: training.label().into(),
    }
}

/// Whether a waiver grant of `ws`, or of the org, names `uncategorised` in
/// `grant.categories`: only such a grant reaches content that gets no
/// category (W1-19d).
fn grant_names_uncategorised(ws: &[Waiver], org: Option<&DataPolicy>) -> bool {
    ws.iter()
        .chain(org.into_iter().flat_map(|o| o.file.waiver.iter()))
        .any(|w| w.grant.categories.as_ref().is_some_and(|l| l.iter().any(|c| c == UNCATEGORISED_CATEGORY)))
}

fn waivers(cx: &mut Ctx, ws: &[Waiver]) -> Vec<WaiverStatus> {
    let max_days = cx.org.map(DataPolicy::waiver_max_days);
    let uncategorised_named = grant_names_uncategorised(ws, cx.org);
    let mut out = Vec::new();
    for w in ws {
        let loc = format!("waiver '{}'", w.id);
        if w.grant.categories.is_none() && !uncategorised_named {
            cx.push(
                Severity::Warning,
                "waiver-uncategorised-not-reached",
                &loc,
                "a waiver without grant.categories does not reach content that gets no category (uncategorised), and no waiver's \
                 grant.categories names uncategorised, so such content is not waived; add a waiver that names uncategorised if it \
                 should be",
            );
        }
        let length = days_between(w.granted_on.0, w.until.0);
        if let Some(max) = max_days {
            if length > i64::from(max) {
                cx.push(
                    Severity::Error,
                    "waiver-too-long",
                    &loc,
                    format!("it runs {length} days from granted_on to until; waivers.max_days is {max}"),
                );
            }
        }
        if let Some(org) = cx.org {
            let classes: Vec<Class> = w.grant.class.clone().unwrap_or_else(|| Class::ALL.to_vec());
            for c in classes {
                if org.file.class.get(c).and_then(|s| s.waivable) == Some(false) {
                    let how = if w.grant.class.is_none() { " (grant.class is left out, so it covers every class)" } else { "" };
                    cx.push(Severity::Error, "waiver-not-waivable", &loc, format!("class.{}.waivable is false{how}", c.label()));
                }
            }
        }
        let left = days_between(cx.as_of, w.until.0);
        let expired = cx.as_of > w.until.0;
        if expired {
            cx.push(
                Severity::Warning,
                "waiver-expired",
                &loc,
                format!("it expired after {}; it no longer applies", format_date(w.until.0)),
            );
        } else if left <= WAIVER_WARNING_DAYS {
            cx.push(Severity::Warning, "waiver-expires-soon", &loc, format!("it expires after {}", format_date(w.until.0)));
        }
        out.push(WaiverStatus {
            id: w.id.clone(),
            approved_by: w.approved_by.clone(),
            granted_on: format_date(w.granted_on.0),
            until: format_date(w.until.0),
            expired,
            days_left: left,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_judges_lists() {
        let any = FlowMatch::default();
        let some = FlowMatch { class: Some(vec![Class::Internal]), ..Default::default() };
        assert!(covers(&any, &some, &[]));
        assert!(!covers(&some, &any, &[]));
        assert!(covers(&some, &some, &[]));
    }

    #[test]
    fn flow_helper_is_allowing() {
        assert!(is_allowing(Outcome::Warn));
        assert!(!is_allowing(Outcome::Reroute));
    }
}
