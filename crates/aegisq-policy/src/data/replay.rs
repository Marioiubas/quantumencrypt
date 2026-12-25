//! `aegisq policy test` as a library: replay fixture cases through the
//! decision engine, report coverage, and compare decisions with a baseline
//! (docs/design/data-policy.md section 11.2). Experimental and UNREVIEWED.
//!
//! The report is a pure function of the policy, the fixtures, the run date
//! and the baseline: it carries no timestamps, so the JSON of a run on the
//! protected base branch is the baseline of the next. It names cases, rule
//! ids, waiver ids, destination ids, classes and categories only; fixture
//! descriptions and text never reach it.
//!
//! **Baseline (threat rows P26, G11).** The baseline is the JSON output of
//! an earlier run, which CI must read from the protected base branch,
//! never from the pull request's tree. Each baseline case is compared by
//! id: a decision whose `outcome` or `would_be` became less restrictive is
//! a *loosening*; more restrictive, a *tightening*; a different reroute
//! target or transform at the same restrictiveness, or one value up and
//! the other down, is *changed*, which the order cannot rank and so counts
//! as a loosening. A decision is a tightening only when nothing else about
//! it got weaker: the new outcome is `deny`, or the data goes to no
//! destination that the baseline does not name for the case (U10B-1), every
//! obligation still holds, the mode is not lower and no waiver was added;
//! and in either case no category of the data is lost (U10B-4). Otherwise it
//! is *changed* too (F10). A case that is gone (removed or renamed) counts
//! as a loosening. A case that is new is *added* and gates nothing.
//!
//! At the same outcome, `would_be` and target, the transform obligations
//! (AQ-02(b), Option B) are ranked when they are all that differs: one
//! that is gone or narrowed (a part, a category or a requiring flow fewer)
//! is a loosening, more of them a tightening, and both at once *changed*.
//!
//! A request whose data has a lower class than before is a loosening even
//! when it is decided as before (U10b-5): nothing sent it another way in
//! this case, and the next rule that asks for the class will.
//!
//! **Bounds (U10b-1, U10b-6).** The policy and the fixtures may be written
//! by the author of a pull request. The work of a run is limited by
//! [`MAX_RUN_STEPS`] and what the report records by [`MAX_RECORDED_IDS`]; a
//! run above either is refused, never cut short.

use super::engine::transforms_label;
use super::engine::{self, Decision, Effects, Engine, Exercised, Kind, NotLowered, Obligation};
use super::fixture::{Case, FixtureFile};
use super::format::{Class, DataPolicy, Mode, Outcome};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use time::Date;

/// `kind` of the JSON report (and of a baseline).
pub const REPORT_KIND: &str = "aegisq-policy-test";
/// `schema_version` of the JSON report, and of a baseline.
pub const REPORT_VERSION: u32 = 1;
/// Largest baseline read.
pub const MAX_BASELINE_BYTES: usize = 16 * 1024 * 1024;
/// Most cases in one run.
pub const MAX_RUN_CASES: usize = 65_536;
/// Most work in one run, in the steps of [`Engine::evaluate_within`]: about a
/// minute and a half for the slowest input found (9 ns a step, many flows with
/// a transform) and half a minute for others.
pub const MAX_RUN_STEPS: u64 = 10_000_000_000;
/// Most ids (rules, waivers, categories, and the flows and categories of
/// obligations) that the decisions of one run record together. Every flow
/// that matches is named, for every part it obliges, so a run of small files
/// can record gigabytes.
pub const MAX_RECORDED_IDS: usize = 1_000_000;

/// Why a run cannot be made. Every variant is an exit-2 error in the CLI.
#[derive(Debug, thiserror::Error)]
pub enum ReplayError {
    #[error("the policy sets no default_class, so unbound data cannot be classified; nothing was tested")]
    NoDefaultClass,
    #[error(
        "the policy is a project policy: give its org policy with --parent, or test the effective policy from `aegisq policy resolve`"
    )]
    ProjectPolicy,
    #[error("{fixture}: policy_sha256 pins {expected}, but the policy tested is {actual}; nothing was tested")]
    PolicyPin { fixture: String, expected: String, actual: String },
    #[error("case id '{0}' appears in more than one fixture file; a baseline compares cases by id")]
    DuplicateCase(String),
    #[error("more than {MAX_RUN_CASES} cases")]
    TooManyCases,
    #[error("{0}: case '{1}' names category '{2}', which the policy does not declare")]
    UnknownCategory(String, String, String),
    #[error(
        "{fixture}: case '{case}': the policy and the fixtures together need more work than one run may take ({MAX_RUN_STEPS} steps); \
         nothing was reported. Split the fixtures into several runs, or give the policy fewer rules"
    )]
    TooMuchWork { fixture: String, case: String },
    #[error(
        "{fixture}: case '{case}': the decisions so far name more than {MAX_RECORDED_IDS} rules, waivers and categories; \
         nothing was reported. Split the fixtures into several runs, or give the policy fewer rules that match the same request"
    )]
    TooMuchRecorded { fixture: String, case: String },
    #[error("baseline: {0}")]
    Baseline(String),
}

/// Which baseline changes fail the run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailOnChange {
    /// A loosening, a changed decision the order cannot rank, or a removed or renamed case.
    Loosening,
    /// Any of those, and any tightening.
    Any,
}

/// The policy as tested.
#[derive(Clone, Debug, Serialize)]
pub struct PolicyInfo {
    pub file: Option<String>,
    pub sha256: String,
    pub level: &'static str,
    pub name: Option<String>,
    /// For a project resolved with `--parent`: the org's file and SHA-256.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<ParentInfo>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ParentInfo {
    pub file: Option<String>,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct FixtureInfo {
    pub file: String,
    pub sha256: String,
    pub cases: usize,
}

/// What a case expected, as reported.
#[derive(Clone, Debug, Serialize)]
pub struct ExpectOut {
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub would_be: Option<Outcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reroute_to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class: Option<Class>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_class: Option<Class>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waivers: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub categories: Option<Vec<String>>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CaseResult {
    pub id: String,
    pub fixture: String,
    pub as_of: String,
    pub passed: bool,
    pub expect: ExpectOut,
    pub decision: Decision,
    /// One line per field that differs, built from enums and ids.
    pub mismatches: Vec<String>,
    /// What a passing case does not show (`expect` says less than the
    /// decision does).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CoverageItem {
    /// `flow`, `limit`, `waiver` or `built-in`.
    pub kind: &'static str,
    pub id: String,
    /// Some case met it: for a flow, a case that it matched.
    pub exercised: bool,
    /// A flow that matched and decided nothing in any case: what was decided
    /// was always another outcome than it asks for, by a rule, a limit or a
    /// built-in invariant that is more restrictive, and no transform of it
    /// was required. No case shows what it says. Of several flows that ask
    /// for the same outcome, none is overridden by another (V9-4).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub always_overridden: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Coverage {
    pub required: bool,
    pub items: Vec<CoverageItem>,
    pub uncovered: usize,
}

/// One decision as the baseline compares it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Compared {
    pub outcome: Outcome,
    pub would_be: Outcome,
    #[serde(default)]
    pub reroute_to: Option<String>,
    pub transform: String,
    /// The facts beyond the outcome that a change must not hide (AQ-04). A
    /// baseline written before they were recorded leaves them out, and they
    /// are then not compared.
    #[serde(default)]
    pub mode: Option<Mode>,
    /// The request's class (U10b-5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<Class>,
    #[serde(default)]
    pub effective_class: Option<Class>,
    /// Sorted.
    #[serde(default)]
    pub waivers: Option<Vec<String>>,
    #[serde(default)]
    pub rules: Option<Vec<String>>,
    /// The request's categories, sorted.
    #[serde(default)]
    pub categories: Option<Vec<String>>,
    /// The transform obligations per part (AQ-02(b)); left out by a
    /// baseline written before they were recorded, and then not compared.
    #[serde(default)]
    pub obligations: Option<Vec<Obligation>>,
    /// What `would_be` would have carried, where the mode dropped it: in
    /// `observe` and `warn` a different target or transform shows here only.
    #[serde(default)]
    pub would_be_effects: Option<Effects>,
    /// Left out when the decision has none; `rules` then says so too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_lowered: Option<Vec<NotLowered>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unmapped_labels: Option<Vec<usize>>,
}

impl Compared {
    /// Whether `after` decides as this baseline entry recorded: the same
    /// outcome, `would_be`, target and transform, and the same mode, class,
    /// effective class, waivers, rules and categories where the entry
    /// recorded them.
    fn same_as(&self, after: &Compared) -> bool {
        fn held<T: PartialEq>(before: &Option<T>, after: &Option<T>) -> bool {
            before.is_none() || before == after
        }
        self.outcome == after.outcome
            && self.would_be == after.would_be
            && self.reroute_to == after.reroute_to
            && self.transform == after.transform
            && held(&self.mode, &after.mode)
            && held(&self.class, &after.class)
            && held(&self.effective_class, &after.effective_class)
            && held(&self.waivers, &after.waivers)
            && held(&self.rules, &after.rules)
            && held(&self.categories, &after.categories)
            && held(&self.obligations, &after.obligations)
            && held(&self.would_be_effects, &after.would_be_effects)
            && held(&self.not_lowered, &after.not_lowered)
            && held(&self.unmapped_labels, &after.unmapped_labels)
    }

    /// Whether `after` gives the request a lower class.
    fn class_lowered(&self, after: &Compared) -> bool {
        self.class.zip(after.class).is_some_and(|(b, a)| a < b)
    }

    /// Whether `after`, whose outcome or `would_be` is stricter and neither
    /// laxer, is no weaker in anything else. A deny has nothing else, but
    /// for what the next rule sees: a category that is lost counts as a
    /// lower class does.
    fn nothing_weaker(&self, after: &Compared) -> bool {
        let categories = match (&self.categories, &after.categories) {
            (Some(b), Some(a)) => b.iter().all(|c| a.contains(c)),
            _ => true,
        };
        if after.outcome == Outcome::Deny {
            return categories;
        }
        // A destination is new when the baseline sends the data to another
        // one, or leaves it where the request sends it: whether a reroute
        // there protects the data is for the reader to say. One that the
        // rules of the baseline name, and its mode did not enforce, is not.
        let dropped = |c: &Compared| c.would_be_effects.as_ref().map(|e| e.reroute_to.clone()).unwrap_or_default();
        let known = dropped(self);
        let old = |t: &String| self.reroute_to.as_ref() == Some(t) || known.contains(t);
        let target = (self.reroute_to.is_none() || self.reroute_to == after.reroute_to)
            && after.reroute_to.iter().all(old)
            && dropped(after).iter().all(old);
        let protected = match (&self.obligations, &after.obligations) {
            (Some(b), Some(a)) => engine::obligations_held(a, b),
            _ => self.transform == "none" || self.transform == after.transform,
        };
        let would = match (&self.would_be_effects, &after.would_be_effects) {
            _ if after.would_be == Outcome::Deny => true,
            (None, _) => true,
            (Some(b), Some(a)) => {
                (b.reroute_to.is_empty() || b.reroute_to == a.reroute_to) && engine::obligations_held(&a.obligations, &b.obligations)
            }
            // The mode was raised, so the effects are in the decision itself.
            (Some(b), None) => {
                b.reroute_to.iter().all(|t| after.reroute_to.as_ref() == Some(t))
                    && after.obligations.as_ref().is_some_and(|a| engine::obligations_held(a, &b.obligations))
            }
        };
        let mode = self.mode.is_none() || self.mode <= after.mode;
        let waivers = match (&self.waivers, &after.waivers) {
            (Some(b), Some(a)) => a.iter().all(|w| b.contains(w)),
            _ => true,
        };
        categories && target && protected && would && mode && waivers
    }

    /// When `after` differs from this entry only in its transform and
    /// obligations: whether it asks at least as much of every part
    /// (`Greater`) or at most as much (`Less`); `None` when it is neither,
    /// or something else differs too.
    fn obligations_rank(&self, after: &Compared) -> Option<std::cmp::Ordering> {
        let (Some(b), Some(a)) = (&self.obligations, &after.obligations) else { return None };
        let mut same = self.clone();
        same.transform = after.transform.clone();
        same.obligations = after.obligations.clone();
        if !same.same_as(after) {
            return None;
        }
        match (engine::obligations_held(a, b), engine::obligations_held(b, a)) {
            (true, false) => Some(std::cmp::Ordering::Greater),
            (false, true) => Some(std::cmp::Ordering::Less),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChangeKind {
    Loosening,
    Tightening,
    Changed,
    Removed,
    Added,
}

impl ChangeKind {
    pub fn label(self) -> &'static str {
        match self {
            ChangeKind::Loosening => "loosening",
            ChangeKind::Tightening => "tightening",
            ChangeKind::Changed => "changed",
            ChangeKind::Removed => "removed",
            ChangeKind::Added => "added",
        }
    }

    /// Whether `--fail-on-change loosening` fails on it.
    pub fn loosens(self) -> bool {
        matches!(self, ChangeKind::Loosening | ChangeKind::Changed | ChangeKind::Removed)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Change {
    pub id: String,
    pub change: ChangeKind,
    pub before: Option<Compared>,
    pub after: Option<Compared>,
}

#[derive(Clone, Debug, Serialize)]
pub struct BaselineInfo {
    pub file: Option<String>,
    pub sha256: String,
    /// The cases that are in both.
    pub compared: usize,
    pub changes: Vec<Change>,
    /// Loosenings, changes the order cannot rank, and removed cases.
    pub loosening: usize,
    pub tightening: usize,
    pub added: usize,
    pub fail_on_change: Option<&'static str>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Summary {
    pub cases: usize,
    pub passed: usize,
    pub failed: usize,
    pub uncovered: usize,
    pub loosening: usize,
    pub tightening: usize,
}

/// The result of a run.
#[derive(Clone, Debug, Serialize)]
pub struct TestReport {
    pub kind: &'static str,
    pub schema_version: u32,
    /// Always "experimental, UNREVIEWED".
    pub status: &'static str,
    pub policy: PolicyInfo,
    /// The date for cases that give none.
    pub as_of: String,
    pub fixtures: Vec<FixtureInfo>,
    pub cases: Vec<CaseResult>,
    pub coverage: Coverage,
    pub baseline: Option<BaselineInfo>,
    pub summary: Summary,
    /// Every case passed, and no gate (`--require-coverage`, `--fail-on-change`) failed.
    pub passed: bool,
    /// Plain-language limits, printed in every format.
    pub notes: Vec<&'static str>,
}

/// The limits every report states.
pub const NOTES: &[&str] = &[
    "Experimental and UNREVIEWED: the decision engine and the fixture parser have no recorded human review (G-SEC).",
    "A passing run shows that the policy decides these fixtures as expected; it does not show that the policy or the fixtures express the organisation's intent.",
    "Decisions are computed from the facts in the fixtures. Fixture text is checked for credential shapes and then dropped; content detectors are not run.",
    "Destination attributes (retention, training use, region) are the operator's declarations, never verified by AegisQ.",
    "Coverage counts a flow as exercised when a case matches it. One that a more restrictive rule overrides in every case is listed: no case shows what it decides.",
];
/// Added when the policy pins a waiver file.
const NOTE_WAIVER_FILE: &str = "The policy pins a separate waiver file (waivers.file_sha256), which `policy test` does not read: its waivers are not applied, and the decisions are those without them.";
/// Added when the baseline names other fixture files.
const NOTE_OTHER_FIXTURES: &str = "The baseline was made with fixture files of other content: a case of the same id may state other facts, and a changed decision may come from the case and not from the policy.";
/// Added when a case of the baseline was decided for another date.
const NOTE_OTHER_DATE: &str = "The baseline was made for another date (--as-of, or as_of of a case): a waiver or a declaration that started or ended between the two dates changes a decision without a change of the policy.";

impl TestReport {
    pub fn to_json(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).expect("the report serialises");
        s.push('\n');
        s
    }
}

/// The inputs of a run.
pub struct Run<'a> {
    pub policy: &'a DataPolicy,
    pub policy_info: PolicyInfo,
    /// Each fixture file with the name to report it by.
    pub fixtures: &'a [(String, FixtureFile)],
    pub as_of: Date,
    /// The baseline's bytes and the name to report it by.
    pub baseline: Option<(&'a [u8], Option<String>)>,
    pub require_coverage: bool,
    pub fail_on_change: Option<FailOnChange>,
}

fn date(d: Date) -> String {
    let f = time::macros::format_description!("[year]-[month]-[day]");
    d.format(&f).unwrap_or_default()
}

fn compared(d: &Decision) -> Compared {
    let mut waivers = d.waivers.clone();
    waivers.sort();
    Compared {
        outcome: d.outcome,
        would_be: d.would_be,
        reroute_to: d.reroute_to.clone(),
        transform: transforms_label(&d.transforms),
        mode: Some(d.mode),
        class: Some(d.class),
        effective_class: Some(d.effective_class),
        waivers: Some(waivers),
        rules: Some(d.rules.clone()),
        categories: Some({
            let mut c = d.categories.clone();
            c.sort();
            c
        }),
        obligations: Some(d.obligations.clone()),
        would_be_effects: d.would_be_effects.clone(),
        not_lowered: Some(d.not_lowered.clone()).filter(|l| !l.is_empty()),
        unmapped_labels: Some(d.unmapped_labels.clone()).filter(|l| !l.is_empty()),
    }
}

/// How many ids `d` records.
fn recorded(d: &Decision) -> usize {
    let of = |l: &[Obligation]| l.iter().map(|o| 1 + o.flows.len() + o.categories.as_ref().map_or(0, Vec::len)).sum::<usize>();
    d.rules.len()
        + d.waivers.len()
        + d.categories.len()
        + of(&d.obligations)
        + d.would_be_effects.as_ref().map_or(0, |e| e.reroute_to.len() + of(&e.obligations))
        + d.not_lowered.iter().map(|n| 1 + n.categories.len()).sum::<usize>()
        + d.unmapped_labels.len()
}

/// Whether the case passes although its `expect` leaves out that the rules
/// decide otherwise: in `observe` every request is allowed, so `outcome`
/// alone says nothing about the policy.
fn unstated(c: &Case, d: &Decision) -> Option<String> {
    let e = &c.expect;
    let silent = e.would_be.is_none() && e.rule.is_none();
    (silent && d.outcome == e.outcome && d.would_be != d.outcome).then(|| {
        format!(
            "expect names neither would_be nor rule: mode {} gives {}, the rules say {} ({})",
            d.mode.label(),
            d.outcome.label(),
            d.would_be.label(),
            d.rule()
        )
    })
}

fn check(c: &Case, d: &Decision) -> Vec<String> {
    let e = &c.expect;
    let mut out = Vec::new();
    if d.outcome != e.outcome {
        out.push(format!("outcome: expected {}, got {}", e.outcome.label(), d.outcome.label()));
    }
    if let Some(w) = e.would_be {
        if d.would_be != w {
            out.push(format!("would_be: expected {}, got {}", w.label(), d.would_be.label()));
        }
    }
    if let Some(r) = &e.rule {
        if d.rule() != r {
            out.push(format!("rule: expected {r}, got {}", d.rule()));
        }
    }
    if let Some(t) = &e.transform {
        if d.transforms != *t {
            out.push(format!("transform: expected {}, got {}", transforms_label(t), transforms_label(&d.transforms)));
        }
    }
    if let Some(r) = &e.reroute_to {
        if d.reroute_to.as_deref() != Some(r.as_str()) {
            out.push(format!("reroute_to: expected {r}, got {}", d.reroute_to.as_deref().unwrap_or("none")));
        }
    }
    if let Some(m) = e.mode {
        if d.mode != m {
            out.push(format!("mode: expected {}, got {}", m.label(), d.mode.label()));
        }
    }
    if let Some(cl) = e.class {
        if d.class != cl {
            out.push(format!("class: expected {}, got {}", cl.label(), d.class.label()));
        }
    }
    if let Some(cl) = e.effective_class {
        if d.effective_class != cl {
            out.push(format!("effective_class: expected {}, got {}", cl.label(), d.effective_class.label()));
        }
    }
    if let Some(ws) = &e.waivers {
        let (mut want, mut got) = (ws.clone(), d.waivers.clone());
        want.sort();
        got.sort();
        if want != got {
            let list = |v: &[String]| if v.is_empty() { "none".to_string() } else { v.join(", ") };
            out.push(format!("waivers: expected {}, got {}", list(&want), list(&got)));
        }
    }
    if let Some(cs) = &e.categories {
        let (mut want, mut got) = (cs.clone(), d.categories.clone());
        want.sort();
        got.sort();
        if want != got {
            let list = |v: &[String]| if v.is_empty() { "none".to_string() } else { v.join(", ") };
            out.push(format!("categories: expected {}, got {}", list(&want), list(&got)));
        }
    }
    out
}

fn expect_out(c: &Case) -> ExpectOut {
    let e = &c.expect;
    ExpectOut {
        outcome: e.outcome,
        would_be: e.would_be,
        rule: e.rule.clone(),
        transform: e.transform.as_deref().map(transforms_label),
        reroute_to: e.reroute_to.clone(),
        mode: e.mode,
        class: e.class,
        effective_class: e.effective_class,
        waivers: e.waivers.clone(),
        categories: e.categories.clone(),
    }
}

#[derive(Deserialize)]
struct BaselineDoc {
    kind: String,
    schema_version: u32,
    #[serde(default)]
    fixtures: Vec<BaselineFixture>,
    cases: Vec<BaselineCase>,
}

#[derive(Deserialize)]
struct BaselineFixture {
    sha256: String,
}

#[derive(Deserialize)]
struct BaselineCase {
    id: String,
    #[serde(default)]
    as_of: Option<String>,
    decision: Compared,
}

/// What the comparison with a baseline gives.
struct Difference {
    changes: Vec<Change>,
    compared: usize,
    /// The baseline names no fixture file of this run's content, or others.
    other_fixtures: bool,
    /// A case of both was decided for another date.
    other_date: bool,
}

fn baseline(bytes: &[u8], current: &[CaseResult], fixtures: &[(String, FixtureFile)]) -> Result<Difference, ReplayError> {
    let err = |m: &str| ReplayError::Baseline(m.to_string());
    if bytes.len() > MAX_BASELINE_BYTES {
        return Err(err("the file is larger than 16 MiB"));
    }
    let doc: BaselineDoc = serde_json::from_slice(bytes).map_err(|e| {
        // Line and column only: serde_json can quote the input.
        ReplayError::Baseline(format!("not a `policy test` JSON report (line {}, column {})", e.line(), e.column()))
    })?;
    if doc.kind != REPORT_KIND {
        return Err(err("not a `policy test` JSON report (kind is not \"aegisq-policy-test\")"));
    }
    if doc.schema_version != REPORT_VERSION {
        return Err(ReplayError::Baseline(format!(
            "schema_version is {}, and this version compares with {REPORT_VERSION} only",
            doc.schema_version
        )));
    }
    if doc.cases.is_empty() {
        // Every case of the run would be *added*, which gates nothing.
        return Err(err("it has no cases, so there is nothing to compare with"));
    }
    if doc.cases.len() > MAX_RUN_CASES {
        return Err(err("too many cases"));
    }
    let mut before: BTreeMap<String, Compared> = BTreeMap::new();
    // The baseline's decisions are copied into the report: everything in them
    // that is text must be an id, and none may have the shape of a credential.
    let plain = |x: &str| super::fixture::credential_shapes(x).is_empty();
    let ids = |l: &[String]| l.iter().all(|x| super::format::valid_id(x) && plain(x));
    let obligations = |l: &[Obligation]| l.iter().all(|o| ids(&o.flows) && o.categories.as_ref().is_none_or(|c| ids(c)));
    let dest = |d: &String| super::format::valid_destination_id(d) && plain(d);
    let dates: BTreeMap<&str, &str> = current.iter().map(|c| (c.id.as_str(), c.as_of.as_str())).collect();
    let mut other_date = false;
    for c in doc.cases {
        other_date |= dates.get(c.id.as_str()).is_some_and(|now| c.as_of.as_deref() != Some(*now));
        if !super::format::valid_id(&c.id) || !plain(&c.id) {
            return Err(err("a case id is not a valid id"));
        }
        let d = &c.decision;
        let well_formed = super::engine::parse_transforms_label(&d.transform).is_some()
            && d.reroute_to.as_ref().is_none_or(dest)
            && [&d.rules, &d.waivers, &d.categories].into_iter().flatten().all(|l| ids(l))
            && d.obligations.as_ref().is_none_or(|l| obligations(l))
            && d.would_be_effects.as_ref().is_none_or(|e| e.reroute_to.iter().all(dest) && obligations(&e.obligations))
            && d.not_lowered.iter().flatten().all(|n| ids(&n.categories));
        if !well_formed {
            return Err(ReplayError::Baseline(format!("case '{}': the decision is malformed", c.id)));
        }
        if before.insert(c.id.clone(), c.decision).is_some() {
            return Err(ReplayError::Baseline(format!("case '{}' appears twice", c.id)));
        }
    }
    let named: BTreeSet<&str> = doc.fixtures.iter().map(|f| f.sha256.as_str()).collect();
    let used: BTreeSet<&str> = fixtures.iter().map(|(_, f)| f.sha256.as_str()).collect();
    let after: BTreeMap<&str, Compared> = current.iter().map(|c| (c.id.as_str(), compared(&c.decision))).collect();
    let mut out = Vec::new();
    for (id, b) in &before {
        match after.get(id.as_str()) {
            None => out.push(Change { id: id.clone(), change: ChangeKind::Removed, before: Some(b.clone()), after: None }),
            Some(a) if b.same_as(a) => {}
            Some(a) => {
                let d1 = a.outcome.restrictiveness() as i16 - b.outcome.restrictiveness() as i16;
                let d2 = a.would_be.restrictiveness() as i16 - b.would_be.restrictiveness() as i16;
                let lowered = b.class_lowered(a);
                let kind = if d1 < 0 || d2 < 0 || lowered {
                    if d1 > 0 || d2 > 0 {
                        ChangeKind::Changed
                    } else {
                        ChangeKind::Loosening
                    }
                } else if d1 > 0 || d2 > 0 {
                    if b.nothing_weaker(a) {
                        ChangeKind::Tightening
                    } else {
                        ChangeKind::Changed
                    }
                } else {
                    match b.obligations_rank(a) {
                        Some(std::cmp::Ordering::Greater) => ChangeKind::Tightening,
                        Some(std::cmp::Ordering::Less) => ChangeKind::Loosening,
                        _ => ChangeKind::Changed,
                    }
                };
                out.push(Change { id: id.clone(), change: kind, before: Some(b.clone()), after: Some(a.clone()) });
            }
        }
    }
    for (id, a) in &after {
        if !before.contains_key(*id) {
            out.push(Change { id: id.to_string(), change: ChangeKind::Added, before: None, after: Some(a.clone()) });
        }
    }
    Ok(Difference {
        changes: out,
        compared: before.keys().filter(|id| after.contains_key(id.as_str())).count(),
        other_fixtures: named != used,
        other_date,
    })
}

/// Run every case and build the report.
pub fn run(r: Run) -> Result<TestReport, ReplayError> {
    let p = r.policy;
    if p.level() == super::format::Level::Project {
        return Err(ReplayError::ProjectPolicy);
    }
    if p.file.default_class.is_none() {
        return Err(ReplayError::NoDefaultClass);
    }
    let mut declared: BTreeSet<&str> = p.categories().iter().map(String::as_str).collect();
    declared.insert(super::format::CREDENTIALS_CATEGORY);
    declared.insert(super::format::UNCATEGORISED_CATEGORY);
    let mut ids = BTreeSet::new();
    let mut total = 0usize;
    for (name, f) in r.fixtures {
        if let Some(pin) = &f.policy_sha256 {
            if *pin != p.sha256 {
                return Err(ReplayError::PolicyPin { fixture: name.clone(), expected: pin.clone(), actual: p.sha256.clone() });
            }
        }
        for c in &f.cases {
            total += 1;
            if total > MAX_RUN_CASES {
                return Err(ReplayError::TooManyCases);
            }
            if !ids.insert(c.id.as_str()) {
                return Err(ReplayError::DuplicateCase(c.id.clone()));
            }
            if let Some(cat) = c.categories.iter().find(|x| !declared.contains(x.as_str())) {
                return Err(ReplayError::UnknownCategory(name.clone(), c.id.clone(), cat.clone()));
            }
        }
    }

    let mut cases = Vec::with_capacity(total);
    let mut exercised = Exercised::default();
    // The flows with a transform that a decision requires, or that take the
    // request elsewhere in place of a deny; see [`Exercised::decided`] for
    // the others.
    let mut deciding: BTreeSet<String> = BTreeSet::new();
    let engine = Engine::new(p);
    let (mut steps, mut recorded_ids) = (MAX_RUN_STEPS, 0usize);
    for (name, f) in r.fixtures {
        for c in &f.cases {
            let facts = c.facts(r.as_of);
            let mut d = engine
                .evaluate_within(&facts, &mut steps)
                .map_err(|_| ReplayError::TooMuchWork { fixture: name.clone(), case: c.id.clone() })?;
            // Not part of the report, and as long as the policy.
            exercised.extend(&std::mem::take(&mut d.exercised));
            recorded_ids += recorded(&d);
            if recorded_ids > MAX_RECORDED_IDS {
                return Err(ReplayError::TooMuchRecorded { fixture: name.clone(), case: c.id.clone() });
            }
            let required = d.obligations.iter().chain(d.would_be_effects.iter().flat_map(|e| &e.obligations));
            let instead = (d.outcome == Outcome::Reroute && d.would_be == Outcome::Deny).then(|| d.rule());
            for id in instead.into_iter().chain(required.flat_map(|o| &o.flows).map(String::as_str)) {
                if !deciding.contains(id) {
                    deciding.insert(id.to_string());
                }
            }
            let mismatches = check(c, &d);
            cases.push(CaseResult {
                id: c.id.clone(),
                fixture: name.clone(),
                as_of: date(facts.as_of),
                passed: mismatches.is_empty(),
                expect: expect_out(c),
                note: unstated(c, &d),
                decision: d,
                mismatches,
            });
        }
    }

    let mut items = Vec::new();
    let mut add = |kind: Kind, id: &str| {
        let met = exercised.contains(kind, id);
        let always_overridden = kind == Kind::Flow && met && !exercised.decided(id) && !deciding.contains(id);
        items.push(CoverageItem { kind: kind.label(), id: id.to_string(), exercised: met, always_overridden });
    };
    for f in &p.file.flow {
        add(Kind::Flow, &f.id);
    }
    for l in &p.file.limit {
        add(Kind::Limit, &l.id);
    }
    for w in &p.file.waiver {
        add(Kind::Waiver, &w.id);
    }
    for b in engine::required_builtins(p) {
        add(Kind::BuiltIn, b);
    }
    let uncovered = items.iter().filter(|i| !i.exercised).count();

    let mut notes = NOTES.to_vec();
    if p.waiver_file_sha256().is_some() {
        notes.push(NOTE_WAIVER_FILE);
    }
    let baseline = match r.baseline {
        Some((bytes, file)) => {
            let Difference { changes, compared, other_fixtures, other_date } = baseline(bytes, &cases, r.fixtures)?;
            if other_fixtures {
                notes.push(NOTE_OTHER_FIXTURES);
            }
            if other_date {
                notes.push(NOTE_OTHER_DATE);
            }
            let loosening = changes.iter().filter(|c| c.change.loosens()).count();
            let tightening = changes.iter().filter(|c| c.change == ChangeKind::Tightening).count();
            let added = changes.iter().filter(|c| c.change == ChangeKind::Added).count();
            Some(BaselineInfo {
                file,
                sha256: crate::rules::sha256_hex(bytes),
                compared,
                changes,
                loosening,
                tightening,
                added,
                fail_on_change: r.fail_on_change.map(|f| match f {
                    FailOnChange::Loosening => "loosening",
                    FailOnChange::Any => "any",
                }),
            })
        }
        None => None,
    };

    let failed = cases.iter().filter(|c| !c.passed).count();
    let summary = Summary {
        cases: cases.len(),
        passed: cases.len() - failed,
        failed,
        uncovered,
        loosening: baseline.as_ref().map_or(0, |b| b.loosening),
        tightening: baseline.as_ref().map_or(0, |b| b.tightening),
    };
    let gate = match (r.fail_on_change, &baseline) {
        (Some(FailOnChange::Loosening), Some(b)) => b.loosening > 0,
        (Some(FailOnChange::Any), Some(b)) => b.loosening + b.tightening > 0,
        _ => false,
    };
    let passed = failed == 0 && !(r.require_coverage && uncovered > 0) && !gate;
    Ok(TestReport {
        kind: REPORT_KIND,
        schema_version: REPORT_VERSION,
        status: "experimental, UNREVIEWED",
        policy: r.policy_info,
        as_of: date(r.as_of),
        fixtures: r.fixtures.iter().map(|(n, f)| FixtureInfo { file: n.clone(), sha256: f.sha256.clone(), cases: f.cases.len() }).collect(),
        cases,
        coverage: Coverage { required: r.require_coverage, items, uncovered },
        baseline,
        summary,
        passed,
        notes,
    })
}

impl TestReport {
    /// Whether `--fail-on-change` failed the run.
    pub fn change_gate_failed(&self) -> bool {
        self.baseline.as_ref().is_some_and(|b| match b.fail_on_change {
            Some("loosening") => b.loosening > 0,
            Some("any") => b.loosening + b.tightening > 0,
            _ => false,
        })
    }
}
