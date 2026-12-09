//! The decision engine of the unified data policy: the pure function of
//! docs/design/data-policy.md section 3,
//!
//! ```text
//! decision = evaluate(effective_policy, facts)
//! ```
//!
//! Experimental and UNREVIEWED; a G-SEC path (docs/PLAN_2.0.md
//! W1-06-policy-test). `aegisq policy test` runs it offline over fixtures;
//! the gateway (enforcement track) is meant to run the same function online,
//! so a fixture replay is faithful.
//!
//! The facts carry no content: classes, categories, source descriptions,
//! label names, detector names with counts, counters and switches. Nothing
//! here reads a file, the network or the clock; the evaluation date is part
//! of the facts.
//!
//! **Classification** (section 4.2), shared with the resolver's outcome
//! check (`super::resolve`) and its reference model. Each data part gets
//! the maximum class of the source bindings that match it and of its
//! connector label (`[labels] map`); when neither applies, `default_class`.
//! A label asserted by a principal listed in `label_asserters`, the
//! session taint and the policy's detectors can only raise that class and
//! add categories. A credential detector always adds the built-in
//! `credentials` category. The request's class is the maximum over its
//! parts (a request without parts is one part to which nothing applies)
//! and the session taint; its categories, sources and detections are the
//! unions.
//!
//! **Flows** (section 5.3). A flow matches when every key it gives holds: a
//! list matches when the fact's value is in it (class, destination, with
//! `*external` for every destination whose kind is not `internal-model`,
//! operation) or when the fact's set shares a value with it (categories,
//! sources, detections). A matching flow whose `require`, or whose class's
//! `require` (section 5.4), the destination does not meet on the date
//! (lapsed declarations read as `unknown`) decides `deny`. The most
//! restrictive outcome wins, `deny > reroute > allow-with-transform > warn
//! > allow`, regardless of order; no matching flow is `deny`
//! (`aegisq.default-deny`). Org waivers (`loosens = "flow"`) that are in
//! force, in scope, match the request and name a waivable class lower the
//! outcome to what they grant; velocity limits that the counters exceed
//! add their `on_exceed` outcome (`kill` denies this request; setting a
//! switch automatically is an owner decision). A `reroute` is checked at
//! its target with the same facts, one hop only: a target that is not
//! declared, killed, unreachable, requires a TEE, or would itself deny or
//! reroute makes the request `deny` (`aegisq.reroute-failed`). A transform
//! that fails denies (`aegisq.transform-failed`).
//!
//! **Built-in invariants** (sections 4.4, 5.1, 5.2, 9.2) are applied after
//! and cannot be overridden or waived: `aegisq.unknown-destination`,
//! `aegisq.tee-unavailable` (attestation is not designed, so a destination
//! with `tee = "required"` is unreachable), `aegisq.destination-drift`,
//! `aegisq.kill-switch` (the declared fallback, `deny` or a reroute that is
//! checked as above) and `aegisq.credential-egress`.
//!
//! **Modes** (section 7.1). The mode in force is the strictest of
//! `[mode] default` (`observe` when the policy sets none) and every scope
//! the request falls in, lowered only by an org mode waiver. `would_be` is
//! the decision before the mode; `outcome` is what the mode makes of it:
//! `observe` forwards everything except the kill switch and credential
//! egress (owner decision 3 of section 15 defaults to blocking credentials
//! in every mode); `warn` turns every non-built-in deny, transform and
//! reroute into `warn`; `transform` lets a matching transform or reroute
//! rule replace only a deny that no explicit flow rule produced, and every
//! transform or reroute failure denies; `fail-closed` enforces `would_be`.
//!
//! **What `transform` mode may replace** (section 7.1; docs/PLAN_2.0.md
//! W1-06b, the owner's answer of 2026-12-09). A deny that a matching flow
//! produced itself, by its `deny` outcome or by its own unmet `require`, is
//! final, unless that flow sets `transformable = true` (lint reports it):
//! a redaction of one kind of data says nothing about another, so letting
//! it lift an unrelated category deny would be a silent loosening. The
//! default deny is never in the way of a transform (a matching transform
//! flow decides by itself). A class above the destination's ceiling (the
//! class's own `require` is not met) may be replaced only by a matching
//! transform flow whose own `require` holds and whose `declassifies_to`,
//! honoured as for `effective_class`, names a class whose `require` the
//! destination meets. Limits, waivers, failed reroutes and transforms and
//! built-in invariants are never replaced.
//!
//! `effective_class` is the class after a declassifying transform
//! (`declassifies_to`, honoured only when the class's `declassifiable_by`
//! lists the transform kind); it never feeds back into the decision.

use super::format::{
    Class, DataPolicy, Destination, Flow, Mode, OnExceed, Operation, Outcome, Tee, TransformKind, Waiver, CREDENTIALS_CATEGORY,
    CREDENTIAL_DETECTORS, EXTERNAL_SET,
};
use globset::GlobBuilder;
use serde::Serialize;
use std::collections::BTreeSet;
use time::Date;

/// Built-in rule: no flow matched.
pub const DEFAULT_DENY: &str = "aegisq.default-deny";
/// Built-in invariant: data carrying the `credentials` category never leaves.
pub const CREDENTIAL_EGRESS: &str = "aegisq.credential-egress";
/// Built-in invariant: an active kill switch on the destination.
pub const KILL_SWITCH: &str = "aegisq.kill-switch";
/// Built-in invariant: the destination is not declared.
pub const UNKNOWN_DESTINATION: &str = "aegisq.unknown-destination";
/// Built-in invariant: the destination requires a TEE, which cannot be attested yet.
pub const TEE_UNAVAILABLE: &str = "aegisq.tee-unavailable";
/// Built-in invariant: the gateway observed drift at the destination.
pub const DESTINATION_DRIFT: &str = "aegisq.destination-drift";
/// Built-in: the reroute target is missing, hidden, killed, unreachable or would not accept the request.
pub const REROUTE_FAILED: &str = "aegisq.reroute-failed";
/// Built-in: the transform failed.
pub const TRANSFORM_FAILED: &str = "aegisq.transform-failed";

/// A request's scope, derived by the gateway from the principal's registration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    pub project: Option<String>,
    pub env: Option<String>,
}

/// Where a data part came from: the keys a source binding can match.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceFacts {
    pub mcp_server: Option<String>,
    pub tool: Option<String>,
    pub path: Option<String>,
    pub db: Option<String>,
    pub schema: Option<String>,
    pub table: Option<String>,
    pub column: Option<String>,
    pub bucket: Option<String>,
    pub collection: Option<String>,
}

impl SourceFacts {
    fn values(&self) -> [&Option<String>; 9] {
        [&self.mcp_server, &self.tool, &self.path, &self.db, &self.schema, &self.table, &self.column, &self.bucket, &self.collection]
    }
}

/// A content detector's result: its name and how often it fired. Never a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detection {
    pub detector: String,
    pub count: u64,
}

/// One input part (a message, an attachment, a tool result, a retrieved chunk).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Part {
    pub source: Option<SourceFacts>,
    /// A label a connector read from the data store (mapped by `[labels] map`).
    pub label: Option<String>,
    /// A label asserted by the calling principal; honoured only from a listed `label_asserters` principal, and only to raise.
    pub asserted_label: Option<String>,
    pub detections: Vec<Detection>,
}

/// The session's high-water mark (section 8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Taint {
    pub class: Class,
    pub categories: Vec<String>,
}

/// A drift signal the gateway observed at the destination (section 5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Drift {
    Redirect,
    SanChanged,
    PinMismatch,
    RegionHeaderMismatch,
    ModelIdMismatch,
}

/// Counters for the velocity limits' window (section 9.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub requests: Option<u64>,
    pub bytes: Option<u64>,
    pub distinct_entities: Option<u64>,
    pub tool_calls: Option<u64>,
}

/// Everything the engine decides on (section 3). No content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    pub as_of: Date,
    /// The authenticated principal (`spiffe://...` or `oidc:...`).
    pub principal: Option<String>,
    pub scope: Scope,
    pub operation: Operation,
    /// A destination id; one the policy does not declare is unknown.
    pub destination: String,
    pub parts: Vec<Part>,
    pub session_taint: Option<Taint>,
    /// Destination ids with an active kill switch; `*` stops every destination.
    pub kill_switch: Vec<String>,
    pub drift: Vec<Drift>,
    pub counters: Counters,
    /// The transform the decision calls for fails (for fixtures of section 7.1).
    pub transform_fails: bool,
    /// Destination ids the gateway cannot reach (a reroute there fails).
    pub unreachable: Vec<String>,
}

/// The decision (section 3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Decision {
    /// What happens to the request under the mode in force.
    pub outcome: Outcome,
    /// The decision before the mode was applied.
    pub would_be: Outcome,
    pub mode: Mode,
    /// The request's class: the maximum over its parts and the session taint.
    pub class: Class,
    /// The class used for the destination check after a declassifying transform.
    pub effective_class: Class,
    /// The request's categories (sorted).
    pub categories: Vec<String>,
    /// The transform applied when `outcome` is `allow-with-transform`.
    #[serde(serialize_with = "transform_label")]
    pub transform: Option<TransformKind>,
    /// The destination the request goes to when `outcome` is `reroute`.
    pub reroute_to: Option<String>,
    /// Every rule id that matched or fired, the deciding one first.
    pub rules: Vec<String>,
    /// Waiver ids applied.
    pub waivers: Vec<String>,
    /// Flows, limits, waivers and built-ins this decision exercised, including at a reroute target (for coverage).
    #[serde(skip)]
    pub exercised: BTreeSet<String>,
}

fn transform_label<S: serde::Serializer>(t: &Option<TransformKind>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(t.map_or("none", TransformKind::label))
}

impl Decision {
    /// The deciding rule.
    pub fn rule(&self) -> &str {
        self.rules.first().map_or(DEFAULT_DENY, String::as_str)
    }
}

/// The built-in rule ids a test suite is expected to exercise for `policy`
/// (`--require-coverage`): default deny, credential egress, the kill switch,
/// unknown destinations, and TEE-unavailable when a destination requires a TEE.
pub fn required_builtins(policy: &DataPolicy) -> Vec<&'static str> {
    let mut out = vec![DEFAULT_DENY, CREDENTIAL_EGRESS, KILL_SWITCH, UNKNOWN_DESTINATION];
    if policy.file.destination.iter().any(|d| d.tee == Tee::Required) {
        out.push(TEE_UNAVAILABLE);
    }
    out
}

// ---------------------------------------------------------------------------
// Classification

/// The request as the flows see it.
#[derive(Clone, Debug)]
struct Request {
    class: Class,
    categories: BTreeSet<String>,
    sources: BTreeSet<String>,
    detected: BTreeSet<String>,
}

fn glob_match(globs: &[String], value: &str) -> bool {
    globs
        .iter()
        .any(|g| g == value || GlobBuilder::new(g).literal_separator(false).build().is_ok_and(|g| g.compile_matcher().is_match(value)))
}

/// Whether a binding's match holds for a part's source: every key the
/// binding gives is present in the source with a value one of its globs
/// matches. A binding that gives no key matches nothing.
fn binding_matches(m: &super::format::SourceMatch, s: &SourceFacts) -> bool {
    let mut any = false;
    for ((_, globs), value) in m.keys().iter().zip(s.values()) {
        if let Some(globs) = globs {
            any = true;
            match value {
                Some(v) if glob_match(globs, v) => {}
                _ => return false,
            }
        }
    }
    any
}

fn classify(p: &DataPolicy, f: &Facts) -> Request {
    let default = p.file.default_class.unwrap_or(Class::Restricted);
    let labels = p.file.labels.as_ref();
    let map = labels.and_then(|l| l.map.as_ref());
    let asserter = f.principal.as_ref().is_some_and(|pr| labels.and_then(|l| l.label_asserters.as_ref()).is_some_and(|a| a.contains(pr)));
    let mut req = Request { class: Class::Public, categories: BTreeSet::new(), sources: BTreeSet::new(), detected: BTreeSet::new() };
    let empty = [Part::default()];
    let parts: &[Part] = if f.parts.is_empty() { &empty } else { &f.parts };
    for part in parts {
        let mut provenance: Option<Class> = None;
        if let Some(src) = &part.source {
            for b in p.file.source.iter().filter(|b| binding_matches(&b.matcher, src)) {
                provenance = Some(provenance.map_or(b.class, |c| c.max(b.class)));
                req.categories.extend(b.categories.iter().flatten().cloned());
                req.sources.insert(b.id.clone());
            }
        }
        if let Some(c) = part.label.as_ref().and_then(|l| map.and_then(|m| m.get(l))) {
            provenance = Some(provenance.map_or(*c, |p| p.max(*c)));
        }
        let mut class = provenance.unwrap_or(default);
        if asserter {
            if let Some(c) = part.asserted_label.as_ref().and_then(|l| map.and_then(|m| m.get(l))) {
                class = class.max(*c);
            }
        }
        for d in part.detections.iter().filter(|d| d.count > 0) {
            req.detected.insert(d.detector.clone());
            if CREDENTIAL_DETECTORS.contains(&d.detector.as_str()) {
                req.categories.insert(CREDENTIALS_CATEGORY.to_string());
            }
            for cfg in p.file.detector.iter().filter(|c| c.name == d.detector) {
                class = class.max(cfg.raises_to);
                req.categories.extend(cfg.adds.iter().flatten().cloned());
            }
        }
        req.class = req.class.max(class);
    }
    if let Some(t) = &f.session_taint {
        req.class = req.class.max(t.class);
        req.categories.extend(t.categories.iter().cloned());
    }
    req
}

/// The request as the flows see it: its class and the union of its
/// categories, source binding ids and detector names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classified {
    pub class: Class,
    pub categories: BTreeSet<String>,
    pub sources: BTreeSet<String>,
    pub detected: BTreeSet<String>,
}

/// The classification of section 4.2 that [`evaluate`] decides on; for
/// tests that compare the engine with the resolver's reference model.
#[doc(hidden)]
pub fn classified(policy: &DataPolicy, facts: &Facts) -> Classified {
    let r = classify(policy, facts);
    Classified { class: r.class, categories: r.categories, sources: r.sources, detected: r.detected }
}

// ---------------------------------------------------------------------------
// Matching

fn dest_in(list: &Option<Vec<String>>, d: &Destination) -> bool {
    list.as_ref().is_none_or(|l| l.iter().any(|x| *x == d.id || (x == EXTERNAL_SET && d.is_external())))
}

fn any_of(list: &Option<Vec<String>>, set: &BTreeSet<String>) -> bool {
    list.as_ref().is_none_or(|l| l.iter().any(|x| set.contains(x)))
}

fn flow_matches(fl: &Flow, r: &Request, d: &Destination, op: Operation) -> bool {
    let m = &fl.matcher;
    m.class.as_ref().is_none_or(|c| c.contains(&r.class))
        && dest_in(&m.destination, d)
        && m.operation.as_ref().is_none_or(|o| o.contains(&op))
        && any_of(&m.categories, &r.categories)
        && any_of(&m.source, &r.sources)
        && any_of(&m.detected, &r.detected)
}

/// Whether `w` is in force on `as_of` and in the request's scope.
fn waiver_applies(w: &Waiver, f: &Facts) -> bool {
    let in_scope = w.scope.as_ref().is_none_or(|s| {
        s.project.as_ref().is_none_or(|p| f.scope.project.as_ref() == Some(p))
            && s.env.as_ref().is_none_or(|e| f.scope.env.as_ref() == Some(e))
    });
    in_scope && w.granted_on.0 <= f.as_of && f.as_of <= w.until.0
}

fn grant_matches(w: &Waiver, r: &Request, d: &Destination, op: Operation) -> bool {
    let g = &w.grant;
    g.class.as_ref().is_none_or(|c| c.contains(&r.class))
        && dest_in(&g.destination, d)
        && g.operation.as_ref().is_none_or(|o| o.contains(&op))
        && any_of(&g.categories, &r.categories)
}

fn waivable(p: &DataPolicy, c: Class) -> bool {
    p.file.class.get(c).and_then(|s| s.waivable) != Some(false)
}

// ---------------------------------------------------------------------------
// The policy stage: flows, waivers and limits for one destination

/// The policy's decision for one destination, before reroute checks,
/// failures, invariants and modes.
#[derive(Clone, Debug)]
struct Stage {
    outcome: Outcome,
    /// Whether the deny that decides may be replaced by `alternative` in
    /// `transform` mode: the default deny, a class above the destination's
    /// ceiling, or a deny of `transformable` flows only (W1-06b).
    replaceable: bool,
    transform: Option<TransformKind>,
    declassifies_to: Option<Class>,
    reroute_to: Option<String>,
    rules: Vec<String>,
    waivers: Vec<String>,
    /// The most restrictive matching transform or reroute flow that may
    /// stand in for a replaceable deny in `transform` mode (see `stage`).
    alternative: Option<Box<Stage>>,
}

/// A flow that matched a request, with its outcome there.
#[derive(Clone, Copy)]
struct Matched<'a> {
    flow: &'a Flow,
    /// The flow's outcome, or `deny` when its own or its class's `require` is not met.
    outcome: Outcome,
    /// Whether the flow's own `require` is met.
    own_require: bool,
}

impl Matched<'_> {
    /// A deny that the flow itself produced (its `deny` outcome or its own
    /// unmet `require`), which `transform` mode may not replace unless the
    /// flow is `transformable`.
    fn final_deny(&self) -> bool {
        self.outcome == Outcome::Deny && !self.flow.transformable && (self.flow.outcome == Outcome::Deny || !self.own_require)
    }
}

struct Ctx<'a> {
    p: &'a DataPolicy,
    f: &'a Facts,
    r: Request,
    exercised: BTreeSet<String>,
}

impl Ctx<'_> {
    /// The date `d`'s declaration is read on: an org destination waiver
    /// keeps a lapsed declaration in force.
    fn declaration_date(&self, d: &Destination) -> Date {
        let waived = self.p.file.waiver.iter().any(|w| {
            w.loosens == super::format::Loosens::Destination
                && waiver_applies(w, self.f)
                && w.grant.destination.as_ref().is_some_and(|l| l.contains(&d.id))
        });
        if waived {
            self.f.as_of.min(d.review_by.0)
        } else {
            self.f.as_of
        }
    }

    fn flow_require_met(&self, fl: &Flow, d: &Destination) -> bool {
        fl.require.as_ref().is_none_or(|q| q.met_by(d, self.declaration_date(d)))
    }

    /// Whether `d` meets the `require` of class `c` (section 5.4): whether
    /// `c` is within the destination's ceiling.
    fn class_require_met(&self, c: Class, d: &Destination) -> bool {
        self.p.file.class.get(c).and_then(|s| s.require.as_ref()).is_none_or(|q| q.met_by(d, self.declaration_date(d)))
    }

    /// The class a transform flow lowers the request to, when the class's
    /// `declassifiable_by` lists its transform kind.
    fn declassified(&self, fl: &Flow) -> Option<Class> {
        let (to, kind) = (fl.declassifies_to?, fl.transform.as_ref()?.kind.0);
        let allowed =
            self.p.file.class.get(self.r.class).and_then(|c| c.declassifiable_by.as_ref()).is_some_and(|l| l.iter().any(|t| t.0 == kind));
        (to < self.r.class && allowed).then_some(to)
    }

    /// What a matching flow may offer `transform` mode in place of a
    /// replaceable deny: a reroute or transform whose requirements hold, or,
    /// when the request's class is above the destination's ceiling, a
    /// transform whose `declassifies_to` brings it within the ceiling.
    fn alternative_outcome(&self, m: &Matched, d: &Destination) -> Option<Outcome> {
        if !m.own_require {
            return None;
        }
        match (m.outcome, m.flow.outcome) {
            (Outcome::Reroute | Outcome::AllowWithTransform, o) => Some(o),
            (Outcome::Deny, Outcome::AllowWithTransform) => {
                self.declassified(m.flow).filter(|to| self.class_require_met(*to, d)).map(|_| Outcome::AllowWithTransform)
            }
            _ => None,
        }
    }

    /// Flows, waivers and limits for one destination (sections 5.3, 6.3,
    /// 9.1). A deny is replaceable in `transform` mode (W1-06b) only when no
    /// matching flow produced it itself (its `deny` outcome or its own unmet
    /// `require`) without setting `transformable = true`: the default deny,
    /// a class above the destination's ceiling (the class's `require` is not
    /// met), or `transformable` flows. A redaction of one kind of data says
    /// nothing about another, so it may not lift an unrelated explicit deny.
    fn stage(&mut self, d: &Destination) -> Stage {
        let op = self.f.operation;
        let class_ok = self.class_require_met(self.r.class, d);
        let mut matched: Vec<Matched> = Vec::new();
        for fl in &self.p.file.flow {
            if flow_matches(fl, &self.r, d, op) {
                let own_require = self.flow_require_met(fl, d);
                let outcome = if own_require && class_ok { fl.outcome } else { Outcome::Deny };
                matched.push(Matched { flow: fl, outcome, own_require });
                self.exercised.insert(fl.id.clone());
            }
        }
        let from_flow = |fl: &Flow, o: Outcome| Stage {
            outcome: o,
            replaceable: false,
            transform: (o == Outcome::AllowWithTransform).then(|| fl.transform.as_ref().map(|t| t.kind.0)).flatten(),
            declassifies_to: if o == Outcome::AllowWithTransform { fl.declassifies_to } else { None },
            reroute_to: if o == Outcome::Reroute { fl.reroute_to.clone() } else { None },
            rules: Vec::new(),
            waivers: Vec::new(),
            alternative: None,
        };
        let best = matched.iter().map(|m| m.outcome.restrictiveness()).max();
        let mut st = match best {
            None => {
                self.exercised.insert(DEFAULT_DENY.to_string());
                Stage {
                    outcome: Outcome::Deny,
                    // No flow matched, so none can stand in for it either.
                    replaceable: true,
                    transform: None,
                    declassifies_to: None,
                    reroute_to: None,
                    rules: vec![DEFAULT_DENY.to_string()],
                    waivers: Vec::new(),
                    alternative: None,
                }
            }
            Some(b) => {
                let i = matched.iter().position(|m| m.outcome.restrictiveness() == b).unwrap_or(0);
                let m = matched[i];
                let mut st = from_flow(m.flow, m.outcome);
                st.replaceable = m.outcome == Outcome::Deny && !matched.iter().any(Matched::final_deny);
                st.rules.push(m.flow.id.clone());
                st.rules.extend(matched.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, m)| m.flow.id.clone()));
                st
            }
        };
        if st.outcome == Outcome::Deny && st.replaceable {
            let alts: Vec<(&Flow, Outcome)> = matched.iter().filter_map(|m| self.alternative_outcome(m, d).map(|o| (m.flow, o))).collect();
            // The first in file order among the most restrictive.
            let best = alts.iter().map(|(_, o)| o.restrictiveness()).max();
            let alt = best.and_then(|b| alts.iter().find(|(_, o)| o.restrictiveness() == b).copied());
            st.alternative = alt.map(|(fl, o)| {
                let mut a = from_flow(fl, o);
                a.rules = st.rules.clone();
                a.rules.retain(|x| x != &fl.id);
                a.rules.insert(0, fl.id.clone());
                Box::new(a)
            });
        }

        // Flow waivers: the least restrictive grant that applies.
        if waivable(self.p, self.r.class) {
            let mut grant: Option<(Outcome, &str)> = None;
            for w in self.p.file.waiver.iter().filter(|w| w.loosens == super::format::Loosens::Flow) {
                let Some(g) = w.grant.outcome else { continue };
                if waiver_applies(w, self.f)
                    && grant_matches(w, &self.r, d, op)
                    && g.restrictiveness() < st.outcome.restrictiveness()
                    && grant.is_none_or(|(o, _)| g.restrictiveness() < o.restrictiveness())
                {
                    grant = Some((g, w.id.as_str()));
                }
            }
            if let Some((g, id)) = grant {
                self.exercised.insert(id.to_string());
                st.waivers.push(id.to_string());
                if g != Outcome::AllowWithTransform {
                    st.transform = None;
                    st.declassifies_to = None;
                }
                st.outcome = g;
                st.replaceable = false;
                st.reroute_to = None;
                st.alternative = None;
            }
        }

        // Velocity limits.
        for l in &self.p.file.limit {
            let m = &l.matcher;
            let matches = m.class.as_ref().is_none_or(|c| c.contains(&self.r.class))
                && dest_in(&m.destination, d)
                && m.operation.as_ref().is_none_or(|o| o.contains(&op))
                && any_of(&m.categories, &self.r.categories);
            let c = &self.f.counters;
            let over = |count: Option<u64>, max: Option<u64>| matches!((count, max), (Some(n), Some(m)) if n > m);
            let exceeded = over(c.requests, l.max_requests)
                || over(c.bytes, l.max_bytes.map(|b| b.0))
                || over(c.distinct_entities, l.max_distinct_entities)
                || over(c.tool_calls, l.max_tool_calls);
            if !(matches && exceeded) {
                continue;
            }
            let waiver = self.p.file.waiver.iter().find(|w| {
                w.loosens == super::format::Loosens::Limit
                    && w.grant.limit.as_deref() == Some(l.id.as_str())
                    && waiver_applies(w, self.f)
                    && grant_matches(w, &self.r, d, op)
            });
            if let Some(w) = waiver.filter(|_| waivable(self.p, self.r.class)) {
                self.exercised.insert(w.id.clone());
                st.waivers.push(w.id.clone());
                continue;
            }
            self.exercised.insert(l.id.clone());
            let o = match l.on_exceed {
                OnExceed::Deny | OnExceed::Kill => Outcome::Deny,
                OnExceed::Warn => Outcome::Warn,
                OnExceed::Reroute => Outcome::Reroute,
            };
            if o.restrictiveness() > st.outcome.restrictiveness() {
                st.outcome = o;
                st.replaceable = false;
                st.transform = None;
                st.declassifies_to = None;
                st.reroute_to = if o == Outcome::Reroute { l.reroute_to.clone() } else { None };
                st.alternative = None;
                st.rules.insert(0, l.id.clone());
            } else {
                st.rules.push(l.id.clone());
            }
        }
        st
    }

    fn killed(&self, id: &str) -> bool {
        self.f.kill_switch.iter().any(|k| k == id || k == "*")
    }

    /// Whether a request rerouted to `target` is accepted there: one hop,
    /// to a declared, live, reachable destination without a TEE
    /// requirement, whose own decision neither denies nor reroutes.
    fn reroute_ok(&mut self, target: &str) -> bool {
        let p = self.p;
        let Some(t) = p.destination(target) else { return false };
        if self.killed(target) || self.f.unreachable.iter().any(|u| u == target) || t.tee == Tee::Required {
            return false;
        }
        let st = self.stage(t);
        !matches!(st.outcome, Outcome::Deny | Outcome::Reroute)
    }

    /// Reroute checks and transform failure, for a stage's outcome.
    fn settle(&mut self, mut st: Stage) -> Stage {
        if st.outcome == Outcome::Reroute {
            let ok = st.reroute_to.clone().is_some_and(|t| self.reroute_ok(&t));
            if !ok {
                self.exercised.insert(REROUTE_FAILED.to_string());
                st.outcome = Outcome::Deny;
                st.replaceable = false;
                st.reroute_to = None;
                st.rules.insert(0, REROUTE_FAILED.to_string());
            }
        }
        if st.outcome == Outcome::AllowWithTransform && self.f.transform_fails {
            self.exercised.insert(TRANSFORM_FAILED.to_string());
            st.outcome = Outcome::Deny;
            st.replaceable = false;
            st.transform = None;
            st.declassifies_to = None;
            st.rules.insert(0, TRANSFORM_FAILED.to_string());
        }
        st
    }
}

/// How strongly a built-in decision binds: `observe` enforces only the
/// kill switch and credential egress; `warn` and up enforce every built-in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Builtin {
    None,
    Enforcing,
    Always,
}

fn mode_in_force(p: &DataPolicy, f: &Facts, r: &Request, waivers: &mut Vec<String>, exercised: &mut BTreeSet<String>) -> Mode {
    let settings = p.file.mode.as_ref();
    let mut mode = settings.and_then(|m| m.default).unwrap_or(Mode::Observe);
    for s in settings.and_then(|m| m.scopes.as_ref()).into_iter().flatten() {
        let hit = s.project.as_ref().is_none_or(|x| f.scope.project.as_ref() == Some(x))
            && s.env.as_ref().is_none_or(|x| f.scope.env.as_ref() == Some(x))
            && s.class.is_none_or(|c| c == r.class)
            && s.destination.as_ref().is_none_or(|x| *x == f.destination);
        if hit {
            mode = mode.max(s.mode);
        }
    }
    // An org mode waiver may lower it; the least strict grant that applies.
    if let Some(d) = p.destination(&f.destination) {
        if waivable(p, r.class) {
            let w = p
                .file
                .waiver
                .iter()
                .filter(|w| w.loosens == super::format::Loosens::Mode && waiver_applies(w, f) && grant_matches(w, r, d, f.operation))
                .filter_map(|w| w.grant.mode.map(|m| (m, w)))
                .filter(|(m, _)| *m < mode)
                .min_by_key(|(m, _)| *m);
            if let Some((m, w)) = w {
                mode = m;
                waivers.push(w.id.clone());
                exercised.insert(w.id.clone());
            }
        }
    }
    mode
}

/// A built-in deny: the rule goes first, and nothing else can decide.
fn fire(st: &mut Stage, cx: &mut Ctx, id: &str, level: Builtin) -> Builtin {
    cx.exercised.insert(id.to_string());
    st.rules.retain(|x| x != id);
    st.rules.insert(0, id.to_string());
    st.outcome = Outcome::Deny;
    st.replaceable = false;
    st.transform = None;
    st.declassifies_to = None;
    st.reroute_to = None;
    st.alternative = None;
    // A flow waiver did not decide a built-in deny: do not report it.
    st.waivers.clear();
    level
}

/// Decide one request. `policy` is an org or effective data policy; one
/// without `default_class` classifies unbound data as `restricted`
/// (callers should refuse such a policy, as `policy test` does).
pub fn evaluate(policy: &DataPolicy, facts: &Facts) -> Decision {
    let r = classify(policy, facts);
    let mut cx = Ctx { p: policy, f: facts, r, exercised: BTreeSet::new() };
    let mut waivers = Vec::new();
    let mode = mode_in_force(policy, facts, &cx.r, &mut waivers, &mut cx.exercised);

    let dest = policy.destination(&facts.destination);
    let mut builtin = Builtin::None;
    let mut st = match dest {
        Some(d) => {
            let st = cx.stage(d);
            cx.settle(st)
        }
        None => Stage {
            outcome: Outcome::Deny,
            replaceable: false,
            transform: None,
            declassifies_to: None,
            reroute_to: None,
            rules: Vec::new(),
            waivers: Vec::new(),
            alternative: None,
        },
    };

    match dest {
        None => builtin = builtin.max(fire(&mut st, &mut cx, UNKNOWN_DESTINATION, Builtin::Enforcing)),
        Some(d) => {
            if d.tee == Tee::Required {
                builtin = builtin.max(fire(&mut st, &mut cx, TEE_UNAVAILABLE, Builtin::Enforcing));
            }
            if !facts.drift.is_empty() {
                builtin = builtin.max(fire(&mut st, &mut cx, DESTINATION_DRIFT, Builtin::Enforcing));
            }
        }
    }
    if cx.killed(&facts.destination) {
        let fallback = policy
            .file
            .kill_switch
            .as_ref()
            .and_then(|k| k.fallback.as_ref())
            .and_then(|f| f.get(&facts.destination).or_else(|| f.get("default")))
            .cloned()
            .unwrap_or_else(|| "deny".to_string());
        if st.outcome != Outcome::Deny && fallback != "deny" && cx.reroute_ok(&fallback) {
            cx.exercised.insert(KILL_SWITCH.to_string());
            st.rules.retain(|x| x != KILL_SWITCH);
            st.rules.insert(0, KILL_SWITCH.to_string());
            st.outcome = Outcome::Reroute;
            st.replaceable = false;
            st.transform = None;
            st.declassifies_to = None;
            st.reroute_to = Some(fallback);
            st.alternative = None;
        } else {
            if st.outcome != Outcome::Deny && fallback != "deny" {
                cx.exercised.insert(REROUTE_FAILED.to_string());
                st.rules.insert(0, REROUTE_FAILED.to_string());
            }
            fire(&mut st, &mut cx, KILL_SWITCH, Builtin::Always);
        }
        builtin = Builtin::Always;
    }
    if cx.r.categories.contains(CREDENTIALS_CATEGORY) {
        builtin = builtin.max(fire(&mut st, &mut cx, CREDENTIAL_EGRESS, Builtin::Always));
    }

    let would_be = st.outcome;
    let enforced = match mode {
        Mode::FailClosed => st,
        Mode::Transform => match (st.replaceable, st.alternative.take()) {
            (true, Some(alt)) => {
                let mut alt = cx.settle(*alt);
                alt.waivers = st.waivers.clone();
                alt
            }
            _ => st,
        },
        Mode::Warn if builtin >= Builtin::Enforcing => st,
        Mode::Observe if builtin == Builtin::Always => st,
        Mode::Warn => {
            if st.outcome != Outcome::Allow {
                st.outcome = Outcome::Warn;
            }
            st.transform = None;
            st.reroute_to = None;
            st.declassifies_to = None;
            st
        }
        Mode::Observe => {
            st.outcome = Outcome::Allow;
            st.transform = None;
            st.reroute_to = None;
            st.declassifies_to = None;
            st
        }
    };

    let class = cx.r.class;
    let effective_class = match (enforced.outcome, enforced.declassifies_to, enforced.transform) {
        (Outcome::AllowWithTransform, Some(to), Some(kind))
            if to < class
                && policy
                    .file
                    .class
                    .get(class)
                    .and_then(|c| c.declassifiable_by.as_ref())
                    .is_some_and(|l| l.iter().any(|t| t.0 == kind)) =>
        {
            to
        }
        _ => class,
    };
    waivers.extend(enforced.waivers.iter().cloned());
    waivers.sort();
    waivers.dedup();
    Decision {
        outcome: enforced.outcome,
        would_be,
        mode,
        class,
        effective_class,
        categories: cx.r.categories.iter().cloned().collect(),
        transform: if enforced.outcome == Outcome::AllowWithTransform { enforced.transform } else { None },
        reroute_to: if enforced.outcome == Outcome::Reroute { enforced.reroute_to } else { None },
        rules: enforced.rules,
        waivers,
        exercised: cx.exercised,
    }
}
