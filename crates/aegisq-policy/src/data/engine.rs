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
//! `credentials` category; a part that gets no category from its bindings
//! carries the built-in `uncategorised` (W1-19a), which a detection never
//! takes away (W1-19e), and a part no binding matches has the source
//! [`UNBOUND_SOURCE`] (W1-19e). The session taint's categories are added to
//! every part. The request's class is the maximum over its parts (a
//! request without parts is one part to which nothing applies) and the
//! session taint; its provenance class is the same without detector
//! raises; its categories, sources and detections are the unions.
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
//! (`aegisq.default-deny`). A permissive outcome (`allow`, `warn`,
//! `allow-with-transform`), and since W1-19e a `reroute`, stands only when
//! every part of the request is covered ([`parts_covered`]), view by view:
//! each category of a view is covered by a matching flow whose match holds
//! for the view and whose `match.categories` names the category or is
//! absent, and for a transform its `transform.categories` does too; a view
//! a matching `reroute` flow matches is covered by it. Anything not covered
//! sends the request to the default deny, which is final
//! (PR-policy-design-1, W1-19e).
//! `uncategorised` is covered only by a flow whose `match.categories`
//! names it: a flow that names no categories matches such content but does
//! not cover it (W1-19c, the owner's strict reading). Every source binding
//! id (or [`UNBOUND_SOURCE`]) and every detection of a view must be covered
//! the same way, by a flow whose `match.source` (`match.detected`) names it
//! or is absent; matching itself stays any-of (W1-19a, [`all_covered`]).
//! A part's provenance view holds its categories and sources; each
//! detection adds a view with the categories it adds and the detector's
//! name, so a flow matching only through a detection, or through another
//! part, covers nothing of a part's provenance (W1-19e).
//! The transforms of every matching `allow-with-transform` flow are all
//! applied, each kind once, in a fixed order: `drop-field`, then `redact`
//! ([`combine_transforms`]; PR-policy-design-2). Org waivers
//! (`loosens = "flow"`) that are in force, in scope, match the request and
//! name a waivable class lower the outcome to what they grant; a grant's
//! `categories` must list every category of the request, and a grant that
//! leaves `categories` out reaches every category but `uncategorised`
//! (W1-19d: only a grant that names it reaches content that gets no
//! category, for every kind of waiver). A destination
//! waiver keeps a lapsed declaration only for the classes it lists, and
//! never for a class with `waivable = false` (PR-policy-design-4). Velocity
//! limits that the counters exceed add their `on_exceed` outcome (`kill`
//! denies this request; setting a switch automatically is an owner
//! decision); a `deny`, `kill` or `reroute` limit also takes away the
//! transform alternative of `transform` mode (PR-policy-engine-3). A
//! `reroute` is checked at its target with the same facts, one hop only: a
//! target that is not declared, killed, unreachable, requires a TEE, or
//! would itself deny or reroute makes the request `deny`
//! (`aegisq.reroute-failed`). Otherwise the request takes the target's full
//! decision, its transforms and declassification included; so does a
//! kill-switch fallback (PR-policy-design-3). A transform that fails
//! denies (`aegisq.transform-failed`), at a reroute target as well.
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
//! **Detector raises and mixed parts** (W1-19e; FORMAL_POLICY_SPEC FP-5).
//! Flows need not be monotone in the class, so the request is decided at
//! every class from the lowest provenance class of a part up to its class,
//! and the most restrictive decision stands ([`evaluate`]): neither a
//! detector hit nor one more part loosens a decision or drops what the
//! other parts required.
//!
//! `effective_class` is the class after a declassifying transform
//! (`declassifies_to`, honoured only when the class's `declassifiable_by`
//! lists the transform kind); it never feeds back into the decision.

use super::format::{
    Class, DataPolicy, Destination, Flow, Mode, OnExceed, Operation, Outcome, Tee, TransformKind, Waiver, CREDENTIALS_CATEGORY,
    CREDENTIAL_DETECTORS, EXTERNAL_SET, UNCATEGORISED_CATEGORY,
};
use globset::GlobBuilder;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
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
/// The source of a data part that no source binding matches (W1-19e). It
/// is not a valid id, so no flow can name it: only a flow that leaves
/// `match.source` out covers it, as for any source its list does not name.
pub const UNBOUND_SOURCE: &str = "(unbound)";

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
    /// The transforms applied, in application order ([`combine_transforms`]),
    /// when `outcome` is `allow-with-transform`, or at the reroute target
    /// when `outcome` is `reroute`; serialised as one label
    /// ([`transforms_label`]), `none` when empty.
    #[serde(rename = "transform", serialize_with = "transform_label")]
    pub transforms: Vec<TransformKind>,
    /// What each transform applies to, part by part (AQ-02(b), the owner's
    /// Option B of 2026-12-20): one entry per part and kind, with the
    /// categories it applies to and the flows that require it. Set exactly
    /// when `transforms` is, and its kinds are those of `transforms`.
    pub obligations: Vec<Obligation>,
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

fn transform_label<S: serde::Serializer>(t: &[TransformKind], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&transforms_label(t))
}

/// A transform a decision requires on one data part (AQ-02(b), Option B):
/// apply `kind` to the content of part `part` that the classifier gave a
/// category in `categories`, or to all of the part when `categories` is
/// absent. `flows` names every flow that requires it. The engine computes
/// obligations; carrying them out is the gateway's contract, which the
/// engine cannot check.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Obligation {
    /// The index of the part in the request's `parts` (0 for a request
    /// without parts, which is one part).
    pub part: usize,
    pub kind: TransformKind,
    /// Sorted; absent: every category of the part.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub categories: Option<Vec<String>>,
    /// The flows that require it, sorted.
    pub flows: Vec<String>,
}

/// Obligations combined: one per part and kind, with the union of their
/// categories (an absent list, all of the part, absorbs any list) and of
/// their flows; sorted by part, then in application order.
pub fn merge_obligations(obligations: impl IntoIterator<Item = Obligation>) -> Vec<Obligation> {
    let mut by: BTreeMap<(usize, u8), Obligation> = BTreeMap::new();
    for o in obligations {
        match by.get_mut(&(o.part, application_rank(o.kind))) {
            None => {
                by.insert((o.part, application_rank(o.kind)), o);
            }
            Some(e) => {
                e.categories = match (e.categories.take(), o.categories) {
                    (Some(a), Some(b)) => Some(a.into_iter().chain(b).collect::<BTreeSet<_>>().into_iter().collect()),
                    _ => None,
                };
                e.flows = e.flows.drain(..).chain(o.flows).collect::<BTreeSet<_>>().into_iter().collect();
            }
        }
    }
    by.into_values()
        .map(|mut o| {
            o.categories = o.categories.map(|c| c.into_iter().collect::<BTreeSet<_>>().into_iter().collect());
            o.flows = o.flows.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
            o
        })
        .collect()
}

/// Whether obligation `held` asks at least what `o` does: the same part
/// and kind, every category of `o` (or all of the part), every flow of `o`.
pub fn obligation_holds(held: &Obligation, o: &Obligation) -> bool {
    held.part == o.part
        && held.kind == o.kind
        && match (&held.categories, &o.categories) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(h), Some(c)) => c.iter().all(|x| h.contains(x)),
        }
        && o.flows.iter().all(|f| held.flows.contains(f))
}

/// Whether every obligation of `before` is held by one of `after`.
pub fn obligations_held(after: &[Obligation], before: &[Obligation]) -> bool {
    before.iter().all(|o| after.iter().any(|h| obligation_holds(h, o)))
}

/// The obligations of the transform flows `flows` on `parts`: each flow
/// requires its transform on every part with a view (its provenance, or a
/// detection) the flow's match holds on, for the categories its
/// `transform.categories` names. `None` when a flow holds on no view of any
/// part: its transform has nowhere to apply, and the request is denied
/// rather than the obligation dropped (proposed invariant I-20).
fn obligations_for(flows: &[&Flow], parts: &[ClassifiedPart]) -> Option<Vec<Obligation>> {
    let mut out = Vec::new();
    for fl in flows {
        let Some(t) = fl.transform.as_ref() else { continue };
        let mut placed = false;
        for (i, p) in parts.iter().enumerate() {
            if holds_on_part(fl, p) {
                placed = true;
                out.push(Obligation { part: i, kind: t.kind.0, categories: t.categories.clone(), flows: vec![fl.id.clone()] });
            }
        }
        if !placed {
            return None;
        }
    }
    Some(merge_obligations(out))
}

/// Whether `fl`'s match holds on a view of part `p`: its provenance, or one
/// of its detections with the categories that detection adds.
fn holds_on_part(fl: &Flow, p: &ClassifiedPart) -> bool {
    view_matches(fl, &p.categories, &p.sources, &BTreeSet::new())
        || p.detections.iter().any(|(d, adds)| {
            let cats: BTreeSet<String> = p.categories.union(adds).cloned().collect();
            view_matches(fl, &cats, &p.sources, &BTreeSet::from([d.clone()]))
        })
}

/// Whether flow `fl` applies to the request `r` at `d`. A flow is matched on
/// the unions of the parts' sets ([`flow_matches`]); an
/// `allow-with-transform` flow must also hold on a view of some part, since
/// its transform applies part by part (FORMAL_POLICY_SPEC FP-6, the owner's
/// option (a) of 2026-12-21). Without this, a transform flow whose source
/// and detection come from different parts matched, could be placed on no
/// part and denied (I-20), and one more detection or part that met it on
/// its own lifted that deny, against I-3 and I-22. A flow of any other
/// outcome keeps matching the unions: a deny or a reroute so matched only
/// adds restrictions.
fn flow_applies(fl: &Flow, r: &Request, d: &Destination, op: Operation) -> bool {
    flow_matches(fl, r, d, op) && (fl.outcome != Outcome::AllowWithTransform || r.parts.iter().any(|p| holds_on_part(fl, p)))
}

/// The kinds of `obligations`, combined.
fn kinds_of(obligations: &[Obligation]) -> Vec<TransformKind> {
    combine_transforms(obligations.iter().map(|o| o.kind))
}

/// The position of a transform kind in the order transforms are applied:
/// `drop-field` first (whole fields go), then `redact` (on what remains).
/// The match is exhaustive, so a new kind cannot be accepted without a
/// place in the order; a kind that cannot be combined with another would
/// have to deny here (none can in this version).
fn application_rank(k: TransformKind) -> u8 {
    match k {
        TransformKind::DropField => 0,
        TransformKind::Redact => 1,
    }
}

/// Every required transform, combined: each kind once, in application
/// order (PR-policy-design-2). `redact` and `drop-field` always combine.
pub fn combine_transforms(kinds: impl IntoIterator<Item = TransformKind>) -> Vec<TransformKind> {
    let mut v: Vec<TransformKind> = kinds.into_iter().collect();
    v.sort_by_key(|k| application_rank(*k));
    v.dedup();
    v
}

/// The label of a combined transform: `none`, one kind, or the kinds in
/// application order joined by `+` (`drop-field+redact`).
pub fn transforms_label(t: &[TransformKind]) -> String {
    if t.is_empty() {
        return "none".to_string();
    }
    t.iter().map(|k| k.label()).collect::<Vec<_>>().join("+")
}

/// Parse a label written by [`transforms_label`]; `None` unless it is in
/// that canonical form (each kind once, in application order).
pub fn parse_transforms_label(s: &str) -> Option<Vec<TransformKind>> {
    if s == "none" {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    for part in s.split('+') {
        out.push(match part {
            "redact" => TransformKind::Redact,
            "drop-field" => TransformKind::DropField,
            _ => return None,
        });
    }
    (transforms_label(&combine_transforms(out.iter().copied())) == s).then_some(out)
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

/// The request as the flows see it at one class (see [`evaluate`]).
#[derive(Clone, Debug)]
struct Request {
    /// The class the flows are judged at: a class between `provenance`
    /// and the request's class.
    class: Class,
    /// The request's class before any detector raised it.
    provenance: Class,
    /// The lowest provenance class of a part (with the session taint's
    /// class as a floor): the request is decided from here up.
    lowest: Class,
    /// The unions over the parts (the views' sets, without
    /// [`UNBOUND_SOURCE`]); used for matching, waivers, limits and the
    /// credential invariant.
    categories: BTreeSet<String>,
    sources: BTreeSet<String>,
    detected: BTreeSet<String>,
    /// Each part, for coverage (W1-19e).
    parts: Vec<ClassifiedPart>,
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
    let mut req = Request {
        class: Class::Public,
        provenance: Class::Public,
        lowest: Class::Restricted,
        categories: BTreeSet::new(),
        sources: BTreeSet::new(),
        detected: BTreeSet::new(),
        parts: Vec::new(),
    };
    let empty = [Part::default()];
    let parts: &[Part] = if f.parts.is_empty() { &empty } else { &f.parts };
    let taint_cats: Vec<String> = f.session_taint.iter().flat_map(|t| t.categories.iter().cloned()).collect();
    for part in parts {
        let mut provenance: Option<Class> = None;
        // The categories the part's provenance gives it; none makes it
        // `uncategorised`, whatever a detector adds (W1-19e).
        let mut cats: BTreeSet<String> = BTreeSet::new();
        let mut sources: BTreeSet<String> = BTreeSet::new();
        if let Some(src) = &part.source {
            for b in p.file.source.iter().filter(|b| binding_matches(&b.matcher, src)) {
                provenance = Some(provenance.map_or(b.class, |c| c.max(b.class)));
                cats.extend(b.categories.iter().flatten().cloned());
                sources.insert(b.id.clone());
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
        req.provenance = req.provenance.max(class);
        req.lowest = req.lowest.min(class);
        if cats.is_empty() {
            cats.insert(UNCATEGORISED_CATEGORY.to_string());
        }
        // The session taint colours every part of the request.
        cats.extend(taint_cats.iter().cloned());
        req.sources.extend(sources.iter().cloned());
        if sources.is_empty() {
            sources.insert(UNBOUND_SOURCE.to_string());
        }
        let mut detections: Vec<(String, BTreeSet<String>)> = Vec::new();
        for d in part.detections.iter().filter(|d| d.count > 0) {
            req.detected.insert(d.detector.clone());
            let mut adds = BTreeSet::new();
            if CREDENTIAL_DETECTORS.contains(&d.detector.as_str()) {
                adds.insert(CREDENTIALS_CATEGORY.to_string());
            }
            for cfg in p.file.detector.iter().filter(|c| c.name == d.detector) {
                class = class.max(cfg.raises_to);
                adds.extend(cfg.adds.iter().flatten().cloned());
            }
            match detections.iter_mut().find(|(n, _)| *n == d.detector) {
                Some((_, a)) => a.extend(adds),
                None => detections.push((d.detector.clone(), adds)),
            }
        }
        detections.sort();
        req.categories.extend(cats.iter().cloned());
        for (_, adds) in &detections {
            req.categories.extend(adds.iter().cloned());
        }
        req.class = req.class.max(class);
        req.parts.push(ClassifiedPart { categories: cats, sources, detections });
    }
    if let Some(t) = &f.session_taint {
        req.class = req.class.max(t.class);
        req.provenance = req.provenance.max(t.class);
        req.lowest = req.lowest.max(t.class);
        req.categories.extend(t.categories.iter().cloned());
    }
    req
}

/// One data part as coverage sees it (W1-19e): what its provenance gives
/// it and, apart, what each detection adds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassifiedPart {
    /// The categories of its source bindings, or `uncategorised` when they
    /// give none, plus the session taint's categories. A detection never
    /// takes `uncategorised` away.
    pub categories: BTreeSet<String>,
    /// The ids of the source bindings that match it, or [`UNBOUND_SOURCE`]
    /// when none does.
    pub sources: BTreeSet<String>,
    /// Each detector that fired on it (sorted by name), with the
    /// categories it adds (`credentials` for a credential detector).
    pub detections: Vec<(String, BTreeSet<String>)>,
}

/// The request as the flows see it: its class, the class before any
/// detector raised it, the unions of its categories, source binding ids
/// and detector names, and its parts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classified {
    pub class: Class,
    /// The request's class from provenance alone: bindings, labels,
    /// `default_class`, asserted labels and the session taint, without
    /// detector raises.
    pub provenance_class: Class,
    /// The lowest class the request is decided at: the lowest provenance
    /// class of a part, with the session taint's class as a floor.
    pub lowest_class: Class,
    pub categories: BTreeSet<String>,
    pub sources: BTreeSet<String>,
    pub detected: BTreeSet<String>,
    pub parts: Vec<ClassifiedPart>,
}

/// The classification of section 4.2 that [`evaluate`] decides on; for
/// tests that compare the engine with the resolver's reference model.
#[doc(hidden)]
pub fn classified(policy: &DataPolicy, facts: &Facts) -> Classified {
    let r = classify(policy, facts);
    Classified {
        class: r.class,
        provenance_class: r.provenance,
        lowest_class: r.lowest,
        categories: r.categories,
        sources: r.sources,
        detected: r.detected,
        parts: r.parts,
    }
}

// ---------------------------------------------------------------------------
// Matching

fn dest_in(list: &Option<Vec<String>>, d: &Destination) -> bool {
    list.as_ref().is_none_or(|l| l.iter().any(|x| *x == d.id || (x == EXTERNAL_SET && d.is_external())))
}

fn any_of(list: &Option<Vec<String>>, set: &BTreeSet<String>) -> bool {
    list.as_ref().is_none_or(|l| l.iter().any(|x| set.contains(x)))
}

/// Whether a waiver grant's category list covers the request: the request
/// has categories and the list names every one of them, or the list is
/// left out and none of them is `uncategorised`. A waiver loosens, so it
/// may not loosen data it does not name; content that gets no category is
/// reached only by a grant that names `uncategorised` (W1-19d, the owner's
/// choice of 2026-12-13, following W1-19c for flows).
fn covered_by(list: &Option<Vec<String>>, set: &BTreeSet<String>) -> bool {
    !set.is_empty()
        && match list {
            Some(l) => set.iter().all(|x| l.contains(x)),
            None => !set.contains(UNCATEGORISED_CATEGORY),
        }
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

/// Whether a matching flow whose outcome is `outcome` covers the request's
/// category `c` (PR-policy-design-1): its match names `c` (or no
/// categories) and, for `allow-with-transform`, its transform applies to
/// `c` (or to every category). A category no permissive flow covers falls
/// to the default deny. `uncategorised` is the exception (W1-19c, the
/// owner's strict reading of 2026-12-09): only a flow whose
/// `match.categories` names it covers it; a flow without
/// `match.categories` still matches such content but does not cover it.
/// Its transform covers it when it names it or no categories.
pub fn flow_covers(fl: &Flow, outcome: Outcome, c: &str) -> bool {
    let named = |l: &Option<Vec<String>>| l.as_ref().is_none_or(|l| l.iter().any(|x| x == c));
    let matched = if c == UNCATEGORISED_CATEGORY {
        fl.matcher.categories.as_ref().is_some_and(|l| l.iter().any(|x| x == c))
    } else {
        named(&fl.matcher.categories)
    };
    matched && (outcome != Outcome::AllowWithTransform || fl.transform.as_ref().is_none_or(|t| named(&t.categories)))
}

/// Whether a matching flow covers the request's source binding id `s`: its
/// `match.source` names it or is absent (W1-19a; all-of, as categories).
pub fn flow_covers_source(fl: &Flow, s: &str) -> bool {
    fl.matcher.source.as_ref().is_none_or(|l| l.iter().any(|x| x == s))
}

/// Whether a matching flow covers the request's detection `d`: its
/// `match.detected` names it or is absent (W1-19a; all-of, as categories).
pub fn flow_covers_detected(fl: &Flow, d: &str) -> bool {
    fl.matcher.detected.as_ref().is_none_or(|l| l.iter().any(|x| x == d))
}

/// Whether every category, source and detection of one view is covered by
/// one of `flows` (each with its outcome at the request); [`parts_covered`]
/// applies it to each view of each part with the flows that match the view
/// (data-policy.md section 5.3, step 5). The resolver's search applies it to
/// one set of facts.
pub fn all_covered<C, S, D>(flows: &[(&Flow, Outcome)], categories: C, sources: S, detected: D) -> bool
where
    C: IntoIterator,
    C::Item: AsRef<str>,
    S: IntoIterator,
    S::Item: AsRef<str>,
    D: IntoIterator,
    D::Item: AsRef<str>,
{
    categories.into_iter().all(|c| flows.iter().any(|(fl, o)| flow_covers(fl, *o, c.as_ref())))
        && sources.into_iter().all(|s| flows.iter().any(|(fl, _)| flow_covers_source(fl, s.as_ref())))
        && detected.into_iter().all(|d| flows.iter().any(|(fl, _)| flow_covers_detected(fl, d.as_ref())))
}

/// Whether a flow's match holds for one view of a part on its sets (the
/// class, destination and operation are the request's, checked apart).
fn view_matches(fl: &Flow, categories: &BTreeSet<String>, sources: &BTreeSet<String>, detected: &BTreeSet<String>) -> bool {
    let m = &fl.matcher;
    any_of(&m.categories, categories) && any_of(&m.source, sources) && any_of(&m.detected, detected)
}

/// Whether every part of a request is covered by `flows`, the matching
/// flows that do not deny, each with its outcome at the request
/// (data-policy.md section 5.3, step 5; W1-19e, the owner's choice of
/// 2026-12-13).
///
/// Each part is covered on its own, in views. Its provenance view holds its
/// categories (`uncategorised` when its bindings give none) and its source
/// binding ids ([`UNBOUND_SOURCE`] when no binding matches it); each
/// detection adds a view of its own: the provenance view's sets, the
/// categories the detection adds and the detector's name. Every category,
/// source and detection of a view must be covered by a flow whose match
/// holds for that view ([`flow_covers`], [`flow_covers_source`],
/// [`flow_covers_detected`]), or the view is matched by a `reroute` flow,
/// which takes all of it to its target (where it is decided again). So a
/// flow that matches only through another
/// part, or only through a detection, covers nothing of the part's own
/// provenance, and a detection only adds what has to be covered: a
/// detector hit can never make a request pass that would be denied
/// without it.
pub fn parts_covered(flows: &[(&Flow, Outcome)], parts: &[ClassifiedPart]) -> bool {
    let view = |cats: &BTreeSet<String>, srcs: &BTreeSet<String>, dets: &BTreeSet<String>| {
        let eligible: Vec<(&Flow, Outcome)> = flows.iter().filter(|(fl, _)| view_matches(fl, cats, srcs, dets)).copied().collect();
        eligible.iter().any(|(_, o)| *o == Outcome::Reroute) || all_covered(&eligible, cats, srcs, dets)
    };
    parts.iter().all(|p| {
        view(&p.categories, &p.sources, &BTreeSet::new())
            && p.detections.iter().all(|(d, adds)| {
                let cats: BTreeSet<String> = p.categories.union(adds).cloned().collect();
                view(&cats, &p.sources, &BTreeSet::from([d.clone()]))
            })
    })
}

fn permissive(o: Outcome) -> bool {
    o.restrictiveness() <= Outcome::AllowWithTransform.restrictiveness()
}

/// Whether every view of every part is addressed by the matching flows
/// `matched`, whatever their outcome (FP-2): each category, source and
/// detection of a view is covered (as in [`flow_covers`], without the
/// transform's own categories) by a flow whose match holds on the view.
/// A flow waiver applies only to such a request.
fn addressed(matched: &[Matched], parts: &[ClassifiedPart]) -> bool {
    let all: Vec<(&Flow, Outcome)> = matched.iter().map(|m| (m.flow, Outcome::Allow)).collect();
    parts_covered(&all, parts)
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
        && covered_by(&g.categories, &r.categories)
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
    /// Every required transform, combined ([`combine_transforms`]).
    transforms: Vec<TransformKind>,
    /// What each transform applies to, part by part ([`Obligation`]).
    obligations: Vec<Obligation>,
    /// The class after the transforms, when they lower it (honoured
    /// `declassifies_to` only).
    declassifies_to: Option<Class>,
    reroute_to: Option<String>,
    rules: Vec<String>,
    waivers: Vec<String>,
    /// What may stand in for a replaceable deny in `transform` mode (see `stage`).
    alternative: Option<Box<Stage>>,
    /// The protections the original destination requires (I-24): the
    /// obligations of its matching transform flows and the class they leave
    /// the request at, or `Err(())` when one of them holds on no part. A
    /// reroute carries them to its target beside the target's own
    /// ([`Ctx::take_target`]); no deny or waiver removes them, since they
    /// are read only when the request is rerouted.
    origin: Result<(Vec<Obligation>, Option<Class>), ()>,
}

impl Stage {
    fn new(outcome: Outcome, rules: Vec<String>) -> Stage {
        Stage {
            outcome,
            replaceable: false,
            transforms: Vec::new(),
            obligations: Vec::new(),
            declassifies_to: None,
            reroute_to: None,
            rules,
            waivers: Vec::new(),
            alternative: None,
            origin: Ok((Vec::new(), None)),
        }
    }

    /// Nothing of a former outcome survives a deny.
    fn clear_effects(&mut self) {
        self.replaceable = false;
        self.transforms.clear();
        self.obligations.clear();
        self.declassifies_to = None;
        self.reroute_to = None;
        self.alternative = None;
    }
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

/// Whether the flows with outcome `reroute` among `flows` name more than one
/// target (FP-4). A flow's outcome is the one it has at the request, so a
/// reroute flow whose `require` is not met is a deny here, not a target.
fn reroute_conflict<'f>(flows: impl IntoIterator<Item = (&'f Flow, Outcome)>) -> bool {
    let targets: BTreeSet<Option<&String>> =
        flows.into_iter().filter(|(_, o)| *o == Outcome::Reroute).map(|(fl, _)| fl.reroute_to.as_ref()).collect();
    targets.len() > 1
}

/// `first`, then the other ids of `matched` in file order.
fn rules_with(first: &str, matched: &[Matched]) -> Vec<String> {
    let mut out = vec![first.to_string()];
    out.extend(matched.iter().map(|m| m.flow.id.clone()).filter(|id| id != first));
    out
}

struct Ctx<'a> {
    p: &'a DataPolicy,
    f: &'a Facts,
    r: Request,
    exercised: BTreeSet<String>,
}

impl Ctx<'_> {
    /// The date `d`'s declaration is read on: an org destination waiver
    /// keeps a lapsed declaration in force, but only for a waivable class
    /// and a request its grant matches (class, operation, categories), as
    /// every other waiver (PR-policy-design-4).
    fn declaration_date(&self, d: &Destination) -> Date {
        let waived = waivable(self.p, self.r.class)
            && self.p.file.waiver.iter().any(|w| {
                w.loosens == super::format::Loosens::Destination
                    && waiver_applies(w, self.f)
                    && w.grant.destination.as_ref().is_some_and(|l| l.contains(&d.id))
                    && grant_matches(w, &self.r, d, self.f.operation)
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

    /// The class after every flow of a combined decision: the highest of
    /// what each leaves (a flow without an honoured `declassifies_to`
    /// leaves the request's class), when that is below the request's class.
    fn combined_class<'f>(&self, flows: impl Iterator<Item = &'f Flow>) -> Option<Class> {
        let c = flows.map(|fl| self.declassified(fl).unwrap_or(self.r.class)).max()?;
        (c < self.r.class).then_some(c)
    }

    /// Whether every part of the request is covered by `flows` (each with
    /// its outcome), view by view ([`parts_covered`]).
    fn covered(&self, flows: &[(&Flow, Outcome)]) -> bool {
        parts_covered(flows, &self.r.parts)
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
    /// 9.1).
    ///
    /// The most restrictive matching flow decides. When that is not a deny
    /// (`allow`, `warn`, `allow-with-transform`, `reroute`), every part of
    /// the request must be covered by the matching flows ([`parts_covered`]);
    /// an uncovered one falls to the default deny (PR-policy-design-1,
    /// W1-19a, W1-19e). An `allow-with-transform` decision carries the
    /// transforms of every matching transform flow, combined
    /// (PR-policy-design-2).
    ///
    /// A deny is replaceable in `transform` mode (W1-06b) only when no
    /// matching flow produced it itself (its `deny` outcome or its own unmet
    /// `require`) without setting `transformable = true`: the default deny,
    /// a class above the destination's ceiling (the class's `require` is not
    /// met), or `transformable` flows. A redaction of one kind of data says
    /// nothing about another, so it may not lift an unrelated explicit deny;
    /// a combined transform stands in only when the transform flows that
    /// offer it cover every category of the request.
    fn stage(&mut self, d: &Destination) -> Stage {
        let op = self.f.operation;
        let class_ok = self.class_require_met(self.r.class, d);
        let mut matched: Vec<Matched> = Vec::new();
        for fl in &self.p.file.flow {
            if flow_applies(fl, &self.r, d, op) {
                let own_require = self.flow_require_met(fl, d);
                let outcome = if own_require && class_ok { fl.outcome } else { Outcome::Deny };
                matched.push(Matched { flow: fl, outcome, own_require });
                self.exercised.insert(fl.id.clone());
            }
        }
        let best = matched.iter().map(|m| m.outcome.restrictiveness()).max();
        let mut st = match best {
            None => {
                self.exercised.insert(DEFAULT_DENY.to_string());
                let mut st = Stage::new(Outcome::Deny, vec![DEFAULT_DENY.to_string()]);
                // No flow matched, so none can stand in for it either.
                st.replaceable = true;
                st
            }
            Some(b) => {
                let i = matched.iter().position(|m| m.outcome.restrictiveness() == b).unwrap_or(0);
                let m = matched[i];
                let rules = rules_with(&m.flow.id, &matched);
                if m.outcome != Outcome::Deny && !self.covered(&matched.iter().map(|m| (m.flow, m.outcome)).collect::<Vec<_>>()) {
                    // No matching flow denies, but some part is not covered
                    // by them: a reroute needs coverage as a permissive
                    // outcome does (W1-19e), so that a flow matching only
                    // through a detection or another part cannot turn this
                    // default deny into a reroute.
                    self.exercised.insert(DEFAULT_DENY.to_string());
                    let mut rules = rules;
                    rules.insert(0, DEFAULT_DENY.to_string());
                    Stage::new(Outcome::Deny, rules)
                } else if m.outcome == Outcome::Reroute && reroute_conflict(matched.iter().map(|x| (x.flow, x.outcome))) {
                    // Two matching reroutes to different targets cannot both
                    // be honoured, and file order must not choose (FP-4):
                    // deny, as two classes' reroutes do (`merge_equal`).
                    self.exercised.insert(REROUTE_FAILED.to_string());
                    let mut rules = rules;
                    rules.insert(0, REROUTE_FAILED.to_string());
                    Stage::new(Outcome::Deny, rules)
                } else if !permissive(m.outcome) {
                    let mut st = Stage::new(m.outcome, rules);
                    st.replaceable = m.outcome == Outcome::Deny && !matched.iter().any(Matched::final_deny);
                    if m.outcome == Outcome::Reroute {
                        st.reroute_to = m.flow.reroute_to.clone();
                    }
                    st
                } else if m.outcome == Outcome::AllowWithTransform {
                    let awt: Vec<&Flow> = matched.iter().filter(|x| x.outcome == Outcome::AllowWithTransform).map(|x| x.flow).collect();
                    match obligations_for(&awt, &self.r.parts) {
                        Some(obligations) => {
                            let mut st = Stage::new(m.outcome, rules);
                            st.transforms = kinds_of(&obligations);
                            st.obligations = obligations;
                            st.declassifies_to = self.combined_class(matched.iter().map(|x| x.flow));
                            st
                        }
                        None => {
                            // A required transform with no part to apply to
                            // cannot be carried out as written: deny rather
                            // than drop it (proposed invariant I-20).
                            self.exercised.insert(TRANSFORM_FAILED.to_string());
                            let mut rules = rules;
                            rules.insert(0, TRANSFORM_FAILED.to_string());
                            Stage::new(Outcome::Deny, rules)
                        }
                    }
                } else {
                    Stage::new(m.outcome, rules)
                }
            }
        };
        if st.outcome == Outcome::Deny && st.replaceable {
            let alts: Vec<(&Flow, Outcome)> = matched.iter().filter_map(|m| self.alternative_outcome(m, d).map(|o| (m.flow, o))).collect();
            // A reroute stands in before a transform, when the alternatives
            // cover every part (W1-19e). Reroute alternatives to different
            // targets conflict, and then nothing stands in (FP-4).
            let reroute = alts.iter().find(|(_, o)| *o == Outcome::Reroute).filter(|_| self.covered(&alts));
            st.alternative = if reroute.is_some() && reroute_conflict(alts.iter().copied()) {
                None
            } else if let Some((fl, _)) = reroute {
                let mut a = Stage::new(Outcome::Reroute, rules_with(&fl.id, &matched));
                a.reroute_to = fl.reroute_to.clone();
                Some(Box::new(a))
            } else {
                let awt: Vec<(&Flow, Outcome)> = alts.iter().filter(|(_, o)| *o == Outcome::AllowWithTransform).copied().collect();
                let flows: Vec<&Flow> = awt.iter().map(|(fl, _)| *fl).collect();
                // An alternative whose transform has nowhere to apply
                // stands in for nothing (I-20).
                let obligations = if !awt.is_empty() && self.covered(&awt) { obligations_for(&flows, &self.r.parts) } else { None };
                obligations.map(|obligations| {
                    let mut a = Stage::new(Outcome::AllowWithTransform, rules_with(&awt[0].0.id, &matched));
                    a.transforms = kinds_of(&obligations);
                    a.obligations = obligations;
                    a.declassifies_to = self.combined_class(awt.iter().map(|(fl, _)| *fl));
                    Box::new(a)
                })
            };
        }

        // The protections of this destination, for a reroute (I-24): every
        // matching transform flow whose requirements hold here.
        let protecting: Vec<&Flow> =
            matched.iter().filter(|m| m.flow.outcome == Outcome::AllowWithTransform && m.own_require).map(|m| m.flow).collect();
        let origin = match obligations_for(&protecting, &self.r.parts) {
            Some(o) => Ok((o, self.combined_class(protecting.iter().copied()))),
            None => Err(()),
        };
        st.origin = origin.clone();
        if let Some(a) = st.alternative.as_mut() {
            a.origin = origin;
        }

        // Flow waivers: the least restrictive grant that applies, and only
        // to a request every view of which some matching flow addresses
        // (FP-2): a waiver loosens what the policy's rules decide, never
        // data no rule names (a source, detection or category no matching
        // rule covers, of any outcome).
        if waivable(self.p, self.r.class) && addressed(&matched, &self.r.parts) {
            let mut grant: Option<(Outcome, &str)> = None;
            for w in self.p.file.waiver.iter().filter(|w| w.loosens == super::format::Loosens::Flow) {
                let Some(g) = w.grant.outcome else { continue };
                // A grant carries no transform, so it can never stand for
                // `allow-with-transform`; validation refuses such a grant,
                // and the engine skips one that reaches it anyway (AQ-01).
                if g == Outcome::AllowWithTransform {
                    continue;
                }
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
                st.transforms.clear();
                st.obligations.clear();
                st.declassifies_to = None;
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
            // A limit that caps a counter the request does not carry counts
            // as exceeded: an unknown count must not pass a limit (AQ-03).
            let over = |count: Option<u64>, max: Option<u64>| match (count, max) {
                (_, None) => false,
                (None, Some(_)) => true,
                (Some(n), Some(m)) => n > m,
            };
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
            // A deny, kill or reroute limit that fires is never replaced in
            // `transform` mode, even when a flow already denies
            // (PR-policy-engine-3).
            if o != Outcome::Warn {
                st.replaceable = false;
                st.alternative = None;
            }
            if o.restrictiveness() > st.outcome.restrictiveness() {
                st.clear_effects();
                st.outcome = o;
                st.reroute_to = if o == Outcome::Reroute { l.reroute_to.clone() } else { None };
                st.rules.insert(0, l.id.clone());
            } else if o == Outcome::Reroute && st.outcome == Outcome::Reroute && st.reroute_to != l.reroute_to {
                // A reroute limit and a reroute flow to different targets
                // conflict as two flows do (FP-4).
                self.exercised.insert(REROUTE_FAILED.to_string());
                st.clear_effects();
                st.outcome = Outcome::Deny;
                st.rules.insert(0, l.id.clone());
                st.rules.insert(0, REROUTE_FAILED.to_string());
            } else {
                st.rules.push(l.id.clone());
            }
        }
        st
    }

    fn killed(&self, id: &str) -> bool {
        self.f.kill_switch.iter().any(|k| k == id || k == "*")
    }

    /// The decision at a reroute target, one hop: `None` when the target is
    /// not declared, killed, unreachable, requires a TEE, or would itself
    /// deny or reroute.
    fn reroute_target(&mut self, target: &str) -> Option<Stage> {
        let p = self.p;
        let t = p.destination(target)?;
        if self.killed(target) || self.f.unreachable.iter().any(|u| u == target) || t.tee == Tee::Required {
            return None;
        }
        let st = self.stage(t);
        (!matches!(st.outcome, Outcome::Deny | Outcome::Reroute)).then_some(st)
    }

    /// Make `st` a reroute to `target` that takes the target's full decision
    /// (PR-policy-design-3): its transforms, its declassification, its
    /// rules and waivers. False when the target does not accept the request.
    ///
    /// The original destination's protections go with it (I-24): the
    /// obligations of its transform flows join the target's, and the
    /// request is declassified only when both sides' transforms declassify
    /// it (the higher class left stands). A protection that holds on no
    /// part cannot be carried out, so the reroute fails.
    fn take_target(&mut self, st: &mut Stage, target: &str) -> bool {
        let Ok((carried, carried_class)) = st.origin.clone() else { return false };
        let Some(t) = self.reroute_target(target) else { return false };
        if carried.is_empty() {
            st.declassifies_to = t.declassifies_to;
        } else {
            let target_class = if t.transforms.is_empty() { None } else { t.declassifies_to };
            st.declassifies_to = match (carried_class, target_class, t.transforms.is_empty()) {
                (Some(a), _, true) => Some(a),
                (Some(a), Some(b), false) => Some(a.max(b)),
                _ => None,
            };
        }
        st.obligations = merge_obligations(t.obligations.into_iter().chain(carried));
        st.transforms = kinds_of(&st.obligations);
        for r in t.rules {
            if !st.rules.contains(&r) {
                st.rules.push(r);
            }
        }
        st.waivers.extend(t.waivers);
        true
    }

    /// Whether the transforms `st` calls for fail: an `allow-with-transform`
    /// decision, or a reroute whose target transforms.
    fn transform_fails(&self, st: &Stage) -> bool {
        self.f.transform_fails
            && (st.outcome == Outcome::AllowWithTransform || (st.outcome == Outcome::Reroute && !st.transforms.is_empty()))
    }

    /// Reroute checks and transform failure, for a stage's outcome.
    fn settle(&mut self, mut st: Stage) -> Stage {
        if st.outcome == Outcome::Reroute {
            let ok = match st.reroute_to.clone() {
                Some(t) => self.take_target(&mut st, &t),
                None => false,
            };
            if !ok {
                self.exercised.insert(REROUTE_FAILED.to_string());
                st.clear_effects();
                st.outcome = Outcome::Deny;
                st.rules.insert(0, REROUTE_FAILED.to_string());
            }
        }
        if self.transform_fails(&st) {
            self.exercised.insert(TRANSFORM_FAILED.to_string());
            st.clear_effects();
            st.outcome = Outcome::Deny;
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
    st.clear_effects();
    // A flow waiver did not decide a built-in deny: do not report it.
    st.waivers.clear();
    level
}

/// Decide one request. `policy` is an org or effective data policy; one
/// without `default_class` classifies unbound data as `restricted`
/// (callers should refuse such a policy, as `policy test` does).
///
/// A detector can raise the request's class (section 4.3), and so can one
/// more part, and flows need not be monotone in the class: a policy may
/// allow `confidential` data where it has no rule for `internal` data. So
/// that neither a detector hit (W1-19e) nor an added part (FORMAL_POLICY_SPEC
/// FP-5) loosens a decision or drops an obligation the other parts carried,
/// the request is decided at every class from the lowest provenance class
/// of a part (without detector raises, with the session taint's class as a
/// floor) up to its class, and the most restrictive outcome stands; among
/// equals, the decision at the higher class with the obligations of both
/// ([`merge_equal`]). `would_be` is the most restrictive over those classes
/// as well. When every part has the request's class, that is the one
/// decision at the request's class. `class` is always the request's class.
pub fn evaluate(policy: &DataPolicy, facts: &Facts) -> Decision {
    let r = classify(policy, facts);
    let (low, high) = (r.lowest, r.class);
    let mut out: Option<Decision> = None;
    let mut would_be = Outcome::Allow;
    let mut exercised = BTreeSet::new();
    for k in Class::ALL.into_iter().filter(|k| low <= *k && *k <= high) {
        let mut rk = r.clone();
        rk.class = k;
        let d = evaluate_at(policy, facts, rk);
        if d.would_be.restrictiveness() > would_be.restrictiveness() {
            would_be = d.would_be;
        }
        exercised.extend(d.exercised.iter().cloned());
        out = Some(match out.take() {
            None => d,
            Some(o) if d.outcome.restrictiveness() > o.outcome.restrictiveness() => d,
            Some(o) if d.outcome.restrictiveness() < o.outcome.restrictiveness() => o,
            // Equals: the decision at the higher class, keeping what the
            // lower one required (AQ-02).
            Some(o) => merge_equal(o, d),
        });
    }
    // `low <= high` always holds, so at least one class was decided.
    let mut d = out.unwrap_or_else(|| evaluate_at(policy, facts, r));
    d.would_be = would_be;
    d.exercised = exercised;
    // The class the decision was made at, unless a transform declassified it.
    if d.effective_class == d.class {
        d.effective_class = high;
    }
    d.class = high;
    d
}

/// Combine two decisions of equal restrictiveness made at two classes, `hi`
/// at the higher one. Before AQ-02 the higher decision replaced the lower
/// one whole, so a detector that raised the class could drop a transform the
/// lower class required. Now the transforms of both apply, for an
/// allow-with-transform and for two reroutes to the same target (whose
/// transforms are the target's decisions at the two classes; before
/// FORMAL_POLICY_SPEC finding FP-1 the reroute kept the higher one's only);
/// two reroutes to different targets cannot both be honoured and deny
/// (`aegisq.reroute-failed`).
fn merge_equal(lo: Decision, mut hi: Decision) -> Decision {
    match hi.outcome {
        Outcome::Reroute if lo.reroute_to != hi.reroute_to => {
            hi.outcome = Outcome::Deny;
            hi.reroute_to = None;
            hi.transforms.clear();
            hi.obligations.clear();
            hi.rules.retain(|x| x != REROUTE_FAILED);
            hi.rules.insert(0, REROUTE_FAILED.to_string());
        }
        Outcome::AllowWithTransform | Outcome::Reroute => {
            hi.transforms = combine_transforms(lo.transforms.iter().chain(hi.transforms.iter()).copied());
            hi.obligations = merge_obligations(lo.obligations.into_iter().chain(hi.obligations.drain(..)));
            if lo.effective_class > hi.effective_class {
                hi.effective_class = lo.effective_class;
            }
        }
        _ => {}
    }
    for r in lo.rules {
        if !hi.rules.contains(&r) {
            hi.rules.push(r);
        }
    }
    // `waivers` stays the higher decision's: the waivers that decided it.
    // Every waiver either decision used is in `exercised` all the same.
    hi
}

/// Decide one request with its flows judged at `r.class`.
fn evaluate_at(policy: &DataPolicy, facts: &Facts, r: Request) -> Decision {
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
        None => Stage::new(Outcome::Deny, Vec::new()),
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
        let mut rerouted = false;
        if st.outcome != Outcome::Deny && fallback != "deny" {
            // The fallback takes the target's full decision, as a reroute
            // does (PR-policy-design-3).
            let mut fb = Stage::new(Outcome::Reroute, st.rules.clone());
            fb.waivers = st.waivers.clone();
            fb.origin = st.origin.clone();
            if cx.take_target(&mut fb, &fallback) {
                if cx.transform_fails(&fb) {
                    cx.exercised.insert(TRANSFORM_FAILED.to_string());
                    st.rules.insert(0, TRANSFORM_FAILED.to_string());
                } else {
                    cx.exercised.insert(KILL_SWITCH.to_string());
                    fb.rules.retain(|x| x != KILL_SWITCH);
                    fb.rules.insert(0, KILL_SWITCH.to_string());
                    fb.reroute_to = Some(fallback);
                    st = fb;
                    rerouted = true;
                }
            } else {
                cx.exercised.insert(REROUTE_FAILED.to_string());
                st.rules.insert(0, REROUTE_FAILED.to_string());
            }
        }
        if !rerouted {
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
            st.transforms.clear();
            st.obligations.clear();
            st.reroute_to = None;
            st.declassifies_to = None;
            st
        }
        Mode::Observe => {
            st.outcome = Outcome::Allow;
            st.transforms.clear();
            st.obligations.clear();
            st.reroute_to = None;
            st.declassifies_to = None;
            st
        }
    };

    let class = cx.r.class;
    let carries = matches!(enforced.outcome, Outcome::AllowWithTransform | Outcome::Reroute);
    // `declassifies_to` is set only from an honoured declassification.
    let effective_class = match enforced.declassifies_to {
        Some(to) if carries && to < class => to,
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
        transforms: if carries { enforced.transforms } else { Vec::new() },
        obligations: if carries { enforced.obligations } else { Vec::new() },
        reroute_to: if enforced.outcome == Outcome::Reroute { enforced.reroute_to } else { None },
        rules: enforced.rules,
        waivers,
        exercised: cx.exercised,
    }
}
