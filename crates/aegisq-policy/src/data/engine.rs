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
//! every part of the request is covered (`Holds::covered`), view by view:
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

use super::flowset::{FlowSet, Index};
use super::format::{
    Class, DataPolicy, Destination, Flow, Limit, Mode, OnExceed, Operation, Outcome, Require, SourceBinding, Tee, TransformKind, Waiver,
    CREDENTIALS_CATEGORY, CREDENTIAL_DETECTORS, EXTERNAL_SET, UNCATEGORISED_CATEGORY,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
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
/// Built-in: a flow lowers the class (`declassifies_to`), and its transform
/// does not act on everything that has to be lowered (P0Ab-1).
pub const CLASS_NOT_LOWERED: &str = "aegisq.class-not-lowered";
/// Built-in note: a part has a label that the policy does not map, and is
/// `restricted` for it (P0Ab-11). It never decides by itself.
pub const UNMAPPED_LABEL: &str = "aegisq.unmapped-label";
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

/// What was counted for a velocity limit over its window (section 9.1).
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
    /// The count that every limit without one of its own in `limit_counters`
    /// reads.
    pub counters: Counters,
    /// The count of each limit, by its id: two limits rarely cover the same
    /// requests over the same window (U10b-8). When given, a limit that is
    /// not in it counts as exceeded, and `counters` is not read.
    pub limit_counters: Option<BTreeMap<String, Counters>>,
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
    /// For [`CLASS_NOT_LOWERED`]: what no transform acted on, part by part.
    /// Empty when the policy lets no transform lower the class at all.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_lowered: Vec<NotLowered>,
    /// The parts with a label that the policy does not map (P0Ab-11), by
    /// index. The label is input and is not repeated.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unmapped_labels: Vec<usize>,
    /// What `would_be` would have carried, when `observe` or `warn` dropped a
    /// transform or a reroute.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub would_be_effects: Option<Effects>,
    /// What this decision exercised, including at a reroute target, as
    /// `(kind, id)` with the kinds of `Kind` (for coverage). A flow, a limit
    /// and a waiver may share an id, so the id alone does not name one.
    #[serde(skip)]
    pub exercised: Exercised,
}

/// The categories of one part that no transform acted on, where a flow
/// lowers the class (P0Ab-1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct NotLowered {
    pub part: usize,
    /// Sorted.
    pub categories: Vec<String>,
}

/// What a decision that `observe` or `warn` did not enforce would have
/// carried.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Effects {
    /// The reroute targets, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reroute_to: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obligations: Vec<Obligation>,
}

/// What an entry of [`Decision::exercised`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Flow,
    Limit,
    Waiver,
    BuiltIn,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Flow => "flow",
            Kind::Limit => "limit",
            Kind::Waiver => "waiver",
            Kind::BuiltIn => "built-in",
        }
    }
}

/// The rules, limits, waivers and built-ins one decision used.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Exercised {
    used: BTreeSet<(Kind, String)>,
    /// The flows that say what was decided (`would_be`), every one of
    /// several that say the same (V9-4).
    decided: BTreeSet<String>,
}

impl Exercised {
    fn add(&mut self, kind: Kind, id: &str) {
        self.used.insert((kind, id.to_string()));
    }

    /// Everything `other` used was used too.
    pub fn extend(&mut self, other: &Exercised) {
        for x in &other.used {
            if !self.used.contains(x) {
                self.used.insert(x.clone());
            }
        }
        add_names(&mut self.decided, &other.decided);
    }

    /// Whether flow `id` asked for what was decided, in some decision.
    pub fn decided(&self, id: &str) -> bool {
        self.decided.contains(id)
    }

    pub fn contains(&self, kind: Kind, id: &str) -> bool {
        self.used.contains(&(kind, id.to_string()))
    }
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

/// The flows whose transforms a decision requires, by the part they are
/// required on and the layer (`Engine::layers`) they are a flow of.
///
/// This is also the merging rule for flows that require the same kind on one
/// part (P0Ab-7): sets of flows are united, and [`Duties::obligations`] reads
/// the categories from the united set. So the categories are the union of the
/// flows' lists, and a flow without a list, which means all of the part,
/// absorbs any list. A transform kind that restores values (`pseudonymize`,
/// `tokenize`) will need the second half of the rule: `rehydrate_to` is the
/// intersection of the flows' lists, a flow without the list means
/// `["principal"]`, an empty result means that nothing is restored, and the
/// two kinds for one category of one part deny.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Duties(BTreeMap<(usize, usize), FlowSet>);

impl Duties {
    fn add(&mut self, other: &Duties) {
        for (at, flows) in &other.0 {
            self.0.entry(*at).and_modify(|f| f.add(flows)).or_insert_with(|| flows.clone());
        }
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The kinds of transform, combined.
    fn kinds(&self, layers: &[Layer]) -> Vec<TransformKind> {
        let drops = self.0.iter().any(|((_, l), flows)| flows.meets(&layers[*l].index.drops));
        let redacts = self.0.iter().any(|((_, l), flows)| flows.meets(&layers[*l].index.redacts));
        combine_transforms(drops.then_some(TransformKind::DropField).into_iter().chain(redacts.then_some(TransformKind::Redact)))
    }

    /// One obligation per part and kind, sorted by part, then in application
    /// order.
    fn obligations(&self, layers: &[Layer]) -> Vec<Obligation> {
        /// The kind, its categories (`None` is all) and the flows' ids.
        type Sets<'s> = (TransformKind, Option<BTreeSet<&'s str>>, BTreeSet<&'s str>);
        let mut by: BTreeMap<(usize, u8), Sets> = BTreeMap::new();
        for ((part, l), flows) in &self.0 {
            let index = &layers[*l].index;
            for (kind, of_kind) in [(TransformKind::DropField, &index.drops), (TransformKind::Redact, &index.redacts)] {
                let here = flows.clone().and(of_kind);
                if here.is_empty() {
                    continue;
                }
                let (_, categories, ids) =
                    by.entry((*part, application_rank(kind))).or_insert_with(|| (kind, Some(BTreeSet::new()), BTreeSet::new()));
                ids.extend(here.iter().map(|i| index.flows[i].id.as_str()));
                if here.meets(index.transformed.absent()) {
                    *categories = None;
                }
                if let Some(c) = categories {
                    c.extend(index.transformed.named_by(&here));
                }
            }
        }
        let list = |s: BTreeSet<&str>| s.into_iter().map(str::to_string).collect();
        by.into_iter()
            .map(|((part, _), (kind, categories, flows))| Obligation { part, kind, categories: categories.map(list), flows: list(flows) })
            .collect()
    }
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

/// The session taint as a detection of a part (see [`ClassifiedPart`]). It
/// is not a detector's name, so no flow can name it: a flow that names
/// detections matches nothing through it.
pub const SESSION_TAINT: &str = "(session taint)";

/// The request as one policy classifies it.
#[derive(Clone, Debug)]
struct Request {
    /// The request's class: the highest of its parts and the session taint.
    class: Class,
    /// The request's class before any detector raised it.
    provenance: Class,
    /// The lowest class that bindings, labels and `default_class` alone give
    /// a part: the request is decided from here up. An asserted label and
    /// the session taint raise the class but not this one, so neither takes
    /// away a class at which the policy would have denied.
    lowest: Class,
    /// The unions over the parts (the views' sets, without
    /// [`UNBOUND_SOURCE`]); used for matching, waivers, limits and the
    /// credential invariant.
    categories: BTreeSet<String>,
    sources: BTreeSet<String>,
    detected: BTreeSet<String>,
    /// Each part, for coverage (W1-19e).
    parts: Vec<ClassifiedPart>,
    /// The parts with a label that the policy does not map (P0Ab-11).
    unmapped: Vec<usize>,
}

impl Request {
    /// The classes it is decided at.
    fn classes(&self) -> impl Iterator<Item = Class> + '_ {
        Class::ALL.into_iter().filter(|k| self.lowest <= *k && *k <= self.class)
    }
}

/// Whether binding `b` of `p` matches a part's source: every key the
/// binding gives is present in the source with a value one of its globs
/// matches. A binding that gives no key matches nothing.
fn binding_matches(p: &DataPolicy, b: &SourceBinding, s: &SourceFacts) -> bool {
    let mut any = false;
    for ((_, globs), value) in b.matcher.keys().iter().zip(s.values()) {
        if let Some(globs) = globs {
            any = true;
            match value {
                Some(v) if p.globs.matches(globs, v) => {}
                _ => return false,
            }
        }
    }
    any
}

/// The categories that the bindings and detectors of a policy add, by number,
/// in the order of the names. A policy has few of them (`MAX_CATEGORIES`) and
/// thousands of bindings that can each add all of them, so the union for a
/// part is made of numbers, and only the result of names (V9-1).
struct Categories<'a> {
    names: Vec<&'a str>,
    /// For each binding and each detector of the file, what it adds.
    bindings: Vec<FlowSet>,
    detectors: Vec<FlowSet>,
}

impl<'a> Categories<'a> {
    fn new(p: &'a DataPolicy) -> Categories<'a> {
        let bindings = || p.file.source.iter().map(|b| b.categories.as_ref());
        let detectors = || p.file.detector.iter().map(|d| d.adds.as_ref());
        let names: BTreeSet<&str> =
            bindings().chain(detectors()).flatten().flatten().map(String::as_str).chain([CREDENTIALS_CATEGORY]).collect();
        let names: Vec<&str> = names.into_iter().collect();
        let set = |l: Option<&Vec<String>>| {
            let mut s = FlowSet::none(names.len());
            l.into_iter().flatten().filter_map(|c| names.binary_search(&c.as_str()).ok()).for_each(|i| s.insert(i));
            s
        };
        let (bindings, detectors) = (bindings().map(set).collect(), detectors().map(set).collect());
        Categories { names, bindings, detectors }
    }

    fn none(&self) -> FlowSet {
        FlowSet::none(self.names.len())
    }

    fn named(&self, s: &FlowSet) -> BTreeSet<String> {
        s.iter().map(|i| self.names[i].to_string()).collect()
    }
}

/// What a name costs in every set it is copied to, in steps
/// ([`Engine::evaluate_within`]), with looking for it and comparing it later.
const COPY: u64 = 40;

/// Adds the names of `from` that are not there yet, without a copy of others.
fn add_names(to: &mut BTreeSet<String>, from: &BTreeSet<String>) {
    for c in from {
        if !to.contains(c) {
            to.insert(c.clone());
        }
    }
}

/// `take` is told what the copies for a part cost before they are made; the
/// rest is in [`Layer::steps_to_classify`].
fn classify(
    p: &DataPolicy,
    known: &Categories,
    f: &Facts,
    take: &mut dyn FnMut(u64) -> Result<(), TooMuchWork>,
) -> Result<Request, TooMuchWork> {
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
        unmapped: Vec::new(),
    };
    let empty = [Part::default()];
    let parts: &[Part] = if f.parts.is_empty() { &empty } else { &f.parts };
    let taint: BTreeSet<String> = f.session_taint.iter().flat_map(|t| t.categories.iter().cloned()).collect();
    for (n, part) in parts.iter().enumerate() {
        let mut provenance: Option<Class> = None;
        // The highest class that something gave the whole part without a
        // category for it, and the same for each detection (P0Ab-1).
        let mut bare: Option<Class> = None;
        let mut bare_detections: BTreeMap<String, Class> = BTreeMap::new();
        // The categories the part's provenance gives it; none makes it
        // `uncategorised`, whatever a detector adds (W1-19e).
        let mut cats = known.none();
        let mut ids: Vec<&str> = Vec::new();
        if let Some(src) = &part.source {
            for (b, adds) in p.file.source.iter().zip(&known.bindings).filter(|(b, _)| binding_matches(p, b, src)) {
                provenance = Some(provenance.map_or(b.class, |c| c.max(b.class)));
                if b.categories.as_ref().is_none_or(Vec::is_empty) {
                    bare = bare.max(Some(b.class));
                }
                cats.add(adds);
                ids.push(&b.id);
            }
        }
        // A label is compared code point for code point; one that the map
        // does not name says that somebody classified the data, and not how
        // (P0Ab-11): the class is `restricted`, from below, so that it takes
        // no class out of the range the request is decided at.
        let mapped = |l: &String| map.and_then(|m| m.get(l)).copied();
        let label = part.label.as_ref().map(mapped);
        let asserted = part.asserted_label.as_ref().filter(|_| asserter).map(mapped);
        if let Some(Some(c)) = label {
            provenance = Some(provenance.map_or(c, |p| p.max(c)));
        }
        let mut class = provenance.unwrap_or(default);
        req.lowest = req.lowest.min(class);
        for l in [label, asserted].into_iter().flatten() {
            let c = l.unwrap_or(Class::Restricted);
            class = class.max(c);
            bare = bare.max(Some(c));
        }
        if label == Some(None) || asserted == Some(None) {
            req.unmapped.push(n);
        }
        req.provenance = req.provenance.max(class);
        let mut hits: BTreeMap<&str, FlowSet> = BTreeMap::new();
        for d in part.detections.iter().filter(|d| d.count > 0) {
            let adds = hits.entry(&d.detector).or_insert_with(|| known.none());
            if CREDENTIAL_DETECTORS.contains(&d.detector.as_str()) {
                known.names.binary_search(&CREDENTIALS_CATEGORY).iter().for_each(|i| adds.insert(*i));
            }
            for (cfg, more) in p.file.detector.iter().zip(&known.detectors).filter(|(c, _)| c.name == d.detector) {
                class = class.max(cfg.raises_to);
                if cfg.adds.as_ref().is_none_or(Vec::is_empty) {
                    let c = bare_detections.entry(d.detector.clone()).or_insert(cfg.raises_to);
                    *c = (*c).max(cfg.raises_to);
                }
                adds.add(more);
            }
        }
        // The names of the part, of each detection with and without the
        // taint, and of the view of each ([`ClassifiedPart::new`]).
        let count = |s: &FlowSet| s.iter().count() as u64 + 1;
        let (own, tainted) = (count(&cats) + ids.len() as u64, taint.len() as u64);
        let views = if taint.is_empty() { hits.len() as u64 } else { 2 * hits.len() as u64 + 1 };
        let added = 2 * hits.values().map(&count).sum::<u64>() + tainted * (hits.len() as u64 + 1);
        take(COPY.saturating_mul(3 * own + own * views + 3 * added))?;
        let mut cats = known.named(&cats);
        if cats.is_empty() {
            cats.insert(UNCATEGORISED_CATEGORY.to_string());
        }
        let mut sources: BTreeSet<String> = ids.into_iter().map(str::to_string).collect();
        add_names(&mut req.sources, &sources);
        if sources.is_empty() {
            sources.insert(UNBOUND_SOURCE.to_string());
        }
        let mut detections: Vec<(String, BTreeSet<String>)> =
            hits.into_iter().map(|(d, adds)| (d.to_string(), known.named(&adds))).collect();
        req.detected.extend(detections.iter().map(|(d, _)| d.clone()));
        // The session taint colours every part, as a detection does: it adds
        // views and takes none away, so what the taint brings can never
        // stand in for a category of the part itself (F16).
        if !taint.is_empty() {
            let tainted: Vec<_> = detections.iter().map(|(d, adds)| (d.clone(), adds.union(&taint).cloned().collect())).collect();
            for t in tainted.into_iter().chain([(SESSION_TAINT.to_string(), taint.clone())]) {
                if !detections.contains(&t) {
                    detections.push(t);
                }
            }
        }
        if let Some(t) = &f.session_taint {
            class = class.max(t.class);
            if taint.is_empty() {
                bare_detections.insert(SESSION_TAINT.to_string(), t.class);
            }
        }
        detections.sort();
        add_names(&mut req.categories, &cats);
        for (_, adds) in &detections {
            add_names(&mut req.categories, adds);
        }
        req.class = req.class.max(class);
        req.parts.push(ClassifiedPart::new(cats, sources, detections, class, bare, bare_detections));
    }
    if let Some(t) = &f.session_taint {
        req.provenance = req.provenance.max(t.class);
        req.categories.extend(t.categories.iter().cloned());
    }
    Ok(req)
}

/// [`classify`] without a limit.
fn classify_all(p: &DataPolicy, known: &Categories, f: &Facts) -> Request {
    classify(p, known, f, &mut |_| Ok(())).unwrap_or_else(|TooMuchWork| unreachable!("nothing limits it"))
}

/// One data part as coverage sees it (W1-19e): what its provenance gives
/// it and, apart, what each detection adds.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClassifiedPart {
    /// The categories of its source bindings, or `uncategorised` when they
    /// give none. A detection never takes `uncategorised` away.
    pub categories: BTreeSet<String>,
    /// The ids of the source bindings that match it, or [`UNBOUND_SOURCE`]
    /// when none does.
    pub sources: BTreeSet<String>,
    /// Each detector that fired on it (sorted by name), with the
    /// categories it adds (`credentials` for a credential detector). A
    /// session taint with categories is one more entry, [`SESSION_TAINT`],
    /// and repeats each detector with the taint's categories added.
    pub detections: Vec<(String, BTreeSet<String>)>,
    /// The part's own class: the highest that a binding, a label or
    /// `default_class`, an honoured asserted label, a detector or the
    /// session taint gives it.
    pub class: Class,
    /// The highest class that something gave the whole part without giving a
    /// category: a label, or a binding without categories. For lowering a
    /// class that is content that nobody categorised (P0Ab-1).
    pub bare: Option<Class>,
    /// The same for what is known only through a detection: a detector that
    /// raises the class and adds no category, and [`SESSION_TAINT`] for a
    /// taint without categories.
    pub bare_detections: BTreeMap<String, Class>,
    /// The part as coverage reads it: its provenance alone, then one view
    /// for each entry of `detections`.
    views: Vec<View>,
}

/// One view of a part; its sources are the part's.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct View {
    categories: BTreeSet<String>,
    detected: BTreeSet<String>,
}

impl ClassifiedPart {
    fn new(
        categories: BTreeSet<String>,
        sources: BTreeSet<String>,
        detections: Vec<(String, BTreeSet<String>)>,
        class: Class,
        bare: Option<Class>,
        bare_detections: BTreeMap<String, Class>,
    ) -> Self {
        let mut views = vec![View { categories: categories.clone(), detected: BTreeSet::new() }];
        views.extend(
            detections
                .iter()
                .map(|(d, adds)| View { categories: categories.union(adds).cloned().collect(), detected: BTreeSet::from([d.clone()]) }),
        );
        ClassifiedPart { categories, sources, detections, class, bare, bare_detections, views }
    }

    /// The part as the rule for lowering a class to `to` reads it (P0Ab-1):
    /// its views, and one for a session taint above `to` that names no
    /// category; each with whether something put the part above `to`
    /// without saying what it is, which counts as `uncategorised`. The view
    /// does not get that category: a flow that holds only through it has no
    /// obligation on the part, so its transform would not be applied there.
    fn lowered_views(&self, to: Class) -> impl Iterator<Item = (std::borrow::Cow<'_, View>, bool)> {
        use std::borrow::Cow;
        let whole = self.bare > Some(to);
        let above = move |d: &str| self.bare_detections.get(d).is_some_and(|c| *c > to);
        let taint = above(SESSION_TAINT).then(|| {
            (Cow::Owned(View { categories: self.categories.clone(), detected: BTreeSet::from([SESSION_TAINT.to_string()]) }), true)
        });
        self.views.iter().map(move |v| (Cow::Borrowed(v), whole || v.detected.iter().any(|d| above(d)))).chain(taint)
    }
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
    /// The lowest class the request is decided at: the lowest class that
    /// bindings, labels and `default_class` give a part, without asserted
    /// labels and the session taint.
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
    let r = classify_all(policy, &Categories::new(policy), facts);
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

/// The flows that hold on a request and on each view of its parts, by their
/// lists alone: the class, destination and operation are asked apart. Made
/// once per request and policy.
struct Holds {
    /// The flows that match the request: their lists meet the unions of the
    /// parts' sets, and a transform flow holds on a view of some part.
    ///
    /// The transform applies part by part (FORMAL_POLICY_SPEC FP-6, the
    /// owner's option (a) of 2026-12-21). Without the second condition a
    /// transform flow whose source and detection come from different parts
    /// matched, could be placed on no part and denied (I-20), and one more
    /// detection or part that met it on its own lifted that deny, against
    /// I-3 and I-22. A flow of any other outcome keeps matching the unions:
    /// a deny or a reroute so matched only adds restrictions.
    request: FlowSet,
    /// For each part, its entry in `shapes`: parts that classification
    /// cannot tell apart are decided once.
    parts: Vec<usize>,
    shapes: Vec<Shape>,
    /// For each category, source and detection of a view, the flows that
    /// cover it ([`flow_covers`], [`flow_covers_source`],
    /// [`flow_covers_detected`]); for a category also those that would
    /// without their transform.
    covering: HashMap<String, FlowSet>,
    addressing: HashMap<String, FlowSet>,
    sources: HashMap<String, FlowSet>,
    detected: HashMap<String, FlowSet>,
    /// No flow at all.
    nothing: FlowSet,
}

struct Shape {
    /// The first part of this shape.
    part: usize,
    /// The flows that hold on each view of it, and on any.
    views: Vec<FlowSet>,
    any: FlowSet,
}

impl Holds {
    fn new(r: &Request, index: &Index) -> Holds {
        let mut out = Holds {
            request: index.categories.any_of(&r.categories).and(&index.sources.any_of(&r.sources)).and(&index.detected.any_of(&r.detected)),
            parts: Vec::with_capacity(r.parts.len()),
            shapes: Vec::new(),
            covering: HashMap::new(),
            addressing: HashMap::new(),
            sources: HashMap::new(),
            detected: HashMap::new(),
            nothing: FlowSet::none(index.flows.len()),
        };
        let mut known: HashMap<&ClassifiedPart, usize> = HashMap::new();
        let mut placed = FlowSet::none(index.flows.len());
        for (n, p) in r.parts.iter().enumerate() {
            let shape = *known.entry(p).or_insert_with(|| {
                let views: Vec<FlowSet> = p.views.iter().map(|v| holds_on_view(index, p, v)).collect();
                let mut any = FlowSet::none(index.flows.len());
                views.iter().for_each(|v| any.add(v));
                placed.add(&any);
                for c in p.views.iter().flat_map(|v| &v.categories) {
                    if !out.covering.contains_key(c) {
                        out.covering.insert(c.clone(), index.covering(c));
                        out.addressing.insert(c.clone(), index.addressing(c));
                    }
                }
                for s in &p.sources {
                    out.sources.entry(s.clone()).or_insert_with(|| index.sources.any_of([s]));
                }
                for d in p.views.iter().flat_map(|v| &v.detected) {
                    out.detected.entry(d.clone()).or_insert_with(|| index.detected.any_of([d]));
                }
                out.shapes.push(Shape { part: n, views, any });
                out.shapes.len() - 1
            });
            out.parts.push(shape);
        }
        let unplaced: Vec<usize> = index.transforms.iter().filter(|i| !placed.contains(*i)).collect();
        out.request.remove(&unplaced);
        out
    }

    /// Whether every part of a request is covered by `flows`, the matching
    /// flows that do not deny (data-policy.md section 5.3, step 5; W1-19e,
    /// the owner's choice of 2026-12-13).
    ///
    /// Each part is covered on its own, in views. Its provenance view holds
    /// its categories (`uncategorised` when its bindings give none) and its
    /// source binding ids ([`UNBOUND_SOURCE`] when no binding matches it);
    /// each detection adds a view of its own: the provenance view's sets, the
    /// categories the detection adds and the detector's name. Every category,
    /// source and detection of a view must be covered by a flow whose match
    /// holds for that view ([`flow_covers`], [`flow_covers_source`],
    /// [`flow_covers_detected`]), or the view is matched by a `reroute` flow,
    /// which takes all of it to its target (where it is decided again). So a
    /// flow that matches only through another part, or only through a
    /// detection, covers nothing of the part's own provenance, and a
    /// detection only adds what has to be covered: a detector hit can never
    /// make a request pass that would be denied without it.
    fn covered(&self, r: &Request, index: &Index, flows: &FlowSet) -> bool {
        self.every_view(r, |v, sources, on| {
            let at = on.clone().and(flows);
            at.meets(&index.reroutes) || self.all_met(&self.covering, v, sources, &at)
        })
    }

    /// Whether every view of every part is addressed by the matching flows
    /// `matched`, whatever their outcome (FP-2): each category, source and
    /// detection of a view is covered (as in [`flow_covers`], without the
    /// transform's own categories) by a flow whose match holds on the view.
    /// A flow waiver applies only to such a request.
    fn addressed(&self, r: &Request, matched: &FlowSet) -> bool {
        self.every_view(r, |v, sources, on| self.all_met(&self.addressing, v, sources, &on.clone().and(matched)))
    }

    fn every_view(&self, r: &Request, ok: impl Fn(&View, &BTreeSet<String>, &FlowSet) -> bool) -> bool {
        self.shapes.iter().all(|s| {
            let p = &r.parts[s.part];
            p.views.iter().zip(&s.views).all(|(v, on)| ok(v, &p.sources, on))
        })
    }

    fn all_met(&self, categories: &HashMap<String, FlowSet>, v: &View, sources: &BTreeSet<String>, at: &FlowSet) -> bool {
        v.categories.iter().all(|c| categories[c].meets(at))
            && sources.iter().all(|s| self.sources[s].meets(at))
            && v.detected.iter().all(|d| self.detected[d].meets(at))
    }
}

/// The flows whose lists hold for one view of `p`.
fn holds_on_view(index: &Index, p: &ClassifiedPart, v: &View) -> FlowSet {
    index.categories.any_of(&v.categories).and(&index.sources.any_of(&p.sources)).and(&index.detected.any_of(&v.detected))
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

/// Whether `fl`'s match holds for the class, destination and operation (its
/// lists are asked in [`Holds`]).
fn flow_reaches(fl: &Flow, class: Class, d: &Destination, op: Operation) -> bool {
    let m = &fl.matcher;
    m.class.as_ref().is_none_or(|c| c.contains(&class))
        && dest_in(&m.destination, d)
        && m.operation.as_ref().is_none_or(|o| o.contains(&op))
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
/// one of `flows` (each with its outcome at the request): what the engine
/// asks of each view of each part with the flows that match the view
/// (`Holds::covered`; data-policy.md section 5.3, step 5), said flow by
/// flow. For tests.
#[doc(hidden)]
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

/// Whether `w` is in force on `as_of` and in the request's scope.
fn waiver_applies(w: &Waiver, f: &Facts) -> bool {
    let in_scope = w.scope.as_ref().is_none_or(|s| {
        s.project.as_ref().is_none_or(|p| f.scope.project.as_ref() == Some(p))
            && s.env.as_ref().is_none_or(|e| f.scope.env.as_ref() == Some(e))
    });
    in_scope && w.granted_on.0 <= f.as_of && f.as_of <= w.until.0
}

fn grant_matches(w: &Waiver, r: &Request, class: Class, d: &Destination, op: Operation) -> bool {
    let g = &w.grant;
    g.class.as_ref().is_none_or(|c| c.contains(&class))
        && dest_in(&g.destination, d)
        && g.operation.as_ref().is_none_or(|o| o.contains(&op))
        && covered_by(&g.categories, &r.categories)
}

fn waivable(p: &DataPolicy, c: Class) -> bool {
    p.file.class.get(c).and_then(|s| s.waivable) != Some(false)
}

// ---------------------------------------------------------------------------
// The policy stage: flows, waivers and limits for one destination

/// What a rule that lowers a class found nothing acting on: categories by
/// part ([`Decision::not_lowered`]).
type Unlowered = BTreeMap<usize, BTreeSet<String>>;

/// The policy's decision for one destination, before reroute checks,
/// failures, invariants and modes.
#[derive(Clone, Debug)]
struct Stage<'a> {
    outcome: Outcome,
    /// Whether the deny that decides may be replaced by `alternative` in
    /// `transform` mode: the default deny, a class above the destination's
    /// ceiling, or a deny of `transformable` flows only (W1-06b).
    replaceable: bool,
    /// Every required transform, combined ([`combine_transforms`]).
    transforms: Vec<TransformKind>,
    /// What each transform applies to, part by part ([`Obligation`]).
    duties: Duties,
    /// The class after the transforms: `Some` below the class judged when
    /// they lower it ([`Ctx::lowering`]). For a settled reroute, what the
    /// request is left at ([`Cells::judge`]).
    leaves: Option<Class>,
    reroute_to: Option<&'a str>,
    rules: Vec<&'a str>,
    /// The limits among `rules` that were exceeded and changed nothing; what
    /// stands in for the stage names them too (V9-6).
    noted: Vec<&'a str>,
    waivers: Vec<&'a str>,
    /// For a deny of [`CLASS_NOT_LOWERED`].
    not_lowered: Unlowered,
    /// What may stand in for a replaceable deny in `transform` mode (see `stage`).
    alternative: Option<Box<Stage<'a>>>,
    /// The protections this destination requires, for a reroute away from it
    /// (I-24): the obligations of its matching transform flows and the class
    /// they leave the request at, or `Err(())` when one of them holds on no
    /// part. No deny or waiver removes them, since they are read only when
    /// the request is rerouted.
    origin: Result<(Duties, Option<Class>), ()>,
}

impl<'a> Stage<'a> {
    fn new(outcome: Outcome, rules: Vec<&'a str>) -> Stage<'a> {
        Stage {
            outcome,
            replaceable: false,
            transforms: Vec::new(),
            duties: Duties::default(),
            leaves: None,
            reroute_to: None,
            rules,
            noted: Vec::new(),
            waivers: Vec::new(),
            not_lowered: Unlowered::new(),
            alternative: None,
            origin: Ok((Duties::default(), None)),
        }
    }

    /// Drop everything an outcome carries beside itself.
    fn drop_effects(&mut self) {
        self.transforms.clear();
        self.duties = Duties::default();
        self.leaves = None;
        self.reroute_to = None;
    }

    /// Nothing of a former outcome survives a deny.
    fn clear_effects(&mut self) {
        self.drop_effects();
        self.not_lowered.clear();
        self.replaceable = false;
        self.alternative = None;
    }

    /// Deny with the built-in rule `id` first.
    fn deny_first(&mut self, id: &'static str) {
        self.clear_effects();
        self.outcome = Outcome::Deny;
        rule_first(&mut self.rules, id);
    }
}

/// Put `id` first in `rules`, once.
fn rule_first(rules: &mut Vec<&str>, id: &'static str) {
    rules.retain(|r| *r != id);
    rules.insert(0, id);
}

/// Add the ids of `more` that `ids` does not have.
fn add_ids<'a>(ids: &mut Vec<&'a str>, more: impl IntoIterator<Item = &'a str>) {
    let mut have: HashSet<&str> = ids.iter().copied().collect();
    ids.extend(more.into_iter().filter(|id| have.insert(id)));
}

/// A flow that matched a request, with its outcome there.
#[derive(Clone, Copy)]
struct Matched<'a> {
    /// The flow's position in the policy.
    at: usize,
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

    /// Whether the flow says how data is to leave: transformed, or to
    /// another destination.
    fn steers(&self) -> bool {
        matches!(self.flow.outcome, Outcome::AllowWithTransform | Outcome::Reroute)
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
fn rules_with<'a>(first: &'a str, matched: &[Matched<'a>]) -> Vec<&'a str> {
    let mut out = vec![first];
    out.extend(matched.iter().map(|m| m.flow.id.as_str()).filter(|id| *id != first));
    out
}

/// A policy with its flows turned round ([`Index`]).
struct Layer<'a> {
    p: &'a DataPolicy,
    index: Index<'a>,
    categories: Categories<'a>,
}

/// A request as one layer classifies it, with the flows that hold on it.
struct Asked<'a> {
    layers: &'a [Layer<'a>],
    layer: usize,
    r: Request,
    holds: Holds,
}

/// What a cell used ([`Exercised`]).
struct Used<'a> {
    flows: FlowSet,
    others: BTreeSet<(Kind, &'a str)>,
    /// For each stage, what its flows and their waivers come to, with the
    /// flows that say so.
    stands: Vec<(Outcome, FlowSet)>,
}

/// One policy judging the request at one class.
struct Ctx<'a> {
    asked: &'a Asked<'a>,
    p: &'a DataPolicy,
    index: &'a Index<'a>,
    f: &'a Facts,
    r: &'a Request,
    class: Class,
    /// Whether waivers are read: false to find out what they changed.
    waive: bool,
    used: Used<'a>,
    /// Destination waivers that changed whether a `require` is met, since
    /// the last stage began (F16).
    kept: Vec<&'a str>,
}

impl<'a> Ctx<'a> {
    fn new(asked: &'a Asked<'a>, f: &'a Facts, class: Class, waive: bool) -> Self {
        let Layer { p, index, .. } = &asked.layers[asked.layer];
        let used = Used { flows: FlowSet::none(index.flows.len()), others: BTreeSet::new(), stands: Vec::new() };
        Ctx { asked, p, index, f, r: &asked.r, class, waive, used, kept: Vec::new() }
    }

    fn built_in(&mut self, id: &'static str) {
        self.used.others.insert((Kind::BuiltIn, id));
    }

    /// The policy's waivers that may loosen this class.
    fn waivers(&self) -> impl Iterator<Item = &'a Waiver> {
        let on = self.waive && waivable(self.p, self.class);
        self.p.file.waiver.iter().filter(move |_| on)
    }

    /// The first org destination waiver that keeps `d`'s declaration in
    /// force: only for a waivable class and a request its grant matches
    /// (class, operation, categories), as every other waiver
    /// (PR-policy-design-4).
    fn destination_waiver(&self, d: &Destination) -> Option<&'a Waiver> {
        self.waivers().find(|w| {
            w.loosens == super::format::Loosens::Destination
                && waiver_applies(w, self.f)
                && w.grant.destination.as_ref().is_some_and(|l| l.contains(&d.id))
                && grant_matches(w, self.r, self.class, d, self.f.operation)
        })
    }

    /// Whether `d`'s declaration meets `q`, read on the evaluation date, or
    /// no later than `review_by` under a destination waiver. A waiver that
    /// changes the answer is recorded.
    fn meets(&mut self, q: &Require, d: &Destination) -> bool {
        let plain = q.met_by(d, self.f.as_of);
        if plain || !d.lapsed(self.f.as_of) || !q.met_by(d, d.review_by.0) {
            return plain;
        }
        let Some(w) = self.destination_waiver(d) else { return plain };
        self.used.others.insert((Kind::Waiver, &w.id));
        add_ids(&mut self.kept, [w.id.as_str()]);
        true
    }

    /// Whether `d` meets the `require` of class `c` (section 5.4): whether
    /// `c` is within the destination's ceiling.
    fn class_require_met(&mut self, c: Class, d: &Destination) -> bool {
        let p = self.p;
        p.file.class.get(c).and_then(|s| s.require.as_ref()).is_none_or(|q| self.meets(q, d))
    }

    /// The class a transform flow lowers the request to, when the class's
    /// `declassifiable_by` lists its transform kind. `restricted` data is
    /// declassified by no transform, `redact` included, whatever the policy
    /// lists: the safe reading until the owner answers decision 6 of the
    /// design (P0A-F43). That is what the policy permits for this flow alone;
    /// [`Ctx::lowering`] says whether the flows together do it.
    fn declassified(&self, fl: &Flow) -> Option<Class> {
        if self.class == Class::Restricted {
            return None;
        }
        let (to, kind) = (fl.declassifies_to?, fl.transform.as_ref()?.kind.0);
        let allowed =
            self.p.file.class.get(self.class).and_then(|c| c.declassifiable_by.as_ref()).is_some_and(|l| l.iter().any(|t| t.0 == kind));
        (to < self.class && allowed).then_some(to)
    }

    /// The class that the transform flows `applied` together leave the
    /// request at, when that is below the class judged (section 5.3 step 6,
    /// P0Ab-1); `Err` when a flow lowers the class and the rest of the rule
    /// does not hold.
    ///
    /// A flow with `declassifies_to` permits the data *as* the lower class.
    /// So all of it must be brought there: for every part whose own class is
    /// above, for every view of it and every category of the view, one of the
    /// flows must hold on the view, reach the category, and either drop the
    /// field or redact with a detector that the org declares to find
    /// everything of the category (`categories.detected_by`). Whether a
    /// detector fired is not asked: a hit says nothing about the rest of the
    /// part, and with "no hit, not lowered" one more detection would lift a
    /// deny (I-3).
    ///
    /// The bound is the *lowest* class that a flow lowers to. With the
    /// highest, one more flow that lowers less, matching only through a
    /// detection or another part, would take the parts between the two out of
    /// the condition, and with them a deny.
    ///
    /// A view on which one of the flows `reroutes` holds is left out: such a
    /// flow takes all of the view to its target ([`Ctx::kept_here`]).
    fn lowering(&self, applied: &FlowSet, reroutes: &FlowSet) -> Result<Option<Class>, Unlowered> {
        let flows = || applied.iter().map(|i| &self.index.flows[i]);
        let lowers = |fl: &Flow| fl.declassifies_to.filter(|to| *to < self.class);
        let Some(to) = flows().filter_map(lowers).min() else { return Ok(None) };
        if flows().any(|fl| lowers(fl).is_some() && self.declassified(fl).is_none()) {
            return Err(Unlowered::new());
        }
        let mut acting: BTreeMap<&str, FlowSet> = BTreeMap::new();
        let mut left: Vec<BTreeSet<String>> = Vec::new();
        for s in &self.asked.holds.shapes {
            let mut missing = BTreeSet::new();
            let p = &self.r.parts[s.part];
            let views = (p.class > to).then(|| p.lowered_views(to));
            for (n, (v, unnamed)) in views.into_iter().flatten().enumerate() {
                let on = s.views.get(n).cloned().unwrap_or_else(|| holds_on_view(self.index, p, &v));
                if on.meets(reroutes) {
                    continue;
                }
                let on = on.and(applied);
                // Looked up by the policy's or the part's own name for it.
                for c in v.categories.iter().map(String::as_str).chain(unnamed.then_some(UNCATEGORISED_CATEGORY)) {
                    let acts = match acting.get(c) {
                        Some(a) => on.meets(a),
                        None => {
                            let mut by = self.index.drops.clone();
                            if self.p.detects_all_of(c) {
                                by.add(&self.index.redacts);
                            }
                            let a = by.and(&self.index.reaching(c));
                            let acts = on.meets(&a);
                            if let Some(name) = self.r.categories.get(c) {
                                acting.insert(name, a);
                            }
                            acts
                        }
                    };
                    if !acts {
                        missing.insert(c.to_string());
                    }
                }
            }
            left.push(missing);
        }
        if left.iter().any(|m| !m.is_empty()) {
            let parts = self.asked.holds.parts.iter().enumerate();
            return Err(parts.map(|(n, s)| (n, left[*s].clone())).filter(|(_, m)| !m.is_empty()).collect());
        }
        let leaves = flows().map(|fl| lowers(fl).unwrap_or(self.class)).max();
        Ok(leaves.filter(|c| *c < self.class))
    }

    /// What no transform acts on of the data that no flow of `reroutes`
    /// takes away, when the request as a whole is rerouted; `None` when
    /// nothing is amiss.
    ///
    /// A reroute flow takes a view it holds on to its target, to be decided
    /// there, and the origin has nothing to lower. A view that no reroute
    /// flow holds on is covered by the flows that would have sent it here.
    /// Without that detection or other part which brought the reroute, a
    /// request of such views alone is denied when they are not lowered, so it
    /// is denied with it too: nothing that is added lifts a deny (I-3).
    fn kept_here(&self, all: &FlowSet, reroutes: &FlowSet) -> Option<Unlowered> {
        let mut here = FlowSet::none(self.index.flows.len());
        for v in self.asked.holds.shapes.iter().flat_map(|s| &s.views).filter(|v| !v.meets(reroutes)) {
            here.add(v);
        }
        self.lowering(&here.and(all).and(&self.index.transforms), reroutes).err()
    }

    /// The obligations of the transform flows `flows`: each requires its
    /// transform on every part with a view (its provenance, or a detection)
    /// it holds on, for the categories its `transform.categories` names.
    /// `None` when a flow holds on no view of any part: its transform has
    /// nowhere to apply, and the request is denied rather than the obligation
    /// dropped (proposed invariant I-20).
    fn duties(&self, flows: &FlowSet) -> Option<Duties> {
        let holds = &self.asked.holds;
        let at: Vec<FlowSet> = holds.shapes.iter().map(|s| s.any.clone().and(flows)).collect();
        let mut placed = FlowSet::none(self.index.flows.len());
        at.iter().for_each(|f| placed.add(f));
        let of_part = holds.parts.iter().enumerate().filter(|(_, s)| !at[**s].is_empty());
        flows.within(&placed).then(|| Duties(of_part.map(|(n, s)| ((n, self.asked.layer), at[*s].clone())).collect()))
    }

    fn kinds(&self, duties: &Duties) -> Vec<TransformKind> {
        duties.kinds(self.asked.layers)
    }

    fn set<'m>(&self, flows: impl IntoIterator<Item = &'m Matched<'a>>) -> FlowSet
    where
        'a: 'm,
    {
        let mut s = FlowSet::none(self.index.flows.len());
        flows.into_iter().for_each(|m| s.insert(m.at));
        s
    }

    /// What a matching flow may offer `transform` mode in place of a
    /// replaceable deny: a reroute or transform whose requirements hold, or,
    /// when the request's class is above the destination's ceiling, a
    /// transform whose `declassifies_to` brings it within the ceiling.
    fn alternative_outcome(&mut self, m: &Matched, d: &Destination) -> Option<Outcome> {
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

    /// What may stand in for a replaceable deny in `transform` mode: the
    /// decision of the matching transform and reroute flows, and only when
    /// every one of them offers it ([`Ctx::alternative_outcome`]). One that
    /// cannot (its transform does not bring the data within the
    /// destination's ceiling, say) still asks for something the stand-in
    /// would drop (F9). A reroute stands in before a transform. Either must
    /// cover every part (W1-19e). Reroutes to different targets conflict,
    /// and then nothing stands in (FP-4), nor does a transform that lowers
    /// the class without acting on all of the data ([`Ctx::lowering`]).
    fn alternative(&mut self, matched: &[Matched<'a>], d: &Destination) -> Option<Box<Stage<'a>>> {
        let mut alts: Vec<(Matched<'a>, Outcome)> = Vec::new();
        for m in matched.iter().filter(|m| m.steers()) {
            alts.push((*m, self.alternative_outcome(m, d)?));
        }
        let flows = self.set(alts.iter().map(|(m, _)| m));
        if alts.is_empty()
            || !self.asked.holds.covered(self.r, self.index, &flows)
            || reroute_conflict(alts.iter().map(|(m, o)| (m.flow, *o)))
        {
            return None;
        }
        if let Some((m, _)) = alts.iter().find(|(_, o)| *o == Outcome::Reroute) {
            let reroutes = flows.clone().and(&self.index.reroutes);
            if self.kept_here(&flows, &reroutes).is_some() {
                return None;
            }
            let mut a = Stage::new(Outcome::Reroute, rules_with(&m.flow.id, matched));
            a.reroute_to = m.flow.reroute_to.as_deref();
            return Some(Box::new(a));
        }
        let leaves = self.lowering(&flows, &self.asked.holds.nothing).ok()?;
        // An alternative whose transform has nowhere to apply stands in for
        // nothing (I-20).
        let duties = self.duties(&flows)?;
        let mut a = Stage::new(Outcome::AllowWithTransform, rules_with(&alts[0].0.flow.id, matched));
        a.transforms = self.kinds(&duties);
        a.duties = duties;
        a.leaves = leaves;
        Some(Box::new(a))
    }

    /// Flows, waivers and limits for one destination (sections 5.3, 6.3,
    /// 9.1).
    ///
    /// The most restrictive matching flow decides. When that is not a deny
    /// (`allow`, `warn`, `allow-with-transform`, `reroute`), every part of
    /// the request must be covered by the matching flows ([`Holds::covered`]);
    /// an uncovered one falls to the default deny (PR-policy-design-1,
    /// W1-19a, W1-19e). An `allow-with-transform` decision carries the
    /// transforms of every matching transform flow, combined
    /// (PR-policy-design-2). When one of them lowers the class and the data
    /// is not all brought down by them ([`Ctx::lowering`]), the request is
    /// denied (`aegisq.class-not-lowered`, P0Ab-1).
    ///
    /// A deny is replaceable in `transform` mode (W1-06b) only when no
    /// matching flow produced it itself (its `deny` outcome or its own unmet
    /// `require`) without setting `transformable = true`: the default deny,
    /// a class above the destination's ceiling (the class's `require` is not
    /// met), or `transformable` flows. A redaction of one kind of data says
    /// nothing about another, so it may not lift an unrelated explicit deny;
    /// a combined transform stands in only when the transform flows that
    /// offer it cover every category of the request.
    fn stage(&mut self, d: &'a Destination) -> Stage<'a> {
        let op = self.f.operation;
        self.kept.clear();
        let class_ok = self.class_require_met(self.class, d);
        let mut matched: Vec<Matched<'a>> = Vec::new();
        let index = self.index;
        for at in self.asked.holds.request.iter() {
            let flow = &index.flows[at];
            if flow_reaches(flow, self.class, d, op) {
                let own_require = flow.require.as_ref().is_none_or(|q| self.meets(q, d));
                let outcome = if own_require && class_ok { flow.outcome } else { Outcome::Deny };
                matched.push(Matched { at, flow, outcome, own_require });
            }
        }
        let all = self.set(&matched);
        self.used.flows.add(&all);
        let mut st = match matched.iter().rev().max_by_key(|m| m.outcome.restrictiveness()) {
            None => {
                self.built_in(DEFAULT_DENY);
                let mut st = Stage::new(Outcome::Deny, vec![DEFAULT_DENY]);
                // No flow matched, so none can stand in for it either.
                st.replaceable = true;
                st
            }
            // The first in the file of the most restrictive.
            Some(m) => {
                let mut st = Stage::new(m.outcome, rules_with(&m.flow.id, &matched));
                if m.outcome != Outcome::Deny && !self.asked.holds.covered(self.r, index, &all) {
                    // No matching flow denies, but some part is not covered
                    // by them: a reroute needs coverage as a permissive
                    // outcome does (W1-19e), so that a flow matching only
                    // through a detection or another part cannot turn this
                    // default deny into a reroute.
                    self.built_in(DEFAULT_DENY);
                    st.deny_first(DEFAULT_DENY);
                } else if m.outcome == Outcome::Reroute && reroute_conflict(matched.iter().map(|x| (x.flow, x.outcome))) {
                    // Two matching reroutes to different targets cannot both
                    // be honoured, and file order must not choose (FP-4):
                    // deny, as two classes' reroutes do ([`combine`]).
                    self.built_in(REROUTE_FAILED);
                    st.deny_first(REROUTE_FAILED);
                } else if m.outcome == Outcome::Reroute {
                    match self.kept_here(&all, &all.clone().and(&index.reroutes)) {
                        None => st.reroute_to = m.flow.reroute_to.as_deref(),
                        Some(missing) => {
                            self.built_in(CLASS_NOT_LOWERED);
                            st.deny_first(CLASS_NOT_LOWERED);
                            st.not_lowered = missing;
                        }
                    }
                } else if m.outcome == Outcome::Deny {
                    st.replaceable = !matched.iter().any(Matched::final_deny);
                } else if m.outcome == Outcome::AllowWithTransform {
                    let applied = all.clone().and(&index.transforms);
                    match (self.duties(&applied), self.lowering(&applied, &self.asked.holds.nothing)) {
                        (Some(duties), Ok(leaves)) => {
                            st.transforms = self.kinds(&duties);
                            st.duties = duties;
                            // A flow that allows the data as it is leaves it
                            // at its class.
                            st.leaves = leaves.filter(|_| all.within(&index.transforms));
                        }
                        (Some(_), Err(missing)) => {
                            self.built_in(CLASS_NOT_LOWERED);
                            st.deny_first(CLASS_NOT_LOWERED);
                            st.not_lowered = missing;
                        }
                        (None, _) => {
                            // A required transform with no part to apply to
                            // cannot be carried out as written: deny rather
                            // than drop it (proposed invariant I-20).
                            self.built_in(TRANSFORM_FAILED);
                            st.deny_first(TRANSFORM_FAILED);
                        }
                    }
                }
                st
            }
        };
        let kept = std::mem::take(&mut self.kept);
        if st.outcome == Outcome::Deny && st.replaceable {
            st.alternative = self.alternative(&matched, d).map(|mut a| {
                a.waivers = std::mem::take(&mut self.kept);
                a
            });
        }

        // The protections of this destination, for a reroute (I-24): every
        // matching transform flow whose requirements hold here. When they do
        // not lower the class they protect it as it is.
        let protecting = self.set(matched.iter().filter(|m| m.flow.outcome == Outcome::AllowWithTransform && m.own_require));
        st.origin = self.duties(&protecting).map(|o| (o, self.lowering(&protecting, &self.asked.holds.nothing).ok().flatten())).ok_or(());

        // Flow waivers: the least restrictive grant that applies, and only
        // to a request every view of which some matching flow addresses
        // (FP-2): a waiver loosens what the policy's rules decide, never
        // data no rule names (a source, detection or category no matching
        // rule covers, of any outcome). Among equal grants the first in the
        // file is named; which one it is changes nothing else (S-8.7).
        let mut grant: Option<(Outcome, &'a str)> = None;
        for w in self.waivers().filter(|w| w.loosens == super::format::Loosens::Flow) {
            let Some(g) = w.grant.outcome else { continue };
            // A grant carries no transform, so it can never stand for
            // `allow-with-transform`; validation refuses such a grant,
            // and the engine skips one that reaches it anyway (AQ-01).
            if g == Outcome::AllowWithTransform {
                continue;
            }
            if waiver_applies(w, self.f)
                && grant_matches(w, self.r, self.class, d, op)
                && g.restrictiveness() < st.outcome.restrictiveness()
                && grant.is_none_or(|(o, _)| g.restrictiveness() < o.restrictiveness())
            {
                grant = Some((g, w.id.as_str()));
            }
        }
        // A grant that is found and not applied decides nothing (U10A-1).
        let grant = grant.filter(|_| self.asked.holds.addressed(self.r, &all));
        if let Some((g, id)) = grant {
            self.used.others.insert((Kind::Waiver, id));
            st.waivers.push(id);
            st.clear_effects();
            st.outcome = g;
        }
        if let Some(top) = matched.iter().map(|m| m.outcome).max_by_key(|o| o.restrictiveness()) {
            let same = self.set(matched.iter().filter(|m| m.outcome == top));
            self.used.stands.push((if grant.is_some() { st.outcome } else { top }, same));
        }

        // Velocity limits.
        let p = self.p;
        for l in &p.file.limit {
            let m = &l.matcher;
            let matches = m.class.as_ref().is_none_or(|c| c.contains(&self.class))
                && dest_in(&m.destination, d)
                && m.operation.as_ref().is_none_or(|o| o.contains(&op))
                && any_of(&m.categories, &self.r.categories);
            if !(matches && exceeded(l, self.f)) {
                continue;
            }
            let waiver = self.waivers().find(|w| {
                w.loosens == super::format::Loosens::Limit
                    && w.grant.limit.as_deref() == Some(l.id.as_str())
                    && waiver_applies(w, self.f)
                    && grant_matches(w, self.r, self.class, d, op)
            });
            if let Some(w) = waiver {
                self.used.others.insert((Kind::Waiver, &w.id));
                add_ids(&mut st.waivers, [w.id.as_str()]);
                continue;
            }
            self.used.others.insert((Kind::Limit, &l.id));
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
                st.reroute_to = if o == Outcome::Reroute { l.reroute_to.as_deref() } else { None };
                st.rules.insert(0, &l.id);
            } else if o == Outcome::Reroute && st.outcome == Outcome::Reroute && st.reroute_to != l.reroute_to.as_deref() {
                // A reroute limit and a reroute flow to different targets
                // conflict as two flows do (FP-4).
                self.built_in(REROUTE_FAILED);
                st.rules.insert(0, &l.id);
                st.deny_first(REROUTE_FAILED);
            } else {
                st.rules.push(&l.id);
                st.noted.push(&l.id);
            }
        }
        add_ids(&mut st.waivers, kept);
        st
    }

    fn killed(&self, id: &str) -> bool {
        self.f.kill_switch.iter().any(|k| k == id || k == "*")
    }

    /// This policy's decision at a reroute target at this class, one hop:
    /// `None` when the target is not declared, killed, unreachable, requires
    /// a TEE, or would itself deny or reroute.
    fn reroute_target(&mut self, target: &str) -> Option<Stage<'a>> {
        let p = self.p;
        let t = p.destination(target)?;
        if self.killed(target) || self.f.unreachable.iter().any(|u| u == target) || t.tee == Tee::Required {
            return None;
        }
        let before = self.used.stands.len();
        let st = self.stage(t);
        // What the target allows is what lets the reroute stand.
        self.used.stands[before..].iter_mut().for_each(|(o, _)| *o = Outcome::Reroute);
        (!matches!(st.outcome, Outcome::Deny | Outcome::Reroute)).then_some(st)
    }
}

/// Whether the count for limit `l` is above it. A limit that caps something
/// the request carries no count for is exceeded: an unknown count must not
/// pass a limit (AQ-03).
fn exceeded(l: &Limit, f: &Facts) -> bool {
    let c = match &f.limit_counters {
        Some(own) => own.get(&l.id).copied().unwrap_or_default(),
        None => f.counters,
    };
    let over = |count: Option<u64>, max: Option<u64>| max.is_some_and(|m| count.is_none_or(|n| n > m));
    over(c.requests, l.max_requests)
        || over(c.bytes, l.max_bytes.map(|b| b.0))
        || over(c.distinct_entities, l.max_distinct_entities)
        || over(c.tool_calls, l.max_tool_calls)
}

/// How strongly a built-in decision binds: `observe` enforces only the
/// kill switch and credential egress; `warn` and up enforce every built-in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Builtin {
    None,
    Enforcing,
    Always,
}

/// The mode `p` puts the request in at one class.
struct ModeAt<'a> {
    mode: Mode,
    /// The mode without waivers, and the waiver that lowered it, if one did.
    unwaived: Mode,
    waiver: Option<&'a str>,
}

/// The mode `p` puts the request in at `class`. A request whose project is
/// not known is in the project `project` of an effective policy, and
/// otherwise in every scope of a project: what is not known may not choose
/// the laxer mode (U10b-8). The same for an unknown environment. The org
/// policy that an effective one carries is asked as if it stood alone, so
/// without `project`: the project file, which gives that name, may not take
/// the request out of a stricter scope of the org (U10B-2).
fn mode_in_force<'a>(p: &'a DataPolicy, f: &Facts, r: &Request, class: Class, project: Option<&String>) -> ModeAt<'a> {
    let settings = p.file.mode.as_ref();
    let mut mode = settings.and_then(|m| m.default).unwrap_or(Mode::Observe);
    let may_be = |named: &Option<String>, known: Option<&String>| match (named, known) {
        (Some(n), Some(k)) => n == k,
        _ => true,
    };
    for s in settings.and_then(|m| m.scopes.as_ref()).into_iter().flatten() {
        let hit = may_be(&s.project, f.scope.project.as_ref().or(project))
            && may_be(&s.env, f.scope.env.as_ref())
            && s.class.is_none_or(|c| c == class)
            && s.destination.as_ref().is_none_or(|x| *x == f.destination);
        if hit {
            mode = mode.max(s.mode);
        }
    }
    // An org mode waiver may lower it; the least strict grant that applies.
    let waiver = p.destination(&f.destination).filter(|_| waivable(p, class)).and_then(|d| {
        p.file
            .waiver
            .iter()
            .filter(|w| w.loosens == super::format::Loosens::Mode && waiver_applies(w, f) && grant_matches(w, r, class, d, f.operation))
            .filter_map(|w| w.grant.mode.map(|m| (m, w)))
            .filter(|(m, _)| *m < mode)
            .min_by_key(|(m, _)| *m)
    });
    match waiver {
        Some((m, w)) => ModeAt { mode: m, unwaived: mode, waiver: Some(&w.id) },
        None => ModeAt { mode, unwaived: mode, waiver: None },
    }
}

/// A built-in deny: the rule goes first, and nothing else can decide.
fn fire(st: &mut Stage, cx: &mut Ctx, id: &'static str, level: Builtin) -> Builtin {
    cx.built_in(id);
    st.deny_first(id);
    // A flow waiver did not decide a built-in deny: do not report it.
    st.waivers.clear();
    level
}

/// A reroute target as the whole request finds it: accepted by every policy
/// at every class the request is decided at.
#[derive(Clone)]
struct Judged<'a> {
    /// Of every one of those decisions, and of the original destination.
    duties: Duties,
    leaves: Class,
    rules: Vec<&'a str>,
    waivers: Vec<&'a str>,
}

/// One policy's decision of the request at one class.
struct Cell<'a> {
    cx: Ctx<'a>,
    /// At the request's destination; `None` when the policy does not declare it.
    stage: Option<Stage<'a>>,
}

/// Every cell the request is decided in: under each policy that binds it
/// (an effective policy and the org policy it was resolved from), at every
/// class from the lowest class of a part to the request's.
struct Cells<'a> {
    layers: &'a [Layer<'a>],
    /// The mode in force, the same in every cell ([`evaluate`]).
    mode: Mode,
    cells: Vec<Cell<'a>>,
    judged: BTreeMap<&'a str, Option<Judged<'a>>>,
}

impl<'a> Cells<'a> {
    fn new(asked: &'a [Asked<'a>], layers: &'a [Layer<'a>], f: &'a Facts, mode: Mode, waive: bool) -> Cells<'a> {
        let cells = asked.iter().flat_map(|a| a.r.classes().map(move |k| (a, k))).map(|(a, k)| {
            let mut cx = Ctx::new(a, f, k, waive);
            let stage = cx.p.destination(&f.destination).map(|d| cx.stage(d));
            Cell { cx, stage }
        });
        Cells { layers, mode, cells: cells.collect(), judged: BTreeMap::new() }
    }

    fn decide_all(&mut self) -> Vec<Draft<'a>> {
        (0..self.cells.len()).map(|i| self.decide(i)).collect()
    }

    /// Judge the request at `target` as a direct request to it would be
    /// judged: in every cell, and `None` when any of them denies or reroutes
    /// it (F1). Before, only the policy and class that rerouted it were
    /// asked, so a target that refuses the request's lower class accepted it.
    ///
    /// The obligations of all of them apply. The original destination's
    /// protections go with them (I-24): the obligations of its transform
    /// flows, in every cell. A protection that holds on no part cannot be
    /// carried out, so the reroute fails.
    ///
    /// The class left is the highest any cell leaves, and a cell leaves less
    /// than its class only when both sides' transforms declassify it.
    fn judge(&mut self, target: &'a str) -> Option<Judged<'a>> {
        if let Some(j) = self.judged.get(target) {
            return j.clone();
        }
        let j = self.judge_cells(target);
        self.judged.insert(target, j.clone());
        j
    }

    fn judge_cells(&mut self, target: &str) -> Option<Judged<'a>> {
        let mut out = Judged { duties: Duties::default(), leaves: Class::Public, rules: Vec::new(), waivers: Vec::new() };
        for c in &mut self.cells {
            let (carried, carried_class) = match &c.stage {
                Some(st) => st.origin.clone().ok()?,
                None => (Duties::default(), None),
            };
            let t = c.cx.reroute_target(target)?;
            let left = match (carried.is_empty(), t.transforms.is_empty()) {
                (true, _) => t.leaves,
                (false, true) => carried_class,
                (false, false) => carried_class.zip(t.leaves).map(|(a, b)| a.max(b)),
            };
            out.leaves = out.leaves.max(left.unwrap_or(c.cx.class));
            out.duties.add(&carried);
            out.duties.add(&t.duties);
            add_ids(&mut out.rules, t.rules);
            add_ids(&mut out.waivers, t.waivers);
        }
        Some(out)
    }

    /// Make `st` a reroute to `target` that takes the target's full decision
    /// (PR-policy-design-3): its transforms, its declassification, its
    /// rules and waivers. False when the target does not accept the request.
    fn take_target(&mut self, st: &mut Stage<'a>, target: &'a str) -> bool {
        let Some(j) = self.judge(target) else { return false };
        st.transforms = j.duties.kinds(self.layers);
        st.duties = j.duties;
        st.leaves = Some(j.leaves);
        add_ids(&mut st.rules, j.rules);
        add_ids(&mut st.waivers, j.waivers);
        true
    }

    /// Reroute checks and transform failure, for a stage of cell `i`.
    fn settle(&mut self, i: usize, mut st: Stage<'a>) -> Stage<'a> {
        if st.outcome == Outcome::Reroute && !st.reroute_to.is_some_and(|t| self.take_target(&mut st, t)) {
            self.cells[i].cx.built_in(REROUTE_FAILED);
            st.deny_first(REROUTE_FAILED);
        }
        if transform_fails(self.cells[i].cx.f, &st) {
            self.cells[i].cx.built_in(TRANSFORM_FAILED);
            st.deny_first(TRANSFORM_FAILED);
        }
        st
    }

    /// Decide cell `i`: its stage settled, the built-in invariants, then the
    /// mode.
    fn decide(&mut self, i: usize) -> Draft<'a> {
        let (p, facts, r, class) = {
            let cx = &self.cells[i].cx;
            (cx.p, cx.f, cx.r, cx.class)
        };
        let dest = p.destination(&facts.destination);
        let mut builtin = Builtin::None;
        let mut st = match self.cells[i].stage.clone() {
            Some(st) => self.settle(i, st),
            None => Stage::new(Outcome::Deny, Vec::new()),
        };
        match dest {
            None => builtin = builtin.max(fire(&mut st, &mut self.cells[i].cx, UNKNOWN_DESTINATION, Builtin::Enforcing)),
            Some(d) => {
                if d.tee == Tee::Required {
                    builtin = builtin.max(fire(&mut st, &mut self.cells[i].cx, TEE_UNAVAILABLE, Builtin::Enforcing));
                }
                if !facts.drift.is_empty() {
                    builtin = builtin.max(fire(&mut st, &mut self.cells[i].cx, DESTINATION_DRIFT, Builtin::Enforcing));
                }
            }
        }
        if self.cells[i].cx.killed(&facts.destination) {
            let fallback = p
                .file
                .kill_switch
                .as_ref()
                .and_then(|k| k.fallback.as_ref())
                .and_then(|f| f.get(&facts.destination).or_else(|| f.get("default")))
                .map_or("deny", String::as_str);
            let mut rerouted = false;
            if st.outcome != Outcome::Deny && fallback != "deny" {
                // The fallback takes the target's full decision, as a reroute
                // does (PR-policy-design-3).
                let mut fb = Stage::new(Outcome::Reroute, st.rules.clone());
                fb.waivers = st.waivers.clone();
                if !self.take_target(&mut fb, fallback) {
                    self.cells[i].cx.built_in(REROUTE_FAILED);
                    st.rules.insert(0, REROUTE_FAILED);
                } else if transform_fails(facts, &fb) {
                    self.cells[i].cx.built_in(TRANSFORM_FAILED);
                    st.rules.insert(0, TRANSFORM_FAILED);
                } else {
                    self.cells[i].cx.built_in(KILL_SWITCH);
                    rule_first(&mut fb.rules, KILL_SWITCH);
                    fb.reroute_to = Some(fallback);
                    st = fb;
                    rerouted = true;
                }
            }
            if !rerouted {
                fire(&mut st, &mut self.cells[i].cx, KILL_SWITCH, Builtin::Always);
            }
            builtin = Builtin::Always;
        }
        if r.categories.contains(CREDENTIALS_CATEGORY) {
            builtin = builtin.max(fire(&mut st, &mut self.cells[i].cx, CREDENTIAL_EGRESS, Builtin::Always));
        }

        let would_be = st.outcome;
        // What the rules leave the data at, whether or not the mode lets the
        // transforms go undone: another cell may still require them.
        let leaves = st.leaves.filter(|_| matches!(would_be, Outcome::AllowWithTransform | Outcome::Reroute));
        let carried = (st.reroute_to, st.duties.clone());
        let enforced = match self.mode {
            Mode::FailClosed => st,
            Mode::Transform => match (st.replaceable, st.alternative.take()) {
                (true, Some(mut alt)) => {
                    add_ids(&mut alt.waivers, st.waivers);
                    add_ids(&mut alt.rules, st.noted);
                    self.settle(i, *alt)
                }
                _ => st,
            },
            Mode::Warn if builtin >= Builtin::Enforcing => st,
            Mode::Observe if builtin == Builtin::Always => st,
            Mode::Warn => {
                st.drop_effects();
                if st.outcome != Outcome::Allow {
                    st.outcome = Outcome::Warn;
                }
                st
            }
            Mode::Observe => {
                st.drop_effects();
                st.outcome = Outcome::Allow;
                st
            }
        };

        let carries = matches!(enforced.outcome, Outcome::AllowWithTransform | Outcome::Reroute);
        let leaves = if carries { enforced.leaves } else { leaves };
        Draft {
            outcome: enforced.outcome,
            would_be,
            // `leaves` is set only from an honoured declassification.
            // `combine` puts the request's class back where nothing is
            // transformed.
            effective_class: leaves.unwrap_or(class),
            duties: if carries { enforced.duties } else { Duties::default() },
            reroute_to: enforced.reroute_to.filter(|_| enforced.outcome == Outcome::Reroute),
            rules: enforced.rules,
            waivers: enforced.waivers,
            not_lowered: enforced.not_lowered,
            // Only `observe` and `warn` let a transform or reroute go without it.
            would_be_effects: (would_be.carries() && !enforced.outcome.enforces()).then_some(carried),
        }
    }
}

impl Outcome {
    /// Whether the outcome can come with obligations or a target.
    fn carries(self) -> bool {
        matches!(self, Outcome::AllowWithTransform | Outcome::Reroute)
    }

    /// Whether it holds anything back; `allow` and `warn` do not.
    fn enforces(self) -> bool {
        self.restrictiveness() >= Outcome::AllowWithTransform.restrictiveness()
    }
}

/// Whether the transforms `st` calls for fail: an `allow-with-transform`
/// decision, or a reroute whose target transforms.
fn transform_fails(f: &Facts, st: &Stage) -> bool {
    f.transform_fails && (st.outcome == Outcome::AllowWithTransform || (st.outcome == Outcome::Reroute && !st.transforms.is_empty()))
}

/// The decision of one cell.
#[derive(Clone)]
struct Draft<'a> {
    outcome: Outcome,
    would_be: Outcome,
    effective_class: Class,
    duties: Duties,
    reroute_to: Option<&'a str>,
    rules: Vec<&'a str>,
    waivers: Vec<&'a str>,
    not_lowered: Unlowered,
    /// The target and obligations that `observe` or `warn` dropped.
    would_be_effects: Option<(Option<&'a str>, Duties)>,
}

/// The decisions of all cells as one.
struct Combined<'a> {
    draft: Draft<'a>,
    /// The targets and obligations that the mode dropped.
    effects: Option<(BTreeSet<&'a str>, Duties)>,
    /// Two cells reroute to different targets.
    conflict: bool,
}

impl Combined<'_> {
    /// Whether both decide the same: everything but the rules and waivers
    /// that are named for it.
    fn same_as(&self, o: &Combined) -> bool {
        let (a, b) = (&self.draft, &o.draft);
        (a.outcome, a.would_be, a.effective_class, a.reroute_to) == (b.outcome, b.would_be, b.effective_class, b.reroute_to)
            && a.duties == b.duties
            && self.effects == o.effects
    }
}

/// Combine the decisions of all cells: the most restrictive stands, and
/// among equals the later cell's with what the others require too. Before
/// AQ-02 the higher class's decision replaced the lower one whole, so a
/// detector that raised the class could drop a transform the lower class
/// required. Two reroutes to different targets cannot both be honoured and
/// deny (`aegisq.reroute-failed`), also where the mode only records it
/// (U10b-3).
fn combine<'a>(drafts: &[Draft<'a>]) -> Option<Combined<'a>> {
    let outcome = drafts.iter().map(|d| d.outcome).max_by_key(|o| o.restrictiveness())?;
    let would_be = drafts.iter().map(|d| d.would_be).max_by_key(|o| o.restrictiveness())?;
    let mut standing = drafts.iter().rev().filter(|d| d.outcome.restrictiveness() == outcome.restrictiveness());
    let mut d = standing.next()?.clone();
    let mut conflict = false;
    for lo in standing {
        conflict |= lo.reroute_to != d.reroute_to;
        d.duties.add(&lo.duties);
        add_ids(&mut d.rules, lo.rules.iter().copied());
        // Every waiver that changed one of the two is named (F16).
        add_ids(&mut d.waivers, lo.waivers.iter().copied());
        for (part, c) in &lo.not_lowered {
            d.not_lowered.entry(*part).or_default().extend(c.iter().cloned());
        }
    }
    d.would_be = would_be;
    d.would_be_effects = None;
    d.effective_class = match outcome {
        // The target was judged for the whole request ([`Cells::judge`]).
        Outcome::Reroute => d.effective_class,
        _ => drafts.iter().map(|d| d.effective_class).max()?,
    };
    // A decision that enforces something carries its own effects.
    let dropped = drafts.iter().filter(|x| !outcome.enforces() && x.would_be == would_be).filter_map(|x| x.would_be_effects.as_ref());
    let mut effects: Option<(BTreeSet<&str>, Duties)> = None;
    for (target, duties) in dropped {
        let (targets, all) = effects.get_or_insert_with(Default::default);
        targets.extend(*target);
        all.add(duties);
    }
    conflict |= effects.as_ref().is_some_and(|(targets, _)| targets.len() > 1);
    if conflict {
        effects = None;
        d.would_be = Outcome::Deny;
        if outcome.enforces() {
            d.outcome = Outcome::Deny;
            d.reroute_to = None;
            d.duties = Duties::default();
        }
        rule_first(&mut d.rules, REROUTE_FAILED);
    }
    Some(Combined { draft: d, effects, conflict })
}

/// Decide one request. `policy` is an org or effective data policy; one
/// without `default_class` classifies unbound data as `restricted`
/// (callers should refuse such a policy, as `policy test` does).
///
/// The request is decided in *cells*, and the most restrictive outcome
/// stands; among equals, the later cell's with the obligations of both
/// ([`combine`]).
///
/// **Every class.** A detector can raise the request's class (section 4.3),
/// and so can one more part, the session taint or an asserted label, and
/// flows need not be monotone in the class: a policy may allow
/// `confidential` data where it has no rule for `internal` data. So that none
/// of them loosens a decision or drops an obligation the other parts carried
/// (W1-19e, FORMAL_POLICY_SPEC FP-5, F16), the request is decided at every
/// class from the lowest that bindings, labels and `default_class` give a
/// part up to its class.
///
/// **Both policies.** An effective policy carries the org policy it was
/// resolved from ([`DataPolicy::org`]). The org policy decides the same
/// facts by its own classification, flows, waivers, limits and modes, and
/// its cells take part like the others: a project can therefore only add
/// restrictions, whatever its file says (S-11.6).
///
/// **One mode.** The mode in force is the strictest that any cell puts the
/// request in, and every cell is decided in it. A request is in a mode scope
/// for a class when it is decided at that class. Before, each cell kept a
/// mode of its own, and a decision could say `allow`, `would_be` `deny` and
/// `fail-closed` at once (adv-5 of U10).
///
/// `would_be` is the most restrictive over the cells as well. `class` is
/// always the request's class, and `effective_class` the highest class any
/// cell leaves the data at.
///
/// `waivers` names every waiver without which the decision would be another
/// (S-8.7): those of the cells that stand, and those of a cell that would
/// have changed the whole if it had been decided without waivers (U10b-2).
///
/// The work grows with the policy times the facts; for facts from outside
/// use [`Engine::evaluate_within`].
pub fn evaluate(policy: &DataPolicy, facts: &Facts) -> Decision {
    Engine::new(policy).evaluate(facts)
}

/// A decision would take more work than was left for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooMuchWork;

/// The decision function for one policy, prepared once for many requests.
pub struct Engine<'a> {
    /// The org policy of an effective policy, then the policy itself.
    layers: Vec<Layer<'a>>,
}

impl<'a> Engine<'a> {
    pub fn new(policy: &'a DataPolicy) -> Engine<'a> {
        let layers = policy.org.as_deref().into_iter().chain([policy]).map(|p| Layer {
            p,
            index: Index::new(&p.file.flow),
            categories: Categories::new(p),
        });
        Engine { layers: layers.collect() }
    }

    /// [`evaluate`] for this policy.
    pub fn evaluate(&self, facts: &Facts) -> Decision {
        self.decide(facts, &self.ask(facts))
    }

    /// [`evaluate`], when it takes at most `left` steps, which are then
    /// taken off; a step is a few nanoseconds. Each number is an upper bound
    /// worked out before the work it stands for is done (U10b-1): it depends
    /// on the policy and the facts alone, so the same input is always
    /// refused or never. The number of names that the classification copies
    /// is known when it has matched the bindings, one part after another, and
    /// is taken then (V9-1).
    pub fn evaluate_within(&self, facts: &Facts, left: &mut u64) -> Result<Decision, TooMuchWork> {
        let mut take = |steps: u64| left.checked_sub(steps).map(|l| *left = l).ok_or(TooMuchWork);
        take(self.layers.iter().map(|l| l.steps_to_classify(facts)).fold(0, u64::saturating_add))?;
        let requests = self.layers.iter().map(|l| classify(l.p, &l.categories, facts, &mut take)).collect::<Result<Vec<_>, _>>()?;
        take(self.layers.iter().zip(&requests).map(|(l, r)| l.steps_to_decide(r)).fold(0, u64::saturating_add))?;
        Ok(self.decide(facts, &self.asked(requests)))
    }

    fn ask(&self, facts: &Facts) -> Vec<Asked<'_>> {
        self.asked(self.layers.iter().map(|l| classify_all(l.p, &l.categories, facts)).collect())
    }

    fn asked(&self, requests: Vec<Request>) -> Vec<Asked<'_>> {
        let with_flows = requests.into_iter().enumerate();
        with_flows.map(|(n, r)| Asked { layers: &self.layers, layer: n, holds: Holds::new(&r, &self.layers[n].index), r }).collect()
    }

    fn decide(&self, facts: &Facts, asked: &[Asked]) -> Decision {
        let project = self.layers.last().and_then(|l| l.p.file.project.as_ref());
        let org = &asked[0];
        let modes: Vec<ModeAt> = asked
            .iter()
            .flat_map(|a| {
                let last = self.layers.len() - 1;
                let at = move |a: &Asked, k| mode_in_force(self.layers[a.layer].p, facts, &a.r, k, project.filter(|_| a.layer == last));
                // A hidden destination takes the org's mode scopes for it out
                // of the effective policy; the org's own answer still binds
                // (F5), also at a class that only the project gives the data.
                a.r.classes().flat_map(move |k| [at(a, k), at(org, k)])
            })
            .collect();
        let mode = modes.iter().map(|m| m.mode).max().unwrap_or(Mode::FailClosed);
        let mode_waivers: BTreeSet<&str> = modes.iter().filter(|m| m.unwaived > mode).filter_map(|m| m.waiver).collect();

        let mut cells = Cells::new(asked, &self.layers, facts, mode, true);
        let mut drafts = cells.decide_all();
        // `lowest <= class` always holds, so at least one cell was decided.
        let mut all = combine(&drafts).expect("a request is decided in at least one cell");
        if drafts.iter().any(|d| !d.waivers.is_empty()) {
            // What each cell would have decided without any waiver.
            let bare = Cells::new(asked, &self.layers, facts, mode, false).decide_all();
            let mut named = Vec::new();
            for (i, b) in bare.into_iter().enumerate().filter(|(i, _)| !drafts[*i].waivers.is_empty()).collect::<Vec<_>>() {
                let waived = std::mem::replace(&mut drafts[i], b);
                if combine(&drafts).is_some_and(|c| !c.same_as(&all)) {
                    add_ids(&mut named, waived.waivers.iter().copied());
                }
                drafts[i] = waived;
            }
            add_ids(&mut all.draft.waivers, named);
        }

        let mut exercised = Exercised::default();
        for c in &cells.cells {
            c.cx.used.flows.iter().for_each(|i| exercised.add(Kind::Flow, &c.cx.index.flows[i].id));
            c.cx.used.others.iter().for_each(|(k, id)| exercised.add(*k, id));
            // In `transform` mode what stands in for a deny decides too, with
            // the flows of its target (V9-4).
            let stands = |o: Outcome| o == all.draft.would_be || (o == all.draft.outcome && o.enforces());
            for i in c.cx.used.stands.iter().filter(|(o, _)| stands(*o)).flat_map(|(_, s)| s.iter()) {
                exercised.decided.insert(c.cx.index.flows[i].id.clone());
            }
        }
        mode_waivers.iter().for_each(|w| exercised.add(Kind::Waiver, w));
        if all.conflict {
            exercised.add(Kind::BuiltIn, REROUTE_FAILED);
        }
        let unmapped: BTreeSet<usize> = asked.iter().flat_map(|a| a.r.unmapped.iter().copied()).collect();
        let Combined { draft: mut d, effects, .. } = all;
        if !unmapped.is_empty() {
            exercised.add(Kind::BuiltIn, UNMAPPED_LABEL);
            d.rules.push(UNMAPPED_LABEL);
        }
        let waivers: BTreeSet<&str> = d.waivers.iter().copied().chain(mode_waivers).collect();
        let class = asked.iter().map(|a| a.r.class).max().unwrap_or(Class::Restricted);
        let strings = |l: BTreeSet<&str>| -> Vec<String> { l.into_iter().map(str::to_string).collect() };
        Decision {
            outcome: d.outcome,
            would_be: d.would_be,
            mode,
            class,
            effective_class: if d.outcome.carries() { d.effective_class } else { class },
            categories: strings(asked.iter().flat_map(|a| a.r.categories.iter().map(String::as_str)).collect()),
            transforms: d.duties.kinds(&self.layers),
            obligations: d.duties.obligations(&self.layers),
            reroute_to: d.reroute_to.map(str::to_string),
            rules: d.rules.into_iter().map(str::to_string).collect(),
            waivers: strings(waivers),
            not_lowered: d.not_lowered.into_iter().map(|(part, c)| NotLowered { part, categories: c.into_iter().collect() }).collect(),
            unmapped_labels: unmapped.into_iter().collect(),
            would_be_effects: effects
                .map(|(targets, duties)| Effects { reroute_to: strings(targets), obligations: duties.obligations(&self.layers) }),
            exercised,
        }
    }
}

/// The length of a list, and one for looking at it.
fn len<T>(l: &Option<Vec<T>>) -> u64 {
    1 + l.as_ref().map_or(0, |l| l.len() as u64)
}

impl Layer<'_> {
    /// An upper bound on the work of [`classify`] but for the names it
    /// copies: every value of a part's source is compared with every pattern
    /// of its key, and the numbers of what a binding or a detector adds are
    /// added to those of the part. Measured with 4,096
    /// patterns of 90 characters that fail late: 0.6 us for a value of two
    /// characters, 4 us for one of 254.
    fn steps_to_classify(&self, f: &Facts) -> u64 {
        const LITERAL: u64 = 8;
        const PATTERN: u64 = 128;
        const PATTERN_BYTE: u64 = 4;
        let file = &self.p.file;
        // The literals and the patterns of each key.
        let mut keys = [(0u64, 0u64); 9];
        for (n, (_, l)) in file.source.iter().flat_map(|b| b.matcher.keys().into_iter().enumerate()) {
            let (literals, patterns) = &mut keys[n];
            for g in l.iter().flatten() {
                *(if super::format::literal(g) { &mut *literals } else { &mut *patterns }) += 1;
            }
        }
        let words = self.categories.names.len() as u64 / 64 + 1;
        let each = (file.source.len() + file.detector.len()) as u64 * (2 + words) + 1;
        let mut steps = 0u64;
        for part in &f.parts {
            steps = steps.saturating_add(each + part.detections.len() as u64 * each);
            let values = part.source.iter().flat_map(|s| s.values().into_iter().zip(&keys));
            for (v, (literals, patterns)) in values.filter_map(|(v, k)| Some((v.as_ref()?, k))) {
                steps = steps.saturating_add(literals * LITERAL + patterns * (PATTERN + PATTERN_BYTE * v.len() as u64));
            }
        }
        steps
    }

    /// An upper bound on the work of deciding `r` by this policy, in steps:
    /// words of a set of flows, and values of a list.
    fn steps_to_decide(&self, r: &Request) -> u64 {
        let file = &self.p.file;
        let words = self.index.flows.len() as u64 / 64 + 1;
        let shapes: HashSet<&ClassifiedPart> = r.parts.iter().collect();
        let (mut views, mut asked) = (0, 0);
        for p in &shapes {
            views += p.views.len() as u64 + 1;
            asked += p.views.iter().map(|v| (v.categories.len() + p.sources.len() + 1) as u64).sum::<u64>();
        }
        let lists: u64 = file.flow.iter().map(|f| len(&f.matcher.categories) + len(&f.matcher.source) + len(&f.matcher.detected)).sum();
        let holds = views * (lists + 4 * words) + 2 * asked * words;

        // One stage: the flows, whatever each view asks (coverage, waivers'
        // reach, and the class lowered here and for a reroute), the
        // obligations, the waivers and the limits.
        let flows: u64 = file.flow.iter().map(|f| len(&f.matcher.destination) + 8).sum();
        let grants: u64 =
            file.waiver.iter().map(|w| len(&w.grant.destination) + len(&w.grant.categories) * r.categories.len() as u64 + 8).sum();
        let limits: u64 =
            file.limit.iter().map(|l| len(&l.matcher.destination) + len(&l.matcher.categories) + 8 + file.waiver.len() as u64).sum();
        let lapsing = file.flow.iter().filter(|f| f.require.is_some()).count() as u64 + 1;
        let stage = flows + 6 * asked * words + 4 * r.parts.len() as u64 * words + grants * lapsing + limits;
        // A cell asks about its destination and at most three targets (its
        // rule's, its alternative's, the kill switch's), and each target is
        // judged in every cell.
        let targets: HashSet<&str> = file
            .flow
            .iter()
            .filter_map(|f| f.reroute_to.as_deref())
            .chain(file.limit.iter().filter_map(|l| l.reroute_to.as_deref()))
            .chain(file.kill_switch.iter().flat_map(|k| k.fallback.iter().flatten()).map(|(_, t)| t.as_str()))
            .collect();
        let cells = r.classes().count() as u64;
        let stages = cells * (1 + (targets.len() as u64).min(6 * cells));
        let runs = if file.waiver.is_empty() { 1 } else { 2 };
        let modes = file.mode.iter().flat_map(|m| m.scopes.iter().flatten()).count() as u64 + grants;

        // The obligations as they are written out.
        let transforms: u64 = file.flow.iter().filter_map(|f| f.transform.as_ref()).map(|t| 8 + len(&t.categories)).sum();
        holds
            .saturating_add(stage.saturating_mul(stages * runs))
            .saturating_add(2 * cells * modes)
            .saturating_add(2 * r.parts.len() as u64 * transforms)
    }
}
