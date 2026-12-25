//! Org -> project inheritance of the unified data policy: `aegisq policy
//! resolve` (docs/design/data-policy.md sections 6 and 14; docs/PLAN_2.0.md
//! W1-05-policy-resolve). Experimental and UNREVIEWED; a G-SEC path, because
//! a resolver bug silently loosens a project (threat rows P24 and G9).
//!
//! [`resolve`] takes the bytes of an org policy and of a project policy that
//! pins the org's SHA-256 in `extends`, and writes one **effective policy**:
//! a document of `level = "effective"` with the project's tightenings applied
//! to the org policy and the SHA-256 of both files in `resolved_from`, with
//! the org file itself, word for word (`resolved_from.parent`). The
//! parent is the file the caller read; nothing is fetched. The output is a
//! pure function of the two inputs, so the effective policy and its SHA-256
//! are byte-identical across runs and machines.
//!
//! **What keeps a project from loosening its org (P24, G9).** The decision
//! engine, not the checks below: it decides every request by the carried
//! org policy as well as by the merged one, and the most restrictive
//! decision stands with the obligations of both ([`engine::evaluate`],
//! FORMAL_POLICY_SPEC S-11.6). The checks tell an author early that a
//! change would weaken the org's rules, and where. They are **not
//! complete**: the review of 2026-12-23 found changes they accept whose
//! merged rules alone are looser than the org's (a deny replaced in
//! `transform` mode, data brought into a waiver's reach or out of a limit,
//! requests of several parts, a redaction narrowed or a reroute moved by a
//! class raise, a deny that two conflicting reroutes make). Such a change
//! resolves and has no loosening effect.
//!
//! Nothing is resolved unless every check passes; every refusal is reported
//! at once. The checks are in two layers.
//!
//! **The closed list (section 6.2).** A project may only use the elements
//! the design's table lists, in the direction it lists: raise
//! `default_class`; add categories; add source bindings and raise bound
//! classes; map labels to higher classes; raise a detector's `raises_to` and
//! add categories; narrow a destination (`deployments`, `endpoints`,
//! `tls.server_names` to subsets, `review_by` earlier, every other attribute
//! unchanged) or hide one with `hide_destinations`; add flows; raise modes;
//! lower velocity limits and add `deny` or `warn` limits (a `reroute` limit
//! made `deny` loses its `reroute_to`, PR-policy-engine-4); make a kill-switch
//! fallback `deny`; lengthen Mosca times, raise the TLS minimum, narrow the
//! TLS groups and add `deny` crypto rules. Anything else is refused,
//! including `[class]`, `[discovery]`, `labels.label_asserters` (removing an
//! asserter removes a class raise, which can lower an outcome), a flow with
//! `declassifies_to`, a new destination, and `[crypto]` thresholds, scopes
//! and CRQC curves. A destination that any org flow or limit reroutes to,
//! or that the org kill switch falls back to, cannot be hidden. Waivers and
//! kill-switch operators in a project file are already refused by the
//! parser (P25, G10).
//!
//! **Outcomes, not syntax.** For the facts the search builds, the merged
//! decision must be at least as restrictive as the org's (`deny > reroute >
//! allow-with-transform > warn > allow`, and no matching flow is `deny`).
//! Between two `allow-with-transform` decisions, the later one must apply
//! every transform kind the earlier one did (PR-policy-design-2). Two checks
//! look for a counterexample, each for one view of one part, on the flows'
//! own outcome (before reroute targets, waivers, limits and modes):
//!
//! * *Coverage.* With the same classified facts, the effective flows decide
//!   at least as restrictively as the org's flows, on every date (a
//!   destination whose declaration lapses earlier in the effective policy is
//!   checked in each window). In practice: a project's non-deny flow must
//!   only match cells some org flow already decides, since otherwise it
//!   turns the org's default deny into something weaker.
//! * *Classification.* A project changes how data is classified only by
//!   raising: each change maps facts `F` to `T(F)` with a class floor and
//!   added categories or source ids. For each change, the effective flows
//!   must decide `T(F)` at least as restrictively as `F`, for every `F`. A
//!   higher class is not always a stricter outcome: in an org that reroutes
//!   `restricted` data to an internal model but has no rule for
//!   `confidential` data to some destination, raising `default_class` to
//!   `restricted` turns a default deny into a reroute, and is refused.
//!   A new binding must assign at least the class of every org binding it
//!   may overlap and, unless an org binding covers it, at least the
//!   effective `default_class` (the class the org would have assigned).
//!   A change that moves data out of a class-keyed mode scope or velocity
//!   limit, or into a class a waiver may loosen and the old class it may
//!   not, or that gives categories to data the org gives none when a
//!   waiver that does not name `uncategorised` reaches them (W1-19d: such
//!   a grant does not reach uncategorised content, so the change moves the
//!   data into it), is refused as well (`classification-leaves-scope`,
//!   `classification-leaves-limit`, `classification-enters-waiver`;
//!   PR-policy-engine-1 and -2): the flows do not decide those, so the
//!   outcome comparison would not see them.
//!
//! The fact model is the
//! one of section 3 with these semantics, which the decision engine (W1-06)
//! must share: a flow key left out matches anything; a list matches when the
//! fact's value is in it (class, destination, with `*external` for every
//! destination whose kind is not `internal-model`, operation) or when the
//! fact's set shares a value with it (categories, sources, detections); a
//! data part's class is the maximum of its bindings, label and detector
//! raises, with `default_class` only when no binding or label applies; a
//! flow whose `require`, or whose class's own `require` (section 5.4), is
//! not met denies; a permissive decision stands only when every category
//! of the request is covered by a matching flow of that outcome (for a
//! transform, by its `transform.categories` too), and every source and
//! detection by a matching permissive flow that names it or leaves its
//! list out, otherwise the request falls to the default deny
//! (PR-policy-design-1, W1-19a); every request carries a category, the
//! built-in `uncategorised` for content that gets no other, which only a
//! flow whose `match.categories` names it covers (W1-19c: a flow without
//! `match.categories` matches it but does not cover it, so the candidate
//! categories always include it beside the one that stands for every
//! unnamed category); the transforms of every
//! matching transform flow are combined (drop-field, then redact); and a
//! reroute takes the target's decision with its transforms
//! (PR-policy-design-3). [`reference_decision`] is that model on one set of
//! facts. Since W1-19e the engine covers each data part on its own
//! (data-policy.md 5.3, "Coverage per data part"); [`reference_decision_parts`]
//! is the model per part, and tests check that the engine decides the same
//! on generated facts. The search below treats one set of facts as one
//! view of one part, on which the per-part rule is this combined rule (a
//! matching reroute flow matches the view); its candidate sources always
//! include [`engine::UNBOUND_SOURCE`], and a new binding no org binding
//! covers may take it away (as with `uncategorised`). A detector's
//! categories are a view of their own and never take `uncategorised`
//! away. Multi-part requests are not searched. A change of classes can
//! loosen one although it loosens none of its parts (the class it takes out
//! of the range was the one that denied another part); the org's own
//! decision holds there.
//!
//! Coverage makes matching non-monotone in the category, source and
//! detection sets (one more value can turn an allow into a deny), so the
//! search builds candidate facts from certificates rather than one witness
//! value per list: a witness for what the later side decides (the values
//! of one of its flows, or one value of a dimension that its permissive
//! flows may leave uncovered: a named one, or one that stands for every
//! unnamed one), at least one category, plus, for the earlier side, either
//! a witness of one restrictive flow or a covering: covering flows chosen
//! one uncovered value at a time, each with the witness values that make
//! it match, which must be covered in turn. Most counterexamples are made of
//! such values; one that needs two witnesses on the earlier side (two
//! reroutes that conflict) is not, so the search is not exact. A
//! project binding or detector that gives categories to data the org gives
//! none is checked both with and without `uncategorised` after the change,
//! since that data may have been the request's only uncategorised part.
//! The search is bounded by [`MAX_CHECK_STEPS`]: a
//! pair of policies too large to check is refused, never resolved
//! unchecked. Built-in
//! invariants (credential egress, kill switch, unknown destination, TEE) are
//! left out of the comparison: they only add denies, on both sides alike.
//!
//! In the effective policy the org's entries come first, in file order,
//! with the project's overrides in place and its additions after them.
//! Hidden destinations are removed with every org reference to them; org
//! waivers scoped to another project are left out. Every message is built
//! from validated ids, names and fixed text.

use super::engine;
use super::format::{
    self, literal, Class, Crypto, DataPolicy, Destination, Document, Flow, FlowMatch, FormatError, Globs, Level, Mode, ModeScope, OnExceed,
    Operation, PolicyFile, SourceMatch, TlsVersion, TransformKind, EXTERNAL_SET, UNCATEGORISED_CATEGORY,
};
use crate::rules::Action;
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use time::Date;

/// The checks of the merged policy stop, and the pair is refused, after
/// this many steps. One step is about one flow evaluation; every loop
/// whose length the policies choose counts its work (FP-7). Before FP-7 the
/// limit was 50 million flow evaluations with the rest uncounted.
pub const MAX_CHECK_STEPS: u64 = 100_000_000;

/// How many listed values a flow evaluation may compare for one more step.
const VALUES_PER_STEP: u64 = 32;

/// The steps one candidate set of facts costs to build and look up, beside
/// the flow evaluations of deciding it.
const CANDIDATE_STEPS: u64 = 16;

/// The first lines of every effective policy.
pub const EFFECTIVE_HEADER: &str = "# Effective data policy written by `aegisq policy resolve` (experimental, UNREVIEWED).\n\
# Do not edit it: resolve the org and project files again. resolved_from names their SHA-256.\n";

const OPERATIONS: [Operation; 5] =
    [Operation::LlmChat, Operation::LlmEmbed, Operation::McpToolCall, Operation::ToolResult, Operation::RagRetrieve];

/// One reason a project cannot be resolved against its org.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// A stable kebab-case code, such as `binding-below-default`.
    pub code: &'static str,
    /// The element of the project policy, such as `source 'x'`.
    pub location: String,
    pub message: String,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}: {}", self.code, self.location, self.message)
    }
}

/// Why nothing was resolved. Every variant is an exit-2 error in the CLI.
#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    #[error("org policy: {0}")]
    Parent(FormatError),
    #[error("project policy: {0}")]
    Child(FormatError),
    #[error("the parent must be an org data policy (kind = \"aegisq-policy\", level = \"org\")")]
    ParentNotOrg,
    #[error("the child must be a project data policy (kind = \"aegisq-policy\", level = \"project\")")]
    ChildNotProject,
    #[error("the org policy's SHA-256 is {actual}, but the project pins {expected} in extends.sha256; nothing was resolved")]
    ParentDigest { expected: String, actual: String },
    #[error("the org policy sets no default_class, so what a project binding replaces cannot be judged; nothing was resolved")]
    NoDefaultClass,
    #[error("the project policy goes beyond what its org policy allows; nothing was resolved:\n{}", list(.0))]
    Refused(Vec<Refusal>),
    #[error("the policies are too large to check every outcome (more than {MAX_CHECK_STEPS} steps); nothing was resolved")]
    TooComplex,
    #[error("the org and project policies together do not make a valid effective policy ({0}); nothing was resolved")]
    Merged(FormatError),
    #[error("internal error: the effective policy does not load ({0}); nothing was written")]
    Internal(String),
}

fn list(r: &[Refusal]) -> String {
    r.iter().map(|r| format!("  {r}")).collect::<Vec<_>>().join("\n")
}

/// A resolved project.
#[derive(Debug)]
pub struct Resolved {
    /// The effective policy, as written.
    pub text: String,
    /// Lower-case hex SHA-256 of `text`.
    pub sha256: String,
    /// `text`, parsed back.
    pub policy: Box<DataPolicy>,
    pub parent_sha256: String,
    pub child_sha256: String,
}

/// Resolve the project policy `child` against the org policy `parent` (the
/// bytes of each file, as read).
pub fn resolve(parent: &[u8], child: &[u8]) -> Result<Resolved, ResolveError> {
    let (p, c) = load(parent, child)?;
    let expected = c.extends_sha256().unwrap_or_default();
    if expected != p.sha256 {
        return Err(ResolveError::ParentDigest { expected, actual: p.sha256.clone() });
    }
    resolve_loaded(parent, &p, child, &c)
}

/// [`resolve`] without the `extends.sha256` pin, for the fuzz target only:
/// a fuzzer cannot produce a matching digest.
#[doc(hidden)]
pub fn resolve_unpinned(parent: &[u8], child: &[u8]) -> Result<Resolved, ResolveError> {
    let (p, c) = load(parent, child)?;
    resolve_loaded(parent, &p, child, &c)
}

fn load(parent: &[u8], child: &[u8]) -> Result<(Box<DataPolicy>, Box<DataPolicy>), ResolveError> {
    let p = match format::parse(parent).map_err(ResolveError::Parent)? {
        Document::Policy(p) if p.level() == Level::Org => p,
        _ => return Err(ResolveError::ParentNotOrg),
    };
    let c = match format::parse(child).map_err(ResolveError::Child)? {
        Document::Policy(c) if c.level() == Level::Project => c,
        _ => return Err(ResolveError::ChildNotProject),
    };
    Ok((p, c))
}

fn resolve_loaded(parent: &[u8], p: &DataPolicy, child: &[u8], c: &DataPolicy) -> Result<Resolved, ResolveError> {
    let Some(org_default) = p.file.default_class else { return Err(ResolveError::NoDefaultClass) };
    let default = c.file.default_class.map_or(org_default, |d| d.max(org_default));
    let mut refusals = Vec::new();
    let mut checker = Checker { steps: 0 };
    checker.compare_globs(p, c)?;
    closed_list(p, c, default, &mut refusals);
    if !refusals.is_empty() {
        return Err(ResolveError::Refused(refusals));
    }

    // The parser has accepted both files, so both are UTF-8 TOML tables.
    let table = |b: &[u8]| -> Result<toml::Table, ResolveError> {
        let text = std::str::from_utf8(b).map_err(|e| ResolveError::Internal(e.to_string()))?;
        toml::from_str(text).map_err(|e| ResolveError::Internal(e.to_string()))
    };
    let org_text = std::str::from_utf8(parent).map_err(|e| ResolveError::Internal(e.to_string()))?;
    let effective = merge(table(parent)?, org_text, &table(child)?, p, c, default);
    let body = toml::to_string(&effective).map_err(|e| ResolveError::Internal(e.to_string()))?;
    let text = format!("{EFFECTIVE_HEADER}{body}");
    let e = match format::parse(text.as_bytes()) {
        Ok(Document::Policy(e)) if e.level() == Level::Effective => e,
        Ok(_) => return Err(ResolveError::Internal("not an effective data policy".into())),
        // Each file is within the limits of a policy; both together need not
        // be (4096 flows, 64 categories and so on).
        Err(err) => return Err(ResolveError::Merged(err)),
    };

    flows_enter_waivers(&mut checker, p, c, &e, &mut refusals)?;
    checker.outcomes(p, c, &e, &mut refusals)?;
    if !refusals.is_empty() {
        return Err(ResolveError::Refused(refusals));
    }
    Ok(Resolved { sha256: e.sha256.clone(), text, policy: e, parent_sha256: p.sha256.clone(), child_sha256: c.sha256.clone() })
}

// ---------------------------------------------------------------------------
// The closed list

fn refuse(out: &mut Vec<Refusal>, code: &'static str, location: impl Into<String>, message: impl Into<String>) {
    out.push(Refusal { code, location: location.into(), message: message.into() });
}

/// Destinations the org reroutes to or falls back to: never hidden.
fn protected(p: &DataPolicy) -> BTreeSet<&str> {
    let mut out = BTreeSet::new();
    out.extend(p.file.flow.iter().filter_map(|f| f.reroute_to.as_deref()));
    out.extend(p.file.limit.iter().filter_map(|l| l.reroute_to.as_deref()));
    if let Some(k) = &p.file.kill_switch {
        out.extend(k.fallback.iter().flatten().map(|(_, t)| t.as_str()).filter(|t| *t != "deny"));
    }
    out
}

fn as_set<T: Ord + Clone>(v: &Option<Vec<T>>) -> Option<BTreeSet<T>> {
    v.as_ref().map(|v| v.iter().cloned().collect())
}

fn mode_label(m: Option<Mode>) -> &'static str {
    m.unwrap_or(Mode::Observe).label()
}

fn tls_rank(v: TlsVersion) -> u8 {
    match v {
        TlsVersion::V1_2 => 2,
        TlsVersion::V1_3 => 3,
    }
}

/// The org's fallback while a switch is active for `key` (a destination id
/// or `default`).
fn fallback_of<'a>(p: &'a DataPolicy, key: &str) -> &'a str {
    let fb = p.file.kill_switch.as_ref().and_then(|k| k.fallback.as_ref());
    fb.and_then(|m| m.get(key).or_else(|| m.get("default"))).map_or("deny", String::as_str)
}

fn closed_list(p: &DataPolicy, c: &DataPolicy, default: Class, out: &mut Vec<Refusal>) {
    let f = &c.file;
    let org_default = p.file.default_class.unwrap_or(Class::Restricted);

    if Class::ALL.iter().any(|k| f.class.get(*k).is_some()) {
        refuse(out, "org-only-element", "class", "class settings belong to the org policy");
    }
    if f.discovery.is_some() {
        refuse(out, "org-only-element", "discovery", "discovery settings belong to the org policy");
    }
    if let Some(d) = f.default_class {
        if d < org_default {
            refuse(
                out,
                "default-class-lowered",
                "default_class",
                format!("{} is below the org's {}; a project may only raise it", d.label(), org_default.label()),
            );
        }
    }

    // Destinations: hide, narrow, never add.
    let hidden: BTreeSet<&str> = f.hide_destinations.iter().flatten().map(String::as_str).collect();
    let keep = protected(p);
    for h in &hidden {
        if p.destination(h).is_none() {
            refuse(out, "unknown-destination", "hide_destinations", format!("destination '{h}' is not declared by the org"));
        } else if keep.contains(h) {
            refuse(
                out,
                "hidden-protected-destination",
                "hide_destinations",
                format!("destination '{h}' is an org reroute or kill-switch fallback target and cannot be hidden"),
            );
        }
    }
    for d in &f.destination {
        let loc = format!("destination '{}'", d.id);
        let Some(o) = p.destination(&d.id) else {
            refuse(out, "new-destination", loc, "a project cannot add a destination (new egress); the org declares destinations");
            continue;
        };
        if hidden.contains(d.id.as_str()) {
            refuse(out, "hidden-and-narrowed", &loc, "a destination is either hidden or narrowed, not both");
        }
        narrow_destination(o, d, &loc, out);
    }
    let visible = |id: &str| id == EXTERNAL_SET || (p.destination(id).is_some() && !hidden.contains(id));
    let refs = |loc: String, ids: &mut dyn Iterator<Item = &String>, out: &mut Vec<Refusal>| {
        for id in ids {
            if !visible(id) {
                refuse(out, "unknown-destination", &loc, format!("destination '{id}' is not an org destination this project keeps"));
            }
        }
    };

    // Classification: categories, labels, sources, detectors.
    if f.labels.as_ref().is_some_and(|l| l.label_asserters.is_some()) {
        refuse(
            out,
            "org-only-element",
            "labels.label_asserters",
            "label asserters belong to the org policy (removing one removes a class raise, which can lower an outcome)",
        );
    }
    let org_map = p.file.labels.as_ref().and_then(|l| l.map.as_ref());
    for (label, class) in f.labels.iter().flat_map(|l| l.map.iter().flatten()) {
        // Label values are not shown: only their position in the map.
        match org_map.and_then(|m| m.get(label)) {
            Some(o) if class < o => refuse(
                out,
                "label-lowered",
                "labels.map",
                format!("a label the org maps to {} is mapped to {}; a project may only raise it", o.label(), class.label()),
            ),
            // P0Ab-11: until the org names the label, its data is restricted.
            None if *class < Class::Restricted => refuse(
                out,
                "label-lowered",
                "labels.map",
                format!(
                    "a label the org does not map is mapped to {}; data with such a label is restricted, and only the org can say that it is less",
                    class.label()
                ),
            ),
            _ => {}
        }
    }
    for s in &f.source {
        let loc = format!("source '{}'", s.id);
        if let Some(o) = p.file.source.iter().find(|o| o.id == s.id) {
            let same = o.matcher.keys().iter().zip(s.matcher.keys().iter()).all(|((_, a), (_, b))| as_set(a) == as_set(b));
            if !same {
                refuse(out, "binding-match-changed", &loc, "a binding with an org id keeps the org's match; give a new id for new sources");
            }
            if s.class < o.class {
                refuse(
                    out,
                    "binding-lowered",
                    &loc,
                    format!("the org binds it to {}; a project may only raise it (here {})", o.class.label(), s.class.label()),
                );
            }
            let had: BTreeSet<&String> = o.categories.iter().flatten().collect();
            if !had.iter().all(|k| s.categories.iter().flatten().any(|x| x == *k)) {
                refuse(out, "binding-categories-removed", &loc, "a project may add categories to an org binding, not remove them");
            }
            continue;
        }
        for o in p.file.source.iter().filter(|o| overlaps(&o.matcher, &s.matcher)) {
            if s.class < o.class {
                refuse(
                    out,
                    "binding-below-parent",
                    &loc,
                    format!(
                        "it may match sources the org binds to {} in source '{}', and assigns {}",
                        o.class.label(),
                        o.id,
                        s.class.label()
                    ),
                );
            }
        }
        if s.class < default && !p.file.source.iter().any(|o| covers(&p.globs, &o.matcher, &s.matcher)) {
            refuse(
                out,
                "binding-below-default",
                &loc,
                format!(
                    "it assigns {} to sources no org binding covers, which the org classifies as default_class {}",
                    s.class.label(),
                    default.label()
                ),
            );
        }
    }
    for d in &f.detector {
        let loc = format!("detector '{}'", d.name);
        if let Some(o) = p.file.detector.iter().find(|o| o.name == d.name) {
            if d.raises_to < o.raises_to {
                refuse(
                    out,
                    "detector-lowered",
                    &loc,
                    format!("the org raises to {}; a project may only raise it (here {})", o.raises_to.label(), d.raises_to.label()),
                );
            }
            if !o.adds.iter().flatten().all(|k| d.adds.iter().flatten().any(|x| x == k)) {
                refuse(out, "detector-categories-removed", &loc, "a project may add categories to an org detector, not remove them");
            }
        }
    }

    // Flows.
    let org_flows: BTreeSet<&str> = p.file.flow.iter().map(|x| x.id.as_str()).collect();
    for fl in &f.flow {
        let loc = format!("flow '{}'", fl.id);
        if org_flows.contains(fl.id.as_str()) {
            refuse(out, "duplicate-flow", &loc, "the org has a flow with this id; a project adds flows and cannot replace the org's");
        }
        if fl.declassifies_to.is_some() {
            refuse(out, "declassification", &loc, "declassifies_to lowers a class; only the org policy may declassify");
        }
        refs(loc, &mut fl.matcher.destination.iter().flatten().chain(fl.reroute_to.iter()), out);
    }

    // Modes.
    let org_mode = p.file.mode.as_ref();
    let org_default_mode = org_mode.and_then(|m| m.default).unwrap_or(Mode::Observe);
    if let Some(m) = &f.mode {
        if let Some(d) = m.default {
            if d < org_default_mode {
                refuse(
                    out,
                    "mode-lowered",
                    "mode.default",
                    format!("{} is below the org's {}; a project may only raise it", d.label(), mode_label(Some(org_default_mode))),
                );
            }
        }
        for (i, s) in m.scopes.iter().flatten().enumerate() {
            let loc = format!("mode.scopes[{i}]");
            let floor = org_mode
                .and_then(|m| m.scopes.as_ref())
                .into_iter()
                .flatten()
                .filter(|o| scopes_overlap(o, s))
                .map(|o| o.mode)
                .fold(org_default_mode, Mode::max);
            if s.mode < floor {
                refuse(
                    out,
                    "mode-lowered",
                    &loc,
                    format!("{} is below {}, the org's mode for requests this scope may cover", s.mode.label(), floor.label()),
                );
            }
            refs(loc, &mut s.destination.iter(), out);
        }
    }

    // Limits.
    for l in &f.limit {
        let loc = format!("limit '{}'", l.id);
        refs(loc.clone(), &mut l.matcher.destination.iter().flatten().chain(l.reroute_to.iter()), out);
        let Some(o) = p.file.limit.iter().find(|o| o.id == l.id) else {
            if !matches!(l.on_exceed, OnExceed::Deny | OnExceed::Warn) {
                refuse(out, "limit-action", &loc, "a new project limit may deny or warn; reroute and kill belong to the org");
            }
            continue;
        };
        let (a, b) = (&o.matcher, &l.matcher);
        if as_set(&a.class) != as_set(&b.class)
            || as_set(&a.categories) != as_set(&b.categories)
            || as_set(&a.destination) != as_set(&b.destination)
            || as_set(&a.operation) != as_set(&b.operation)
            || o.window != l.window
        {
            refuse(out, "limit-changed", &loc, "a limit with an org id keeps the org's match and window and may only lower its maxima");
        }
        let stricter = l.on_exceed == o.on_exceed && l.reroute_to == o.reroute_to
            || (l.on_exceed == OnExceed::Deny && matches!(o.on_exceed, OnExceed::Warn | OnExceed::Reroute));
        if !stricter {
            refuse(out, "limit-action", &loc, "on_exceed may stay as the org sets it or become deny (from warn or reroute)");
        }
        let raised = [
            ("max_distinct_entities", o.max_distinct_entities, l.max_distinct_entities),
            ("max_requests", o.max_requests, l.max_requests),
            ("max_bytes", o.max_bytes.map(|b| b.0), l.max_bytes.map(|b| b.0)),
            ("max_tool_calls", o.max_tool_calls, l.max_tool_calls),
        ];
        for (key, org, mine) in raised {
            if let (Some(org), Some(mine)) = (org, mine) {
                if mine > org {
                    refuse(out, "limit-raised", &loc, format!("{key} {mine} is above the org's {org}; a project may only lower it"));
                }
            }
        }
    }

    // Kill switch.
    for (key, target) in f.kill_switch.iter().flat_map(|k| k.fallback.iter().flatten()) {
        let loc = format!("kill_switch.fallback.{key}");
        if key != "default" {
            refs(loc.clone(), &mut std::iter::once(key), out);
        }
        let org = fallback_of(p, key);
        if target != "deny" && target != org {
            refuse(
                out,
                "fallback-loosened",
                &loc,
                format!("the org falls back to '{org}'; a project may keep that or make it deny, here '{target}'"),
            );
        }
    }

    // Crypto posture.
    if let Some(k) = &f.crypto {
        if k.thresholds.is_some() || k.scope.is_some() {
            refuse(out, "org-only-element", "crypto", "crypto thresholds and scopes belong to the org policy");
        }
        if let Some(m) = &k.mosca {
            if m.crqc_cdf.is_some() {
                refuse(out, "org-only-element", "crypto.mosca.crqc_cdf", "the CRQC curve belongs to the org policy");
            }
            let om = p.file.crypto.as_ref().and_then(|c| c.mosca.as_ref());
            let pairs = [
                ("data_lifetime_years", om.and_then(|o| o.data_lifetime_years), m.data_lifetime_years),
                ("migration_years", om.and_then(|o| o.migration_years), m.migration_years),
                ("signature_validity_years", om.and_then(|o| o.signature_validity_years), m.signature_validity_years),
            ];
            for (key, org, mine) in pairs {
                match (org, mine) {
                    (_, None) => {}
                    (Some(org), Some(mine)) if mine >= org => {}
                    (Some(_), Some(_)) => {
                        refuse(out, "crypto-loosened", format!("crypto.mosca.{key}"), "a project may only lengthen the org's Mosca times")
                    }
                    (None, Some(_)) => refuse(
                        out,
                        "crypto-loosened",
                        format!("crypto.mosca.{key}"),
                        "the org does not set it, so a project value cannot be judged against the default",
                    ),
                }
            }
        }
        if let Some(t) = &k.tls {
            let ot = p.file.crypto.as_ref().and_then(|c| c.tls.as_ref());
            if let Some(v) = t.min_version {
                let org = ot.and_then(|o| o.min_version);
                if v != TlsVersion::V1_3 && org.is_none_or(|o| tls_rank(v) < tls_rank(o)) {
                    refuse(out, "crypto-loosened", "crypto.tls.min_version", "a project may only raise the org's TLS minimum");
                }
            }
            if let Some(g) = &t.allowed_groups {
                let ok = ot.and_then(|o| o.allowed_groups.as_ref()).is_some_and(|og| g.iter().all(|x| og.contains(x)));
                if !ok {
                    refuse(out, "crypto-loosened", "crypto.tls.allowed_groups", "a project may only narrow the org's allowed TLS groups");
                }
            }
        }
    }
    if let Some(rules) = &c.crypto_rules {
        let org_ids: BTreeSet<&str> = p.crypto_rules.iter().flat_map(|r| r.rules().iter()).map(|r| r.id.as_str()).collect();
        for r in rules.rules() {
            let loc = format!("crypto.rule '{}'", r.id);
            if r.action != Action::Deny {
                refuse(out, "crypto-waiver", &loc, "a project may add deny rules; a waive rule loosens the org's crypto rules");
            }
            if org_ids.contains(r.id.as_str()) {
                refuse(out, "duplicate-rule", &loc, "the org has a crypto rule with this id");
            }
        }
    }
}

/// Where `f`, an effective policy file, holds what no resolution of the org
/// policy `p` can write, in the settings that only this half of the file
/// gives: the engine decides by both halves, but nothing compares a
/// destination, the crypto settings or the kill switch's operators again.
pub(super) fn beyond_org(p: &DataPolicy, f: &PolicyFile) -> Vec<Refusal> {
    let mut out = Vec::new();
    let o = &p.file;
    let mut same = |same: bool, what: &str| {
        if !same {
            refuse(&mut out, "org-only-element", what, "it is not what the org policy says");
        }
    };
    same(f.class == o.class, "class");
    same(f.discovery == o.discovery, "discovery");
    let detected_by = |f: &PolicyFile| f.categories.as_ref().and_then(|c| c.detected_by.clone()).unwrap_or_default();
    same(detected_by(f) == detected_by(o), "categories.detected_by");
    let asserters = |f: &PolicyFile| as_set(&f.labels.as_ref().and_then(|l| l.label_asserters.clone())).unwrap_or_default();
    same(asserters(f) == asserters(o), "labels.label_asserters");
    let operators = |f: &PolicyFile| as_set(&f.kill_switch.as_ref().and_then(|k| k.operators.clone())).unwrap_or_default();
    same(operators(f) == operators(o), "kill_switch.operators");
    let (none, mine) = (Crypto::default(), f.crypto.as_ref());
    let (mine, org) = (mine.unwrap_or(&none), o.crypto.as_ref().unwrap_or(&none));
    same(mine.thresholds == org.thresholds, "crypto.thresholds");
    same(mine.scope == org.scope, "crypto.scope");
    let mosca = |c: &Crypto| {
        let m = c.mosca.as_ref();
        [m.and_then(|m| m.data_lifetime_years), m.and_then(|m| m.migration_years), m.and_then(|m| m.signature_validity_years)]
    };
    let curve = |c: &Crypto| c.mosca.as_ref().and_then(|m| m.crqc_cdf.clone());
    // A project may lengthen the times the org sets.
    let longer = mosca(org).iter().zip(mosca(mine)).all(|(o, m)| match (o, m) {
        (Some(o), Some(m)) => m >= *o,
        (o, m) => o.is_none() && m.is_none(),
    });
    same(longer && curve(mine) == curve(org), "crypto.mosca");
    let tls = |c: &Crypto| (c.tls.as_ref().and_then(|t| t.min_version), c.tls.as_ref().and_then(|t| t.allowed_groups.clone()));
    let ((mv, mg), (ov, og)) = (tls(mine), tls(org));
    let version = match (ov, mv) {
        (Some(o), Some(m)) => tls_rank(m) >= tls_rank(o),
        (o, m) => o.is_none() && m.is_none_or(|m| m == TlsVersion::V1_3),
    };
    let groups = match (&og, &mg) {
        (Some(o), Some(m)) => m.iter().all(|g| o.contains(g)),
        (o, m) => o.is_none() && m.is_none(),
    };
    same(version && groups, "crypto.tls");
    let rules = |c: &Crypto| c.rule.clone().unwrap_or_default();
    let (ours, theirs) = (rules(mine), rules(org));
    let added = ours.get(theirs.len()..).unwrap_or_default();
    let denies = |r: &toml::Table| r.get("action").is_none_or(|a| a.as_str() == Some("deny"));
    same(ours.starts_with(&theirs) && added.iter().all(denies), "crypto.rule");

    let default = o.default_class.unwrap_or(Class::Restricted);
    if f.default_class.is_some_and(|d| d < default) {
        refuse(&mut out, "default-class-lowered", "default_class", "it is below the org's");
    }
    for d in &f.destination {
        let loc = format!("destination '{}'", d.id);
        match p.destination(&d.id) {
            Some(o) => narrow_destination(o, d, &loc, &mut out),
            None => refuse(&mut out, "new-destination", loc, "the org does not declare it"),
        }
    }
    for (key, target) in f.kill_switch.iter().flat_map(|k| k.fallback.iter().flatten()) {
        if target != "deny" && target != fallback_of(p, key) {
            refuse(&mut out, "fallback-loosened", format!("kill_switch.fallback.{key}"), "it is neither deny nor the org's");
        }
    }
    out
}

fn narrow_destination(o: &Destination, d: &Destination, loc: &str, out: &mut Vec<Refusal>) {
    let same = o.kind == d.kind
        && o.provider == d.provider
        && o.api == d.api
        && o.region == d.region
        && as_set(&Some(o.jurisdictions.clone())) == as_set(&Some(d.jurisdictions.clone()))
        && o.retention == d.retention
        && o.training_use == d.training_use
        && o.tee == d.tee
        && o.credential_ref == d.credential_ref
        && o.declared_by == d.declared_by
        && o.declared_on == d.declared_on
        && o.evidence == d.evidence;
    if !same {
        refuse(
            out,
            "destination-changed",
            loc,
            "a project may narrow deployments, endpoints and server names and shorten review_by; every other attribute stays the org's",
        );
    }
    let subset = |a: &[String], b: &[String]| b.iter().all(|x| a.contains(x));
    let deployments_ok = match (&o.deployments, &d.deployments) {
        (Some(a), Some(b)) => subset(a, b),
        (Some(_), None) => false,
        (None, _) => true,
    };
    if !deployments_ok || !subset(&o.endpoints, &d.endpoints) || !subset(&o.tls.server_names, &d.tls.server_names) {
        refuse(out, "destination-widened", loc, "deployments, endpoints and server names may only be narrowed to subsets of the org's");
    }
    if d.review_by > o.review_by {
        refuse(out, "destination-widened", loc, "review_by may only be shortened (the declaration lapses no later than the org's)");
    }
}

/// The kind of source a match key describes: an MCP tool, a file path, a
/// database object, a bucket or a vector collection. A source is of one kind.
fn source_kind(key: &str) -> u8 {
    match key {
        "mcp_server" | "tool" => 0,
        "path" => 1,
        "db" | "schema" | "table" | "column" => 2,
        "bucket" => 3,
        _ => 4,
    }
}

fn kinds(m: &SourceMatch) -> BTreeSet<u8> {
    m.keys().iter().filter(|(_, v)| v.is_some()).map(|(k, _)| source_kind(k)).collect()
}

/// Whether some source may match both bindings: false when they name
/// different kinds of source, or a key both name lists literal values with
/// none in common. This only adds the check that a project binding is not
/// below an org binding it may overlap; [`covers`] decides what the org
/// would assign by default.
fn overlaps(a: &SourceMatch, b: &SourceMatch) -> bool {
    if kinds(a).is_disjoint(&kinds(b)) {
        return false;
    }
    a.keys().iter().zip(b.keys().iter()).all(|((_, x), (_, y))| match (x, y) {
        (Some(x), Some(y)) if x.iter().chain(y.iter()).all(|g| literal(g)) => x.iter().any(|v| y.contains(v)),
        _ => true,
    })
}

/// Whether every source `inner` matches is also matched by `outer`: every
/// key `outer` names, `inner` names too, with values that are `outer`'s own
/// globs or literals that one of them matches.
/// `globs` are those of the policy `outer` is of.
fn covers(globs: &Globs, outer: &SourceMatch, inner: &SourceMatch) -> bool {
    outer.keys().iter().zip(inner.keys().iter()).all(|((_, o), (_, i))| match (o, i) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(o), Some(i)) => i.iter().all(|v| o.contains(v) || (literal(v) && globs.matches(o, v))),
    })
}

fn scopes_overlap(a: &ModeScope, b: &ModeScope) -> bool {
    fn ok<T: PartialEq>(x: &Option<T>, y: &Option<T>) -> bool {
        match (x, y) {
            (Some(x), Some(y)) => x == y,
            _ => true,
        }
    }
    ok(&a.project, &b.project) && ok(&a.env, &b.env) && ok(&a.class, &b.class) && ok(&a.destination, &b.destination)
}

// ---------------------------------------------------------------------------
// The effective document

fn arr<'a>(t: &'a toml::Table, key: &str) -> &'a [toml::Value] {
    t.get(key).and_then(toml::Value::as_array).map_or(&[], Vec::as_slice)
}

fn str_of<'a>(v: &'a toml::Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(toml::Value::as_str)
}

/// Remove `hidden` ids from the string list at `path` of `entry` (a table).
/// Returns false when the list was given and is now empty: the entry
/// applied only to hidden destinations.
fn prune(entry: &mut toml::Value, path: &[&str], hidden: &BTreeSet<&str>) -> bool {
    let mut v = entry;
    for p in path {
        match v.get_mut(*p) {
            Some(next) => v = next,
            None => return true,
        }
    }
    let Some(a) = v.as_array_mut() else { return true };
    a.retain(|x| x.as_str().is_none_or(|s| !hidden.contains(s)));
    !a.is_empty()
}

fn merge(mut e: toml::Table, parent: &str, child: &toml::Table, p: &DataPolicy, c: &DataPolicy, default: Class) -> toml::Table {
    use toml::Value;
    let f = &c.file;
    let hidden: BTreeSet<&str> = f.hide_destinations.iter().flatten().map(String::as_str).collect();
    let project = f.project.clone().unwrap_or_default();

    e.insert("level".into(), Value::String("effective".into()));
    e.insert("project".into(), Value::String(project.clone()));
    let mut from = toml::Table::new();
    from.insert("parent_sha256".into(), Value::String(p.sha256.clone()));
    from.insert("child_sha256".into(), Value::String(c.sha256.clone()));
    // The org policy itself: the engine decides by it too (S-11.6).
    from.insert("parent".into(), Value::String(parent.to_string()));
    e.insert("resolved_from".into(), Value::Table(from));
    for key in ["name", "description"] {
        if let Some(v) = child.get(key) {
            e.insert(key.into(), v.clone());
        }
    }
    e.insert("default_class".into(), Value::String(default.label().into()));

    // Categories: the org's, then the project's new ones.
    let mut names: Vec<String> = p.categories().to_vec();
    for n in c.categories() {
        if !names.contains(n) {
            names.push(n.clone());
        }
    }
    if !names.is_empty() {
        let mut t = toml::Table::new();
        t.insert("names".into(), Value::Array(names.into_iter().map(Value::String).collect()));
        // Only an org may write it, so there is nothing to merge.
        if let Some(d) = e.get("categories").and_then(|c| c.get("detected_by")) {
            t.insert("detected_by".into(), d.clone());
        }
        e.insert("categories".into(), Value::Table(t));
    }

    // Labels: the org's asserters; the map with the project's raises.
    if let Some(m) = child.get("labels").and_then(|l| l.get("map")).and_then(Value::as_table) {
        let labels = e.entry("labels").or_insert_with(|| Value::Table(toml::Table::new()));
        if let Some(l) = labels.as_table_mut() {
            let map = l.entry("map").or_insert_with(|| Value::Table(toml::Table::new()));
            if let Some(map) = map.as_table_mut() {
                for (k, v) in m {
                    map.insert(k.clone(), v.clone());
                }
            }
        }
    }

    // Arrays of tables keyed by an id: overrides in place, additions after.
    let keyed = |e: &mut toml::Table, key: &str, id: &str, drop: &dyn Fn(&mut Value) -> bool, merge_fields: bool| {
        let mut out: Vec<Value> = Vec::new();
        for v in arr(e, key) {
            let mut v = v.clone();
            if str_of(&v, id).is_some_and(|i| key == "destination" && hidden.contains(i)) || !drop(&mut v) {
                continue;
            }
            out.push(v);
        }
        for v in arr(child, key) {
            let my = str_of(v, id);
            match out.iter_mut().find(|o| str_of(o, id).is_some() && str_of(o, id) == my) {
                Some(o) if merge_fields => {
                    if let (Some(o), Some(v)) = (o.as_table_mut(), v.as_table()) {
                        for (k, x) in v {
                            o.insert(k.clone(), x.clone());
                        }
                    }
                }
                Some(o) => *o = v.clone(),
                None => out.push(v.clone()),
            }
        }
        if out.is_empty() {
            e.remove(key);
        } else {
            e.insert(key.into(), Value::Array(out));
        }
    };
    let keep = |_: &mut Value| true;
    keyed(&mut e, "source", "id", &keep, false);
    keyed(&mut e, "detector", "name", &keep, false);
    keyed(&mut e, "destination", "id", &keep, false);
    keyed(&mut e, "flow", "id", &|v| prune(v, &["match", "destination"], &hidden), false);
    keyed(&mut e, "limit", "id", &|v| prune(v, &["match", "destination"], &hidden), true);
    // A project that turns an org reroute limit into a deny limit keeps the
    // org's other fields, but not its reroute target (PR-policy-engine-4).
    if let Some(Value::Array(limits)) = e.get_mut("limit") {
        for l in limits.iter_mut().filter_map(Value::as_table_mut) {
            if l.get("on_exceed").and_then(Value::as_str) != Some("reroute") {
                l.remove("reroute_to");
            }
        }
    }

    // Modes: the stricter default; the org's scopes, then the project's.
    let org_default = p.file.mode.as_ref().and_then(|m| m.default);
    let mine = f.mode.as_ref().and_then(|m| m.default);
    let mut mode = e.get("mode").and_then(Value::as_table).cloned().unwrap_or_default();
    if let Some(d) = mine {
        mode.insert("default".into(), Value::String(d.max(org_default.unwrap_or(Mode::Observe)).label().into()));
    }
    let mut scopes: Vec<Value> =
        arr(&mode, "scopes").iter().filter(|s| str_of(s, "destination").is_none_or(|d| !hidden.contains(d))).cloned().collect();
    if let Some(m) = child.get("mode").and_then(Value::as_table) {
        scopes.extend(arr(m, "scopes").iter().cloned());
    }
    if scopes.is_empty() {
        mode.remove("scopes");
    } else {
        mode.insert("scopes".into(), Value::Array(scopes));
    }
    if !mode.is_empty() {
        e.insert("mode".into(), Value::Table(mode));
    }

    // Kill switch: the org's operators; fallbacks with the project's denies.
    let child_fb = child.get("kill_switch").and_then(|k| k.get("fallback")).and_then(Value::as_table);
    if let Some(k) = e.get_mut("kill_switch").and_then(Value::as_table_mut) {
        if let Some(fb) = k.get_mut("fallback").and_then(Value::as_table_mut) {
            fb.retain(|key, _| !hidden.iter().any(|h| *h == key));
        }
    }
    if let Some(cf) = child_fb {
        let k = e.entry("kill_switch").or_insert_with(|| Value::Table(toml::Table::new()));
        if let Some(k) = k.as_table_mut() {
            let fb = k.entry("fallback").or_insert_with(|| Value::Table(toml::Table::new()));
            if let Some(fb) = fb.as_table_mut() {
                for (key, v) in cf {
                    fb.insert(key.clone(), v.clone());
                }
            }
        }
    }

    // Waivers: the org's, for this project.
    let waivers: Vec<Value> = arr(&e, "waiver")
        .iter()
        .filter(|w| w.get("scope").and_then(|s| s.get("project")).and_then(Value::as_str).is_none_or(|s| s == project))
        .cloned()
        .filter_map(|mut w| prune(&mut w, &["grant", "destination"], &hidden).then_some(w))
        .collect();
    if waivers.is_empty() {
        e.remove("waiver");
    } else {
        e.insert("waiver".into(), Value::Array(waivers));
    }

    // Crypto: the project's longer times, higher minimum, narrower groups and added deny rules.
    if let Some(cc) = child.get("crypto").and_then(Value::as_table) {
        let crypto = e.entry("crypto").or_insert_with(|| Value::Table(toml::Table::new()));
        if let Some(crypto) = crypto.as_table_mut() {
            for key in ["mosca", "tls"] {
                if let Some(t) = cc.get(key).and_then(Value::as_table) {
                    let into = crypto.entry(key).or_insert_with(|| Value::Table(toml::Table::new()));
                    if let Some(into) = into.as_table_mut() {
                        for (k, v) in t {
                            into.insert(k.clone(), v.clone());
                        }
                    }
                }
            }
            let mut rules: Vec<Value> = arr(crypto, "rule").to_vec();
            rules.extend(arr(cc, "rule").iter().cloned());
            if !rules.is_empty() {
                crypto.insert("rule".into(), Value::Array(rules));
            }
        }
    }
    e
}

// ---------------------------------------------------------------------------
// The outcome checks

/// The category every list leaves out: a request may carry categories no
/// flow names, and all of them are decided alike.
const OTHER_CATEGORY: &str = "(any other category)";

/// A data part's facts, as the flows see them.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Fact<'a> {
    class: Class,
    categories: BTreeSet<&'a str>,
    sources: BTreeSet<&'a str>,
    detected: BTreeSet<&'a str>,
}

/// One value of a request's facts, in its dimension.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Elem<'a> {
    Category(&'a str),
    Source(&'a str),
    Detected(&'a str),
}

impl<'a> Fact<'a> {
    fn none() -> Self {
        Fact { class: Class::Public, categories: BTreeSet::new(), sources: BTreeSet::new(), detected: BTreeSet::new() }
    }

    fn extend(&mut self, elems: impl IntoIterator<Item = Elem<'a>>) {
        for e in elems {
            match e {
                Elem::Category(c) => self.categories.insert(c),
                Elem::Source(s) => self.sources.insert(s),
                Elem::Detected(d) => self.detected.insert(d),
            };
        }
    }

    /// Every category, source and detection, in that order.
    fn elems(&self) -> impl Iterator<Item = Elem<'a>> + '_ {
        self.categories
            .iter()
            .map(|c| Elem::Category(c))
            .chain(self.sources.iter().map(|s| Elem::Source(s)))
            .chain(self.detected.iter().map(|d| Elem::Detected(d)))
    }
}

/// A change of classification: a class floor and added categories and
/// source ids, for the facts it can apply to. `pre` is what the org's own
/// classification already put into those facts (the class is a minimum,
/// the sets are subsets): an org binding that covers a new binding, the org
/// binding or detector a project raises, the label mapping it replaces.
struct Change<'a> {
    why: String,
    floor: Class,
    categories: BTreeSet<&'a str>,
    sources: BTreeSet<&'a str>,
    pre: Fact<'a>,
}

impl<'a> Change<'a> {
    fn new(why: impl Into<String>, floor: Class) -> Self {
        Change { why: why.into(), floor, categories: BTreeSet::new(), sources: BTreeSet::new(), pre: Fact::none() }
    }

    /// The facts after the change. A binding that gives categories to data
    /// the org gives none (`pre` has no categories) may also take away
    /// `uncategorised`, when that data was the only uncategorised part
    /// (W1-19a), and a new binding no org binding covers may take away
    /// [`engine::UNBOUND_SOURCE`], when that data was the only unbound part
    /// (W1-19e); every combination is checked. A detector never takes
    /// either away: what it adds is a view of its own beside the part's
    /// provenance (W1-19e).
    fn apply(&self, f: &Fact<'a>) -> Vec<Fact<'a>> {
        let moved = Fact {
            class: f.class.max(self.floor),
            categories: f.categories.union(&self.categories).copied().collect(),
            sources: f.sources.union(&self.sources).copied().collect(),
            detected: f.detected.clone(),
        };
        let binding = self.pre.detected.is_empty();
        let mut out = vec![moved];
        if binding && !self.categories.is_empty() && self.pre.categories.is_empty() && f.categories.contains(UNCATEGORISED_CATEGORY) {
            let mut dropped = out[0].clone();
            dropped.categories.remove(UNCATEGORISED_CATEGORY);
            out.push(dropped);
        }
        if binding && !self.sources.is_empty() && self.pre.sources.is_empty() && f.sources.contains(engine::UNBOUND_SOURCE) {
            for i in 0..out.len() {
                let mut dropped = out[i].clone();
                dropped.sources.remove(engine::UNBOUND_SOURCE);
                out.push(dropped);
            }
        }
        out
    }
}

/// One side of a comparison: flows judged against a policy's destinations,
/// each before (`false`) or after (`true`) its declaration lapses.
struct Side<'a> {
    policy: &'a DataPolicy,
    flows: Vec<&'a Flow>,
    /// The policy's destinations by id (the parser refuses a repeated id).
    destinations: HashMap<&'a str, &'a Destination>,
    /// The steps one decision on these flows costs.
    cost: u64,
}

impl<'a> Side<'a> {
    fn new(policy: &'a DataPolicy) -> Self {
        let flows: Vec<&Flow> = policy.file.flow.iter().collect();
        let values: u64 = flows.iter().map(|f| listed_values(f)).sum();
        let destinations = policy.file.destination.iter().map(|d| (d.id.as_str(), d)).collect();
        Side { policy, destinations, cost: 1 + flows.len() as u64 + values / VALUES_PER_STEP, flows }
    }

    /// The flow's outcome for `class` data sent to `dest`: deny when its
    /// require, or the class's own require (section 5.4), is not met.
    fn outcome(&self, f: &Flow, class: Class, dest: &str, lapsed: bool) -> u8 {
        if let Some(d) = self.destinations.get(dest) {
            let as_of = if lapsed { d.review_by.0.next_day().unwrap_or(Date::MAX) } else { d.review_by.0 };
            let class_req = self.policy.file.class.get(class).and_then(|c| c.require.as_ref());
            if f.require.iter().chain(class_req).any(|req| !req.met_by(d, as_of)) {
                return format::Outcome::Deny.restrictiveness();
            }
        }
        f.outcome.restrictiveness()
    }

    /// Whether the flow's own `require` (not its class's) is met at `dest`.
    fn own_met(&self, f: &Flow, dest: &str, lapsed: bool) -> bool {
        let Some(d) = self.destinations.get(dest) else { return true };
        let as_of = if lapsed { d.review_by.0.next_day().unwrap_or(Date::MAX) } else { d.review_by.0 };
        f.require.iter().all(|req| req.met_by(d, as_of))
    }
}

const DENY: u8 = 4;
const REROUTE: u8 = 3;
const TRANSFORM: u8 = 2;

fn outcome_of(rank: u8) -> format::Outcome {
    match rank {
        0 => format::Outcome::Allow,
        1 => format::Outcome::Warn,
        2 => format::Outcome::AllowWithTransform,
        3 => format::Outcome::Reroute,
        _ => format::Outcome::Deny,
    }
}

/// The model's decision for one destination: the outcome's
/// restrictiveness, the combined transforms of an `allow-with-transform`
/// decision, and the deciding flow of a reroute (an index into the side's
/// flows).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Dec {
    rank: u8,
    transforms: Vec<TransformKind>,
    reroute: Option<usize>,
}

impl Dec {
    fn deny() -> Dec {
        Dec { rank: DENY, transforms: Vec::new(), reroute: None }
    }

    fn label(&self) -> String {
        match self.rank {
            TRANSFORM => format!("allow-with-transform ({})", engine::transforms_label(&self.transforms)),
            r => outcome_label(r).to_string(),
        }
    }
}

/// Whether `after` is less restrictive than `before`: a lower outcome, or
/// both `allow-with-transform` and `after` leaves out a transform `before`
/// requires (section 6.2: a child may require a stronger transform, never
/// drop one).
fn looser(after: &Dec, before: &Dec) -> bool {
    after.rank < before.rank
        || (after.rank == TRANSFORM && before.rank == TRANSFORM && !before.transforms.iter().all(|k| after.transforms.contains(k)))
}

/// The decision engine's decision, as the reference model makes it (no
/// built-ins, limits or modes; waivers only through
/// [`reference_decision_waived`]).
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReferenceDecision {
    pub outcome: format::Outcome,
    /// Combined, in application order: of an `allow-with-transform`
    /// decision, or of the reroute target's decision.
    pub transforms: Vec<TransformKind>,
    pub reroute_to: Option<String>,
    /// Flow waivers that lowered the decision, here or at the reroute
    /// target, sorted (always empty from [`reference_decision`]).
    pub waivers: Vec<String>,
}

/// The facts a waiver reads beyond those of the flows (section 6.3): the
/// request's project and environment.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ReferenceScope<'a> {
    pub project: Option<&'a str>,
    pub env: Option<&'a str>,
}

/// The outcome check's model of the flows (most restrictive matching flow;
/// default deny, also for a category no matching permissive flow covers; an
/// unmet flow or class `require` denies; the transforms of every matching
/// transform flow combined) for classified facts on `as_of`, with a reroute
/// decided at its target, one hop, as the engine does. A destination the
/// policy does not declare is denied. For tests that compare the model with
/// the decision engine, which must decide the same before built-ins,
/// waivers, limits and modes.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn reference_decision(
    policy: &DataPolicy,
    class: Class,
    categories: &BTreeSet<&str>,
    sources: &BTreeSet<&str>,
    detected: &BTreeSet<&str>,
    dest: &str,
    op: Operation,
    as_of: Date,
) -> ReferenceDecision {
    let fact = Fact { class, categories: categories.clone(), sources: sources.clone(), detected: detected.clone() };
    reference(policy, &[AtClass { fact, parts: None }], dest, op, as_of, None)
}

/// [`reference_decision`] with the policy's waivers for a request in
/// `scope` (section 6.3; W1-19d): a destination waiver keeps a lapsed
/// declaration in force, and the least restrictive flow waiver that applies
/// lowers the decision, at the destination and at a reroute target alike. A
/// waiver applies when it is in force on `as_of`, in scope, the class is
/// waivable, and its grant matches the class, destination, operation and
/// categories, where a grant's `categories` must name every category of the
/// request and a grant without the list reaches every category but
/// `uncategorised`. For tests that compare the model with the decision
/// engine before built-ins, limits and modes.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn reference_decision_waived(
    policy: &DataPolicy,
    class: Class,
    categories: &BTreeSet<&str>,
    sources: &BTreeSet<&str>,
    detected: &BTreeSet<&str>,
    dest: &str,
    op: Operation,
    as_of: Date,
    scope: ReferenceScope,
) -> ReferenceDecision {
    let fact = Fact { class, categories: categories.clone(), sources: sources.clone(), detected: detected.clone() };
    reference(policy, &[AtClass { fact, parts: None }], dest, op, as_of, Some(scope))
}

/// One data part for [`reference_decision_parts`] (W1-19e): the categories
/// its provenance gives it (`uncategorised` when none, with the session
/// taint's), its source binding ids ([`engine::UNBOUND_SOURCE`] when no
/// binding matches it), and each detection with the categories it adds.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct ReferencePart<'a> {
    pub categories: BTreeSet<&'a str>,
    pub sources: BTreeSet<&'a str>,
    pub detections: Vec<(&'a str, BTreeSet<&'a str>)>,
    /// The part's own class, and the highest class that something gave it
    /// without a category: the whole part, and through each detection
    /// ([`engine::SESSION_TAINT`] for a session taint without categories).
    /// For the rule on lowering a class (P0Ab-1).
    pub class: Class,
    pub bare: Option<Class>,
    pub bare_detections: Vec<(&'a str, Class)>,
}

impl<'a> From<&'a engine::ClassifiedPart> for ReferencePart<'a> {
    fn from(p: &'a engine::ClassifiedPart) -> Self {
        let names = |s: &'a BTreeSet<String>| s.iter().map(String::as_str).collect();
        ReferencePart {
            categories: names(&p.categories),
            sources: names(&p.sources),
            detections: p.detections.iter().map(|(d, adds)| (d.as_str(), names(adds))).collect(),
            class: p.class,
            bare: p.bare,
            bare_detections: p.bare_detections.iter().map(|(d, c)| (d.as_str(), *c)).collect(),
        }
    }
}

/// What the rule on lowering a class asks of one view of a part (P0Ab-1):
/// nothing when `class` is not above the class that is lowered to.
#[derive(Clone)]
struct Raised<'a> {
    view: Fact<'a>,
    /// The part's own class.
    class: Class,
    /// The highest class that something gave the view without a category.
    unnamed: Option<Class>,
    /// The view of a session taint without categories: it only exists when
    /// the taint is above the class that is lowered to.
    taint_only: bool,
}

/// A request at one class: the unions of its parts and, when it was given by
/// parts, its views and what the rule on lowering a class asks about.
struct AtClass<'a> {
    fact: Fact<'a>,
    parts: Option<(Vec<Fact<'a>>, Vec<Raised<'a>>)>,
}

impl<'a> AtClass<'a> {
    /// The views: the facts themselves when they are all there is.
    fn views(&self) -> &[Fact<'a>] {
        self.parts.as_ref().map_or(std::slice::from_ref(&self.fact), |(v, _)| v)
    }

    fn raised(&self) -> Cow<'_, [Raised<'a>]> {
        match &self.parts {
            Some((_, r)) => Cow::Borrowed(r),
            None => Cow::Owned(vec![Raised { view: self.fact.clone(), class: self.fact.class, unnamed: None, taint_only: false }]),
        }
    }
}

/// The reference model per data part (W1-19e, the owner's choice of
/// 2026-12-13), with waivers as in [`reference_decision_waived`] when
/// `scope` is given (none without it). Flows
/// match the request by the unions of its parts' sets, and the most
/// restrictive matching flow decides as before; a decision other than a
/// flow's deny then stands only when every view of every part is decided:
/// the part's provenance view (its categories and sources) and, for each
/// detection, a view with the categories it adds and the detector's name.
/// A view is decided when a matching `reroute` flow matches it, or when
/// every element of it is covered by a matching permissive flow whose match
/// holds for the view. A detector or another part can raise the class, so
/// the request is decided at every class from `provenance_class` (the
/// engine's lowest provenance class of a part, FP-5) to `class` and the most
/// restrictive decision stands (among equals, the one at the higher
/// class, with the transforms of both, and a deny for two reroutes to
/// different targets; AQ-02). For tests that compare the model with the decision engine
/// before built-ins, limits and modes; the model is written apart from the
/// engine and shares only the coverage of one element by one flow.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn reference_decision_parts(
    policy: &DataPolicy,
    provenance_class: Class,
    class: Class,
    parts: &[ReferencePart],
    dest: &str,
    op: Operation,
    as_of: Date,
    scope: Option<ReferenceScope>,
) -> ReferenceDecision {
    let mut classes = Vec::new();
    for k in Class::ALL.into_iter().filter(|k| provenance_class <= *k && *k <= class) {
        let mut union = Fact { class: k, ..Fact::none() };
        let mut views = Vec::new();
        let mut raised = Vec::new();
        for part in parts {
            let base = Fact { class: k, categories: part.categories.clone(), sources: part.sources.clone(), detected: BTreeSet::new() };
            union.categories.extend(base.categories.iter().copied());
            union.sources.extend(base.sources.iter().copied().filter(|s| *s != engine::UNBOUND_SOURCE));
            let through = |d: &str| part.bare_detections.iter().find(|(x, _)| *x == d).map(|(_, c)| *c);
            for (d, adds) in &part.detections {
                let mut v = base.clone();
                v.categories.extend(adds.iter().copied());
                v.detected.insert(d);
                union.categories.extend(adds.iter().copied());
                union.detected.insert(d);
                raised.push(Raised { view: v.clone(), class: part.class, unnamed: part.bare.max(through(d)), taint_only: false });
                views.push(v);
            }
            if let Some(t) = through(engine::SESSION_TAINT) {
                let mut v = base.clone();
                v.detected.insert(engine::SESSION_TAINT);
                raised.push(Raised { view: v, class: part.class, unnamed: Some(t), taint_only: true });
            }
            raised.push(Raised { view: base.clone(), class: part.class, unnamed: part.bare, taint_only: false });
            views.push(base);
        }
        classes.push(AtClass { fact: union, parts: Some((views, raised)) });
    }
    reference(policy, &classes, dest, op, as_of, scope)
}

/// The model's decision for a request given at each class it is decided at,
/// lowest first.
fn reference(
    policy: &DataPolicy,
    classes: &[AtClass],
    dest: &str,
    op: Operation,
    as_of: Date,
    scope: Option<ReferenceScope>,
) -> ReferenceDecision {
    let deny = ReferenceDecision { outcome: format::Outcome::Deny, transforms: Vec::new(), reroute_to: None, waivers: Vec::new() };
    let Some(d) = policy.destination(dest) else { return deny };
    let side = Side::new(policy);
    let mut checker = Checker { steps: 0 };
    let mut best: Option<ReferenceDecision> = None;
    for at in classes {
        let Ok((dec, waivers)) = decide_waived(&side, &mut checker, at, d, op, as_of, scope) else { return deny };
        let mut dec = if dec.rank == REROUTE {
            let target = dec.reroute.and_then(|i| side.flows[i].reroute_to.as_deref()).and_then(|t| policy.destination(t));
            let mut r = target.and_then(|t| rerouted(&side, &mut checker, classes, d, t, op, as_of, scope)).unwrap_or_else(|| deny.clone());
            r.waivers.extend(waivers);
            r.waivers.sort();
            r.waivers.dedup();
            r
        } else {
            ReferenceDecision { outcome: outcome_of(dec.rank), transforms: dec.transforms, reroute_to: None, waivers }
        };
        best = match best.take() {
            Some(b) if b.outcome.restrictiveness() > dec.outcome.restrictiveness() => Some(b),
            // Equals (AQ-02): the transforms of both apply, and two reroutes
            // to different targets deny.
            Some(b) if b.outcome == dec.outcome => {
                dec.waivers.extend(b.waivers);
                dec.waivers.sort();
                dec.waivers.dedup();
                if dec.outcome == format::Outcome::Reroute && b.reroute_to != dec.reroute_to {
                    dec = ReferenceDecision { waivers: dec.waivers, ..deny.clone() };
                } else {
                    dec.transforms = engine::combine_transforms(b.transforms.iter().chain(dec.transforms.iter()).copied());
                }
                Some(dec)
            }
            _ => Some(dec),
        };
    }
    best.unwrap_or(deny)
}

/// A reroute from `from` to `t`: the target decides the whole request, at
/// every class, as it would if the request were sent to it directly (F1).
/// `None` when it denies or reroutes at one of them. The protections of `from`
/// go with it (I-24).
#[allow(clippy::too_many_arguments)]
fn rerouted(
    side: &Side,
    checker: &mut Checker,
    classes: &[AtClass],
    from: &Destination,
    t: &Destination,
    op: Operation,
    as_of: Date,
    scope: Option<ReferenceScope>,
) -> Option<ReferenceDecision> {
    if t.tee == format::Tee::Required {
        return None;
    }
    let (mut transforms, mut waivers) = (Vec::new(), BTreeSet::new());
    for at in classes {
        let (fact, views) = (&at.fact, at.views());
        let (td, used) = decide_waived(side, checker, at, t, op, as_of, scope).ok()?;
        if td.rank >= REROUTE {
            return None;
        }
        let lapsed = !from.in_force(as_of) && kept_by_waiver(side.policy, fact, from, op, as_of, scope).is_none();
        transforms.extend(carried(side, views, from, op, lapsed));
        transforms.extend(td.transforms);
        waivers.extend(used);
    }
    Some(ReferenceDecision {
        outcome: format::Outcome::Reroute,
        transforms: engine::combine_transforms(transforms),
        reroute_to: Some(t.id.clone()),
        waivers: waivers.into_iter().collect(),
    })
}

/// The protections of `from` that go with a rerouted request (I-24): the
/// transforms of every matching transform flow whose own requirements hold
/// there.
fn carried(side: &Side, views: &[Fact], from: &Destination, op: Operation, lapsed: bool) -> Vec<TransformKind> {
    let mut out = Vec::new();
    for fl in side.flows.iter().filter(|fl| fl.outcome == format::Outcome::AllowWithTransform && side.own_met(fl, &from.id, lapsed)) {
        // One that no part meets on its own matches nothing (FP-6).
        if views.iter().any(|v| matches(&fl.matcher, v, from, op)) {
            out.extend(fl.transform.as_ref().map(|t| t.kind.0));
        }
    }
    out
}

/// The destination waiver that keeps `d`'s lapsed declaration in force: the
/// first in the file, which matters to the audit only. None keeps one that
/// is not made yet (V9-2).
fn kept_by_waiver<'a>(
    policy: &'a DataPolicy,
    f: &Fact,
    d: &Destination,
    op: Operation,
    as_of: Date,
    scope: Option<ReferenceScope>,
) -> Option<&'a str> {
    let sc = scope.filter(|_| waivable(policy, f.class) && d.declared_on.0 <= as_of)?;
    let keeps = |w: &&format::Waiver| {
        w.loosens == format::Loosens::Destination
            && w.grant.destination.as_ref().is_some_and(|l| l.contains(&d.id))
            && waiver_in_force(w, sc, as_of)
            && grant_hits(&w.grant, f, d, op)
    };
    policy.file.waiver.iter().find(keeps).map(|w| w.id.as_str())
}

/// The flows' decision at `d`, then the waivers when `scope` is given: a
/// destination waiver that applies keeps `d`'s lapsed declaration, and the
/// least restrictive flow waiver (the first in file order among equals)
/// whose grant is less restrictive than the flows' decision replaces it,
/// keeping no reroute and no transform. A grant of `allow-with-transform`
/// is never applied: it carries no transform (AQ-01).
///
/// With the ids of the waivers used: the flow waiver that replaced the
/// decision, and the destination waiver when the class's `require` or that
/// of a matching flow holds only through it (F16).
#[allow(clippy::too_many_arguments)]
fn decide_waived(
    side: &Side,
    checker: &mut Checker,
    at: &AtClass,
    d: &Destination,
    op: Operation,
    as_of: Date,
    scope: Option<ReferenceScope>,
) -> Result<(Dec, Vec<String>), ResolveError> {
    let policy = side.policy;
    let (f, views) = (&at.fact, at.views());
    let applying: Vec<&format::Waiver> = match scope {
        Some(sc) if waivable(policy, f.class) => {
            policy.file.waiver.iter().filter(|w| waiver_in_force(w, sc, as_of) && grant_hits(&w.grant, f, d, op)).collect()
        }
        _ => Vec::new(),
    };
    let kept = kept_by_waiver(policy, f, d, op, as_of, scope);
    let dec = checker.decide_views(side, at, d, op, !d.in_force(as_of) && kept.is_none())?;
    let mut used = Vec::new();
    if let Some(id) = kept.filter(|_| d.lapsed(as_of)) {
        let applies = |fl: &&&Flow| {
            matches(&fl.matcher, f, d, op)
                && (fl.outcome != format::Outcome::AllowWithTransform || views.iter().any(|v| matches(&fl.matcher, v, d, op)))
        };
        let class_require = policy.file.class.get(f.class).and_then(|c| c.require.as_ref());
        let mut requires = side.flows.iter().filter(applies).filter_map(|fl| fl.require.as_ref()).chain(class_require);
        if requires.any(|q| q.met_by(d, d.review_by.0) && !q.met_by(d, as_of)) {
            used.push(id.to_string());
        }
    }
    let mut best: Option<(format::Outcome, &str)> = None;
    // A flow waiver reaches only a request whose every view the matching
    // flows address, whatever their outcome (FP-2).
    let reach = addressed(side, f, views, d, op);
    for w in applying.iter().filter(|w| reach && w.loosens == format::Loosens::Flow) {
        let Some(g) = w.grant.outcome else { continue };
        if g == format::Outcome::AllowWithTransform {
            continue; // never granted (AQ-01)
        }
        if g.restrictiveness() < dec.rank && best.is_none_or(|(b, _)| g.restrictiveness() < b.restrictiveness()) {
            best = Some((g, w.id.as_str()));
        }
    }
    Ok(match best {
        None => (dec, used),
        Some((g, id)) => {
            used.push(id.to_string());
            used.sort();
            (Dec { rank: g.restrictiveness(), transforms: Vec::new(), reroute: None }, used)
        }
    })
}

/// Whether every view is addressed: each
/// of its elements is covered, as by a permissive flow, by a flow that
/// matches the request and the view, of any outcome (FP-2). Written apart
/// from the engine's `addressed`, sharing only the coverage of one element.
fn addressed(side: &Side, f: &Fact, views: &[Fact], d: &Destination, op: Operation) -> bool {
    let matched: Vec<&Flow> = side.flows.iter().filter(|fl| matches(&fl.matcher, f, d, op)).copied().collect();
    views.iter().all(|v| {
        let at: Vec<&Flow> = matched.iter().filter(|fl| matches(&fl.matcher, v, d, op)).copied().collect();
        v.elems().all(|e| at.iter().any(|fl| covers_elem(fl, 0, e)))
    })
}

/// Whether `w` is in force on `as_of` and its scope names no other project
/// or environment.
fn waiver_in_force(w: &format::Waiver, sc: ReferenceScope, as_of: Date) -> bool {
    let scoped = w
        .scope
        .as_ref()
        .is_none_or(|s| s.project.as_deref().is_none_or(|p| sc.project == Some(p)) && s.env.as_deref().is_none_or(|e| sc.env == Some(e)));
    scoped && w.granted_on.0 <= as_of && as_of <= w.until.0
}

/// Whether a grant matches the request's class, destination, operation and
/// categories.
fn grant_hits(g: &format::Grant, f: &Fact, d: &Destination, op: Operation) -> bool {
    g.class.as_ref().is_none_or(|c| c.contains(&f.class))
        && g.destination.as_ref().is_none_or(|l| l.iter().any(|x| *x == d.id || (x == EXTERNAL_SET && d.is_external())))
        && g.operation.as_ref().is_none_or(|o| o.contains(&op))
        && grant_reaches(&g.categories, &f.categories)
}

/// Whether a waiver grant's `categories` reaches every category of a
/// request (sections 5.3 and 6.3): a grant that lists categories must name
/// each one; a grant without the list reaches every category except the
/// built-in `uncategorised`, which only a grant that names it reaches
/// (W1-19d, the owner's choice of 2026-12-13).
fn grant_reaches(list: &Option<Vec<String>>, categories: &BTreeSet<&str>) -> bool {
    !categories.is_empty()
        && categories.iter().all(|c| match list {
            Some(l) => l.iter().any(|x| x == c),
            None => *c != UNCATEGORISED_CATEGORY,
        })
}

fn single(m: &FlowMatch, class: Class, dest: &Destination, op: Operation) -> bool {
    m.class.as_ref().is_none_or(|c| c.contains(&class))
        && m.destination.as_ref().is_none_or(|d| d.iter().any(|x| *x == dest.id || (x == EXTERNAL_SET && dest.is_external())))
        && m.operation.as_ref().is_none_or(|o| o.contains(&op))
}

fn any_of(list: &Option<Vec<String>>, set: &BTreeSet<&str>) -> bool {
    list.as_ref().is_none_or(|l| l.iter().any(|x| set.contains(x.as_str())))
}

fn matches(m: &FlowMatch, f: &Fact, dest: &Destination, op: Operation) -> bool {
    single(m, f.class, dest, op)
        && any_of(&m.categories, &f.categories)
        && any_of(&m.source, &f.sources)
        && any_of(&m.detected, &f.detected)
}

fn outcome_label(r: u8) -> &'static str {
    match r {
        0 => "allow",
        1 => "warn",
        2 => "allow-with-transform",
        3 => "reroute",
        _ => "deny",
    }
}

fn op_label(op: Operation) -> &'static str {
    match op {
        Operation::LlmChat => "llm.chat",
        Operation::LlmEmbed => "llm.embed",
        Operation::McpToolCall => "mcp.tool_call",
        Operation::ToolResult => "tool.result",
        Operation::RagRetrieve => "rag.retrieve",
    }
}

fn describe(f: &Fact, dest: &str, op: Operation) -> String {
    let mut s = format!("{} data", f.class.label());
    for (what, set) in [("categories", &f.categories), ("sources", &f.sources), ("detected", &f.detected)] {
        if !set.is_empty() {
            s.push_str(&format!(" with {what} [{}]", set.iter().copied().collect::<Vec<_>>().join(", ")));
        }
    }
    format!("{s} sent to '{dest}' for {}", op_label(op))
}

struct Checker {
    steps: u64,
}

/// A counterexample: the facts, and both decisions.
struct Violation {
    fact: String,
    before: Dec,
    after: Dec,
}

impl Checker {
    /// Count what comparing every source binding of the project with every
    /// one of the org costs ([`overlaps`] and [`covers`], three times), and
    /// refuse a pair for which it is too much (F14): each value the project
    /// lists against each pattern the org lists.
    fn compare_globs(&mut self, p: &DataPolicy, c: &DataPolicy) -> Result<(), ResolveError> {
        let values = |d: &DataPolicy, count: &dyn Fn(&str) -> bool| -> u64 {
            let lists = d.file.source.iter().flat_map(|s| s.matcher.keys().map(|(_, l)| l.iter().flatten()));
            lists.map(|l| l.filter(|g| count(g)).count() as u64).sum()
        };
        let mine = values(c, &|_| true) + c.file.source.len() as u64;
        let patterns = values(p, &|g| !literal(g)) + (values(p, &|_| true) + p.file.source.len() as u64) / VALUES_PER_STEP;
        self.step(mine.saturating_mul(patterns).saturating_mul(3))
    }

    fn step(&mut self, n: u64) -> Result<(), ResolveError> {
        self.steps = self.steps.saturating_add(n);
        if self.steps > MAX_CHECK_STEPS {
            return Err(ResolveError::TooComplex);
        }
        Ok(())
    }

    fn outcomes(&mut self, p: &DataPolicy, c: &DataPolicy, e: &DataPolicy, out: &mut Vec<Refusal>) -> Result<(), ResolveError> {
        let org = Side::new(p);
        let eff = Side::new(e);
        let identity = Change::new("", Class::Public);

        // Coverage: the effective flows against the org's, same facts.
        if let Some(v) = self.search(&eff, &org, &identity, true)? {
            refuse(
                out,
                "flow-loosens",
                "flow",
                format!(
                    "for {}, the org decides {} but the effective policy decides {}; a project flow may not weaken the org's decision (a cell no org flow decides is denied)",
                    v.fact,
                    v.before.label(),
                    v.after.label()
                ),
            );
        }

        // Classification: each change the project makes.
        for ch in changes(p, c) {
            if let Some(v) = self.search(&eff, &eff, &ch, false)? {
                refuse(
                    out,
                    "classification-loosens",
                    ch.why.clone(),
                    format!(
                        "it changes {}: the effective policy decides {} before the change and {} after it; raising a class or adding a category must not weaken a decision",
                        v.fact,
                        v.before.label(),
                        v.after.label()
                    ),
                );
            }
            class_keys(self, e, &ch, out)?;
        }
        Ok(())
    }

    /// Find facts `F` where `a` decides `change(F)` less restrictively than
    /// `b` decides `F`. `paired` compares the effective policy (`a`) with
    /// the org (`b`), whose destinations may lapse later. Before
    /// `declared_on`, which a project cannot change, a declaration reads as
    /// one that lapsed: the pair of both lapsed stands for that time too.
    fn search(&mut self, a: &Side, b: &Side, change: &Change, paired: bool) -> Result<Option<Violation>, ResolveError> {
        for dest in &a.policy.file.destination {
            let mut windows = vec![(false, false), (true, true)];
            if paired && b.policy.destination(&dest.id).is_some_and(|o| dest.review_by < o.review_by) {
                windows.push((true, false));
            }
            for (lapsed_a, lapsed_b) in windows {
                for class in Class::ALL.into_iter().filter(|c| *c >= change.pre.class) {
                    for op in OPERATIONS {
                        if let Some(v) = self.cell(a, b, change, dest, class, op, lapsed_a, lapsed_b)? {
                            return Ok(Some(v));
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    /// One cell: a class, destination, operation and lapse window. The
    /// candidate facts are built from certificates (module docs): a witness
    /// for what `b` decides (the values of one of its flows, or one value
    /// of any dimension that a permissive flow of `b` may leave uncovered),
    /// at least one category so the request has one, and either a witness
    /// of a restrictive flow of `a` or a covering of the facts after the
    /// change by permissive flows of `a` ([`Checker::coverings`]).
    #[allow(clippy::too_many_arguments)]
    fn cell(
        &mut self,
        a: &Side,
        b: &Side,
        change: &Change,
        dest: &Destination,
        class: Class,
        op: Operation,
        lapsed_a: bool,
        lapsed_b: bool,
    ) -> Result<Option<Violation>, ResolveError> {
        self.step(a.cost + b.cost)?;
        let after = class.max(change.floor);
        let b_flows: Vec<&Flow> = b.flows.iter().filter(|f| single(&f.matcher, class, dest, op)).copied().collect();
        let a_flows: Vec<(&Flow, u8)> =
            a.flows.iter().filter(|f| single(&f.matcher, after, dest, op)).map(|f| (*f, a.outcome(f, after, &dest.id, lapsed_a))).collect();
        let pre = &change.pre;
        // Flows with the same lists make the same candidates: one of each
        // stands for all (FP-7). The decisions below still read every flow.
        let b_lists = distinct_lists(b_flows.iter().map(|f| (*f, 0)));
        let a_lists = distinct_lists(a_flows.iter().copied());
        let (a_permissive, a_restrictive): (Vec<_>, Vec<_>) = a_lists.iter().copied().partition(|(_, o)| *o <= TRANSFORM);

        // Every value a list of either side names, in each dimension, and
        // one that none names: those are decided alike, so one stands for all.
        let mut cats: BTreeSet<&str> = BTreeSet::from([OTHER_CATEGORY, UNCATEGORISED_CATEGORY]);
        let mut srcs: BTreeSet<&str> = BTreeSet::new();
        let mut dets: BTreeSet<&str> = BTreeSet::new();
        for (f, _) in b_lists.iter().chain(&a_lists) {
            self.step(listed_values(f))?;
            cats.extend(f.matcher.categories.iter().flatten().map(String::as_str));
            cats.extend(f.transform.iter().flat_map(|t| t.categories.iter().flatten()).map(String::as_str));
            srcs.extend(f.matcher.source.iter().flatten().map(String::as_str));
            dets.extend(f.matcher.detected.iter().flatten().map(String::as_str));
        }
        let unnamed_src = a.policy.file.source.iter().chain(&b.policy.file.source).map(|s| s.id.as_str()).find(|s| !srcs.contains(s));
        let unnamed_det = format::DATA_DETECTORS.iter().chain(format::CREDENTIAL_DETECTORS).copied().find(|d| !dets.contains(d));
        cats.extend(pre.categories.iter().copied());
        cats.extend(change.categories.iter().copied());
        srcs.extend(pre.sources.iter().copied().chain(change.sources.iter().copied()).chain(unnamed_src));
        // A part no binding matches (W1-19e): no flow can name it.
        srcs.insert(engine::UNBOUND_SOURCE);
        dets.extend(pre.detected.iter().copied().chain(unnamed_det));

        // What `b` decides: a witness of one of its flows, or a value none
        // of its permissive flows may cover, or nothing.
        let mut certs: Vec<Vec<Elem>> = vec![Vec::new()];
        let mut made: HashSet<Vec<Elem>> = HashSet::new();
        for (f, _) in &b_lists {
            for c in pick(&f.matcher.categories) {
                for s in pick(&f.matcher.source) {
                    for d in pick(&f.matcher.detected) {
                        self.step(CANDIDATE_STEPS)?;
                        let cert: Vec<Elem> =
                            c.map(Elem::Category).into_iter().chain(s.map(Elem::Source)).chain(d.map(Elem::Detected)).collect();
                        if made.insert(cert.clone()) {
                            certs.push(cert);
                        }
                    }
                }
            }
        }
        certs.extend(cats.iter().map(|c| vec![Elem::Category(c)]));
        certs.extend(srcs.iter().map(|s| vec![Elem::Source(s)]));
        certs.extend(dets.iter().map(|d| vec![Elem::Detected(d)]));

        let mut seen: HashSet<(Fact, Fact)> = HashSet::new();
        for cert in certs {
            let mut base = Fact { class, ..pre.clone() };
            base.extend(cert);
            // Every request carries a category (W1-19a: `uncategorised` at least).
            let c0s: Vec<Option<&str>> = if base.categories.is_empty() { cats.iter().map(|c| Some(*c)).collect() } else { vec![None] };
            for c0 in c0s {
                let mut fact = base.clone();
                fact.categories.extend(c0);
                for t0 in change.apply(&fact) {
                    for adds in self.a_certs(&a_restrictive, &a_permissive, &t0)? {
                        self.step(CANDIDATE_STEPS)?;
                        let (mut f, mut moved) = (fact.clone(), t0.clone());
                        f.extend(adds.iter().copied());
                        moved.extend(adds.iter().copied());
                        if !seen.insert((f.clone(), moved.clone())) {
                            continue;
                        }
                        let before = self.decide(b, &f, dest, op, lapsed_b)?;
                        let after = self.decide(a, &moved, dest, op, lapsed_a)?;
                        if looser(&after, &before) {
                            return Ok(Some(Violation { fact: describe(&f, &dest.id, op), before, after }));
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    /// The certificates for what `a` decides on `t`, the facts after the
    /// change: nothing; a witness of one restrictive flow; or a covering of
    /// every element by permissive flows ([`Checker::coverings`]).
    fn a_certs<'f>(
        &mut self,
        restrictive: &[(&'f Flow, u8)],
        permissive: &[(&'f Flow, u8)],
        t: &Fact<'f>,
    ) -> Result<Vec<Vec<Elem<'f>>>, ResolveError> {
        let mut out = vec![Vec::new()];
        for (g, _) in restrictive {
            out.extend(self.witness_sets(g, t)?);
        }
        out.extend(self.coverings(permissive, t)?);
        Ok(out)
    }

    /// The ways to extend `t` so that every element is covered by a chosen
    /// permissive flow of `a` that matches (W1-19a: categories, sources and
    /// detections alike, all-of). Each step takes the first element the
    /// flows chosen so far leave uncovered and branches over every flow
    /// that may cover it and every choice of witness values that makes it
    /// match; a witness value is itself an element to cover. A smallest
    /// counterexample is made of such witnesses (each chosen from the
    /// counterexample's own facts), so it loses no counterexample.
    fn coverings<'f>(&mut self, perm: &[(&'f Flow, u8)], t: &Fact<'f>) -> Result<Vec<Vec<Elem<'f>>>, ResolveError> {
        let mut out = Vec::new();
        let mut seen: HashSet<(BTreeSet<Elem>, Vec<usize>)> = HashSet::new();
        let mut stack: Vec<(BTreeSet<Elem>, Vec<usize>)> = vec![(BTreeSet::new(), Vec::new())];
        while let Some((adds, chosen)) = stack.pop() {
            self.step(perm.len() as u64 + 1)?;
            let mut full = t.clone();
            full.extend(adds.iter().copied());
            let uncovered = full.elems().find(|e| !chosen.iter().any(|&i| covers_elem(perm[i].0, perm[i].1, *e)));
            let Some(e) = uncovered else {
                out.push(adds.into_iter().collect());
                continue;
            };
            for (i, (g, o)) in perm.iter().enumerate() {
                if !covers_elem(g, *o, e) {
                    continue;
                }
                for w in self.witness_sets(g, &full)? {
                    let mut adds2 = adds.clone();
                    adds2.extend(w);
                    let mut chosen2 = chosen.clone();
                    chosen2.push(i);
                    chosen2.sort_unstable();
                    if seen.insert((adds2.clone(), chosen2.clone())) {
                        stack.push((adds2, chosen2));
                    }
                }
            }
        }
        Ok(out)
    }

    /// The ways to make `g` match facts that already hold `t`: for each list
    /// `t` does not meet yet, one of its values. They are counted before they
    /// are built, so a pair that is refused does not fill memory first.
    fn witness_sets<'f>(&mut self, g: &'f Flow, t: &Fact) -> Result<Vec<Vec<Elem<'f>>>, ResolveError> {
        fn need<'f>(l: &'f Option<Vec<String>>, have: &BTreeSet<&str>) -> Vec<Option<&'f str>> {
            match l {
                Some(v) if !v.iter().any(|x| have.contains(x.as_str())) => v.iter().map(|x| Some(x.as_str())).collect(),
                _ => vec![None],
            }
        }
        let cats = need(&g.matcher.categories, &t.categories);
        let srcs = need(&g.matcher.source, &t.sources);
        let dets = need(&g.matcher.detected, &t.detected);
        self.step(CANDIDATE_STEPS * (cats.len() * srcs.len() * dets.len()) as u64)?;
        let mut out = Vec::new();
        for c in &cats {
            for s in &srcs {
                for d in &dets {
                    out.push(c.map(Elem::Category).into_iter().chain(s.map(Elem::Source)).chain(d.map(Elem::Detected)).collect());
                }
            }
        }
        Ok(out)
    }

    /// The model's decision for facts `f` at `dest` (see [`reference_decision`]).
    fn decide(&mut self, side: &Side, f: &Fact, dest: &Destination, op: Operation, lapsed: bool) -> Result<Dec, ResolveError> {
        self.decide_views(side, &AtClass { fact: f.clone(), parts: None }, dest, op, lapsed)
    }

    /// The model's decision for a request at one class, covered view by view
    /// (W1-19e; see [`reference_decision_parts`]). With one view this is the
    /// decision of the combined facts: a matching reroute flow matches the
    /// view, and permissive flows must cover every element.
    fn decide_views(&mut self, side: &Side, at: &AtClass, dest: &Destination, op: Operation, lapsed: bool) -> Result<Dec, ResolveError> {
        self.step(side.cost)?;
        let (f, views) = (&at.fact, at.views());
        // A transform flow applies only where its match holds on a view;
        // one matched only through the unions of different parts applies to
        // nothing (FP-6, option (a)). Other flows match the unions.
        let matched: Vec<(usize, &Flow, u8)> = side
            .flows
            .iter()
            .enumerate()
            .filter(|(_, fl)| matches(&fl.matcher, f, dest, op))
            .filter(|(_, fl)| fl.outcome != format::Outcome::AllowWithTransform || views.iter().any(|v| matches(&fl.matcher, v, dest, op)))
            .map(|(i, fl)| (i, *fl, side.outcome(fl, f.class, &dest.id, lapsed)))
            .collect();
        let Some(best) = matched.iter().map(|m| m.2).max() else { return Ok(Dec::deny()) };
        if best == DENY {
            return Ok(Dec::deny());
        }
        for v in views {
            let at: Vec<(&Flow, u8)> =
                matched.iter().filter(|(_, fl, _)| matches(&fl.matcher, v, dest, op)).map(|(_, fl, o)| (*fl, *o)).collect();
            let decided = at.iter().any(|(_, o)| *o == REROUTE) || v.elems().all(|e| at.iter().any(|(fl, o)| covers_elem(fl, *o, e)));
            if !decided {
                return Ok(Dec::deny());
            }
        }
        if best == REROUTE {
            // Reroutes to different targets deny, whatever their file order
            // (FP-4).
            let targets: BTreeSet<Option<&String>> =
                matched.iter().filter(|m| m.2 == REROUTE).map(|(_, fl, _)| fl.reroute_to.as_ref()).collect();
            if targets.len() > 1 {
                return Ok(Dec::deny());
            }
            let reroute = matched.iter().find(|m| m.2 == REROUTE).map(|m| m.0);
            // What no reroute flow takes away must be lowered as it would be
            // without what brought the reroute (P0Ab-1, I-3).
            let flows = |o: u8| matched.iter().filter(move |m| m.2 == o).map(|(_, fl, _)| *fl).collect::<Vec<&Flow>>();
            let away = flows(REROUTE);
            let stays = |v: &&Fact| !away.iter().any(|fl| matches(&fl.matcher, v, dest, op));
            let mut here = flows(TRANSFORM);
            here.retain(|fl| views.iter().filter(stays).any(|v| matches(&fl.matcher, v, dest, op)));
            if !lowers(side.policy, f.class, at, &here, &away, dest, op) {
                return Ok(Dec::deny());
            }
            // The protections of this destination go with the request
            // (I-24): the transforms of every matching transform flow whose
            // own requirements hold here, each of which must hold on a view.
            let carried: Vec<&Flow> = matched
                .iter()
                .filter(|(_, fl, _)| fl.outcome == format::Outcome::AllowWithTransform && side.own_met(fl, &dest.id, lapsed))
                .map(|(_, fl, _)| *fl)
                .collect();
            if carried.iter().any(|fl| !views.iter().any(|v| matches(&fl.matcher, v, dest, op))) {
                return Ok(Dec::deny());
            }
            let transforms = engine::combine_transforms(carried.iter().filter_map(|fl| fl.transform.as_ref().map(|t| t.kind.0)));
            return Ok(Dec { rank: best, transforms, reroute });
        }
        // A transform flow that holds on no view applies to no part: its
        // transform cannot be carried out as written, so the request is
        // denied (AQ-02(b), proposed invariant I-20).
        if best == TRANSFORM && matched.iter().any(|(_, fl, o)| *o == TRANSFORM && !views.iter().any(|v| matches(&fl.matcher, v, dest, op)))
        {
            return Ok(Dec::deny());
        }
        // A flow that lowers the class permits the data as the lower one, so
        // the transforms must bring all of it there (P0Ab-1).
        if best == TRANSFORM {
            let applied: Vec<&Flow> = matched.iter().filter(|m| m.2 == TRANSFORM).map(|(_, fl, _)| *fl).collect();
            if !lowers(side.policy, f.class, at, &applied, &[], dest, op) {
                return Ok(Dec::deny());
            }
        }
        let transforms = engine::combine_transforms(
            matched.iter().filter(|m| m.2 == TRANSFORM).filter_map(|(_, fl, _)| fl.transform.as_ref().map(|t| t.kind.0)),
        );
        Ok(Dec { rank: best, transforms, reroute: None })
    }
}

/// Whether the transform flows `applied` do what their `declassifies_to`
/// says for data of `class` (P0Ab-1), or none of them has one below it.
/// Views on which one of `away` holds are not asked. Written apart from the
/// engine's rule.
fn lowers(policy: &DataPolicy, class: Class, at: &AtClass, applied: &[&Flow], away: &[&Flow], dest: &Destination, op: Operation) -> bool {
    let lowering: Vec<&Flow> = applied.iter().filter(|fl| fl.declassifies_to.is_some_and(|to| to < class)).copied().collect();
    let Some(to) = lowering.iter().filter_map(|fl| fl.declassifies_to).min() else { return true };
    let may = policy.file.class.get(class).and_then(|c| c.declassifiable_by.as_ref());
    let listed = |fl: &Flow| fl.transform.as_ref().is_some_and(|t| may.is_some_and(|l| l.iter().any(|k| k.0 == t.kind.0)));
    if class == Class::Restricted || !lowering.iter().all(|fl| listed(fl)) {
        return false;
    }
    let removes_all = |fl: &Flow, c: &str| {
        fl.transform.as_ref().is_some_and(|t| {
            t.categories.as_ref().is_none_or(|l| l.iter().any(|x| x == c))
                && (t.kind.0 == TransformKind::DropField || policy.detects_all_of(c))
        })
    };
    let asked = |r: &&Raised| {
        r.class > to && !(r.taint_only && r.unnamed <= Some(to)) && !away.iter().any(|fl| matches(&fl.matcher, &r.view, dest, op))
    };
    at.raised().iter().filter(asked).all(|r| {
        let mut categories = r.view.categories.clone();
        if r.unnamed > Some(to) {
            categories.insert(UNCATEGORISED_CATEGORY);
        }
        let on: Vec<&&Flow> = applied.iter().filter(|fl| matches(&fl.matcher, &r.view, dest, op)).collect();
        categories.iter().all(|c| on.iter().any(|fl| removes_all(fl, c)))
    })
}

/// Whether the permissive flow `g` (outcome rank `o`) covers `e`, when it matches.
fn covers_elem(g: &Flow, o: u8, e: Elem) -> bool {
    match e {
        Elem::Category(c) => engine::flow_covers(g, outcome_of(o), c),
        Elem::Source(s) => engine::flow_covers_source(g, s),
        Elem::Detected(d) => engine::flow_covers_detected(g, d),
    }
}

/// The flows of `flows` whose lists differ, the first of each, permissive
/// and restrictive ones apart (by their outcome): the categories, sources
/// and detections it matches and, for a transform, the categories it
/// transforms. Two flows alike in these have the same witnesses and cover
/// the same elements.
fn distinct_lists<'f>(flows: impl Iterator<Item = (&'f Flow, u8)>) -> Vec<(&'f Flow, u8)> {
    let mut seen = HashSet::new();
    flows
        .filter(|(f, o)| {
            let transformed = f.transform.as_ref().filter(|_| *o == TRANSFORM).map(|t| &t.categories);
            seen.insert((*o <= TRANSFORM, &f.matcher.categories, &f.matcher.source, &f.matcher.detected, transformed))
        })
        .collect()
}

/// How many values the lists of `f` name.
fn listed_values(f: &Flow) -> u64 {
    let m = &f.matcher;
    let lists = [&m.destination, &m.categories, &m.source, &m.detected].into_iter().chain(f.transform.iter().map(|t| &t.categories));
    lists.flatten().map(|l| l.len() as u64).sum()
}

/// The witness values of a list: each of its values, or none when the
/// list is left out (it matches anything).
fn pick(l: &Option<Vec<String>>) -> Vec<Option<&str>> {
    match l {
        None => vec![None],
        Some(l) => l.iter().map(|x| Some(x.as_str())).collect(),
    }
}

fn waivable(p: &DataPolicy, c: Class) -> bool {
    p.file.class.get(c).and_then(|s| s.waivable) != Some(false)
}

/// Classification changes that move data across a class-keyed element the
/// flows do not decide (PR-policy-engine-1 and -2): out of a mode scope
/// for its class (unless a scope at least as broad keeps the mode for the
/// new class), out of a velocity limit that lists its class, or into a
/// waiver that lists the new class but not the old one (or into a waivable
/// class from one that is not), or into a waiver by its categories (W1-19d,
/// below). Each loosens what is enforced for that data while every flow
/// outcome may stay the same, so the change is refused.
fn class_keys(checker: &mut Checker, e: &DataPolicy, ch: &Change, out: &mut Vec<Refusal>) -> Result<(), ResolveError> {
    let to = ch.floor;
    let settings = e.file.mode.as_ref();
    let default = settings.and_then(|m| m.default).unwrap_or(Mode::Observe);
    let scopes: Vec<&ModeScope> = settings.and_then(|m| m.scopes.as_ref()).into_iter().flatten().collect();
    let broader = |t: &Option<String>, s: &Option<String>| t.is_none() || t == s;
    let mut found: BTreeSet<&'static str> = BTreeSet::new();
    for from in Class::ALL.into_iter().filter(|c| *c >= ch.pre.class && *c < to) {
        checker.step((scopes.len() + e.file.limit.len() + e.file.waiver.len()) as u64)?;
        for (i, s) in scopes.iter().enumerate() {
            if s.class != Some(from) || s.mode <= default {
                continue;
            }
            checker.step(scopes.len() as u64)?;
            let kept = scopes.iter().any(|t| {
                t.class.is_none_or(|c| c == to)
                    && t.mode >= s.mode
                    && broader(&t.project, &s.project)
                    && broader(&t.env, &s.env)
                    && broader(&t.destination, &s.destination)
            });
            if !kept && found.insert("classification-leaves-scope") {
                refuse(
                    out,
                    "classification-leaves-scope",
                    ch.why.clone(),
                    format!(
                        "it moves {} data to {}, out of mode.scopes[{i}] of the effective policy ({} for {} data), so a lower mode would apply",
                        from.label(),
                        to.label(),
                        s.mode.label(),
                        from.label()
                    ),
                );
            }
        }
        for l in &e.file.limit {
            let leaves = l.matcher.class.as_ref().is_some_and(|c| c.contains(&from) && !c.contains(&to));
            if leaves && found.insert("classification-leaves-limit") {
                refuse(
                    out,
                    "classification-leaves-limit",
                    ch.why.clone(),
                    format!("it moves {} data to {}, out of limit '{}', which would no longer count it", from.label(), to.label(), l.id),
                );
            }
        }
        for w in &e.file.waiver {
            let enters = w.grant.class.as_ref().is_some_and(|c| !c.contains(&from) && c.contains(&to));
            let unlocks = !waivable(e, from) && waivable(e, to);
            if (enters || unlocks) && found.insert("classification-enters-waiver") {
                refuse(
                    out,
                    "classification-enters-waiver",
                    ch.why.clone(),
                    format!(
                        "it moves {} data to {}, which waiver '{}' may loosen and the old class it may not",
                        from.label(),
                        to.label(),
                        w.id
                    ),
                );
            }
        }
    }
    // W1-19d: a change that gives categories to data the org gives none
    // may take `uncategorised` away (when that data was the request's only
    // uncategorised part). A grant that does not name `uncategorised` did
    // not reach the data before; it reaches it after when it leaves
    // `categories` out or names every added category. Every class the
    // data may have after the change is considered.
    // A detector's categories are a view of their own and never take
    // `uncategorised` away (W1-19e), so only a binding is checked here.
    if !ch.categories.is_empty() && ch.pre.categories.is_empty() && ch.pre.detected.is_empty() {
        for w in &e.file.waiver {
            checker.step(1 + (ch.categories.len() * w.grant.categories.as_ref().map_or(0, Vec::len)) as u64)?;
            let g = &w.grant;
            let class_hit = Class::ALL.into_iter().any(|c| c >= to && waivable(e, c) && g.class.as_ref().is_none_or(|l| l.contains(&c)));
            let named = g.categories.as_ref().is_some_and(|l| l.iter().any(|c| c == UNCATEGORISED_CATEGORY));
            let reaches = g.categories.as_ref().is_none_or(|l| ch.categories.iter().all(|c| l.iter().any(|x| x == c)));
            if class_hit && !named && reaches && found.insert("classification-enters-waiver") {
                refuse(
                    out,
                    "classification-enters-waiver",
                    ch.why.clone(),
                    format!(
                        "it gives categories to data that gets none, which waiver '{}' may loosen and that data, uncategorised, it may not \
                         (only a grant that names uncategorised reaches uncategorised content)",
                        w.id
                    ),
                );
            }
        }
    }
    Ok(())
}

/// A flow waiver reaches only a request whose every view the matching flows
/// address, whatever their outcome (FP-2). A project flow of any outcome
/// addresses views too, so it can bring a request the org leaves to the
/// default deny (unwaivable) into an org flow waiver's reach: a loosening
/// that the outcome comparison does not see, since both sides deny. Such a
/// flow is refused (`flow-enters-waiver`) unless one org flow addresses
/// everything it addresses within the grant: every class, destination and
/// operation the two share, each category the grant reaches, and its
/// sources and detections. The check is per flow and per org flow, so it
/// may refuse a flow that several org flows address together.
fn flows_enter_waivers(
    checker: &mut Checker,
    p: &DataPolicy,
    c: &DataPolicy,
    e: &DataPolicy,
    out: &mut Vec<Refusal>,
) -> Result<(), ResolveError> {
    let org: Vec<&Flow> = e.file.flow.iter().filter(|x| p.file.flow.iter().any(|o| o.id == x.id)).collect();
    let grants: Vec<&format::Waiver> =
        e.file.waiver.iter().filter(|w| w.loosens == format::Loosens::Flow && w.grant.outcome.is_some()).collect();
    for fl in &c.file.flow {
        for w in &grants {
            checker.step(CANDIDATE_STEPS + e.file.destination.len() as u64)?;
            let g = &w.grant;
            let classes: Vec<Class> = Class::ALL
                .into_iter()
                .filter(|k| {
                    waivable(e, *k)
                        && g.class.as_ref().is_none_or(|l| l.contains(k))
                        && fl.matcher.class.as_ref().is_none_or(|l| l.contains(k))
                })
                .collect();
            let dests: Vec<&Destination> =
                e.file.destination.iter().filter(|d| dest_hit(&g.destination, d) && dest_hit(&fl.matcher.destination, d)).collect();
            let ops: Vec<Operation> = OPERATIONS
                .into_iter()
                .filter(|o| {
                    g.operation.as_ref().is_none_or(|l| l.contains(o)) && fl.matcher.operation.as_ref().is_none_or(|l| l.contains(o))
                })
                .collect();
            if classes.is_empty() || dests.is_empty() || ops.is_empty() || !cats_meet(&fl.matcher.categories, &g.categories) {
                continue;
            }
            checker.step(org.len() as u64)?;
            let held = org.iter().any(|o| {
                let m = &o.matcher;
                classes.iter().all(|k| m.class.as_ref().is_none_or(|l| l.contains(k)))
                    && dests.iter().all(|d| dest_hit(&m.destination, d))
                    && ops.iter().all(|x| m.operation.as_ref().is_none_or(|l| l.contains(x)))
                    && cats_held(&fl.matcher.categories, &g.categories, &m.categories)
                    && list_held(&fl.matcher.source, &m.source)
                    && list_held(&fl.matcher.detected, &m.detected)
            });
            if !held {
                refuse(
                    out,
                    "flow-enters-waiver",
                    format!("flow '{}'", fl.id),
                    format!(
                        "it decides data that waiver '{}' may loosen and that no org flow decides, so the waiver would reach it \
                         (a waiver loosens only what an org rule decides); add the rule to the org policy or narrow this one",
                        w.id
                    ),
                );
                break;
            }
        }
    }
    Ok(())
}

fn dest_hit(l: &Option<Vec<String>>, d: &Destination) -> bool {
    l.as_ref().is_none_or(|l| l.iter().any(|x| *x == d.id || (x == EXTERNAL_SET && d.is_external())))
}

/// Whether a flow's categories can address a category the grant reaches. A
/// flow without categories may still cover the source or detection that a
/// grant naming only `uncategorised` was waiting for; that is not refused
/// here, and the org's own decision holds (S-11.6).
fn cats_meet(flow: &Option<Vec<String>>, grant: &Option<Vec<String>>) -> bool {
    let reached = |c: &str| grant.as_ref().map_or(c != UNCATEGORISED_CATEGORY, |l| l.iter().any(|x| x == c));
    match (flow, grant) {
        (Some(l), _) => l.iter().any(|c| reached(c)),
        (None, Some(g)) => g.iter().any(|c| c != UNCATEGORISED_CATEGORY),
        (None, None) => true,
    }
}

/// Whether the org flow's categories address every category the project
/// flow addresses that the grant reaches (a list left out addresses every
/// category but `uncategorised`).
fn cats_held(flow: &Option<Vec<String>>, grant: &Option<Vec<String>>, org: &Option<Vec<String>>) -> bool {
    let addressed = |l: &Option<Vec<String>>, c: &str| l.as_ref().map_or(c != UNCATEGORISED_CATEGORY, |l| l.iter().any(|x| x == c));
    let reached = |c: &str| grant.as_ref().map_or(c != UNCATEGORISED_CATEGORY, |l| l.iter().any(|x| x == c));
    match (flow, grant) {
        (Some(l), _) => l.iter().filter(|c| reached(c)).all(|c| addressed(org, c)),
        (None, Some(g)) => org.is_none() || g.iter().all(|c| org.iter().flatten().any(|x| x == c)),
        (None, None) => org.is_none(),
    }
}

/// Whether the org flow's source or detection list addresses (and matches)
/// everything the project flow's does: left out, or a superset.
fn list_held(flow: &Option<Vec<String>>, org: &Option<Vec<String>>) -> bool {
    match (flow, org) {
        (_, None) => true,
        (None, Some(_)) => false,
        (Some(f), Some(o)) => f.iter().all(|x| o.contains(x)),
    }
}

/// Every classification change the project makes, with the facts the org
/// already gives the data it applies to.
fn changes<'a>(p: &'a DataPolicy, c: &'a DataPolicy) -> Vec<Change<'a>> {
    let strings = |l: &'a Option<Vec<String>>| -> BTreeSet<&'a str> { l.iter().flatten().map(String::as_str).collect() };
    let mut out = Vec::new();
    let f = &c.file;
    if let (Some(d), Some(o)) = (f.default_class, p.file.default_class) {
        if d > o {
            let mut ch = Change::new("default_class", d);
            ch.pre.class = o;
            out.push(ch);
        }
    }
    for s in &f.source {
        let mut ch = Change::new(format!("source '{}'", s.id), s.class);
        ch.categories = strings(&s.categories);
        match p.file.source.iter().find(|o| o.id == s.id) {
            Some(o) => {
                // An org binding restated unchanged changes nothing.
                if o.class == s.class && strings(&o.categories) == ch.categories {
                    continue;
                }
                ch.pre = Fact {
                    class: o.class,
                    categories: strings(&o.categories),
                    sources: BTreeSet::from([o.id.as_str()]),
                    detected: BTreeSet::new(),
                };
            }
            None => {
                ch.sources = BTreeSet::from([s.id.as_str()]);
                // Every org binding that covers it applies to the same data.
                for o in p.file.source.iter().filter(|o| covers(&p.globs, &o.matcher, &s.matcher)) {
                    ch.pre.class = ch.pre.class.max(o.class);
                    ch.pre.categories.extend(strings(&o.categories));
                    ch.pre.sources.insert(o.id.as_str());
                }
            }
        }
        out.push(ch);
    }
    for d in &f.detector {
        let mut ch = Change::new(format!("detector '{}'", d.name), d.raises_to);
        ch.categories = strings(&d.adds);
        ch.pre.detected.insert(d.name.as_str());
        if let Some(o) = p.file.detector.iter().find(|o| o.name == d.name) {
            if o.raises_to == d.raises_to && strings(&o.adds) == ch.categories {
                continue;
            }
            ch.pre.class = o.raises_to;
            ch.pre.categories = strings(&o.adds);
        }
        out.push(ch);
    }
    let org_map = p.file.labels.as_ref().and_then(|l| l.map.as_ref());
    for (label, class) in f.labels.iter().flat_map(|l| l.map.iter().flatten()) {
        let old = org_map.and_then(|m| m.get(label)).copied();
        if old == Some(*class) {
            continue;
        }
        let mut ch = Change::new("labels.map", *class);
        // A label that the org does not map makes its data restricted, but
        // the data is also decided at the class it has without the label
        // (P0Ab-11). A mapped one takes those classes out of the range, so
        // each of them is compared.
        ch.pre.class = old.unwrap_or(Class::Public);
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(pairs: &[(&str, &[&str])]) -> SourceMatch {
        let mut s = SourceMatch::default();
        for (k, v) in pairs {
            let v = Some(v.iter().map(|x| x.to_string()).collect());
            match *k {
                "mcp_server" => s.mcp_server = v,
                "tool" => s.tool = v,
                "db" => s.db = v,
                "table" => s.table = v,
                _ => unreachable!(),
            }
        }
        s
    }

    #[test]
    fn binding_overlap_and_cover() {
        let crm = m(&[("mcp_server", &["crm"]), ("tool", &["get_customer", "search_customers"])]);
        let notes = m(&[("mcp_server", &["crm"]), ("tool", &["get_notes"])]);
        let all_crm = m(&[("mcp_server", &["crm"])]);
        let one = m(&[("mcp_server", &["crm"]), ("tool", &["get_customer"])]);
        assert!(!overlaps(&crm, &notes), "disjoint literal tools");
        assert!(overlaps(&crm, &all_crm));
        let mut globs = Globs::default();
        for p in ["cards*", "card*"] {
            globs.add("test", p).unwrap();
        }
        assert!(covers(&globs, &all_crm, &notes) && covers(&globs, &crm, &one));
        assert!(!covers(&globs, &crm, &all_crm) && !covers(&globs, &crm, &notes));
        let cards = m(&[("db", &["payments"]), ("table", &["cards*"])]);
        let visa = m(&[("db", &["payments"]), ("table", &["cards_visa"])]);
        let star = m(&[("db", &["payments"]), ("table", &["card*"])]);
        assert!(covers(&globs, &cards, &visa) && overlaps(&cards, &visa));
        assert!(!covers(&globs, &cards, &star), "a glob is covered only by the same glob");
        assert!(overlaps(&cards, &star), "globs may always overlap");
    }

    #[test]
    fn scope_overlap() {
        let s =
            |project: Option<&str>, mode| ModeScope { project: project.map(Into::into), env: None, class: None, destination: None, mode };
        assert!(scopes_overlap(&s(Some("a"), Mode::Warn), &s(None, Mode::Warn)));
        assert!(!scopes_overlap(&s(Some("a"), Mode::Warn), &s(Some("b"), Mode::Warn)));
    }

    /// The org fixture with `extra` after it, and a project policy for it
    /// with `body`.
    fn pair(extra: &str, body: &str) -> (Box<DataPolicy>, Box<DataPolicy>) {
        let parse = |text: String| match format::parse(text.as_bytes()) {
            Ok(Document::Policy(p)) => p,
            Ok(_) => panic!("not a policy"),
            Err(e) => panic!("{e}"),
        };
        let p = parse(format!("{}{extra}", include_str!("../../tests/data_policy/org.policy.toml")));
        let c = parse(format!(
            "schema_version = 2\nkind = \"aegisq-policy\"\nlevel = \"project\"\nname = \"S\"\nproject = \"support\"\n\
             extends = {{ sha256 = \"{}\" }}\n{body}",
            p.sha256
        ));
        (p, c)
    }

    #[test]
    fn the_step_limit_is_the_last_number_allowed() {
        let mut c = Checker { steps: MAX_CHECK_STEPS - 1 };
        assert!(c.step(1).is_ok(), "exactly the limit is allowed");
        assert!(matches!(c.step(1), Err(ResolveError::TooComplex)));
        let mut c = Checker { steps: 1 };
        assert!(matches!(c.step(u64::MAX), Err(ResolveError::TooComplex)), "the count does not wrap");
    }

    #[test]
    fn a_default_class_the_project_only_restates_is_no_change() {
        // MUT-F1: `>=` here does the whole class search again for nothing. A
        // large policy then runs into the step limit and is refused.
        let raised = |body: &str| {
            let (p, c) = pair("", body);
            changes(&p, &c).len()
        };
        assert_eq!(raised("default_class = \"confidential\"\n"), 0);
        assert_eq!(raised("default_class = \"restricted\"\n"), 1);
    }

    /// The steps of checking the org fixture with `extra` against itself.
    fn steps(extra: &str) -> u64 {
        let (p, c) = pair(extra, "");
        let mut checker = Checker { steps: 0 };
        let mut refusals = Vec::new();
        checker.outcomes(&p, &c, &p, &mut refusals).unwrap();
        assert!(refusals.is_empty());
        checker.steps
    }

    fn flows(n: usize, matcher: &str, outcome: &str) -> String {
        (0..n).map(|i| format!("\n[[flow]]\nid = \"n{i}\"\nmatch = {{ {matcher} }}\noutcome = \"{outcome}\"\n")).collect()
    }

    const CELL: &str = "class = [\"public\"], destination = [\"internal-llm\"], operation = [\"llm.embed\"]";

    #[test]
    fn flows_with_the_same_lists_add_work_in_proportion() {
        // FP-7: each such flow made the candidates of the first over again,
        // and permissive ones were also combined with each other. Now only
        // the decisions grow, by one evaluation a flow: 80 flows take about
        // 5 times the steps of one (17 to 23 times without the change).
        let lists = "source = [\"payments-db\", \"kb-articles\"], categories = [\"pii\", \"phi\"], detected = [\"email\", \"iban\"]";
        for outcome in ["deny", "allow"] {
            let same = |n| steps(&flows(n, &format!("{CELL}, {lists}"), outcome));
            let (one, many) = (same(1), same(80));
            assert!(many < 8 * one, "{outcome}: {one} steps for one flow, {many} for 80");
        }
    }

    #[test]
    fn candidates_and_listed_values_count_as_steps() {
        // Building a candidate counts, not only deciding it: 5 categories by
        // 9 detections, from both sides.
        let all = "\"aba-routing\", \"bic\", \"date-of-birth\", \"email\", \"iban\", \"ip-address\", \"national-id\", \"payment-card\", \"phone\"";
        let base = steps("");
        let lists = format!("categories = [\"pii\", \"phi\", \"pci\", \"source-code\", \"customer-content\"], detected = [{all}]");
        let wide = steps(&flows(1, &format!("{CELL}, {lists}"), "deny"));
        assert!(wide - base > 2 * 45 * 45 * CANDIDATE_STEPS, "{base} steps without the flow, {wide} with it");
    }

    #[test]
    fn each_part_of_the_check_counts_what_it_does() {
        let waivers: String = (0..3)
            .map(|i| {
                format!(
                    "\n[[waiver]]\nid = \"w{i}\"\nloosens = \"flow\"\ngrant = {{ class = [\"internal\"], destination = [\"anthropic-us\"], \
                     categories = [\"pii\", \"phi\"], outcome = \"allow\" }}\napproved_by = \"A person\"\nreason = \"evaluation\"\n\
                     granted_on = 2027-01-01\nuntil = 2027-01-31\n"
                )
            })
            .collect();
        let lists = "destination = [\"internal-llm\", \"anthropic-us\"], categories = [\"pii\", \"phi\", \"pci\"], \
                     source = [\"payments-db\", \"kb-articles\"], detected = [\"email\", \"iban\"]";
        let (p, c) = pair(&(waivers + &flows(2, lists, "allow")), &flows(1, "class = [\"public\"]", "deny"));
        let flow = p.file.flow.last().unwrap();
        assert_eq!(listed_values(flow), 2 + 3 + 2 + 2);
        let (scopes, limits, waivers) = (1, 1, 3);
        assert_eq!((p.file.limit.len(), p.file.waiver.len()), (limits, waivers));

        // A witness set for each choice of one value from each list.
        let mut checker = Checker { steps: 0 };
        let nothing = Fact::none();
        assert_eq!(checker.witness_sets(flow, &nothing).unwrap().len(), 3 * 2 * 2);
        assert_eq!(checker.steps, 12 * CANDIDATE_STEPS);

        // Nothing to cover: one look over the two flows.
        let mut checker = Checker { steps: 0 };
        assert_eq!(checker.coverings(&[(flow, 0), (flow, 0)], &nothing).unwrap().len(), 1);
        assert_eq!(checker.steps, 2 + 1);

        // Each class the data leaves reads the scopes, limits and waivers;
        // then each waiver compares its categories with the added ones.
        let mut change = Change::new("", Class::Restricted);
        change.pre.class = Class::Internal;
        change.categories = BTreeSet::from(["pii", "phi", "pci"]);
        let mut checker = Checker { steps: 0 };
        class_keys(&mut checker, &p, &change, &mut Vec::new()).unwrap();
        assert_eq!(checker.steps, (2 * (scopes + limits + waivers) + waivers * (1 + 3 * 2)) as u64);

        // Each project flow against each waiver reads the destinations.
        let mut checker = Checker { steps: 0 };
        flows_enter_waivers(&mut checker, &p, &c, &p, &mut Vec::new()).unwrap();
        assert_eq!(checker.steps, waivers as u64 * (CANDIDATE_STEPS + p.file.destination.len() as u64));
    }
}
