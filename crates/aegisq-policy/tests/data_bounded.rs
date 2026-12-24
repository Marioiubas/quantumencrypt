//! Bounded exhaustive checks of the data-policy decision engine
//! (docs/FORMAL_VERIFICATION_PLAN.md, results E-1 to E-11).
//!
//! The property tests in `data_per_part.rs` sample a large space at random.
//! These tests enumerate **every** policy and request inside a small, stated
//! universe (the "bound", section 2 of the plan) and check invariants of
//! docs/FORMAL_POLICY_SPEC.md section 14 on all of them. Inside the bound a
//! pass is exhaustive; outside it, it says nothing. It is not a proof about
//! the engine, and the engine's code is not modelled: the tests call it.
//!
//! Two bounds:
//! - the default (`cargo test`), small enough for every CI run;
//! - the full bound, with `AEGISQ_BOUNDED=full`, run in release mode and
//!   recorded with its revision in the plan's results table.
//!
//! The counts each test prints and asserts are the size of what was
//! enumerated, so a change that shrinks the universe fails the test instead
//! of passing on less.
//!
//! Everything is synthetic: hosts are under `.invalid`, names are made up.

use aegisq_policy::data::engine::{self, Counters, Decision, Detection, Facts, Part, Scope, SourceFacts};
use aegisq_policy::data::format::{self, DataPolicy, Document, Operation, Outcome};
use aegisq_policy::data::resolve;
use std::collections::BTreeSet;
use std::path::Path;
use time::macros::date;
use time::Date;

mod floor_relation;
use floor_relation::broken;

const AS_OF: Date = date!(2027 - 02 - 01);

fn full() -> bool {
    std::env::var("AEGISQ_BOUNDED").as_deref() == Ok("full")
}

fn parse_policy(text: &str) -> Box<DataPolicy> {
    match format::parse(text.as_bytes()) {
        Ok(Document::Policy(p)) => p,
        Ok(Document::Waivers(_)) => panic!("a waiver file"),
        Err(e) => panic!("{e}\n---\n{text}"),
    }
}

// ---------------------------------------------------------------------------
// The universe

/// One flow rule of the universe: each field is an index into the tables
/// below.
#[derive(Clone, Copy, Debug)]
struct Shape {
    class: usize,
    source: usize,
    detected: usize,
    destination: usize,
    outcome: usize,
}

const CLASS_M: [Option<&str>; 3] = [None, Some("internal"), Some("confidential")];
const SOURCE_M: [Option<&str>; 2] = [None, Some("crm-records")];
const DETECTED_M: [Option<&str>; 2] = [None, Some("email")];
const DEST_M: [Option<&str>; 2] = [None, Some("anthropic-us")];
const OUTCOMES: [&str; 6] = [
    "outcome = \"deny\"\n",
    "outcome = \"allow\"\n",
    "transform = { kind = \"redact\" }\noutcome = \"allow-with-transform\"\n",
    "transform = { kind = \"drop-field\", categories = [\"pii\"] }\noutcome = \"allow-with-transform\"\n",
    "outcome = \"reroute\"\nreroute_to = \"internal-llm\"\n",
    "outcome = \"reroute\"\nreroute_to = \"openai-eu-gpt\"\n",
];

/// Every flow shape. The default bound leaves out the source and detection
/// matches and the drop-field outcome; neither bound matches the
/// destination `internal-llm` (the reroute targets' flows are `ACCEPT`).
fn shapes() -> Vec<Shape> {
    let (sources, detected_n, outcomes) = if full() { (SOURCE_M.len(), DETECTED_M.len(), OUTCOMES.len()) } else { (1, 1, 5) };
    let mut v = Vec::new();
    for class in 0..CLASS_M.len() {
        for source in 0..sources {
            for detected in 0..detected_n {
                for destination in 0..DEST_M.len() {
                    for o in 0..outcomes {
                        // Index 3 (drop-field) is left out of the default bound,
                        // 4 and 5 (the reroutes) are always in.
                        let outcome = if !full() && o >= 3 { o + 1 } else { o };
                        v.push(Shape { class, source, detected, destination, outcome });
                    }
                }
            }
        }
    }
    v
}

fn flow_text(i: usize, s: Shape) -> String {
    let mut m = Vec::new();
    if let Some(c) = CLASS_M[s.class] {
        m.push(format!("class = [\"{c}\"]"));
    }
    if let Some(x) = SOURCE_M[s.source] {
        m.push(format!("source = [\"{x}\"]"));
    }
    if let Some(d) = DETECTED_M[s.detected] {
        m.push(format!("detected = [\"{d}\"]"));
    }
    if let Some(d) = DEST_M[s.destination] {
        m.push(format!("destination = [\"{d}\"]"));
    }
    format!("[[flow]]\nid = \"f{i}\"\nmatch = {{ {} }}\n{}", m.join(", "), OUTCOMES[s.outcome])
}

/// What the reroute targets accept, appended after the generated flows: no
/// flow (A0); every category (A1); or internal data with a redaction and
/// confidential data as it is (A2, the shape of FORMAL_POLICY_SPEC FP-1).
const ACCEPT: [&str; 3] = [
    "",
    "[[flow]]\nid = \"acc\"\nmatch = { categories = [\"pii\", \"pci\", \"hr\", \"uncategorised\"], destination = [\"internal-llm\", \"openai-eu-gpt\"] }\noutcome = \"allow\"\n",
    "[[flow]]\nid = \"acc-i\"\nmatch = { class = [\"internal\"], destination = [\"internal-llm\", \"openai-eu-gpt\"] }\ntransform = { kind = \"redact\" }\noutcome = \"allow-with-transform\"\n\
     [[flow]]\nid = \"acc-c\"\nmatch = { class = [\"confidential\"], destination = [\"internal-llm\", \"openai-eu-gpt\"] }\noutcome = \"allow\"\n",
];

/// The fixed part of every policy: the example org's destinations, two
/// sources, one detector, and a mode.
fn base(mode: &str, raises_to: &str) -> String {
    let o = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/data-policy/org.policy.toml")).unwrap();
    let destinations = &o[o.find("[[destination]]").unwrap()..o.find("[[flow]]").unwrap()];
    format!(
        "schema_version = 2\nkind = \"aegisq-policy\"\nlevel = \"org\"\nname = \"Bounded\"\ndefault_class = \"internal\"\n\
         [class.public]\ndescription = \"p\"\n[class.internal]\ndescription = \"i\"\n\
         [class.confidential]\ndescription = \"c\"\ndeclassifiable_by = [\"redact\", \"drop-field\"]\n\
         [class.restricted]\ndescription = \"r\"\n\
         [categories]\nnames = [\"pii\", \"pci\", \"hr\"]\n\
         [labels]\nmap = {{ \"Corp-Internal\" = \"internal\" }}\n\
         [[source]]\nid = \"crm-records\"\nmatch = {{ mcp_server = [\"crm\"] }}\nclass = \"confidential\"\ncategories = [\"pii\"]\n\
         [[source]]\nid = \"wiki-pages\"\nmatch = {{ mcp_server = [\"wiki\"] }}\nclass = \"internal\"\n\
         [[detector]]\nname = \"email\"\nraises_to = \"{raises_to}\"\nadds = [\"pii\"]\n\
         {destinations}[mode]\ndefault = \"{mode}\"\n"
    )
}

/// Every policy of the universe: each mode, detector setting and `ACCEPT`
/// variant, with one flow or an unordered pair of flows. The flows go
/// before `[mode]`, which TOML requires of an array of tables after a table,
/// so they are spliced in.
fn policies() -> Vec<String> {
    let sh = shapes();
    let modes: &[&str] = &["fail-closed", "transform"];
    let raises: &[&str] = if full() { &["confidential", "restricted"] } else { &["confidential"] };
    let mut out = Vec::new();
    for mode in modes {
        for r in raises {
            let b = base(mode, r);
            let at = b.find("[mode]").unwrap();
            for acc in ACCEPT {
                for i in 0..sh.len() {
                    for j in i..=sh.len() {
                        let mut flows = flow_text(0, sh[i]);
                        if j < sh.len() {
                            flows += &flow_text(1, sh[j]);
                        }
                        out.push(format!("{}{flows}{acc}{}", &b[..at], &b[at..]));
                    }
                }
            }
        }
    }
    out
}

/// A part: its source (crm, wiki or none) and whether email was detected.
fn part(source: usize, email: bool) -> Part {
    Part {
        source: [Some("crm"), Some("wiki"), None][source].map(|s| SourceFacts { mcp_server: Some(s.into()), ..Default::default() }),
        label: None,
        asserted_label: None,
        detections: if email { vec![Detection { detector: "email".into(), count: 1 }] } else { Vec::new() },
    }
}

/// The kinds of part: a source (crm, wiki or none) and whether email was
/// detected. The default bound leaves out the wiki source.
fn part_kinds() -> Vec<(usize, bool)> {
    let sources: &[usize] = if full() { &[0, 1, 2] } else { &[0, 2] };
    sources.iter().flat_map(|&s| [(s, false), (s, true)]).collect()
}

/// Every request: each destination, with zero, one or two parts (two parts
/// as an unordered pair). The default bound leaves out `openai-eu-gpt`.
fn requests() -> Vec<Facts> {
    let kinds = part_kinds();
    let mut sets: Vec<Vec<Part>> = vec![Vec::new()];
    for (i, a) in kinds.iter().enumerate() {
        sets.push(vec![part(a.0, a.1)]);
        for b in &kinds[i..] {
            sets.push(vec![part(a.0, a.1), part(b.0, b.1)]);
        }
    }
    let mut out = Vec::new();
    let dests: &[&str] = if full() { &["anthropic-us", "internal-llm", "openai-eu-gpt"] } else { &["anthropic-us", "internal-llm"] };
    for dest in dests {
        for parts in &sets {
            out.push(Facts {
                as_of: AS_OF,
                principal: None,
                scope: Scope { project: Some("support".into()), env: None },
                operation: Operation::LlmChat,
                destination: (*dest).into(),
                parts: parts.clone(),
                session_taint: None,
                kill_switch: Vec::new(),
                drift: Vec::new(),
                counters: Counters { requests: Some(0), bytes: Some(0), distinct_entities: Some(0), tool_calls: Some(0) },
                transform_fails: false,
                unreachable: Vec::new(),
            });
        }
    }
    out
}

/// What a decision means, without the order of its diagnostic rule list.
fn semantic(d: &Decision) -> impl PartialEq + std::fmt::Debug {
    (
        (d.outcome, d.would_be, d.mode, d.class, d.effective_class),
        d.transforms.iter().copied().collect::<BTreeSet<_>>(),
        d.obligations.clone(),
        d.reroute_to.clone(),
        d.waivers.iter().cloned().collect::<BTreeSet<_>>(),
        d.rules.iter().cloned().collect::<BTreeSet<_>>(),
    )
}

fn looser(after: &Decision, before: &Decision) -> bool {
    after.outcome.restrictiveness() < before.outcome.restrictiveness()
        || after.would_be.restrictiveness() < before.would_be.restrictiveness()
}

/// The size of each universe, asserted so that it cannot shrink unseen.
fn expect_sizes(policies: usize, requests: usize) {
    let want = if full() { (12 * (144 * 145 / 2 + 144), 3 * 28) } else { (6 * (30 * 31 / 2 + 30), 2 * 15) };
    assert_eq!((policies, requests), want, "the bound changed: update the plan's results table");
}

// ---------------------------------------------------------------------------
// The checks

/// E-1 (I-3, I-4, I-23): adding the email detection to any part never
/// loosens the outcome or `would_be`, and at an equal allow-with-transform
/// or reroute to the same target no obligation is dropped or narrowed.
/// E-2 (I-22): adding any part never loosens the decision, and keeps the
/// other parts' obligations when the outcome and target are unchanged.
/// E-6 (I-14): evaluating twice gives the same decision.
#[test]
fn bounded_monotonicity_in_detections_and_parts() {
    let (ps, rs) = (policies(), requests());
    expect_sizes(ps.len(), rs.len());
    let extra: Vec<Part> = part_kinds().into_iter().map(|(s, e)| part(s, e)).collect();
    let (mut pairs_det, mut pairs_part, mut kept) = (0u64, 0u64, 0u64);
    for text in &ps {
        let p = parse_policy(text);
        for f in &rs {
            let d = engine::evaluate(&p, f);
            assert_eq!(semantic(&d), semantic(&engine::evaluate(&p, f)), "not deterministic:\n{text}\n{f:?}");
            let base_parts = if f.parts.is_empty() { vec![Part::default()] } else { f.parts.clone() };
            for i in 0..base_parts.len() {
                if !base_parts[i].detections.is_empty() {
                    continue;
                }
                let mut g = f.clone();
                g.parts = base_parts.clone();
                g.parts[i].detections.push(Detection { detector: "email".into(), count: 1 });
                let a = engine::evaluate(&p, &g);
                let ctx = || format!("policy:\n{text}\nbefore {d:?}\nafter {a:?}\nfacts {g:?}");
                assert!(!looser(&a, &d), "E-1: a detection loosened the decision: {}", ctx());
                let same = (a.outcome == Outcome::AllowWithTransform && d.outcome == Outcome::AllowWithTransform)
                    || (a.outcome == Outcome::Reroute && d.outcome == Outcome::Reroute && a.reroute_to == d.reroute_to);
                if same {
                    assert!(d.transforms.iter().all(|t| a.transforms.contains(t)), "E-1: a transform was dropped: {}", ctx());
                    assert!(engine::obligations_held(&a.obligations, &d.obligations), "E-1: an obligation was narrowed: {}", ctx());
                }
                pairs_det += 1;
            }
            for x in &extra {
                let mut g = f.clone();
                g.parts = base_parts.clone();
                g.parts.push(x.clone());
                let a = engine::evaluate(&p, &g);
                let ctx = || format!("policy:\n{text}\nbefore {d:?}\nafter {a:?}\nfacts {g:?}");
                assert!(!looser(&a, &d), "E-2: adding a part loosened the decision: {}", ctx());
                if a.outcome == d.outcome && a.reroute_to == d.reroute_to {
                    assert!(engine::obligations_held(&a.obligations, &d.obligations), "E-2: an obligation was taken away: {}", ctx());
                    kept += 1;
                }
                pairs_part += 1;
            }
        }
    }
    println!("E-1 pairs {pairs_det}, E-2 pairs {pairs_part} (outcome kept {kept})");
    assert!(pairs_det > 0 && pairs_part > 0 && kept > 0);
}

/// `text` with its `[[flow]]` blocks (which sit together before `[mode]`)
/// in reverse order.
fn reversed_flows(text: &str) -> String {
    let (start, end) = (text.find("[[flow]]").unwrap(), text.find("[mode]").unwrap());
    let mut blocks: Vec<String> = Vec::new();
    for line in text[start..end].split_inclusive('\n') {
        if line.starts_with("[[flow]]") {
            blocks.push(String::new());
        }
        blocks.last_mut().unwrap().push_str(line);
    }
    blocks.reverse();
    format!("{}{}{}", &text[..start], blocks.concat(), &text[end..])
}

/// E-3 (I-19): reversing the order of all flows of a policy (the generated
/// ones and the targets' acceptance flows) changes no decision.
#[test]
fn bounded_flow_order_independence() {
    let (ps, rs) = (policies(), requests());
    expect_sizes(ps.len(), rs.len());
    let mut compared = 0u64;
    for text in &ps {
        let p = parse_policy(text);
        if p.file.flow.len() < 2 {
            continue;
        }
        let q = parse_policy(&reversed_flows(text));
        for f in &rs {
            let (d, e) = (engine::evaluate(&p, f), engine::evaluate(&q, f));
            assert_eq!(semantic(&d), semantic(&e), "E-3: the order of flows changed a decision:\n{text}\nfacts {f:?}");
            compared += 1;
        }
    }
    println!("E-3 compared {compared}");
    assert!(compared > 0);
}

/// E-4 (I-11): the resolver's reference model, written apart from the
/// engine, decides as the engine does in `fail-closed` (outcome, transforms,
/// reroute target).
/// E-5 (I-15, I-16, I-20): every obligation names a part and flows of its
/// kind, the obligations' kinds are the decision's transforms, and no flow
/// that requires a transform is without a part it holds on.
#[test]
fn bounded_reference_model_and_obligations() {
    let (ps, rs) = (policies(), requests());
    expect_sizes(ps.len(), rs.len());
    let (mut compared, mut carried) = (0u64, 0u64);
    for text in &ps {
        let p = parse_policy(text);
        let fail_closed = text.contains("default = \"fail-closed\"");
        for f in &rs {
            let d = engine::evaluate(&p, f);
            let c = engine::classified(&p, f);
            let ctx = || format!("policy:\n{text}\ndecision {d:?}\nfacts {f:?}");
            if fail_closed {
                let parts: Vec<resolve::ReferencePart> = c
                    .parts
                    .iter()
                    .map(|cp| resolve::ReferencePart {
                        categories: cp.categories.iter().map(String::as_str).collect(),
                        sources: cp.sources.iter().map(String::as_str).collect(),
                        detections: cp.detections.iter().map(|(d, adds)| (d.as_str(), adds.iter().map(String::as_str).collect())).collect(),
                    })
                    .collect();
                let scope = resolve::ReferenceScope { project: f.scope.project.as_deref(), env: f.scope.env.as_deref() };
                let r = resolve::reference_decision_parts(
                    &p,
                    c.lowest_class,
                    c.class,
                    &parts,
                    &f.destination,
                    f.operation,
                    f.as_of,
                    Some(scope),
                );
                let flows = if d.rule() == engine::REROUTE_FAILED { Outcome::Deny } else { d.would_be };
                assert_eq!(flows, r.outcome, "E-4: {}\nreference {r:?}", ctx());
                if d.rule() != engine::REROUTE_FAILED {
                    assert_eq!((&d.transforms, &d.reroute_to), (&r.transforms, &r.reroute_to), "E-4: {}\nreference {r:?}", ctx());
                }
                compared += 1;
            }
            assert_eq!(engine::combine_transforms(d.obligations.iter().map(|o| o.kind)), d.transforms, "E-5: {}", ctx());
            for o in &d.obligations {
                assert!(o.part < c.parts.len() && !o.flows.is_empty(), "E-5: {}", ctx());
                for id in &o.flows {
                    let fl = p.file.flow.iter().find(|x| x.id == *id).unwrap_or_else(|| panic!("E-5: no flow {id}: {}", ctx()));
                    assert_eq!(fl.transform.as_ref().map(|t| t.kind.0), Some(o.kind), "E-5: flow {id}: {}", ctx());
                }
                carried += 1;
            }
        }
    }
    println!("E-4 compared {compared}, E-5 obligations {carried}");
    assert!(compared > 0 && carried > 0);
}

// ---------------------------------------------------------------------------
// F-1 and F-2 of the plan (section 4): modes, waivers, limits (E-8 to E-10)
// and resolver soundness (E-7). These use the single-flow policies of the
// universe above (one generated flow, every mode, detector setting and
// acceptance variant), so that each added dimension stays exhaustive at a
// run time CI can afford.

/// The policies of `policies()` with one generated flow.
fn single_flow_policies() -> Vec<String> {
    let sh = shapes();
    let raises: &[&str] = if full() { &["confidential", "restricted"] } else { &["confidential"] };
    let mut out = Vec::new();
    for mode in ["fail-closed", "transform"] {
        for r in raises {
            let b = base(mode, r);
            let at = b.find("[mode]").unwrap();
            for acc in ACCEPT {
                for s in &sh {
                    out.push(format!("{}{}{acc}{}", &b[..at], flow_text(0, *s), &b[at..]));
                }
            }
        }
    }
    let raises_n = raises.len();
    assert_eq!(out.len(), 2 * raises_n * ACCEPT.len() * sh.len(), "the bound changed: update the plan's results table");
    out
}

/// The decision without its diagnostics: what is enforced and why it
/// would be, without rule and waiver lists.
fn effect(d: &Decision) -> impl PartialEq + std::fmt::Debug {
    (
        (d.outcome, d.would_be, d.mode, d.class, d.effective_class),
        d.transforms.iter().copied().collect::<BTreeSet<_>>(),
        d.obligations.clone(),
        d.reroute_to.clone(),
    )
}

/// E-8 (S-3.3, S-10.4): for every single-flow policy in each of the four
/// modes and every request, (a) the outcome is ordered by the mode
/// (`observe` <= `warn` <= `transform` <= `fail-closed` in restrictiveness),
/// (b) `would_be` is the same in every mode, (c) in `fail-closed` the
/// outcome is `would_be`, (d) in `observe` the outcome is `allow` and
/// (e) in `warn` it is `allow` or `warn`, in both with every effect
/// dropped. The universe has no kill switch, credential or drift, so no
/// Always built-in fires; an undeclared or TEE-only destination is not in
/// it either.
#[test]
fn bounded_modes_order_outcomes_and_keep_would_be() {
    let rs = requests();
    let modes = ["observe", "warn", "transform", "fail-closed"];
    let mut compared = 0u64;
    let mut differs = 0u64;
    for text in single_flow_policies().iter().filter(|t| t.contains("default = \"transform\"")) {
        let ps: Vec<Box<DataPolicy>> =
            modes.iter().map(|m| parse_policy(&text.replace("default = \"transform\"", &format!("default = \"{m}\"")))).collect();
        for f in &rs {
            let ds: Vec<Decision> = ps.iter().map(|p| engine::evaluate(p, f)).collect();
            let ctx = || format!("policy:\n{text}\nfacts {f:?}\ndecisions {ds:#?}");
            for k in 1..ds.len() {
                assert!(ds[k - 1].outcome.restrictiveness() <= ds[k].outcome.restrictiveness(), "E-8a: {}", ctx());
                assert_eq!(ds[k - 1].would_be, ds[k].would_be, "E-8b: {}", ctx());
            }
            assert_eq!(ds[3].outcome, ds[3].would_be, "E-8c: {}", ctx());
            for (k, allowed) in [(0, &[Outcome::Allow][..]), (1, &[Outcome::Allow, Outcome::Warn][..])] {
                let d = &ds[k];
                assert!(allowed.contains(&d.outcome), "E-8d/e: {}", ctx());
                assert!(d.transforms.is_empty() && d.obligations.is_empty() && d.reroute_to.is_none(), "E-8d/e effects: {}", ctx());
            }
            if ds[0].outcome != ds[3].outcome {
                differs += 1;
            }
            compared += 1;
        }
    }
    println!("E-8 compared {compared} requests in four modes ({differs} where the mode changed the outcome)");
    assert!(compared > 0 && differs > 0);
}

/// One waiver entry. `window` 0 is in force on `AS_OF`, 1 has lapsed,
/// 2 has not started; `scope` 0 is none, 1 the request's project, 2 another.
fn waiver_text(grant: &str, loosens: &str, window: usize, scope: usize) -> String {
    let (from, until) = [("2027-01-15", "2027-03-01"), ("2026-10-01", "2026-12-01"), ("2027-03-01", "2027-04-01")][window];
    let scope = ["", "scope = { project = \"support\" }\n", "scope = { project = \"payments\" }\n"][scope];
    format!(
        "[[waiver]]\nid = \"w\"\nloosens = \"{loosens}\"\ngrant = {{ {grant} }}\n{scope}approved_by = \"Test Person\"\n\
         reason = \"bounded check\"\ngranted_on = {from}\nuntil = {until}\n"
    )
}

/// Every waiver grant of the universe: flow grants by class, destination,
/// categories and outcome, and mode grants.
/// The default bound leaves out the `internal` class, the `internal-llm`
/// destination, the `pii`-only categories, the `warn` outcome and the
/// `warn` and `transform` modes.
fn waiver_grants() -> Vec<(&'static str, String)> {
    let f = full();
    let pick = |all: &[&'static str], default: &[usize]| -> Vec<&'static str> {
        if f {
            all.to_vec()
        } else {
            default.iter().map(|&i| all[i]).collect()
        }
    };
    let mut v = Vec::new();
    for class in pick(&["", "class = [\"internal\"], ", "class = [\"confidential\"], "], &[0, 2]) {
        for dest in pick(&["", "destination = [\"anthropic-us\"], ", "destination = [\"internal-llm\"], "], &[0, 1]) {
            for cats in pick(&["", "categories = [\"pii\"], ", "categories = [\"pii\", \"uncategorised\"], "], &[0, 2]) {
                for outcome in pick(&["allow", "warn"], &[0]) {
                    v.push(("flow", format!("{class}{dest}{cats}outcome = \"{outcome}\"")));
                }
            }
        }
    }
    for mode in pick(&["observe", "warn", "transform"], &[0]) {
        v.push(("mode", format!("mode = \"{mode}\"")));
    }
    assert_eq!(v.len(), if f { 57 } else { 9 }, "the bound changed: update the plan's results table");
    v
}

/// E-9 (I-17, S-8): for every single-flow policy, every waiver of the
/// universe and every request: (a) a waiver that is not in force on the
/// date, or is scoped to another project, changes nothing; (b) a request
/// that the policy without waivers leaves to the default deny is lifted by
/// no flow waiver, and keeps its `would_be` and deciding rule under any
/// waiver; (c) a waiver never makes a decision more restrictive.
#[test]
fn bounded_waivers_loosen_only_what_a_rule_decides() {
    let rs = requests();
    let grants = waiver_grants();
    let (mut checked, mut defaults, mut applied) = (0u64, 0u64, 0u64);
    for text in single_flow_policies() {
        let bare = parse_policy(&text);
        let bare_ds: Vec<Decision> = rs.iter().map(|f| engine::evaluate(&bare, f)).collect();
        for (loosens, grant) in &grants {
            for window in 0..3 {
                for scope in 0..3 {
                    // Lapsed or future waivers in every scope, in-force ones in each scope.
                    if window > 0 && scope > 0 {
                        continue;
                    }
                    let wtext = format!("{text}{}", waiver_text(grant, loosens, window, scope));
                    let p = parse_policy(&wtext);
                    for (f, b) in rs.iter().zip(&bare_ds) {
                        let d = engine::evaluate(&p, f);
                        let ctx = || format!("policy:\n{wtext}\nfacts {f:?}\nbare {b:?}\nwaived {d:?}");
                        if window > 0 || scope == 2 {
                            assert_eq!(semantic(&d), semantic(b), "E-9a: an inactive waiver changed a decision: {}", ctx());
                        }
                        if b.rule() == engine::DEFAULT_DENY {
                            defaults += 1;
                            assert!(*loosens != "flow" || d.waivers.is_empty(), "E-9b: a flow waiver lifted a default deny: {}", ctx());
                            assert_eq!((d.would_be, d.rule()), (b.would_be, b.rule()), "E-9b: {}", ctx());
                        }
                        assert!(
                            d.outcome.restrictiveness() <= b.outcome.restrictiveness()
                                && d.would_be.restrictiveness() <= b.would_be.restrictiveness(),
                            "E-9c: a waiver tightened a decision: {}",
                            ctx()
                        );
                        if !d.waivers.is_empty() {
                            applied += 1;
                        }
                        checked += 1;
                    }
                }
            }
        }
    }
    println!("E-9 checked {checked} (default denies {defaults}, waiver applied {applied})");
    assert!(checked > 0 && defaults > 0 && applied > 0);
}

/// Every limit of the universe: one cap of 5 requests per hour, matching
/// everything or by class, category or destination, with each `on_exceed`.
fn limit_texts() -> Vec<String> {
    let mut v = Vec::new();
    for m in ["", "class = [\"confidential\"]", "categories = [\"pii\"]", "destination = [\"anthropic-us\"]"] {
        for on in [
            "on_exceed = \"deny\"",
            "on_exceed = \"kill\"",
            "on_exceed = \"warn\"",
            "on_exceed = \"reroute\"\nreroute_to = \"internal-llm\"",
        ] {
            v.push(format!("[[limit]]\nid = \"lim\"\nmatch = {{ {m} }}\nwindow = \"1h\"\nmax_requests = 5\n{on}\n"));
        }
    }
    v
}

/// E-10 (I-8, S-9): for every single-flow policy, every limit of the
/// universe and every request with the request counter at 0, 5 (the cap),
/// 6 or missing: (a) a counter at or under the cap decides as the policy
/// without the limit; (b) a missing counter decides as an exceeded one;
/// (c) exceeding never loosens; (d) a firing `deny` or `kill` limit
/// denies in `fail-closed` and `transform`; (e) a limit waiver in force
/// for the limit, whose grant names every category (a grant without
/// `categories` does not reach `uncategorised`, S-8.3), decides as the
/// policy without it.
#[test]
fn bounded_limits_never_loosen_and_a_missing_counter_is_exceeded() {
    let rs = requests();
    let (mut checked, mut fired) = (0u64, 0u64);
    let with = |f: &Facts, n: Option<u64>| {
        let mut g = f.clone();
        g.counters.requests = n;
        g
    };
    for text in single_flow_policies() {
        let bare = parse_policy(&text);
        let enforcing = true; // both modes of the universe enforce (fail-closed, transform)
        for limit in limit_texts() {
            let ltext = format!("{text}{limit}");
            let p = parse_policy(&ltext);
            let wtext = format!(
                "{ltext}{}",
                waiver_text("limit = \"lim\", categories = [\"pii\", \"pci\", \"hr\", \"uncategorised\"]", "limit", 0, 0)
            );
            let pw = parse_policy(&wtext);
            for f in &rs {
                let b = engine::evaluate(&bare, f);
                let d: Vec<Decision> = [Some(0), Some(5), Some(6), None].into_iter().map(|n| engine::evaluate(&p, &with(f, n))).collect();
                let ctx = || format!("policy:\n{ltext}\nfacts {f:?}\nbare {b:?}\ndecisions {d:#?}");
                assert_eq!(effect(&d[0]), effect(&b), "E-10a (0): {}", ctx());
                assert_eq!(effect(&d[1]), effect(&b), "E-10a (5): {}", ctx());
                assert_eq!(effect(&d[2]), effect(&d[3]), "E-10b: {}", ctx());
                assert!(
                    d[2].outcome.restrictiveness() >= d[1].outcome.restrictiveness()
                        && d[2].would_be.restrictiveness() >= d[1].would_be.restrictiveness(),
                    "E-10c: {}",
                    ctx()
                );
                if d[2].rules.iter().any(|r| r == "lim") {
                    fired += 1;
                    if enforcing && (limit.contains("\"deny\"") || limit.contains("\"kill\"")) {
                        assert_eq!(d[2].outcome, Outcome::Deny, "E-10d: {}", ctx());
                    }
                }
                let w = engine::evaluate(&pw, &with(f, Some(6)));
                assert_eq!(effect(&w), effect(&b), "E-10e: a limit waiver: {}", ctx());
                checked += 1;
            }
        }
    }
    println!("E-10 checked {checked} (limit fired in {fired})");
    assert!(checked > 0 && fired > 0);
}

/// Every project flow of the E-7 universe: class, destination and outcome.
/// The default bound leaves out the `internal` class and the
/// `anthropic-us` destination.
fn project_flows() -> Vec<String> {
    let mut v = Vec::new();
    let classes: &[Option<&str>] = if full() { &CLASS_M } else { &[None, Some("confidential")] };
    let dests: &[Option<&str>] = if full() { &[None, Some("anthropic-us"), Some("internal-llm")] } else { &[None, Some("internal-llm")] };
    for class in classes.iter().copied() {
        for dest in dests.iter().copied() {
            for outcome in OUTCOMES {
                let mut m = Vec::new();
                if let Some(c) = class {
                    m.push(format!("class = [\"{c}\"]"));
                }
                if let Some(d) = dest {
                    m.push(format!("destination = [\"{d}\"]"));
                }
                v.push(format!("[[flow]]\nid = \"p0\"\nmatch = {{ {} }}\n{outcome}", m.join(", ")));
            }
        }
    }
    assert_eq!(v.len(), if full() { 54 } else { 24 }, "the bound changed: update the plan's results table");
    v
}

/// E-7 (I-10, S-11.4): for every single-flow org policy (in the default
/// bound: the `transform` ones with the A2 acceptance flows) and every project
/// of zero or one flow, with or without raising `default_class`, that the
/// resolver accepts, the effective policy decides every request (one or
/// two parts) at least as restrictively as the org, in the sense of
/// [`broken`]: neither the outcome nor `would_be` is lower, no obligation is
/// dropped or narrowed, no reroute is moved, and a new reroute goes only
/// where the org would send the request itself. A project may also raise
/// the class of a binding, add a category or hide a destination (at the
/// default bound without a flow beside it). Negative control: for the
/// projects it refuses, the same project flow spliced into the org without
/// the resolver's checks loosens some decision.
#[test]
fn bounded_resolved_projects_are_at_least_as_restrictive_as_the_org() {
    let rs = requests();
    let flows = project_flows();
    let (mut resolved, mut refused, mut caught, mut compared, mut unseen) = (0u64, 0u64, 0u64, 0u64, 0u64);
    // The resolver's outcome checks are costly in a debug build, so the
    // default bound takes the `transform` orgs with the A2 acceptance flows
    // only; the full bound takes every single-flow org.
    let orgs: Vec<String> = single_flow_policies()
        .into_iter()
        .filter(|o| full() || (o.contains("default = \"transform\"") && o.contains("id = \"acc-i\"")))
        .collect();
    assert_eq!(orgs.len(), if full() { 1728 } else { 30 }, "the bound changed: update the plan's results table");
    for org in orgs {
        let po = parse_policy(&org);
        let od: Vec<Decision> = rs.iter().map(|f| engine::evaluate(&po, f)).collect();
        let sha = aegisq_policy::rules::sha256_hex(org.as_bytes());
        for (n, raise) in PROJECT_CHANGES.into_iter().enumerate() {
            for flow in std::iter::once(None).chain(flows.iter().map(Some)) {
                if n > 1 && flow.is_some() && !full() {
                    continue;
                }
                let child = format!(
                    "schema_version = 2\nkind = \"aegisq-policy\"\nlevel = \"project\"\nname = \"P\"\nproject = \"support\"\n\
                     extends = {{ sha256 = \"{sha}\" }}\n{raise}{}",
                    flow.map_or("", String::as_str)
                );
                match resolve::resolve(org.as_bytes(), child.as_bytes()) {
                    Ok(mut r) => {
                        resolved += 1;
                        for (f, o) in rs.iter().zip(&od) {
                            let e = engine::evaluate(&r.policy, f);
                            let ctx = || format!("org:\n{org}\nproject:\n{child}\nfacts {f:?}\norg {o:?}\neffective {e:?}");
                            if let Some(why) = broken(o, &e, &|t| sent_to(&po, f, t)) {
                                panic!("E-7: the effective policy loosened ({why}): {}", ctx());
                            }
                            compared += 1;
                        }
                        // The merged rules without the org policy they carry:
                        // the loosenings that only the engine stops.
                        r.policy.org = None;
                        for (f, o) in rs.iter().zip(&od) {
                            unseen += u64::from(broken(o, &engine::evaluate(&r.policy, f), &|t| sent_to(&po, f, t)).is_some());
                        }
                    }
                    Err(resolve::ResolveError::Refused(_)) => {
                        refused += 1;
                        // The negative control: the project's flow and
                        // default_class written into the org unchecked.
                        let at = org.find("[mode]").unwrap();
                        let mut naive = format!("{}{}{}", &org[..at], flow.map_or("", String::as_str), &org[at..]);
                        if n == 1 {
                            naive = naive.replacen("default_class = \"internal\"", "default_class = \"confidential\"", 1);
                        }
                        let pn = parse_policy(&naive);
                        if rs.iter().zip(&od).any(|(f, o)| looser(&engine::evaluate(&pn, f), o)) {
                            caught += 1;
                        }
                    }
                    Err(e) => panic!("{e}\n--- org:\n{org}\n--- project:\n{child}"),
                }
            }
        }
    }
    println!(
        "E-7 resolved {resolved} (compared {compared}, of which {unseen} loosen without the org layer), refused {refused}, of which {caught} \
         loosen when merged unchecked"
    );
    assert!(resolved > 0 && refused > 0 && caught > 0);
}

/// What an E-7 project changes beside its flow.
const PROJECT_CHANGES: [&str; 6] = [
    "",
    "default_class = \"confidential\"\n",
    "hide_destinations = [\"anthropic-us\"]\n",
    "[[source]]\nid = \"crm-records\"\nmatch = { mcp_server = [\"crm\"] }\nclass = \"restricted\"\ncategories = [\"pii\"]\n",
    "[[source]]\nid = \"wiki-pages\"\nmatch = { mcp_server = [\"wiki\"] }\nclass = \"confidential\"\n",
    "[[source]]\nid = \"wiki-pages\"\nmatch = { mcp_server = [\"wiki\"] }\nclass = \"internal\"\ncategories = [\"hr\"]\n",
];

/// The decision of `p` for the same request sent to `t` directly.
fn sent_to(p: &DataPolicy, f: &Facts, t: &str) -> Decision {
    engine::evaluate(p, &Facts { destination: t.into(), ..f.clone() })
}

/// E-11 (S-11.6): the org layer holds under any policy. For every
/// single-flow org and every second single-flow policy (confidential
/// detector raise and acceptance variant A2 only, in both modes), the
/// second policy with the first as its org decides every request at least
/// as restrictively as the first alone. No resolver is involved: the second
/// stands for anything a project file could be made to say.
#[test]
fn bounded_org_layer_holds_under_every_second_policy() {
    let rs = requests();
    let all = single_flow_policies();
    let seconds: Vec<&String> = all
        .iter()
        .filter(|t| t.contains("id = \"acc-i\"") && t.contains("raises_to = \"confidential\"\nadds"))
        .filter(|t| full() || t.contains("default = \"transform\""))
        .collect();
    assert_eq!(
        (all.len(), seconds.len()),
        if full() { (1728, 288) } else { (180, 30) },
        "the bound changed: update the plan's results table"
    );
    let (mut compared, mut looser_alone) = (0u64, 0u64);
    let mut parsed: Vec<Box<DataPolicy>> = seconds.iter().map(|t| parse_policy(t)).collect();
    for org in &all {
        let po = parse_policy(org);
        // Lent to each second policy in turn.
        let mut lent = Some(parse_policy(org));
        let od: Vec<Decision> = rs.iter().map(|f| engine::evaluate(&po, f)).collect();
        for (second, p) in seconds.iter().zip(&mut parsed) {
            p.org = lent.take();
            for (f, o) in rs.iter().zip(&od) {
                let direct = |t: &str| sent_to(&po, f, t);
                let e = engine::evaluate(p, f);
                if let Some(why) = broken(o, &e, &direct) {
                    panic!("E-11 ({why}):\n{org}\nsecond:\n{second}\nfacts {f:?}\norg {o:#?}\nboth {e:#?}");
                }
                compared += 1;
            }
            lent = p.org.take();
            for (f, o) in rs.iter().zip(&od) {
                looser_alone += u64::from(broken(o, &engine::evaluate(p, f), &|t| sent_to(&po, f, t)).is_some());
            }
        }
    }
    println!("E-11 compared {compared}, of which {looser_alone} loosen without the org layer");
    assert!(compared > 0 && looser_alone > 0);
}
