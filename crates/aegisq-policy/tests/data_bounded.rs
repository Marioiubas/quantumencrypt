//! Bounded exhaustive checks of the data-policy decision engine
//! (docs/FORMAL_VERIFICATION_PLAN.md, results E-1 to E-6).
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
