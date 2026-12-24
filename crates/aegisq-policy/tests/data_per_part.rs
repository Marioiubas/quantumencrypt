//! Coverage per data part (docs/PLAN_2.0.md W1-19e-per-part-coverage;
//! docs/design/data-policy.md 5.3 and 6.2, the owner's choice of
//! 2026-12-13): each data part is covered on its own, a part with no source
//! binding counts as an unmatched source, and a detector hit can only add
//! conditions, so it never turns a deny into an allow.
//!
//! The property test generates policies and requests, adds one detection to
//! one part, and checks that the decision is at least as restrictive as it
//! was before. A second test checks that the resolver's reference model
//! decides per part as the engine does, on generated policies and facts.
//!
//! Everything is synthetic: hosts are under `.invalid`, names are made up.

use aegisq_policy::data::engine::{self, Counters, Decision, Detection, Facts, Part, Scope, SourceFacts, Taint};
use aegisq_policy::data::fixture;
use aegisq_policy::data::format::{self, Class, DataPolicy, Document, Mode, Operation, Outcome};
use aegisq_policy::data::resolve;
use std::collections::BTreeSet;
use std::path::Path;
use time::macros::date;
use time::Date;

mod waivers_named;

const AS_OF: Date = date!(2027 - 02 - 01);

fn ex(name: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data_policy/engine").join(name)).unwrap()
}

fn parse_policy(text: &str) -> Box<DataPolicy> {
    match format::parse(text.as_bytes()) {
        Ok(Document::Policy(p)) => p,
        Ok(Document::Waivers(_)) => panic!("a waiver file"),
        Err(e) => panic!("{e}\n---\n{text}"),
    }
}

fn org() -> Box<DataPolicy> {
    parse_policy(&ex("org.policy.toml"))
}

fn case(body: &str) -> fixture::Case {
    let expect = if body.contains("expect") { "" } else { "expect = { outcome = \"deny\" }\n" };
    let text = format!("schema_version = 1\n[[case]]\nid = \"t\"\n{body}\n{expect}");
    match fixture::parse(text.as_bytes()) {
        Ok(mut f) => f.cases.remove(0),
        Err(e) => panic!("{e}\n---\n{text}"),
    }
}

fn decide(p: &DataPolicy, body: &str) -> Decision {
    engine::evaluate(p, &case(body).facts(AS_OF))
}

const PAYMENTS: &str = "scope = { project = \"payments\" }\n"; // fail-closed in the example org
                                                               // A counter for the PII limit, which a missing counter now trips (AQ-03).
const TO_EU: &str = "operation = \"llm.chat\"\ndestination = \"openai-eu-gpt\"\ncounters = { distinct_entities = 1 }\n";

// ---------------------------------------------------------------------------
// Fixtures

#[test]
fn the_email_example_of_5_3_is_denied() {
    // Otherwise unclassified confidential text with one e-mail address in
    // it. Before W1-19e the detection gave the part `pii` and took away
    // `uncategorised`, so the PII redaction flow decided the whole text.
    // Now the e-mail address adds `pii` beside `uncategorised`, which no
    // flow to this destination covers: the request falls to the default
    // deny, as it does without the detection.
    let p = org();
    let without = decide(&p, &format!("{PAYMENTS}{TO_EU}parts = [{{ label = \"Corp-Confidential\" }}]\n"));
    assert_eq!((without.outcome, without.rule()), (Outcome::Deny, engine::DEFAULT_DENY));
    let with = decide(
        &p,
        &format!("{PAYMENTS}{TO_EU}parts = [{{ label = \"Corp-Confidential\", detections = [{{ detector = \"email\", count = 1 }}] }}]\n"),
    );
    assert_eq!((with.mode, with.outcome, with.rule()), (Mode::FailClosed, Outcome::Deny, engine::DEFAULT_DENY));
    assert!(with.categories.iter().any(|c| c == format::UNCATEGORISED_CATEGORY), "{with:?}");
    assert!(with.categories.iter().any(|c| c == "pii"), "{with:?}");
    // Internal text raised to confidential by the same detection: denied
    // too, never allowed because of the hit.
    let internal = decide(
        &p,
        &format!("{PAYMENTS}{TO_EU}parts = [{{ label = \"Corp-Internal\", detections = [{{ detector = \"email\", count = 2 }}] }}]\n"),
    );
    assert_eq!((internal.outcome, internal.class), (Outcome::Deny, Class::Confidential));
    // Customer records, whose binding gives `pii`, are still redacted, and
    // an e-mail address found in them changes nothing.
    let crm = "{ source = { mcp_server = \"crm\", tool = \"get_customer\" }";
    for part in [format!("{crm} }}"), format!("{crm}, detections = [{{ detector = \"email\", count = 1 }}] }}")] {
        let d = decide(&p, &format!("{PAYMENTS}{TO_EU}parts = [{part}]\n"));
        assert_eq!((d.outcome, engine::transforms_label(&d.transforms).as_str()), (Outcome::AllowWithTransform, "drop-field+redact"));
    }
}

fn sources_org(extra: &str) -> Box<DataPolicy> {
    parse_policy(&format!(
        "schema_version = 2\nkind = \"aegisq-policy\"\nlevel = \"org\"\nname = \"Sources\"\ndefault_class = \"confidential\"\n\
         [categories]\nnames = [\"customer-content\"]\n\
         [[source]]\nid = \"crm\"\nmatch = {{ mcp_server = [\"crm\"] }}\nclass = \"confidential\"\ncategories = [\"customer-content\"]\n\
         [[destination]]\nid = \"internal-llm\"\nkind = \"internal-model\"\nprovider = \"self-hosted\"\napi = \"openai-chat\"\n\
         deployments = [\"corp-llm-8b\"]\nendpoints = [\"llm.internal.corp.invalid:8443\"]\n\
         tls = {{ server_names = [\"llm.internal.corp.invalid\"] }}\nregion = \"eu-central\"\njurisdictions = [\"eu\"]\n\
         retention = \"days:0\"\ntraining_use = \"excluded-by-contract\"\ndeclared_by = \"Platform team\"\n\
         declared_on = 2026-11-30\nreview_by = 2027-11-30\n\
         {extra}\n[mode]\ndefault = \"fail-closed\"\n"
    ))
}

#[test]
fn a_part_without_a_source_binding_is_denied_in_fail_closed_mode() {
    // A flow for the CRM binding, and one for uncategorised content from it.
    let p = sources_org(
        "[[flow]]\nid = \"crm-to-internal\"\nmatch = { source = [\"crm\"] }\noutcome = \"allow\"\n\
         [[flow]]\nid = \"crm-uncategorised-to-internal\"\nmatch = { source = [\"crm\"], categories = [\"uncategorised\"] }\noutcome = \"allow\"\n",
    );
    let ask = |parts: &str| decide(&p, &format!("operation = \"llm.chat\"\ndestination = \"internal-llm\"\nparts = [{parts}]\n"));
    let crm = "{ source = { mcp_server = \"crm\" } }";
    assert_eq!(ask(crm).outcome, Outcome::Allow);
    // Beside it, a part no binding matches (from another server, or with
    // no source at all) and that carries a category the CRM flows cover:
    // before W1-19e it added no source id, so the CRM flow decided it.
    let customer = "session_taint = { class = \"confidential\", categories = [\"customer-content\"] }\n";
    for other in ["{ source = { mcp_server = \"wiki\" } }", "{ }"] {
        let d = decide(&p, &format!("operation = \"llm.chat\"\ndestination = \"internal-llm\"\n{customer}parts = [{crm}, {other}]\n"));
        assert_eq!((d.mode, d.outcome, d.rule()), (Mode::FailClosed, Outcome::Deny, engine::DEFAULT_DENY), "{other}");
        let d = ask(other);
        assert_eq!((d.mode, d.outcome), (Mode::FailClosed, Outcome::Deny), "{other}");
    }
    // A flow that names no source covers unbound content.
    let any = sources_org(
        "[[flow]]\nid = \"crm-to-internal\"\nmatch = { source = [\"crm\"] }\noutcome = \"allow\"\n\
         [[flow]]\nid = \"uncategorised-to-internal\"\nmatch = { categories = [\"uncategorised\"] }\noutcome = \"allow\"\n",
    );
    let d = decide(&any, &format!("operation = \"llm.chat\"\ndestination = \"internal-llm\"\nparts = [{crm}, {{ }}]\n"));
    assert_eq!(d.outcome, Outcome::Allow);
}

#[test]
fn fp_6_a_transform_flow_applies_only_where_it_holds_on_a_part() {
    // FORMAL_POLICY_SPEC FP-6, option (a): the redaction flow names the CRM
    // source and the email detection. With the CRM part free of email and
    // another part carrying it, no part meets the flow, so it does not
    // apply: the allow flow decides. It used to match on the unions, find
    // no part to redact and deny (I-20); one more email detection on the
    // CRM part then lifted the deny, against I-3.
    let p = sources_org(
        "[[source]]\nid = \"wiki\"\nmatch = { mcp_server = [\"wiki\"] }\nclass = \"confidential\"\ncategories = [\"customer-content\"]\n\
         [[detector]]\nname = \"email\"\nraises_to = \"confidential\"\nadds = [\"customer-content\"]\n\
         [[flow]]\nid = \"all\"\nmatch = { categories = [\"customer-content\"] }\noutcome = \"allow\"\n\
         [[flow]]\nid = \"crm-email\"\nmatch = { source = [\"crm\"], detected = [\"email\"] }\ntransform = { kind = \"redact\" }\noutcome = \"allow-with-transform\"\n",
    );
    let ask = |parts: &str| decide(&p, &format!("operation = \"llm.chat\"\ndestination = \"internal-llm\"\nparts = [{parts}]\n"));
    let email = "detections = [{ detector = \"email\", count = 1 }]";
    let apart = ask(&format!("{{ source = {{ mcp_server = \"crm\" }} }}, {{ source = {{ mcp_server = \"wiki\" }}, {email} }}"));
    assert_eq!(apart.outcome, Outcome::Allow, "{apart:?}");
    assert!(!apart.rules.iter().any(|r| r == "crm-email"), "{apart:?}");
    // Where a part meets it, it applies, to that part only.
    let together = ask(&format!("{{ source = {{ mcp_server = \"crm\" }}, {email} }}, {{ source = {{ mcp_server = \"wiki\" }}, {email} }}"));
    assert_eq!(together.outcome, Outcome::AllowWithTransform, "{together:?}");
    assert_eq!(together.obligations.iter().map(|o| o.part).collect::<Vec<_>>(), vec![0], "{together:?}");
}

#[test]
fn coverage_is_decided_for_each_part_not_for_the_union() {
    // The CRM flow covers customer content from the CRM. A second part
    // carries the same category from an unbound source: the CRM flow does
    // not match that part, so it does not cover it there.
    let p = sources_org(
        "[[flow]]\nid = \"crm-to-internal\"\nmatch = { source = [\"crm\"], categories = [\"customer-content\"] }\noutcome = \"allow\"\n\
         [[flow]]\nid = \"crm-uncategorised-to-internal\"\nmatch = { source = [\"crm\"], categories = [\"uncategorised\"] }\noutcome = \"allow\"\n\
         [[detector]]\nname = \"email\"\nraises_to = \"confidential\"\nadds = [\"customer-content\"]\n",
    );
    let ask = |parts: &str| decide(&p, &format!("operation = \"llm.chat\"\ndestination = \"internal-llm\"\nparts = [{parts}]\n"));
    assert_eq!(ask("{ source = { mcp_server = \"crm\" } }").outcome, Outcome::Allow);
    let d = ask("{ source = { mcp_server = \"crm\" } }, { detections = [{ detector = \"email\", count = 1 }] }");
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, engine::DEFAULT_DENY));
}

#[test]
fn a_flow_keyed_by_a_detection_covers_only_what_the_detection_adds() {
    // A flow that matches only because the e-mail detector fired may cover
    // the detection and the categories it adds, never the rest of the part:
    // without the detection the part is uncategorised content no flow
    // covers, and a detection cannot make it pass.
    let p = sources_org(
        "[[detector]]\nname = \"email\"\nraises_to = \"confidential\"\nadds = [\"customer-content\"]\n\
         [[flow]]\nid = \"email-to-internal\"\nmatch = { categories = [\"uncategorised\", \"customer-content\"], detected = [\"email\"] }\n\
         transform = { kind = \"redact\" }\noutcome = \"allow-with-transform\"\n",
    );
    let ask = |dets: &str| {
        decide(&p, &format!("operation = \"llm.chat\"\ndestination = \"internal-llm\"\nparts = [{{ detections = [{dets}] }}]\n"))
    };
    assert_eq!(ask("").outcome, Outcome::Deny);
    let d = ask("{ detector = \"email\", count = 1 }");
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, engine::DEFAULT_DENY));
    // With a flow for the part itself, the detection flow covers what the
    // detection adds and its transform applies.
    let p = sources_org(
        "[[detector]]\nname = \"email\"\nraises_to = \"confidential\"\nadds = [\"customer-content\"]\n\
         [[flow]]\nid = \"uncategorised-to-internal\"\nmatch = { categories = [\"uncategorised\"] }\noutcome = \"allow\"\n\
         [[flow]]\nid = \"email-to-internal\"\nmatch = { categories = [\"customer-content\"], detected = [\"email\"] }\n\
         transform = { kind = \"redact\" }\noutcome = \"allow-with-transform\"\n",
    );
    let ask = |dets: &str| {
        decide(&p, &format!("operation = \"llm.chat\"\ndestination = \"internal-llm\"\nparts = [{{ detections = [{dets}] }}]\n"))
    };
    assert_eq!(ask("").outcome, Outcome::Allow);
    let d = ask("{ detector = \"email\", count = 1 }");
    assert_eq!((d.outcome, engine::transforms_label(&d.transforms).as_str()), (Outcome::AllowWithTransform, "redact"));
}

#[test]
fn a_reroute_needs_coverage_too() {
    // A reroute flow keyed by a detection must not turn the default deny of
    // content no flow covers into a reroute.
    let p = parse_policy(
        &(ex("org.policy.toml").replacen("default = \"observe\"", "default = \"fail-closed\"", 1)
            + "\n[[flow]]\nid = \"phone-to-internal\"\nmatch = { detected = [\"phone\"], destination = [\"openai-eu-gpt\"] }\n\
           outcome = \"reroute\"\nreroute_to = \"internal-llm\"\n"),
    );
    let without = decide(&p, &format!("{TO_EU}parts = [{{ label = \"Corp-Confidential\" }}]\n"));
    assert_eq!(without.outcome, Outcome::Deny);
    let with = decide(
        &p,
        &format!("{TO_EU}parts = [{{ label = \"Corp-Confidential\", detections = [{{ detector = \"phone\", count = 1 }}] }}]\n"),
    );
    assert_eq!((with.outcome, with.rule()), (Outcome::Deny, engine::DEFAULT_DENY), "{with:?}");
}

#[test]
fn a_detector_raise_never_loosens_a_class_keyed_policy() {
    // A policy that allows confidential data to the EU model and has no rule
    // for internal data there: internal text with an e-mail address in it,
    // raised to confidential, must still be denied.
    let p = parse_policy(
        &(ex("org.policy.toml")
            .replacen("default = \"observe\"", "default = \"fail-closed\"", 1)
            // The redaction lowers nothing: it does not act on all of a text
            // that has no category (P0Ab-1).
            .replacen("declassifies_to = \"internal\"\n", "", 1)
            .replacen("match = { class = [\"public\", \"internal\"], destination = [\"*external\"] }", "match = { class = [\"public\"], destination = [\"*external\"] }", 1)
            .replacen(
                "match = { class = [\"public\", \"internal\"], categories = [\"uncategorised\"], destination = [\"*external\"] }",
                "match = { class = [\"public\"], categories = [\"uncategorised\"], destination = [\"*external\"] }",
                1,
            )
            + "\n[[flow]]\nid = \"conf-to-eu\"\nmatch = { class = [\"confidential\"], destination = [\"openai-eu-gpt\"] }\noutcome = \"allow\"\n\
               \n[[flow]]\nid = \"conf-uncategorised-to-eu\"\nmatch = { class = [\"confidential\"], categories = [\"uncategorised\"], destination = [\"openai-eu-gpt\"] }\noutcome = \"allow\"\n"),
    );
    let without = decide(&p, &format!("{TO_EU}parts = [{{ label = \"Corp-Internal\" }}]\n"));
    assert_eq!((without.outcome, without.class), (Outcome::Deny, Class::Internal));
    let with =
        decide(&p, &format!("{TO_EU}parts = [{{ label = \"Corp-Internal\", detections = [{{ detector = \"email\", count = 1 }}] }}]\n"));
    assert_eq!((with.outcome, with.class), (Outcome::Deny, Class::Confidential), "{with:?}");
    // Confidential text decides as before.
    let conf = decide(
        &p,
        &format!("{TO_EU}parts = [{{ label = \"Corp-Confidential\", detections = [{{ detector = \"email\", count = 1 }}] }}]\n"),
    );
    assert_eq!(conf.outcome, Outcome::AllowWithTransform, "{conf:?}");
}

// ---------------------------------------------------------------------------
// Generated policies and requests

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn chance(&mut self, of: u64) -> bool {
        self.next().is_multiple_of(of)
    }
    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }
    /// A non-empty random subset, as a TOML array.
    fn subset(&mut self, from: &[&str]) -> String {
        let mut v: Vec<&str> = from.iter().copied().filter(|_| self.chance(2)).collect();
        if v.is_empty() {
            v.push(self.pick(from));
        }
        format!("[{}]", v.iter().map(|s| format!("\"{s}\"")).collect::<Vec<_>>().join(", "))
    }
}

const CLASSES: [&str; 4] = ["public", "internal", "confidential", "restricted"];
const CATS: [&str; 3] = ["pii", "pci", "hr"];
const DESTS: [&str; 3] = ["openai-eu-gpt", "anthropic-us", "internal-llm"];
/// Detectors the generated policies configure, and others they do not.
const DETECTORS: [&str; 6] = ["email", "phone", "iban", "payment-card", "jwt", "national-id"];

/// The example org's destinations, labels and classes, with generated
/// bindings, detectors, flows, limits, waivers and modes.
fn gen_policy(g: &mut Lcg) -> String {
    let o = ex("org.policy.toml");
    let dest_start = o.find("[[destination]]").unwrap();
    let dest_end = o.find("[[flow]]").unwrap();
    let destinations = &o[dest_start..dest_end];
    let mut s = String::from("schema_version = 2\nkind = \"aegisq-policy\"\nlevel = \"org\"\nname = \"Generated\"\n");
    s += &format!("default_class = \"{}\"\n", g.pick(&["internal", "confidential", "restricted"]));
    s += "[class.public]\ndescription = \"p\"\n[class.internal]\ndescription = \"i\"\n";
    if g.chance(3) {
        s += "require = { jurisdictions = [\"eu\"] }\n";
    }
    s += "[class.confidential]\ndescription = \"c\"\ndeclassifiable_by = [\"redact\", \"drop-field\"]\n";
    if g.chance(3) {
        s += "require = { retention = [\"zdr-contracted\"] }\n";
    }
    s += "[class.restricted]\ndescription = \"r\"\n";
    if g.chance(2) {
        s += "waivable = false\n";
    }
    if g.chance(2) {
        s += "require = { jurisdictions = [\"eu\"] }\n";
    }
    s += "[categories]\nnames = [\"pii\", \"pci\", \"hr\"]\n";
    s += "[labels]\nmap = { \"Corp-Restricted\" = \"restricted\", \"Corp-Confidential\" = \"confidential\", \"Corp-Internal\" = \"internal\", \"Corp-Public\" = \"public\" }\n";
    for (id, server) in [("crm-records", "crm"), ("wiki-pages", "wiki")] {
        s += &format!("[[source]]\nid = \"{id}\"\nmatch = {{ mcp_server = [\"{server}\"] }}\nclass = \"{}\"\n", g.pick(&CLASSES));
        if g.chance(2) {
            s += &format!("categories = {}\n", g.subset(&CATS));
        }
    }
    for d in &DETECTORS[..3] {
        if g.chance(4) {
            continue;
        }
        s += &format!("[[detector]]\nname = \"{d}\"\nraises_to = \"{}\"\n", g.pick(&CLASSES));
        if g.chance(3) {
            s += &format!("adds = {}\n", g.subset(&CATS));
        }
    }
    s += destinations;
    let cats_u = ["pii", "pci", "hr", "uncategorised"];
    for i in 0..1 + g.below(7) {
        s += &format!("[[flow]]\nid = \"f{i}\"\n");
        let mut m = Vec::new();
        if g.chance(2) {
            m.push(format!("class = {}", g.subset(&CLASSES)));
        }
        if g.chance(2) {
            m.push(format!("categories = {}", g.subset(&cats_u)));
        }
        if g.chance(3) {
            m.push(format!("source = {}", g.subset(&["crm-records", "wiki-pages"])));
        }
        if g.chance(3) {
            m.push(format!("detected = {}", g.subset(&DETECTORS[..4])));
        }
        if !g.chance(4) {
            m.push(format!("destination = {}", g.subset(&["openai-eu-gpt", "anthropic-us", "internal-llm", "*external"])));
        }
        s += &format!("match = {{ {} }}\n", m.join(", "));
        if g.chance(5) {
            s += "require = { jurisdictions = [\"eu\"] }\n";
        }
        match g.below(6) {
            0 => s += "outcome = \"deny\"\n",
            1 => {
                if g.chance(2) {
                    s += "transformable = true\n";
                }
                s += "outcome = \"deny\"\n";
            }
            2 => s += &format!("outcome = \"reroute\"\nreroute_to = \"{}\"\n", g.pick(&DESTS)),
            3 => {
                let kind = g.pick(&["redact", "drop-field"]);
                if g.chance(2) {
                    s += &format!("transform = {{ kind = \"{kind}\", categories = {} }}\n", g.subset(&cats_u));
                } else {
                    s += &format!("transform = {{ kind = \"{kind}\" }}\n");
                }
                if g.chance(3) {
                    s += "declassifies_to = \"internal\"\n";
                }
                s += "outcome = \"allow-with-transform\"\n";
            }
            4 => s += "outcome = \"warn\"\n",
            _ => s += "outcome = \"allow\"\n",
        }
    }
    if g.chance(3) {
        s += &format!(
            "[[limit]]\nid = \"l0\"\nmatch = {{ categories = {} }}\nwindow = \"1h\"\nmax_distinct_entities = 50\non_exceed = \"{}\"\n",
            g.subset(&cats_u),
            g.pick(&["deny", "warn"])
        );
    }
    let mode = g.pick(&["fail-closed", "fail-closed", "transform", "warn", "observe"]);
    s += &format!("[mode]\ndefault = \"{mode}\"\n");
    if g.chance(3) {
        s += &format!("scopes = [{{ class = \"{}\", mode = \"fail-closed\" }}]\n", g.pick(&CLASSES));
    }
    if g.chance(2) {
        s += "[waivers]\nmax_days = 90\n";
        let mut grant = vec![format!("destination = [\"{}\"]", g.pick(&DESTS))];
        if g.chance(2) {
            grant.push(format!("categories = {}", g.subset(&cats_u)));
        }
        if g.chance(2) {
            grant.push(format!("class = {}", g.subset(&CLASSES)));
        }
        grant.push(format!("outcome = \"{}\"", g.pick(&["allow", "warn"])));
        s += &format!(
            "[[waiver]]\nid = \"w0\"\nloosens = \"flow\"\ngrant = {{ {} }}\napproved_by = \"Example Approver\"\n\
             reason = \"Synthetic example\"\ngranted_on = 2027-01-15\nuntil = 2027-03-31\n",
            grant.join(", ")
        );
    }
    s
}

fn gen_part(g: &mut Lcg) -> Part {
    let source = match g.below(4) {
        0 => Some(SourceFacts { mcp_server: Some("crm".into()), ..Default::default() }),
        1 => Some(SourceFacts { mcp_server: Some("wiki".into()), ..Default::default() }),
        2 => Some(SourceFacts { mcp_server: Some("unbound".into()), ..Default::default() }),
        _ => None,
    };
    let mut detections = Vec::new();
    for d in DETECTORS {
        if g.chance(6) {
            detections.push(Detection { detector: d.into(), count: 1 + g.below(3) as u64 });
        }
    }
    Part {
        source,
        label: g
            .chance(2)
            .then(|| g.pick(&["Corp-Restricted", "Corp-Confidential", "Corp-Internal", "Corp-Public", "Unmapped"]).to_string()),
        asserted_label: None,
        detections,
    }
}

fn gen_facts(g: &mut Lcg) -> Facts {
    let parts = (0..g.below(4)).map(|_| gen_part(g)).collect();
    Facts {
        as_of: AS_OF,
        principal: None,
        scope: Scope { project: Some("support".into()), env: None },
        operation: Operation::LlmChat,
        destination: g.pick(&DESTS).to_string(),
        parts,
        session_taint: g.chance(5).then(|| Taint {
            class: Class::ALL[g.below(4)],
            categories: if g.chance(2) { vec![g.pick(&CATS).to_string()] } else { Vec::new() },
        }),
        kill_switch: if g.chance(10) { vec![g.pick(&DESTS).to_string()] } else { Vec::new() },
        drift: Vec::new(),
        counters: Counters { distinct_entities: g.chance(4).then_some(60), ..Default::default() },
        limit_counters: None,
        transform_fails: g.chance(10),
        unreachable: Vec::new(),
    }
}

/// `f` with one more detection in one part (a request without parts is one
/// empty part).
fn with_detection(g: &mut Lcg, f: &Facts) -> Option<Facts> {
    let mut f = f.clone();
    if f.parts.is_empty() {
        f.parts.push(Part::default());
    }
    let i = g.below(f.parts.len());
    let d = g.pick(&DETECTORS);
    if f.parts[i].detections.iter().any(|x| x.detector == d && x.count > 0) {
        return None;
    }
    f.parts[i].detections.push(Detection { detector: d.into(), count: 1 });
    Some(f)
}

#[test]
fn property_adding_a_detection_to_any_part_never_turns_a_deny_into_an_allow() {
    let mut g = Lcg(0x5eed_019e);
    let (mut policies, mut compared, mut tightened, mut raised, mut keyed, mut multi) = (0, 0, 0, 0, 0, 0);
    let mut same_transform = 0;
    let mut same_reroute = 0;
    while policies < 400 {
        let text = gen_policy(&mut g);
        let p = parse_policy(&text);
        policies += 1;
        let detector_keyed = p.file.flow.iter().any(|f| f.matcher.detected.is_some() && f.outcome != Outcome::Deny);
        for _ in 0..150 {
            let before = gen_facts(&mut g);
            let Some(after) = with_detection(&mut g, &before) else { continue };
            let (b, a) = (engine::evaluate(&p, &before), engine::evaluate(&p, &after));
            let ctx = || format!("policy:\n{text}\nbefore {b:?}\nafter {a:?}\nfacts before {before:?}\nfacts after {after:?}");
            assert!(a.outcome.restrictiveness() >= b.outcome.restrictiveness(), "the outcome loosened: {}", ctx());
            assert!(a.would_be.restrictiveness() >= b.would_be.restrictiveness(), "would_be loosened: {}", ctx());
            // AQ-02: at an equal allow-with-transform, no transform is dropped.
            if a.outcome == Outcome::AllowWithTransform && b.outcome == Outcome::AllowWithTransform {
                assert!(b.transforms.iter().all(|t| a.transforms.contains(t)), "a transform was dropped: {}", ctx());
                // AQ-02(b), proposed I-23: nor narrowed on any part.
                assert!(engine::obligations_held(&a.obligations, &b.obligations), "an obligation was narrowed: {}", ctx());
                same_transform += 1;
            }
            // FORMAL_POLICY_SPEC FP-1: nor at an equal reroute to the same
            // target, whose transforms are the target's.
            if a.outcome == Outcome::Reroute && b.outcome == Outcome::Reroute && a.reroute_to == b.reroute_to {
                assert!(b.transforms.iter().all(|t| a.transforms.contains(t)), "a reroute dropped a transform: {}", ctx());
                assert!(engine::obligations_held(&a.obligations, &b.obligations), "a reroute narrowed an obligation: {}", ctx());
                same_reroute += 1;
            }
            compared += 1;
            if a.outcome.restrictiveness() > b.outcome.restrictiveness() {
                tightened += 1;
            }
            if a.class > b.class {
                raised += 1;
            }
            if detector_keyed {
                keyed += 1;
            }
            if before.parts.len() > 1 {
                multi += 1;
            }
        }
    }
    assert!(compared >= 40_000, "{compared}");
    assert!(tightened >= 2_000, "detections that tightened a decision: {tightened}");
    assert!(raised >= 2_000, "detections that raised the class: {raised}");
    assert!(keyed >= 10_000, "requests under detection-keyed permissive flows: {keyed}");
    assert!(multi >= 10_000, "multi-part requests: {multi}");
    assert!(same_transform >= 200, "allow-with-transform before and after: {same_transform}");
    assert!(same_reroute >= 20, "reroutes to the same target before and after: {same_reroute}");
}

#[test]
fn the_resolvers_reference_model_decides_per_part_as_the_engine_does() {
    // The reference model (resolve.rs) is written apart from the engine; on
    // generated policies and facts, without built-ins, limits and modes, it
    // decides per part as the engine does: the outcome, the transforms, a
    // reroute's target and the waivers.
    let mut g = Lcg(0x5eed_e19e);
    let (mut compared, mut permissive, mut denied_per_part, mut intervals, mut more) = (0, 0, 0, 0, 0);
    for _ in 0..520 {
        let text = gen_policy(&mut g)
            .replace("default = \"transform\"", "default = \"fail-closed\"")
            .replace("default = \"warn\"", "default = \"fail-closed\"");
        let text = text.replace("default = \"observe\"", "default = \"fail-closed\"");
        let mut p = parse_policy(&text);
        for _ in 0..100 {
            let mut f = gen_facts(&mut g);
            f.kill_switch.clear();
            // Counters that exceed no limit: the model decides without limits,
            // and an absent counter now trips one (AQ-03).
            f.counters = Counters { requests: Some(0), bytes: Some(0), distinct_entities: Some(0), tool_calls: Some(0) };
            f.transform_fails = false;
            for part in &mut f.parts {
                part.detections.retain(|d| !format::CREDENTIAL_DETECTORS.contains(&d.detector.as_str()));
            }
            let c = engine::classified(&p, &f);
            let parts: Vec<resolve::ReferencePart> = c.parts.iter().map(Into::into).collect();
            let scope = resolve::ReferenceScope { project: f.scope.project.as_deref(), env: f.scope.env.as_deref() };
            let reference =
                resolve::reference_decision_parts(&p, c.lowest_class, c.class, &parts, &f.destination, f.operation, f.as_of, Some(scope));
            let d = engine::evaluate(&p, &f);
            let flows = if d.rule() == engine::REROUTE_FAILED { Outcome::Deny } else { d.would_be };
            let ctx = || format!("policy:\n{text}\nengine {d:?}\nreference {reference:?}\nfacts {f:?}");
            assert_eq!(flows, reference.outcome, "{}", ctx());
            if d.rule() != engine::REROUTE_FAILED {
                assert_eq!((&d.transforms, &d.reroute_to), (&reference.transforms, &reference.reroute_to), "{}", ctx());
                // More than the model names (U10b-2), never without reason.
                more += usize::from(waivers_named::check(&mut p, &f, &d, &reference.waivers));
            }
            compared += 1;
            if reference.outcome.restrictiveness() <= Outcome::AllowWithTransform.restrictiveness() {
                permissive += 1;
            }
            // The union of the request's sets would have been covered by
            // the matching flows: the per-part rule decided the deny.
            let union: Vec<(&format::Flow, Outcome)> = p.file.flow.iter().map(|fl| (fl, fl.outcome)).collect();
            if reference.outcome == Outcome::Deny
                && d.rule() == engine::DEFAULT_DENY
                && c.parts.len() > 1
                && engine::all_covered(&union, &c.categories, &c.sources, &c.detected)
            {
                denied_per_part += 1;
            }
            if c.provenance_class < c.class {
                intervals += 1;
            }
        }
    }
    assert!(compared >= 35_000, "{compared}");
    // Fewer since FP-2: a generated flow waiver no longer lowers a request
    // that no matching flow addresses.
    assert!(permissive >= 2_000, "permissive decisions: {permissive}");
    assert!(denied_per_part >= 500, "denies the union would not explain: {denied_per_part}");
    println!("waivers named beyond the model's: {more}");
    assert!(intervals >= 3_000, "requests a detector raised: {intervals}");
}

#[allow(dead_code)]
fn str_set(s: &BTreeSet<String>) -> BTreeSet<&str> {
    s.iter().map(String::as_str).collect()
}

/// `text` with its `[[flow]]` rules reordered by `order` (applied to their
/// file order), written back as TOML.
fn with_flows(text: &str, order: impl Fn(&mut Vec<toml::Value>)) -> String {
    let mut t: toml::Table = text.parse().unwrap();
    if let Some(toml::Value::Array(flows)) = t.get_mut("flow") {
        order(flows);
    }
    toml::to_string(&t).unwrap()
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

#[test]
fn property_the_order_of_flow_rules_never_changes_a_decision() {
    // FORMAL_POLICY_SPEC FP-4 and invariant I-19 (rule-permutation
    // independence): reversing or rotating the flows of a generated policy
    // gives the same decision for every generated request, compared by
    // meaning (outcome, would_be, mode, classes, transforms, reroute
    // target, waivers, and the set of rules), not by the order in which
    // rules are listed.
    let mut g = Lcg(0x5eed_0f04);
    let (mut compared, mut conflicts, mut reroutes) = (0, 0, 0);
    for _ in 0..300 {
        let mut text = gen_policy(&mut g);
        if g.chance(2) {
            // Aimed at FP-4: two broad reroute rules, to the same or to
            // different targets, and targets that accept the request.
            let classes = g.subset(&CLASSES);
            text += &format!(
                "[[flow]]\nid = \"rr1\"\nmatch = {{ class = {classes}, destination = [\"anthropic-us\"] }}\noutcome = \"reroute\"\nreroute_to = \"internal-llm\"\n\
                 [[flow]]\nid = \"rr2\"\nmatch = {{ class = {}, destination = [\"anthropic-us\"] }}\noutcome = \"reroute\"\nreroute_to = \"{}\"\n\
                 [[flow]]\nid = \"rr-accept\"\nmatch = {{ categories = [\"pii\", \"pci\", \"hr\", \"uncategorised\"], destination = [\"internal-llm\", \"openai-eu-gpt\"] }}\noutcome = \"allow\"\n",
                g.subset(&CLASSES),
                g.pick(&["internal-llm", "openai-eu-gpt", "openai-eu-gpt"]),
            );
        }
        let p = parse_policy(&text);
        if p.file.flow.len() < 2 {
            continue;
        }
        let reversed = parse_policy(&with_flows(&text, |f| f.reverse()));
        let rotated = parse_policy(&with_flows(&text, |f| f.rotate_left(1)));
        for _ in 0..100 {
            let facts = gen_facts(&mut g);
            let d = engine::evaluate(&p, &facts);
            for (name, q) in [("reversed", &reversed), ("rotated", &rotated)] {
                let e = engine::evaluate(q, &facts);
                assert_eq!(semantic(&d), semantic(&e), "{name}:\n{text}\nfacts {facts:?}\nbefore {d:?}\nafter {e:?}");
            }
            compared += 1;
            if d.rules.first().map(String::as_str) == Some(engine::REROUTE_FAILED) && d.rules.iter().any(|r| r == "rr2") {
                conflicts += 1;
            }
            if d.would_be == Outcome::Reroute {
                reroutes += 1;
            }
        }
    }
    assert!(compared >= 20_000, "{compared}");
    assert!(conflicts >= 150, "requests denied by aegisq.reroute-failed: {conflicts}");
    assert!(reroutes >= 300, "rerouted requests: {reroutes}");
}

// ---------------------------------------------------------------------------
// Obligations per part (AQ-02(b), the owner's Option B of 2026-12-20)

/// Whether flow `fl`'s match holds on some view of part `cp` (its
/// provenance, or one detection), written apart from the engine.
fn holds_on_part(fl: &format::Flow, cp: &engine::ClassifiedPart) -> bool {
    let hit = |l: &Option<Vec<String>>, set: &BTreeSet<String>| l.as_ref().is_none_or(|l| l.iter().any(|x| set.contains(x)));
    let m = &fl.matcher;
    let none = BTreeSet::new();
    let view = |cats: &BTreeSet<String>, dets: &BTreeSet<String>| {
        hit(&m.categories, cats) && hit(&m.source, &cp.sources) && hit(&m.detected, dets)
    };
    view(&cp.categories, &none)
        || cp.detections.iter().any(|(d, adds)| view(&cp.categories.union(adds).cloned().collect(), &BTreeSet::from([d.clone()])))
}

#[test]
fn property_obligations_name_their_part_their_flows_and_nothing_else() {
    // Proposed invariants (FORMAL_POLICY_SPEC section 14, the owner's I-13,
    // I-14, I-16 and I-20, renumbered I-15, I-16, I-18 and I-22), checked
    // apart from the engine's own code:
    // * the kinds of the obligations are the decision's transforms, and
    //   every carried transform has an obligation (none without a target);
    // * each obligation names flows of its kind, whose match holds on that
    //   part, with the categories their `transform.categories` name: no
    //   transform escapes the parts its flows authorise it on;
    // * adding a part never takes an obligation away from the parts that
    //   were there, while the outcome and target stay the same.
    let mut g = Lcg(0x5eed_0b19);
    let (mut carried, mut multi_part, mut narrower, mut added, mut unplaced) = (0, 0, 0, 0, 0);
    for _ in 0..1_500 {
        // Modes that carry transforms: fail-closed and transform.
        let text = gen_policy(&mut g)
            .replace("default = \"observe\"", "default = \"fail-closed\"")
            .replace("default = \"warn\"", "default = \"transform\"");
        let p = parse_policy(&text);
        for _ in 0..120 {
            let f = gen_facts(&mut g);
            let d = engine::evaluate(&p, &f);
            let ctx = || format!("policy:\n{text}\ndecision {d:?}\nfacts {f:?}");
            if d.rule() == engine::TRANSFORM_FAILED && !f.transform_fails {
                unplaced += 1;
            }
            let kinds = engine::combine_transforms(d.obligations.iter().map(|o| o.kind));
            assert_eq!(kinds, d.transforms, "obligations and transforms disagree: {}", ctx());
            if d.transforms.is_empty() {
                continue;
            }
            carried += 1;
            let c = engine::classified(&p, &f);
            // At a reroute, the obligations are the target's; its flows are
            // matched there, on the same parts.
            for o in &d.obligations {
                assert!(o.part < c.parts.len(), "an obligation names no part: {}", ctx());
                assert!(!o.flows.is_empty(), "an obligation names no flow: {}", ctx());
                let mut scope: Option<BTreeSet<&str>> = Some(BTreeSet::new());
                for id in &o.flows {
                    let fl = p.file.flow.iter().find(|x| x.id == *id).unwrap_or_else(|| panic!("no flow {id}: {}", ctx()));
                    let t = fl.transform.as_ref().unwrap_or_else(|| panic!("flow {id} has no transform: {}", ctx()));
                    assert_eq!(t.kind.0, o.kind, "flow {id} requires another kind: {}", ctx());
                    assert!(holds_on_part(fl, &c.parts[o.part]), "flow {id} does not hold on part {}: {}", o.part, ctx());
                    scope = match (scope, &t.categories) {
                        (Some(mut s), Some(l)) => {
                            s.extend(l.iter().map(String::as_str));
                            Some(s)
                        }
                        _ => None,
                    };
                }
                let got: Option<BTreeSet<&str>> = o.categories.as_ref().map(|l| l.iter().map(String::as_str).collect());
                assert_eq!(got, scope, "the categories of an obligation are not its flows': {}", ctx());
                if o.categories.is_some() {
                    narrower += 1;
                }
            }
            if c.parts.len() > 1 {
                multi_part += 1;
            }
            // One more part, after the others.
            let mut f2 = f.clone();
            if f2.parts.is_empty() {
                f2.parts.push(Part::default());
            }
            f2.parts.push(gen_part(&mut g));
            let d2 = engine::evaluate(&p, &f2);
            // Nor does it loosen the decision: the request is decided from
            // the lowest class of a part up (FP-5).
            assert!(
                d2.outcome.restrictiveness() >= d.outcome.restrictiveness()
                    && d2.would_be.restrictiveness() >= d.would_be.restrictiveness(),
                "adding a part loosened the decision: {}\nafter {d2:?}\nfacts after {f2:?}",
                ctx()
            );
            if d2.outcome == d.outcome && d2.reroute_to == d.reroute_to {
                assert!(
                    engine::obligations_held(&d2.obligations, &d.obligations),
                    "adding a part took an obligation away: {}\nafter {d2:?}\nfacts after {f2:?}",
                    ctx()
                );
                added += 1;
            }
        }
    }
    // Observed with this seed: 1773, 425, 955 and 784. Since FP-6 option (a)
    // a transform flow applies only where it holds on a part, so a transform
    // with no part to apply to is no longer reached (it was 8 before).
    assert!(carried >= 1_200, "decisions that carry a transform: {carried}");
    assert!(multi_part >= 250, "of them, multi-part requests: {multi_part}");
    assert!(narrower >= 500, "obligations limited to categories: {narrower}");
    assert!(added >= 500, "decisions compared after adding a part: {added}");
    assert_eq!(unplaced, 0, "transforms with no part to apply to, denied: {unplaced}");
}

#[test]
fn a_flow_keyed_by_one_detection_does_not_cover_another() {
    // `all_covered` takes the facts of a view or, in the resolver's search,
    // of a whole request, which can carry several detections. A flow whose
    // match names only `email` covers a set with `email` but not one that
    // also has `phone` (mutation testing: `flow_covers_detected` replaced
    // with `true`; when the engine judges a request part by part, each
    // detection view holds a single detection, which the matching flows always
    // name).
    let p = sources_org(
        "[[detector]]\nname = \"email\"\nraises_to = \"confidential\"\n\
         [[detector]]\nname = \"phone\"\nraises_to = \"confidential\"\n\
         [[flow]]\nid = \"email-to-internal\"\nmatch = { detected = [\"email\"] }\noutcome = \"allow\"\n",
    );
    let flows: Vec<(&format::Flow, Outcome)> = p.file.flow.iter().map(|fl| (fl, fl.outcome)).collect();
    let none = BTreeSet::<String>::new();
    let dets = |l: &[&str]| l.iter().map(|x| x.to_string()).collect::<BTreeSet<String>>();
    assert!(engine::all_covered(&flows, &none, &none, &dets(&["email"])));
    assert!(!engine::all_covered(&flows, &none, &none, &dets(&["email", "phone"])));
    assert!(!engine::all_covered(&flows, &none, &none, &dets(&["phone"])));
}
