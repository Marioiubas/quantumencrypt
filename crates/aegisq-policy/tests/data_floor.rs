//! The org policy is the floor of every policy resolved from it
//! (docs/FORMAL_POLICY_SPEC.md S-11.4 to S-11.6), and a reroute target is
//! judged as a direct request to it would be (S-10.1).
//!
//! Three kinds of evidence, none of them a proof:
//! - every counterexample of the review of 2026-12-23, by its own test, with
//!   a control: without the org layer the same policy is looser;
//! - a second implementation of the specification ([`model`]), written from
//!   its text and sharing no code with the engine, compared with the engine
//!   on generated policies and requests;
//! - generated org and project pairs, and generated pairs of unrelated
//!   policies where the second stands for whatever a project could say,
//!   checked against [`broken`].
//!
//! `AEGISQ_FLOOR_PAIRS=N` sets how many pairs the random tests generate; the
//! long run is made in release mode and recorded in
//! docs/FORMAL_VERIFICATION_PLAN.md.
//!
//! Everything is synthetic: hosts are under `.invalid`, names are made up.

use aegisq_policy::data::engine::{self, Counters, Decision, Detection, Facts, Part, Scope, SourceFacts, Taint};
use aegisq_policy::data::format::{self, Class, DataPolicy, Document, Operation, Outcome};
use aegisq_policy::data::resolve::{self, ResolveError};
use aegisq_policy::rules::sha256_hex;
use std::collections::BTreeMap;
use time::macros::date;
use time::Date;

mod floor_relation;
use floor_relation::{broken, held};

const AS_OF: Date = date!(2027 - 02 - 01);

fn parse(text: &str) -> Result<Box<DataPolicy>, String> {
    match format::parse(text.as_bytes()) {
        Ok(Document::Policy(p)) => Ok(p),
        Ok(Document::Waivers(_)) => Err("a waiver file".into()),
        Err(e) => Err(e.to_string()),
    }
}

fn policy(text: &str) -> Box<DataPolicy> {
    parse(text).unwrap_or_else(|e| panic!("{e}\n---\n{text}"))
}

fn destination(id: &str, kind: &str, retention: &str, review_by: &str) -> String {
    format!(
        "[[destination]]\nid = \"{id}\"\nkind = \"{kind}\"\nprovider = \"p\"\napi = \"openai-chat\"\ndeployments = [\"m\"]\n\
         endpoints = [\"{id}.corp.invalid:443\"]\ntls = {{ server_names = [\"{id}.corp.invalid\"] }}\nregion = \"eu\"\n\
         jurisdictions = [\"eu\"]\nretention = \"{retention}\"\ntraining_use = \"excluded-by-contract\"\ndeclared_by = \"T\"\n\
         declared_on = 2026-11-30\nreview_by = {review_by}\n"
    )
}

/// The fixed part of every org here: categories `a`, `b`, `hr`; the
/// destinations `x`, `y` (external), `w` (external, weaker retention, lapsed
/// on [`AS_OF`]) and `n` (an internal model); `confidential` as given.
fn org(default_class: &str, confidential: &str, body: &str) -> String {
    let d = [
        destination("x", "llm", "zdr-contracted", "2027-11-30"),
        destination("y", "llm", "zdr-contracted", "2027-11-30"),
        destination("w", "llm", "days:30", "2027-01-15"),
        destination("n", "internal-model", "days:0", "2027-11-30"),
    ];
    format!(
        "schema_version = 2\nkind = \"aegisq-policy\"\nlevel = \"org\"\nname = \"Floor\"\ndefault_class = \"{default_class}\"\n\
         [class.public]\ndescription = \"p\"\n[class.internal]\ndescription = \"i\"\n[class.confidential]\ndescription = \"c\"\n{confidential}\n\
         [class.restricted]\ndescription = \"r\"\n[categories]\nnames = [\"a\", \"b\", \"hr\"]\n{}{body}",
        d.concat()
    )
}

fn child(org: &str, body: &str) -> String {
    format!(
        "schema_version = 2\nkind = \"aegisq-policy\"\nlevel = \"project\"\nname = \"P\"\nproject = \"support\"\n\
         extends = {{ sha256 = \"{}\" }}\n{body}",
        sha256_hex(org.as_bytes())
    )
}

fn source(id: &str, tools: &str, class: &str, cats: &str) -> String {
    let cats = if cats.is_empty() { String::new() } else { format!("categories = [{cats}]\n") };
    format!("[[source]]\nid = \"{id}\"\nmatch = {{ mcp_server = [\"s\"], tool = [{tools}] }}\nclass = \"{class}\"\n{cats}")
}

fn flow(id: &str, matcher: &str, rest: &str) -> String {
    format!("[[flow]]\nid = \"{id}\"\nmatch = {{ {matcher} }}\n{rest}\n")
}

fn waiver(id: &str, loosens: &str, grant: &str) -> String {
    format!(
        "[[waiver]]\nid = \"{id}\"\nloosens = \"{loosens}\"\ngrant = {{ {grant} }}\napproved_by = \"T\"\nreason = \"test\"\n\
         granted_on = 2027-01-15\nuntil = 2027-03-01\n"
    )
}

fn mode(m: &str) -> String {
    format!("[mode]\ndefault = \"{m}\"\n")
}

const ALLOW: &str = "outcome = \"allow\"";
const DENY: &str = "outcome = \"deny\"";
const REDACT: &str = "outcome = \"allow-with-transform\"\ntransform = { kind = \"redact\" }";
/// What lowers a class: a redaction would need `detected_by` (P0Ab-1).
const DROP: &str = "outcome = \"allow-with-transform\"\ntransform = { kind = \"drop-field\" }";

fn reroute(to: &str) -> String {
    format!("outcome = \"reroute\"\nreroute_to = \"{to}\"")
}

fn part(tool: &str) -> Part {
    let s = SourceFacts { mcp_server: Some("s".into()), tool: Some(tool.into()), ..Default::default() };
    Part { source: Some(s), ..Default::default() }
}

fn email(mut p: Part) -> Part {
    p.detections.push(Detection { detector: "email".into(), count: 1 });
    p
}

fn facts(dest: &str, parts: Vec<Part>) -> Facts {
    Facts {
        as_of: AS_OF,
        principal: None,
        scope: Scope { project: Some("support".into()), env: None },
        operation: Operation::LlmChat,
        destination: dest.into(),
        parts,
        session_taint: None,
        kill_switch: Vec::new(),
        drift: Vec::new(),
        counters: Counters { requests: Some(0), bytes: Some(0), distinct_entities: Some(0), tool_calls: Some(0) },
        limit_counters: None,
        transform_fails: false,
        unreachable: Vec::new(),
    }
}

fn at(f: &Facts, dest: &str) -> Facts {
    Facts { destination: dest.into(), ..f.clone() }
}

// ---------------------------------------------------------------------------
// What a project may never do

/// The effective policy without the org policy it carries: what the engine
/// would decide on the merged rules alone.
fn unfloored(effective: &str) -> Box<DataPolicy> {
    let mut p = policy(effective);
    p.org = None;
    p
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// The resolver refuses the project, with this code.
    Refused(&'static str),
    /// The project resolves; its merged rules alone loosen in this way, and
    /// the org layer prevents it.
    Floored(&'static str),
}

/// Resolve `project` against `org` and decide `f` by both. Panics when the
/// effective policy is looser than the org, and when nothing was at stake.
fn verdict(org: &str, project: &str, f: &Facts) -> Verdict {
    let po = policy(org);
    let r = match resolve::resolve(org.as_bytes(), child(org, project).as_bytes()) {
        Err(ResolveError::Refused(r)) => {
            println!("{}: {}", r[0].code, r[0].message);
            return Verdict::Refused(r[0].code);
        }
        Err(e) => panic!("{e}"),
        Ok(r) => r,
    };
    let o = engine::evaluate(&po, f);
    let direct = |t: &str| engine::evaluate(&po, &at(f, t));
    let e = engine::evaluate(&r.policy, f);
    if let Some(why) = broken(&o, &e, &direct) {
        panic!("{why}\norg {o:#?}\neffective {e:#?}");
    }
    let bare = engine::evaluate(&unfloored(&r.text), f);
    match broken(&o, &bare, &direct) {
        Some(why) => Verdict::Floored(why),
        None => panic!("no counterexample: the merged rules alone are not looser\norg {o:#?}\nmerged {bare:#?}"),
    }
}

// ---------------------------------------------------------------------------
// The counterexamples of the review

const F1_FLOWS: &[(&str, &str, &str)] = &[
    ("x-int-redact", "class = [\"internal\"], destination = [\"x\"], categories = [\"a\"]", REDACT),
    ("y-conf-allow", "class = [\"confidential\"], destination = [\"y\"], categories = [\"a\", \"b\"]", ALLOW),
    ("y-int-deny", "class = [\"internal\"], destination = [\"y\"]", DENY),
];

fn f1_org(extra: &str) -> String {
    let flows: String = F1_FLOWS.iter().map(|(i, m, r)| flow(i, m, r)).collect();
    let detector = "[[detector]]\nname = \"email\"\nraises_to = \"confidential\"\nadds = [\"b\"]\n";
    let sources = source("sa", "\"ta\"", "internal", "\"a\"") + &source("sc", "\"tc\"", "confidential", "\"a\"");
    org("internal", "", &(sources + detector + &flows + extra + &mode("fail-closed")))
}

/// V9-2, V9-3: a declaration counts from `declared_on` to `review_by`, for
/// everything a rule can require of it; a waiver keeps one that lapsed and
/// never one that nobody has made yet. The resolver's reference model reads
/// it alike.
#[test]
fn a_declaration_counts_from_the_day_it_is_made_to_the_day_it_lapses() {
    let requires = ["retention = [\"zdr-contracted\"]", "training_use = [\"excluded-by-contract\"]", "jurisdictions = [\"eu\"]"];
    let keep = |id: &str, from: &str, until: &str| {
        waiver(id, "destination", "class = [\"confidential\"], destination = [\"x\"]")
            .replace("granted_on = 2027-01-15\nuntil = 2027-03-01", &format!("granted_on = {from}\nuntil = {until}"))
    };
    let keep = keep("early", "2026-10-01", "2026-12-15") + &keep("late", "2027-11-15", "2027-12-31");
    for (require, of_class) in requires.iter().flat_map(|r| [(r, false), (r, true)]) {
        let require = format!("require = {{ {require} }}");
        let (class, own) = if of_class { (require.as_str(), String::new()) } else { ("", require.clone() + "\n") };
        let body =
            source("s", "\"t\"", "confidential", "\"a\"") + &flow("f", "destination = [\"x\"]", &(own + ALLOW)) + &mode("fail-closed");
        for waived in [false, true] {
            let p = policy(&(org("confidential", class, &body) + if waived { &keep } else { "" }));
            for (day, plain) in [
                (date!(2026 - 11 - 29), Outcome::Deny),
                (date!(2026 - 11 - 30), Outcome::Allow),
                (date!(2027 - 11 - 30), Outcome::Allow),
                (date!(2027 - 12 - 01), Outcome::Deny),
            ] {
                let f = Facts { as_of: day, ..facts("x", vec![part("t")]) };
                // Only the lapsed one is kept.
                let want = if waived && day == date!(2027 - 12 - 01) { Outcome::Allow } else { plain };
                let d = engine::evaluate(&p, &f);
                assert_eq!(d.outcome, want, "{require} (of the class: {of_class}) on {day}, waived {waived}: {d:?}");
                let k = engine::classified(&p, &f);
                let parts: Vec<_> = k.parts.iter().map(Into::into).collect();
                let scope = resolve::ReferenceScope { project: f.scope.project.as_deref(), env: None };
                let r = resolve::reference_decision_parts(
                    &p,
                    k.lowest_class,
                    k.class,
                    &parts,
                    &f.destination,
                    f.operation,
                    f.as_of,
                    Some(scope),
                );
                assert_eq!(r.outcome, want, "the model: {require} on {day}, waived {waived}");
            }
        }
    }
}

#[test]
fn f1_a_reroute_target_is_asked_at_every_class_of_the_request() {
    let to_y = flow("x-conf-reroute", "class = [\"confidential\"], destination = [\"x\"], categories = [\"a\"]", &reroute("y"));
    let p = policy(&f1_org(&to_y));
    let alone = engine::evaluate(&p, &facts("x", vec![part("ta")]));
    assert_eq!(alone.outcome, Outcome::AllowWithTransform);
    // A detection, or a part of a higher class, raises the request to the
    // class that reroutes. The target denies the internal part, however it
    // comes: before, the request went there and was not redacted.
    for parts in [vec![email(part("ta"))], vec![part("ta"), part("tc")]] {
        let f = facts("x", parts);
        assert_eq!(engine::evaluate(&p, &at(&f, "y")).outcome, Outcome::Deny);
        let d = engine::evaluate(&p, &f);
        assert_eq!((d.outcome, d.rule()), (Outcome::Deny, engine::REROUTE_FAILED), "{d:?}");
    }
    // The confidential part alone is still rerouted.
    let d = engine::evaluate(&p, &facts("x", vec![part("tc")]));
    assert_eq!((d.outcome, d.reroute_to.as_deref()), (Outcome::Reroute, Some("y")));
}

#[test]
fn f1_a_reroute_carries_the_obligations_of_every_class_on_both_sides() {
    // `x` redacts internal data and reroutes confidential data to `y`, which
    // drops fields of internal data and allows confidential data.
    let drop = "outcome = \"allow-with-transform\"\ntransform = { kind = \"drop-field\", categories = [\"a\"] }";
    let body = source("sa", "\"ta\"", "internal", "\"a\"")
        + &source("sc", "\"tc\"", "confidential", "\"a\"")
        + &flow("x-int", "class = [\"internal\"], destination = [\"x\"], categories = [\"a\"]", REDACT)
        + &flow("x-conf", "class = [\"confidential\"], destination = [\"x\"], categories = [\"a\"]", &reroute("y"))
        + &flow("y-int", "class = [\"internal\"], destination = [\"y\"], categories = [\"a\"]", drop)
        + &flow("y-conf", "class = [\"confidential\"], destination = [\"y\"], categories = [\"a\"]", ALLOW)
        + &mode("fail-closed");
    let p = policy(&org("internal", "", &body));
    let d = engine::evaluate(&p, &facts("x", vec![part("ta"), part("tc")]));
    assert_eq!((d.outcome, d.reroute_to.as_deref()), (Outcome::Reroute, Some("y")), "{d:?}");
    let has = |part, kind: &str| d.obligations.iter().any(|o| o.part == part && o.kind.label() == kind);
    assert!((0..2).all(|i| has(i, "redact") && has(i, "drop-field")), "{:?}", d.obligations);
}

#[test]
fn f1_a_project_reroute_does_not_reach_what_the_target_denies() {
    // R9: the project adds nothing but a reroute of confidential data.
    let conf = "class = [\"confidential\"], destination = [\"x\"]";
    let to_y = flow("p-reroute", conf, &reroute("y"));
    let org = f1_org(&(flow("x-conf", conf, ALLOW) + &flow("x-conf-u", &format!("{conf}, categories = [\"uncategorised\"]"), ALLOW)));
    let r = resolve::resolve(org.as_bytes(), child(&org, &to_y).as_bytes()).unwrap();
    let f = facts("x", vec![part("ta"), part("tc")]);
    assert_eq!(engine::evaluate(&policy(&org), &at(&f, "y")).outcome, Outcome::Deny);
    for p in [policy(&r.text), unfloored(&r.text)] {
        assert_eq!(engine::evaluate(&p, &f).outcome, Outcome::Deny);
    }
}

#[test]
fn f2_a_project_never_turns_an_org_deny_into_a_transform() {
    let sb = source("sb", "\"tb\"", "confidential", "\"b\"");
    let b = "class = [\"confidential\"], categories = [\"b\"]";
    let p_awt = flow("p-awt", b, REDACT);
    let f = facts("x", vec![part("tb")]);
    // A: the org has no flow for `b`; the project's own transformable deny
    // made its transform stand in for the default deny.
    let a = org("internal", "", &(sb.clone() + &mode("transform")));
    let p_deny = flow("p-deny", b, "outcome = \"deny\"\ntransformable = true");
    assert_eq!(verdict(&a, &(p_deny + &p_awt), &f), Verdict::Floored("outcome"));
    // B: the org's transformable deny offers no transform.
    let o = org("internal", "", &(sb + &flow("o-deny", b, "outcome = \"deny\"\ntransformable = true") + &mode("transform")));
    assert_eq!(verdict(&o, &p_awt, &f), Verdict::Floored("outcome"));
    // C: raising the class reaches a transform that the org has for the
    // higher class only.
    let sa = |c: &str| source("sa", "\"ta\"", c, "\"a\"");
    let ceiling = "declassifiable_by = [\"drop-field\"]\nrequire = { retention = [\"days:0\"] }";
    let lowers = DROP.to_string() + "\ndeclassifies_to = \"public\"";
    let c = org(
        "internal",
        ceiling,
        &(sa("internal")
            + &flow("o-awt", "class = [\"confidential\"], destination = [\"x\"], categories = [\"a\"]", &lowers)
            + &mode("transform")),
    );
    assert_eq!(verdict(&c, &sa("confidential"), &facts("x", vec![part("ta")])), Verdict::Floored("outcome"));
}

#[test]
fn f3_a_project_never_brings_data_into_an_org_waivers_reach() {
    let sa = |c: &str, cats: &str| source("sa", "\"ta\"", c, cats);
    let f = facts("x", vec![part("ta")]);
    let all = "categories = [\"a\", \"uncategorised\"], outcome = \"allow\"";
    // r1-4 A: uncategorised data, a default deny no rule addresses, is given
    // the category that the org denies and the waiver lifts.
    let o = org(
        "internal",
        "",
        &(sa("internal", "") + &flow("d", "categories = [\"a\"]", DENY) + &waiver("w1", "flow", all) + &mode("fail-closed")),
    );
    assert_eq!(verdict(&o, &sa("internal", "\"a\""), &f), Verdict::Floored("outcome"));
    // r1-4 B, r2-6, adv-2: the class of the data is raised to one the org
    // denies by name.
    for (from, to) in [("internal", "confidential"), ("confidential", "restricted")] {
        let body = sa(from, "\"a\"") + &flow("d", &format!("class = [\"{to}\"]"), DENY) + &waiver("w1", "flow", "outcome = \"allow\"");
        let o = org("internal", "", &(body + &mode("fail-closed")));
        assert_eq!(verdict(&o, &sa(to, "\"a\""), &f), Verdict::Floored("outcome"));
    }
    // r2-7: a part of two bindings, one of which no org flow addresses, a
    // grant that names `uncategorised` only, and a project deny flow without
    // lists, which addresses the other binding.
    let body = source("wiki", "\"t*\"", "internal", "")
        + &source("crm", "\"ta\"", "internal", "")
        + &flow("d", "source = [\"wiki\"], categories = [\"uncategorised\"]", DENY)
        + &waiver("w1", "flow", "categories = [\"uncategorised\"], outcome = \"allow\"")
        + &mode("fail-closed");
    let o = org("internal", "", &body);
    assert_eq!(verdict(&o, &flow("p-deny", "", DENY), &f), Verdict::Floored("outcome"));
}

#[test]
fn f4_raising_a_class_never_loosens_a_request_of_two_parts() {
    let sa = |c: &str| source("sa", "\"ta\"", c, "\"a\"");
    let sb = source("sb", "\"tb\"", "confidential", "\"b\"");
    let f = facts("x", vec![part("ta"), part("tb")]);
    // adv-3: deny becomes allow.
    let body = sa("internal")
        + &sb
        + &flow("g1", "class = [\"internal\"], categories = [\"a\"]", ALLOW)
        + &flow("g2", "class = [\"internal\"], categories = [\"b\"], source = [\"sa\"]", ALLOW)
        + &flow("h", "class = [\"confidential\"], categories = [\"a\", \"b\"]", ALLOW)
        + &mode("fail-closed");
    let o = org("internal", "", &body);
    assert_eq!(verdict(&o, &sa("confidential"), &f), Verdict::Floored("outcome"));
    // r2-8: the other part's redaction is lost.
    let body = sa("internal")
        + &sb
        + &flow("any", "categories = [\"a\", \"b\"]", ALLOW)
        + &flow("int", "class = [\"internal\"], categories = [\"b\"]", REDACT)
        + &flow("conf", "class = [\"confidential\", \"restricted\"], categories = [\"b\"], source = [\"sa\"]", REDACT)
        + &mode("fail-closed");
    let o = org("internal", "", &body);
    assert_eq!(verdict(&o, &sa("confidential"), &f), Verdict::Floored("outcome"));
}

#[test]
fn f5_a_hidden_destination_keeps_the_orgs_stricter_mode() {
    let scope = "[mode]\ndefault = \"observe\"\nscopes = [{ destination = \"y\", mode = \"fail-closed\" }]\n";
    let o = org("internal", "", &(flow("d", "destination = [\"y\"]", DENY) + scope));
    assert_eq!(verdict(&o, "hide_destinations = [\"y\"]\n", &facts("y", vec![part("ta")])), Verdict::Floored("outcome"));
}

/// U10B-2: the project file gives its own name, and a request that names none
/// was then not in the org's stricter scope for another project, in which the
/// org alone decides it.
#[test]
fn u10b_2_a_request_without_a_project_keeps_the_orgs_stricter_mode() {
    let scopes = "[mode]\ndefault = \"observe\"\nscopes = [{ project = \"payments\", mode = \"fail-closed\" }]\n";
    let o = org("internal", "", &(flow("d", "destination = [\"y\"]", DENY) + scopes));
    let with = |project: Option<&str>, env: Option<&str>| {
        let mut f = facts("y", vec![part("ta")]);
        f.scope = Scope { project: project.map(str::to_string), env: env.map(str::to_string) };
        f
    };
    for env in [None, Some("prod")] {
        assert_eq!(verdict(&o, "", &with(None, env)), Verdict::Floored("outcome"), "{env:?}");
    }
    // One that says its project is in the scopes of that project alone.
    let merged = resolve::resolve(o.as_bytes(), child(&o, "").as_bytes()).unwrap().policy;
    for (project, outcome) in [("support", Outcome::Allow), ("payments", Outcome::Deny)] {
        let f = with(Some(project), None);
        assert_eq!(engine::evaluate(&merged, &f).outcome, outcome, "{project}");
        assert_eq!(engine::evaluate(&policy(&o), &f).outcome, outcome, "{project}: the org alone");
    }
}

#[test]
fn f6_raising_a_class_never_narrows_a_redaction_or_moves_a_reroute() {
    let sa = |c: &str| source("sa", "\"ta\"", c, "\"a\", \"b\"");
    let f = facts("x", vec![part("ta")]);
    let int = |rest: &str| flow("int", "class = [\"internal\"], destination = [\"x\"]", rest);
    let conf = |rest: &str| flow("conf", "class = [\"confidential\"], destination = [\"x\"]", rest);
    let redact_b = "outcome = \"allow-with-transform\"\ntransform = { kind = \"redact\", categories = [\"b\"] }";
    let ab = "categories = [\"a\", \"b\"]";
    let accepts = |d: &str| flow(&format!("{d}-ok"), &format!("destination = [\"{d}\"], {ab}"), ALLOW);
    let make = |flows: String| org("internal", "", &(sa("internal") + &flows + &mode("fail-closed")));
    for (flows, how) in [
        // R6, r2-4, adv-5: the redaction names fewer categories.
        (
            int(REDACT) + &conf(redact_b) + &flow("rest", "class = [\"confidential\"], categories = [\"a\"], destination = [\"x\"]", ALLOW),
            "obligation",
        ),
        // R7, r2-3 (c): the redaction a reroute carried is gone.
        (flow("all", "destination = [\"x\"]", &reroute("y")) + &int(REDACT) + &accepts("y"), "obligation"),
        // r2-3 (a): the internal reroute failed, the confidential one does not.
        (int(&reroute("y")) + &conf(&reroute("n")) + &accepts("n"), "outcome"),
        // r2-3 (b): an internal model becomes an external one.
        (int(&reroute("n")) + &conf(&reroute("y")) + &accepts("n") + &accepts("y"), "target"),
    ] {
        assert_eq!(verdict(&make(flows), &sa("confidential"), &f), Verdict::Floored(how));
    }
}

#[test]
fn f7_adding_a_category_never_takes_data_out_of_a_limit() {
    let limit =
        "[[limit]]\nid = \"l\"\nmatch = { categories = [\"uncategorised\"] }\nwindow = \"1h\"\nmax_requests = 5\non_exceed = \"deny\"\n";
    let body = source("sa", "\"ta\"", "internal", "") + &flow("any", "categories = [\"a\", \"uncategorised\"]", ALLOW) + limit;
    let o = org("internal", "", &(body + &mode("fail-closed")));
    let mut f = facts("x", vec![part("ta")]);
    f.counters.requests = Some(50);
    assert_eq!(verdict(&o, &source("sa", "\"ta\"", "internal", "\"a\""), &f), Verdict::Floored("outcome"));
}

#[test]
fn f8_a_deny_from_two_conflicting_reroutes_is_kept() {
    // R8d and r2-9: three bindings match the data, and the one that is
    // raised gives none of the categories that conflict. The conflict needs
    // two witnesses, which the resolver's search does not look for.
    let body = source("sw", "\"ta\"", "internal", "")
        + &source("sa", "\"ta\"", "internal", "\"a\"")
        + &source("sh", "\"ta\"", "internal", "\"hr\"")
        + &flow("i-a", "class = [\"internal\"], categories = [\"a\"], destination = [\"x\"]", &reroute("y"))
        + &flow("i-hr", "class = [\"internal\"], categories = [\"hr\"], destination = [\"x\"]", &reroute("n"))
        + &flow("c", "class = [\"confidential\"], destination = [\"x\"], categories = [\"a\", \"hr\"]", &reroute("y"))
        + &flow("ok", "destination = [\"y\", \"n\"], categories = [\"a\", \"hr\"]", ALLOW);
    let o = org("internal", "", &(body + &mode("fail-closed")));
    let raised = source("sw", "\"ta\"", "confidential", "");
    assert_eq!(verdict(&o, &raised, &facts("x", vec![part("ta")])), Verdict::Floored("outcome"));
}

#[test]
fn f9_every_matching_transform_flow_must_offer_the_alternative() {
    // `x` is above the ceiling of confidential data. One flow drops fields
    // and brings it down to internal, the other redacts and leaves it
    // confidential: the first alone no longer stands in for the deny.
    let ceiling = "declassifiable_by = [\"drop-field\"]\nrequire = { retention = [\"days:0\"] }";
    let lowers = DROP.to_string() + "\ndeclassifies_to = \"internal\"";
    let body = |second: &str| {
        source("sc", "\"tc\"", "confidential", "\"a\"") + &flow("f-drop", "categories = [\"a\"]", &lowers) + second + &mode("transform")
    };
    let f = facts("x", vec![part("tc")]);
    let with = |second: &str| engine::evaluate(&policy(&org("internal", ceiling, &body(second))), &f);
    assert_eq!(with("").outcome, Outcome::AllowWithTransform);
    let d = with(&flow("f-redact", "categories = [\"a\"]", REDACT));
    assert_eq!((d.outcome, d.would_be), (Outcome::Deny, Outcome::Deny), "{d:?}");
}

#[test]
fn f16_a_session_taint_or_an_asserted_label_never_lifts_a_deny() {
    let labels = "[labels]\nlabel_asserters = [\"spiffe://corp/sa/c\"]\nmap = { \"Conf\" = \"confidential\" }\n";
    let body = labels.to_string()
        + &source("sa", "\"ta\"", "internal", "\"a\"")
        + &flow("only", "class = [\"confidential\"], categories = [\"a\", \"b\"]", ALLOW)
        + &mode("fail-closed");
    let p = policy(&org("internal", "", &body));
    let f = facts("x", vec![part("ta")]);
    assert_eq!(engine::evaluate(&p, &f).outcome, Outcome::Deny);
    let mut tainted = f.clone();
    tainted.session_taint = Some(Taint { class: Class::Confidential, categories: vec!["b".into()] });
    let mut asserted = f.clone();
    asserted.principal = Some("spiffe://corp/sa/c".into());
    asserted.parts[0].asserted_label = Some("Conf".into());
    for f in [tainted, asserted] {
        let d = engine::evaluate(&p, &f);
        assert_eq!((d.outcome, d.class), (Outcome::Deny, Class::Confidential), "{d:?}");
    }
    // A label that the data itself carries is its provenance: it decides.
    let mut labelled = f;
    labelled.parts[0].label = Some("Conf".into());
    assert_eq!(engine::evaluate(&p, &labelled).class, Class::Confidential);
}

#[test]
fn f16_the_effective_class_is_the_highest_any_part_is_left_at() {
    // r2-12: a confidential part brought down to public, beside a restricted
    // one that is allowed as it is.
    let lowers = DROP.to_string() + "\ndeclassifies_to = \"public\"";
    let body = source("sc", "\"tc\"", "confidential", "\"a\"")
        + &source("sr", "\"tr\"", "restricted", "\"a\"")
        + &flow("c", "class = [\"confidential\"], categories = [\"a\"]", &lowers)
        + &flow("r", "class = [\"restricted\"], categories = [\"a\"]", ALLOW)
        + &mode("fail-closed");
    let p = policy(&org("internal", "declassifiable_by = [\"drop-field\"]", &body));
    let one = engine::evaluate(&p, &facts("x", vec![part("tc")]));
    assert_eq!((one.outcome, one.effective_class), (Outcome::AllowWithTransform, Class::Public));
    let two = engine::evaluate(&p, &facts("x", vec![part("tc"), part("tr")]));
    assert_eq!((two.outcome, two.class, two.effective_class), (Outcome::AllowWithTransform, Class::Restricted, Class::Restricted));
}

#[test]
fn f43_no_transform_declassifies_restricted_data() {
    // The policy lists `redact` for `restricted`, and the destination is
    // above that class's ceiling: the transform does not bring it within.
    let lowers = REDACT.to_string() + "\ndeclassifies_to = \"internal\"";
    let make = |require: &str, m: &str| {
        let body = source("sr", "\"tr\"", "restricted", "\"a\"") + &flow("r", "categories = [\"a\"]", &lowers) + &mode(m);
        policy(&org("internal", "", &body).replace(
            "[class.restricted]\ndescription = \"r\"\n",
            &format!("[class.restricted]\ndescription = \"r\"\ndeclassifiable_by = [\"redact\"]\n{require}"),
        ))
    };
    let f = facts("x", vec![part("tr")]);
    let d = engine::evaluate(&make("require = { retention = [\"days:0\"] }\n", "transform"), &f);
    assert_eq!(d.outcome, Outcome::Deny, "{d:?}");
    // Where the class may go there anyway the flow permits it as internal,
    // which it does not become (P0Ab-1; before, it left redacted).
    let d = engine::evaluate(&make("", "fail-closed"), &f);
    assert_eq!((d.outcome, d.rule(), d.effective_class), (Outcome::Deny, engine::CLASS_NOT_LOWERED, Class::Restricted), "{d:?}");
}

// ---------------------------------------------------------------------------
// The specification, implemented a second time

/// The decision function of docs/FORMAL_POLICY_SPEC.md, written from its
/// text (S-3 to S-11.6) and not from the engine: it shares the parsed file
/// format and nothing else. It reads globs of the form `text` and `text*`
/// only, and `require` by retention only, which is what the generator makes.
mod model {
    use aegisq_policy::data::engine::Facts;
    use aegisq_policy::data::format::*;
    use std::collections::BTreeSet;

    type Set = BTreeSet<String>;
    /// Transforms asked for: part, kind, and one category or all of the part.
    pub type Needs = BTreeSet<(usize, TransformKind, Option<String>)>;

    const DENY: u8 = 4;
    const REROUTE: u8 = 3;
    const TRANSFORM: u8 = 2;

    /// What a decision comes to.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Outcome2 {
        pub enforced: u8,
        pub would_be: u8,
        pub to: Option<String>,
        pub needs: Needs,
        pub class: Class,
        pub left: Class,
    }

    #[derive(Clone)]
    struct View {
        categories: Set,
        sources: Set,
        detections: Set,
        /// S-7.4: the highest class that something gave the view without
        /// saying what the content is.
        unnamed: Class,
    }

    /// S-4: the request as one policy reads it.
    struct Read {
        parts: Vec<Vec<View>>,
        /// Each part's own class.
        classes: Vec<Class>,
        /// The class of a session taint that names no category.
        plain_taint: Class,
        lowest: Class,
        class: Class,
        all: View,
    }

    fn glob(pattern: &str, value: &str) -> bool {
        pattern.strip_suffix('*').map_or(pattern == value, |p| value.starts_with(p))
    }

    fn read(p: &DataPolicy, f: &Facts) -> Read {
        let file = &p.file;
        let label = |l: &Option<String>| l.as_ref().and_then(|l| file.labels.as_ref()?.map.as_ref()?.get(l).copied());
        let trusted =
            file.labels.as_ref().and_then(|l| l.label_asserters.as_ref()).is_some_and(|a| f.principal.iter().any(|x| a.contains(x)));
        let taint: Set = f.session_taint.iter().flat_map(|t| t.categories.clone()).collect();
        let (mut lowest, mut class) = (Class::Restricted, Class::Public);
        let taint_class = f.session_taint.iter().map(|t| t.class).max().unwrap_or(Class::Public);
        let (mut parts, mut classes) = (Vec::new(), Vec::new());
        let given = if f.parts.is_empty() { vec![Default::default()] } else { f.parts.clone() };
        for part in &given {
            let bound: Vec<&SourceBinding> = file
                .source
                .iter()
                .filter(|b| {
                    let Some(s) = &part.source else { return false };
                    // The generator binds by server and tool alone.
                    let ok = |l: &Option<Vec<String>>, v: &Option<String>| {
                        l.as_ref().is_none_or(|l| v.as_ref().is_some_and(|v| l.iter().any(|g| glob(g, v))))
                    };
                    ok(&b.matcher.mcp_server, &s.mcp_server) && ok(&b.matcher.tool, &s.tool)
                })
                .collect();
            let own = bound.iter().map(|b| b.class).chain(label(&part.label)).max().or(file.default_class).unwrap_or(Class::Restricted);
            lowest = lowest.min(own);
            let mut top = own;
            // S-4.2: a label that is not mapped is `restricted`, and takes
            // no class out of the range.
            let said = [Some(&part.label), trusted.then_some(&part.asserted_label)].into_iter().flatten().filter(|l| l.is_some());
            let mut unnamed = Class::Public;
            for l in said {
                unnamed = unnamed.max(label(l).unwrap_or(Class::Restricted));
            }
            top = top.max(unnamed);
            let silent = |l: &Option<Vec<String>>| l.as_ref().is_none_or(|l| l.is_empty());
            unnamed = bound.iter().filter(|b| silent(&b.categories)).map(|b| b.class).fold(unnamed, Class::max);
            let mut base = View {
                categories: bound.iter().flat_map(|b| b.categories.clone().unwrap_or_default()).collect(),
                sources: bound.iter().map(|b| b.id.clone()).collect(),
                detections: Set::new(),
                unnamed,
            };
            if base.categories.is_empty() {
                base.categories.insert("uncategorised".into());
            }
            let mut views = vec![base.clone()];
            for d in part.detections.iter().filter(|d| d.count > 0) {
                let mut v = base.clone();
                v.detections.insert(d.detector.clone());
                if CREDENTIAL_DETECTORS.contains(&d.detector.as_str()) {
                    v.categories.insert("credentials".into());
                }
                for c in file.detector.iter().filter(|c| c.name == d.detector) {
                    top = top.max(c.raises_to);
                    if silent(&c.adds) {
                        v.unnamed = v.unnamed.max(c.raises_to);
                    }
                    v.categories.extend(c.adds.clone().unwrap_or_default());
                }
                views.push(v);
            }
            // S-4.3: every view again, with what the taint adds.
            if !taint.is_empty() {
                for mut v in views.clone() {
                    v.categories.extend(taint.iter().cloned());
                    if v.detections.is_empty() {
                        v.detections.insert("(session taint)".into());
                    }
                    views.push(v);
                }
            }
            class = class.max(top);
            classes.push(top.max(taint_class));
            parts.push(views);
        }
        class = class.max(taint_class);
        let plain_taint = if taint.is_empty() { taint_class } else { Class::Public };
        let mut all = View { categories: taint, sources: Set::new(), detections: Set::new(), unnamed: Class::Public };
        for v in parts.iter().flatten() {
            all.categories.extend(v.categories.iter().cloned());
            all.sources.extend(v.sources.iter().cloned());
            all.detections.extend(v.detections.iter().filter(|d| *d != "(session taint)").cloned());
        }
        Read { parts, classes, plain_taint, lowest, class, all }
    }

    fn external(p: &DataPolicy, id: &str) -> bool {
        p.file.destination.iter().any(|d| d.id == id && d.is_external())
    }

    fn to(p: &DataPolicy, list: &Option<Vec<String>>, id: &str) -> bool {
        list.as_ref().is_none_or(|l| l.iter().any(|x| x == id || (x == "*external" && external(p, id))))
    }

    fn shares(list: &Option<Vec<String>>, set: &Set) -> bool {
        list.as_ref().is_none_or(|l| l.iter().any(|x| set.contains(x)))
    }

    /// S-5.1 on one set of unions or one view.
    fn meets(fl: &Flow, v: &View) -> bool {
        let m = &fl.matcher;
        shares(&m.categories, &v.categories) && shares(&m.source, &v.sources) && shares(&m.detected, &v.detections)
    }

    /// S-5.3: what `fl` covers of `v`, `outcome` being what it says there.
    fn covers(fl: &Flow, outcome: u8, what: &str, value: &str) -> bool {
        let names = |l: &Option<Vec<String>>, absent: bool| l.as_ref().map_or(absent, |l| l.iter().any(|x| x == value));
        match what {
            "category" => {
                names(&fl.matcher.categories, value != "uncategorised")
                    && (outcome != TRANSFORM || fl.transform.as_ref().is_none_or(|t| names(&t.categories, true)))
            }
            "source" => names(&fl.matcher.source, true),
            _ => names(&fl.matcher.detected, true),
        }
    }

    /// S-5.4.
    fn covered(flows: &[(&Flow, u8)], parts: &[Vec<View>]) -> bool {
        parts.iter().flatten().all(|v| {
            let here: Vec<_> = flows.iter().filter(|(fl, _)| meets(fl, v)).collect();
            let some = |what, x: &String| here.iter().any(|(fl, o)| covers(fl, *o, what, x));
            // A part no binding matches has the source nobody can name.
            let unbound = String::from("(unbound)");
            let sources: Vec<&String> = if v.sources.is_empty() { vec![&unbound] } else { v.sources.iter().collect() };
            here.iter().any(|(_, o)| *o == REROUTE)
                || (v.categories.iter().all(|x| some("category", x))
                    && sources.into_iter().all(|x| some("source", x))
                    && v.detections.iter().all(|x| some("detection", x)))
        })
    }

    fn transforming<'a>(l: &[(&'a Flow, u8)]) -> Vec<&'a Flow> {
        l.iter().filter(|(_, o)| *o == TRANSFORM).map(|(fl, _)| *fl).collect()
    }

    fn rerouting<'a>(l: &[(&'a Flow, u8)]) -> Vec<&'a Flow> {
        l.iter().filter(|(_, o)| *o == REROUTE).map(|(fl, _)| *fl).collect()
    }

    struct Judge<'a> {
        p: &'a DataPolicy,
        f: &'a Facts,
        r: &'a Read,
        class: Class,
    }

    #[derive(Clone)]
    struct Effect {
        rank: u8,
        to: Option<String>,
        needs: Needs,
        /// The class the data is left at.
        left: Class,
    }

    struct Stage {
        now: Effect,
        /// S-6.4, for a deny that `transform` mode may replace.
        instead: Option<Effect>,
        /// S-10.2: what goes with a reroute away from here.
        protects: Needs,
        protects_left: Class,
    }

    impl Judge<'_> {
        fn waivers(&self, d: &str, loosens: Loosens) -> Vec<&Waiver> {
            let may = self.p.file.class.get(self.class).and_then(|c| c.waivable) != Some(false);
            let is = |a: &Option<String>, b: &Option<String>| a.is_none() || a == b;
            self.p
                .file
                .waiver
                .iter()
                .filter(|w| {
                    let g = &w.grant;
                    let cats = &self.r.all.categories;
                    may && w.loosens == loosens
                        && w.granted_on.0 <= self.f.as_of
                        && self.f.as_of <= w.until.0
                        && w.scope.as_ref().is_none_or(|s| is(&s.project, &self.f.scope.project) && is(&s.env, &self.f.scope.env))
                        && g.class.as_ref().is_none_or(|c| c.contains(&self.class))
                        && g.operation.as_ref().is_none_or(|o| o.contains(&self.f.operation))
                        && to(self.p, &g.destination, d)
                        && !cats.is_empty()
                        && cats.iter().all(|c| g.categories.as_ref().map_or(c != "uncategorised", |l| l.contains(c)))
                })
                .collect()
        }

        /// S-5.2 with S-8.5: retention only.
        fn fits(&self, q: Option<&Require>, d: &Destination) -> bool {
            let names = |w: &&Waiver| w.grant.destination.as_ref().is_some_and(|l| l.contains(&d.id));
            let early = self.f.as_of < d.declared_on.0;
            let stale = early || self.f.as_of > d.review_by.0 && !self.waivers(&d.id, Loosens::Destination).iter().any(names);
            let now = if stale { Retention::Unknown } else { d.retention };
            q.and_then(|q| q.retention.as_ref()).is_none_or(|l| l.contains(&now))
        }

        fn ceiling(&self, k: Class, d: &Destination) -> bool {
            self.fits(self.p.file.class.get(k).and_then(|c| c.require.as_ref()), d)
        }

        /// S-7.3.
        fn lowers(&self, fl: &Flow) -> Class {
            let kinds = self.p.file.class.get(self.class).and_then(|c| c.declassifiable_by.clone()).unwrap_or_default();
            match (&fl.transform, fl.declassifies_to) {
                (Some(t), Some(c)) if self.class != Class::Restricted && kinds.iter().any(|k| k.0 == t.kind.0) => c.min(self.class),
                _ => self.class,
            }
        }

        /// S-7.4: whether the applied flows bring all of the data down to the
        /// class they permit it as, or permit it as it is. The views that one
        /// of `away` takes to another destination are not asked.
        fn honoured(&self, applied: &[&Flow], away: &[&Flow]) -> bool {
            let stays = |v: &View| !away.iter().any(|fl| meets(fl, v));
            let applied: Vec<&&Flow> =
                applied.iter().filter(|fl| self.r.parts.iter().flatten().any(|v| stays(v) && meets(fl, v))).collect();
            let down: Vec<_> = applied.iter().filter(|fl| fl.declassifies_to.is_some_and(|c| c < self.class)).collect();
            let Some(to) = down.iter().filter_map(|fl| fl.declassifies_to).min() else { return true };
            if down.iter().any(|fl| self.lowers(fl) == self.class) {
                return false;
            }
            let declared = self.p.file.categories.as_ref().and_then(|c| c.detected_by.as_ref());
            let removes = |fl: &Flow, c: &String| {
                let Some(t) = &fl.transform else { return false };
                let finds_all = t.kind.0 == TransformKind::DropField || declared.is_some_and(|d| d.contains_key(c));
                finds_all && t.categories.as_ref().is_none_or(|l| l.contains(c))
            };
            self.r.parts.iter().zip(&self.r.classes).filter(|(_, class)| **class > to).all(|(views, _)| {
                let mut views = views.clone();
                if self.r.plain_taint > to {
                    let mut v = views[0].clone();
                    v.detections.insert("(session taint)".into());
                    v.unnamed = Class::Restricted;
                    views.push(v);
                }
                views.iter().filter(|v| stays(v)).all(|v| {
                    // What has no name is asked for as `uncategorised`, but
                    // a flow that holds only through that category has no
                    // obligation on the part (S-7.2): `meets` reads the view.
                    let mut asked = v.categories.clone();
                    if v.unnamed > to {
                        asked.insert("uncategorised".into());
                    }
                    asked.iter().all(|c| applied.iter().any(|fl| meets(fl, v) && removes(fl, c)))
                })
            })
        }

        /// S-7.2.
        fn needs(&self, flows: &[&Flow]) -> Needs {
            let mut out = Needs::new();
            for fl in flows {
                let Some(t) = &fl.transform else { continue };
                for (i, views) in self.r.parts.iter().enumerate() {
                    if views.iter().any(|v| meets(fl, v)) {
                        match &t.categories {
                            None => drop(out.insert((i, t.kind.0, None))),
                            Some(l) => out.extend(l.iter().map(|c| (i, t.kind.0, Some(c.clone())))),
                        }
                    }
                }
            }
            out
        }

        fn left(&self, flows: &[&Flow]) -> Class {
            flows.iter().map(|fl| self.lowers(fl)).max().unwrap_or(self.class)
        }

        /// S-6, S-8.2 and S-9 at destination `d`.
        fn stage(&self, d: &Destination) -> Stage {
            let class_ok = self.ceiling(self.class, d);
            // Every matching flow: what it says here, and whether its own
            // `require` holds.
            let mut flows: Vec<(&Flow, u8, bool)> = Vec::new();
            for fl in &self.p.file.flow {
                let m = &fl.matcher;
                let transforms = fl.outcome == Outcome::AllowWithTransform;
                if m.class.as_ref().is_none_or(|c| c.contains(&self.class))
                    && m.operation.as_ref().is_none_or(|o| o.contains(&self.f.operation))
                    && to(self.p, &m.destination, &d.id)
                    && meets(fl, &self.r.all)
                    && (!transforms || self.r.parts.iter().flatten().any(|v| meets(fl, v)))
                {
                    let own = self.fits(fl.require.as_ref(), d);
                    flows.push((fl, if own && class_ok { fl.outcome.restrictiveness() } else { DENY }, own));
                }
            }
            let steers = |fl: &Flow| matches!(fl.outcome, Outcome::AllowWithTransform | Outcome::Reroute);
            let targets =
                |l: &[(&Flow, u8)]| l.iter().filter(|(_, o)| *o == REROUTE).map(|(fl, _)| fl.reroute_to.clone()).collect::<BTreeSet<_>>();
            let said: Vec<(&Flow, u8)> = flows.iter().map(|(fl, o, _)| (*fl, *o)).collect();
            let effect = |rank| Effect { rank, to: None, needs: Needs::new(), left: self.class };

            let mut now = effect(said.iter().map(|(_, o)| *o).max().unwrap_or(DENY));
            let mut replaceable = now.rank == DENY
                && flows.iter().all(|(fl, o, own)| *o != DENY || fl.transformable || (*own && fl.outcome != Outcome::Deny));
            if now.rank != DENY {
                let t = targets(&said);
                let conflict = now.rank == REROUTE && t.len() > 1;
                let honoured = || now.rank < TRANSFORM || self.honoured(&transforming(&said), &rerouting(&said));
                if !covered(&said, &self.r.parts) || conflict || !honoured() {
                    now = effect(DENY);
                } else if now.rank == REROUTE {
                    now.to = t.into_iter().next().flatten();
                } else if now.rank == TRANSFORM {
                    now.needs = self.needs(&transforming(&said));
                    now.left = self.left(&said.iter().map(|(fl, _)| *fl).collect::<Vec<_>>());
                }
            }

            let mut instead = None;
            if replaceable {
                // What each flow that steers the data would offer instead;
                // one that offers nothing leaves the deny.
                let offers: Option<Vec<(&Flow, u8)>> = flows
                    .iter()
                    .filter(|(fl, ..)| steers(fl))
                    .map(|(fl, o, own)| {
                        let lowered =
                            fl.outcome == Outcome::AllowWithTransform && self.lowers(fl) < self.class && self.ceiling(self.lowers(fl), d);
                        (*own && (*o != DENY || lowered)).then_some((*fl, fl.outcome.restrictiveness()))
                    })
                    .collect();
                let offers = offers.unwrap_or_default();
                if !offers.is_empty() && covered(&offers, &self.r.parts) && self.honoured(&transforming(&offers), &rerouting(&offers)) {
                    let t = targets(&offers);
                    let list = transforming(&offers);
                    match t.len() {
                        0 => instead = Some(Effect { rank: TRANSFORM, to: None, needs: self.needs(&list), left: self.left(&list) }),
                        1 => instead = Some(Effect { to: t.into_iter().next().flatten(), ..effect(REROUTE) }),
                        _ => {}
                    }
                }
            }

            let protecting: Vec<&Flow> =
                flows.iter().filter(|(fl, _, own)| *own && fl.outcome == Outcome::AllowWithTransform).map(|(fl, ..)| *fl).collect();
            let protects = self.needs(&protecting);
            let protects_left = if self.honoured(&protecting, &[]) { self.left(&protecting) } else { self.class };

            // S-8.2: a waiver reaches only what some rule addresses.
            let any: Vec<(&Flow, u8)> = said.iter().map(|(fl, _)| (*fl, 0)).collect();
            if covered(&any, &self.r.parts) {
                let grant = self.waivers(&d.id, Loosens::Flow).iter().filter_map(|w| w.grant.outcome).map(Outcome::restrictiveness).min();
                if let Some(g) = grant.filter(|g| *g < now.rank) {
                    now = effect(g);
                    replaceable = false;
                }
            }

            for l in &self.p.file.limit {
                let m = &l.matcher;
                let c = &self.f.counters;
                let over = |have: Option<u64>, max: Option<u64>| max.is_some_and(|m| have.is_none_or(|h| h > m));
                if !(m.class.as_ref().is_none_or(|c| c.contains(&self.class))
                    && m.operation.as_ref().is_none_or(|o| o.contains(&self.f.operation))
                    && to(self.p, &m.destination, &d.id)
                    && shares(&m.categories, &self.r.all.categories)
                    && over(c.requests, l.max_requests))
                    || self.waivers(&d.id, Loosens::Limit).iter().any(|w| w.grant.limit.as_ref() == Some(&l.id))
                {
                    continue;
                }
                let (rank, target) = match l.on_exceed {
                    OnExceed::Warn => (1, None),
                    OnExceed::Reroute => (REROUTE, l.reroute_to.clone()),
                    OnExceed::Deny | OnExceed::Kill => (DENY, None),
                };
                replaceable &= rank == 1;
                if rank > now.rank {
                    now = Effect { to: target, ..effect(rank) };
                } else if rank == REROUTE && now.rank == REROUTE && now.to != target {
                    now = effect(DENY);
                }
            }
            Stage { now, instead: instead.filter(|_| replaceable), protects, protects_left }
        }

        /// S-10.4.
        fn mode(&self, dest: &str) -> Mode {
            let m = self.p.file.mode.as_ref();
            let is = |a: &Option<String>, b: &Option<String>| a.is_none() || a == b;
            let scoped = m.and_then(|m| m.scopes.as_ref()).into_iter().flatten().filter(|s| {
                is(&s.project, &self.f.scope.project)
                    && is(&s.env, &self.f.scope.env)
                    && s.class.is_none_or(|c| c == self.class)
                    && s.destination.as_ref().is_none_or(|d| d == dest)
            });
            let strict = scoped.map(|s| s.mode).chain(m.and_then(|m| m.default)).max().unwrap_or(Mode::Observe);
            let declared = self.p.file.destination.iter().any(|d| d.id == dest);
            let granted = self.waivers(dest, Loosens::Mode).iter().filter_map(|w| w.grant.mode).min();
            granted.filter(|_| declared).map_or(strict, |g| g.min(strict))
        }
    }

    fn normal(needs: Needs) -> Needs {
        needs.iter().filter(|(p, k, c)| c.is_none() || !needs.contains(&(*p, *k, None))).cloned().collect()
    }

    /// The decision for `f`: under every policy of `layers` (the org's, then
    /// the effective one), at every class.
    pub fn decide(layers: &[&DataPolicy], f: &Facts) -> Outcome2 {
        let reads: Vec<Read> = layers.iter().map(|p| read(p, f)).collect();
        let mut cells: Vec<Judge> = Vec::new();
        for (p, r) in layers.iter().zip(&reads) {
            cells.extend(Class::ALL.into_iter().filter(|k| r.lowest <= *k && *k <= r.class).map(|class| Judge { p, f, r, class }));
        }
        fn find<'a>(p: &'a DataPolicy, id: &str) -> Option<&'a Destination> {
            p.file.destination.iter().find(|d| d.id == id)
        }
        let killed = |id: &str| f.kill_switch.iter().any(|k| k == id || k == "*");
        let stages: Vec<Option<Stage>> = cells.iter().map(|c| find(c.p, &f.destination).map(|d| c.stage(d))).collect();

        // S-10.1, S-10.2: every cell judges the target.
        let accepted = |target: &str| -> Option<(Needs, Class)> {
            let mut needs = Needs::new();
            let mut left = Class::Public;
            for (c, here) in cells.iter().zip(&stages) {
                let d = find(c.p, target)?;
                if killed(target) || f.unreachable.iter().any(|u| u == target) || d.tee == Tee::Required {
                    return None;
                }
                let there = c.stage(d).now;
                if there.rank >= REROUTE {
                    return None;
                }
                let (mut l, mut asked) = (None, false);
                if !there.needs.is_empty() {
                    (l, asked) = (Some(there.left), true);
                }
                if let Some(h) = here.as_ref().filter(|h| !h.protects.is_empty()) {
                    l = Some(l.unwrap_or(h.protects_left).max(h.protects_left));
                    asked = true;
                    needs.extend(h.protects.iter().cloned());
                }
                left = left.max(if asked { l.unwrap_or(c.class) } else { c.class });
                needs.extend(there.needs);
            }
            Some((needs, left))
        };
        let settle = |mut e: Effect, class: Class| -> Effect {
            let deny = Effect { rank: DENY, to: None, needs: Needs::new(), left: class };
            if e.rank == REROUTE {
                match e.to.as_deref().and_then(accepted) {
                    Some((needs, left)) => (e.needs, e.left) = (needs, left),
                    None => return deny,
                }
            }
            if f.transform_fails && !e.needs.is_empty() {
                return deny;
            }
            e
        };

        // S-10.4: one mode for the request, the strictest of any cell.
        let floor = |class| Judge { p: layers[0], f, r: &reads[0], class }.mode(&f.destination);
        let in_force = cells.iter().map(|c| c.mode(&f.destination).max(floor(c.class))).max().unwrap();
        let mut results: Vec<(Effect, u8, Class, Class, Option<String>)> = Vec::new();
        for (c, st) in cells.iter().zip(&stages) {
            let deny = Effect { rank: DENY, to: None, needs: Needs::new(), left: c.class };
            let mut e = st.as_ref().map_or(deny.clone(), |s| settle(s.now.clone(), c.class));
            let mut instead = st.as_ref().and_then(|s| s.instead.clone());
            // S-10.3.
            let (mut binds, mut always) = (false, false);
            if find(c.p, &f.destination).is_none_or(|d| d.tee == Tee::Required) || !f.drift.is_empty() {
                (e, instead, binds) = (deny.clone(), None, true);
            }
            if killed(&f.destination) {
                let fallback = c.p.file.kill_switch.as_ref().and_then(|k| k.fallback.as_ref());
                let fallback = fallback.and_then(|b| b.get(&f.destination).or_else(|| b.get("default"))).filter(|t| *t != "deny");
                e = match fallback.filter(|_| e.rank != DENY) {
                    Some(t) => settle(Effect { rank: REROUTE, to: Some(t.clone()), ..deny.clone() }, c.class),
                    None => deny.clone(),
                };
                (instead, always) = (None, true);
            }
            if c.r.all.categories.contains("credentials") {
                (e, instead, always) = (deny.clone(), None, true);
            }
            let would_be = e.rank;
            let (would_leave, would_go) = (e.left, e.to.clone());
            let flat = |rank| Effect { rank, ..deny.clone() };
            let e = match in_force {
                Mode::FailClosed => e,
                Mode::Transform => instead.map(|i| settle(i, c.class)).unwrap_or(e),
                Mode::Warn if binds || always => e,
                Mode::Observe if always => e,
                Mode::Warn => flat(u8::from(e.rank > 0)),
                Mode::Observe => flat(0),
            };
            let left = if e.rank == TRANSFORM || e.rank == REROUTE { e.left } else { would_leave };
            results.push((e, would_be, left, c.class, would_go));
        }

        // S-11.1 to S-11.3.
        let class = reads.iter().map(|r| r.class).max().unwrap();
        let enforced = results.iter().map(|r| r.0.rank).max().unwrap();
        let mut would_be = results.iter().map(|r| r.1).max().unwrap();
        let top: Vec<&Effect> = results.iter().map(|r| &r.0).filter(|e| e.rank == enforced).collect();
        let targets: BTreeSet<&Option<String>> = top.iter().map(|e| &e.to).collect();
        // Two targets are a deny in what a mode only records, too.
        let recorded: BTreeSet<&Option<String>> = results.iter().filter(|r| r.1 == would_be).map(|r| &r.4).collect();
        if targets.len() > 1 || (enforced < TRANSFORM && would_be == REROUTE && recorded.len() > 1) {
            would_be = DENY;
        }
        let nothing = Outcome2 { enforced: DENY, would_be, to: None, needs: Needs::new(), class, left: class };
        if targets.len() > 1 {
            return nothing;
        }
        let left = match enforced {
            TRANSFORM => results.iter().map(|r| r.2).max().unwrap(),
            REROUTE => top[0].left,
            _ => class,
        };
        let needs = normal(top.iter().flat_map(|e| e.needs.iter().cloned()).collect());
        Outcome2 { enforced, needs, to: top[0].to.clone(), left, ..nothing }
    }
}

/// The engine's decision in the model's terms.
fn in_model_terms(d: &Decision) -> model::Outcome2 {
    let mut needs = model::Needs::new();
    for o in &d.obligations {
        match &o.categories {
            None => drop(needs.insert((o.part, o.kind, None))),
            Some(l) => needs.extend(l.iter().map(|c| (o.part, o.kind, Some(c.clone())))),
        }
    }
    model::Outcome2 {
        enforced: d.outcome.restrictiveness(),
        would_be: d.would_be.restrictiveness(),
        to: d.reroute_to.clone(),
        needs,
        class: d.class,
        left: d.effective_class,
    }
}

fn model_of(p: &DataPolicy, f: &Facts) -> model::Outcome2 {
    let layers: Vec<&DataPolicy> = p.org.as_deref().into_iter().chain([p]).collect();
    model::decide(&layers, f)
}

// ---------------------------------------------------------------------------
// Generated policies, projects and requests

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
    fn pick<'a>(&mut self, l: &[&'a str]) -> &'a str {
        l[self.below(l.len())]
    }
}

const CLASSES: [&str; 3] = ["internal", "confidential", "restricted"];
const DESTS: [&str; 4] = ["x", "y", "w", "n"];
/// Tools: `ta`, `tb`, `tc` have a binding of their own, `tab` two, `tz` none.
const TOOLS: [&str; 5] = ["ta", "tb", "tc", "tab", "tz"];
const SOURCES: [(&str, &str); 4] = [("sa", "\"ta*\""), ("sb", "\"tb\", \"tab\""), ("sc", "\"tc\""), ("sd", "\"tc\", \"ta\"")];

/// The classes and categories of the bindings and the detector, which a
/// project restates and raises.
#[derive(Clone)]
struct Classification {
    default: usize,
    bindings: Vec<(usize, Vec<&'static str>)>,
    email: (usize, bool),
    label: usize,
}

fn gen_classification(g: &mut Lcg) -> Classification {
    let cats: [&[&'static str]; 6] = [&[], &["a"], &["b"], &["a", "b"], &["hr"], &["a", "hr"]];
    let class = |g: &mut Lcg| [0, 0, 1, 1, 2][g.below(5)];
    Classification {
        default: g.below(2),
        bindings: (0..SOURCES.len()).map(|_| (class(g), cats[g.below(6)].to_vec())).collect(),
        email: (g.below(2), g.chance(2)),
        label: g.below(3),
    }
}

fn binding_text(i: usize, b: &(usize, Vec<&str>)) -> String {
    let (id, tools) = SOURCES[i];
    source(id, tools, CLASSES[b.0], &b.1.iter().map(|c| format!("\"{c}\"")).collect::<Vec<_>>().join(", "))
}

fn detector_text(e: (usize, bool)) -> String {
    format!("[[detector]]\nname = \"email\"\nraises_to = \"{}\"\n{}", CLASSES[e.0], if e.1 { "adds = [\"b\"]\n" } else { "" })
}

fn classification_text(c: &Classification) -> String {
    let mut t = format!("[labels]\nlabel_asserters = [\"spiffe://corp/sa/c\"]\nmap = {{ \"L\" = \"{}\" }}\n", CLASSES[c.label]);
    t.extend(c.bindings.iter().enumerate().map(|(i, b)| binding_text(i, b)));
    t + &detector_text(c.email)
}

/// One flow. `aim` puts most flows at destination `x`, so that they meet.
fn gen_flow(g: &mut Lcg, id: &str) -> String {
    let mut m = Vec::new();
    if g.chance(2) {
        m.push(format!(
            "class = [{}]",
            g.pick(&[
                "\"internal\"",
                "\"confidential\"",
                "\"restricted\"",
                "\"confidential\", \"restricted\"",
                "\"internal\", \"confidential\""
            ])
        ));
    }
    if !g.chance(4) {
        m.push(format!(
            "destination = [{}]",
            g.pick(&["\"x\"", "\"x\"", "\"x\"", "\"y\"", "\"n\"", "\"w\"", "\"*external\"", "\"y\", \"n\""])
        ));
    }
    if !g.chance(4) {
        m.push(format!(
            "categories = [{}]",
            g.pick(&[
                "\"a\"",
                "\"b\"",
                "\"uncategorised\"",
                "\"a\", \"b\"",
                "\"a\", \"b\", \"hr\", \"uncategorised\"",
                "\"a\", \"b\", \"hr\", \"uncategorised\"",
                "\"a\", \"b\", \"hr\", \"uncategorised\""
            ])
        ));
    }
    if g.chance(5) {
        m.push(format!("source = [{}]", g.pick(&["\"sa\"", "\"sb\"", "\"sa\", \"sb\", \"sc\", \"sd\""])));
    }
    if g.chance(8) {
        m.push("detected = [\"email\"]".into());
    }
    let mut rest = String::new();
    if g.chance(6) {
        rest += &format!("require = {{ retention = [\"{}\"] }}\n", g.pick(&["zdr-contracted", "days:30", "days:0"]));
    }
    let class_low = g.pick(&["public", "internal"]);
    rest += &match g.below(12) {
        0..=2 => ALLOW.to_string(),
        3 => "outcome = \"warn\"".to_string(),
        4 => DENY.to_string(),
        5 => format!("{DENY}\ntransformable = true"),
        6..=8 => {
            let cats =
                g.pick(&["", "", ", categories = [\"a\"]", ", categories = [\"a\", \"b\"]", ", categories = [\"b\", \"uncategorised\"]"]);
            let kind = g.pick(&["redact", "redact", "drop-field"]);
            let lowers = if g.chance(2) { format!("\ndeclassifies_to = \"{class_low}\"") } else { String::new() };
            format!("outcome = \"allow-with-transform\"\ntransform = {{ kind = \"{kind}\"{cats} }}{lowers}")
        }
        _ => reroute(g.pick(&["y", "y", "n", "n", "w", "x"])),
    };
    flow(id, &m.join(", "), &rest)
}

fn gen_limit(g: &mut Lcg, id: &str) -> String {
    let m = g.pick(&[
        "",
        "class = [\"internal\"]",
        "class = [\"confidential\"]",
        "categories = [\"uncategorised\"]",
        "categories = [\"a\"]",
        "destination = [\"x\"]",
    ]);
    let on = match g.below(4) {
        0 => "on_exceed = \"warn\"".to_string(),
        1 => format!("on_exceed = \"reroute\"\nreroute_to = \"{}\"", g.pick(&["y", "n"])),
        _ => "on_exceed = \"deny\"".to_string(),
    };
    format!("[[limit]]\nid = \"{id}\"\nmatch = {{ {m} }}\nwindow = \"1h\"\nmax_requests = 5\n{on}\n")
}

fn gen_modes(g: &mut Lcg, default: &str) -> String {
    let scopes: Vec<String> = (0..[0, 0, 1, 2][g.below(4)])
        .map(|_| {
            let what = g.pick(&[
                "destination = \"x\"",
                "destination = \"y\"",
                "class = \"confidential\"",
                "class = \"internal\"",
                "project = \"support\"",
            ]);
            format!("{{ {what}, mode = \"{}\" }}", g.pick(&["fail-closed", "transform", "warn"]))
        })
        .collect();
    let scopes = if scopes.is_empty() { String::new() } else { format!("scopes = [{}]\n", scopes.join(", ")) };
    format!("[mode]\ndefault = \"{default}\"\n{scopes}")
}

/// A generated org policy, with its classification for [`gen_project`].
fn gen_org(g: &mut Lcg) -> (String, Classification) {
    let c = gen_classification(g);
    let confidential = g.pick(&[
        "declassifiable_by = [\"redact\", \"drop-field\"]",
        "declassifiable_by = [\"redact\", \"drop-field\"]",
        "declassifiable_by = [\"redact\"]\nrequire = { retention = [\"zdr-contracted\"] }",
        "declassifiable_by = [\"redact\"]\nrequire = { retention = [\"days:0\"] }",
        "",
    ]);
    let n = 2 + g.below(5);
    let mut body = classification_text(&c);
    body.extend((0..n).map(|i| gen_flow(g, &format!("f{i}"))));
    // Targets that take what is sent to them, more often than chance would.
    if !g.chance(3) {
        let k = g.pick(&["", "class = [\"confidential\", \"restricted\"], ", "class = [\"internal\"], "]);
        body += &flow("ok", &format!("{k}destination = [\"y\", \"n\"], categories = [\"a\", \"b\", \"hr\", \"uncategorised\"]"), ALLOW);
    }
    for (i, loosens) in ["flow", "mode", "destination", "limit"].into_iter().enumerate() {
        if !g.chance(if i == 0 { 2 } else { 8 }) {
            continue;
        }
        let cats = g.pick(&[
            "",
            "categories = [\"a\", \"b\", \"hr\", \"uncategorised\"], ",
            "categories = [\"uncategorised\"], ",
            "categories = [\"a\", \"uncategorised\"], ",
        ]);
        let class = g.pick(&["", "", "class = [\"internal\"], ", "class = [\"confidential\"], "]);
        let grant = match loosens {
            "flow" => format!("outcome = \"{}\"", g.pick(&["allow", "warn"])),
            "mode" => format!("mode = \"{}\"", g.pick(&["observe", "warn"])),
            "destination" => "destination = [\"w\"]".to_string(),
            _ => "limit = \"l0\"".to_string(),
        };
        if loosens == "limit" {
            body += &gen_limit(g, "l0");
        }
        body += &waiver(&format!("w{i}"), loosens, &format!("{class}{cats}{grant}"));
    }
    if g.chance(4) {
        body += &gen_limit(g, "l1");
    }
    if g.chance(3) {
        body += &format!(
            "[kill_switch]\noperators = [\"spiffe://corp/sa/ops\"]\nfallback = {{ default = \"{}\" }}\n",
            g.pick(&["deny", "n", "y"])
        );
    }
    let default = g.pick(&["fail-closed", "fail-closed", "transform", "transform", "transform", "warn", "observe"]);
    body += &gen_modes(g, default);
    let text = org(CLASSES[c.default], confidential, &body);
    // Where the detector adds `b`, the org says at times that it finds all of it.
    let text = if c.email.1 && g.chance(2) { declared(text) } else { text };
    (text, c)
}

/// The org with the statement that lets a redaction of `b` lower a class.
fn declared(org: String) -> String {
    let names = "names = [\"a\", \"b\", \"hr\"]\n";
    org.replacen(names, &format!("{names}detected_by = {{ b = [\"email\"] }}\n"), 1)
}

/// A generated project body: what the closed list of S-11.4 lets it say,
/// and at times more.
fn gen_project(g: &mut Lcg, c: &Classification) -> String {
    let up = |g: &mut Lcg, k: usize| (k + 1 + g.below(2)).min(2);
    let mut t = String::new();
    if g.chance(6) {
        t += &format!("default_class = \"{}\"\n", CLASSES[up(g, c.default)]);
    }
    if g.chance(8) {
        t += &format!("hide_destinations = [\"{}\"]\n", g.pick(&["x", "y", "w"]));
    }
    if g.chance(8) {
        t += &format!("[labels]\nmap = {{ \"L\" = \"{}\" }}\n", CLASSES[up(g, c.label)]);
    }
    for (i, b) in c.bindings.iter().enumerate() {
        if g.chance(3) {
            let mut b = b.clone();
            if !g.chance(3) {
                b.0 = up(g, b.0);
            }
            if g.chance(3) {
                let more = g.pick(&["a", "b", "hr"]);
                if !b.1.contains(&more) {
                    b.1.push(more);
                }
            }
            t += &binding_text(i, &b);
        }
    }
    if g.chance(8) {
        t += &detector_text((up(g, c.email.0), true));
    }
    let n = g.below(3);
    t.extend((0..n).map(|i| gen_flow(g, &format!("p{i}"))));
    if g.chance(5) {
        let default = g.pick(&["warn", "transform", "fail-closed"]);
        t += &gen_modes(g, default);
    }
    t
}

/// An org and a project in the small universe where the review found its
/// counterexamples: two or three bindings, flows of one class each, mostly
/// at `x`, and a project that changes one thing.
fn gen_aimed(g: &mut Lcg) -> (String, String) {
    let cats: [&[&'static str]; 5] = [&["a"], &["b"], &["a", "b"], &["hr"], &[]];
    let mut c = gen_classification(g);
    c.default = 0;
    c.bindings = (0..3).map(|i| (usize::from(i > 0 && g.chance(2)), cats[g.below(5)].to_vec())).collect();
    c.email = (1, true);
    let small = |g: &mut Lcg, id: &str, class: &str| {
        let m = g.pick(&[
            "categories = [\"a\"]",
            "categories = [\"b\"]",
            "categories = [\"a\", \"b\", \"hr\"]",
            "categories = [\"a\", \"b\", \"hr\", \"uncategorised\"]",
            "categories = [\"hr\"]",
        ]);
        let cats = g.pick(&["", "", ", categories = [\"a\"]", ", categories = [\"b\"]"]);
        let rest = match g.below(10) {
            0..=3 => ALLOW.to_string(),
            4 => format!("{DENY}\ntransformable = true"),
            5 | 6 => {
                let kind = g.pick(&["redact", "drop-field", "drop-field"]);
                let lowers = g.pick(&["\ndeclassifies_to = \"public\"", "\ndeclassifies_to = \"public\"", ""]);
                format!("outcome = \"allow-with-transform\"\ntransform = {{ kind = \"{kind}\"{cats} }}{lowers}")
            }
            7 => DENY.to_string(),
            _ => reroute(g.pick(&["y", "n"])),
        };
        let source = if g.chance(6) { ", source = [\"sa\"]" } else { "" };
        flow(id, &format!("class = [\"{class}\"], destination = [\"x\"], {m}{source}"), &rest)
    };
    let mut body = classification_text(&c);
    for (i, class) in ["internal", "internal", "confidential", "confidential"].into_iter().enumerate() {
        if !g.chance(4) {
            body += &small(g, &format!("f{i}"), class);
        }
    }
    let takes = "categories = [\"a\", \"b\", \"hr\", \"uncategorised\"]";
    body += &flow("ok", &format!("destination = [\"n\", \"y\"], {takes}"), ALLOW);
    if g.chance(3) {
        body += &waiver("w0", "flow", &format!("{takes}, outcome = \"allow\""));
    }
    if g.chance(4) {
        body += "[[limit]]\nid = \"l1\"\nmatch = { categories = [\"uncategorised\"] }\nwindow = \"1h\"\nmax_requests = 5\non_exceed = \"deny\"\n";
    }
    let confidential = g.pick(&[
        "declassifiable_by = [\"redact\", \"drop-field\"]",
        "declassifiable_by = [\"redact\", \"drop-field\"]\nrequire = { retention = [\"days:0\"] }",
    ]);
    body += &match g.below(5) {
        0 | 1 => mode("fail-closed"),
        2 | 3 => mode("transform"),
        _ => "[mode]\ndefault = \"observe\"\nscopes = [{ destination = \"x\", mode = \"fail-closed\" }]\n".to_string(),
    };
    let project = match g.below(8) {
        0 => "hide_destinations = [\"x\"]\n".to_string(),
        1 => small(g, "p0", "confidential"),
        2 => {
            let m = format!(
                "class = [\"{}\"], destination = [\"x\"], categories = [\"{}\"]",
                g.pick(&["internal", "confidential"]),
                g.pick(&["a", "b"])
            );
            flow("p0", &m, &format!("{DENY}\ntransformable = true")) + &flow("p1", &m, REDACT)
        }
        n => {
            let i = g.below(3);
            let mut b = c.bindings[i].clone();
            if n > 3 {
                b.0 = (b.0 + 1).min(2);
            } else if !b.1.contains(&"a") {
                b.1.push("a");
            }
            binding_text(i, &b)
        }
    };
    (declared(org("internal", confidential, &body)), project)
}

/// The shapes of F4, F6 and F8, which the generators above seldom reach: the
/// project raises one binding, and its data then meets the flows of the
/// higher class. In F4 the other part is what the org denies, in F6 those
/// flows redact less, and in F8 they reroute to one target where the org's
/// name two.
fn gen_shape(g: &mut Lcg) -> (String, String) {
    let two = "categories = [\"a\", \"b\"]";
    let one = "categories = [\"a\"]";
    let sources = |class: &str| [source("sw", "\"ta\"", class, ""), source("sa", "\"ta\"", "internal", "\"a\"")];
    let ok = flow("ok", &format!("destination = [\"y\", \"n\"], {two}"), ALLOW);
    let (raised, body) = match g.below(3) {
        0 => {
            let sa = |class: &str| source("sa", "\"ta\"", class, "\"a\"");
            let body = sa("internal")
                + &source("sb", "\"tb\"", "confidential", "\"b\"")
                + &flow("g1", &format!("class = [\"internal\"], {one}"), g.pick(&[ALLOW, REDACT]))
                + &flow("g2", "class = [\"internal\"], categories = [\"b\"], source = [\"sa\"]", ALLOW)
                + &flow("h", &format!("class = [\"confidential\"], {two}"), g.pick(&[ALLOW, REDACT]));
            (sa("confidential"), body)
        }
        1 => {
            let sa = |class: &str| source("sa", "\"ta\"", class, "\"a\", \"b\"");
            let only =
                |cats: &str| format!("outcome = \"allow-with-transform\"\ntransform = {{ kind = \"redact\", categories = [{cats}] }}");
            let class = |c: &str| format!("class = [\"{c}\"], {two}, destination = [\"x\"]");
            let body = sa("internal")
                + &flow("i", &class("internal"), &only("\"a\", \"b\""))
                + &flow("c-a", &class("confidential"), &only(g.pick(&["\"a\"", "\"b\""])))
                + &flow("c-any", &class("confidential"), ALLOW);
            (sa("confidential"), body)
        }
        _ => {
            let [sw, sa] = sources("internal");
            let class = |c: &str, cats: &str| format!("class = [\"{c}\"], {cats}, destination = [\"x\"]");
            let body = sw
                + &sa
                + &source("sb", "\"ta\"", "internal", "\"b\"")
                + &flow("i-a", &class("internal", one), &reroute("y"))
                + &flow("i-b", &class("internal", "categories = [\"b\"]"), &reroute("n"))
                + &flow("c", &class("confidential", two), &reroute(g.pick(&["y", "n"])))
                + &ok;
            (sources("confidential")[0].clone(), body)
        }
    };
    (org("internal", "", &(body + &mode(g.pick(&["fail-closed", "transform"])))), raised)
}

fn gen_request(g: &mut Lcg) -> Facts {
    let mut parts = Vec::new();
    for _ in 0..1 + g.below(3) {
        let mut p = part(TOOLS[g.below(TOOLS.len())]);
        if g.chance(4) {
            p = email(p);
        }
        if g.chance(60) {
            p.detections.push(Detection { detector: "jwt".into(), count: 1 });
        }
        if g.chance(10) {
            p.label = Some("L".into());
        }
        if g.chance(10) {
            p.asserted_label = Some("L".into());
        }
        parts.push(p);
    }
    let mut f = facts(if g.chance(2) { "x" } else { DESTS[g.below(4)] }, parts);
    // Before the destinations are declared (V9-2).
    if g.chance(12) {
        f.as_of = Date::from_calendar_date(2026, time::Month::November, 20).unwrap();
    }
    if g.chance(3) {
        f.principal = Some("spiffe://corp/sa/c".into());
    }
    if g.chance(8) {
        f.session_taint = Some(Taint { class: Class::Confidential, categories: if g.chance(2) { vec!["b".into()] } else { Vec::new() } });
    }
    if g.chance(4) {
        f.counters.requests = if g.chance(4) { None } else { Some(50) };
    }
    if g.chance(20) {
        f.kill_switch.push("x".into());
    }
    if g.chance(20) {
        f.unreachable.push("y".into());
    }
    f.transform_fails = g.chance(30);
    f
}

fn pairs(default: usize) -> usize {
    std::env::var("AEGISQ_FLOOR_PAIRS").ok().map_or(default, |n| n.parse().expect("AEGISQ_FLOOR_PAIRS is a number"))
}

const REQUESTS: usize = 40;

/// Which finding of the review a loosening that only the org layer prevents
/// is an instance of. `d` is the org's decision, `bare` that of the merged
/// rules alone, and `alone` whether one of the parts by itself shows it.
fn finding(org: &DataPolicy, merged: &DataPolicy, f: &Facts, d: &Decision, bare: &Decision, why: &str, alone: bool) -> &'static str {
    let waived = |x: &Decision| x.waivers.iter().any(|w| w.starts_with("w0"));
    if org.destination(&f.destination).is_some() && merged.destination(&f.destination).is_none() {
        "F5 hidden destination"
    } else if waived(bare) && !waived(d) {
        "F3 waiver reach"
    } else if d.rule().starts_with('l') {
        "F7 left a limit"
    } else if f.parts.len() > 1 && !alone {
        "F4 several parts"
    } else if d.rule() == engine::REROUTE_FAILED {
        "F8 conflicting reroutes"
    } else if d.outcome == Outcome::Deny && bare.outcome != Outcome::Deny && bare.mode == format::Mode::Transform {
        "F2 deny replaced"
    } else if why == "obligation" || why.starts_with("target") {
        "F6 effect narrowed or moved"
    } else {
        "other"
    }
}

/// The resolver accepts a project: then the effective policy never loosens
/// the org's decision, and the engine decides as the model of the
/// specification does. Counted beside it: what the merged rules alone would
/// have loosened, by the finding it is an instance of. So the generator does
/// reach the shapes the review found, and the org layer is what stops them.
#[test]
fn generated_projects_that_resolve_never_loosen_their_org() {
    let mut g = Lcg(0x5eed_f100);
    let mut n: BTreeMap<String, u64> = BTreeMap::new();
    let mut add = |k: &str| *n.entry(k.to_string()).or_default() += 1;
    let total = pairs(1_000);
    for i in 0..total {
        // Three in four from the small universe, where a project that
        // resolves and matters is common.
        let (o, p) = if i % 16 == 1 {
            gen_shape(&mut g)
        } else if i % 4 != 0 {
            gen_aimed(&mut g)
        } else {
            let (o, c) = gen_org(&mut g);
            let p = gen_project(&mut g, &c);
            (o, p)
        };
        let Ok(po) = parse(&o) else {
            add("orgs the parser refuses");
            continue;
        };
        let Ok(r) = resolve::resolve(o.as_bytes(), child(&o, &p).as_bytes()) else {
            add("projects refused");
            continue;
        };
        add("projects resolved");
        let bare = unfloored(&r.text);
        for _ in 0..REQUESTS {
            let f = gen_request(&mut g);
            let d = engine::evaluate(&po, &f);
            let e = engine::evaluate(&r.policy, &f);
            let ctx = || format!("pair {i}\n{o}\n--- project\n{p}\n--- facts {f:?}\n--- org {d:#?}\n--- effective {e:#?}");
            if let Some(why) = broken(&d, &e, &|t| engine::evaluate(&po, &at(&f, t))) {
                panic!("{why}: {}", ctx());
            }
            assert_eq!(in_model_terms(&e), model_of(&r.policy, &f), "the model differs: {}", ctx());
            assert_eq!(in_model_terms(&d), model_of(&po, &f), "the model differs for the org: {}", ctx());
            add("requests");
            add(&format!("effective {}", e.outcome.label()));
            let alone = |f: &Facts| {
                let (d, b) = (engine::evaluate(&po, f), engine::evaluate(&bare, f));
                broken(&d, &b, &|t| engine::evaluate(&po, &at(f, t))).map(|why| (why, d, b))
            };
            if let Some((why, d, b)) = alone(&f) {
                let single = f.parts.iter().any(|x| alone(&Facts { parts: vec![x.clone()], ..f.clone() }).is_some());
                add(&format!("without the org layer: {}", finding(&po, &r.policy, &f, &d, &b, why, single)));
            }
        }
    }
    println!("{n:#?}");
    // A shorter run (mutation testing) need not reach every shape.
    if total < 1_000 {
        return;
    }
    assert!(n["projects resolved"] * 5 >= total as u64, "{n:#?}");
    for id in ["F2", "F3", "F4", "F5", "F6", "F7", "F8"] {
        assert!(n.keys().any(|k| k.contains(&format!(": {id} "))), "the generator finds no case of {id}: {n:#?}");
    }
}

/// Whatever a project could say: two unrelated policies, the second with
/// the first as its org. No resolver stands between them, so only the
/// engine's own floor is tested, on far looser pairs than a project can
/// make.
#[test]
fn an_org_layer_holds_under_any_policy() {
    let mut g = Lcg(0x5eed_f200);
    let (mut asked, mut needed) = (0u64, 0u64);
    for i in 0..pairs(400) {
        let (o, _) = gen_org(&mut g);
        let (e, _) = gen_org(&mut g);
        let (Ok(po), Ok(mut pe)) = (parse(&o), parse(&e)) else { continue };
        let plain = parse(&e).unwrap();
        pe.org = Some(parse(&o).unwrap());
        for _ in 0..REQUESTS {
            let f = gen_request(&mut g);
            let d = engine::evaluate(&po, &f);
            let x = engine::evaluate(&pe, &f);
            let direct = |t: &str| engine::evaluate(&po, &at(&f, t));
            let ctx = || format!("pair {i}\n{o}\n--- second\n{e}\n--- facts {f:?}\n--- org {d:#?}\n--- both {x:#?}");
            if let Some(why) = broken(&d, &x, &direct) {
                panic!("{why}: {}", ctx());
            }
            assert_eq!(in_model_terms(&x), model_of(&pe, &f), "the model differs: {}", ctx());
            asked += 1;
            needed += u64::from(broken(&d, &engine::evaluate(&plain, &f), &direct).is_some());
        }
    }
    println!("requests {asked}, looser under the second policy alone {needed}");
    assert!(needed * 10 > asked, "{needed} of {asked}");
}

/// F1 and F16 on one policy, without the model: a reroute is accepted only
/// where a direct request to the target is, with everything that asks for;
/// and a session taint, an asserted label or one more detection never
/// loosens.
#[test]
fn reroutes_and_raises_never_loosen_on_generated_policies() {
    let mut g = Lcg(0x5eed_f300);
    let (mut rerouted, mut raised, mut lifted) = (0u64, 0u64, 0u64);
    let total = pairs(400);
    for i in 0..total {
        let (o, _) = gen_org(&mut g);
        let Ok(p) = parse(&o) else { continue };
        for _ in 0..REQUESTS {
            let f = gen_request(&mut g);
            let d = engine::evaluate(&p, &f);
            if let Some(t) = &d.reroute_to {
                let there = engine::evaluate(&p, &at(&f, t));
                let ctx = || format!("policy {i}\n{o}\n--- facts {f:?}\n--- decision {d:#?}\n--- direct {there:#?}");
                assert!(!matches!(there.would_be, Outcome::Deny | Outcome::Reroute), "{}", ctx());
                assert!(held(&d.obligations, &there.obligations), "{}", ctx());
                rerouted += 1;
            }
            let mut more = Vec::new();
            for categories in [Vec::new(), vec!["b".to_string()], vec!["a".to_string(), "hr".to_string()]] {
                more.push(Facts { session_taint: Some(Taint { class: Class::Confidential, categories }), ..f.clone() });
            }
            more.retain(|_| f.session_taint.is_none());
            let mut asserted = Facts { principal: Some("spiffe://corp/sa/c".into()), ..f.clone() };
            asserted.parts[0].asserted_label = Some("L".into());
            let mut detected = f.clone();
            detected.parts[0] = email(detected.parts[0].clone());
            more.extend([asserted, detected]);
            for m in more {
                let e = engine::evaluate(&p, &m);
                let less = e.outcome.restrictiveness() < d.outcome.restrictiveness()
                    || e.would_be.restrictiveness() < d.would_be.restrictiveness();
                assert!(!less, "policy {i}\n{o}\n--- facts {f:?}\n--- raised {m:?}\n--- before {d:#?}\n--- after {e:#?}");
                raised += 1;
                lifted += u64::from(e.class > d.class && d.would_be == Outcome::Deny);
            }
        }
    }
    println!("reroutes {rerouted}, raises {raised}, of a denied request to a higher class {lifted}");
    assert!(total < 400 || (rerouted > 50 && lifted > 200), "{rerouted} {lifted}");
}
