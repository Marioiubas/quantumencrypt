//! What `policy test` says about its cases and against a baseline, and what
//! it refuses to compute (U10b-1, U10b-5 to U10b-7, U10b-10).
//!
//! Synthetic policies and facts only; every host is under .invalid.

use aegisq_policy::data::engine::{self, Detection, Engine, Facts, Part, SourceFacts, Taint};
use aegisq_policy::data::fixture;
use aegisq_policy::data::format::{self, Class, DataPolicy, Document};
use aegisq_policy::data::replay::{self, ChangeKind, FailOnChange, PolicyInfo, ReplayError, Run, TestReport};
use time::macros::date;

/// An org policy with one source `crm` (confidential, `pii`), one
/// destination `m`, and `rest`.
fn policy(mode: &str, rest: &str) -> Box<DataPolicy> {
    policy_with("confidential", mode, rest)
}

/// The same with another class for `crm`.
fn policy_with(crm: &str, mode: &str, rest: &str) -> Box<DataPolicy> {
    let t = policy_text("\"pii\"", crm, mode, rest);
    match format::parse(t.as_bytes()) {
        Ok(Document::Policy(p)) => p,
        other => panic!("{:?}", other.err()),
    }
}

fn policy_text(categories: &str, crm: &str, mode: &str, rest: &str) -> String {
    format!(
        "schema_version = 2\nkind = \"aegisq-policy\"\nlevel = \"org\"\nname = \"Replay\"\ndefault_class = \"internal\"\n\
         [class.confidential]\ndescription = \"c\"\ndeclassifiable_by = [\"drop-field\"]\n\
         [class.internal]\ndescription = \"i\"\ndeclassifiable_by = [\"drop-field\"]\n\
         [categories]\nnames = [{categories}]\n\
         [[source]]\nid = \"crm\"\nmatch = {{ tool = [\"crm\"] }}\nclass = \"{crm}\"\ncategories = [\"pii\"]\n\
         [[destination]]\nid = \"m\"\nkind = \"internal-model\"\nprovider = \"self-hosted\"\napi = \"openai-chat\"\nendpoints = [\"m.invalid:443\"]\n\
         region = \"eu\"\nretention = \"unknown\"\ntraining_use = \"excluded-by-contract\"\njurisdictions = [\"eu\"]\n\
         tls = {{ server_names = [\"m.invalid\"] }}\ndeclared_by = \"T\"\ndeclared_on = 2026-01-01\nreview_by = 2028-01-01\n\
         [mode]\ndefault = \"{mode}\"\n{rest}"
    )
}

fn flow(id: &str, matcher: &str, rest: &str) -> String {
    format!("[[flow]]\nid = \"{id}\"\nmatch = {{ {matcher} }}\n{rest}\n")
}

const CRM: &str = "parts = [{ source = { tool = \"crm\" } }]";

fn cases(list: &[(&str, &str, &str)]) -> Vec<(String, fixture::FixtureFile)> {
    let mut t = "schema_version = 1\n".to_string();
    for (id, parts, expect) in list {
        t += &format!("[[case]]\nid = \"{id}\"\noperation = \"llm.chat\"\ndestination = \"m\"\n{parts}\nexpect = {{ {expect} }}\n");
    }
    vec![("f.toml".to_string(), fixture::parse(t.as_bytes()).unwrap())]
}

fn run(
    p: &DataPolicy,
    fixtures: &[(String, fixture::FixtureFile)],
    baseline: Option<&str>,
    fail_on_change: Option<FailOnChange>,
) -> Result<TestReport, ReplayError> {
    replay::run(Run {
        policy: p,
        policy_info: PolicyInfo { file: None, sha256: p.sha256.clone(), level: "org", name: None, parent: None },
        fixtures,
        as_of: date!(2027 - 02 - 01),
        baseline: baseline.map(|b| (b.as_bytes(), None)),
        require_coverage: false,
        fail_on_change,
    })
}

/// U10b-5: a source that goes from confidential to internal changed no case,
/// because the transform leaves both at `public`, and passed both gates.
#[test]
fn u10b_5_a_lower_request_class_is_a_loosening() {
    let out = flow(
        "drop",
        "categories = [\"pii\"]",
        "transform = { kind = \"drop-field\" }\ndeclassifies_to = \"public\"\noutcome = \"allow-with-transform\"",
    );
    let (high, low) = (policy("fail-closed", &out), policy_with("internal", "fail-closed", &out));
    let fx = cases(&[("a", CRM, "outcome = \"allow-with-transform\", transform = \"drop-field\"")]);
    let base = run(&high, &fx, None, None).unwrap().to_json();
    for gate in [FailOnChange::Loosening, FailOnChange::Any] {
        let r = run(&low, &fx, Some(&base), Some(gate)).unwrap();
        assert!(r.change_gate_failed() && !r.passed, "{}", r.to_json());
        let b = r.baseline.unwrap();
        assert_eq!((b.changes[0].change, b.loosening, b.compared), (ChangeKind::Loosening, 1, 1));
    }
    // The other way round it is a change for a person to look at; against
    // itself there is none.
    let back = run(&low, &fx, None, None).unwrap().to_json();
    let r = run(&high, &fx, Some(&back), None).unwrap();
    assert_eq!(r.baseline.unwrap().changes[0].change, ChangeKind::Changed);
    assert!(run(&high, &fx, Some(&base), Some(FailOnChange::Any)).unwrap().passed);
}

/// A `policy test` report as JSON, changed by `edit`.
fn edited(base: &str, edit: impl Fn(&mut serde_json::Value)) -> String {
    let mut v: serde_json::Value = serde_json::from_str(base).unwrap();
    edit(&mut v);
    v.to_string()
}

fn refused(r: Result<TestReport, ReplayError>) -> String {
    match r {
        Err(ReplayError::Baseline(m)) => m,
        other => panic!("{:?}", other.map(|r| r.to_json())),
    }
}

/// U10b-7: neither of these compares anything, and both read as a clean
/// comparison.
#[test]
fn u10b_7_a_baseline_that_compares_nothing_is_refused() {
    let p = policy("fail-closed", &flow("a", "categories = [\"pii\"]", "outcome = \"allow\""));
    let fx = cases(&[("a", CRM, "outcome = \"allow\"")]);
    let base = run(&p, &fx, None, None).unwrap().to_json();
    let with = |b: String| refused(run(&p, &fx, Some(&b), Some(FailOnChange::Any)));
    assert!(with(edited(&base, |v| v["cases"] = serde_json::json!([]))).contains("no cases"));
    assert!(with(edited(&base, |v| v["schema_version"] = 2.into())).contains("schema_version is 2"));
    assert!(with(edited(&base, |v| drop(v.as_object_mut().unwrap().remove("schema_version")))).contains("not a `policy test` JSON report"));
    // Other cases only: the run says that it compared none.
    let other = edited(&base, |v| v["cases"][0]["id"] = "b".into());
    let r = run(&p, &fx, Some(&other), Some(FailOnChange::Loosening)).unwrap();
    assert!(r.change_gate_failed() && r.baseline.unwrap().compared == 0);
}

/// U10b-10 (r2-8): the ids of a baseline are copied into the report.
#[test]
fn u10b_10_a_baseline_id_of_the_shape_of_a_credential_is_not_repeated() {
    let p = policy("fail-closed", &flow("a", "categories = [\"pii\"]", "outcome = \"allow\""));
    let fx = cases(&[("a", CRM, "outcome = \"allow\"")]);
    let base = run(&p, &fx, None, None).unwrap().to_json();
    let fake = format!("ghp_{}", "0".repeat(36));
    let obligation = serde_json::json!([{ "part": 0, "kind": "redact", "categories": null, "flows": [fake] }]);
    for (field, value) in [
        ("rules", serde_json::json!([fake])),
        ("waivers", serde_json::json!([fake])),
        ("categories", serde_json::json!([fake])),
        ("reroute_to", serde_json::json!(fake)),
        ("obligations", obligation),
    ] {
        let b = edited(&base, |v| v["cases"][0]["decision"][field] = value.clone());
        let m = refused(run(&p, &fx, Some(&b), None));
        assert!(m.contains("malformed") && !m.contains("ghp_"), "{field}: {m}");
    }
}

/// U10b-10 (r2-9): a flow that a stricter one overrides in every case is
/// exercised, and no case shows what it says.
#[test]
fn u10b_10_a_flow_that_decides_no_case_is_listed() {
    let flows = flow("deny", "class = [\"confidential\"]", "outcome = \"deny\"")
        + &flow("allow", "categories = [\"pii\", \"uncategorised\"]", "outcome = \"allow\"");
    let p = policy("fail-closed", &flows);
    let overridden = |fx: &[(String, fixture::FixtureFile)]| -> Vec<String> {
        let r = run(&p, fx, None, None).unwrap();
        assert!(r.coverage.items.iter().filter(|i| i.kind == "flow").all(|i| i.exercised));
        r.coverage.items.into_iter().filter(|i| i.always_overridden).map(|i| i.id).collect()
    };
    let one = ("a", CRM, "outcome = \"deny\"");
    assert_eq!(overridden(&cases(&[one])), ["allow"]);
    assert!(overridden(&cases(&[one, ("b", "parts = [{}]", "outcome = \"allow\"")])).is_empty());
}

/// V9-4: two flows that ask for the same are not overridden by each other,
/// whichever is named first, and a limit with the id of a flow is no flow.
#[test]
fn v9_4_an_equal_flow_is_not_overridden_and_a_limit_is_not_a_flow() {
    let overridden = |p: &DataPolicy, expect: &str| -> Vec<String> {
        let r = run(p, &cases(&[("a", CRM, expect)]), None, None).unwrap();
        assert!(r.passed, "{:?}", r.cases[0].mismatches);
        r.coverage.items.into_iter().filter(|i| i.always_overridden).map(|i| i.id).collect()
    };
    let allow = |id: &str| flow(id, "categories = [\"pii\"]", "outcome = \"allow\"");
    let deny = |id: &str| flow(id, "class = [\"confidential\"]", "outcome = \"deny\"");
    assert!(overridden(&policy("fail-closed", &(allow("a") + &allow("b"))), "outcome = \"allow\"").is_empty());
    let two = deny("d") + &deny("e") + &allow("a");
    assert_eq!(overridden(&policy("fail-closed", &two), "outcome = \"deny\""), ["a"]);
    // No counters are given, so the limit is exceeded; it has the flow's id.
    let limit = "[[limit]]\nid = \"a\"\nmatch = { destination = [\"m\"] }\nmax_requests = 1\nwindow = \"1h\"\non_exceed = \"deny\"\n";
    assert_eq!(overridden(&policy("fail-closed", &(allow("a") + limit)), "outcome = \"deny\""), ["a"]);
    // A limit that only warns is still more than `allow`.
    let warned = limit.replace("\"a\"", "\"l\"").replace("on_exceed = \"deny\"", "on_exceed = \"warn\"");
    assert_eq!(overridden(&policy("fail-closed", &(allow("a") + &warned)), "outcome = \"warn\""), ["a"]);
}

/// V9-6: what stands in for a deny in `transform` mode names the limit that
/// was exceeded, as the deny did.
#[test]
fn v9_6_an_alternative_names_the_limit_that_only_warns() {
    let flows = flow("d", "class = [\"confidential\"]", "outcome = \"deny\"\ntransformable = true")
        + &flow("t", "categories = [\"pii\"]", REDACT)
        + "[[limit]]\nid = \"l\"\nmatch = { destination = [\"m\"] }\nmax_requests = 1\nwindow = \"1h\"\non_exceed = \"warn\"\n";
    for (mode, outcome) in
        [("fail-closed", "outcome = \"deny\""), ("transform", "outcome = \"allow-with-transform\", transform = \"redact\"")]
    {
        let r = run(&policy(mode, &flows), &cases(&[("a", CRM, outcome)]), None, None).unwrap();
        assert!(r.passed && r.cases[0].decision.rules.contains(&"l".to_string()), "{mode}: {:?}", r.cases[0]);
    }
}

/// U10b-10 (r2-10): in `observe` every request is allowed.
#[test]
fn u10b_10_a_case_that_passes_whatever_the_rules_say_has_a_note() {
    let p = policy("observe", &flow("d", "", "outcome = \"deny\""));
    let note = |expect: &str| {
        let r = run(&p, &cases(&[("a", CRM, expect)]), None, None).unwrap();
        assert!(r.passed);
        r.cases[0].note.clone()
    };
    assert!(note("outcome = \"allow\"").is_some_and(|n| n.contains("the rules say deny (d)")));
    assert_eq!(note("outcome = \"allow\", would_be = \"deny\""), None);
    assert_eq!(note("outcome = \"allow\", rule = \"d\""), None);
    // Where the rules do allow it, there is nothing to add.
    let p = policy("observe", &flow("a", "", "outcome = \"allow\""));
    let r = run(&p, &cases(&[("a", CRM, "outcome = \"allow\"")]), None, None).unwrap();
    assert_eq!((r.cases[0].note.clone(), r.cases[0].decision.would_be), (None, format::Outcome::Allow));
}

/// U10b-10 (adv-8): a baseline of other fixtures compares cases by id only,
/// and a waiver file that the policy pins is not read.
#[test]
fn u10b_10_the_notes_say_what_was_not_compared_or_read() {
    let allow = flow("a", "categories = [\"pii\", \"uncategorised\"]", "outcome = \"allow\"");
    let p = policy("fail-closed", &allow);
    let fx = cases(&[("a", CRM, "outcome = \"allow\"")]);
    let base = run(&p, &fx, None, None).unwrap().to_json();
    let says = |r: &TestReport, what: &str| r.notes.iter().any(|n| n.contains(what));
    let same = run(&p, &fx, Some(&base), None).unwrap();
    assert!(!says(&same, "fixture files of other content") && !says(&same, "waiver file"));
    let other = run(&p, &cases(&[("a", "parts = [{}]", "outcome = \"allow\"")]), Some(&base), None).unwrap();
    assert!(says(&other, "fixture files of other content"));
    let pinned = policy("fail-closed", &format!("[waivers]\nfile_sha256 = \"{}\"\n{allow}", "0".repeat(64)));
    assert!(says(&run(&pinned, &fx, None, None).unwrap(), "waiver file"));
}

// ---------------------------------------------------------------------------
// The review of the ninth candidate (2026-12-25)

/// Two more destinations, internal and external.
fn more_destinations() -> String {
    let d = |id: &str, kind: &str| {
        let deployments = if kind == "llm" { "deployments = [\"m-1\"]\n" } else { "" };
        format!(
            "[[destination]]\nid = \"{id}\"\nkind = \"{kind}\"\nprovider = \"p\"\n{deployments}api = \"openai-chat\"\nendpoints = [\"{id}.invalid:443\"]\n\
             region = \"eu\"\nretention = \"days:30\"\ntraining_use = \"excluded-by-contract\"\njurisdictions = [\"eu\", \"us\"]\n\
             tls = {{ server_names = [\"{id}.invalid\"] }}\ndeclared_by = \"T\"\ndeclared_on = 2026-01-01\nreview_by = 2028-01-01\n"
        )
    };
    d("n", "internal-model") + &d("x", "llm")
}

/// The one change that `after` makes to a case that `before` decided, and
/// whether the gate for loosenings fails.
fn change(before: (&str, &str), after: (&str, &str)) -> (Option<ChangeKind>, bool) {
    let of = |(mode, flows): (&str, &str)| policy(mode, &(more_destinations() + flows));
    let (b, a) = (of(before), of(after));
    let fx = |p: &DataPolicy| {
        // A fixture that expects what comes, as one changed with the policy.
        ["\"allow\"", "\"warn\"", "\"deny\"", "\"reroute\", reroute_to = \"n\"", "\"reroute\", reroute_to = \"x\""]
            .into_iter()
            .map(|o| cases(&[("c", CRM, &format!("outcome = {o}"))]))
            .find(|fx| run(p, fx, None, None).unwrap().passed)
            .unwrap()
    };
    let base = run(&b, &fx(&b), None, None).unwrap().to_json();
    let r = run(&a, &fx(&a), Some(&base), Some(FailOnChange::Loosening)).unwrap();
    let failed = r.change_gate_failed();
    let changes = r.baseline.unwrap().changes;
    assert!(changes.len() < 2);
    (changes.first().map(|c| c.change), failed)
}

/// U10B-1: data that stayed where it was sent and now goes elsewhere is not
/// called a tightening, in any mode; only a deny is one without a question.
#[test]
fn u10b_1_a_reroute_to_a_new_destination_is_no_tightening() {
    use ChangeKind::{Changed, Tightening};
    let ok = flow("ok", "destination = [\"m\", \"n\", \"x\"], categories = [\"pii\"]", "outcome = \"allow\"");
    let rr = |to: &str| flow("rr", "destination = [\"m\"]", &format!("outcome = \"reroute\"\nreroute_to = \"{to}\""));
    let deny = flow("d", "destination = [\"m\"]", "outcome = \"deny\"");
    let soft = flow("d", "destination = [\"m\"]", "outcome = \"deny\"\ntransformable = true");
    let to = |t: &str| rr(t) + &ok;
    for mode in ["observe", "warn", "transform", "fail-closed"] {
        for t in ["x", "n"] {
            assert_eq!(change((mode, &ok), (mode, &to(t))), (Some(Changed), true), "{mode} to {t}");
        }
        assert_eq!(change((mode, &ok), (mode, &(deny.clone() + &ok))), (Some(Tightening), false), "{mode}");
        assert_eq!(change((mode, &to("x")), (mode, &(deny.clone() + &ok))), (Some(Tightening), false), "{mode}");
    }
    // The reroute comes with the mode, or in place of a deny that was not
    // enforced before.
    assert_eq!(change(("observe", &ok), ("fail-closed", &to("x"))), (Some(Changed), true));
    assert_eq!(change(("observe", &(soft.clone() + &ok)), ("transform", &(soft + &to("x")))), (Some(Changed), true));
    // The baseline says where its rules send the data, and the mode that
    // enforces them comes later: that is what a baseline in `observe` is for.
    assert_eq!(change(("observe", &to("x")), ("fail-closed", &to("x"))), (Some(Tightening), false));
    assert_eq!(change(("observe", &to("n")), ("fail-closed", &to("x"))), (Some(Changed), true));
}

/// U10B-4: a category that the data has no more is not hidden by an outcome
/// that is stricter in this one case.
#[test]
fn u10b_4_a_lost_category_is_no_tightening() {
    let text = |categories: &str, outcome: &str| {
        let flows = flow("f", "categories = [\"pii\", \"hr\"]", &format!("outcome = \"{outcome}\""));
        let t = policy_text("\"pii\", \"hr\"", "confidential", "fail-closed", &flows);
        let t = t.replace("categories = [\"pii\"]\n[[destination]]", &format!("categories = [{categories}]\n[[destination]]"));
        match format::parse(t.as_bytes()) {
            Ok(Document::Policy(p)) => p,
            other => panic!("{:?}", other.err()),
        }
    };
    let kind = |before: (&str, &str), after: (&str, &str)| {
        let fx = |o: &str| cases(&[("c", CRM, &format!("outcome = \"{o}\""))]);
        let base = run(&text(before.0, before.1), &fx(before.1), None, None).unwrap().to_json();
        let r = run(&text(after.0, after.1), &fx(after.1), Some(&base), Some(FailOnChange::Loosening)).unwrap();
        r.baseline.unwrap().changes[0].change
    };
    let (both, one, none) = ("\"pii\", \"hr\"", "\"pii\"", "\"hr\"");
    for stricter in ["warn", "deny"] {
        assert_eq!(kind((both, "allow"), (one, stricter)), ChangeKind::Changed, "{stricter}");
        assert_eq!(kind((one, "allow"), (none, stricter)), ChangeKind::Changed, "{stricter}: another one");
        assert_eq!(kind((one, "allow"), (both, stricter)), ChangeKind::Tightening, "{stricter}: one more");
    }
}

/// U10A-1, U10B-3 and the rest of V9-4 (U10A-5): the list of flows that are
/// overridden in every case.
#[test]
fn v9_4_what_decides_is_what_was_applied() {
    let overridden = |mode: &str, rest: &str, parts: &str, outcome: &str| -> Vec<String> {
        let p = policy(mode, &(more_destinations() + rest));
        let r = run(&p, &cases(&[("a", parts, &format!("outcome = \"{outcome}\""))]), None, None).unwrap();
        assert!(r.passed, "{:?}", r.cases[0].mismatches);
        r.coverage.items.into_iter().filter(|i| i.always_overridden).map(|i| i.id).collect()
    };
    let al = flow("al", "categories = [\"pii\"], destination = [\"m\"]", "outcome = \"allow\"");
    let waiver = |outcome: &str| {
        format!(
            "[[waiver]]\nid = \"w\"\nloosens = \"flow\"\ngrant = {{ class = [\"confidential\"], destination = [\"m\"], categories = [\"pii\", \
             \"uncategorised\"], outcome = \"{outcome}\" }}\napproved_by = \"T\"\nreason = \"r\"\ngranted_on = 2027-01-15\nuntil = 2027-03-01\n"
        )
    };
    let two = "parts = [{ source = { tool = \"crm\" } }, {}]";
    assert_eq!(overridden("fail-closed", &al, two, "deny"), ["al"]);
    for outcome in ["warn", "allow"] {
        assert_eq!(overridden("fail-closed", &(al.clone() + &waiver(outcome)), two, "deny"), ["al"], "the waiver is not applied");
    }
    // One that is applied stands in for the flow that denies.
    let dn = flow("dn", "categories = [\"pii\"], destination = [\"m\"]", "outcome = \"deny\"");
    assert!(overridden("fail-closed", &(dn.clone() + &waiver("warn")), CRM, "warn").is_empty());
    // A reroute in place of a deny: the target's own flow lets it stand.
    let soft = dn.replace("\"deny\"", "\"deny\"\ntransformable = true");
    let rr = flow("rr", "destination = [\"m\"]", "outcome = \"reroute\"\nreroute_to = \"n\"");
    let ok = flow("ok", "destination = [\"n\"], categories = [\"pii\"]", "outcome = \"allow\"");
    assert!(overridden("transform", &(soft.clone() + &rr + &ok), CRM, "reroute\", reroute_to = \"n").is_empty());
    assert_eq!(overridden("fail-closed", &(soft + &rr + &ok), CRM, "deny"), ["rr"]);
    // In `observe` everything is allowed, which is no flow's doing.
    assert_eq!(overridden("observe", &(dn + &al), CRM, "allow"), ["al"]);
}

/// U10A-4: decisions of another date are compared, and the report says so.
#[test]
fn u10a_4_a_baseline_of_another_date_has_a_note() {
    let p = policy("fail-closed", &flow("a", "categories = [\"pii\"]", "outcome = \"allow\""));
    let fx = cases(&[("a", CRM, "outcome = \"allow\"")]);
    let base = run(&p, &fx, None, None).unwrap().to_json();
    let says = |b: &str| run(&p, &fx, Some(b), None).unwrap().notes.iter().any(|n| n.contains("made for another date"));
    assert!(!says(&base));
    assert!(says(&edited(&base, |v| v["cases"][0]["as_of"] = "2026-12-01".into())));
    assert!(says(&edited(&base, |v| drop(v["cases"][0].as_object_mut().unwrap().remove("as_of")))));
}

/// U10A-2, U10A-3: what a `require` lets pass is said by lint.
#[test]
fn lint_says_what_a_requirement_lets_pass() {
    let codes = |require: &str| -> Vec<String> {
        let f = flow("f", "categories = [\"pii\", \"uncategorised\"]", &format!("require = {{ {require} }}\noutcome = \"allow\""));
        let doc = Document::Policy(policy("fail-closed", &(more_destinations() + &f)));
        let r = aegisq_policy::data::lint::lint(&doc, None, date!(2027 - 02 - 01)).unwrap();
        let of = r.findings.iter().filter(|x| x.location == "flow 'f'");
        of.map(|x| format!("{}: {}", x.code, x.message)).collect()
    };
    let more = codes("jurisdictions = [\"eu\"]");
    assert!(more.len() == 1 && more[0].starts_with("more-jurisdictions: ") && more[0].contains(" n, x meet it"), "{more:?}");
    assert!(codes("jurisdictions = [\"eu\", \"us\"]").is_empty() && codes("jurisdictions = [\"us\", \"ch\"]").is_empty());
    assert!(codes("retention = [\"unknown\", \"days:1\"]")[0].starts_with("require-met-by-unknown: require.retention"));
    assert!(codes("training_use = [\"unknown\"]")[0].starts_with("require-met-by-unknown: require.training_use"));
    assert!(codes("retention = [\"days:1\"]").is_empty());
}

// ---------------------------------------------------------------------------
// U10b-1, U10b-6: work and memory

const REDACT: &str = "transform = { kind = \"redact\" }\noutcome = \"allow-with-transform\"";

fn flows(n: usize, body: &str) -> String {
    (0..n).map(|i| flow(&format!("f{i}"), "categories = [\"uncategorised\"]", body)).collect()
}

/// The steps of one decision.
fn steps(p: &DataPolicy, f: &engine::Facts) -> u64 {
    let mut left = u64::MAX;
    Engine::new(p).evaluate_within(f, &mut left).unwrap();
    u64::MAX - left
}

/// U10b-1: twice the transform flows took four times the work, for each
/// part. A request is decided only when its steps are left.
#[test]
fn u10b_1_the_work_of_a_decision_grows_with_the_flows_and_is_limited() {
    let fx =
        cases(&[("a", &format!("parts = [{}]", ["{}"; 256].join(", ")), "outcome = \"allow-with-transform\", transform = \"redact\"")]);
    let f = fx[0].1.cases[0].facts(date!(2027 - 02 - 01));
    let (one, two) = (policy("fail-closed", &flows(500, REDACT)), policy("fail-closed", &flows(1_000, REDACT)));
    let (s1, s2) = (steps(&one, &f), steps(&two, &f));
    assert!(s2 < 5 * s1 / 2, "{s1} {s2}");
    let engine = Engine::new(&one);
    let mut left = s1;
    let d = engine.evaluate_within(&f, &mut left).unwrap();
    assert_eq!((left, d.obligations.len(), d.obligations[255].flows.len()), (0, 256, 500));
    assert_eq!(d.obligations, engine::evaluate(&one, &f).obligations);
    let mut left = s1 - 1;
    assert_eq!(engine.evaluate_within(&f, &mut left).unwrap_err(), engine::TooMuchWork);
}

/// The patterns of the source bindings are work too, and more of it for a
/// long value.
#[test]
fn u10b_1_the_work_counts_the_patterns_and_the_length_of_what_they_read() {
    let bindings = |n: usize| -> String {
        let lists = (0..n).map(|b| (0..256).map(|i| format!("\"*{}*a*a*z\"", b * 256 + i)).collect::<Vec<_>>().join(", "));
        lists.enumerate().map(|(b, l)| format!("[[source]]\nid = \"s{b}\"\nmatch = {{ path = [{l}] }}\nclass = \"internal\"\n")).collect()
    };
    let at = |path: &str| {
        let part = format!("parts = [{{ source = {{ path = \"{path}\" }} }}]");
        cases(&[("a", &part, "outcome = \"warn\"")])[0].1.cases[0].facts(date!(2027 - 02 - 01))
    };
    let (one, two) = (policy("fail-closed", &bindings(1)), policy("fail-closed", &bindings(2)));
    let (short, long) = (at("ab"), at(&"ab".repeat(120)));
    let (a, b, c) = (steps(&one, &short), steps(&two, &short), steps(&one, &long));
    assert!(a > 256 * 100 && b > 2 * a - 1_000, "{a} {b}");
    assert!(c > 5 * a, "{a} {c}");
}

/// U10b-6: 405 KB of policy and 335 KB of fixtures took 2.5 GB, most of it
/// for the ids of flows that every case repeats.
#[test]
fn u10b_6_a_run_that_records_too_much_is_refused() {
    // Every flow of the outcome that stands is named by the decision.
    let p = policy("fail-closed", &flows(4_096, "outcome = \"warn\""));
    let ids: Vec<String> = (0..300).map(|i| format!("c{i}")).collect();
    let list: Vec<(&str, &str, &str)> = ids.iter().map(|i| (i.as_str(), "", "outcome = \"warn\"")).collect();
    let e = run(&p, &cases(&list), None, None).unwrap_err();
    assert!(matches!(&e, ReplayError::TooMuchRecorded { case, .. } if case == "c244"), "{e}");
    assert!(e.to_string().contains("nothing was reported"), "{e}");
    let r = run(&p, &cases(&list[..200]), None, None).unwrap();
    assert!(r.passed && r.cases[0].decision.rules.len() == 4_096);
}

/// V9-1: a step has to stand for the same work whatever it is made of. One
/// binding counted as one step, and copied 64 categories for every part: a
/// policy of 1 MB and a fixture of 200 KB ran for minutes within the limit.
#[test]
fn v9_1_the_steps_hold_for_bindings_and_detections_with_many_categories() {
    let named: Vec<String> = (0..64).map(|i| format!("\"c{i}\"")).collect();
    let bindings = |n: usize, categories: &str| -> String {
        (0..n).map(|i| format!("[[source]]\nid = \"s{i}\"\nmatch = {{ tool = [\"t\"] }}\nclass = \"internal\"\n{categories}")).collect()
    };
    let with = |n: usize| format!("categories = [{}]\n", named[..n].join(", "));
    let detectors = |n: usize| -> String {
        let of = |d: &&str| format!("[[detector]]\nname = \"{d}\"\nraises_to = \"internal\"\nadds = [{}]\n", named[..n].join(", "));
        format::DATA_DETECTORS.iter().map(of).collect()
    };
    let part = Part { source: Some(SourceFacts { tool: Some("t".into()), ..Default::default() }), ..Default::default() };
    let all = format::DATA_DETECTORS.iter().chain(format::CREDENTIAL_DETECTORS);
    let hit = Part { detections: all.map(|d| Detection { detector: d.to_string(), count: 1 }).collect(), ..part.clone() };
    let base = cases(&[("a", "", "outcome = \"warn\"")])[0].1.cases[0].facts(date!(2027 - 02 - 01));
    let facts = |part: &Part| Facts { parts: vec![part.clone(); 256], ..base.clone() };
    let tainted = |part: &Part| Facts {
        session_taint: Some(Taint { class: Class::Internal, categories: (0..64).map(|i| format!("c{i}")).collect() }),
        ..facts(part)
    };
    let policy = |body: &str| {
        let text = policy_text(&format!("\"pii\", {}", named[..63].join(", ")), "internal", "fail-closed", body);
        match format::parse(text.as_bytes()) {
            Ok(Document::Policy(p)) => p,
            other => panic!("{:?}", other.err()),
        }
    };
    // The time of a step for each shape, the least of three. That of the
    // first is known to be right: it has flows, and copies no category.
    let shapes = [
        ("flows", policy(&flows(500, REDACT)), facts(&Part::default())),
        ("bindings with 60 categories", policy(&bindings(1_000, &with(60))), facts(&part)),
        ("bindings with one", policy(&bindings(1_000, &with(1))), facts(&part)),
        ("bindings without", policy(&bindings(1_000, "")), facts(&part)),
        ("detectors", policy(&detectors(60)), facts(&hit)),
        ("detectors and a taint", policy(&(detectors(60) + &bindings(2, &with(60)))), tainted(&hit)),
        ("a taint", policy(""), tainted(&Part::default())),
    ];
    let of_a_step = shapes.map(|(what, p, f)| {
        let engine = Engine::new(&p);
        let took = (0..3).map(|_| {
            let start = std::time::Instant::now();
            engine.evaluate_within(&f, &mut { u64::MAX }).unwrap();
            start.elapsed().as_nanos() as f64
        });
        (what, took.fold(f64::MAX, f64::min) / steps(&p, &f) as f64)
    });
    // It was more than a hundred times the first for bindings and a taint.
    for (what, time) in &of_a_step {
        assert!(*time < 20.0 * of_a_step[0].1, "{what}: {of_a_step:?}");
    }
}
