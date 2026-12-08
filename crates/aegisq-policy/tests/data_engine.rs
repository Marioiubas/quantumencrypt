//! The decision engine, fixture parser and replay of `aegisq policy test`
//! (docs/PLAN_2.0.md W1-06-policy-test; docs/design/data-policy.md sections
//! 3, 5, 7, 9 and 11): each invariant, the mode table, waivers, limits,
//! the one-hop reroute, the credential-shape check of fixtures (positive,
//! negative and fixture cases), malformed input, the baseline, and a
//! differential test that the effective policy of a project decides at
//! least as restrictively as its org through the engine.
//!
//! Everything is synthetic: hosts are under `.invalid`, names are made up,
//! and credential-shaped strings are assembled at run time so that no
//! credential shape is committed.

use aegisq_policy::data::engine::{self, Counters, Decision, Detection, Drift, Facts, Part, Scope, SourceFacts, Taint};
use aegisq_policy::data::fixture::{self, FixtureError};
use aegisq_policy::data::format::{self, Class, DataPolicy, Document, Mode, Operation, Outcome};
use aegisq_policy::data::replay::{self, FailOnChange, ReplayError};
use aegisq_policy::data::resolve;
use std::path::{Path, PathBuf};
use time::macros::date;
use time::Date;

const AS_OF: Date = date!(2027 - 02 - 01);

fn examples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/data-policy")
}

fn ex(name: &str) -> String {
    std::fs::read_to_string(examples().join(name)).unwrap()
}

fn parse_policy(text: &str) -> Box<DataPolicy> {
    match format::parse(text.as_bytes()).unwrap() {
        Document::Policy(p) => p,
        Document::Waivers(_) => panic!("a waiver file"),
    }
}

fn org() -> Box<DataPolicy> {
    parse_policy(&ex("org.policy.toml"))
}

/// The example org with `from` replaced by `to` (which must occur).
fn org_with(from: &str, to: &str) -> Box<DataPolicy> {
    let o = ex("org.policy.toml");
    assert!(o.contains(from), "the org example lacks {from:?}");
    parse_policy(&o.replacen(from, to, 1))
}

fn effective() -> Box<DataPolicy> {
    resolve::resolve(ex("org.policy.toml").as_bytes(), ex("support.policy.toml").as_bytes()).unwrap().policy
}

/// One fixture case from its body (without `id`); a placeholder `expect`
/// is added when the body gives none.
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

const PAYMENTS: &str = "scope = { project = \"payments\" }\n"; // fail-closed
const OTHER: &str = "scope = { project = \"other\" }\n"; // observe
const CRM: &str = "parts = [{ source = { mcp_server = \"crm\", tool = \"get_customer\" } }]\n";
const CARDS: &str = "parts = [{ source = { db = \"payments\", table = \"cards_2027\" } }]\n";

fn to(dest: &str) -> String {
    format!("operation = \"llm.chat\"\ndestination = \"{dest}\"\n")
}

// ---------------------------------------------------------------------------
// Classification

#[test]
fn unbound_data_gets_the_default_class_and_bindings_labels_detectors_and_taint_raise_it() {
    let p = org();
    let d = decide(&p, &format!("{PAYMENTS}{}", to("internal-llm")));
    assert_eq!(d.class, Class::Confidential, "default_class");
    let d = decide(&p, &format!("{PAYMENTS}{CARDS}{}", to("internal-llm")));
    assert_eq!((d.class, d.categories.clone()), (Class::Restricted, vec!["pci".to_string()]));
    // A connector label maps to a class: it can lower below the default.
    let d = decide(&p, &format!("{PAYMENTS}{}parts = [{{ label = \"Corp-Internal\" }}]", to("internal-llm")));
    assert_eq!(d.class, Class::Internal);
    // A detector raises the class and adds its categories.
    let d = decide(
        &p,
        &format!(
            "{PAYMENTS}{}parts = [{{ label = \"Corp-Internal\", detections = [{{ detector = \"email\", count = 2 }}] }}]",
            to("internal-llm")
        ),
    );
    assert_eq!((d.class, d.categories.clone()), (Class::Confidential, vec!["pii".to_string()]));
    // Session taint raises the class and adds categories.
    let d = decide(&p, &format!("{PAYMENTS}{}session_taint = {{ class = \"restricted\", categories = [\"pci\"] }}", to("internal-llm")));
    assert_eq!((d.class, d.categories.clone()), (Class::Restricted, vec!["pci".to_string()]));
    // The class of a request is the maximum over its parts.
    let d = decide(
        &p,
        &format!(
            "{PAYMENTS}{}parts = [{{ label = \"Corp-Internal\" }}, {{ source = {{ db = \"payments\", table = \"cards\" }} }}]",
            to("internal-llm")
        ),
    );
    assert_eq!(d.class, Class::Restricted);
}

#[test]
fn an_asserted_label_counts_only_from_a_listed_asserter_and_only_raises() {
    let p = org();
    let asserter = "principal = \"spiffe://corp/ns/platform/sa/doc-connector\"\n";
    let stranger = "principal = \"spiffe://corp/ns/support/sa/triage-agent\"\n";
    let raise = "parts = [{ asserted_label = \"Corp-Restricted\" }]\n";
    assert_eq!(decide(&p, &format!("{PAYMENTS}{asserter}{raise}{}", to("internal-llm"))).class, Class::Restricted);
    assert_eq!(decide(&p, &format!("{PAYMENTS}{stranger}{raise}{}", to("internal-llm"))).class, Class::Confidential);
    assert_eq!(decide(&p, &format!("{PAYMENTS}{raise}{}", to("internal-llm"))).class, Class::Confidential, "no principal");
    // It cannot lower a bound source.
    let lower = "parts = [{ source = { mcp_server = \"crm\", tool = \"get_customer\" }, asserted_label = \"Corp-Internal\" }]\n";
    assert_eq!(decide(&p, &format!("{PAYMENTS}{asserter}{lower}{}", to("internal-llm"))).class, Class::Confidential);
}

// ---------------------------------------------------------------------------
// Flows

#[test]
fn no_matching_flow_is_default_deny() {
    let d = decide(&org(), &format!("{PAYMENTS}{}", to("anthropic-us")));
    assert_eq!((d.outcome, d.would_be, d.mode), (Outcome::Deny, Outcome::Deny, Mode::FailClosed));
    assert_eq!(d.rule(), engine::DEFAULT_DENY);
}

#[test]
fn the_most_restrictive_matching_flow_wins_regardless_of_order() {
    // Restricted card data matches `restricted-stays-internal` (reroute);
    // the same request reaches `anything-to-internal-model` only at the
    // internal destination.
    let d = decide(&org(), &format!("{PAYMENTS}{CARDS}{}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.reroute_to.as_deref(), d.rule()), (Outcome::Reroute, Some("internal-llm"), "restricted-stays-internal"));
    // A deny flow listed after an allow flow still wins.
    let p = org_with("[mode]", "[[flow]]\nid = \"no-pci-anywhere\"\nmatch = { categories = [\"pci\"] }\noutcome = \"deny\"\n\n[mode]");
    let d = decide(&p, &format!("{PAYMENTS}{CARDS}{}", to("internal-llm")));
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, "no-pci-anywhere"));
}

#[test]
fn an_unmet_flow_require_denies_and_a_lapsed_declaration_reads_as_unknown() {
    let p = org();
    let ok = decide(&p, &format!("{PAYMENTS}{CRM}{}", to("openai-eu-gpt")));
    assert_eq!((ok.outcome, ok.transform.map(|t| t.label())), (Outcome::AllowWithTransform, Some("redact")));
    // After the destination's review_by, its retention is unknown.
    let late = case(&format!("{PAYMENTS}{CRM}{}as_of = 2027-12-01", to("openai-eu-gpt")));
    let d = engine::evaluate(&p, &late.facts(AS_OF));
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, "conf-pii-to-eu-llm-redacted"));
}

#[test]
fn a_class_require_the_destination_does_not_meet_denies() {
    // restricted requires jurisdictions = ["eu"]; move the internal model to us.
    let p = org_with("region = \"eu-central\"\njurisdictions = [\"eu\"]", "region = \"eu-central\"\njurisdictions = [\"us\"]");
    let d = decide(&p, &format!("{PAYMENTS}{CARDS}{}", to("internal-llm")));
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, "anything-to-internal-model"));
    // Confidential data has no class require there.
    assert_eq!(decide(&p, &format!("{PAYMENTS}{}", to("internal-llm"))).outcome, Outcome::Allow);
}

#[test]
fn effective_class_drops_only_for_a_listed_declassifying_transform() {
    let d = decide(&org(), &format!("{PAYMENTS}{CRM}{}", to("openai-eu-gpt")));
    assert_eq!((d.class, d.effective_class), (Class::Confidential, Class::Internal));
    let p = org_with(
        "description = \"Customer and business data\"\ndeclassifiable_by = [\"redact\"]",
        "description = \"Customer and business data\"\ndeclassifiable_by = []",
    );
    let d = decide(&p, &format!("{PAYMENTS}{CRM}{}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.effective_class), (Outcome::AllowWithTransform, Class::Confidential));
}

// ---------------------------------------------------------------------------
// Built-in invariants

#[test]
fn credentials_are_denied_in_every_mode_and_cannot_be_waived() {
    let cred = "parts = [{ detections = [{ detector = \"aws-access-key-id\", count = 1 }] }]\n";
    for p in [org(), org_with("default = \"observe\"", "default = \"warn\""), effective()] {
        for scope in [PAYMENTS, OTHER, "scope = { project = \"support\" }\n"] {
            for dest in ["openai-eu-gpt", "anthropic-us", "internal-llm", "web-search"] {
                let d = decide(&p, &format!("{scope}{cred}{}", to(dest)));
                assert_eq!((d.outcome, d.rule()), (Outcome::Deny, engine::CREDENTIAL_EGRESS), "{scope} {dest}");
                assert!(d.categories.iter().any(|c| c == "credentials"));
                assert!(d.waivers.is_empty());
            }
        }
    }
}

#[test]
fn the_kill_switch_uses_its_fallback_and_holds_in_every_mode() {
    let p = org();
    for scope in [PAYMENTS, OTHER] {
        // The fallback reroute for this destination.
        let d = decide(&p, &format!("{scope}{CRM}{}kill_switch = [\"openai-eu-gpt\"]", to("openai-eu-gpt")));
        assert_eq!(
            (d.outcome, d.reroute_to.as_deref(), d.rule()),
            (Outcome::Reroute, Some("internal-llm"), engine::KILL_SWITCH),
            "{scope}"
        );
        // The default fallback denies.
        let d = decide(&p, &format!("{scope}{}kill_switch = [\"anthropic-us\"]", to("anthropic-us")));
        assert_eq!((d.outcome, d.rule()), (Outcome::Deny, engine::KILL_SWITCH), "{scope}");
        // All switched off: the fallback is killed too, so the reroute fails.
        let d = decide(&p, &format!("{scope}{CRM}{}kill_switch = [\"*\"]", to("openai-eu-gpt")));
        assert_eq!((d.outcome, d.rule()), (Outcome::Deny, engine::KILL_SWITCH), "{scope}");
    }
}

#[test]
fn unknown_destinations_drift_and_unattestable_tees_deny_when_enforcing() {
    let p = org();
    let d = decide(&p, &format!("{PAYMENTS}{}", to("web-search")));
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, engine::UNKNOWN_DESTINATION));
    // observe forwards, but would_be keeps the decision.
    let d = decide(&p, &format!("{OTHER}{}", to("web-search")));
    assert_eq!((d.outcome, d.would_be, d.rule()), (Outcome::Allow, Outcome::Deny, engine::UNKNOWN_DESTINATION));
    for drift in ["redirect", "san-changed", "pin-mismatch", "region-header-mismatch", "model-id-mismatch"] {
        let d = decide(&p, &format!("{PAYMENTS}{}drift = [\"{drift}\"]", to("internal-llm")));
        assert_eq!((d.outcome, d.rule()), (Outcome::Deny, engine::DESTINATION_DRIFT), "{drift}");
    }
    let tee = org_with("declared_by = \"Platform team\"", "tee = \"required\"\ndeclared_by = \"Platform team\"");
    let d = decide(&tee, &format!("{PAYMENTS}{}", to("internal-llm")));
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, engine::TEE_UNAVAILABLE));
    // A reroute to it fails, one hop only.
    let d = decide(&tee, &format!("{PAYMENTS}{CARDS}{}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, engine::REROUTE_FAILED));
    let reqs = engine::required_builtins(&tee);
    assert!(reqs.contains(&engine::TEE_UNAVAILABLE) && !engine::required_builtins(&org()).contains(&engine::TEE_UNAVAILABLE));
}

#[test]
fn a_reroute_is_checked_at_its_target_one_hop_only() {
    let p = org();
    let d = decide(&p, &format!("{PAYMENTS}{CARDS}{}unreachable = [\"internal-llm\"]", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.rule(), d.reroute_to.clone()), (Outcome::Deny, engine::REROUTE_FAILED, None));
    // A target that would itself reroute fails: point the restricted reroute
    // at a destination whose own flow reroutes.
    let p = org_with("reroute_to = \"internal-llm\"", "reroute_to = \"anthropic-us\"");
    let d = decide(&p, &format!("{PAYMENTS}{CARDS}{}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, engine::REROUTE_FAILED));
}

#[test]
fn a_failed_transform_denies_in_every_enforcing_mode() {
    for (p, scope) in [(org(), PAYMENTS), (effective(), "scope = { project = \"support\" }\n")] {
        let d = decide(&p, &format!("{scope}{CRM}{}transform_fails = true", to("openai-eu-gpt")));
        assert_eq!((d.outcome, d.would_be, d.rule(), d.transform), (Outcome::Deny, Outcome::Deny, engine::TRANSFORM_FAILED, None));
    }
}

// ---------------------------------------------------------------------------
// Modes

#[test]
fn the_mode_table() {
    let deny = |p: &DataPolicy, scope: &str| decide(p, &format!("{scope}{}", to("anthropic-us")));
    let awt = |p: &DataPolicy, scope: &str| decide(p, &format!("{scope}{CRM}{}", to("openai-eu-gpt")));
    let observe = org();
    let warn = org_with("default = \"observe\"", "default = \"warn\"");
    let transform = org_with("default = \"observe\"", "default = \"transform\"");

    let d = deny(&observe, OTHER);
    assert_eq!((d.mode, d.outcome, d.would_be), (Mode::Observe, Outcome::Allow, Outcome::Deny));
    let d = awt(&observe, OTHER);
    assert_eq!((d.outcome, d.would_be, d.transform), (Outcome::Allow, Outcome::AllowWithTransform, None));

    let d = deny(&warn, OTHER);
    assert_eq!((d.mode, d.outcome, d.would_be), (Mode::Warn, Outcome::Warn, Outcome::Deny));
    let d = awt(&warn, OTHER);
    assert_eq!((d.outcome, d.would_be), (Outcome::Warn, Outcome::AllowWithTransform));
    // Built-ins hold in warn.
    let d = decide(&warn, &format!("{OTHER}{}", to("web-search")));
    assert_eq!(d.outcome, Outcome::Deny);

    let d = deny(&transform, OTHER);
    assert_eq!((d.mode, d.outcome), (Mode::Transform, Outcome::Deny));
    let d = awt(&transform, OTHER);
    assert_eq!((d.outcome, d.transform.map(|t| t.label())), (Outcome::AllowWithTransform, Some("redact")));

    // A scope raises the mode above the default; the strictest applies.
    let d = deny(&warn, PAYMENTS);
    assert_eq!((d.mode, d.outcome), (Mode::FailClosed, Outcome::Deny));
}

#[test]
fn transform_mode_lets_a_matching_transform_replace_a_flow_deny() {
    // support denies source code out; the PII redaction flow also matches.
    let p = effective();
    let d = decide(
        &p,
        &format!(
            "scope = {{ project = \"support\" }}\n{CRM}{}session_taint = {{ class = \"confidential\", categories = [\"source-code\"] }}",
            to("openai-eu-gpt")
        ),
    );
    assert_eq!(d.mode, Mode::Transform);
    assert_eq!(d.would_be, Outcome::Deny);
    assert_eq!((d.outcome, d.rule()), (Outcome::AllowWithTransform, "conf-pii-to-eu-llm-redacted"));
    // Without a matching transform the deny stands.
    let d = decide(
        &p,
        &format!(
            "scope = {{ project = \"support\" }}\n{}session_taint = {{ class = \"confidential\", categories = [\"source-code\"] }}",
            to("openai-eu-gpt")
        ),
    );
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, "support-no-source-code-out"));
}

// ---------------------------------------------------------------------------
// Waivers and limits

#[test]
fn an_org_waiver_applies_in_scope_in_force_and_to_waivable_classes_only() {
    let p = org();
    let support = "scope = { project = \"support\" }\n";
    let d = decide(&p, &format!("{support}{}", to("anthropic-us")));
    assert_eq!((d.would_be, d.waivers.clone()), (Outcome::Warn, vec!["support-eval-anthropic-2027q1".to_string()]));
    // Out of scope, out of window, another operation: no waiver.
    assert_eq!(decide(&p, &format!("{OTHER}{}", to("anthropic-us"))).would_be, Outcome::Deny);
    let late = case(&format!("{support}{}as_of = 2027-04-01", to("anthropic-us")));
    assert_eq!(engine::evaluate(&p, &late.facts(AS_OF)).would_be, Outcome::Deny);
    let early = case(&format!("{support}{}as_of = 2027-01-14", to("anthropic-us")));
    assert_eq!(engine::evaluate(&p, &early.facts(AS_OF)).would_be, Outcome::Deny);
    let d = decide(&p, &format!("{support}operation = \"llm.embed\"\ndestination = \"anthropic-us\""));
    assert_eq!(d.would_be, Outcome::Deny);
    // A grant for a non-waivable class never applies.
    let p = org_with("grant = { class = [\"confidential\"]", "grant = { class = [\"confidential\", \"restricted\"]");
    let d = decide(&p, &format!("{support}{CARDS}{}", to("anthropic-us")));
    assert!(d.waivers.is_empty(), "{:?}", d.waivers);
    assert_ne!(d.would_be, Outcome::Warn);
}

#[test]
fn a_velocity_limit_adds_its_on_exceed_outcome() {
    let p = org();
    let at = |n: u64| decide(&p, &format!("{PAYMENTS}{CRM}{}counters = {{ distinct_entities = {n} }}", to("openai-eu-gpt")));
    assert_eq!(at(200).outcome, Outcome::AllowWithTransform);
    let d = at(201);
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, "pii-entities-per-hour"));
    // The project lowered the limit to 50.
    let e = effective();
    let d =
        decide(&e, &format!("scope = {{ project = \"support\" }}\n{CRM}{}counters = {{ distinct_entities = 51 }}", to("openai-eu-gpt")));
    assert_eq!((d.would_be, d.rule()), (Outcome::Deny, "pii-entities-per-hour"));
    // Internal destinations are not `*external`.
    let d = decide(&p, &format!("{PAYMENTS}{CRM}{}counters = {{ distinct_entities = 100000 }}", to("internal-llm")));
    assert_eq!(d.outcome, Outcome::Allow);
    // `kill` denies this request.
    let k = org_with("on_exceed = \"deny\"", "on_exceed = \"kill\"");
    let d = decide(&k, &format!("{PAYMENTS}{CRM}{}counters = {{ distinct_entities = 201 }}", to("openai-eu-gpt")));
    assert_eq!(d.outcome, Outcome::Deny);
}

// ---------------------------------------------------------------------------
// Differential: the effective policy is at least as restrictive as its org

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
}

fn gen_facts(g: &mut Lcg) -> Facts {
    let dests = ["openai-eu-gpt", "anthropic-us", "internal-llm", "web-search"];
    let ops = [Operation::LlmChat, Operation::LlmEmbed, Operation::McpToolCall, Operation::ToolResult, Operation::RagRetrieve];
    let classes = [Class::Public, Class::Internal, Class::Confidential, Class::Restricted];
    let cats = ["pii", "pci", "source-code", "customer-content"];
    let labels = ["Corp-Restricted", "Corp-Confidential", "Corp-Internal", "Unmapped"];
    let detectors = ["email", "aws-access-key-id", "jwt", "unknown-detector"];
    let mut parts = Vec::new();
    for _ in 0..g.below(3) {
        let source = match g.below(4) {
            0 => Some(SourceFacts {
                mcp_server: Some("crm".into()),
                tool: Some(["get_customer", "search_customers", "other"][g.below(3)].into()),
                ..Default::default()
            }),
            1 => Some(SourceFacts {
                db: Some("payments".into()),
                table: Some(["cards", "cards_x", "ledger"][g.below(3)].into()),
                ..Default::default()
            }),
            _ => None,
        };
        let detections = if g.chance(4) { vec![Detection { detector: detectors[g.below(4)].into(), count: 1 }] } else { Vec::new() };
        parts.push(Part {
            source,
            label: g.chance(3).then(|| labels[g.below(4)].to_string()),
            asserted_label: g.chance(4).then(|| labels[g.below(4)].to_string()),
            detections,
        });
    }
    Facts {
        as_of: [date!(2027 - 01 - 10), AS_OF, date!(2027 - 06 - 01), date!(2027 - 12 - 01)][g.below(4)],
        principal: g.chance(2).then(|| ["spiffe://corp/ns/platform/sa/doc-connector", "oidc:someone"][g.below(2)].to_string()),
        scope: Scope { project: Some("support".into()), env: g.chance(2).then(|| "prod".to_string()) },
        operation: ops[g.below(ops.len())],
        destination: dests[g.below(dests.len())].to_string(),
        parts,
        session_taint: g.chance(4).then(|| Taint { class: classes[g.below(4)], categories: vec![cats[g.below(4)].to_string()] }),
        kill_switch: if g.chance(6) {
            vec![["*", "openai-eu-gpt", "anthropic-us", "internal-llm"][g.below(4)].to_string()]
        } else {
            Vec::new()
        },
        drift: if g.chance(8) { vec![Drift::Redirect] } else { Vec::new() },
        counters: Counters { distinct_entities: g.chance(3).then(|| [10, 51, 201][g.below(3)]), ..Default::default() },
        transform_fails: g.chance(6),
        unreachable: if g.chance(8) { vec!["internal-llm".to_string()] } else { Vec::new() },
    }
}

#[test]
fn differential_the_effective_policy_decides_at_least_as_restrictively_as_its_org() {
    let (o, e) = (org(), effective());
    // The org in fail-closed, so `outcome` is comparable at every mode.
    let o_closed = org_with("default = \"observe\"", "default = \"fail-closed\"");
    let mut g = Lcg(0x5eed_0006);
    let mut seen = std::collections::BTreeSet::new();
    for i in 0..20_000 {
        let f = gen_facts(&mut g);
        let (od, ed) = (engine::evaluate(&o, &f), engine::evaluate(&e, &f));
        assert!(ed.would_be.restrictiveness() >= od.would_be.restrictiveness(), "case {i}: org {od:?}\neffective {ed:?}\nfacts {f:?}");
        assert!(ed.outcome.restrictiveness() >= od.outcome.restrictiveness(), "case {i}: org {od:?}\neffective {ed:?}\nfacts {f:?}");
        // Deterministic.
        assert_eq!(engine::evaluate(&e, &f), ed);
        // fail-closed enforces would_be.
        let c = engine::evaluate(&o_closed, &f);
        assert_eq!(c.outcome, c.would_be, "case {i}");
        seen.insert(ed.rule().to_string());
    }
    // The generator reaches every built-in and the project's own rules.
    for r in [
        engine::DEFAULT_DENY,
        engine::CREDENTIAL_EGRESS,
        engine::KILL_SWITCH,
        engine::UNKNOWN_DESTINATION,
        engine::DESTINATION_DRIFT,
        engine::REROUTE_FAILED,
        engine::TRANSFORM_FAILED,
        "support-no-source-code-out",
        "pii-entities-per-hour",
    ] {
        assert!(seen.contains(r), "never decided by {r}: {seen:?}");
    }
}

// ---------------------------------------------------------------------------
// Fixtures: credential shapes

/// One synthetic sample per shape, assembled at run time.
fn samples() -> Vec<(&'static str, String)> {
    let a = |c: char, n: usize| std::iter::repeat_n(c, n).collect::<String>();
    let dash = a('-', 5);
    vec![
        ("openssh-private-key", format!("{dash}BEGIN OPENSSH PRIVATE {}{dash}", "KEY")),
        ("private-key-pem", format!("{dash}BEGIN EC PRIVATE {}{dash}", "KEY")),
        ("aws-access-key-id", format!("id {}IA{}", "AK", a('Q', 16))),
        ("jwt", format!("ey{}{}.ey{}{}.{}", a('J', 1), a('x', 12), a('J', 1), a('y', 12), a('z', 12))),
        ("provider-api-key", format!("key {}-ant-{}", "sk", a('b', 24))),
        ("bearer-token", format!("Authorization: {} {}", "Bearer", a('t', 24))),
        ("connection-string-password", format!("postgres://{}:{}@db.invalid/x", "app", "pw-sample")),
        ("webhook-token", format!("https://hooks.{}.com/services/{}/{}/{}", "slack", "T0", "B0", a('w', 8))),
        ("code-secret-assignment", format!("{} = \"{}\"", "client_secret", a('s', 12))),
        ("dotenv", format!("\nAPP_API_{} = {}\n", "TOKEN", a('v', 12))),
    ]
}

#[test]
fn every_credential_shape_has_a_positive_sample() {
    let names: Vec<&str> = fixture::CREDENTIAL_SHAPES.iter().map(|(n, _)| *n).collect();
    let s = samples();
    assert_eq!(s.iter().map(|(n, _)| *n).collect::<Vec<_>>(), names, "a sample per shape, in order");
    for (name, text) in &s {
        assert!(fixture::credential_shapes(text).contains(name), "{name} misses its sample");
        // Every shape is a built-in credential detector name.
        assert!(format::CREDENTIAL_DETECTORS.contains(name), "{name}");
    }
}

#[test]
fn credential_shapes_ignore_names_comments_and_placeholders() {
    let negatives = [
        // Detector names and descriptions are not credentials.
        "detections = [{ detector = \"aws-access-key-id\", count = 1 }]",
        "parts = [{ detections = [{ detector = \"private-key-pem\", count = 1 }] }]",
        "# a private key, a bearer token and a password must never appear here",
        "the password field is redacted",
        "password = \"\"",
        "api_key = \"short\"",
        "Bearer token omitted",
        "AKIA prefix alone",
        "postgres://db.invalid/x",
        "https://hooks.example.invalid/services",
        "eyJ alone",
        "BEGIN PUBLIC KEY",
        "Customer jane@example.invalid asked about invoice 42",
    ];
    for n in negatives {
        assert!(fixture::credential_shapes(n).is_empty(), "{n:?} matched {:?}", fixture::credential_shapes(n));
    }
}

#[test]
fn a_fixture_with_credential_shaped_text_is_refused_naming_only_the_shape_and_case() {
    for (name, secret) in samples() {
        let toml_text = secret.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
        let text = format!(
            "schema_version = 1\n[[case]]\nid = \"leaky-case\"\noperation = \"llm.chat\"\ndestination = \"x\"\nparts = [{{ text = \"{toml_text}\" }}]\nexpect = {{ outcome = \"deny\" }}\n"
        );
        let err = fixture::parse(text.as_bytes()).unwrap_err();
        assert!(matches!(err, FixtureError::Credential(_)), "{name}: {err}");
        let msg = err.to_string();
        assert!(msg.contains(name) && msg.contains("leaky-case"), "{name}: {msg}");
        assert_no_substring(&msg, &secret);
    }
    // In a comment, or a file that does not parse: refused by line, still silent.
    let (_, secret) = &samples()[4];
    for text in [format!("schema_version = 1\n# {secret}\n"), format!("schema_version = 1\n[[case]\n{secret}\n")] {
        let msg = fixture::parse(text.as_bytes()).unwrap_err().to_string();
        assert!(msg.contains("provider-api-key") && msg.contains("line"), "{msg}");
        assert_no_substring(&msg, secret);
    }
}

/// `msg` contains no 8-character substring of `secret` (ignoring ones
/// made of a single repeated character, which the message's own words
/// cannot be confused with).
fn assert_no_substring(msg: &str, secret: &str) {
    let chars: Vec<char> = secret.chars().collect();
    for w in chars.windows(8) {
        let s: String = w.iter().collect();
        assert!(!msg.contains(&s), "message echoes {s:?}: {msg}");
    }
}

// ---------------------------------------------------------------------------
// Fixtures: malformed input fails cleanly

#[test]
fn malformed_fixture_files_fail_cleanly() {
    let good = ex("support.fixtures.toml");
    assert!(fixture::parse(good.as_bytes()).is_ok());
    // Every truncation either parses or fails with a message; none panics.
    for cut in (0..good.len()).step_by(7) {
        if good.is_char_boundary(cut) {
            let _ = fixture::parse(&good.as_bytes()[..cut]);
        }
    }
    let base = "schema_version = 1\n[[case]]\nid = \"a\"\noperation = \"llm.chat\"\ndestination = \"openai-eu-gpt\"\n";
    let bad: Vec<(String, &str)> = vec![
        ("schema_version = 2\n".into(), "schema_version"),
        ("kind = \"other\"\nschema_version = 1\n".into(), "kind"),
        (format!("{base}expect = {{ outcome = \"deny\" }}\ncolour = \"red\"\n"), "unknown field"),
        (format!("{base}expect = {{ outcome = \"maybe\" }}\n"), "unknown variant (value), expected"),
        (base.to_string(), "expect"),
        (format!("{base}expect = {{ outcome = \"deny\" }}\n[[case]]\nid = \"a\"\noperation = \"llm.chat\"\ndestination = \"x\"\nexpect = {{ outcome = \"deny\" }}\n"), "a"),
        (format!("{base}principal = \"bob\"\nexpect = {{ outcome = \"deny\" }}\n"), "principal"),
        (format!("{base}parts = [{{ detections = [{{ detector = \"Not A Name\", count = 1 }}] }}]\nexpect = {{ outcome = \"deny\" }}\n"), "detector"),
        (format!("{base}expect = {{ outcome = \"deny\", rule = \"no such\" }}\n"), "rule"),
        ("schema_version = 1\npolicy_sha256 = \"xyz\"\n".into(), "policy_sha256"),
        ("\u{0}\u{ff}".into(), ""),
    ];
    for (text, needle) in &bad {
        match fixture::parse(text.as_bytes()) {
            Ok(_) => panic!("accepted:\n{text}"),
            Err(e) => assert!(e.to_string().contains(needle), "{needle:?} not in {e}"),
        }
    }
    assert!(matches!(fixture::parse(&[0xff, 0xfe]), Err(FixtureError::Invalid(_))), "not UTF-8");
    // Caps.
    let big = vec![b'#'; fixture::MAX_FIXTURE_BYTES + 1];
    assert!(matches!(fixture::parse(&big), Err(FixtureError::TooLarge { .. })));
    let mut many = String::from("schema_version = 1\n");
    for i in 0..=fixture::MAX_CASES {
        many.push_str(&format!(
            "[[case]]\nid = \"c{i}\"\noperation = \"llm.chat\"\ndestination = \"d\"\nexpect = {{ outcome = \"deny\" }}\n"
        ));
    }
    assert!(many.len() <= fixture::MAX_FIXTURE_BYTES, "the case cap is reachable within the byte cap");
    assert!(fixture::parse(many.as_bytes()).is_err());
    let parts = vec!["{}"; fixture::MAX_PARTS + 1].join(", ");
    assert!(fixture::parse(format!("{base}parts = [{parts}]\nexpect = {{ outcome = \"deny\" }}\n").as_bytes()).is_err());
}

#[test]
fn a_toml_error_never_quotes_the_input() {
    let marker = "zq7Marker-Unique-Value-0123456789";
    // Short plain values too: only schema names are quoted.
    for short in ["zq7Mark1", "maybe-zq7Mark1"] {
        for text in [
            format!("schema_version = 1\n[[case]]\nid = \"a\"\noperation = \"{short}\"\ndestination = \"x\"\nexpect = {{ outcome = \"deny\" }}\n"),
            format!("schema_version = 1\n[[case]]\nid = \"a\"\n{short} = 1\noperation = \"llm.chat\"\ndestination = \"x\"\nexpect = {{ outcome = \"deny\" }}\n"),
        ] {
            let msg = fixture::parse(text.as_bytes()).unwrap_err().to_string();
            assert!(!msg.contains("zq7Mark1"), "{msg}");
        }
    }
    for text in [
        format!("schema_version = 1\n[[case]]\nid = \"{marker}\"\nunknown = \"{marker}\"\n"),
        format!(
            "schema_version = 1\n[[case]]\nid = \"a\"\noperation = \"{marker}\"\ndestination = \"x\"\nexpect = {{ outcome = \"deny\" }}\n"
        ),
        format!("schema_version = 1\n{marker} = = \n"),
    ] {
        let msg = fixture::parse(text.as_bytes()).unwrap_err().to_string();
        assert_no_substring(&msg, marker);
    }
}

// ---------------------------------------------------------------------------
// Replay and baseline

fn run_with(
    policy: &DataPolicy,
    fixtures: &[(String, fixture::FixtureFile)],
    baseline: Option<&[u8]>,
    fail: Option<FailOnChange>,
) -> Result<replay::TestReport, ReplayError> {
    replay::run(replay::Run {
        policy,
        policy_info: replay::PolicyInfo { file: None, sha256: policy.sha256.clone(), level: "effective", name: None, parent: None },
        fixtures,
        as_of: AS_OF,
        baseline: baseline.map(|b| (b, Some("baseline.json".to_string()))),
        require_coverage: false,
        fail_on_change: fail,
    })
}

#[test]
fn the_examples_replay_and_a_baseline_of_itself_has_no_changes() {
    let e = effective();
    let fx = vec![("support.fixtures.toml".to_string(), fixture::parse(ex("support.fixtures.toml").as_bytes()).unwrap())];
    let r = run_with(&e, &fx, None, None).unwrap();
    assert!(r.passed, "{}", r.to_json());
    let json = r.to_json();
    let again = run_with(&e, &fx, Some(json.as_bytes()), Some(FailOnChange::Any)).unwrap();
    assert!(again.passed && !again.change_gate_failed(), "{}", again.to_json());
    // A removed case is a change that fails the loosening gate.
    let mut fewer = fx.clone();
    fewer[0].1.cases.pop();
    let r = run_with(&e, &fewer, Some(json.as_bytes()), Some(FailOnChange::Loosening)).unwrap();
    assert!(r.change_gate_failed() && !r.passed, "{}", r.to_json());
}

#[test]
fn a_malformed_baseline_fails_cleanly_without_quoting_it() {
    let e = effective();
    let fx = vec![("f".to_string(), fixture::parse(ex("support.fixtures.toml").as_bytes()).unwrap())];
    let marker = "zq7Marker-Unique-Value-0123456789";
    for b in [
        String::new(),
        "{".into(),
        format!("{{\"kind\": \"{marker}\"}}"),
        format!("[\"{marker}\"]"),
        format!("{{\"kind\": \"aegisq-policy-test\", \"cases\": \"{marker}\"}}"),
    ] {
        match run_with(&e, &fx, Some(b.as_bytes()), Some(FailOnChange::Any)) {
            Err(ReplayError::Baseline(m)) => assert_no_substring(&m, marker),
            other => panic!("{b:?}: {:?}", other.map(|r| r.to_json())),
        }
    }
    let big = vec![b' '; replay::MAX_BASELINE_BYTES + 1];
    assert!(matches!(run_with(&e, &fx, Some(&big), None), Err(ReplayError::Baseline(_))));
}

#[test]
fn a_run_refuses_project_policies_pins_and_duplicate_ids() {
    let project = parse_policy(&ex("support.policy.toml"));
    let fx = vec![("f".to_string(), fixture::parse(ex("support.fixtures.toml").as_bytes()).unwrap())];
    assert!(matches!(run_with(&project, &fx, None, None), Err(ReplayError::ProjectPolicy)));
    let twice = vec![fx[0].clone(), ("g".to_string(), fx[0].1.clone())];
    assert!(matches!(run_with(&effective(), &twice, None, None), Err(ReplayError::DuplicateCase(_))));
    let pinned = format!("policy_sha256 = \"{}\"\n{}", "0".repeat(64), ex("support.fixtures.toml"));
    let pinned = vec![("p".to_string(), fixture::parse(pinned.as_bytes()).unwrap())];
    assert!(matches!(run_with(&effective(), &pinned, None, None), Err(ReplayError::PolicyPin { .. })));
    let undeclared = case("operation = \"llm.chat\"\ndestination = \"internal-llm\"\nsession_taint = { class = \"internal\", categories = [\"no-such-category\"] }");
    let file = fixture::FixtureFile { sha256: String::new(), policy_sha256: None, cases: vec![undeclared] };
    assert!(matches!(run_with(&effective(), &[("u".to_string(), file)], None, None), Err(ReplayError::UnknownCategory(..))));
}
