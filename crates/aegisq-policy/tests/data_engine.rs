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

mod waivers_named;

const AS_OF: Date = date!(2027 - 02 - 01);

/// The policies most tests here use; those of the documentation are in
/// `examples/data-policy`.
fn engine() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data_policy/engine")
}

fn ex(name: &str) -> String {
    std::fs::read_to_string(engine().join(name)).unwrap()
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
    // A count of one distinct entity, as a gateway always supplies, unless
    // the body states its counters (AQ-03; see `decide`).
    if body.contains("counters") {
        case_raw(body)
    } else {
        case_raw(&format!("counters = {{ distinct_entities = 1 }}\n{body}"))
    }
}

fn case_raw(body: &str) -> fixture::Case {
    let expect = if body.contains("expect") { "" } else { "expect = { outcome = \"deny\" }\n" };
    let text = format!("schema_version = 1\n[[case]]\nid = \"t\"\n{body}\n{expect}");
    match fixture::parse(text.as_bytes()) {
        Ok(mut f) => f.cases.remove(0),
        Err(e) => panic!("{e}\n---\n{text}"),
    }
}

/// Decide a case. A body that states no `counters` gets a count of one
/// distinct entity, as a gateway always supplies, so that the example's PII
/// limit decides on a count rather than on its absence (AQ-03); use
/// [`decide_raw`] to leave the counters out.
fn decide(p: &DataPolicy, body: &str) -> Decision {
    engine::evaluate(p, &case(body).facts(AS_OF))
}

fn decide_raw(p: &DataPolicy, body: &str) -> Decision {
    engine::evaluate(p, &case_raw(body).facts(AS_OF))
}

const PAYMENTS: &str = "scope = { project = \"payments\" }\n"; // fail-closed
const OTHER: &str = "scope = { project = \"other\" }\n"; // observe
const CRM: &str = "parts = [{ source = { mcp_server = \"crm\", tool = \"get_customer\" } }]\n";
const CARDS: &str = "parts = [{ source = { db = \"payments\", table = \"cards_2027\" } }]\n";

/// Staff records from the directory: a confidential part whose binding
/// gives it `pii` only. (Confidential text with an e-mail address in it is
/// no longer such a request: the detection adds `pii` beside the part's
/// `uncategorised`, W1-19e.)
const PII: &str = "parts = [{ source = { mcp_server = \"directory\", tool = \"get_person\" } }]\n";

/// The decision's combined transform label (`none` when empty).
fn tl(d: &Decision) -> String {
    engine::transforms_label(&d.transforms)
}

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
    // The part's own content still gets no category from its provenance, so
    // it keeps `uncategorised` beside what the detection adds (W1-19e).
    assert_eq!((d.class, d.categories.clone()), (Class::Confidential, vec!["pii".to_string(), "uncategorised".to_string()]));
    // Session taint raises the class and adds categories (the request
    // without parts is one part with no category: `uncategorised`, W1-19a).
    let d = decide(&p, &format!("{PAYMENTS}{}session_taint = {{ class = \"restricted\", categories = [\"pci\"] }}", to("internal-llm")));
    assert_eq!((d.class, d.categories.clone()), (Class::Restricted, vec!["pci".to_string(), "uncategorised".to_string()]));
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
    // Confidential data without PII to the EU model: no flow matches it.
    let d = decide(&org(), &format!("{PAYMENTS}parts = [{{ label = \"Corp-Confidential\" }}]\n{}", to("openai-eu-gpt")));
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
    assert_eq!((ok.outcome, tl(&ok).as_str()), (Outcome::AllowWithTransform, "drop-field+redact"));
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
        "description = \"Customer and business data\"\ndeclassifiable_by = [\"redact\", \"drop-field\"]",
        "description = \"Customer and business data\"\ndeclassifiable_by = []",
    );
    // P0Ab-1: the flows permit this data as `internal`. Before, it left as
    // `confidential` by the same flows.
    let d = decide(&p, &format!("{PAYMENTS}{CRM}{}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.rule(), d.effective_class), (Outcome::Deny, engine::CLASS_NOT_LOWERED, Class::Confidential));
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
        assert_eq!((d.outcome, d.would_be, d.rule(), tl(&d).as_str()), (Outcome::Deny, Outcome::Deny, engine::TRANSFORM_FAILED, "none"));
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
    assert_eq!((d.outcome, d.would_be, tl(&d).as_str()), (Outcome::Allow, Outcome::AllowWithTransform, "none"));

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
    assert_eq!((d.outcome, tl(&d).as_str()), (Outcome::AllowWithTransform, "drop-field+redact"));

    // A scope raises the mode above the default; the strictest applies.
    let d = deny(&warn, PAYMENTS);
    assert_eq!((d.mode, d.outcome), (Mode::FailClosed, Outcome::Deny));
}

// ---------------------------------------------------------------------------
// Transform mode: which denies a transform or reroute may replace (W1-06b)

const SUPPORT: &str = "scope = { project = \"support\" }\n"; // transform, the project's mode
const SOURCE_CODE_TAINT: &str = "session_taint = { class = \"confidential\", categories = [\"source-code\"] }\n";

/// The example project's effective policy, with `from` in the project file replaced by `to`.
fn effective_with(from: &str, to: &str) -> Box<DataPolicy> {
    let child = ex("support.policy.toml");
    assert!(child.contains(from), "the project example lacks {from:?}");
    resolve::resolve(ex("org.policy.toml").as_bytes(), child.replacen(from, to, 1).as_bytes()).unwrap().policy
}

/// The example org in `transform` mode, with `from` replaced by `to` (which must occur) and `extra` appended.
fn transform_org(edits: &[(&str, &str)], extra: &str) -> Box<DataPolicy> {
    parse_policy(&transform_text(edits, extra))
}

/// The text of [`transform_org`].
fn transform_text(edits: &[(&str, &str)], extra: &str) -> String {
    let mut o = ex("org.policy.toml").replacen("default = \"observe\"", "default = \"transform\"", 1);
    for (from, to) in edits {
        assert!(o.contains(from), "the org example lacks {from:?}");
        o = o.replacen(from, to, 1);
    }
    o + extra
}

#[test]
fn an_explicit_flow_deny_is_final_in_transform_mode() {
    // support-no-source-code-out plus the PII redaction flow: a redaction of
    // PII says nothing about source code, so it may not lift that deny.
    let p = effective();
    let d = decide(&p, &format!("{SUPPORT}{CRM}{SOURCE_CODE_TAINT}{}", to("openai-eu-gpt")));
    assert_eq!(d.mode, Mode::Transform);
    assert_eq!((d.outcome, d.would_be, d.rule(), tl(&d).as_str()), (Outcome::Deny, Outcome::Deny, "support-no-source-code-out", "none"));
    assert!(d.rules.iter().any(|r| r == "conf-pii-to-eu-llm-redacted"), "the redaction flow matched: {:?}", d.rules);
    assert_eq!(d.effective_class, d.class);
    // Without a matching transform the deny stands too.
    let d = decide(&p, &format!("{SUPPORT}{SOURCE_CODE_TAINT}{}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, "support-no-source-code-out"));
}

/// A transformable deny of source code to external destinations, and a
/// transform that drops source code to openai-eu-gpt.
const SOURCE_CODE_RULES: &str = "\n[[flow]]\nid = \"no-source-code-out\"\n\
     match = { categories = [\"source-code\"], destination = [\"*external\"] }\ntransformable = true\noutcome = \"deny\"\n\
     \n[[flow]]\nid = \"source-code-dropped-to-eu-llm\"\n\
     match = { categories = [\"source-code\"], destination = [\"openai-eu-gpt\"] }\n\
     transform = { kind = \"drop-field\", categories = [\"source-code\"] }\noutcome = \"allow-with-transform\"\n";

#[test]
fn a_transformable_flow_deny_may_be_replaced_in_transform_mode() {
    // The project's deny is transformable, but no transform flow covers
    // source code: the PII redaction and customer-content drop cannot lift
    // it (PR-policy-design-1: every category must be covered).
    let p = effective_with("outcome = \"deny\"", "transformable = true\noutcome = \"deny\"");
    let d = decide(&p, &format!("{SUPPORT}{CRM}{SOURCE_CODE_TAINT}{}", to("openai-eu-gpt")));
    assert_eq!((d.would_be, d.outcome, d.rule()), (Outcome::Deny, Outcome::Deny, "support-no-source-code-out"));

    // With a transform for source code as well, the combined transforms
    // stand in for the transformable deny.
    let p = transform_org(&[], SOURCE_CODE_RULES);
    let d = decide(&p, &format!("{OTHER}{CRM}{SOURCE_CODE_TAINT}{}", to("openai-eu-gpt")));
    assert_eq!(d.would_be, Outcome::Deny);
    assert_eq!(
        (d.outcome, d.rule(), tl(&d).as_str(), d.effective_class),
        (Outcome::AllowWithTransform, "conf-pii-to-eu-llm-redacted", "drop-field+redact", Class::Confidential)
    );
    // Not transformable: final.
    let p = transform_org(&[], &SOURCE_CODE_RULES.replace("transformable = true\n", ""));
    let d = decide(&p, &format!("{OTHER}{CRM}{SOURCE_CODE_TAINT}{}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, "no-source-code-out"));
    // Still a deny with nothing to replace it, and in fail-closed.
    let p = transform_org(&[], SOURCE_CODE_RULES);
    let d = decide(&p, &format!("{OTHER}{SOURCE_CODE_TAINT}{}", to("anthropic-us")));
    // The example's evaluation rule (FP-2) is also a matching deny, listed first in file order.
    assert_eq!(d.outcome, Outcome::Deny);
    assert!(d.rules.iter().any(|r| r == "no-source-code-out"), "{:?}", d.rules);
    let d = decide(&p, &format!("{PAYMENTS}{CRM}{SOURCE_CODE_TAINT}{}", to("openai-eu-gpt")));
    assert_eq!((d.mode, d.outcome, d.rule()), (Mode::FailClosed, Outcome::Deny, "no-source-code-out"));
    // A failed transform still denies.
    let d = decide(&p, &format!("{OTHER}{CRM}{SOURCE_CODE_TAINT}{}transform_fails = true", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, engine::TRANSFORM_FAILED));
}

/// One more flow, which denies confidential data to openai-eu-gpt through its own `require`.
const UNMET_ALLOW: &str = "\n[[flow]]\nid = \"conf-to-eu-llm-if-opted-out\"\n\
     match = { class = [\"confidential\"], destination = [\"openai-eu-gpt\"] }\n\
     require = { training_use = [\"opt-out-configured\"] }\noutcome = \"allow\"\n";

#[test]
fn a_deny_from_a_flow_require_is_final_in_transform_mode_unless_transformable() {
    let p = transform_org(&[], UNMET_ALLOW);
    let d = decide(&p, &format!("{OTHER}{CRM}{}", to("openai-eu-gpt")));
    assert_eq!((d.mode, d.outcome, d.would_be, d.rule()), (Mode::Transform, Outcome::Deny, Outcome::Deny, "conf-to-eu-llm-if-opted-out"));
    let p = transform_org(&[], &UNMET_ALLOW.replace("outcome = \"allow\"", "transformable = true\noutcome = \"allow\""));
    let d = decide(&p, &format!("{OTHER}{CRM}{}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.rule()), (Outcome::AllowWithTransform, "conf-pii-to-eu-llm-redacted"));
}

/// Confidential data may only go to destinations that declare contracted
/// zero retention, which anthropic-us does not (30 days).
const CONF_CEILING: (&str, &str) = (
    "declassifiable_by = [\"redact\", \"drop-field\"]",
    "declassifiable_by = [\"redact\", \"drop-field\"]\nrequire = { retention = [\"zdr-contracted\"] }",
);
/// The same requirement for internal data.
const INTERNAL_CEILING: (&str, &str) = (
    "description = \"Internal, low harm if disclosed\"",
    "description = \"Internal, low harm if disclosed\"\nrequire = { retention = [\"zdr-contracted\"] }",
);

/// A PII redaction flow to anthropic-us, with `declassify` (a `declassifies_to` line or nothing).
fn us_redaction(declassify: &str) -> String {
    format!(
        "\n[[flow]]\nid = \"conf-pii-to-us-llm-redacted\"\n\
         match = {{ class = [\"confidential\"], categories = [\"pii\"], destination = [\"anthropic-us\"] }}\n\
         transform = {{ kind = \"redact\", categories = [\"pii\"] }}\n{declassify}outcome = \"allow-with-transform\"\n"
    )
}

const TO_INTERNAL: &str = "declassifies_to = \"internal\"\n";

#[test]
fn a_default_deny_is_decided_by_a_declassifying_transform_as_before() {
    // No flow allows confidential data to openai-eu-gpt as it is; the
    // declassifying redaction decides PII there, in transform mode as before.
    let p = transform_org(&[CONF_CEILING], &us_redaction(TO_INTERNAL));
    let d = decide(&p, &format!("{OTHER}{CRM}{}", to("openai-eu-gpt")));
    assert_eq!(
        (d.outcome, d.would_be, d.rule(), tl(&d).as_str(), d.effective_class),
        (Outcome::AllowWithTransform, Outcome::AllowWithTransform, "conf-pii-to-eu-llm-redacted", "drop-field+redact", Class::Internal)
    );
    // Confidential data without PII: the default deny stands.
    let d = decide(&p, &format!("{OTHER}parts = [{{ label = \"Corp-Confidential\" }}]\n{}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, engine::DEFAULT_DENY));
}

/// The deciding rule, skipping the example's explicit evaluation deny
/// (`conf-to-anthropic-us-denied`, FP-2), which also matches confidential
/// requests to anthropic-us and is listed first when it ties.
fn besides_eval(d: &Decision) -> &str {
    d.rules.iter().map(String::as_str).find(|r| *r != "conf-to-anthropic-us-denied").unwrap_or("")
}

#[test]
fn a_class_above_the_ceiling_is_replaced_only_by_a_transform_that_declassifies_within_it() {
    // confidential requires zero retention, which anthropic-us does not
    // declare; the redaction brings the class to internal, which has no
    // such requirement.
    let p = transform_org(&[CONF_CEILING], &us_redaction(TO_INTERNAL));
    let d = decide(&p, &format!("{OTHER}{PII}{}", to("anthropic-us")));
    assert_eq!(d.would_be, Outcome::Deny);
    assert_eq!(
        (d.outcome, besides_eval(&d), tl(&d).as_str(), d.class, d.effective_class),
        (Outcome::AllowWithTransform, "conf-pii-to-us-llm-redacted", "redact", Class::Confidential, Class::Internal)
    );
    // fail-closed denies it.
    let d = decide(&p, &format!("{PAYMENTS}{PII}{}", to("anthropic-us")));
    assert_eq!((d.mode, d.outcome), (Mode::FailClosed, Outcome::Deny));
    assert!(d.rules.iter().any(|r| r == "conf-pii-to-us-llm-redacted"), "{:?}", d.rules);
    // A failed transform denies.
    let d = decide(&p, &format!("{OTHER}{PII}{}transform_fails = true", to("anthropic-us")));
    assert_eq!((d.outcome, besides_eval(&d)), (Outcome::Deny, engine::TRANSFORM_FAILED));

    // The deny stands when the transform leaves the class above the ceiling:
    // internal requires zero retention too,
    let p = transform_org(&[CONF_CEILING, INTERNAL_CEILING], &us_redaction(TO_INTERNAL));
    let d = decide(&p, &format!("{OTHER}{PII}{}", to("anthropic-us")));
    assert_eq!((d.outcome, besides_eval(&d), d.effective_class), (Outcome::Deny, "conf-pii-to-us-llm-redacted", Class::Confidential));
    // the transform does not declassify,
    let p = transform_org(&[CONF_CEILING], &us_redaction(""));
    let d = decide(&p, &format!("{OTHER}{PII}{}", to("anthropic-us")));
    assert_eq!((d.outcome, besides_eval(&d)), (Outcome::Deny, "conf-pii-to-us-llm-redacted"));
    // or the class does not let that transform declassify it.
    let p = transform_org(
        &[(
            "declassifiable_by = [\"redact\", \"drop-field\"]",
            "declassifiable_by = [\"drop-field\"]\nrequire = { retention = [\"zdr-contracted\"] }",
        )],
        &us_redaction(TO_INTERNAL),
    );
    let d = decide(&p, &format!("{OTHER}{PII}{}", to("anthropic-us")));
    assert_eq!((d.outcome, besides_eval(&d)), (Outcome::Deny, "conf-pii-to-us-llm-redacted"));

    // Customer records also carry customer content, which the US
    // redaction does not cover: the deny stands (PR-policy-design-1).
    let p = transform_org(&[CONF_CEILING], &us_redaction(TO_INTERNAL));
    let d = decide(&p, &format!("{OTHER}{CRM}{}", to("anthropic-us")));
    assert_eq!((d.outcome, d.would_be), (Outcome::Deny, Outcome::Deny));
}

/// A customer-content drop to anthropic-us that declassifies to internal.
const US_CONTENT_DROP: &str = "\n[[flow]]\nid = \"conf-content-to-us-llm-dropped\"\n\
     match = { class = [\"confidential\"], categories = [\"customer-content\"], destination = [\"anthropic-us\"] }\n\
     transform = { kind = \"drop-field\", categories = [\"customer-content\"] }\ndeclassifies_to = \"internal\"\n\
     outcome = \"allow-with-transform\"\n";

#[test]
fn an_explicit_deny_beside_a_class_ceiling_deny_is_final_unless_transformable() {
    let deny = "\n[[flow]]\nid = \"no-customer-content-to-us\"\n\
                match = { categories = [\"customer-content\"], destination = [\"anthropic-us\"] }\noutcome = \"deny\"\n";
    let p = transform_org(&[CONF_CEILING], &(us_redaction(TO_INTERNAL) + US_CONTENT_DROP + deny));
    let d = decide(&p, &format!("{OTHER}{CRM}{}", to("anthropic-us")));
    assert_eq!(d.outcome, Outcome::Deny);
    assert!(d.rules.iter().any(|r| r == "no-customer-content-to-us"), "{:?}", d.rules);
    let deny = deny.replace("outcome", "transformable = true\noutcome");
    let p = transform_org(&[CONF_CEILING], &(us_redaction(TO_INTERNAL) + US_CONTENT_DROP + &deny));
    let d = decide(&p, &format!("{OTHER}{CRM}{}", to("anthropic-us")));
    assert_eq!(
        (d.outcome, besides_eval(&d), tl(&d).as_str(), d.effective_class),
        (Outcome::AllowWithTransform, "conf-pii-to-us-llm-redacted", "drop-field+redact", Class::Internal)
    );
    // Without the customer-content drop, the redaction alone does not
    // cover the request.
    let p = transform_org(&[CONF_CEILING], &(us_redaction(TO_INTERNAL) + &deny));
    let d = decide(&p, &format!("{OTHER}{CRM}{}", to("anthropic-us")));
    assert_eq!(d.outcome, Outcome::Deny);
}

// ---------------------------------------------------------------------------
// Waivers and limits

#[test]
fn an_org_waiver_applies_in_scope_in_force_and_to_waivable_classes_only() {
    let p = org();
    // Customer records (pii, customer-content): the grant without
    // categories reaches them (it would not reach uncategorised content, W1-19d).
    let support = format!("scope = {{ project = \"support\" }}\n{CRM}");
    let d = decide(&p, &format!("{support}{}", to("anthropic-us")));
    assert_eq!((d.would_be, d.waivers.clone()), (Outcome::Warn, vec!["support-eval-anthropic-2027q1".to_string()]));
    // Out of scope, out of window, another operation: no waiver.
    assert_eq!(decide(&p, &format!("{OTHER}{CRM}{}", to("anthropic-us"))).would_be, Outcome::Deny);
    let late = case(&format!("{support}{}as_of = 2027-04-01", to("anthropic-us")));
    assert_eq!(engine::evaluate(&p, &late.facts(AS_OF)).would_be, Outcome::Deny);
    let early = case(&format!("{support}{}as_of = 2027-01-14", to("anthropic-us")));
    assert_eq!(engine::evaluate(&p, &early.facts(AS_OF)).would_be, Outcome::Deny);
    let d = decide(&p, &format!("{support}operation = \"llm.embed\"\ndestination = \"anthropic-us\""));
    assert_eq!(d.would_be, Outcome::Deny);
    // A grant for a non-waivable class never applies.
    let p = org_with("grant = { class = [\"confidential\"]", "grant = { class = [\"confidential\", \"restricted\"]");
    let d = decide(&p, &format!("scope = {{ project = \"support\" }}\n{CARDS}{}", to("anthropic-us")));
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

#[test]
fn aq_03_a_missing_counter_does_not_pass_a_limit() {
    // AQ-03: a matching limit that caps a counter the request does not carry
    // counts as exceeded. Before the fix an absent count passed every limit.
    let p = org();
    let d = decide_raw(&p, &format!("{PAYMENTS}{CRM}{}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, "pii-entities-per-hour"));
    // A counter the limit does not cap is not needed.
    let d = decide(&p, &format!("{PAYMENTS}{CRM}{}counters = {{ distinct_entities = 3, requests = 1 }}", to("openai-eu-gpt")));
    assert_eq!(d.outcome, Outcome::AllowWithTransform);
    // A limit that does not match the request needs no counter.
    let d = decide_raw(&p, &format!("{PAYMENTS}{CRM}{}", to("internal-llm")));
    assert_eq!(d.outcome, Outcome::Allow);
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
            // Bound only by the policies of [`SOURCE_RULES`].
            2 => Some(SourceFacts { mcp_server: Some("kb".into()), ..Default::default() }),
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
        limit_counters: None,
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

/// The org's `anything-to-internal-model` allow made a redaction of every
/// category: a reroute to internal-llm then takes a transform.
const TRANSFORMING_TARGET: (&str, &str) = (
    "match = { destination = [\"internal-llm\"] }\noutcome = \"allow\"",
    "match = { destination = [\"internal-llm\"] }\ntransform = { kind = \"redact\" }\noutcome = \"allow-with-transform\"",
);

/// Class-keyed mode scopes: they change the mode, never what the flows decide.
const CLASS_SCOPES: (&str, &str) = (
    "scopes = [{ project = \"payments\", mode = \"fail-closed\" }]",
    "scopes = [{ project = \"payments\", mode = \"fail-closed\" }, { class = \"confidential\", mode = \"warn\" }, \
     { class = \"restricted\", destination = \"internal-llm\", mode = \"transform\" }]",
);

/// Flows keyed by source binding and by detector, and one that names
/// `uncategorised` (W1-19a): every source and detection of a request must
/// be covered, as its categories are. `kb-articles` gives no category.
const SOURCE_RULES: &str = "\n[[source]]\nid = \"kb-articles\"\nmatch = { mcp_server = [\"kb\"] }\nclass = \"confidential\"\n\
     \n[[flow]]\nid = \"crm-to-eu-llm-dropped\"\n\
     match = { class = [\"confidential\"], source = [\"crm-customers\"], destination = [\"openai-eu-gpt\"] }\n\
     transform = { kind = \"drop-field\" }\noutcome = \"allow-with-transform\"\n\
     \n[[flow]]\nid = \"kb-to-eu-llm\"\n\
     match = { source = [\"kb-articles\"], categories = [\"uncategorised\"], destination = [\"openai-eu-gpt\", \"anthropic-us\"] }\n\
     outcome = \"warn\"\n\
     \n[[flow]]\nid = \"email-to-us-llm-redacted\"\n\
     match = { class = [\"confidential\", \"internal\"], detected = [\"email\"], destination = [\"anthropic-us\"] }\n\
     transform = { kind = \"redact\", categories = [\"pii\", \"uncategorised\"] }\noutcome = \"allow-with-transform\"\n";

/// The example org's two flows that name `uncategorised`, made to name
/// another category: its flows without match.categories then match
/// uncategorised content without covering it (W1-19c).
const NO_UNCATEGORISED_OUT: (&str, &str) =
    ("categories = [\"uncategorised\"], destination = [\"*external\"]", "categories = [\"source-code\"], destination = [\"*external\"]");
const NO_UNCATEGORISED_INTERNAL: (&str, &str) = (
    "categories = [\"uncategorised\"], destination = [\"internal-llm\"]",
    "categories = [\"source-code\"], destination = [\"internal-llm\"]",
);

#[test]
fn the_resolvers_reference_model_and_the_engine_agree_on_generated_facts() {
    // The resolver's outcome check (resolve.rs) decides with its own model
    // of the flows; it must decide as the engine does before built-ins,
    // waivers, limits and modes, a class's own `require` included: the
    // outcome, the combined transforms (PR-policy-design-2) and, for a
    // reroute, the target and the target's transforms (PR-policy-design-3).
    let us_internal = ("region = \"eu-central\"\njurisdictions = [\"eu\"]", "region = \"eu-central\"\njurisdictions = [\"us\"]");
    let policies = [
        org(),
        effective(),
        effective_with("outcome = \"deny\"", "transformable = true\noutcome = \"deny\""),
        transform_org(&[CONF_CEILING], &us_redaction(TO_INTERNAL)),
        transform_org(&[CONF_CEILING, INTERNAL_CEILING], &(us_redaction(TO_INTERNAL) + UNMET_ALLOW)),
        transform_org(&[us_internal], ""),
        transform_org(&[TRANSFORMING_TARGET], &us_redaction(TO_INTERNAL)),
        transform_org(&[CLASS_SCOPES, TRANSFORMING_TARGET], SOURCE_CODE_RULES),
        transform_org(&[], SOURCE_RULES),
        transform_org(&[TRANSFORMING_TARGET], &(SOURCE_RULES.to_string() + SOURCE_CODE_RULES)),
        transform_org(&[NO_UNCATEGORISED_OUT, NO_UNCATEGORISED_INTERNAL], ""),
        transform_org(&[NO_UNCATEGORISED_OUT, NO_UNCATEGORISED_INTERNAL, TRANSFORMING_TARGET], SOURCE_RULES),
    ];
    let mut g = Lcg(0x5eed_006b);
    let (mut compared, mut ceiling, mut multi, mut combined, mut rerouted) = (0, 0, 0, 0, 0);
    // W1-19a: uncategorised content beside a category; several sources or detections.
    let (mut uncategorised, mut mixed) = (0, 0);
    // W1-19c: uncategorised content that a matching flow without
    // match.categories does not cover, denied by both.
    let mut strict = 0;
    for (n, p) in policies.iter().enumerate() {
        for i in 0..5_000 {
            let mut f = gen_facts(&mut g);
            // Only the flows decide: no built-in, waiver or limit; and
            // fail-closed where the policy allows it, so the decision's
            // transforms are those of `would_be`.
            f.scope = Scope { project: Some("payments".into()), env: None };
            f.kill_switch.clear();
            f.drift.clear();
            f.counters = zero_counters(); // limits never fire (AQ-03: absent counters would)
            f.transform_fails = false;
            f.unreachable.clear();
            for part in &mut f.parts {
                part.detections.retain(|d| !format::CREDENTIAL_DETECTORS.contains(&d.detector.as_str()));
            }
            if p.destination(&f.destination).is_none() {
                continue;
            }
            let c = engine::classified(p, &f);
            let reference = resolve::reference_decision_parts(
                p,
                c.lowest_class,
                c.class,
                &reference_parts(&c),
                &f.destination,
                f.operation,
                f.as_of,
                None,
            );
            let d = engine::evaluate(p, &f);
            // A reroute that fails at its target is the flows' reroute,
            // which the reference model reports as the deny it ends in.
            let flows = if d.rule() == engine::REROUTE_FAILED { Outcome::Deny } else { d.would_be };
            assert_eq!(flows, reference.outcome, "policy {n}, case {i}: engine {d:?}\nreference {reference:?}\nfacts {f:?}");
            if d.outcome == d.would_be && d.rule() != engine::REROUTE_FAILED {
                assert_eq!(
                    (&d.transforms, &d.reroute_to),
                    (&reference.transforms, &reference.reroute_to),
                    "policy {n}, case {i}: engine {d:?}\nreference {reference:?}\nfacts {f:?}"
                );
                if d.transforms.len() > 1 {
                    combined += 1;
                }
                if d.outcome == Outcome::Reroute && !d.transforms.is_empty() {
                    rerouted += 1;
                }
            }
            compared += 1;
            if d.would_be == Outcome::Deny
                && d.rule() == engine::DEFAULT_DENY
                && c.categories.contains(format::UNCATEGORISED_CATEGORY)
                && d.rules
                    .iter()
                    .any(|r| p.file.flow.iter().any(|fl| &fl.id == r && fl.matcher.categories.is_none() && permissive(fl.outcome)))
            {
                strict += 1;
            }
            if c.categories.len() > 1 {
                multi += 1;
                if c.categories.contains(format::UNCATEGORISED_CATEGORY) {
                    uncategorised += 1;
                }
            }
            if n >= 8 && (c.sources.len() > 1 || (!c.detected.is_empty() && c.detected.len() + c.sources.len() > 1)) {
                mixed += 1;
            }
            let dest = p.destination(&f.destination).unwrap();
            let class_req = p.file.class.get(c.class).and_then(|s| s.require.as_ref());
            if d.would_be == Outcome::Deny && d.rule() != engine::DEFAULT_DENY && class_req.is_some_and(|r| !r.met_by(dest, f.as_of)) {
                ceiling += 1;
            }
        }
    }
    assert!(compared >= 20_000, "{compared}");
    assert!(ceiling >= 500, "the generator reaches a class require the destination does not meet only {ceiling} times");
    assert!(multi >= 2_000, "multi-category requests: {multi}");
    assert!(combined >= 100, "combined transforms: {combined}");
    assert!(rerouted >= 100, "reroutes with a transforming target: {rerouted}");
    assert!(uncategorised >= 500, "uncategorised content beside a category: {uncategorised}");
    assert!(mixed >= 500, "several sources, or sources and detections, under source-keyed flows: {mixed}");
    assert!(strict >= 100, "uncategorised content a flow without match.categories matches but does not cover: {strict}");
}

/// Waivers of every kind the reference model reads, with and without
/// `categories`, some unscoped, some for one project and environment, in
/// force on some of the generated dates (W1-19d).
fn generated_waivers() -> String {
    let w = |id: &str, loosens: &str, grant: &str, scope: &str, from: &str, until: &str| {
        format!(
            "\n[[waiver]]\nid = \"{id}\"\nloosens = \"{loosens}\"\ngrant = {{ {grant} }}\n{scope}\
             approved_by = \"Example Approver\"\nreason = \"Synthetic example\"\ngranted_on = {from}\nuntil = {until}\n"
        )
    };
    [
        w(
            "eu-redeclared",
            "destination",
            "class = [\"internal\", \"confidential\"], destination = [\"openai-eu-gpt\"]",
            "",
            "2027-11-15",
            "2027-12-31",
        ),
        w(
            "us-redeclared-uncategorised",
            "destination",
            "destination = [\"anthropic-us\"], categories = [\"pii\", \"uncategorised\"]",
            "",
            "2027-05-15",
            "2027-07-31",
        ),
        w(
            "eu-warn-eval",
            "flow",
            "class = [\"confidential\"], destination = [\"openai-eu-gpt\"], outcome = \"warn\"",
            "",
            "2027-01-05",
            "2027-03-31",
        ),
        w(
            "us-uncategorised-allowed",
            "flow",
            "destination = [\"anthropic-us\"], categories = [\"uncategorised\"], outcome = \"allow\"",
            "scope = { project = \"support\", env = \"prod\" }\n",
            "2027-01-05",
            "2027-03-31",
        ),
        w(
            "external-warned",
            "flow",
            "class = [\"confidential\"], destination = [\"*external\"], operation = [\"llm.embed\", \"rag.retrieve\"], outcome = \"warn\"",
            "",
            "2027-05-15",
            "2027-07-31",
        ),
        w(
            "internal-allowed",
            "flow",
            "destination = [\"internal-llm\"], categories = [\"pii\", \"customer-content\", \"uncategorised\"], outcome = \"allow\"",
            "scope = { project = \"payments\" }\n",
            "2027-05-15",
            "2027-07-31",
        ),
        w("internal-allowed-categorised", "flow", "destination = [\"internal-llm\"], outcome = \"allow\"", "", "2027-11-15", "2027-12-31"),
    ]
    .concat()
}

#[test]
fn the_resolvers_reference_model_and_the_engine_agree_on_generated_facts_waivers_included() {
    // W1-19d: with waivers, the reference model (resolve.rs) and the engine
    // must still decide alike, before built-ins, limits and modes: the flow
    // waiver that lowers a decision (at the destination or a reroute
    // target), a destination waiver that keeps a lapsed declaration, and a
    // grant without `categories` that does not reach uncategorised content.
    let waivers = generated_waivers();
    // Confidential PII to openai-eu-gpt is rerouted to internal-llm, where a
    // waiver may lower the target's decision. (Not to anthropic-us, where the
    // example's explicit evaluation deny, FP-2, outranks a reroute.)
    let reroute = "\n[[flow]]\nid = \"conf-pii-to-eu-rerouted\"\n\
                   match = { class = [\"confidential\"], categories = [\"pii\"], destination = [\"openai-eu-gpt\"] }\n\
                   outcome = \"reroute\"\nreroute_to = \"internal-llm\"\n";
    let mut policies = [
        parse_policy(&(ex("org.policy.toml") + &waivers)),
        transform_org(&[TRANSFORMING_TARGET], &(SOURCE_RULES.to_string() + reroute + &waivers)),
        transform_org(
            &[NO_UNCATEGORISED_OUT, NO_UNCATEGORISED_INTERNAL, TRANSFORMING_TARGET],
            &(SOURCE_CODE_RULES.to_string() + reroute + &waivers),
        ),
        transform_org(&[CONF_CEILING], &(us_redaction(TO_INTERNAL) + &waivers)),
    ];
    let projects = [Some("support"), Some("payments"), None];
    let mut g = Lcg(0x5eed_019d);
    let (mut compared, mut waived, mut at_target, mut kept, mut strict, mut more) = (0, 0, 0, 0, 0, 0);
    for (n, p) in policies.iter_mut().enumerate() {
        for i in 0..8_000 {
            let mut f = gen_facts(&mut g);
            f.scope = Scope { project: projects[g.below(3)].map(String::from), env: g.chance(2).then(|| "prod".to_string()) };
            f.kill_switch.clear();
            f.drift.clear();
            f.counters = zero_counters(); // limits never fire (AQ-03: absent counters would)
            f.transform_fails = false;
            f.unreachable.clear();
            // Before the destinations are declared (V9-2).
            if i % 10 == 0 {
                f.as_of = date!(2026 - 11 - 20);
            }
            for part in &mut f.parts {
                part.detections.retain(|d| !format::CREDENTIAL_DETECTORS.contains(&d.detector.as_str()));
            }
            if p.destination(&f.destination).is_none() {
                continue;
            }
            let c = engine::classified(p, &f);
            let parts = reference_parts(&c);
            let scope = resolve::ReferenceScope { project: f.scope.project.as_deref(), env: f.scope.env.as_deref() };
            let reference =
                resolve::reference_decision_parts(p, c.lowest_class, c.class, &parts, &f.destination, f.operation, f.as_of, Some(scope));
            let d = engine::evaluate(p, &f);
            let flows = if d.rule() == engine::REROUTE_FAILED { Outcome::Deny } else { d.would_be };
            let ctx = || format!("policy {n}, case {i}: engine {d:?}\nreference {reference:?}\nfacts {f:?}");
            assert_eq!(flows, reference.outcome, "{}", ctx());
            if d.outcome == d.would_be {
                // U10b-2: the engine names a waiver of another class too,
                // when the decision depends on it.
                more += usize::from(waivers_named::check(p, &f, &d, &reference.waivers));
            } else {
                // `observe` and `warn` make the classes' outcomes equal, so
                // the waivers of all of them are named.
                assert!(reference.waivers.iter().all(|w| d.waivers.contains(w)), "{}", ctx());
            }
            if d.outcome == d.would_be && d.rule() != engine::REROUTE_FAILED {
                assert_eq!((&d.transforms, &d.reroute_to), (&reference.transforms, &reference.reroute_to), "{}", ctx());
            }
            compared += 1;
            if !reference.waivers.is_empty() {
                waived += 1;
                if reference.outcome == Outcome::Reroute {
                    at_target += 1;
                }
            }
            let unwaived =
                resolve::reference_decision_parts(p, c.lowest_class, c.class, &parts, &f.destination, f.operation, f.as_of, None);
            let keeps = |id: &String| p.file.waiver.iter().any(|w| w.id == *id && w.loosens == format::Loosens::Destination);
            if reference.outcome != unwaived.outcome && !reference.waivers.is_empty() && reference.waivers.iter().all(keeps) {
                kept += 1;
            }
            // A flow waiver without categories that matches everything else
            // of the request, which carries `uncategorised`: not applied.
            let dest = p.destination(&f.destination).unwrap();
            let blind = p.file.waiver.iter().any(|w| {
                w.loosens == format::Loosens::Flow
                    && w.grant.categories.is_none()
                    && w.granted_on.0 <= f.as_of
                    && f.as_of <= w.until.0
                    && w.scope.as_ref().is_none_or(|s| s.project.is_none() || s.project == f.scope.project)
                    && w.grant.class.as_ref().is_none_or(|l| l.contains(&c.class))
                    && w.grant
                        .destination
                        .as_ref()
                        .is_none_or(|l| l.iter().any(|x| *x == dest.id || (x == "*external" && dest.is_external())))
                    && w.grant.operation.as_ref().is_none_or(|l| l.contains(&f.operation))
                    && w.grant.outcome.is_some_and(|o| o.restrictiveness() < unwaived.outcome.restrictiveness())
                    && !d.waivers.contains(&w.id)
            });
            if blind && c.categories.contains(format::UNCATEGORISED_CATEGORY) && c.class != Class::Restricted {
                strict += 1;
            }
        }
    }
    assert!(compared >= 14_000, "{compared}");
    assert!(waived >= 300, "decisions a flow waiver lowered: {waived}");
    assert!(more >= 3, "waivers named beyond the model's: {more}");
    assert!(at_target >= 20, "reroutes whose target a flow waiver lowered: {at_target}");
    // Fewer since the example's explicit evaluation deny (FP-2) decides
    // confidential requests to anthropic-us whatever its declaration.
    assert!(kept >= 10, "decisions a destination waiver changed: {kept}");
    assert!(strict >= 200, "uncategorised content a grant without categories would otherwise reach: {strict}");
}

fn permissive(o: Outcome) -> bool {
    o.restrictiveness() <= Outcome::AllowWithTransform.restrictiveness()
}

/// The engine's parts, for the resolver's reference model (W1-19e).
fn reference_parts(c: &engine::Classified) -> Vec<resolve::ReferencePart<'_>> {
    c.parts.iter().map(Into::into).collect()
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

// ---------------------------------------------------------------------------
// Pre-review findings (W1-18c): one test per finding.

#[test]
fn pr_policy_design_1_a_category_no_permissive_flow_covers_falls_to_the_default_deny() {
    let p = org();
    // Customer records carry PII and customer content; both are covered.
    let d = decide(&p, &format!("{PAYMENTS}{CRM}{}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, tl(&d).as_str()), (Outcome::AllowWithTransform, "drop-field+redact"));
    // Without the customer-content flow the PII redaction alone does not
    // decide the request: it falls to the default deny, which is final.
    let p = org_with(
        "categories = [\"customer-content\"], destination = [\"openai-eu-gpt\"]",
        "categories = [\"customer-content\"], destination = [\"anthropic-us\"]",
    );
    let d = decide(&p, &format!("{PAYMENTS}{CRM}{}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.rule(), tl(&d).as_str()), (Outcome::Deny, engine::DEFAULT_DENY, "none"));
    // Payment card data alongside PII: nothing covers pci.
    let taint = "session_taint = { class = \"confidential\", categories = [\"pci\"] }\n";
    let d = decide(&org(), &format!("{PAYMENTS}{PII}{taint}{}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, engine::DEFAULT_DENY));
    // Transform mode cannot replace it either: it is not a transformable deny.
    let p = transform_org(&[], "");
    let d = decide(&p, &format!("{OTHER}{PII}{taint}{}", to("openai-eu-gpt")));
    assert_eq!((d.mode, d.outcome, d.rule()), (Mode::Transform, Outcome::Deny, engine::DEFAULT_DENY));
    // A detector hit adds a category; it never loosens a decision.
    let plain = decide(&org(), &format!("{PAYMENTS}parts = [{{ label = \"Corp-Internal\" }}]\n{}", to("openai-eu-gpt")));
    let hit = decide(
        &org(),
        &format!(
            "{PAYMENTS}parts = [{{ label = \"Corp-Internal\", detections = [{{ detector = \"email\", count = 1 }}] }}]\n{}",
            to("openai-eu-gpt")
        ),
    );
    assert!(hit.outcome.restrictiveness() >= plain.outcome.restrictiveness(), "{plain:?}\n{hit:?}");
}

#[test]
fn pr_policy_design_2_every_required_transform_is_combined_in_application_order() {
    use aegisq_policy::data::format::TransformKind;
    assert_eq!(
        engine::combine_transforms([TransformKind::Redact, TransformKind::DropField, TransformKind::Redact]),
        vec![TransformKind::DropField, TransformKind::Redact]
    );
    assert_eq!(engine::transforms_label(&[]), "none");
    assert_eq!(engine::parse_transforms_label("drop-field+redact"), Some(vec![TransformKind::DropField, TransformKind::Redact]));
    assert_eq!(engine::parse_transforms_label("redact+drop-field"), None, "only the canonical order");
    assert_eq!(engine::parse_transforms_label("redact+redact"), None);
    // The org declares the redaction before the drop; the order applied is
    // drop-field then redact, whatever the order in the file.
    let d = decide(&org(), &format!("{PAYMENTS}{CRM}{}", to("openai-eu-gpt")));
    assert_eq!(d.transforms, vec![TransformKind::DropField, TransformKind::Redact]);
    // PII alone needs only the redaction.
    let d = decide(&org(), &format!("{PAYMENTS}{PII}{}", to("openai-eu-gpt")));
    assert_eq!(tl(&d), "redact");
}

#[test]
fn pr_policy_design_3_a_reroute_takes_the_targets_full_decision() {
    use aegisq_policy::data::format::TransformKind;
    let p = transform_org(&[TRANSFORMING_TARGET], "");
    let pay = |extra: &str| decide(&p, &format!("{PAYMENTS}{CARDS}{}{extra}", to("openai-eu-gpt")));
    let d = pay("");
    assert_eq!(
        (d.outcome, d.reroute_to.as_deref(), d.transforms.clone()),
        (Outcome::Reroute, Some("internal-llm"), vec![TransformKind::Redact])
    );
    assert!(d.rules.iter().any(|r| r == "anything-to-internal-model"), "{:?}", d.rules);
    // The target's transform fails: the reroute denies.
    let d = pay("transform_fails = true\n");
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, engine::TRANSFORM_FAILED));
    // Without a transform at the target, a transform failure is irrelevant.
    let d = decide(&org(), &format!("{PAYMENTS}{CARDS}{}transform_fails = true\n", to("openai-eu-gpt")));
    assert_eq!((d.outcome, tl(&d).as_str()), (Outcome::Reroute, "none"));
    // The kill-switch fallback takes the target's transforms as well, and
    // keeps the drop-field customer records require at the original
    // destination (I-24).
    let d = decide(&p, &format!("{PAYMENTS}{CRM}{}kill_switch = [\"openai-eu-gpt\"]", to("openai-eu-gpt")));
    assert_eq!(
        (d.outcome, d.reroute_to.as_deref(), d.rule(), tl(&d).as_str()),
        (Outcome::Reroute, Some("internal-llm"), engine::KILL_SWITCH, "drop-field+redact")
    );
    let d = decide(&p, &format!("{PAYMENTS}{CRM}{}kill_switch = [\"openai-eu-gpt\"]\ntransform_fails = true", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, engine::KILL_SWITCH));
    assert!(d.rules.iter().any(|r| r == engine::TRANSFORM_FAILED), "{:?}", d.rules);
}

/// A destination waiver for openai-eu-gpt, whose declaration lapses on
/// 2027-11-30, granted for the classes `classes`.
fn destination_waiver(classes: &str) -> String {
    format!(
        "\n[[waiver]]\nid = \"eu-llm-redeclaration\"\nloosens = \"destination\"\n\
         grant = {{ class = [{classes}], destination = [\"openai-eu-gpt\"] }}\n\
         approved_by = \"Example Approver\"\nreason = \"Synthetic example: the contract is being renewed\"\n\
         granted_on = 2027-12-01\nuntil = 2028-01-31\n"
    )
}

#[test]
fn pr_policy_design_4_a_destination_waiver_respects_waivable_and_its_class_scope() {
    let lapsed = |p: &DataPolicy| {
        let c = case(&format!("{PAYMENTS}{PII}{}as_of = 2027-12-15", to("openai-eu-gpt")));
        engine::evaluate(p, &c.facts(AS_OF))
    };
    // No waiver: the declaration lapsed, retention is unknown, the
    // redaction's `require` is unmet.
    assert_eq!(lapsed(&org()).outcome, Outcome::Deny);
    // A grant for internal data does not keep confidential data flowing.
    let p = parse_policy(&(ex("org.policy.toml") + &destination_waiver("\"internal\"")));
    let d = lapsed(&p);
    assert_eq!(d.outcome, Outcome::Deny, "{d:?}");
    // A grant for confidential data does.
    let p = parse_policy(&(ex("org.policy.toml") + &destination_waiver("\"confidential\"")));
    let d = lapsed(&p);
    assert_eq!((d.outcome, tl(&d).as_str()), (Outcome::AllowWithTransform, "redact"), "{d:?}");
    // Unless the class is not waivable.
    let p = parse_policy(
        &(ex("org.policy.toml").replacen(
            "description = \"Customer and business data\"",
            "description = \"Customer and business data\"\nwaivable = false",
            1,
        ) + &destination_waiver("\"confidential\"")),
    );
    assert_eq!(lapsed(&p).outcome, Outcome::Deny);
}

#[test]
fn pr_policy_engine_3_a_deny_or_kill_limit_clears_the_transform_alternative() {
    // In transform mode a default deny can be replaced by a transform; an
    // exceeded deny limit cannot.
    let p = transform_org(&[CONF_CEILING], &us_redaction(TO_INTERNAL));
    let at = |p: &DataPolicy, n: u64| decide(p, &format!("{OTHER}{PII}{}counters = {{ distinct_entities = {n} }}", to("anthropic-us")));
    assert_eq!(at(&p, 10).outcome, Outcome::AllowWithTransform);
    let d = at(&p, 201);
    assert_eq!((d.outcome, d.would_be), (Outcome::Deny, Outcome::Deny));
    assert!(d.rules.iter().any(|r| r == "pii-entities-per-hour"), "{:?}", d.rules);
    let k = transform_org(&[CONF_CEILING, ("on_exceed = \"deny\"", "on_exceed = \"kill\"")], &us_redaction(TO_INTERNAL));
    assert_eq!(at(&k, 201).outcome, Outcome::Deny);
}

// ---------------------------------------------------------------------------
// Category-coverage gaps closed, failing closed (W1-19a)

/// One confidential part with an e-mail address, and one confidential part
/// that nothing gives a category: `pii` and `uncategorised`.
const PII_AND_UNCATEGORISED: &str = "parts = [{ label = \"Corp-Confidential\", detections = [{ detector = \"email\", count = 1 }] }, \
                                     { label = \"Corp-Confidential\" }]\n";

/// A flow that redacts confidential content for the EU model, inserted
/// before `[mode]`.
fn uncategorised_flow(match_cats: &str, transform_cats: &str) -> String {
    format!(
        "[[flow]]\nid = \"conf-uncategorised-to-eu-llm-redacted\"\n\
         match = {{ class = [\"confidential\"], categories = {match_cats}, destination = [\"openai-eu-gpt\"] }}\n\
         require = {{ retention = [\"zdr-contracted\"], jurisdictions = [\"eu\"] }}\n\
         transform = {{ kind = \"redact\", categories = {transform_cats} }}\n\
         outcome = \"allow-with-transform\"\n\n[mode]"
    )
}

/// The example org with every `(from, to)` replaced (each must occur).
fn org_edits(edits: &[(&str, &str)]) -> Box<DataPolicy> {
    let mut o = ex("org.policy.toml");
    for (from, to) in edits {
        assert!(o.contains(from), "the org example lacks {from:?}");
        o = o.replacen(from, to, 1);
    }
    parse_policy(&o)
}

#[test]
fn w1_19a_content_with_no_category_carries_uncategorised() {
    let p = org();
    let u = || vec![format::UNCATEGORISED_CATEGORY.to_string()];
    // A part nothing gives a category; a request without parts is one such part.
    assert_eq!(decide(&p, &format!("{PAYMENTS}parts = [{{ label = \"Corp-Confidential\" }}]\n{}", to("internal-llm"))).categories, u());
    assert_eq!(decide(&p, &format!("{PAYMENTS}{}", to("internal-llm"))).categories, u());
    // A part with a category does not carry it; a detector that adds nothing leaves it.
    assert_eq!(decide(&p, &format!("{PAYMENTS}{PII}{}", to("internal-llm"))).categories, vec!["pii".to_string()]);
    let phone = "parts = [{ label = \"Corp-Confidential\", detections = [{ detector = \"phone\", count = 1 }] }]\n";
    assert_eq!(decide(&p, &format!("{PAYMENTS}{phone}{}", to("internal-llm"))).categories, u());
    // Per part: the request carries the union over its parts.
    let d = decide(&p, &format!("{PAYMENTS}{PII_AND_UNCATEGORISED}{}", to("internal-llm")));
    assert_eq!(d.categories, vec!["pii".to_string(), "uncategorised".to_string()]);
    // The example org covers it to the internal model with a flow that names it (W1-19c).
    assert_eq!(d.outcome, Outcome::Allow);
    assert!(d.rules.iter().any(|r| r == "uncategorised-to-internal-model"), "{:?}", d.rules);
}

/// A part that no binding, label or detector gives a category.
const UNBOUND: &str = "{ role = \"user\" }";

#[test]
fn w1_19c_only_a_flow_that_names_uncategorised_covers_uncategorised_content() {
    // The owner's strict reading (2026-12-09): a flow without
    // match.categories matches uncategorised content but does not cover it.
    let any = sources_org("[[flow]]\nid = \"anything-to-internal\"\nmatch = { destination = [\"internal-llm\"] }\noutcome = \"allow\"\n");
    let ask = |p: &DataPolicy, parts: &str| decide(p, &format!("parts = [{parts}]\n{}", to("internal-llm")));
    let d = ask(&any, UNBOUND);
    assert_eq!(d.categories, vec![format::UNCATEGORISED_CATEGORY.to_string()]);
    assert_eq!((d.mode, d.outcome, d.would_be, d.rule()), (Mode::FailClosed, Outcome::Deny, Outcome::Deny, engine::DEFAULT_DENY));
    assert!(d.rules.iter().any(|r| r == "anything-to-internal"), "the flow matched: {:?}", d.rules);
    // A request without parts is uncategorised content as well.
    assert_eq!(decide(&any, &to("internal-llm")).outcome, Outcome::Deny);
    // Categorised content is still covered by the flow that names no categories.
    assert_eq!(ask(&any, FROM_CRM).outcome, Outcome::Allow);
    // Content of both kinds needs both covered.
    assert_eq!(ask(&any, &format!("{FROM_CRM}, {UNBOUND}")).outcome, Outcome::Deny);

    // A flow that names `uncategorised` covers it.
    let named = sources_org(
        "[[flow]]\nid = \"anything-to-internal\"\nmatch = { destination = [\"internal-llm\"] }\noutcome = \"allow\"\n\
         [[flow]]\nid = \"uncategorised-to-internal\"\nmatch = { categories = [\"uncategorised\"], destination = [\"internal-llm\"] }\n\
         outcome = \"allow\"\n",
    );
    assert_eq!(ask(&named, UNBOUND).outcome, Outcome::Allow);
    assert_eq!(ask(&named, &format!("{FROM_CRM}, {UNBOUND}")).outcome, Outcome::Allow);
    assert_eq!(decide(&named, &to("internal-llm")).outcome, Outcome::Allow);

    // A transform flow that names it in its match covers it when its
    // transform names it or no categories; not when the transform leaves it out.
    let transform = |t: &str| {
        sources_org(&format!(
            "[[flow]]\nid = \"uncategorised-redacted\"\nmatch = {{ categories = [\"uncategorised\"], destination = [\"internal-llm\"] }}\n\
             transform = {{ kind = \"redact\"{t} }}\noutcome = \"allow-with-transform\"\n"
        ))
    };
    assert_eq!(ask(&transform(""), UNBOUND).outcome, Outcome::AllowWithTransform);
    assert_eq!(ask(&transform(", categories = [\"uncategorised\"]"), UNBOUND).outcome, Outcome::AllowWithTransform);
    assert_eq!(ask(&transform(", categories = [\"customer-content\"]"), UNBOUND).outcome, Outcome::Deny);
    // A transform flow without match.categories does not cover it either.
    let unnamed = sources_org(
        "[[flow]]\nid = \"all-redacted\"\nmatch = { destination = [\"internal-llm\"] }\n\
         transform = { kind = \"redact\" }\noutcome = \"allow-with-transform\"\n",
    );
    assert_eq!(ask(&unnamed, UNBOUND).outcome, Outcome::Deny);
    assert_eq!(ask(&unnamed, FROM_CRM).outcome, Outcome::AllowWithTransform);
    // The coverage function the resolver shares says the same.
    let fl = &unnamed.file.flow[0];
    assert!(!engine::flow_covers(fl, Outcome::AllowWithTransform, format::UNCATEGORISED_CATEGORY));
    assert!(engine::flow_covers(fl, Outcome::AllowWithTransform, "customer-content"));
    assert!(engine::flow_covers(&named.file.flow[1], Outcome::Allow, format::UNCATEGORISED_CATEGORY));
}

#[test]
fn w1_19a_pii_beside_uncategorised_content_is_denied_unless_a_flow_names_uncategorised() {
    // The PII redaction alone used to decide the request (W1-18c open question 1).
    let d = decide(&org(), &format!("{PAYMENTS}{PII_AND_UNCATEGORISED}{}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.would_be, d.rule(), tl(&d).as_str()), (Outcome::Deny, Outcome::Deny, engine::DEFAULT_DENY, "none"));
    // Transform mode cannot replace that default deny with the PII redaction.
    let d = decide(&transform_org(&[], ""), &format!("{OTHER}{PII_AND_UNCATEGORISED}{}", to("openai-eu-gpt")));
    assert_eq!((d.mode, d.outcome, d.rule()), (Mode::Transform, Outcome::Deny, engine::DEFAULT_DENY));
    // A flow that matches uncategorised content but transforms only PII does not cover it.
    let p = org_with("[mode]", &uncategorised_flow("[\"uncategorised\"]", "[\"pii\"]"));
    assert_eq!(decide(&p, &format!("{PAYMENTS}{PII_AND_UNCATEGORISED}{}", to("openai-eu-gpt"))).outcome, Outcome::Deny);
    // A flow that names it, in its match and its transform, covers it. The
    // data leaves as `confidential`: a redaction lowers nothing that has no
    // category (P0Ab-1).
    let p = org_edits(&[
        ("[mode]", &uncategorised_flow("[\"uncategorised\"]", "[\"uncategorised\"]")),
        (
            "transform = { kind = \"redact\", categories = [\"pii\"] }\ndeclassifies_to = \"internal\"\n",
            "transform = { kind = \"redact\", categories = [\"pii\"] }\n",
        ),
    ]);
    let d = decide(&p, &format!("{PAYMENTS}{PII_AND_UNCATEGORISED}{}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.rule(), tl(&d).as_str()), (Outcome::AllowWithTransform, "conf-pii-to-eu-llm-redacted", "redact"));
    // A waiver grant that lists categories must list it too.
    let grant = "grant = { class = [\"confidential\"], destination = [\"anthropic-us\"], operation = [\"llm.chat\"], outcome = \"warn\" }";
    let waiver = |cats: &str| {
        let to_cats = format!(
            "grant = {{ class = [\"confidential\"], destination = [\"anthropic-us\"], operation = [\"llm.chat\"], categories = {cats}, outcome = \"warn\" }}"
        );
        org_edits(&[(grant, to_cats.as_str()), ("default = \"observe\"", "default = \"fail-closed\"")])
    };
    let ask = format!("{SUPPORT}{PII_AND_UNCATEGORISED}{}", to("anthropic-us"));
    assert_eq!(decide(&waiver("[\"pii\"]"), &ask).outcome, Outcome::Deny, "a grant for pii alone does not reach uncategorised content");
    assert_eq!(decide(&waiver("[\"pii\", \"uncategorised\"]"), &ask).outcome, Outcome::Warn);
}

/// A small org: two source bindings, both customer content, one destination
/// and the flows `extra` gives; fail-closed.
fn sources_org(extra: &str) -> Box<DataPolicy> {
    parse_policy(&format!(
        "schema_version = 2\nkind = \"aegisq-policy\"\nlevel = \"org\"\nname = \"Sources\"\ndefault_class = \"confidential\"\n\
         [categories]\nnames = [\"customer-content\"]\n\
         [[source]]\nid = \"crm\"\nmatch = {{ mcp_server = [\"crm\"] }}\nclass = \"confidential\"\ncategories = [\"customer-content\"]\n\
         [[source]]\nid = \"wiki\"\nmatch = {{ mcp_server = [\"wiki\"] }}\nclass = \"confidential\"\ncategories = [\"customer-content\"]\n\
         [[destination]]\nid = \"internal-llm\"\nkind = \"internal-model\"\nprovider = \"self-hosted\"\napi = \"openai-chat\"\n\
         deployments = [\"corp-llm-8b\"]\nendpoints = [\"llm.internal.corp.invalid:8443\"]\n\
         tls = {{ server_names = [\"llm.internal.corp.invalid\"] }}\nregion = \"eu-central\"\njurisdictions = [\"eu\"]\n\
         retention = \"days:0\"\ntraining_use = \"excluded-by-contract\"\ndeclared_by = \"Platform team\"\n\
         declared_on = 2026-11-30\nreview_by = 2027-11-30\n\
         {extra}\n[mode]\ndefault = \"fail-closed\"\n"
    ))
}

const FROM_CRM: &str = "{ source = { mcp_server = \"crm\" } }";
const FROM_WIKI: &str = "{ source = { mcp_server = \"wiki\" } }";

#[test]
fn w1_19a_a_request_mixing_a_matched_source_with_an_unmatched_one_is_denied() {
    let p = sources_org("[[flow]]\nid = \"crm-to-internal\"\nmatch = { source = [\"crm\"] }\noutcome = \"allow\"\n");
    let ask = |parts: &str| decide(&p, &format!("parts = [{parts}]\n{}", to("internal-llm")));
    assert_eq!(ask(FROM_CRM).outcome, Outcome::Allow);
    let d = ask(&format!("{FROM_CRM}, {FROM_WIKI}"));
    assert_eq!((d.mode, d.outcome, d.rule()), (Mode::FailClosed, Outcome::Deny, engine::DEFAULT_DENY));
    assert_eq!(ask(FROM_WIKI).outcome, Outcome::Deny, "no flow matches");
    // A flow for the other source covers it; so does one that names no source.
    let both = sources_org(
        "[[flow]]\nid = \"crm-to-internal\"\nmatch = { source = [\"crm\"] }\noutcome = \"allow\"\n\
         [[flow]]\nid = \"wiki-to-internal\"\nmatch = { source = [\"wiki\"] }\noutcome = \"warn\"\n",
    );
    let d = decide(&both, &format!("parts = [{FROM_CRM}, {FROM_WIKI}]\n{}", to("internal-llm")));
    assert_eq!((d.outcome, d.rule()), (Outcome::Warn, "wiki-to-internal"));
    let any = sources_org(
        "[[flow]]\nid = \"crm-to-internal\"\nmatch = { source = [\"crm\"] }\noutcome = \"allow\"\n\
         [[flow]]\nid = \"content-to-internal\"\nmatch = { categories = [\"customer-content\"] }\noutcome = \"allow\"\n",
    );
    assert_eq!(decide(&any, &format!("parts = [{FROM_CRM}, {FROM_WIKI}]\n{}", to("internal-llm"))).outcome, Outcome::Allow);
}

#[test]
fn w1_19a_every_detection_must_be_covered_as_well() {
    // Since W1-19e each detection is covered in a view of its own: the
    // part's provenance with what the detection adds. A flow that covers the
    // part's provenance matches every such view and covers the detection's
    // name, so what remains to cover is the categories a detection adds.
    let p = sources_org(
        "[[detector]]\nname = \"email\"\nraises_to = \"confidential\"\nadds = [\"customer-content\"]\n\
         [[detector]]\nname = \"phone\"\nraises_to = \"confidential\"\nadds = [\"customer-content\"]\n\
         [[flow]]\nid = \"uncategorised-to-internal\"\nmatch = { class = [\"confidential\"], categories = [\"uncategorised\"] }\noutcome = \"allow\"\n\
         [[flow]]\nid = \"email-to-internal\"\nmatch = { class = [\"confidential\"], categories = [\"customer-content\"], detected = [\"email\"] }\n\
         transform = { kind = \"redact\" }\noutcome = \"allow-with-transform\"\n",
    );
    let ask = |dets: &str| decide(&p, &format!("parts = [{{ detections = [{dets}] }}]\n{}", to("internal-llm")));
    assert_eq!(ask("").outcome, Outcome::Allow);
    let d = ask("{ detector = \"email\", count = 1 }");
    assert_eq!((d.outcome, tl(&d).as_str()), (Outcome::AllowWithTransform, "redact"));
    let d = ask("{ detector = \"email\", count = 1 }, { detector = \"phone\", count = 2 }");
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, engine::DEFAULT_DENY), "what the phone number adds is covered by no flow");
    // A detector that did not fire (count 0) is not a detection.
    assert_eq!(ask("{ detector = \"email\", count = 1 }, { detector = \"phone\", count = 0 }").outcome, Outcome::AllowWithTransform);
    // A flow keyed by the detection alone covers nothing of the part's own
    // provenance (W1-19e): without the flow for uncategorised content, the
    // e-mail detection cannot make the part pass.
    let p = sources_org(
        "[[flow]]\nid = \"email-to-internal\"\nmatch = { class = [\"confidential\"], categories = [\"uncategorised\"], detected = [\"email\"] }\n\
         transform = { kind = \"redact\" }\noutcome = \"allow-with-transform\"\n",
    );
    let d = decide(&p, &format!("parts = [{{ detections = [{{ detector = \"email\", count = 1 }}] }}]\n{}", to("internal-llm")));
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, engine::DEFAULT_DENY));
}

#[test]
fn w1_19a_uncategorised_is_reserved_in_declarations_bindings_and_detectors() {
    let o = ex("org.policy.toml");
    for (from, to) in [
        ("names = [\"pii\", ", "names = [\"uncategorised\", \"pii\", "),
        ("categories = [\"pci\"]", "categories = [\"pci\", \"uncategorised\"]"),
        ("adds = [\"pii\"]", "adds = [\"uncategorised\"]"),
    ] {
        assert!(o.contains(from), "{from}");
        let text = o.replacen(from, to, 1).replacen("detected_by = { pii = [\"email\"] }\n", "", 1);
        let Err(err) = format::parse(text.as_bytes()) else { panic!("{from} accepted") };
        let err = err.to_string();
        assert!(err.contains("uncategorised is built in"), "{err}");
    }
    // Flows (and limits and waiver grants) may name it.
    let p = org_with("[mode]", &uncategorised_flow("[\"uncategorised\"]", "[\"uncategorised\"]"));
    assert_eq!(p.file.flow.iter().filter(|f| f.id.starts_with("conf-uncategorised")).count(), 1);
}

// ---------------------------------------------------------------------------
// Waivers follow the strict reading (W1-19d)

/// The example org's `support-eval-anthropic-2027q1` grant, as written.
const EVAL_GRANT: &str =
    "grant = { class = [\"confidential\"], destination = [\"anthropic-us\"], operation = [\"llm.chat\"], outcome = \"warn\" }";

/// The example org with only its first evaluation waiver: the second, which
/// names `uncategorised`, made to name `source-code` instead.
fn without_uncategorised_waiver() -> Box<DataPolicy> {
    org_with("categories = [\"uncategorised\"], outcome = \"warn\"", "categories = [\"source-code\"], outcome = \"warn\"")
}

/// The example org with the first evaluation waiver granted for `cats`, and
/// the second one moved to another operation so that it never applies.
fn eval_waiver(cats: &str) -> Box<DataPolicy> {
    let to_cats = format!(
        "grant = {{ class = [\"confidential\"], destination = [\"anthropic-us\"], operation = [\"llm.chat\"], categories = {cats}, outcome = \"warn\" }}"
    );
    org_edits(&[
        (EVAL_GRANT, to_cats.as_str()),
        ("operation = [\"llm.chat\"], categories = [\"uncategorised\"]", "operation = [\"llm.embed\"], categories = [\"uncategorised\"]"),
    ])
}

#[test]
fn w1_19d_a_waiver_grant_without_categories_does_not_reach_uncategorised_content() {
    // The owner's choice (2026-12-13): waivers follow W1-19c. A grant that
    // leaves `categories` out reaches every category but `uncategorised`;
    // only a grant that names `uncategorised` reaches content that gets no
    // category.
    let support = "scope = { project = \"support\" }\n";
    let ask = |p: &DataPolicy, parts: &str| decide(p, &format!("{support}parts = [{parts}]\n{}", to("anthropic-us")));
    let id = |s: &str| vec![s.to_string()];

    // Only the grant without categories applies.
    let p = without_uncategorised_waiver();
    let d = ask(&p, UNBOUND);
    assert_eq!(d.categories, id(format::UNCATEGORISED_CATEGORY));
    // Denied by the example's evaluation rule, which the grant does not lift here.
    assert_eq!((d.would_be, d.rule(), d.waivers.clone()), (Outcome::Deny, "conf-to-anthropic-us-denied", Vec::<String>::new()), "{d:?}");
    // A request without parts is uncategorised content as well.
    assert_eq!(decide(&p, &format!("{support}{}", to("anthropic-us"))).would_be, Outcome::Deny);
    // Categorised content is still waived by it.
    let d = ask(&p, FROM_CRM_EXAMPLE);
    assert_eq!((d.would_be, d.waivers.clone()), (Outcome::Warn, id("support-eval-anthropic-2027q1")), "{d:?}");
    // Content of both kinds: the grant does not reach all of it.
    assert_eq!(ask(&p, &format!("{FROM_CRM_EXAMPLE}, {UNBOUND}")).would_be, Outcome::Deny);

    // The example org's second grant names `uncategorised`: it waives such content.
    let p = org();
    let d = ask(&p, UNBOUND);
    assert_eq!((d.would_be, d.waivers.clone()), (Outcome::Warn, id("support-eval-anthropic-uncategorised-2027q1")), "{d:?}");
    // A grant's list is all-of: neither grant reaches both kinds at once.
    assert_eq!(ask(&p, &format!("{FROM_CRM_EXAMPLE}, {UNBOUND}")).would_be, Outcome::Deny);

    // One grant that names every category of the request reaches it; one
    // that names `uncategorised` alone reaches only uncategorised content.
    let p = eval_waiver("[\"pii\", \"customer-content\", \"uncategorised\"]");
    assert_eq!(ask(&p, &format!("{FROM_CRM_EXAMPLE}, {UNBOUND}")).would_be, Outcome::Warn);
    assert_eq!(ask(&p, UNBOUND).would_be, Outcome::Warn);
    let p = eval_waiver("[\"uncategorised\"]");
    assert_eq!(ask(&p, UNBOUND).would_be, Outcome::Warn);
    assert_eq!(ask(&p, FROM_CRM_EXAMPLE).would_be, Outcome::Deny);
}

#[test]
fn w1_19d_mode_and_destination_waivers_follow_the_strict_reading_too() {
    // Every kind of waiver reaches a request through the same grant match.
    // A mode waiver without categories lowers payments' fail-closed for
    // categorised content only.
    let mode_waiver = |cats: &str| {
        parse_policy(&format!(
            "{}\n[[waiver]]\nid = \"payments-observe\"\nloosens = \"mode\"\n\
             grant = {{ class = [\"confidential\"]{cats}, mode = \"observe\" }}\nscope = {{ project = \"payments\" }}\n\
             approved_by = \"Example Approver\"\nreason = \"Synthetic example\"\ngranted_on = 2027-01-15\nuntil = 2027-03-31\n",
            ex("org.policy.toml")
        ))
    };
    let ask = |p: &DataPolicy, parts: &str| decide(p, &format!("{PAYMENTS}parts = [{parts}]\n{}", to("anthropic-us")));
    let p = mode_waiver("");
    let d = ask(&p, UNBOUND);
    assert_eq!((d.mode, d.outcome, d.waivers.clone()), (Mode::FailClosed, Outcome::Deny, Vec::<String>::new()), "{d:?}");
    let d = ask(&p, FROM_CRM_EXAMPLE);
    assert_eq!((d.mode, d.outcome), (Mode::Observe, Outcome::Allow), "{d:?}");
    let p = mode_waiver(", categories = [\"uncategorised\"]");
    let d = ask(&p, UNBOUND);
    assert_eq!((d.mode, d.outcome), (Mode::Observe, Outcome::Allow), "{d:?}");

    // A destination waiver without categories keeps a lapsed declaration
    // for categorised content only. With a redaction for uncategorised
    // content beside the PII one, both rest on openai-eu-gpt's retention,
    // which reads as unknown once its declaration lapses (2027-11-30).
    let lapsed = |p: &DataPolicy, parts: &str| {
        let c = case(&format!("{PAYMENTS}{parts}{}as_of = 2027-12-15", to("openai-eu-gpt")));
        engine::evaluate(p, &c.facts(AS_OF)).outcome
    };
    let conf = "parts = [{ label = \"Corp-Confidential\" }]\n";
    let base = ex("org.policy.toml").replacen("[mode]", &uncategorised_flow("[\"uncategorised\"]", "[\"uncategorised\"]"), 1);
    let dest_waiver = |cats: &str| {
        parse_policy(
            &(base.clone()
                + &destination_waiver("\"confidential\"")
                    .replace("destination = [\"openai-eu-gpt\"] }", &format!("destination = [\"openai-eu-gpt\"]{cats} }}"))),
        )
    };
    assert_eq!((lapsed(&parse_policy(&base), PII), lapsed(&parse_policy(&base), conf)), (Outcome::Deny, Outcome::Deny));
    let p = dest_waiver("");
    assert_eq!((lapsed(&p, PII), lapsed(&p, conf)), (Outcome::AllowWithTransform, Outcome::Deny));
    let p = dest_waiver(", categories = [\"uncategorised\"]");
    assert_eq!((lapsed(&p, PII), lapsed(&p, conf)), (Outcome::Deny, Outcome::AllowWithTransform));
}

/// A part from the example org's CRM binding: confidential, `pii` and
/// `customer-content`.
const FROM_CRM_EXAMPLE: &str = "{ role = \"user\", source = { mcp_server = \"crm\", tool = \"get_customer\" } }";

/// The example's PII redaction, and the same without lowering the class.
const PII_LOWERED: &str = "transform = { kind = \"redact\", categories = [\"pii\"] }\ndeclassifies_to = \"internal\"\n";
const PII_REDACTED: &str = "transform = { kind = \"redact\", categories = [\"pii\"] }\n";

#[test]
fn aq_02_a_detection_keeps_the_lower_class_transform() {
    // AQ-02: with a detection that raises the class, the request is decided
    // at each class from its provenance class up. Two allow-with-transform
    // decisions of equal restrictiveness used to resolve to the higher
    // class's alone, so the email detection below dropped the drop-field
    // the internal flow required. Both transforms now apply.
    let extra = "\n[[flow]]\nid = \"t-internal-dropfield\"\n\
                 match = { class = [\"internal\"], categories = [\"uncategorised\", \"pii\"], destination = [\"openai-eu-gpt\"] }\n\
                 transform = { kind = \"drop-field\" }\noutcome = \"allow-with-transform\"\n\
                 \n[[flow]]\nid = \"t-conf-uncat-redact\"\n\
                 match = { class = [\"confidential\"], categories = [\"uncategorised\"], destination = [\"openai-eu-gpt\"] }\n\
                 transform = { kind = \"redact\" }\noutcome = \"allow-with-transform\"\n\n[mode]";
    // Without `declassifies_to` at the example's own flow, which would need
    // the uncategorised text lowered too (P0Ab-1).
    let p = org_edits(&[("\n[mode]", extra), (PII_LOWERED, PII_REDACTED)]);
    let counters = "counters = { distinct_entities = 1 }\n";
    let plain = "parts = [{ label = \"Corp-Internal\" }]\n";
    let email = "parts = [{ label = \"Corp-Internal\", detections = [{ detector = \"email\", count = 1 }] }]\n";
    let d = decide(&p, &format!("{PAYMENTS}{counters}{}{plain}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, engine::transforms_label(&d.transforms)), (Outcome::AllowWithTransform, "drop-field".to_string()));
    let d = decide(&p, &format!("{PAYMENTS}{counters}{}{email}", to("openai-eu-gpt")));
    assert_eq!(d.outcome, Outcome::AllowWithTransform, "{:?}", d.rules);
    assert_eq!(engine::transforms_label(&d.transforms), "drop-field+redact");
    assert!(d.rules.iter().any(|r| r == "t-internal-dropfield"), "{:?}", d.rules);
}

#[test]
fn fp_1_a_detection_keeps_the_lower_class_transform_of_an_equal_reroute() {
    // FORMAL_POLICY_SPEC finding FP-1: as AQ-02, for reroutes. Both classes
    // reroute to internal-llm; at the internal class the target redacts, at
    // the confidential class it allows. The email detection raises the
    // class to confidential, and the reroute used to carry the confidential
    // decision's transforms alone, so the detection dropped the redaction.
    let extra = "\n[[flow]]\nid = \"t-int-reroute\"\n\
                 match = { class = [\"internal\"], destination = [\"openai-eu-gpt\"] }\noutcome = \"reroute\"\nreroute_to = \"internal-llm\"\n\
                 \n[[flow]]\nid = \"t-conf-reroute\"\n\
                 match = { class = [\"confidential\"], destination = [\"openai-eu-gpt\"] }\noutcome = \"reroute\"\nreroute_to = \"internal-llm\"\n\
                 \n[[flow]]\nid = \"t-int-target-redact\"\n\
                 match = { class = [\"internal\"], categories = [\"uncategorised\", \"pii\"], destination = [\"internal-llm\"] }\n\
                 transform = { kind = \"redact\" }\noutcome = \"allow-with-transform\"\n\n[mode]";
    let p = org_with("\n[mode]", extra);
    let plain = "parts = [{ label = \"Corp-Internal\" }]\n";
    let email = "parts = [{ label = \"Corp-Internal\", detections = [{ detector = \"email\", count = 1 }] }]\n";
    let d = decide(&p, &format!("{PAYMENTS}{}{plain}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.reroute_to.as_deref(), tl(&d).as_str()), (Outcome::Reroute, Some("internal-llm"), "redact"));
    let d = decide(&p, &format!("{PAYMENTS}{}{email}", to("openai-eu-gpt")));
    assert_eq!(d.class, Class::Confidential);
    assert_eq!((d.outcome, d.reroute_to.as_deref(), tl(&d).as_str()), (Outcome::Reroute, Some("internal-llm"), "redact"), "{:?}", d.rules);
    // A failing transform now denies the detected request as well.
    let d = decide(&p, &format!("{PAYMENTS}{}{email}transform_fails = true\n", to("openai-eu-gpt")));
    assert_eq!(d.outcome, Outcome::Deny, "{:?}", d.rules);
}

/// Two reroute flows for internal data to anthropic-us, to `first` and
/// then `second`.
fn two_reroutes(first: &str, second: &str) -> Box<DataPolicy> {
    let extra = format!(
        "\n[[flow]]\nid = \"r-a\"\nmatch = {{ class = [\"internal\"], destination = [\"anthropic-us\"] }}\noutcome = \"reroute\"\nreroute_to = \"{first}\"\n\
         \n[[flow]]\nid = \"r-b\"\nmatch = {{ class = [\"internal\"], destination = [\"anthropic-us\"] }}\noutcome = \"reroute\"\nreroute_to = \"{second}\"\n\n[mode]"
    );
    org_with("\n[mode]", &extra)
}

#[test]
fn fp_4_two_reroutes_to_different_targets_deny_whatever_their_order() {
    // FORMAL_POLICY_SPEC FP-4: the first matching reroute in file order used
    // to give the target. Now a conflict denies, as across classes.
    let plain = "parts = [{ label = \"Corp-Internal\" }]\n";
    let run = |p: &DataPolicy| decide(p, &format!("{PAYMENTS}{}{plain}", to("anthropic-us")));
    for (a, b) in [("internal-llm", "openai-eu-gpt"), ("openai-eu-gpt", "internal-llm")] {
        let d = run(&two_reroutes(a, b));
        assert_eq!((d.outcome, d.rule(), d.reroute_to.as_deref()), (Outcome::Deny, engine::REROUTE_FAILED, None), "{a} then {b}");
        assert!(d.rules.iter().any(|r| r == "r-a") && d.rules.iter().any(|r| r == "r-b"), "{:?}", d.rules);
    }
    // Two rules to the same target are no conflict.
    let d = run(&two_reroutes("internal-llm", "internal-llm"));
    assert_eq!((d.outcome, d.reroute_to.as_deref()), (Outcome::Reroute, Some("internal-llm")));
    // The conflict is a deny in observe mode's would_be too.
    let d = decide(&two_reroutes("internal-llm", "openai-eu-gpt"), &format!("{OTHER}{}{plain}", to("anthropic-us")));
    assert_eq!((d.outcome, d.would_be), (Outcome::Allow, Outcome::Deny));
}

#[test]
fn fp_4_conflicting_reroute_alternatives_do_not_replace_a_deny_in_transform_mode() {
    // A transformable deny, and two reroute rules that could stand in for it.
    let rules = |second: &str| {
        format!(
            "\n[[flow]]\nid = \"t-deny\"\nmatch = {{ class = [\"internal\"], destination = [\"anthropic-us\"] }}\ntransformable = true\noutcome = \"deny\"\n\
             \n[[flow]]\nid = \"t-r1\"\nmatch = {{ class = [\"internal\"], destination = [\"anthropic-us\"] }}\noutcome = \"reroute\"\nreroute_to = \"internal-llm\"\n\
             \n[[flow]]\nid = \"t-r2\"\nmatch = {{ class = [\"internal\"], destination = [\"anthropic-us\"] }}\noutcome = \"reroute\"\nreroute_to = \"{second}\"\n"
        )
    };
    let plain = "parts = [{ label = \"Corp-Internal\" }]\n";
    let run = |p: &DataPolicy| decide(p, &format!("{OTHER}{}{plain}", to("anthropic-us")));
    let d = run(&transform_org(&[], &rules("internal-llm")));
    assert_eq!((d.mode, d.outcome, d.reroute_to.as_deref()), (Mode::Transform, Outcome::Reroute, Some("internal-llm")));
    let d = run(&transform_org(&[], &rules("openai-eu-gpt")));
    assert_eq!((d.mode, d.outcome, d.rule()), (Mode::Transform, Outcome::Deny, "t-deny"));
}

#[test]
fn fp_4_a_reroute_limit_and_a_reroute_flow_to_different_targets_deny() {
    let extra = "\n[[flow]]\nid = \"r-a\"\nmatch = { class = [\"internal\"], destination = [\"anthropic-us\"] }\noutcome = \"reroute\"\nreroute_to = \"internal-llm\"\n\
                 \n[[limit]]\nid = \"l-r\"\nmatch = { destination = [\"anthropic-us\"] }\nwindow = \"1h\"\nmax_requests = 1\non_exceed = \"reroute\"\nreroute_to = \"TARGET\"\n\n[mode]";
    let plain = "parts = [{ label = \"Corp-Internal\" }]\n";
    let run = |target: &str, requests: u64| {
        let p = org_with("\n[mode]", &extra.replace("TARGET", target));
        decide(&p, &format!("{PAYMENTS}counters = {{ distinct_entities = 1, requests = {requests} }}\n{}{plain}", to("anthropic-us")))
    };
    let d = run("openai-eu-gpt", 5);
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, engine::REROUTE_FAILED), "{:?}", d.rules);
    assert!(d.rules.iter().any(|r| r == "l-r"), "{:?}", d.rules);
    let d = run("internal-llm", 5);
    assert_eq!((d.outcome, d.reroute_to.as_deref()), (Outcome::Reroute, Some("internal-llm")));
    let d = run("openai-eu-gpt", 0);
    assert_eq!((d.outcome, d.reroute_to.as_deref()), (Outcome::Reroute, Some("internal-llm")));
}

/// Counters that exceed no limit: the differential tests compare flows and
/// waivers, which the reference model decides without limits.
fn zero_counters() -> Counters {
    Counters { requests: Some(0), bytes: Some(0), distinct_entities: Some(0), tool_calls: Some(0) }
}

#[test]
fn aq_04_an_effect_must_be_expected_and_waivers_can_be() {
    // AQ-04: a case that expects allow-with-transform or reroute must state
    // the transform or the target, so it cannot pass on the outcome alone.
    let head = "schema_version = 1\n[[case]]\nid = \"a\"\noperation = \"llm.chat\"\ndestination = \"openai-eu-gpt\"\n";
    for (expect, why) in [
        ("expect = { outcome = \"allow-with-transform\" }", "needs expect.transform"),
        ("expect = { outcome = \"reroute\" }", "needs expect.reroute_to"),
        ("expect = { outcome = \"deny\", waivers = [\"not an id\"] }", "not a waiver id"),
    ] {
        let err = fixture::parse(format!("{head}{expect}\n").as_bytes()).unwrap_err().to_string();
        assert!(err.contains(why), "{expect}: {err}");
    }
    // `expect.waivers` is compared: a case that expects no waiver fails
    // when one decides it, and passes when it names it.
    let e = effective();
    let body = "id = \"w\"\nas_of = 2027-02-01\nscope = { project = \"support\" }\noperation = \"llm.chat\"\n\
                destination = \"anthropic-us\"\ncounters = { distinct_entities = 1 }\n\
                parts = [{ role = \"user\", source = { mcp_server = \"crm\", tool = \"get_customer\" } }]\n";
    let run_case = |waivers: &str| {
        let text = format!("schema_version = 1\n[[case]]\n{body}expect = {{ outcome = \"warn\", waivers = {waivers} }}\n");
        let fx = vec![("f".to_string(), fixture::parse(text.as_bytes()).unwrap())];
        run_with(&e, &fx, None, None).unwrap()
    };
    let r = run_case("[]");
    assert!(!r.passed && r.to_json().contains("waivers: expected none, got support-eval-anthropic-2027q1"), "{}", r.to_json());
    assert!(run_case("[\"support-eval-anthropic-2027q1\"]").passed);
}

#[test]
fn aq_04_expect_categories_is_checked_and_compared() {
    // AQ-04: the categories a decision was made for were never compared, so
    // a detector or taint change that moved a request into other categories
    // passed whenever the outcome stayed the same.
    let head = "schema_version = 1\n[[case]]\nid = \"a\"\noperation = \"llm.chat\"\ndestination = \"openai-eu-gpt\"\n";
    let err = fixture::parse(format!("{head}expect = {{ outcome = \"deny\", categories = [\"not a category\"] }}\n").as_bytes())
        .unwrap_err()
        .to_string();
    assert!(err.contains("expect.categories"), "{err}");

    let e = effective();
    let fx = vec![("support.fixtures.toml".to_string(), fixture::parse(ex("support.fixtures.toml").as_bytes()).unwrap())];
    let report: serde_json::Value = serde_json::from_str(&run_with(&e, &fx, None, None).unwrap().to_json()).unwrap();
    let case = report["cases"].as_array().unwrap().iter().find(|c| c["decision"]["categories"].as_array().is_some_and(|a| !a.is_empty()));
    let case = case.expect("an example case with categories");
    let id = case["id"].as_str().unwrap();
    let got: Vec<String> = case["decision"]["categories"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_string()).collect();
    let text = ex("support.fixtures.toml");

    // The same case expecting its own categories passes; expecting none, or
    // another, fails with both lists named.
    let with = |cats: &str| {
        let marker = format!("id = \"{id}\"");
        let start = text.find(&marker).unwrap();
        let at = start + text[start..].find("expect = {").unwrap() + "expect = {".len();
        let t = format!("{} categories = {cats},{}", &text[..at], &text[at..]);
        let fx = vec![("f".to_string(), fixture::parse(t.as_bytes()).unwrap())];
        run_with(&e, &fx, None, None).unwrap()
    };
    let own = format!("[{}]", got.iter().rev().map(|c| format!("\"{c}\"")).collect::<Vec<_>>().join(", "));
    assert!(with(&own).passed, "{}", with(&own).to_json());
    let r = with("[]");
    assert!(!r.passed && r.to_json().contains(&format!("categories: expected none, got {}", got.join(", "))), "{}", r.to_json());
    assert!(!with("[\"another\"]").passed);
}

#[test]
fn aq_04_the_baseline_sees_a_change_of_waiver_rule_or_class_with_the_same_outcome() {
    // AQ-04: the baseline used to compare outcome, would_be, target and
    // transform only, so a decision that a waiver started to make, or that a
    // different rule made, passed `--fail-on-change` unnoticed.
    let e = effective();
    let fx = vec![("support.fixtures.toml".to_string(), fixture::parse(ex("support.fixtures.toml").as_bytes()).unwrap())];
    let json = run_with(&e, &fx, None, None).unwrap().to_json();
    let mut v: serde_json::Value = serde_json::from_str(&json).unwrap();
    for field in ["waivers", "rules", "effective_class", "mode", "categories"] {
        let mut b = v.clone();
        let d = &mut b["cases"][0]["decision"];
        assert!(d.get(field).is_some(), "the report records {field}");
        d[field] = match field {
            "waivers" => serde_json::json!(["a-waiver-the-baseline-did-not-have"]),
            "rules" => serde_json::json!(["another-rule"]),
            "effective_class" => serde_json::json!("restricted"),
            "categories" => serde_json::json!(["a-category-the-baseline-did-not-have"]),
            _ => serde_json::json!("observe"),
        };
        let r = run_with(&e, &fx, Some(b.to_string().as_bytes()), Some(FailOnChange::Loosening)).unwrap();
        assert!(r.change_gate_failed(), "{field}: {}", r.to_json());
    }
    // A baseline written before these fields existed is still read; the
    // fields it lacks are not compared.
    for c in v["cases"].as_array_mut().unwrap() {
        let d = c["decision"].as_object_mut().unwrap();
        for field in ["waivers", "rules", "effective_class", "mode", "categories"] {
            d.remove(field);
        }
    }
    let r = run_with(&e, &fx, Some(v.to_string().as_bytes()), Some(FailOnChange::Any)).unwrap();
    assert!(!r.change_gate_failed(), "{}", r.to_json());
}

// ---------------------------------------------------------------------------
// FP-2: a waiver reaches only what a rule addresses (owner's table, 2026-12-20)

/// The example org with a wiki source beside the CRM, an evaluation rule
/// for CRM records only (by source, for the CRM's categories), a card
/// detector and an allow grant: the scenario of the owner's FP-2 report.
fn crm_wiki_org() -> Box<DataPolicy> {
    org_edits(&[
        (
            "[[detector]]\nname = \"email\"",
            "[[source]]\nid = \"wiki-pages\"\nmatch = { mcp_server = [\"wiki\"] }\nclass = \"confidential\"\n\
             categories = [\"customer-content\"]\n\n\
             [[detector]]\nname = \"payment-card\"\nraises_to = \"confidential\"\nadds = [\"pci\"]\n\n\
             [[detector]]\nname = \"email\"",
        ),
        (
            "match = { class = [\"confidential\"], categories = [\"pii\", \"pci\", \"source-code\", \"customer-content\", \"uncategorised\"], destination = [\"anthropic-us\"] }",
            "match = { class = [\"confidential\"], source = [\"crm-customers\"], categories = [\"pii\", \"customer-content\"], destination = [\"anthropic-us\"] }",
        ),
        (
            "grant = { class = [\"confidential\"], destination = [\"anthropic-us\"], operation = [\"llm.chat\"], outcome = \"warn\" }",
            "grant = { class = [\"confidential\"], destination = [\"anthropic-us\"], operation = [\"llm.chat\"], outcome = \"allow\" }",
        ),
    ])
}

#[test]
fn fp_2_a_waiver_never_reaches_a_source_or_view_no_rule_addresses() {
    let p = crm_wiki_org();
    const CRM_PART: &str = "{ source = { mcp_server = \"crm\", tool = \"get_customer\" } }";
    const WIKI_PART: &str = "{ source = { mcp_server = \"wiki\", tool = \"get_page\" } }";
    const CRM_CARD: &str =
        "{ source = { mcp_server = \"crm\", tool = \"get_customer\" }, detections = [{ detector = \"payment-card\", count = 1 }] }";
    let ask = |parts: &str, as_of: &str| {
        let c = case(&format!("{SUPPORT}parts = [{parts}]\n{}as_of = {as_of}", to("anthropic-us")));
        engine::evaluate(&p, &c.facts(AS_OF))
    };
    let lifted = vec!["support-eval-anthropic-2027q1".to_string()];
    let none: Vec<String> = Vec::new();
    // CRM records alone: the rule addresses them and the waiver lifts its deny.
    let d = ask(CRM_PART, "2027-02-01");
    assert_eq!((d.would_be, d.waivers.clone()), (Outcome::Allow, lifted), "{d:?}");
    assert!(d.rules.iter().any(|r| r == "conf-to-anthropic-us-denied"), "{d:?}");
    // Wiki pages alone: no rule addresses them; the default deny stands.
    for (parts, what) in [
        (WIKI_PART, "wiki only"),
        (&format!("{CRM_PART}, {WIKI_PART}") as &str, "CRM and wiki"),
        (&format!("{WIKI_PART}, {CRM_PART}") as &str, "wiki and CRM"),
        (CRM_CARD, "CRM with a card number the rule does not address"),
    ] {
        let d = ask(parts, "2027-02-01");
        assert_eq!((d.would_be, d.waivers.clone()), (Outcome::Deny, none.clone()), "{what}: {d:?}");
    }
    // After the waiver lapses, nothing is lifted, wiki or CRM.
    for parts in [WIKI_PART, CRM_PART] {
        let d = ask(parts, "2027-04-01");
        assert_eq!((d.would_be, d.waivers.clone()), (Outcome::Deny, none.clone()), "{d:?}");
    }
}

/// `text` with every `[[waiver]]` entry taken out.
fn without_waivers(text: &str) -> String {
    let mut t: toml::Table = text.parse().unwrap();
    t.remove("waiver");
    toml::to_string(&t).unwrap()
}

#[test]
fn property_a_waiver_never_lifts_a_default_deny() {
    // Proposed invariant (FORMAL_POLICY_SPEC I-17; the owner's I-15): a
    // waiver loosens what a rule decides, so a request that the policy
    // without its waivers leaves to the default deny (no flow matches, or
    // some source, category or detection of a part is covered by none) is
    // lifted by no flow waiver. Checked on its own terms, apart from the
    // reference model, which could share a wrong reading with the engine.
    let waivers = generated_waivers();
    // The example's evaluation deny taken out: its grants then fall on
    // default-deny cells, the shape of the FP-2 report.
    let no_eval = (
        "match = { class = [\"confidential\"], categories = [\"pii\", \"pci\", \"source-code\", \"customer-content\", \"uncategorised\"], destination = [\"anthropic-us\"] }",
        "match = { class = [\"confidential\"], source = [\"crm-customers\"], categories = [\"pii\", \"customer-content\"], destination = [\"anthropic-us\"] }",
    );
    let texts = [
        ex("org.policy.toml") + &waivers,
        transform_text(&[no_eval], &waivers),
        transform_text(&[no_eval, TRANSFORMING_TARGET], &(SOURCE_RULES.to_string() + &waivers)),
        transform_text(&[NO_UNCATEGORISED_OUT, NO_UNCATEGORISED_INTERNAL], &(SOURCE_CODE_RULES.to_string() + &waivers)),
    ];
    let mut g = Lcg(0x5eed_0f02);
    let (mut defaults, mut tempted) = (0, 0);
    for (n, text) in texts.iter().enumerate() {
        let (p, bare) = (parse_policy(text), parse_policy(&without_waivers(text)));
        let flow_waivers: std::collections::BTreeSet<&str> =
            p.file.waiver.iter().filter(|w| w.loosens == format::Loosens::Flow).map(|w| w.id.as_str()).collect();
        assert!(!flow_waivers.is_empty() && bare.file.waiver.is_empty());
        for i in 0..6_000 {
            let mut f = gen_facts(&mut g);
            f.scope = Scope {
                project: [Some("support"), Some("payments"), None][g.below(3)].map(String::from),
                env: g.chance(2).then(|| "prod".into()),
            };
            if g.chance(2) {
                f.as_of = [date!(2027 - 01 - 20), date!(2027 - 02 - 15), date!(2027 - 06 - 01), date!(2027 - 12 - 15)][g.below(4)];
            }
            let b = engine::evaluate(&bare, &f);
            if b.rule() != engine::DEFAULT_DENY {
                continue;
            }
            defaults += 1;
            let d = engine::evaluate(&p, &f);
            let lifted: Vec<&String> = d.waivers.iter().filter(|w| flow_waivers.contains(w.as_str())).collect();
            assert!(lifted.is_empty(), "policy {n}, case {i}: a flow waiver lifted a default deny\nwaived {d:?}\nbare {b:?}\nfacts {f:?}");
            // Without a destination waiver, nothing else differs either.
            if d.waivers.is_empty() {
                assert_eq!((d.would_be, d.rule()), (b.would_be, b.rule()), "policy {n}, case {i}: {f:?}");
            }
            // A flow waiver in force and in scope whose grant matches the
            // request's class, destination and operation: the cases the
            // invariant is about.
            let dest = p.destination(&f.destination);
            let c = engine::classified(&p, &f);
            let hit = p.file.waiver.iter().any(|w| {
                w.loosens == format::Loosens::Flow
                    && w.granted_on.0 <= f.as_of
                    && f.as_of <= w.until.0
                    && w.scope.as_ref().is_none_or(|s| s.project.is_none() || s.project == f.scope.project)
                    && w.grant.class.as_ref().is_none_or(|l| l.contains(&c.class))
                    && dest.is_some_and(|dest| {
                        w.grant
                            .destination
                            .as_ref()
                            .is_none_or(|l| l.iter().any(|x| *x == dest.id || (x == "*external" && dest.is_external())))
                    })
                    && w.grant.operation.as_ref().is_none_or(|l| l.contains(&f.operation))
            });
            if hit {
                tempted += 1;
            }
        }
    }
    assert!(defaults >= 3_000, "default denies checked: {defaults}");
    assert!(tempted >= 300, "default denies a flow waiver's grant matched on class, destination and operation: {tempted}");
}

// ---------------------------------------------------------------------------
// AQ-02(b), Option B: obligations per part (owner's decision, 2026-12-20)

const COUNTED: &str = "counters = { distinct_entities = 1, requests = 1, bytes = 1, tool_calls = 1 }\n";
const CRM_PART: &str = "{ source = { mcp_server = \"crm\", tool = \"get_customer\" } }";
const PERSON_PART: &str = "{ source = { mcp_server = \"directory\", tool = \"get_person\" } }";

fn obligation(part: usize, kind: format::TransformKind, cats: &[&str], flows: &[&str]) -> engine::Obligation {
    engine::Obligation {
        part,
        kind,
        categories: Some(cats.iter().map(|c| c.to_string()).collect()),
        flows: flows.iter().map(|f| f.to_string()).collect(),
    }
}

#[test]
fn aq_02b_each_part_carries_only_the_transforms_its_own_flows_require() {
    // A customer record and a staff record to the EU model: both are
    // redacted for PII, only the customer record has customer content
    // dropped. Before Option B the decision said `drop-field+redact` for the
    // request as a whole, and a gateway could not tell which part to drop
    // fields from.
    let d = decide(&org(), &format!("{PAYMENTS}parts = [{CRM_PART}, {PERSON_PART}]\n{}{COUNTED}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, tl(&d).as_str()), (Outcome::AllowWithTransform, "drop-field+redact"), "{d:?}");
    use format::TransformKind::{DropField, Redact};
    assert_eq!(
        d.obligations,
        vec![
            obligation(0, DropField, &["customer-content"], &["conf-customer-content-to-eu-llm-dropped"]),
            obligation(0, Redact, &["pii"], &["conf-pii-to-eu-llm-redacted"]),
            obligation(1, Redact, &["pii"], &["conf-pii-to-eu-llm-redacted"]),
        ],
        "{d:?}"
    );
    // Observe and warn carry no transform, so no obligation either.
    let d = decide(&org(), &format!("{OTHER}parts = [{CRM_PART}, {PERSON_PART}]\n{}{COUNTED}", to("openai-eu-gpt")));
    assert!(d.obligations.is_empty() && d.transforms.is_empty(), "{d:?}");
}

#[test]
fn aq_02b_a_transform_flow_that_holds_on_no_part_does_not_apply() {
    // A transform flow that matches the request only through the union of
    // its parts (customer content from one part, the staff directory from
    // another) holds on no single part, so its redaction would apply
    // nowhere. Under AQ-02(b) as first built, the request was denied
    // (`aegisq.transform-failed`, proposed invariant I-20); one more part or
    // detection that met the flow on its own then lifted the deny, against
    // I-3 and I-22 (FORMAL_POLICY_SPEC FP-6). Since the owner's option (a)
    // of 2026-12-21, such a flow does not apply: the pair is decided by the
    // other flows, as each part alone is.
    let p = org_with(
        "# Customer records carry customer content as well as PII",
        "[[flow]]\nid = \"conf-content-from-directory-redacted\"\n\
         match = { class = [\"confidential\"], categories = [\"customer-content\"], source = [\"directory-people\"], destination = [\"openai-eu-gpt\"] }\n\
         transform = { kind = \"redact\" }\noutcome = \"allow-with-transform\"\n\n\
         # Customer records carry customer content as well as PII",
    );
    let both = decide(&p, &format!("{PAYMENTS}parts = [{CRM_PART}, {PERSON_PART}]\n{}{COUNTED}", to("openai-eu-gpt")));
    assert_ne!(both.rule(), engine::TRANSFORM_FAILED, "{both:?}");
    assert!(!both.rules.iter().any(|r| r == "conf-content-from-directory-redacted"), "{both:?}");
    assert_eq!(both.outcome, Outcome::AllowWithTransform, "{both:?}");
    // Each part alone: the flow does not match, and the request is decided as before.
    for part in [CRM_PART, PERSON_PART] {
        let d = decide(&p, &format!("{PAYMENTS}parts = [{part}]\n{}{COUNTED}", to("openai-eu-gpt")));
        assert_eq!(d.outcome, Outcome::AllowWithTransform, "{d:?}");
        assert!(!d.rules.iter().any(|r| r == "conf-content-from-directory-redacted"), "{d:?}");
        // The pair carries at least what each part alone requires.
        assert!(
            engine::combine_transforms(both.transforms.iter().chain(d.transforms.iter()).copied()) == both.transforms,
            "{both:?} {d:?}"
        );
    }
}

#[test]
fn fp_5_adding_a_part_of_a_higher_class_never_loosens_the_decision() {
    // Staff chat is internal personal data, for which this org has no rule
    // to the EU model (its public/internal allow is narrowed to public): a
    // default deny. Adding a customer record raised the request to
    // confidential, where the PII redaction and the content drop cover
    // every part, so before FP-5 the pair was allowed with a transform. The
    // request is now decided at internal too, and the deny stands.
    let p = org_edits(&[
        (
            "match = { class = [\"public\", \"internal\"], destination = [\"*external\"] }",
            "match = { class = [\"public\"], destination = [\"*external\"] }",
        ),
        (
            "[[detector]]\nname = \"email\"",
            "[[source]]\nid = \"staff-chat\"\nmatch = { mcp_server = [\"chat\"] }\nclass = \"internal\"\ncategories = [\"pii\"]\n\n\
             [[detector]]\nname = \"email\"",
        ),
    ]);
    let chat = "{ source = { mcp_server = \"chat\", tool = \"history\" } }";
    let ask = |parts: &str| decide(&p, &format!("{PAYMENTS}parts = [{parts}]\n{}{COUNTED}", to("openai-eu-gpt")));
    assert_eq!(ask(chat).rule(), engine::DEFAULT_DENY);
    assert_eq!(ask(CRM_PART).outcome, Outcome::AllowWithTransform);
    for parts in [format!("{chat}, {CRM_PART}"), format!("{CRM_PART}, {chat}")] {
        let d = ask(&parts);
        assert_eq!((d.outcome, d.would_be, d.class), (Outcome::Deny, Outcome::Deny, Class::Confidential), "{d:?}");
    }
}

#[test]
fn aq_02b_the_baseline_ranks_a_narrowed_obligation_as_a_loosening() {
    // Proposed invariant I-21 (the owner's I-19): a policy change that only
    // narrows what a transform applies to (here the PII redaction from every
    // category of the part to `pii`) keeps the outcome, the transform label
    // and the rules; before AQ-02(b) the baseline did not see it.
    let narrow = org();
    let wide = org_with("transform = { kind = \"redact\", categories = [\"pii\"] }", "transform = { kind = \"redact\" }");
    let text = format!(
        "schema_version = 1\n[[case]]\nid = \"two-records-to-eu\"\n{PAYMENTS}parts = [{CRM_PART}, {PERSON_PART}]\n{}{COUNTED}\
         expect = {{ outcome = \"allow-with-transform\", transform = \"drop-field+redact\" }}\n",
        to("openai-eu-gpt")
    );
    let fx = vec![("f.toml".to_string(), fixture::parse(text.as_bytes()).unwrap())];
    let json = |p: &DataPolicy| run_with(p, &fx, None, None).unwrap().to_json();
    let change = |before: &DataPolicy, after: &DataPolicy| {
        let r = run_with(after, &fx, Some(json(before).as_bytes()), Some(FailOnChange::Loosening)).unwrap();
        assert!(r.cases.iter().all(|c| c.passed), "{}", r.to_json());
        let b = r.baseline.clone().unwrap();
        (b.changes.iter().map(|c| c.change).collect::<Vec<_>>(), r.change_gate_failed())
    };
    assert_eq!(change(&narrow, &wide), (vec![replay::ChangeKind::Tightening], false));
    assert_eq!(change(&wide, &narrow), (vec![replay::ChangeKind::Loosening], true));
    assert_eq!(change(&narrow, &narrow), (vec![], false));
    // A baseline written before obligations were recorded does not compare them.
    let mut v: serde_json::Value = serde_json::from_str(&json(&wide)).unwrap();
    v["cases"][0]["decision"].as_object_mut().unwrap().remove("obligations");
    let r = run_with(&narrow, &fx, Some(v.to_string().as_bytes()), Some(FailOnChange::Any)).unwrap();
    assert!(!r.change_gate_failed(), "{}", r.to_json());
}

/// I-24: rerouting keeps every mandatory protection of the original
/// destination. Customer records bound for the EU model, under a policy that
/// also reroutes customer content to the internal model: the internal
/// model's flow requires nothing, and the request still carries the
/// drop-field and redaction the EU model's flows require, as obligations on
/// the part naming those flows.
#[test]
fn i_24_a_reroute_carries_the_protections_of_the_original_destination() {
    use aegisq_policy::data::format::TransformKind;
    let p = parse_policy(&format!(
        "{}\n[[flow]]\nid = \"conf-customer-content-stays-internal\"\n\
         match = {{ class = [\"confidential\"], categories = [\"customer-content\"], destination = [\"openai-eu-gpt\"] }}\n\
         outcome = \"reroute\"\nreroute_to = \"internal-llm\"\n",
        ex("org.policy.toml")
    ));
    let d = decide(&p, &format!("{PAYMENTS}{CRM}{}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.reroute_to.as_deref()), (Outcome::Reroute, Some("internal-llm")), "{:?}", d.rules);
    assert_eq!(tl(&d), "drop-field+redact");
    for (kind, flow) in
        [(TransformKind::DropField, "conf-customer-content-to-eu-llm-dropped"), (TransformKind::Redact, "conf-pii-to-eu-llm-redacted")]
    {
        let o = d.obligations.iter().find(|o| o.kind == kind).unwrap_or_else(|| panic!("{kind:?}: {:?}", d.obligations));
        assert_eq!(o.part, 0, "{o:?}");
        assert!(o.flows.iter().any(|f| f == flow), "{o:?}");
    }
    // Card data carries nothing: no flow of the EU model protects it.
    let d = decide(&p, &format!("{PAYMENTS}{CARDS}{}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, tl(&d).as_str()), (Outcome::Reroute, "none"));
    // A carried transform that fails denies the reroute.
    let d = decide(&p, &format!("{PAYMENTS}{CRM}{}transform_fails = true\n", to("openai-eu-gpt")));
    assert_eq!(d.outcome, Outcome::Deny, "{:?}", d.rules);
}

#[test]
fn a_built_in_deny_drops_a_transform_mode_alternative() {
    // In transform mode the redaction would stand in for the class-ceiling
    // deny of PII to anthropic-us (see the test above). A kill switch with
    // no fallback reroute for anthropic-us is a built-in deny: it must
    // clear that alternative, so the request is denied, not transformed
    // (mutation testing: `Stage::clear_effects` replaced with `()`).
    let p = transform_org(&[CONF_CEILING], &us_redaction(TO_INTERNAL));
    let d = decide(&p, &format!("{OTHER}{PII}{}", to("anthropic-us")));
    assert_eq!((d.mode, d.outcome), (Mode::Transform, Outcome::AllowWithTransform));
    let d = decide(&p, &format!("{OTHER}{PII}{}kill_switch = [\"anthropic-us\"]", to("anthropic-us")));
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, engine::KILL_SWITCH), "{d:?}");
    assert!(d.transforms.is_empty() && d.reroute_to.is_none(), "{d:?}");
}

// ---------------------------------------------------------------------------
// Mutation-testing survivors (engine.rs, 2026-12-21; docs/MUTATION_TESTING.md)

/// An org waiver: `loosens`, its `grant` and `scope` (each without braces),
/// in force on [`AS_OF`].
fn waiver(id: &str, loosens: &str, grant: &str, scope: &str) -> String {
    format!(
        "\n[[waiver]]\nid = \"{id}\"\nloosens = \"{loosens}\"\ngrant = {{ {grant} }}\nscope = {{ {scope} }}\n\
         approved_by = \"Example Approver\"\nreason = \"Synthetic example\"\ngranted_on = 2027-01-15\nuntil = 2027-03-31\n"
    )
}

#[test]
fn a_limit_waiver_waives_only_its_own_limit_in_its_own_scope() {
    // engine.rs:1184 `&&` → `||`: any limit waiver would waive every limit,
    // in or out of its scope.
    let over = |p: &DataPolicy, counters: &str| decide(p, &format!("{PAYMENTS}{CRM}{}counters = {{ {counters} }}", to("openai-eu-gpt")));
    let pii = "distinct_entities = 201, requests = 1";
    let raise = |scope: &str| waiver("pii-limit-raised", "limit", "limit = \"pii-entities-per-hour\"", scope);
    let p = parse_policy(&(ex("org.policy.toml") + &raise("project = \"payments\"")));
    let d = over(&p, pii);
    assert_eq!((d.outcome, d.waivers.clone()), (Outcome::AllowWithTransform, vec!["pii-limit-raised".to_string()]), "{d:?}");
    // Out of its scope.
    let p = parse_policy(&(ex("org.policy.toml") + &raise("project = \"support\"")));
    let d = over(&p, pii);
    assert_eq!((d.outcome, d.rule(), d.waivers.len()), (Outcome::Deny, "pii-entities-per-hour", 0), "{d:?}");
    // A waiver of another limit.
    let requests = "\n[[limit]]\nid = \"requests-per-hour\"\nmatch = { destination = [\"*external\"] }\nwindow = \"1h\"\n\
                    max_requests = 1000\non_exceed = \"warn\"\n";
    let other = waiver("requests-raised", "limit", "limit = \"requests-per-hour\"", "project = \"payments\"");
    let p = parse_policy(&(ex("org.policy.toml") + requests + &other));
    let d = over(&p, pii);
    assert_eq!((d.outcome, d.rule(), d.waivers.len()), (Outcome::Deny, "pii-entities-per-hour", 0), "{d:?}");
}

#[test]
fn a_reroute_limit_reroutes_to_its_own_target() {
    // engine.rs:1209 `==` → `!=`: the limit's target was dropped.
    let p = org_with("on_exceed = \"deny\"", "on_exceed = \"reroute\"\nreroute_to = \"internal-llm\"");
    let d = decide(&p, &format!("{PAYMENTS}{CRM}{}counters = {{ distinct_entities = 201 }}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.reroute_to.as_deref(), d.rule()), (Outcome::Reroute, Some("internal-llm"), "pii-entities-per-hour"), "{d:?}");
}

#[test]
fn a_mode_scope_applies_only_to_the_env_class_and_destination_it_names() {
    // engine.rs:1321-1323 `==` → `!=`: a scope applied everywhere but where it names.
    let scoped = |s: &str| {
        org_with("scopes = [{ project = \"payments\", mode = \"fail-closed\" }]", &format!("scopes = [{{ {s}, mode = \"fail-closed\" }}]"))
    };
    let mode = |p: &DataPolicy, body: String| decide(p, &body).mode;
    let p = scoped("env = \"prod\"");
    let in_env = |env: &str| format!("scope = {{ project = \"other\", env = \"{env}\" }}\n{CRM}{}", to("anthropic-us"));
    assert_eq!((mode(&p, in_env("prod")), mode(&p, in_env("dev"))), (Mode::FailClosed, Mode::Observe));
    let p = scoped("class = \"restricted\"");
    let with = |parts: &str| format!("{OTHER}{parts}{}", to("anthropic-us"));
    assert_eq!((mode(&p, with(CARDS)), mode(&p, with(CRM))), (Mode::FailClosed, Mode::Observe));
    let p = scoped("destination = \"anthropic-us\"");
    let at = |dest: &str| format!("{OTHER}{CRM}{}", to(dest));
    assert_eq!((mode(&p, at("anthropic-us")), mode(&p, at("openai-eu-gpt"))), (Mode::FailClosed, Mode::Observe));
}

#[test]
fn a_mode_waiver_that_does_not_lower_the_mode_is_not_exercised() {
    // engine.rs:1337 `<` → `<=`: a grant of the mode in force was recorded
    // as a waiver that decided the request.
    let grant = |m: &str| waiver("payments-mode", "mode", &format!("class = [\"confidential\"], mode = \"{m}\""), "project = \"payments\"");
    let ask = |p: &DataPolicy| decide(p, &format!("{PAYMENTS}{CRM}{}", to("anthropic-us")));
    let d = ask(&parse_policy(&(ex("org.policy.toml") + &grant("fail-closed"))));
    assert_eq!((d.mode, d.waivers.len()), (Mode::FailClosed, 0), "{d:?}");
    let d = ask(&parse_policy(&(ex("org.policy.toml") + &grant("warn"))));
    assert_eq!((d.mode, d.waivers.clone()), (Mode::Warn, vec!["payments-mode".to_string()]), "{d:?}");
}

#[test]
fn two_classes_rerouted_to_different_targets_deny_and_keep_both_rules() {
    // engine.rs:1428 `!=` → `==`: the higher class's rules were dropped from
    // the reroute-failed decision. Each target accepts the request at both
    // classes (F1), so that only their difference denies.
    let extra = "\n[[destination]]\nid = \"internal-llm-2\"\nkind = \"internal-model\"\nprovider = \"self-hosted\"\napi = \"openai-chat\"\n\
                 deployments = [\"corp-llm-8b\"]\nendpoints = [\"llm2.internal.corp.invalid:8443\"]\n\
                 tls = { server_names = [\"llm2.internal.corp.invalid\"] }\nregion = \"eu-central\"\njurisdictions = [\"eu\"]\n\
                 retention = \"days:0\"\ntraining_use = \"excluded-by-contract\"\ndeclared_by = \"Platform team\"\n\
                 declared_on = 2026-11-30\nreview_by = 2027-11-30\n\
                 \n[[flow]]\nid = \"t-any-to-2\"\nmatch = { categories = [\"pii\", \"uncategorised\"], destination = [\"internal-llm-2\"] }\noutcome = \"allow\"\n\
                 \n[[flow]]\nid = \"t-int-reroute\"\n\
                 match = { class = [\"internal\"], destination = [\"openai-eu-gpt\"] }\noutcome = \"reroute\"\nreroute_to = \"internal-llm-2\"\n\
                 \n[[flow]]\nid = \"t-conf-reroute\"\n\
                 match = { class = [\"confidential\"], destination = [\"openai-eu-gpt\"] }\noutcome = \"reroute\"\nreroute_to = \"internal-llm\"\n\n[mode]";
    let p = org_with("\n[mode]", extra);
    let email = "parts = [{ label = \"Corp-Internal\", detections = [{ detector = \"email\", count = 1 }] }]\n";
    let d = decide(&p, &format!("{PAYMENTS}{}{email}", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.rule(), d.reroute_to.clone()), (Outcome::Deny, engine::REROUTE_FAILED, None), "{:?}", d.rules);
    for r in ["t-int-reroute", "t-conf-reroute"] {
        assert!(d.rules.iter().any(|x| x == r), "{r}: {:?}", d.rules);
    }
}

#[test]
fn two_classes_transformed_keep_the_higher_class_left() {
    // engine.rs:1434 `>` → `==` / `<`: the merged decision must keep the
    // higher of the two classes' effective classes.
    let flows = |kind: &str, conf_declassify: &str| {
        format!(
            "\n[[flow]]\nid = \"t-internal-dropfield\"\n\
             match = {{ class = [\"internal\"], categories = [\"uncategorised\", \"pii\"], destination = [\"openai-eu-gpt\"] }}\n\
             transform = {{ kind = \"drop-field\" }}\noutcome = \"allow-with-transform\"\n\
             \n[[flow]]\nid = \"t-conf-uncat-redact\"\n\
             match = {{ class = [\"confidential\"], categories = [\"uncategorised\"], destination = [\"openai-eu-gpt\"] }}\n\
             transform = {{ kind = \"{kind}\" }}\n{conf_declassify}outcome = \"allow-with-transform\"\n\n[mode]"
        )
    };
    let email = "parts = [{ label = \"Corp-Internal\", detections = [{ detector = \"email\", count = 1 }] }]\n";
    let ask = |p: &DataPolicy| decide(p, &format!("{PAYMENTS}{}{email}", to("openai-eu-gpt")));
    // The confidential decision stays confidential: it is left.
    let d = ask(&org_edits(&[("\n[mode]", &flows("redact", "")), (PII_LOWERED, PII_REDACTED)]));
    assert_eq!((d.outcome, d.class, d.effective_class), (Outcome::AllowWithTransform, Class::Confidential, Class::Confidential));
    // The confidential decision declassifies to public, the internal one
    // does not declassify: internal is left.
    let text = ex("org.policy.toml").replacen("declassifies_to = \"internal\"", "declassifies_to = \"public\"", 1).replacen(
        "\n[mode]",
        &flows("drop-field", "declassifies_to = \"public\"\n"),
        1,
    );
    let d = ask(&parse_policy(&text));
    assert_eq!((d.outcome, d.class, d.effective_class), (Outcome::AllowWithTransform, Class::Confidential, Class::Internal), "{d:?}");
}

#[test]
fn a_kill_switch_fallback_never_reroutes_a_denied_request_and_keeps_its_rules() {
    let p = org();
    // engine.rs:1487 `&&` → `||`: a request the flows deny was rerouted by
    // the fallback, and the default `deny` fallback was tried as a target.
    let conf = "parts = [{ label = \"Corp-Confidential\" }]\n";
    let d = decide(&p, &format!("{PAYMENTS}{conf}{}kill_switch = [\"openai-eu-gpt\"]", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.rule(), d.reroute_to.clone()), (Outcome::Deny, engine::KILL_SWITCH, None), "{:?}", d.rules);
    let d = decide(&p, &format!("{PAYMENTS}{}kill_switch = [\"anthropic-us\"]", to("anthropic-us")));
    assert!(!d.rules.iter().any(|r| r == engine::REROUTE_FAILED), "{:?}", d.rules);
    // engine.rs:1499 `!=` → `==`: the fallback reroute kept only the kill switch.
    let d = decide(&p, &format!("{PAYMENTS}{CRM}{}kill_switch = [\"openai-eu-gpt\"]", to("openai-eu-gpt")));
    assert_eq!((d.outcome, d.rule()), (Outcome::Reroute, engine::KILL_SWITCH));
    for r in ["conf-pii-to-eu-llm-redacted", "anything-to-internal-model"] {
        assert!(d.rules.iter().any(|x| x == r), "{r}: {:?}", d.rules);
    }
}

#[test]
fn a_reroute_declassifies_only_as_far_as_both_sides_take_it() {
    // engine.rs:1114 `&&` → `||` (a flow without a transform counted as a
    // protection, so nothing was declassified) and engine.rs:1260/1261
    // (`take_target` match arms deleted).
    let reroute = "\n[[flow]]\nid = \"conf-customer-content-stays-internal\"\n\
                   match = { class = [\"confidential\"], categories = [\"customer-content\"], destination = [\"openai-eu-gpt\"] }\n\
                   outcome = \"reroute\"\nreroute_to = \"internal-llm\"\n";
    let ask = |p: &DataPolicy| decide(p, &format!("{PAYMENTS}{CRM}{}", to("openai-eu-gpt")));
    // A target without transforms: the original destination's
    // declassifying protections decide.
    let d = ask(&parse_policy(&(ex("org.policy.toml") + reroute)));
    assert_eq!((d.outcome, tl(&d).as_str(), d.effective_class), (Outcome::Reroute, "drop-field+redact", Class::Internal), "{d:?}");
    // A target that transforms without declassifying: nothing is.
    let d = ask(&parse_policy(&transform_text(&[TRANSFORMING_TARGET], reroute)));
    assert_eq!((d.outcome, d.effective_class), (Outcome::Reroute, Class::Confidential), "{d:?}");
    // A target that declassifies further, to public: the higher class
    // left, internal, stands.
    let to_public = (
        TRANSFORMING_TARGET.0,
        "match = { destination = [\"internal-llm\"] }\ntransform = { kind = \"drop-field\" }\n\
                     declassifies_to = \"public\"\noutcome = \"allow-with-transform\"",
    );
    let d = ask(&parse_policy(&transform_text(&[to_public], reroute)));
    assert_eq!((d.outcome, d.effective_class), (Outcome::Reroute, Class::Internal), "{d:?}");
}

// ---------------------------------------------------------------------------
// Waiver order (FORMAL_POLICY_SPEC S-8.7; the owner's decision of 2026-12-22):
// among equally permissive grants the first applicable waiver in file order
// is recorded. The order decides attribution, never authorisation.

/// `d` without the two fields that attribute it to waivers.
fn unattributed(d: &Decision) -> Decision {
    Decision { waivers: Vec::new(), exercised: Default::default(), ..d.clone() }
}

/// The reference model's decision for a request the engine also decides.
fn reference_of(p: &DataPolicy, f: &Facts) -> resolve::ReferenceDecision {
    let c = engine::classified(p, f);
    let scope = resolve::ReferenceScope { project: f.scope.project.as_deref(), env: f.scope.env.as_deref() };
    resolve::reference_decision_parts(p, c.lowest_class, c.class, &reference_parts(&c), &f.destination, f.operation, f.as_of, Some(scope))
}

#[test]
fn among_equal_flow_grants_the_first_applicable_waiver_in_the_file_is_recorded() {
    // engine.rs:1142 and resolve.rs:1336 `<` → `<=` recorded the last one.
    // The ids sort against the file order, so sorting cannot pass for it.
    let grant = |o: &str| format!("class = [\"confidential\"], destination = [\"openai-eu-gpt\"], outcome = \"{o}\"");
    let here = "project = \"payments\"";
    let facts = case(&format!("{PAYMENTS}{PII}{}", to("openai-eu-gpt"))).facts(AS_OF);
    let base = parse_policy(&ex("org.policy.toml"));
    assert_eq!(engine::evaluate(&base, &facts).outcome, Outcome::AllowWithTransform);
    let ask = |waivers: &[&String]| {
        let text = waivers.iter().fold(ex("org.policy.toml"), |t, w| t + w);
        let p = parse_policy(&text);
        let (d, r) = (engine::evaluate(&p, &facts), reference_of(&p, &facts));
        assert_eq!((d.outcome, &d.waivers), (r.outcome, &r.waivers), "engine and reference model\n{text}");
        d
    };
    let ids = |d: &Decision| d.waivers.clone();
    let (z, a) = (waiver("z-warn", "flow", &grant("warn"), here), waiver("a-warn", "flow", &grant("warn"), here));
    let (za, az) = (ask(&[&z, &a]), ask(&[&a, &z]));
    assert_eq!((ids(&za), ids(&az)), (vec!["z-warn".to_string()], vec!["a-warn".to_string()]));
    assert_eq!(za.outcome, Outcome::Warn);
    assert_eq!(unattributed(&za), unattributed(&az));
    // Only the recorded one counts as exercised.
    assert!(
        za.exercised.contains(engine::Kind::Waiver, "z-warn") && !za.exercised.contains(engine::Kind::Waiver, "a-warn"),
        "{:?}",
        za.exercised
    );
    // "First applicable": one out of scope is passed over wherever it is.
    let elsewhere = waiver("z-elsewhere", "flow", &grant("warn"), "project = \"support\"");
    for order in [[&elsewhere, &a], [&a, &elsewhere]] {
        let d = ask(&order);
        assert_eq!((d.outcome, ids(&d)), (Outcome::Warn, vec!["a-warn".to_string()]));
    }
    // A more permissive grant wins from any position: order breaks ties only.
    let allow = waiver("m-allow", "flow", &grant("allow"), here);
    for order in [[&allow, &z, &a], [&z, &allow, &a], [&z, &a, &allow]] {
        let d = ask(&order);
        assert_eq!((d.outcome, ids(&d)), (Outcome::Allow, vec!["m-allow".to_string()]));
    }
}

#[test]
fn property_the_order_of_waivers_never_changes_an_authorisation() {
    // Every kind of waiver, with ties, over requests with limits, kill
    // switches, credentials and lapsed declarations: reversing or rotating
    // the waivers changes no field of the engine's decision but those that
    // attribute it, and nothing but `waivers` in the reference model's.
    let twin = |id: &str, loosens: &str, grant: &str| {
        waiver(id, loosens, grant, "").replacen("scope = {  }\n", "", 1).replacen("granted_on = 2027-01-15", "granted_on = 2027-01-05", 1)
    };
    let extra = [
        twin("eu-warn-twin", "flow", "class = [\"confidential\"], destination = [\"openai-eu-gpt\"], outcome = \"warn\""),
        twin(
            "eu-allow",
            "flow",
            "class = [\"confidential\"], destination = [\"openai-eu-gpt\"], operation = [\"llm.embed\"], outcome = \"allow\"",
        ),
        twin(
            "eu-allow-twin",
            "flow",
            "class = [\"confidential\"], destination = [\"*external\"], operation = [\"llm.embed\"], outcome = \"allow\"",
        ),
        twin("mode-observe", "mode", "class = [\"confidential\"], mode = \"observe\""),
        twin("mode-observe-twin", "mode", "class = [\"internal\", \"confidential\"], mode = \"observe\""),
        twin("mode-warn", "mode", "class = [\"public\", \"internal\", \"confidential\"], mode = \"warn\""),
        twin("pii-limit", "limit", "limit = \"pii-entities-per-hour\""),
        twin("pii-limit-twin", "limit", "class = [\"confidential\"], limit = \"pii-entities-per-hour\""),
    ];
    let generated = generated_waivers();
    let mut waivers: Vec<String> = generated.split("\n[[waiver]]").skip(1).map(|w| format!("\n[[waiver]]{w}")).collect();
    waivers.extend(extra);
    let projects = [Some("support"), Some("payments"), None];
    let mut recorded = std::collections::BTreeSet::new();
    let mut g = Lcg(0x5eed_1336);
    let (mut compared, mut waived, mut reattributed, mut model) = (0, 0, 0, 0);
    for org in [ex("org.policy.toml"), transform_text(&[TRANSFORMING_TARGET], SOURCE_RULES)] {
        let build = |ws: &[String]| parse_policy(&(org.clone() + &ws.concat()));
        let p = build(&waivers);
        let mut orders = [waivers.clone(), waivers.clone()];
        orders[0].reverse();
        orders[1].rotate_left(waivers.len() / 2);
        let permuted: Vec<_> = orders.iter().map(|o| build(o)).collect();
        for _ in 0..15_000 {
            let mut f = gen_facts(&mut g);
            f.scope = Scope { project: projects[g.below(3)].map(String::from), env: g.chance(2).then(|| "prod".to_string()) };
            f.counters = zero_counters();
            f.counters.distinct_entities = Some([0, 201][g.below(2)]);
            let (d, r) = (engine::evaluate(&p, &f), reference_of(&p, &f));
            for q in &permuted {
                let (e, s) = (engine::evaluate(q, &f), reference_of(q, &f));
                assert_eq!(unattributed(&d), unattributed(&e), "facts {f:?}\nbefore {d:?}\nafter {e:?}");
                assert_eq!((r.outcome, &r.transforms, &r.reroute_to), (s.outcome, &s.transforms, &s.reroute_to), "facts {f:?}");
                assert_eq!((d.waivers.is_empty(), r.waivers.is_empty()), (e.waivers.is_empty(), s.waivers.is_empty()), "facts {f:?}");
                reattributed += usize::from(d.waivers != e.waivers);
                recorded.extend(e.waivers.iter().cloned());
                model += usize::from(r.waivers != s.waivers);
            }
            compared += 1;
            recorded.extend(d.waivers.iter().cloned());
            waived += usize::from(!d.waivers.is_empty());
        }
    }
    // The comparison met decisions waivers lowered, and ties in both.
    assert!(compared >= 30_000 && waived >= 500, "{compared} {waived}");
    assert!(reattributed >= 250 && model >= 100, "{reattributed} {model}");
    // Both of each tied pair were recorded, so each kind that is recorded
    // by id (flow, mode and limit) met its tie.
    for id in
        ["eu-warn-eval", "eu-warn-twin", "eu-allow", "eu-allow-twin", "mode-observe", "mode-observe-twin", "pii-limit", "pii-limit-twin"]
    {
        assert!(recorded.contains(id), "{id} was never recorded: {recorded:?}");
    }
}

// ---------------------------------------------------------------------------
// The review of 2026-12-23: replay (F10, F16), fixtures (F11, F13), cost (F14)

/// One allow-all rule per outcome text, at one external destination, with
/// the mode given: a small policy whose every part a test can edit.
fn small_policy(mode: &str, flows: &str) -> Box<DataPolicy> {
    let dest = |id: &str, kind: &str| {
        format!(
            "[[destination]]\nid = \"{id}\"\nkind = \"{kind}\"\nprovider = \"p\"\napi = \"openai-chat\"\ndeployments = [\"m\"]\n\
             endpoints = [\"{id}.corp.invalid:443\"]\ntls = {{ server_names = [\"{id}.corp.invalid\"] }}\nregion = \"eu\"\n\
             jurisdictions = [\"eu\"]\nretention = \"zdr-contracted\"\ntraining_use = \"excluded-by-contract\"\ndeclared_by = \"T\"\n\
             declared_on = 2026-11-30\nreview_by = 2027-11-30\n"
        )
    };
    parse_policy(&format!(
        "schema_version = 2\nkind = \"aegisq-policy\"\nlevel = \"org\"\nname = \"Small\"\ndefault_class = \"confidential\"\n\
         [class.public]\ndescription = \"p\"\n[class.internal]\ndescription = \"i\"\n[class.confidential]\ndescription = \"c\"\n\
         [class.restricted]\ndescription = \"r\"\n[categories]\nnames = [\"a\"]\n{}{}{}{flows}[mode]\ndefault = \"{mode}\"\n",
        dest("ext", "llm"),
        dest("evil", "llm"),
        dest("int", "internal-model"),
    ))
}

const ANY_CATEGORY: &str = "categories = [\"a\", \"uncategorised\"]";

fn small_flow(id: &str, dest: &str, rest: &str) -> String {
    format!("[[flow]]\nid = \"{id}\"\nmatch = {{ destination = [\"{dest}\"], {ANY_CATEGORY} }}\n{rest}\n")
}

/// The changes between two policies for one request to `ext`, and whether
/// the loosening gate fails.
fn changes(before: &DataPolicy, after: &DataPolicy) -> (Vec<replay::ChangeKind>, bool) {
    let text = format!("schema_version = 1\n[[case]]\nid = \"c\"\n{}{COUNTED}expect = {{ outcome = \"deny\" }}\n", to("ext"));
    let fx = vec![("f.toml".to_string(), fixture::parse(text.as_bytes()).unwrap())];
    let base = run_with(before, &fx, None, None).unwrap().to_json();
    let r = run_with(after, &fx, Some(base.as_bytes()), Some(FailOnChange::Loosening)).unwrap();
    (r.baseline.as_ref().unwrap().changes.iter().map(|c| c.change).collect(), r.change_gate_failed())
}

#[test]
fn f10_a_change_that_loses_a_protection_is_not_a_tightening() {
    let kind = |k: &str| format!("outcome = \"allow-with-transform\"\ntransform = {{ kind = \"{k}\" }}");
    let redact = small_flow("r", "ext", &kind("redact"));
    let drop = small_flow("d", "ext", &kind("drop-field"));
    let deny = small_flow("t", "ext", "outcome = \"deny\"\ntransformable = true");
    let to_dest = |id: &str| small_flow("go", "ext", &format!("outcome = \"reroute\"\nreroute_to = \"{id}\""));
    let targets = small_flow("ok-int", "int", "outcome = \"allow\"") + &small_flow("ok-evil", "evil", "outcome = \"allow\"");
    let allow = small_flow("al", "ext", "outcome = \"allow\"");
    let p = |mode: &str, flows: &[&str]| small_policy(mode, &(flows.concat() + &targets));
    let gated = |k: replay::ChangeKind| (vec![k], true);
    use replay::ChangeKind::{Changed, Tightening};

    // (a) drop-field is lost while would_be rises to deny.
    assert_eq!(changes(&p("transform", &[&redact, &drop]), &p("transform", &[&redact, &deny])), gated(Changed));
    // (b) The reroute moves to an external destination in the same way.
    assert_eq!(changes(&p("transform", &[&to_dest("int")]), &p("transform", &[&to_dest("evil"), &deny])), gated(Changed));
    // The mode is lowered: enforced as before, but the deny would now stand.
    assert_eq!(changes(&p("fail-closed", &[&allow]), &p("observe", &[&deny])), gated(Changed));
    // A redaction becomes a reroute to an external destination without one.
    let bare = small_flow("go", "ext", "outcome = \"reroute\"\nreroute_to = \"evil\"");
    assert_eq!(changes(&p("fail-closed", &[&redact]), &p("fail-closed", &[&bare])), gated(Changed));
    // In observe and warn the target and the transform are not in the
    // decision: they are compared as what would be done.
    for mode in ["observe", "warn"] {
        assert_eq!(changes(&p(mode, &[&to_dest("int")]), &p(mode, &[&to_dest("evil")])), gated(Changed), "{mode}");
        let other = small_flow("r", "ext", &kind("drop-field"));
        assert_eq!(changes(&p(mode, &[&redact]), &p(mode, &[&other])), gated(Changed), "{mode}");
    }
    // Controls: these only get stricter.
    let stricter = (vec![Tightening], false);
    assert_eq!(changes(&p("transform", &[&redact]), &p("transform", &[&redact, &deny])), stricter);
    assert_eq!(changes(&p("fail-closed", &[&redact]), &p("fail-closed", &[&redact, &deny])), stricter);
    assert_eq!(changes(&p("warn", &[&allow]), &p("fail-closed", &[&deny])), stricter);
    assert_eq!(changes(&p("transform", &[&redact]), &p("transform", &[&redact])), (vec![], false));
}

#[test]
fn f16_coverage_keeps_a_flow_and_a_limit_of_one_id_apart() {
    let limit = "[[limit]]\nid = \"a\"\nmatch = {}\nwindow = \"1h\"\nmax_requests = 5\non_exceed = \"deny\"\n";
    let p = small_policy("fail-closed", &(small_flow("a", "ext", "outcome = \"allow\"") + limit));
    let covered = |requests: u32| {
        let text = format!(
            "schema_version = 1\n[[case]]\nid = \"c\"\n{}counters = {{ requests = {requests}, distinct_entities = 1 }}\nexpect = {{ outcome = \"deny\" }}\n",
            to("ext")
        );
        let fx = vec![("f.toml".to_string(), fixture::parse(text.as_bytes()).unwrap())];
        let r = run_with(&p, &fx, None, None).unwrap();
        let v: serde_json::Value = serde_json::from_str(&r.to_json()).unwrap();
        let items = v["coverage"]["items"].as_array().unwrap().clone();
        let is = |kind: &str| items.iter().find(|i| i["kind"] == kind && i["id"] == "a").unwrap()["exercised"].as_bool().unwrap();
        (is("flow"), is("limit"))
    };
    assert_eq!(covered(1), (true, false));
    assert_eq!(covered(6), (true, true));
}

#[test]
fn r3_9_free_text_in_a_baseline_is_refused_not_copied() {
    let e = effective();
    let fx = vec![("f".to_string(), fixture::parse(ex("support.fixtures.toml").as_bytes()).unwrap())];
    let json = run_with(&e, &fx, None, None).unwrap().to_json();
    let text = "CANARY <b> free text\n";
    for (field, value) in [
        ("rules", serde_json::json!([text])),
        ("waivers", serde_json::json!([text])),
        ("categories", serde_json::json!([text])),
        ("reroute_to", serde_json::json!(text)),
        ("would_be_effects", serde_json::json!({ "reroute_to": [text], "obligations": [] })),
    ] {
        let mut v: serde_json::Value = serde_json::from_str(&json).unwrap();
        v["cases"][0]["decision"][field] = value;
        let err = run_with(&e, &fx, Some(v.to_string().as_bytes()), None).unwrap_err();
        assert!(matches!(err, ReplayError::Baseline(_)) && !err.to_string().contains("CANARY"), "{field}: {err}");
    }
}

/// Common forms of real credentials that the review found accepted. Every
/// value is assembled here, and none is a key of anything.
fn more_samples() -> Vec<String> {
    let a = |c: char, n: usize| std::iter::repeat_n(c, n).collect::<String>();
    let (dash, word) = (a('-', 5), format!("pass{}", "word"));
    vec![
        format!("{dash}BEGIN PGP PRIVATE {} BLOCK{dash}", "KEY"),
        format!("PuTTY-User-{}-File-3: ssh-ed25519", "Key"),
        format!("AGE-SECRET-{}-1{}", "KEY", a('Q', 58)),
        format!("npm{}{}", '_', a('n', 36)),
        format!("sk{}test_{}", '_', a('t', 24)),
        format!("sk{}or-v1-{}", '-', a('o', 32)),
        format!("ya{}.{}", 29, a('y', 30)),
        format!("S{}.{}.{}", 'G', a('s', 22), a('g', 40)),
        format!("hv{}.{}", 's', a('h', 24)),
        format!("py{}-AgE{}", "pi", a('p', 24)),
        format!("dop{}v1_{}", '_', a('d', 64)),
        format!("xa{}-1-{}", "pp", a('x', 24)),
        format!("GOC{}-{}", "SPX", a('c', 28)),
        format!("Account{}={}==", "Key", a('k', 60)),
        format!("aws_secret_access_{} = {}", "key", a('w', 40)),
        format!("Authorization: {} {}", "Basic", a('b', 24)),
        format!("redis://:{}@db.invalid", "pw-sample"),
        format!("{{\"{word}\": \"{}\"}}", a('j', 12)),
        format!("{{\"api_{}\":\"{}\"}}", "key", a('j', 12)),
        format!("db_{word} = {}", a('e', 12)),
        format!("DB_{}: {}", word.to_uppercase(), a('m', 12)),
        // A zero-width space inside a known form.
        format!("{dash}BEGIN EC PRI\u{200b}VATE {}{dash}", "KEY"),
    ]
}

#[test]
fn f13_common_credential_forms_are_refused_in_a_text_and_in_a_comment() {
    for secret in more_samples() {
        assert!(!fixture::credential_shapes(&secret).is_empty(), "{secret:?}");
        let quoted = serde_json::to_string(&secret).unwrap();
        let text = format!(
            "schema_version = 1\n[[case]]\nid = \"leaky\"\n{}parts = [{{ text = {quoted} }}]\nexpect = {{ outcome = \"deny\" }}\n",
            to("x")
        );
        for text in [text, format!("schema_version = 1\n# {secret}\n")] {
            let err = fixture::parse(text.as_bytes()).unwrap_err();
            assert!(matches!(err, FixtureError::Credential(_)), "{secret:?}: {err}");
            let run: String = secret.chars().rev().take(10).collect::<Vec<_>>().into_iter().rev().collect();
            assert!(!err.to_string().contains(&run), "{err}");
        }
    }
    // Policy words, a class in a label map and a digest are not credentials.
    let digest = "ab".repeat(32);
    for fine in
        ["\"Secret\" = \"restricted\"", "secret = \"confidential\"", "https://host.invalid:443/a@b", &format!("sha256 = \"{digest}\"")]
    {
        assert!(fixture::credential_shapes(fine).is_empty(), "{fine:?}: {:?}", fixture::credential_shapes(fine));
    }
}

/// Forms the second review found accepted, each assembled from repeated
/// letters or digits.
fn missed_samples() -> Vec<String> {
    let a = |c: char, n: usize| std::iter::repeat_n(c, n).collect::<String>();
    let ghp = format!("p_{}", a('b', 36));
    let mut out = vec![
        format!("AB{}{}", "IA", a('Q', 16)),
        format!("gl{}-{}", "dt", a('c', 20)),
        format!("gl{}-{}", "rt", a('c', 20)),
        format!("wh{}_{}", "sec", a('d', 32)),
        format!("S{}{}", "K", a('0', 32)),
        format!("shp{}_{}", "at", a('e', 32)),
        format!("da{}{}", "pi", a('a', 32)),
        format!("dckr_{}_{}", "pat", a('f', 27)),
        format!("xox{}-1-{}", "e", a('g', 20)),
        format!("ATA{}{}", "TT3x", a('h', 40)),
        format!("x{}-{}", "ai", a('i', 80)),
        format!("https://store.invalid/c?sv=2026&si{}={}%3D", "g", a('j', 43)),
        format!("{}:A{}{}", a('1', 10), "A", a('k', 33)),
        format!("ey{}.{}.{}.{}.{}", a('J', 12), "", a('l', 16), a('m', 24), a('n', 22)),
        format!("---- {} SSH2 ENCRYPTED PRIVATE {} ----", "BEGIN", "KEY"),
        format!("postgres://{}:{}@db.invalid/x", "u", "ab/cdef"),
        // The first bytes of an OpenSSH and of four DER private keys.
        format!("b3BlbnNzaC1r{}AAAA", "ZXktdjEA"),
        format!("MIIEvQIBADAN{}{}", "BgkqhkiG9w0BAQEFAASC", a('A', 20)),
        format!("MIGHAgEAMBMG{}{}", "ByqGSM49AgEG", a('A', 20)),
        format!("MC4CAQAwBQYD{}{}", "K2VwBCIEI", a('A', 20)),
        format!("MHcCAQEE{}{}", "I", a('A', 30)),
    ];
    let v = a('s', 12);
    for name in ["secret_key", "token", "passphrase", "encryption_key", "refresh_token", "aws_session_token", "dbPassword", "accessToken"] {
        out.push(format!("{name}={v}"));
    }
    out.push(format!("'pass{}' => '{v}'", "word"));
    out.push(format!("<{0}>{v}</{0}>", "password"));
    out.push(format!("pass{} := \"{v}\"", "word"));
    // Characters that show as nothing, and a letter in full width.
    for hidden in "\u{180e}\u{61c}\u{202e}\u{2066}\u{fe0f}\u{fe00}\u{34f}\u{e0041}\u{200b}".chars() {
        out.push(format!("gh{}{hidden}{}", &ghp[..12], &ghp[12..]));
    }
    out.push(format!("\u{ff47}h{ghp}"));
    out
}

#[test]
fn u10b_10_the_forms_the_second_review_missed_are_refused() {
    for secret in missed_samples() {
        assert!(!fixture::credential_shapes(&secret).is_empty(), "{secret:?}");
        let quoted = serde_json::to_string(&secret).unwrap();
        let text = format!(
            "schema_version = 1\n[[case]]\nid = \"leaky\"\n{}parts = [{{ text = {quoted} }}]\nexpect = {{ outcome = \"deny\" }}\n",
            to("x")
        );
        let err = fixture::parse(text.as_bytes()).unwrap_err();
        assert!(matches!(err, FixtureError::Credential(_)), "{secret:?}: {err}");
        assert_no_substring(&err.to_string(), &secret.replace("ssssssss", ""));
    }
    for fine in [
        "https://host.invalid:443/a@b",
        "https://host.invalid:443/@scope/name",
        "max_tokens = 100000000",
        "tokens: 100000000",
        "credential_ref = \"openai-eu-prod\"",
        "MII is how many DER files start",
        "label = \"Caf\u{e9} \u{2764}\u{fe0f}\"",
        "the token is refused",
        "x-ai: noindex",
        "12345678:AA short",
    ] {
        assert!(fixture::credential_shapes(fine).is_empty(), "{fine:?}: {:?}", fixture::credential_shapes(fine));
    }
}

#[test]
fn u10b_10_looking_for_credentials_is_linear_in_the_text() {
    // One pattern after another, each repeated over the largest fixture.
    let size = fixture::MAX_FIXTURE_BYTES;
    for unit in ["eyJaaaaaaaaaaaa.", "x://a:b/", "password", "MII", "\u{fe0f}a", "a:", "[?&]sig=", "1234567890:AA", "token => "] {
        let text = unit.repeat(size / unit.len());
        let start = std::time::Instant::now();
        let _ = fixture::credential_shapes(&text);
        // About a tenth of a second each in a debug build.
        assert!(start.elapsed().as_secs() < 20, "{unit:?}: {:?}", start.elapsed());
    }
}

#[test]
fn f11_a_fixture_error_repeats_no_part_of_a_value_with_quotes_in_it() {
    let marker = "CANARYq9Zs3cr3t";
    let base = format!("schema_version = 1\n[[case]]\nid = \"a\"\n{}expect = {{ outcome = \"deny\" }}\n", to("x"));
    for q in ["\\\"", "`", "'", "\\\\", "\\\", expected ", "`, expected `", ", there are no "] {
        let value = format!("pw{q}{marker}{q}x");
        for text in [
            format!("{base}transform_fails = \"{value}\"\n"),
            format!("{base}drift = [\"{value}\"]\n"),
            format!("{base}\"k{value}\" = 1\n"),
            format!("{base}counters = {{ requests = \"{value}\" }}\n"),
            base.replace("llm.chat", &value),
        ] {
            let err = fixture::parse(text.as_bytes()).unwrap_err().to_string();
            assert!(!err.to_lowercase().contains("canary") && !err.contains("s3cr3t"), "{q}: {err}");
        }
    }
    // A case whose id is itself the match is named by its number.
    let token = format!("ghp_{}", "Zq7k3m9x2wCanaryTok".repeat(2));
    let err = fixture::parse(base.replace("\"a\"", &format!("\"{token}\"")).as_bytes()).unwrap_err().to_string();
    assert!(err.contains("case number 1") && err.contains("provider-api-key"), "{err}");
    assert_no_substring(&err, &token);
}

#[test]
fn f14_many_globs_and_parts_are_decided_in_bounded_time() {
    // The review's input: 20 bindings of 256 patterns each and 400 parts did
    // not finish in 50 seconds, since every pattern was compiled again for
    // every part. (256 parts is the limit of one case.)
    let mut sources = String::new();
    for b in 0..15 {
        let globs: Vec<String> = (0..256).map(|i| format!("\"b{b}-*-{i}\"")).collect();
        sources += &format!("[[source]]\nid = \"s{b}\"\nmatch = {{ db = [{}] }}\nclass = \"internal\"\n", globs.join(", "));
    }
    let p = small_policy("fail-closed", &(sources + &small_flow("a", "ext", "outcome = \"allow\"")));
    let part = |i: usize| Part {
        source: Some(SourceFacts { db: Some(format!("b{}-x-{}", i % 15, i % 256)), ..Default::default() }),
        ..Default::default()
    };
    let body = format!("{}{COUNTED}", to("ext"));
    let mut f = case(&body).facts(AS_OF);
    f.parts = (0..400).map(part).collect();
    let start = std::time::Instant::now();
    let d = engine::evaluate(&p, &f);
    let took = start.elapsed();
    assert_eq!((d.outcome, d.class), (Outcome::Allow, Class::Internal), "{d:?}");
    // About 0.1 s in a debug build; the bound leaves room for a busy runner.
    assert!(took.as_secs() < 20, "{took:?}");
}
