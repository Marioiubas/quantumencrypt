//! When a transform lowers the class (P0Ab-1), what a label that no map
//! names does (P0Ab-11), how flows that require the same transform are
//! merged (P0Ab-7), and what a decision records when several cells and
//! waivers take part (U10b-2, U10b-3, U10b-8 to U10b-10).
//!
//! Synthetic policies and facts only; every host is under .invalid.

use aegisq_policy::data::engine::{self, Counters, Decision, Detection, Facts, NotLowered, Part, Scope, SourceFacts, Taint};
use aegisq_policy::data::format::{self, Class, DataPolicy, Document, Mode, Operation, Outcome};
use aegisq_policy::data::resolve;
use std::collections::{BTreeMap, BTreeSet};
use time::macros::date;

const DETECTED: &str = "detected_by = { address = [\"email\"] }\n";

/// An org policy: the bindings `staff` (names, `pii`), `news` (addresses
/// only, `address`), `crm` (`pii` and `content`) and `plain` (internal,
/// without categories); the detectors `email` (adds `address`) and `iban`
/// (raises the class and adds nothing); destinations `eu`, `us` and `in`.
fn text(detected: &str, mode: &str, rest: &str) -> String {
    let mut t = format!(
        "schema_version = 2\nkind = \"aegisq-policy\"\nlevel = \"org\"\nname = \"Lowering\"\ndefault_class = \"confidential\"\n\
         [class.internal]\ndescription = \"i\"\n\
         [class.confidential]\ndescription = \"c\"\ndeclassifiable_by = [\"redact\", \"drop-field\"]\n\
         [class.restricted]\ndescription = \"r\"\ndeclassifiable_by = [\"redact\", \"drop-field\"]\n\
         [categories]\nnames = [\"pii\", \"content\", \"address\", \"other\"]\n{detected}\
         [labels]\nmap = {{ \"C\" = \"confidential\", \"I\" = \"internal\" }}\nlabel_asserters = [\"spiffe://corp/sa/c\"]\n"
    );
    for (id, class, categories) in
        [("staff", "confidential", "\"pii\""), ("news", "confidential", "\"address\""), ("crm", "confidential", "\"pii\", \"content\"")]
    {
        t += &format!("[[source]]\nid = \"{id}\"\nmatch = {{ tool = [\"{id}\"] }}\nclass = \"{class}\"\ncategories = [{categories}]\n");
    }
    t += "[[source]]\nid = \"plain\"\nmatch = { tool = [\"plain\"] }\nclass = \"internal\"\n\
          [[detector]]\nname = \"email\"\nraises_to = \"confidential\"\nadds = [\"address\"]\n\
          [[detector]]\nname = \"iban\"\nraises_to = \"confidential\"\n";
    for (id, place) in [("eu", "eu"), ("us", "us"), ("in", "eu")] {
        t += &format!(
            "[[destination]]\nid = \"{id}\"\nkind = \"llm\"\nprovider = \"openai\"\napi = \"openai-chat\"\ndeployments = [\"m\"]\nendpoints = [\"{id}.invalid:443\"]\n\
             tls = {{ server_names = [\"{id}.invalid\"] }}\nregion = \"{place}\"\njurisdictions = [\"{place}\"]\nretention = \"unknown\"\n\
             training_use = \"excluded-by-contract\"\ndeclared_by = \"T\"\ndeclared_on = 2027-01-01\nreview_by = 2028-01-01\n"
        );
    }
    t + &format!("[mode]\ndefault = \"{mode}\"\n") + rest
}

fn parse(t: &str) -> Box<DataPolicy> {
    match format::parse(t.as_bytes()) {
        Ok(Document::Policy(p)) => p,
        other => panic!("{:?}\n---\n{t}", other.err()),
    }
}

fn policy(rest: &str) -> Box<DataPolicy> {
    parse(&text(DETECTED, "fail-closed", rest))
}

fn flow(id: &str, matcher: &str, rest: &str) -> String {
    format!("[[flow]]\nid = \"{id}\"\nmatch = {{ {matcher} }}\n{rest}\n")
}

/// A flow that applies `transform` and, with `to`, lowers the class.
fn lower(id: &str, matcher: &str, transform: &str, to: Option<&str>) -> String {
    let to = to.map(|t| format!("declassifies_to = \"{t}\"\n")).unwrap_or_default();
    flow(id, matcher, &format!("transform = {{ {transform} }}\n{to}outcome = \"allow-with-transform\""))
}

fn part(tool: &str) -> Part {
    Part { source: Some(SourceFacts { tool: Some(tool.into()), ..Default::default() }), ..Part::default() }
}

fn hit(mut p: Part, detector: &str) -> Part {
    p.detections.push(Detection { detector: detector.into(), count: 1 });
    p
}

fn label(mut p: Part, l: &str) -> Part {
    p.label = Some(l.into());
    p
}

fn facts(destination: &str, parts: Vec<Part>) -> Facts {
    Facts {
        as_of: date!(2027 - 06 - 01),
        principal: None,
        scope: Scope::default(),
        operation: Operation::LlmChat,
        destination: destination.into(),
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

fn decide(p: &DataPolicy, f: &Facts) -> Decision {
    let d = engine::evaluate(p, f);
    // The resolver's model says the same, wherever only the flows decide.
    let only_flows = f.kill_switch.is_empty() && !f.transform_fails && p.file.limit.is_empty() && d.mode == Mode::FailClosed;
    if only_flows && p.level() == format::Level::Org {
        let c = engine::classified(p, f);
        let parts: Vec<resolve::ReferencePart> = c.parts.iter().map(Into::into).collect();
        let scope = resolve::ReferenceScope { project: f.scope.project.as_deref(), env: f.scope.env.as_deref() };
        let r = resolve::reference_decision_parts(p, c.lowest_class, c.class, &parts, &f.destination, f.operation, f.as_of, Some(scope));
        assert_eq!(
            (d.outcome, &d.transforms, &d.reroute_to),
            (r.outcome, &r.transforms, &r.reroute_to),
            "engine {d:?}\nmodel {r:?}\n{f:?}\n{:#?}",
            p.file.flow
        );
    }
    d
}

fn seen(d: &Decision) -> (Outcome, &str, Class) {
    (d.outcome, d.rule(), d.effective_class)
}

const LOWERED: (Outcome, &str, Class) = (Outcome::AllowWithTransform, "f", Class::Internal);
const NOT_LOWERED: (Outcome, &str, Class) = (Outcome::Deny, engine::CLASS_NOT_LOWERED, Class::Confidential);

// ---------------------------------------------------------------------------
// P0Ab-1

/// The finding: names beside no e-mail address left unchanged as `internal`.
#[test]
fn p0ab_1_a_redaction_does_not_lower_what_no_detector_is_declared_to_find() {
    let p = policy(&lower("f", "categories = [\"pii\", \"address\"]", "kind = \"redact\"", Some("internal")));
    let d = decide(&p, &facts("eu", vec![part("staff")]));
    assert_eq!(seen(&d), NOT_LOWERED);
    assert_eq!(d.rules, [engine::CLASS_NOT_LOWERED, "f"]);
    assert_eq!(d.not_lowered, [NotLowered { part: 0, categories: vec!["pii".into()] }]);
    // A hit says nothing about the rest of the part.
    let with_hit = decide(&p, &facts("eu", vec![hit(part("staff"), "email")]));
    assert_eq!(seen(&with_hit), NOT_LOWERED);
    // The same data may leave as what it is, when the org says so.
    let p = policy(&lower("f", "categories = [\"pii\"]", "kind = \"redact\"", None));
    let d = decide(&p, &facts("eu", vec![part("staff")]));
    assert_eq!(seen(&d), (Outcome::AllowWithTransform, "f", Class::Confidential));
    assert!(d.not_lowered.is_empty());
}

#[test]
fn p0ab_1_a_declared_category_is_lowered_with_and_without_a_hit() {
    let p = policy(&lower("f", "categories = [\"address\"]", "kind = \"redact\", categories = [\"address\"]", Some("internal")));
    assert_eq!(seen(&decide(&p, &facts("eu", vec![part("news")]))), LOWERED);
    assert_eq!(seen(&decide(&p, &facts("eu", vec![hit(part("news"), "email")]))), LOWERED);
    // Without the declaration it is not.
    let p = parse(&text(
        "",
        "fail-closed",
        &lower("f", "categories = [\"address\"]", "kind = \"redact\", categories = [\"address\"]", Some("internal")),
    ));
    assert_eq!(seen(&decide(&p, &facts("eu", vec![part("news")]))), NOT_LOWERED);
}

#[test]
fn p0ab_1_a_dropped_field_lowers_what_it_names() {
    let of = |categories: &str| {
        policy(&lower("f", "categories = [\"pii\", \"content\"]", &format!("kind = \"drop-field\"{categories}"), Some("internal")))
    };
    let crm = facts("eu", vec![part("crm")]);
    assert_eq!(seen(&decide(&of(""), &crm)), LOWERED);
    assert_eq!(seen(&decide(&of(", categories = [\"pii\", \"content\"]"), &crm)), LOWERED);
    // One of two: `content` is transformed by another flow that lowers
    // nothing, so the request is covered and yet not lowered.
    let two = lower("f", "categories = [\"pii\"]", "kind = \"drop-field\", categories = [\"pii\"]", Some("internal"))
        + &lower("g", "categories = [\"content\"]", "kind = \"redact\", categories = [\"content\"]", None);
    let d = decide(&policy(&two), &crm);
    assert_eq!(seen(&d), NOT_LOWERED);
    assert_eq!(d.not_lowered, [NotLowered { part: 0, categories: vec!["content".into()] }]);
    // The flows together: dropping the other field too lowers it.
    let both = lower("f", "categories = [\"pii\"]", "kind = \"drop-field\", categories = [\"pii\"]", Some("internal"))
        + &lower("g", "categories = [\"content\"]", "kind = \"drop-field\", categories = [\"content\"]", None);
    let d = decide(&policy(&both), &crm);
    assert_eq!((d.outcome, d.rule()), (Outcome::AllowWithTransform, "f"));
}

#[test]
fn p0ab_1_a_part_that_nobody_categorised_is_not_lowered_beside_one_that_is() {
    let flows = lower("f", "categories = [\"address\"]", "kind = \"redact\", categories = [\"address\"]", Some("internal"))
        + &flow("u", "categories = [\"uncategorised\"]", "outcome = \"allow\"");
    let p = policy(&flows);
    let d = decide(&p, &facts("eu", vec![part("news"), Part::default()]));
    assert_eq!(seen(&d), NOT_LOWERED);
    assert_eq!(d.not_lowered, [NotLowered { part: 1, categories: vec!["uncategorised".into()] }]);
    // An internal part is not above the class that is lowered to.
    let d = decide(&p, &facts("eu", vec![part("news"), part("plain")]));
    assert_eq!(d.outcome, Outcome::AllowWithTransform, "{d:?}");
    // Dropping it lowers it.
    let flows = lower("f", "categories = [\"uncategorised\"]", "kind = \"drop-field\"", Some("internal"));
    assert_eq!(seen(&decide(&policy(&flows), &facts("eu", vec![Part::default()]))), LOWERED);
}

/// A class that comes with no category: a label, a detector and a taint.
#[test]
fn p0ab_1_a_class_without_a_category_counts_as_uncategorised() {
    let redact = lower("f", "categories = [\"address\"]", "kind = \"redact\", categories = [\"address\"]", Some("internal"));
    let p = policy(&redact);
    let news = || part("news");
    assert_eq!(seen(&decide(&p, &facts("eu", vec![label(news(), "I")]))), LOWERED, "the label is not above the class lowered to");
    for (what, f) in [
        ("a label", facts("eu", vec![label(news(), "C")])),
        ("a detector", facts("eu", vec![hit(news(), "iban")])),
        ("a taint", Facts { session_taint: Some(Taint { class: Class::Confidential, categories: vec![] }), ..facts("eu", vec![news()]) }),
        ("an asserted label", {
            let mut f = facts("eu", vec![Part { asserted_label: Some("C".into()), ..news() }]);
            f.principal = Some("spiffe://corp/sa/c".into());
            f
        }),
    ] {
        let d = decide(&p, &f);
        assert_eq!(seen(&d), NOT_LOWERED, "{what}");
        assert_eq!(d.not_lowered, [NotLowered { part: 0, categories: vec!["uncategorised".into()] }], "{what}");
    }
    // A taint of an undeclared category has to be covered first.
    let p = policy(&(redact + &lower("o", "categories = [\"other\"]", "kind = \"redact\"", None)));
    let tainted =
        Facts { session_taint: Some(Taint { class: Class::Confidential, categories: vec!["other".into()] }), ..facts("eu", vec![news()]) };
    let d = decide(&p, &tainted);
    assert_eq!(seen(&d), NOT_LOWERED);
    assert_eq!(d.not_lowered, [NotLowered { part: 0, categories: vec!["other".into()] }]);
}

/// A binding without categories beside one with: the higher class is of
/// content that the first binding did not name.
#[test]
fn p0ab_1_a_binding_without_categories_counts_too() {
    let more = "[[source]]\nid = \"all\"\nmatch = { tool = [\"news\"] }\nclass = \"confidential\"\n";
    let redact = lower("f", "categories = [\"address\"]", "kind = \"redact\", categories = [\"address\"]", Some("internal"));
    let p = policy(&(more.to_string() + &redact));
    assert_eq!(seen(&decide(&p, &facts("eu", vec![part("news")]))), NOT_LOWERED);
}

/// A flow that another part brings in, and that does not hold on this one,
/// has no obligation here and removes nothing here, even when it names what
/// this part has without a name.
#[test]
fn p0ab_1_a_flow_of_another_part_lowers_nothing_of_this_one() {
    let more = "[[source]]\nid = \"all\"\nmatch = { tool = [\"news\"] }\nclass = \"confidential\"\n";
    let flows = lower("f", "categories = [\"address\", \"uncategorised\"]", "kind = \"redact\"", Some("internal"))
        + &lower("d", "categories = [\"uncategorised\"]", "kind = \"drop-field\"", None);
    let p = policy(&(more.to_string() + &flows));
    let d = decide(&p, &facts("eu", vec![part("news"), part("plain")]));
    assert_eq!(seen(&d), NOT_LOWERED, "{d:?}");
    assert_eq!(d.not_lowered, [NotLowered { part: 0, categories: vec!["uncategorised".into()] }]);
}

/// I-3: what matches only through a detection acts on nothing of the part.
#[test]
fn p0ab_1_a_flow_keyed_by_a_detection_lifts_no_deny() {
    let flows = lower("f", "categories = [\"pii\"]", "kind = \"redact\"", Some("internal"))
        + &lower("d", "detected = [\"email\"]", "kind = \"drop-field\"", Some("internal"));
    let p = policy(&flows);
    assert_eq!(seen(&decide(&p, &facts("eu", vec![part("staff")]))), NOT_LOWERED);
    let d = decide(&p, &facts("eu", vec![hit(part("staff"), "email")]));
    assert_eq!(d.outcome, Outcome::Deny, "{d:?}");
}

/// The bound is the lowest class that a flow lowers to. With the highest,
/// the detection brings in a flow that lowers less, the internal part is no
/// longer above it, and the deny is lifted, against I-3.
#[test]
fn p0ab_1_a_flow_that_lowers_less_does_not_lift_a_deny() {
    let at = |m: &str| format!("class = [\"confidential\"], categories = [\"address\"]{m}");
    let flows = lower("f", &at(""), "kind = \"redact\", categories = [\"address\"]", Some("public"))
        + &flow("u", "categories = [\"uncategorised\"]", "outcome = \"allow\"")
        + &flow("i", "class = [\"internal\"]", "outcome = \"allow\"")
        + &lower("g", &at(", detected = [\"email\"]"), "kind = \"redact\"", Some("internal"));
    let p = policy(&flows);
    let without = decide(&p, &facts("eu", vec![part("news"), part("plain")]));
    assert_eq!((without.outcome, without.rule()), (Outcome::Deny, engine::CLASS_NOT_LOWERED));
    let with = decide(&p, &facts("eu", vec![hit(part("news"), "email"), part("plain")]));
    assert_eq!((with.outcome, with.rule()), (Outcome::Deny, engine::CLASS_NOT_LOWERED), "{with:?}");
}

/// What a reroute flow does not hold on stays the matter of this
/// destination: one more part that is rerouted lifts no deny of the first.
#[test]
fn p0ab_1_a_part_that_is_rerouted_does_not_lift_the_deny_of_another() {
    let flows = lower("f", "categories = [\"pii\"], destination = [\"eu\"]", "kind = \"redact\"", Some("internal"))
        + &flow("r", "categories = [\"address\"], destination = [\"eu\"]", "reroute_to = \"in\"\noutcome = \"reroute\"")
        + &flow("t", "categories = [\"pii\", \"address\"], destination = [\"in\"]", "outcome = \"allow\"");
    let p = policy(&flows);
    let away = decide(&p, &facts("eu", vec![part("news")]));
    assert_eq!((away.outcome, away.reroute_to.as_deref()), (Outcome::Reroute, Some("in")), "{away:?}");
    assert_eq!(seen(&decide(&p, &facts("eu", vec![part("staff")]))), NOT_LOWERED);
    let both = decide(&p, &facts("eu", vec![part("staff"), part("news")]));
    assert_eq!(seen(&both), NOT_LOWERED, "{both:?}");
    assert_eq!(both.not_lowered.iter().map(|n| n.part).collect::<Vec<_>>(), [0], "{both:?}");
}

/// Conditions 1 and 2: `restricted` data, and a kind the class does not
/// list. There is nothing to name part by part.
#[test]
fn p0ab_1_a_class_that_may_not_be_lowered_is_denied_in_the_same_words() {
    let drop = lower("f", "", "kind = \"drop-field\"", Some("internal"));
    let bound = "[[source]]\nid = \"cards\"\nmatch = { tool = [\"cards\"] }\nclass = \"restricted\"\ncategories = [\"other\"]\n";
    let d = decide(&policy(&(bound.to_string() + &drop)), &facts("eu", vec![part("cards")]));
    assert_eq!((seen(&d), d.not_lowered.len()), ((Outcome::Deny, engine::CLASS_NOT_LOWERED, Class::Restricted), 0));
    let t = text(DETECTED, "fail-closed", &drop).replacen(
        "declassifiable_by = [\"redact\", \"drop-field\"]",
        "declassifiable_by = [\"redact\"]",
        1,
    );
    let d = decide(&parse(&t), &facts("eu", vec![part("staff")]));
    assert_eq!((seen(&d), d.not_lowered.len()), (NOT_LOWERED, 0));
}

/// The mode, the alternative in `transform` mode, the reroute and waivers.
#[test]
fn p0ab_1_the_deny_is_an_ordinary_one() {
    let f = facts("eu", vec![part("staff")]);
    let redact = lower("f", "categories = [\"pii\"]", "kind = \"redact\"", Some("internal"));
    // `observe` and `warn` record it, and nothing replaces it.
    for (mode, outcome) in [("observe", Outcome::Allow), ("warn", Outcome::Warn), ("transform", Outcome::Deny)] {
        let d = decide(&parse(&text(DETECTED, mode, &redact)), &f);
        assert_eq!((d.outcome, d.would_be, d.rule()), (outcome, Outcome::Deny, engine::CLASS_NOT_LOWERED), "{mode}");
        assert_eq!(d.not_lowered.len(), 1, "{mode}");
    }
    // A deny above the destination's ceiling: the redaction may stand in
    // for it only when it brings the data under the ceiling.
    let ceiling = |t: String| t.replacen("[class.confidential]\n", "[class.confidential]\nrequire = { jurisdictions = [\"eu\"] }\n", 1);
    let us = facts("us", vec![part("staff")]);
    let d = decide(&parse(&ceiling(text(DETECTED, "transform", &redact))), &us);
    assert_eq!((d.outcome, d.rule()), (Outcome::Deny, "f"));
    let addresses = lower("f", "categories = [\"address\"]", "kind = \"redact\"", Some("internal"));
    let d = decide(&parse(&ceiling(text(DETECTED, "transform", &addresses))), &facts("us", vec![part("news")]));
    assert_eq!((d.outcome, d.effective_class), (Outcome::AllowWithTransform, Class::Internal));
    // Away from this destination the obligation goes along, the class does not.
    let away = redact.clone()
        + &flow("r", "destination = [\"eu\"]", "outcome = \"reroute\"\nreroute_to = \"in\"")
        + &flow("i", "categories = [\"pii\"], destination = [\"in\"]", "outcome = \"allow\"");
    let mut on_eu = away.replacen("categories = [\"pii\"] }", "categories = [\"pii\"], destination = [\"eu\"] }", 1);
    let d = decide(&policy(&on_eu), &f);
    assert_eq!((d.outcome, d.effective_class, d.obligations.len()), (Outcome::Reroute, Class::Confidential, 1), "{d:?}");
    // A flow waiver may lift it, as every deny that is not built in.
    on_eu = redact
        + "[waivers]\nmax_days = 90\n[[waiver]]\nid = \"w\"\nloosens = \"flow\"\ngrant = { outcome = \"warn\" }\napproved_by = \"Example Approver\"\nreason = \"r\"\ngranted_on = 2027-05-01\nuntil = 2027-07-01\n";
    let d = decide(&policy(&on_eu), &f);
    assert_eq!((d.outcome, d.waivers), (Outcome::Warn, vec!["w".to_string()]));
    assert!(d.not_lowered.is_empty());
}

#[test]
fn p0ab_1_the_declaration_is_checked_and_belongs_to_the_org() {
    let refused = |detected: &str, why: &str| match format::parse(text(detected, "warn", "").as_bytes()) {
        Err(e) => assert!(e.to_string().contains(why), "{detected}: {e}"),
        Ok(_) => panic!("accepted {detected}"),
    };
    refused("detected_by = { absent = [\"email\"] }\n", "names a category that categories.names does not");
    refused("detected_by = { uncategorised = [\"email\"] }\n", "names a category that categories.names does not");
    refused("detected_by = { credentials = [\"email\"] }\n", "names a category that categories.names does not");
    refused("detected_by = { address = [] }\n", "empty list");
    refused("detected_by = { address = [\"email\", \"email\"] }\n", "twice");
    refused("detected_by = { address = [\"none-such\"] }\n", "not a built-in data detector");
    refused("detected_by = { address = [\"provider-api-key\"] }\n", "not a built-in data detector");
    refused("detected_by = { pii = [\"email\"] }\n", "no [[detector]] entry of that name adds 'pii'");
    refused("detected_by = { address = [\"phone\"] }\n", "no [[detector]] entry of that name adds 'address'");

    let org = text(DETECTED, "warn", &lower("f", "categories = [\"address\"]", "kind = \"redact\"", Some("internal")));
    let project = |more: &str| {
        format!(
            "schema_version = 2\nkind = \"aegisq-policy\"\nlevel = \"project\"\nname = \"P\"\nproject = \"p\"\n\
             extends = {{ sha256 = \"{}\" }}\n{more}",
            aegisq_policy::rules::sha256_hex(org.as_bytes())
        )
    };
    let own = project("[categories]\nnames = [\"mine\"]\ndetected_by = { mine = [\"email\"] }\n[[detector]]\nname = \"email\"\nraises_to = \"confidential\"\nadds = [\"address\", \"mine\"]\n");
    let e = format::parse(own.as_bytes()).expect_err("a project may not declare it").to_string();
    assert!(e.contains("belongs to the org policy"), "{e}");
    // The effective policy carries the org's, also beside a project's categories.
    let r = resolve::resolve(org.as_bytes(), project("[categories]\nnames = [\"mine\"]\n").as_bytes()).unwrap();
    assert!(r.policy.detects_all_of("address") && !r.policy.detects_all_of("pii"));
    let d = decide(&r.policy, &facts("eu", vec![part("news")]));
    assert_eq!((d.would_be, d.rule()), (Outcome::AllowWithTransform, "f"));
}

// ---------------------------------------------------------------------------
// P0Ab-11

#[test]
fn p0ab_11_a_label_that_no_map_names_is_restricted() {
    let flows =
        flow("a", "class = [\"public\", \"internal\", \"confidential\"], categories = [\"uncategorised\", \"pii\"]", "outcome = \"allow\"")
            + &flow("r", "class = [\"restricted\"], categories = [\"uncategorised\", \"pii\"]", "outcome = \"warn\"");
    let p = policy(&flows);
    for l in ["Secret", "c", " C", "C ", "", "\u{421}"] {
        let d = decide(&p, &facts("eu", vec![part("plain"), label(Part::default(), l)]));
        assert_eq!((d.class, d.outcome), (Class::Restricted, Outcome::Warn), "{l:?}");
        assert_eq!(d.unmapped_labels, [1], "{l:?}");
        assert_eq!(d.rules, ["r", engine::UNMAPPED_LABEL], "{l:?}");
        assert!(l.trim().len() < 2 || !format!("{d:?}").contains(l), "the label is input");
    }
    let d = decide(&p, &facts("eu", vec![label(part("plain"), "C")]));
    assert_eq!((d.class, d.unmapped_labels.len(), d.rules.len()), (Class::Confidential, 0, 1));
    // Without a map every label is unmapped.
    let t = text(DETECTED, "fail-closed", &flows).replacen("map = { \"C\" = \"confidential\", \"I\" = \"internal\" }\n", "", 1);
    assert_eq!(decide(&parse(&t), &facts("eu", vec![label(part("plain"), "C")])).class, Class::Restricted);
}

#[test]
fn p0ab_11_an_unmapped_label_lifts_no_deny_and_an_asserted_one_needs_an_asserter() {
    // Confidential data is denied here, restricted data goes elsewhere.
    let flows = flow("r", "class = [\"restricted\"], destination = [\"eu\"]", "outcome = \"reroute\"\nreroute_to = \"in\"")
        + &flow("i", "categories = [\"pii\"], destination = [\"in\"]", "outcome = \"allow\"");
    let p = policy(&flows);
    let d = decide(&p, &facts("eu", vec![label(part("staff"), "Secret")]));
    assert_eq!((d.outcome, d.class), (Outcome::Deny, Class::Restricted), "decided at confidential too");
    let asserted = |who: Option<&str>| {
        let mut f = facts("eu", vec![Part { asserted_label: Some("Secret".into()), ..part("staff") }]);
        f.principal = who.map(Into::into);
        decide(&p, &f)
    };
    let d = asserted(Some("spiffe://corp/sa/c"));
    assert_eq!((d.class, d.unmapped_labels), (Class::Restricted, vec![0]));
    let d = asserted(Some("spiffe://corp/sa/other"));
    assert_eq!((d.class, d.unmapped_labels.len()), (Class::Confidential, 0));
}

// ---------------------------------------------------------------------------
// P0Ab-7

#[test]
fn p0ab_7_flows_that_require_one_transform_are_united() {
    let redact =
        |id: &str, categories: &str| lower(id, "categories = [\"pii\", \"content\"]", &format!("kind = \"redact\"{categories}"), None);
    let crm = facts("eu", vec![part("crm")]);
    let two = redact("a", ", categories = [\"pii\"]") + &redact("b", ", categories = [\"content\", \"address\"]");
    let d = decide(&policy(&two), &crm);
    let [o] = &d.obligations[..] else { panic!("{d:?}") };
    assert_eq!(o.categories.as_deref().unwrap(), ["address", "content", "pii"]);
    assert_eq!(o.flows, ["a", "b"]);
    // A flow without a list is about all of the part, and stays so.
    let d = decide(&policy(&(two + &redact("c", ""))), &crm);
    assert_eq!((d.obligations.len(), &d.obligations[0].categories, d.obligations[0].flows.len()), (1, &None, 3));
    // Dropping comes first, whatever the order in the file.
    let mixed = redact("a", "") + &lower("b", "categories = [\"pii\"]", "kind = \"drop-field\", categories = [\"pii\"]", None);
    let d = decide(&policy(&mixed), &crm);
    assert_eq!(d.obligations.iter().map(|o| o.flows[0].as_str()).collect::<Vec<_>>(), ["b", "a"]);
}

// ---------------------------------------------------------------------------
// U10b: what a decision records

fn waiver(id: &str, grant: &str) -> String {
    format!(
        "[[waiver]]\nid = \"{id}\"\nloosens = \"flow\"\ngrant = {{ {grant} }}\napproved_by = \"Example Approver\"\nreason = \"r\"\n\
         granted_on = 2027-05-01\nuntil = 2027-07-01\n"
    )
}

/// U10b-2: without the waiver the request is denied, but the decision that
/// stands is another cell's, so the record named no waiver.
#[test]
fn u10b_2_a_waiver_without_which_another_decision_stands_is_named() {
    let flows = flow("ci", "class = [\"internal\"]", "outcome = \"deny\"")
        + &flow("cc", "class = [\"confidential\"], categories = [\"pii\", \"uncategorised\"]", "outcome = \"warn\"")
        + &flow("cu", "class = [\"internal\"], categories = [\"pii\", \"uncategorised\"]", "outcome = \"allow\"")
        + &waiver("w", "class = [\"internal\"], categories = [\"pii\", \"uncategorised\"], outcome = \"allow\"");
    let p = policy(&flows);
    let f = facts("eu", vec![part("plain"), part("staff")]);
    let d = engine::evaluate(&p, &f);
    assert_eq!((d.outcome, d.rule()), (Outcome::Warn, "cc"));
    assert_eq!(d.waivers, ["w"], "{d:?}");
    let bare = engine::evaluate(&policy(flows.split("[[waiver]]").next().unwrap()), &f);
    assert_eq!(bare.outcome, Outcome::Deny);
}

/// The other side of it: a waiver is not named when the decision is the
/// same without it.
#[test]
fn u10b_2_a_waiver_that_changes_nothing_is_not_named() {
    let flows = flow("ci", "class = [\"internal\"]", "outcome = \"deny\"")
        + &flow("cu", "class = [\"internal\"], categories = [\"pii\", \"uncategorised\"]", "outcome = \"allow\"")
        + &flow("cc", "class = [\"confidential\"]", "outcome = \"deny\"")
        + &waiver("w", "class = [\"internal\"], categories = [\"pii\", \"uncategorised\"], outcome = \"allow\"");
    let d = engine::evaluate(&policy(&flows), &facts("eu", vec![part("plain"), part("staff")]));
    assert_eq!((d.outcome, d.waivers.len()), (Outcome::Deny, 0), "{d:?}");
}

/// U10b-3: the enforced decision was a deny and the recorded one a reroute.
#[test]
fn u10b_3_two_targets_are_a_deny_in_the_record_too() {
    let flows = flow("ri", "class = [\"internal\"], destination = [\"eu\"]", "outcome = \"reroute\"\nreroute_to = \"in\"")
        + &flow("rc", "class = [\"confidential\"], destination = [\"eu\"]", "outcome = \"reroute\"\nreroute_to = \"us\"")
        + &flow("ok", "categories = [\"pii\", \"uncategorised\"], destination = [\"in\", \"us\"]", "outcome = \"allow\"");
    let f = facts("eu", vec![part("plain"), part("staff")]);
    for (mode, outcome) in
        [("observe", Outcome::Allow), ("warn", Outcome::Warn), ("transform", Outcome::Deny), ("fail-closed", Outcome::Deny)]
    {
        let d = engine::evaluate(&parse(&text(DETECTED, mode, &flows)), &f);
        assert_eq!((d.outcome, d.would_be, d.rule()), (outcome, Outcome::Deny, engine::REROUTE_FAILED), "{mode}: {d:?}");
        assert!(d.reroute_to.is_none() && d.would_be_effects.is_none() && d.obligations.is_empty(), "{mode}: {d:?}");
    }
}

/// U10b-8 (a): a request that does not say its project was judged by the
/// default mode, though a scope of one project is stricter.
#[test]
fn u10b_8_an_unknown_project_or_environment_does_not_choose_the_laxer_mode() {
    let scoped = |scope: &str| {
        text(DETECTED, "observe", "").replacen(
            "default = \"observe\"\n",
            &format!("default = \"observe\"\nscopes = [{{ {scope}, mode = \"fail-closed\" }}]\n"),
            1,
        )
    };
    for (scope, known) in [
        ("project = \"pay\"", Scope { project: Some("pay".into()), env: None }),
        ("env = \"prod\"", Scope { project: None, env: Some("prod".into()) }),
    ] {
        let p = parse(&scoped(scope));
        let mode = |s: Scope| engine::evaluate(&p, &Facts { scope: s, ..facts("eu", vec![part("staff")]) }).mode;
        assert_eq!(mode(known), Mode::FailClosed, "{scope}");
        assert_eq!(mode(Scope::default()), Mode::FailClosed, "{scope}");
        assert_eq!(mode(Scope { project: Some("other".into()), env: Some("other".into()) }), Mode::Observe, "{scope}");
    }
    // An effective policy is for its project.
    let org = scoped("project = \"pay\"");
    let project = |name: &str| {
        let sha = aegisq_policy::rules::sha256_hex(org.as_bytes());
        let t = format!("schema_version = 2\nkind = \"aegisq-policy\"\nlevel = \"project\"\nname = \"P\"\nproject = \"{name}\"\nextends = {{ sha256 = \"{sha}\" }}\n");
        resolve::resolve(org.as_bytes(), t.as_bytes()).unwrap().policy
    };
    let f = facts("eu", vec![part("staff")]);
    assert_eq!(engine::evaluate(&project("pay"), &f).mode, Mode::FailClosed);
    // Without a project in the request, the org alone would fail closed, and a
    // name that the project file gives does not change that (U10B-2).
    assert_eq!(engine::evaluate(&project("other"), &f).mode, Mode::FailClosed);
    let said = Facts { scope: Scope { project: Some("other".into()), env: None }, ..f };
    assert_eq!(engine::evaluate(&project("other"), &said).mode, Mode::Observe);
}

/// U10b-8 (c): one count was compared with limits over different windows.
#[test]
fn u10b_8_each_limit_reads_its_own_count() {
    let limit = |id: &str, window: &str, max: u64| {
        format!("[[limit]]\nid = \"{id}\"\nmatch = {{ destination = [\"eu\"] }}\nwindow = \"{window}\"\nmax_requests = {max}\non_exceed = \"deny\"\n")
    };
    let p = policy(&(flow("a", "categories = [\"pii\"]", "outcome = \"allow\"") + &limit("hour", "1h", 10) + &limit("day", "1d", 100)));
    let count = |n: u64| Counters { requests: Some(n), ..Counters::default() };
    let with = |own: &[(&str, u64)]| {
        let own: BTreeMap<String, Counters> = own.iter().map(|(id, n)| (id.to_string(), count(*n))).collect();
        engine::evaluate(&p, &Facts { limit_counters: Some(own), ..facts("eu", vec![part("staff")]) })
    };
    assert_eq!(with(&[("hour", 5), ("day", 50)]).outcome, Outcome::Allow);
    assert_eq!(with(&[("hour", 50), ("day", 50)]).rule(), "hour");
    assert_eq!(with(&[("hour", 5), ("day", 500)]).rule(), "day");
    // A limit without a count of its own is exceeded, whatever `counters` say.
    assert_eq!(with(&[("hour", 5)]).rule(), "day");
}

/// U10b-9 and adv-5: one mode per request, the strictest of its cells.
#[test]
fn u10b_9_the_recorded_mode_is_the_one_in_force() {
    let flows = flow("c", "class = [\"confidential\"]", "outcome = \"deny\"")
        + &flow("a", "categories = [\"pii\", \"uncategorised\"]", "outcome = \"allow\"");
    let t = text(DETECTED, "observe", &flows).replacen(
        "default = \"observe\"\n",
        "default = \"observe\"\nscopes = [{ class = \"internal\", mode = \"fail-closed\" }]\n",
        1,
    );
    let d = engine::evaluate(&parse(&t), &facts("eu", vec![part("plain"), part("staff")]));
    assert_eq!((d.mode, d.outcome, d.would_be), (Mode::FailClosed, Outcome::Deny, Outcome::Deny));
}

/// U10b-9 (adv-6): a project that hides a destination takes the org's mode
/// scope for it out of the merged policy. The decision named the mode that
/// was left, below the one that the org's deny is enforced in.
#[test]
fn u10b_9_a_project_does_not_lower_the_recorded_mode() {
    let org = text(DETECTED, "warn", &flow("no-pii", "categories = [\"pii\"], destination = [\"us\"]", "outcome = \"deny\"")).replacen(
        "default = \"warn\"\n",
        "default = \"warn\"\nscopes = [{ destination = \"us\", mode = \"fail-closed\" }]\n",
        1,
    );
    let project = format!(
        "schema_version = 2\nkind = \"aegisq-policy\"\nlevel = \"project\"\nname = \"P\"\nproject = \"p\"\n\
         extends = {{ sha256 = \"{}\" }}\nhide_destinations = [\"us\"]\n",
        aegisq_policy::rules::sha256_hex(org.as_bytes())
    );
    let r = resolve::resolve(org.as_bytes(), project.as_bytes()).unwrap();
    let f = facts("us", vec![part("staff")]);
    let (under_org, under_project) = (engine::evaluate(&parse(&org), &f), engine::evaluate(&r.policy, &f));
    assert_eq!((under_org.outcome, under_org.mode), (Outcome::Deny, Mode::FailClosed));
    assert_eq!((under_project.outcome, under_project.mode), (Outcome::Deny, Mode::FailClosed), "{under_project:?}");
}

/// I-24, S-10.2: a transform flow whose own `require` the original destination
/// does not meet carries nothing to a reroute, also where a waiver lifts its
/// deny. The model's `own_met` decides that, and was listed as a function
/// whose value never matters (MUTb-2); `decide` compares the two.
#[test]
fn mutb_2_a_flow_whose_require_is_unmet_carries_nothing_to_a_reroute() {
    let with = |require: &str| {
        let flows = flow("r", "class = [\"confidential\"], destination = [\"eu\"]", "outcome = \"reroute\"\nreroute_to = \"in\"")
            + &flow(
                "t",
                "class = [\"internal\"], categories = [\"pii\", \"uncategorised\"], destination = [\"eu\"]",
                &format!("require = {{ {require} }}\ntransform = {{ kind = \"redact\" }}\noutcome = \"allow-with-transform\""),
            )
            + &flow("ok", "categories = [\"pii\", \"uncategorised\"], destination = [\"in\"]", "outcome = \"allow\"")
            + &waiver("w", "class = [\"internal\"], categories = [\"pii\", \"uncategorised\"], outcome = \"allow\"");
        decide(&policy(&flows), &facts("eu", vec![part("plain"), part("staff")]))
    };
    let d = with("jurisdictions = [\"us\"]");
    assert_eq!((d.outcome, d.transforms.len(), &d.waivers[..]), (Outcome::Reroute, 0, &["w".to_string()][..]), "{d:?}");
    let d = with("jurisdictions = [\"eu\"]");
    assert_eq!((d.outcome, d.transforms.len(), d.waivers.len()), (Outcome::Reroute, 1, 0), "{d:?}");
}

// ---------------------------------------------------------------------------
// Properties over generated policies

struct Lcg(u64);
impl Lcg {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) % n as u64) as usize
    }
    fn pick<'a, T: ?Sized>(&mut self, l: &[&'a T]) -> &'a T {
        l[self.below(l.len())]
    }
}

fn some_flows(g: &mut Lcg) -> String {
    let mut out = String::new();
    for i in 0..2 + g.below(5) {
        let mut m: Vec<String> = Vec::new();
        for (key, values) in [
            ("class", &["\"confidential\"", "\"confidential\"", "\"internal\"", "\"restricted\"", "\"internal\", \"confidential\""][..]),
            (
                "categories",
                &[
                    "\"pii\"",
                    "\"address\"",
                    "\"uncategorised\"",
                    "\"pii\", \"address\"",
                    "\"content\", \"pii\"",
                    "\"other\", \"uncategorised\"",
                ],
            ),
            ("source", &["\"staff\"", "\"news\"", "\"crm\", \"news\""]),
            ("detected", &["\"email\"", "\"iban\""]),
        ] {
            if g.below(if key == "categories" { 3 } else { 5 }) == 0 || (key == "categories" && g.below(2) == 0) {
                m.push(format!("{key} = [{}]", g.pick(values)));
            }
        }
        let matcher = m.join(", ");
        let id = format!("f{i}");
        out += &match g.below(8) {
            0 => flow(&id, &matcher, "outcome = \"allow\""),
            1 => flow(&id, &matcher, "outcome = \"warn\""),
            2 => flow(&id, &matcher, "outcome = \"reroute\"\nreroute_to = \"in\""),
            _ => {
                let kind = g.pick(&["redact", "drop-field"]);
                let list = g.pick(&[
                    "",
                    "",
                    ", categories = [\"pii\"]",
                    ", categories = [\"address\", \"uncategorised\"]",
                    ", categories = [\"address\"]",
                ]);
                let to = [None, Some("internal"), Some("internal"), Some("public")][g.below(4)];
                lower(&id, &matcher, &format!("kind = \"{kind}\"{list}"), to)
            }
        };
    }
    out
}

fn some_part(g: &mut Lcg) -> Part {
    let mut p = [part("staff"), part("news"), part("crm"), part("plain"), Part::default()][g.below(5)].clone();
    if g.below(5) == 0 {
        p.label = Some(["C", "I", "Secret"][g.below(3)].into());
    }
    if g.below(4) == 0 {
        p = hit(p, g.pick(&["email", "iban"]));
    }
    p
}

/// I-3, I-22: one more detection, part, taint or unmapped label never turns
/// a deny into anything else, and the engine and the model agree on both.
#[test]
fn property_nothing_added_lifts_a_deny() {
    let mut g = Lcg(20_261_224);
    let (mut denied, mut lowered, mut not_lowered) = (0, 0, 0);
    let mut added: BTreeSet<usize> = BTreeSet::new();
    for _ in 0..4_000 {
        let p = policy(&some_flows(&mut g));
        for _ in 0..12 {
            let f = facts("eu", (0..1 + g.below(3)).map(|_| some_part(&mut g)).collect());
            let d = decide(&p, &f);
            lowered += usize::from(d.outcome == Outcome::AllowWithTransform && d.effective_class < d.class);
            not_lowered += usize::from(d.rule() == engine::CLASS_NOT_LOWERED);
            let what = g.below(4);
            let mut more = f.clone();
            let at = g.below(more.parts.len());
            match what {
                0 => more.parts[at] = hit(more.parts[at].clone(), g.pick(&["email", "iban"])),
                1 => more.parts.push(some_part(&mut g)),
                2 => {
                    let categories = [vec![], vec!["pii".to_string()], vec!["address".to_string()]][g.below(3)].clone();
                    more.session_taint =
                        Some(Taint { class: [Class::Internal, Class::Confidential, Class::Restricted][g.below(3)], categories });
                }
                _ if more.parts[at].label.is_none() => more.parts[at].label = Some("Secret".into()),
                _ => continue,
            }
            let after = decide(&p, &more);
            if d.outcome == Outcome::Deny {
                denied += 1;
                added.insert(what);
                assert_eq!(after.outcome, Outcome::Deny, "{:?}\nbefore {d:?}\nafter {after:?}\nfacts {more:?}", p.file.flow);
            }
        }
    }
    assert!(denied > 10_000 && lowered > 500 && not_lowered > 1_000 && added.len() == 4, "{denied} {lowered} {not_lowered} {added:?}");
}

/// E-12: every policy of one or two transform flows from a small set, with
/// a flow that allows, one that reroutes, or neither, and every request of
/// one or two parts: the class is lowered only as the rule says, written here
/// a third time and apart; adding a part or a detection lifts no deny; and the
/// engine and the resolver's model agree (`decide`). `AEGISQ_BOUNDED=full`
/// takes all shapes.
#[test]
fn bounded_a_class_is_lowered_only_when_all_of_the_data_is() {
    let full = std::env::var("AEGISQ_BOUNDED").is_ok_and(|v| v == "full");
    // Match on categories and a detection; kind, its categories, and `to`.
    type Shape<'s> = (Option<&'s str>, bool, &'s str, Option<&'s str>, bool);
    let mut shapes: Vec<Shape> = Vec::new();
    let lists: &[Option<&str>] =
        if full { &[Some("pii"), Some("address"), Some("uncategorised"), None] } else { &[Some("pii"), Some("address")] };
    for m in lists {
        for hit in if full { &[false, true][..] } else { &[false][..] } {
            for kind in ["redact", "drop-field"] {
                for on in [None, Some("pii"), Some("address")] {
                    for lowers in [false, true] {
                        shapes.push((*m, *hit, kind, on, lowers));
                    }
                }
            }
        }
    }
    let write = |i: usize, (m, hit, kind, on, lowers): Shape| {
        let matcher = [m.map(|c| format!("categories = [\"{c}\"]")), hit.then(|| "detected = [\"email\"]".to_string())];
        let on = on.map(|c| format!(", categories = [\"{c}\"]")).unwrap_or_default();
        lower(
            &format!("f{i}"),
            &matcher.into_iter().flatten().collect::<Vec<_>>().join(", "),
            &format!("kind = \"{kind}\"{on}"),
            lowers.then_some("internal"),
        )
    };
    let kinds: Vec<Part> = ["staff", "news", "plain"].iter().flat_map(|t| [part(t), hit(part(t), "email")]).collect();
    let mut requests: Vec<Vec<Part>> = kinds.iter().map(|k| vec![k.clone()]).collect();
    for (i, a) in kinds.iter().enumerate() {
        requests.extend(kinds[i..].iter().map(|b| vec![a.clone(), b.clone()]));
    }
    let all = "categories = [\"pii\", \"address\", \"uncategorised\"]";
    let away = flow("away", "categories = [\"address\"], destination = [\"eu\"]", "reroute_to = \"in\"\noutcome = \"reroute\"")
        + &flow("there", &format!("{all}, destination = [\"in\"]"), "outcome = \"allow\"");
    let accept = [String::new(), flow("ok", all, "outcome = \"allow\""), away];
    let (mut policies, mut decisions, mut lowered, mut refused, mut pairs) = (0, 0, 0, 0, 0);
    for i in 0..shapes.len() {
        for j in i..shapes.len() {
            for a in &accept {
                let second = if i == j { String::new() } else { write(1, shapes[j]) };
                let p = policy(&(write(0, shapes[i]) + &second + a));
                policies += 1;
                let used = if i == j { &[i][..] } else { &[i, j][..] };
                for parts in &requests {
                    let f = facts("eu", parts.clone());
                    let d = decide(&p, &f);
                    decisions += 1;
                    refused += usize::from(d.rule() == engine::CLASS_NOT_LOWERED);
                    if d.outcome == Outcome::AllowWithTransform && d.effective_class < d.class {
                        lowered += 1;
                        // Every category of every confidential part is dropped,
                        // or it is `address`, which is declared, and redacted.
                        for (n, part) in parts.iter().enumerate() {
                            let tool = part.source.as_ref().unwrap().tool.as_deref().unwrap();
                            let found = !part.detections.is_empty();
                            let mut has = BTreeSet::new();
                            has.extend(match tool {
                                "staff" => Some("pii"),
                                "news" => Some("address"),
                                _ => found.then_some("uncategorised"),
                            });
                            has.extend(found.then_some("address"));
                            for c in has {
                                let gone = used.iter().any(|u| {
                                    let (_, _, kind, on, _) = shapes[*u];
                                    on.is_none_or(|o| o == c) && (kind == "drop-field" || c == "address")
                                });
                                assert!(gone, "part {n}: `{c}` left as internal\n{d:?}\n{f:?}\n{:?}", p.file.flow);
                            }
                        }
                    }
                    if d.outcome != Outcome::Deny {
                        continue;
                    }
                    let mut more: Vec<Vec<Part>> = Vec::new();
                    if parts.len() == 1 {
                        more.extend(kinds.iter().map(|k| vec![parts[0].clone(), k.clone()]));
                    }
                    for n in (0..parts.len()).filter(|n| parts[*n].detections.is_empty()) {
                        let mut m = parts.clone();
                        m[n] = hit(m[n].clone(), "email");
                        more.push(m);
                    }
                    for m in more {
                        pairs += 1;
                        let after = engine::evaluate(&p, &facts("eu", m));
                        assert_eq!(after.outcome, Outcome::Deny, "{:?}\nbefore {d:?}\nafter {after:?}\n{f:?}", p.file.flow);
                    }
                }
            }
        }
    }
    println!("policies {policies}, decisions {decisions}, lowered {lowered}, not lowered {refused}, pairs {pairs}");
    assert_eq!(shapes.len(), if full { 96 } else { 24 });
    assert!(policies == shapes.len() * (shapes.len() + 1) / 2 * 3 && decisions == policies * 27, "{policies} {decisions}");
    assert!(lowered >= 100 && refused >= 1_000 && pairs >= 1_000, "{lowered} {refused} {pairs}");
}
