//! The unified data-policy document and its lint (docs/PLAN_2.0.md
//! W1-04-policy-format; docs/design/data-policy.md sections 12 and 14).
//!
//! Fixtures in `tests/data_policy/` are synthetic: every host is under
//! `.invalid`, every name is made up.

use aegisq_policy::data::format::{self, Class, DataPolicy, Document, FormatError, Retention, TrainingUse};
use aegisq_policy::data::lint::{self, LintError, LintReport, Severity};
use aegisq_policy::rules::{self, parse_date, sha256_hex, RuleSet};
use aegisq_policy::Policy;
use serde_json::Value;
use std::path::{Path, PathBuf};

const UPDATE_VAR: &str = "AEGISQ_UPDATE_SCHEMAS";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data_policy")
}

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixture(name: &str) -> String {
    std::fs::read_to_string(fixtures().join(name)).unwrap()
}

fn policy(text: &str) -> Box<DataPolicy> {
    match format::parse(text.as_bytes()) {
        Ok(Document::Policy(p)) => p,
        Ok(Document::Waivers(_)) => panic!("expected a data policy, got a waiver file"),
        Err(e) => panic!("{e}"),
    }
}

fn refused(text: &str) -> String {
    match format::parse(text.as_bytes()) {
        Ok(_) => panic!("accepted:\n{text}"),
        Err(e) => e.to_string(),
    }
}

fn date(s: &str) -> time::Date {
    parse_date(s).unwrap()
}

fn org() -> String {
    fixture("org.policy.toml")
}

/// The org fixture with `from` replaced by `to` (which must occur).
fn org_with(from: &str, to: &str) -> String {
    let o = org();
    assert!(o.contains(from), "the org fixture lacks {from:?}");
    o.replacen(from, to, 1)
}

fn lint_text(text: &str, as_of: &str) -> LintReport {
    let doc = format::parse(text.as_bytes()).unwrap();
    lint::lint(&doc, None, date(as_of)).unwrap()
}

fn codes(r: &LintReport, severity: Severity) -> Vec<&'static str> {
    r.findings.iter().filter(|f| f.severity == severity).map(|f| f.code).collect()
}

// ---------------------------------------------------------------------------
// Parsing

#[test]
fn the_fixtures_parse_and_their_pins_hold() {
    let text = org();
    let org = policy(&text);
    assert_eq!(org.level(), format::Level::Org);
    assert_eq!(org.file.default_class, Some(Class::Confidential));
    assert_eq!(org.file.destination.len(), 3);
    assert_eq!(org.file.flow.len(), 3);
    assert!(org.crypto_policy.is_some() && org.crypto_rules.is_some());
    assert_eq!(org.sha256, sha256_hex(text.as_bytes()));

    let waivers = fixture("waivers.toml");
    assert_eq!(
        org.waiver_file_sha256().as_deref(),
        Some(sha256_hex(waivers.as_bytes()).as_str()),
        "org.policy.toml must pin waivers.toml: set waivers.file_sha256 to its SHA-256"
    );
    let project = policy(&fixture("support.policy.toml"));
    assert_eq!(
        project.extends_sha256().as_deref(),
        Some(org.sha256.as_str()),
        "support.policy.toml must pin org.policy.toml: set extends.sha256 to its SHA-256"
    );
    assert!(matches!(format::parse(waivers.as_bytes()), Ok(Document::Waivers(_))));
}

#[test]
fn unknown_keys_are_refused_at_every_level() {
    // Insert an unknown key into every table of the org fixture and of the
    // waiver file, one at a time; each copy must be refused.
    fn tables(v: &toml::Value, path: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
        match v {
            toml::Value::Table(t) => {
                out.push(path.clone());
                for (k, v) in t {
                    path.push(k.clone());
                    tables(v, path, out);
                    path.pop();
                }
            }
            toml::Value::Array(a) => {
                for (i, v) in a.iter().enumerate() {
                    path.push(format!("#{i}"));
                    tables(v, path, out);
                    path.pop();
                }
            }
            _ => {}
        }
    }
    fn at<'a>(v: &'a mut toml::Value, path: &[String]) -> &'a mut toml::Table {
        let mut cur = v;
        for p in path {
            cur = match p.strip_prefix('#') {
                Some(i) => &mut cur.as_array_mut().unwrap()[i.parse::<usize>().unwrap()],
                None => cur.as_table_mut().unwrap().get_mut(p).unwrap(),
            };
        }
        cur.as_table_mut().unwrap()
    }
    for source in [org(), fixture("waivers.toml"), fixture("support.policy.toml")] {
        let root: toml::Value = toml::from_str(&source).unwrap();
        let mut paths = Vec::new();
        tables(&root, &mut Vec::new(), &mut paths);
        assert!(paths.len() > 20 || !source.contains("level = \"org\""), "too few tables: {}", paths.len());
        for path in paths {
            let mut copy = root.clone();
            at(&mut copy, &path).insert("unknown_key_x".into(), toml::Value::Integer(1));
            let text = toml::to_string(&copy).unwrap();
            let err = refused(&text);
            // Three tables have free keys (label values, destination ids and
            // the categories of detected_by); there the entry fails as a value
            // instead.
            let free = path.last().is_some_and(|k| k == "map" || k == "fallback" || k == "detected_by");
            assert!(free || err.contains("unknown field"), "{path:?}: {err}");
        }
    }
}

#[test]
fn only_the_four_classes_exist() {
    assert!(refused(&org_with("[class.public]", "[class.secret]")).contains("unknown field"));
    assert!(refused(&org_with("default_class = \"confidential\"", "default_class = \"secret\"")).contains("unknown variant"));
}

#[test]
fn documents_must_name_their_kind_and_version() {
    assert!(refused(&org_with("schema_version = 2", "schema_version = 1")).contains("policy check"));
    assert!(refused(&org_with("schema_version = 2", "schema_version = 3")).contains("not supported"));
    assert!(refused(&org_with("schema_version = 2\n", "")).contains("missing"));
    assert!(refused(&org_with("kind = \"aegisq-policy\"", "kind = \"other\"")).contains("kind must be"));
    assert!(refused(&org_with("level = \"org\"", "level = \"environment\"")).contains("unknown variant"));
    assert!(refused("\u{feff}schema_version = 2").contains("invalid"));
    assert!(matches!(format::parse(b"\xff\xfe"), Err(FormatError::Parse(_))));
}

#[test]
fn a_waiver_in_a_project_file_is_refused() {
    let project = fixture("support.policy.toml");
    let waiver = fixture("waivers.toml");
    let entry = &waiver[waiver.find("[[waiver]]").unwrap()..];
    let err = refused(&format!("{project}\n{entry}"));
    assert!(err.contains("cannot waive"), "{err}");
    let err = refused(&format!("{project}\n[waivers]\nmax_days = 365\n"));
    assert!(err.contains("cannot waive"), "{err}");
    // The project cannot name kill-switch operators either.
    let err = refused(&format!("{project}\n[kill_switch]\noperators = [\"oidc:me@corp.invalid\"]\n"));
    assert!(err.contains("org policy"), "{err}");
}

#[test]
fn levels_have_their_own_required_keys() {
    let project = fixture("support.policy.toml");
    assert!(refused(&project.replacen("project = \"support\"\n", "", 1)).contains("needs project"));
    let no_extends: String = project.lines().filter(|l| !l.starts_with("extends")).map(|l| format!("{l}\n")).collect();
    assert!(refused(&no_extends).contains("needs extends"));
    assert!(refused(&project.replacen("extends = { sha256 = \"", "extends = { sha256 = \"zz", 1)).contains("64 hexadecimal"));
    assert!(refused(&org_with("default_class", "extends = { sha256 = \"00\" }\ndefault_class")).contains("no parent"));
}

#[test]
fn hosts_and_names_are_exact() {
    for (from, to, why) in [
        ("api.example-provider.invalid:443\"]", "*.example-provider.invalid:443\"]", "exact host:port"),
        ("api.example-provider.invalid:443\"]", "https://api.example-provider.invalid:443\"]", "exact host:port"),
        ("api.example-provider.invalid:443\"]", "api.example-provider.invalid\"]", "exact host:port"),
        ("server_names = [\"api.example-provider.invalid\"]", "server_names = [\"*.example-provider.invalid\"]", "without wildcards"),
        ("approved_hosts = [\"ai-gateway.corp.invalid\"]", "approved_hosts = [\"*.openai.azure.com\"]", "never approved"),
        ("approved_mcp_servers = [\"@corp/mcp-crm\"]", "approved_mcp_servers = [\"@corp/*\"]", "never approved"),
        ("destination = [\"*external\"] }\noutcome = \"allow\"", "destination = [\"*internal\"] }\noutcome = \"allow\"", "only named set"),
        ("deployments = [\"gpt-example-2027-01\"]", "deployments = [\"gpt-*\"]", "exact ids"),
        ("reroute_to = \"internal-llm\"", "reroute_to = \"Internal LLM\"", "not a destination id"),
        ("id = \"openai-eu-gpt\"", "id = \"OpenAI\"", "a-z 0-9"),
        (
            "label_asserters = [\"spiffe://corp/ns/platform/sa/doc-connector\"]",
            "label_asserters = [\"spiffe://corp/*\"]",
            "not a principal",
        ),
        ("evidence = \"https://", "evidence = \"http://", "https link"),
    ] {
        let err = refused(&org_with(from, to));
        assert!(err.contains(why), "{to}: {err}");
    }
}

#[test]
fn deferred_features_are_refused() {
    let err = refused(&org_with("kind = \"redact\", categories", "kind = \"pseudonymize\", categories"));
    assert!(err.contains("G-CRYPTO"), "{err}");
    assert!(refused(&org_with("kind = \"redact\", categories", "kind = \"tokenize\", categories")).contains("G-CRYPTO"));
    assert!(refused(&org_with(
        "categories = [\"pii\"] }\ndeclassifies_to",
        "categories = [\"pii\"], rehydrate_to = [\"principal\"] }\ndeclassifies_to"
    ))
    .contains("unknown field"));
    for tls in ["spki_pins = [\"00\"]", "require_groups = [\"x25519\"]"] {
        let to = format!("tls = {{ server_names = [\"api.example-provider.invalid\"], {tls} }}");
        assert!(refused(&org_with("tls = { server_names = [\"api.example-provider.invalid\"] }", &to)).contains("unknown field"));
    }
    let renamed = org_with("name = \"email\"", "name = \"my-regex\"").replace("detected_by = { pii = [\"email\"] }\n", "");
    assert!(refused(&renamed).contains("built-in"));
}

#[test]
fn rules_hold_together() {
    for (from, to, why) in [
        ("outcome = \"allow-with-transform\"", "outcome = \"allow\"", "only with outcome allow-with-transform"),
        ("transform = { kind = \"redact\", categories = [\"pii\"] }\n", "", "needs a transform"),
        ("reroute_to = \"internal-llm\"\n", "", "needs reroute_to"),
        ("outcome = \"reroute\"", "outcome = \"deny\"", "only with outcome reroute"),
        ("review_by = 2027-11-30", "review_by = 2026-11-01", "before declared_on"),
        ("max_distinct_entities = 200\nmax_bytes = \"50MB\"\n", "", "at least one of"),
        ("window = \"1h\"", "window = \"forever\"", "window"),
        ("id = \"restricted-stays-internal\"", "id = \"public-internal-anywhere-declared\"", "duplicate flow"),
        ("id = \"no-sha1\"", "id = \"aegisq.no-sha1\"", "reserved"),
        ("id = \"crm-customers\"", "id = \"aegisq.crm\"", "reserved"),
        ("names = [\"pii\",", "names = [\"credentials\", \"pii\",", "built in"),
        ("retention = \"days:30\"", "retention = \"days:-1\"", "retention"),
        ("max_days = 90", "max_days = 0", "between 1"),
        ("scopes = [{ project = \"payments\", mode = \"fail-closed\" }]", "scopes = [{ mode = \"fail-closed\" }]", "names no scope"),
        ("match = { db = [\"payments\"], table = [\"cards*\"] }", "match = { }", "names no source"),
        ("match = { db = [\"payments\"], table = [\"cards*\"] }", "match = { db = [] }", "empty list"),
        ("match = { db = [\"payments\"], table = [\"cards*\"] }", "match = { db = [\"[\"] }", "invalid glob"),
        ("description = \"Published material\"", "description = \"bad\\u0007bell\"", "control characters"),
    ] {
        let err = refused(&org_with(from, to));
        assert!(err.contains(why), "{from:?} -> {to:?}: {err}");
    }
}

#[test]
fn transformable_defaults_to_false_and_lint_reports_it() {
    // W1-06b: an explicit flow deny is final in transform mode unless the
    // flow sets `transformable = true`.
    let p = policy(&org());
    assert!(p.file.flow.iter().all(|f| !f.transformable), "transformable defaults to false");
    assert!(lint_text(&org(), "2027-01-01").findings.iter().all(|f| f.code != "transformable-flow"));
    let deny = "\n[[flow]]\nid = \"no-pci-out\"\nmatch = { categories = [\"pci\"], destination = [\"*external\"] }\n\
                transformable = true\noutcome = \"deny\"\n";
    let text = org() + deny;
    let p = policy(&text);
    assert!(p.file.flow.iter().find(|f| f.id == "no-pci-out").unwrap().transformable);
    let r = lint_text(&text, "2027-01-01");
    let f = r.findings.iter().find(|f| f.code == "transformable-flow").expect("lint reports a transformable flow");
    assert_eq!((f.severity, f.location.as_str()), (Severity::Warning, "flow 'no-pci-out'"));
    // Only a boolean.
    let err = refused(&(org() + &deny.replace("transformable = true", "transformable = \"yes\"")));
    assert!(err.contains("invalid"), "{err}");
    // The explicit false is accepted and not reported.
    let r = lint_text(&(org() + &deny.replace("transformable = true", "transformable = false")), "2027-01-01");
    assert!(r.findings.iter().all(|f| f.code != "transformable-flow"));
}

#[test]
fn p0ab_1_lint_reports_a_redaction_that_never_lowers() {
    const CODE: &str = "lowering-never-honoured";
    let codes = |text: &str| {
        lint_text(text, "2027-01-01").findings.iter().filter(|f| f.code == CODE).map(|f| f.message.clone()).collect::<Vec<_>>()
    };
    // The fixture declares that `email` finds all pii, which its redaction
    // matches.
    let o = org();
    assert!(codes(&o).is_empty(), "{:?}", codes(&o));
    let declared = "detected_by = { pii = [\"email\"] }\n";
    assert!(o.contains(declared) && o.contains("categories = [\"pii\"], destination = [\"openai-eu-gpt\"]"));
    let not_declared = codes(&o.replacen(declared, "", 1));
    assert_eq!(not_declared.len(), 1);
    assert!(not_declared[0].contains("matches pii"), "{not_declared:?}");
    for (to, says) in [
        ("categories = [\"pii\", \"phi\"], destination", "matches phi,"),
        ("categories = [\"pii\", \"uncategorised\"], destination", "matches uncategorised,"),
        ("destination", "data of every category"),
    ] {
        let found = codes(&o.replacen("categories = [\"pii\"], destination", to, 1));
        assert!(found.len() == 1 && found[0].contains(says), "{to}: {found:?}");
    }
    // A dropped field lowers without a detector, and a redaction that does
    // not lower needs none.
    for (from, to) in [("kind = \"redact\"", "kind = \"drop-field\""), ("declassifies_to = \"internal\"\n", "")] {
        let text = o.replacen(declared, "", 1).replacen(from, to, 1).replace("[\"redact\"]", "[\"redact\", \"drop-field\"]");
        assert_ne!(text, o.replacen(declared, "", 1));
        assert!(codes(&text).is_empty(), "{to}: {:?}", codes(&text));
    }
}

#[test]
fn lint_reports_a_transform_narrower_than_its_match() {
    // W1-19a: such a flow covers only the categories its transform names.
    assert!(lint_text(&org(), "2027-01-01").findings.iter().all(|f| f.code != "transform-narrower-than-match"));
    let flow = |m: &str, t: &str| {
        format!(
            "\n[[flow]]\nid = \"conf-to-eu-llm-redacted\"\nmatch = {{ class = [\"confidential\"]{m}, destination = [\"openai-eu-gpt\"] }}\n\
             transform = {{ kind = \"redact\"{t} }}\noutcome = \"allow-with-transform\"\n"
        )
    };
    let narrower = [
        (", categories = [\"pii\", \"pci\"]", ", categories = [\"pii\"]"),
        ("", ", categories = [\"pii\"]"),
        (", categories = [\"pii\", \"uncategorised\"]", ", categories = [\"pii\"]"),
    ];
    for (m, t) in narrower {
        let r = lint_text(&(org() + &flow(m, t)), "2027-01-01");
        let f = r.findings.iter().find(|f| f.code == "transform-narrower-than-match").unwrap_or_else(|| panic!("{m} / {t}"));
        assert_eq!((f.severity, f.location.as_str()), (Severity::Warning, "flow 'conf-to-eu-llm-redacted'"));
    }
    for (m, t) in [(", categories = [\"pii\"]", ", categories = [\"pii\", \"pci\"]"), (", categories = [\"pii\"]", ""), ("", "")] {
        let r = lint_text(&(org() + &flow(m, t)), "2027-01-01");
        assert!(r.findings.iter().all(|f| f.code != "transform-narrower-than-match"), "{m} / {t}");
    }
    // `uncategorised` is a known category to lint.
    let r = lint_text(&(org() + &flow(", categories = [\"uncategorised\"]", ", categories = [\"uncategorised\"]")), "2027-01-01");
    assert!(r.findings.iter().all(|f| f.code != "unknown-category"), "{:?}", r.findings);
}

#[test]
fn lint_warns_on_an_allowing_flow_without_categories_when_nothing_names_uncategorised() {
    // W1-19c: a flow without match.categories no longer covers content that
    // gets no category; only a flow that names `uncategorised` does.
    const CODE: &str = "uncategorised-not-covered";
    let found = |r: &LintReport| r.findings.iter().filter(|f| f.code == CODE).map(|f| (f.severity, f.location.clone())).collect::<Vec<_>>();
    // The org fixture: one allowing flow names no categories, and no flow names `uncategorised`.
    let r = lint_text(&org(), "2027-01-01");
    assert_eq!(found(&r), vec![(Severity::Warning, "flow 'public-internal-anywhere-declared'".to_string())]);
    let f = r.findings.iter().find(|f| f.code == CODE).unwrap();
    assert!(f.message.contains("uncategorised") && f.message.contains("default deny"), "{}", f.message);
    // A deny or reroute without categories is not warned about; only allowing flows.
    let r = lint_text(&org_with("outcome = \"allow\"", "outcome = \"deny\""), "2027-01-01");
    assert_eq!(found(&r), Vec::<(Severity, String)>::new());
    // A flow anywhere in the policy that names `uncategorised` silences it.
    let named = "\n[[flow]]\nid = \"uncategorised-to-eu-llm\"\n\
                 match = { class = [\"public\"], categories = [\"uncategorised\"], destination = [\"openai-eu-gpt\"] }\noutcome = \"allow\"\n";
    let r = lint_text(&(org() + named), "2027-01-01");
    assert_eq!(found(&r), Vec::<(Severity, String)>::new(), "{:?}", r.findings);
    // A transform that names it alone does not: the match must name it to cover it.
    let in_transform = "\n[[flow]]\nid = \"conf-to-eu-llm-redacted\"\n\
                        match = { class = [\"confidential\"], categories = [\"pii\"], destination = [\"openai-eu-gpt\"] }\n\
                        transform = { kind = \"redact\", categories = [\"pii\", \"uncategorised\"] }\noutcome = \"allow-with-transform\"\n";
    let r = lint_text(&(org() + in_transform), "2027-01-01");
    assert_eq!(found(&r).len(), 1, "{:?}", r.findings);
    // Allowing flows of each permissive outcome are warned about.
    for outcome in ["warn", "allow-with-transform"] {
        let extra = format!(
            "\n[[flow]]\nid = \"all-to-eu-llm\"\nmatch = {{ class = [\"confidential\"], destination = [\"openai-eu-gpt\"] }}\n{}outcome = \"{outcome}\"\n",
            if outcome == "warn" { "" } else { "transform = { kind = \"redact\" }\n" }
        );
        let r = lint_text(&(org() + &extra), "2027-01-01");
        assert!(found(&r).contains(&(Severity::Warning, "flow 'all-to-eu-llm'".to_string())), "{outcome}: {:?}", r.findings);
    }
}

#[test]
fn lint_warns_on_a_waiver_without_categories_when_no_waiver_names_uncategorised() {
    // W1-19d: a waiver grant without categories no longer reaches content
    // that gets no category; only a grant that names `uncategorised` does.
    const CODE: &str = "waiver-uncategorised-not-reached";
    let found = |r: &LintReport| r.findings.iter().filter(|f| f.code == CODE).map(|f| (f.severity, f.location.clone())).collect::<Vec<_>>();
    let waiver = |id: &str, cats: &str| {
        format!(
            "\n[[waiver]]\nid = \"{id}\"\nloosens = \"flow\"\n\
             grant = {{ class = [\"internal\"], destination = [\"anthropic-us\"]{cats}, outcome = \"allow\" }}\n\
             approved_by = \"Example Approver\"\nreason = \"Synthetic evaluation\"\ngranted_on = 2027-01-17\nuntil = 2027-01-31\n"
        )
    };
    let r = lint_text(&(org() + &waiver("eval", "")), "2027-01-01");
    assert_eq!(found(&r), vec![(Severity::Warning, "waiver 'eval'".to_string())], "{:#?}", r.findings);
    let f = r.findings.iter().find(|f| f.code == CODE).unwrap();
    assert!(f.message.contains("uncategorised") && f.message.contains("grant.categories"), "{}", f.message);
    // A grant that lists categories is not warned about.
    let r = lint_text(&(org() + &waiver("eval", ", categories = [\"pii\"]")), "2027-01-01");
    assert_eq!(found(&r), Vec::<(Severity, String)>::new());
    // A waiver anywhere in the policy whose grant names `uncategorised` silences it.
    let r = lint_text(&(org() + &waiver("eval", "") + &waiver("eval-uncategorised", ", categories = [\"uncategorised\"]")), "2027-01-01");
    assert_eq!(found(&r), Vec::<(Severity, String)>::new(), "{:#?}", r.findings);
    // A flow that names it does not: flows and waivers are separate.
    let flow = "\n[[flow]]\nid = \"uncategorised-to-eu-llm\"\n\
                match = { class = [\"public\"], categories = [\"uncategorised\"], destination = [\"openai-eu-gpt\"] }\noutcome = \"allow\"\n";
    let r = lint_text(&(org() + flow + &waiver("eval", "")), "2027-01-01");
    assert_eq!(found(&r).len(), 1, "{:#?}", r.findings);
    // The pinned waiver file is linted the same way, with the org's waivers counted.
    let org_doc = format::parse(org().as_bytes()).unwrap();
    let waivers = format::parse(fixture("waivers.toml").as_bytes()).unwrap();
    let r = lint::lint(&waivers, Some(&org_doc), date("2027-01-01")).unwrap();
    assert_eq!(found(&r), vec![(Severity::Warning, "waiver 'support-eval-anthropic-2027q1'".to_string())], "{:#?}", r.findings);
}

#[test]
fn waivers_are_checked_where_they_stand() {
    let w = fixture("waivers.toml");
    for (from, to, why) in [
        ("until = 2027-01-31", "until = 2027-01-01", "before granted_on"),
        ("outcome = \"allow\" }", "outcome = \"deny\" }", "grant.outcome"),
        // AQ-01: a grant carries no transform, so it cannot grant one.
        ("outcome = \"allow\" }", "outcome = \"allow-with-transform\" }", "allow-with-transform is refused"),
        ("loosens = \"flow\"", "loosens = \"limit\"", "grant.limit"),
        ("approved_by = \"Example Approver\"", "approved_by = \" \"", "empty"),
        ("until = 2027-01-31\n", "", "missing field `until`"),
        ("granted_on = 2027-01-17", "granted_on = 2027-01-17T10:00:00Z", "without a time"),
    ] {
        assert!(w.contains(from), "{from}");
        let err = refused(&w.replacen(from, to, 1));
        assert!(err.contains(why), "{from:?} -> {to:?}: {err}");
    }
}

#[test]
fn size_caps_hold() {
    let big = format!("schema_version = 2\nkind = \"aegisq-policy\"\nlevel = \"org\"\n#{}\n", "x".repeat(format::MAX_POLICY_BYTES));
    assert!(matches!(format::parse(big.as_bytes()), Err(FormatError::TooLarge { .. })));

    let mut many = org();
    let flow = "\n[[flow]]\nid = \"f{i}\"\nmatch = { class = [\"public\"] }\noutcome = \"deny\"\n";
    for i in 0..=format::MAX_ENTRIES {
        many.push_str(&flow.replace("{i}", &i.to_string()));
    }
    assert!(many.len() < format::MAX_POLICY_BYTES);
    assert!(refused(&many).contains("more than 4096 flows"));

    let long_list = (0..=format::MAX_LIST).map(|i| format!("\"d{i}\"")).collect::<Vec<_>>().join(", ");
    let err = refused(&org_with("destination = [\"openai-eu-gpt\"] }", &format!("destination = [{long_list}] }}")));
    assert!(err.contains("more than 256"), "{err}");

    let long_name = "n".repeat(257);
    assert!(refused(&org_with("name = \"Corp", &format!("name = \"{long_name}"))).contains("longer than"));

    // Deep nesting is an error, never a stack overflow.
    let deep = format!("schema_version = 2\nkind = \"aegisq-policy\"\nx = {}1{}\n", "[".repeat(100_000), "]".repeat(100_000));
    assert!(format::parse(deep.as_bytes()).is_err());
    let deep = format!("schema_version = 2\nkind = \"aegisq-policy\"\nx = {}\n", "{ a = ".repeat(50_000) + "1" + &" }".repeat(50_000));
    assert!(format::parse(deep.as_bytes()).is_err());
}

#[test]
fn every_truncation_and_some_noise_fail_cleanly() {
    for text in [org(), fixture("support.policy.toml"), fixture("waivers.toml")] {
        let bytes = text.as_bytes();
        for n in 0..bytes.len() {
            let _ = format::parse(&bytes[..n]);
        }
        let mut noisy = bytes.to_vec();
        for i in (0..noisy.len()).step_by(37) {
            noisy[i] ^= 0x5a;
            let _ = format::parse(&noisy);
        }
    }
}

#[test]
fn crypto_keeps_the_meaning_of_aegisq_toml_and_v1_rules() {
    let org = policy(&org());
    let crypto = org.crypto_policy.as_ref().unwrap();
    assert_eq!(crypto.defaults.data_lifetime_years, 10.0);
    assert_eq!(crypto.defaults.migration_years, 5.0);
    let rules = org.crypto_rules.as_ref().unwrap();
    assert_eq!(rules.rules().len(), 1);
    assert_eq!(rules.rules()[0].id, "no-sha1");

    // The v1 invariant still holds inside [crypto]: no rule waives private keys.
    let waive = "[[crypto.rule]]\nid = \"waive-keys\"\ndescription = \"x\"\naction = \"waive\"\nmatch = { asset = [\"private-key\"] }\n";
    let err = refused(&org_with("[[crypto.rule]]", &format!("{waive}\n[[crypto.rule]]")));
    assert!(err.contains("cannot be waived"), "{err}");
    assert!(refused(&org_with("severity = \"critical\"", "severity = \"critical\"\nbogus = 1")).contains("unknown field"));
    assert!(refused(&org_with("migration_years = 5", "migration_years = -5")).contains("between 0 and 200"));
    assert!(refused(&org_with("[crypto.mosca]", "[crypto.mosca]\nbogus = 1")).contains("unknown field"));
    assert!(refused(&org_with("min_version = \"1.3\"", "min_version = \"1.1\"")).contains("unknown variant"));
    assert!(refused(&org_with("\"x25519\", \"secp256r1\"", "\"x25519 secp256r1\"")).contains("TLS group"));
}

#[test]
fn v1_rule_files_and_aegisq_toml_load_unchanged() {
    // Every v1 rule file and aegisq.toml the repository ships still loads
    // with its own parser, and neither parser accepts a v2 document.
    let mut rule_files = vec![repo().join("crates/aegisq-cli/tests/policy/archive-key-transport.toml")];
    for dir in ["examples/policies", "tests/compat/v0.8.0/policies"] {
        for e in std::fs::read_dir(repo().join(dir)).unwrap().flatten() {
            if e.path().extension().is_some_and(|x| x == "toml") {
                rule_files.push(e.path());
            }
        }
    }
    assert!(rule_files.len() >= 5);
    for f in &rule_files {
        let bytes = std::fs::read(f).unwrap();
        RuleSet::from_bytes(&bytes).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        let err = format::parse(&bytes).unwrap_err().to_string();
        assert!(err.contains("policy check"), "{}: {err}", f.display());
    }
    for v in ["v0.4.0", "v0.8.0"] {
        let text = std::fs::read_to_string(repo().join(format!("tests/compat/{v}/aegisq.toml"))).unwrap();
        Policy::from_toml(&text).unwrap();
        assert!(format::parse(text.as_bytes()).is_err());
    }
    for v2 in [org(), fixture("support.policy.toml"), fixture("waivers.toml")] {
        assert!(RuleSet::from_bytes(v2.as_bytes()).is_err(), "a v1 rule loader accepted a v2 document");
        assert!(Policy::from_toml(&v2).is_err(), "the aegisq.toml loader accepted a v2 document");
    }
}

// ---------------------------------------------------------------------------
// Lint

#[test]
fn the_org_fixture_lints_clean_before_its_dates() {
    let r = lint_text(&org(), "2027-01-01");
    assert_eq!(codes(&r, Severity::Error), Vec::<&str>::new(), "{:#?}", r.findings);
    // Its allowing flow without categories does not cover uncategorised content (W1-19c).
    assert_eq!(codes(&r, Severity::Warning), vec!["uncategorised-not-covered"], "{:#?}", r.findings);
    assert_eq!((r.errors, r.warnings), (0, 1));
    assert_eq!(r.status, "UNREVIEWED");
    assert_eq!(r.sha256, sha256_hex(org().as_bytes()));
    let d = r.destinations.iter().find(|d| d.id == "openai-eu-gpt").unwrap();
    assert!(!d.lapsed);
    assert_eq!((d.retention.as_str(), d.training_use.as_str()), ("zdr-contracted", "excluded-by-contract"));
}

#[test]
fn a_declaration_past_review_by_reads_as_unknown() {
    // review_by is the last day the declaration holds.
    let on = lint_text(&org(), "2027-11-30");
    let d = on.destinations.iter().find(|d| d.id == "openai-eu-gpt").unwrap();
    assert!(!d.lapsed && d.retention == "zdr-contracted");

    let after = lint_text(&org(), "2027-12-01");
    let d = after.destinations.iter().find(|d| d.id == "openai-eu-gpt").unwrap();
    assert!(d.lapsed);
    assert_eq!((d.declared_retention.as_str(), d.retention.as_str()), ("zdr-contracted", "unknown"));
    assert_eq!((d.declared_training_use.as_str(), d.training_use.as_str()), ("excluded-by-contract", "unknown"));
    assert!(after.findings.iter().any(|f| f.code == "declaration-lapsed" && f.location == "destination 'openai-eu-gpt'"));
    // The flow that requires zdr-contracted can no longer allow anything.
    assert!(after.findings.iter().any(|f| f.code == "require-never-met" && f.location == "flow 'conf-pii-to-eu-llm-redacted'"));
    let json: Value = serde_json::from_str(&after.to_json()).unwrap();
    let dest = json["destinations"].as_array().unwrap().iter().find(|d| d["id"] == "openai-eu-gpt").unwrap();
    assert_eq!(dest["retention"], "unknown");
    assert_eq!(dest["training_use"], "unknown");

    // The library agrees.
    let p = policy(&org());
    let d = p.destination("openai-eu-gpt").unwrap();
    assert_eq!(d.effective_retention(date("2027-12-01")), Retention::Unknown);
    assert_eq!(d.effective_training_use(date("2027-12-01")), TrainingUse::Unknown);
    assert_eq!(d.effective_retention(date("2027-11-30")), Retention::ZdrContracted);
    // A note shortly before.
    assert!(lint_text(&org(), "2027-11-10").findings.iter().any(|f| f.code == "declaration-lapses-soon"));
}

/// V9-2: before `declared_on`, as after `review_by`.
#[test]
fn a_declaration_that_nobody_has_made_yet_reads_as_unknown() {
    let before = lint_text(&org(), "2026-11-29");
    let d = before.destinations.iter().find(|d| d.id == "openai-eu-gpt").unwrap();
    assert!(!d.lapsed);
    assert_eq!((d.retention.as_str(), d.training_use.as_str()), ("unknown", "unknown"));
    assert!(before.findings.iter().any(|f| f.code == "declared-in-the-future" && f.location == "destination 'openai-eu-gpt'"));
    assert!(before.findings.iter().any(|f| f.code == "require-never-met" && f.location == "flow 'conf-pii-to-eu-llm-redacted'"));
    let on = lint_text(&org(), "2026-11-30");
    let d = on.destinations.iter().find(|d| d.id == "openai-eu-gpt").unwrap();
    assert_eq!((d.retention.as_str(), d.training_use.as_str()), ("zdr-contracted", "excluded-by-contract"));
    let p = policy(&org());
    let d = p.destination("openai-eu-gpt").unwrap();
    let there = |day: &str| d.effective_jurisdictions(date(day)).to_vec();
    assert_eq!((there("2026-11-29").len(), there("2026-11-30"), there("2027-12-01").len()), (0, d.jurisdictions.clone(), 0));
}

#[test]
fn lint_reports_the_checks_of_section_14() {
    // Missing default_class.
    let r = lint_text(&org_with("default_class = \"confidential\"\n", ""), "2027-01-01");
    assert!(codes(&r, Severity::Error).contains(&"missing-default-class"));
    // Unknown destination, category and source.
    let r = lint_text(&org_with("reroute_to = \"internal-llm\"", "reroute_to = \"nowhere\""), "2027-01-01");
    assert!(codes(&r, Severity::Error).contains(&"unknown-destination"), "{:#?}", r.findings);
    let r = lint_text(&org_with("categories = [\"pci\"]", "categories = [\"pcix\"]"), "2027-01-01");
    assert!(codes(&r, Severity::Error).contains(&"unknown-category"));
    let r = lint_text(
        &org_with("match = { class = [\"restricted\"],", "match = { source = [\"nope\"], class = [\"restricted\"],"),
        "2027-01-01",
    );
    assert!(codes(&r, Severity::Error).contains(&"unknown-source"));
    // A detector-only allow rule.
    let extra =
        "\n[[flow]]\nid = \"email-ok\"\nmatch = { detected = [\"email\"], destination = [\"anthropic-us\"] }\noutcome = \"allow\"\n";
    let r = lint_text(&(org() + extra), "2027-01-01");
    assert!(codes(&r, Severity::Warning).contains(&"detector-only-allow"));
    // An allow rule a deny rule covers never decides.
    let extra = "\n[[flow]]\nid = \"deny-all-external\"\nmatch = { destination = [\"*external\"] }\noutcome = \"deny\"\n";
    let r = lint_text(&(org() + extra), "2027-01-01");
    assert!(r.findings.iter().any(|f| f.code == "unreachable-rule" && f.location == "flow 'public-internal-anywhere-declared'"));
    assert!(r.findings.iter().any(|f| f.code == "unreachable-rule" && f.location == "flow 'conf-pii-to-eu-llm-redacted'"));
    // Declassifying restricted, or a class that does not allow it.
    let r = lint_text(
        &org_with("match = { class = [\"confidential\"], categories", "match = { class = [\"restricted\"], categories"),
        "2027-01-01",
    );
    assert!(codes(&r, Severity::Error).contains(&"declassification-not-allowed"));
    let r = lint_text(&org_with("declassifiable_by = []", "declassifiable_by = [\"redact\"]"), "2027-01-01");
    assert!(codes(&r, Severity::Warning).contains(&"restricted-declassifiable"));
    // A TEE-required destination is unreachable.
    let r = lint_text(&org_with("credential_ref = \"openai-eu-prod\"", "tee = \"required\""), "2027-01-01");
    assert!(codes(&r, Severity::Warning).contains(&"tee-unreachable"));
    // A declaration made after the date of the check, and an internationalised
    // host, which may look like another one (F15).
    let r = lint_text(&org(), "2026-11-29");
    assert!(codes(&r, Severity::Warning).contains(&"declared-in-the-future"));
    let r = lint_text(&org(), "2026-11-30");
    assert!(!codes(&r, Severity::Warning).contains(&"declared-in-the-future"));
    assert!(!codes(&r, Severity::Warning).contains(&"internationalised-host"));
    let named = org().replacen("server_names = [\"", "server_names = [\"xn--bcher-kva.invalid\", \"", 1);
    assert!(codes(&lint_text(&named, "2027-01-01"), Severity::Warning).contains(&"internationalised-host"));
}

#[test]
fn lint_checks_waivers() {
    let inline = |w: &str| {
        let waiver = fixture("waivers.toml");
        let entry = waiver[waiver.find("[[waiver]]").unwrap()..].to_string();
        org() + "\n" + &entry.replace("until = 2027-01-31", w)
    };
    let r = lint_text(&inline("until = 2027-01-31"), "2027-01-01");
    assert_eq!(r.errors, 0, "{:#?}", r.findings);
    assert_eq!(r.waivers.len(), 1);
    assert_eq!(r.waivers[0].days_left, 30);
    // Longer than max_days: refused where the file holds both (F15), so that
    // `policy test` and `policy resolve` refuse it as lint does; a separate
    // waiver file is checked against its parent.
    let e = refused(&inline("until = 2027-04-30"));
    assert!(e.contains("more than 90"), "{e}");
    let long = fixture("waivers.toml").replace("until = 2027-01-31", "until = 2027-04-30");
    let pin = |t: &str| {
        let line = org().lines().find(|l| l.starts_with("file_sha256 = ")).unwrap().to_string();
        org_with(&line, &format!("file_sha256 = \"{}\"", sha256_hex(t.as_bytes())))
    };
    let parent = format::parse(pin(&long).as_bytes()).unwrap();
    let r = lint::lint(&format::parse(long.as_bytes()).unwrap(), Some(&parent), date("2027-01-01")).unwrap();
    assert!(codes(&r, Severity::Error).contains(&"waiver-too-long"), "{:#?}", r.findings);
    let r = lint_text(&inline("until = 2027-01-31"), "2027-02-01");
    assert!(codes(&r, Severity::Warning).contains(&"waiver-expired"));
    assert!(r.waivers[0].expired);
    let r = lint_text(&inline("until = 2027-01-31"), "2027-01-20");
    assert!(codes(&r, Severity::Warning).contains(&"waiver-expires-soon"));
    let r = lint_text(&inline("until = 2027-01-31").replace("grant = { class = [\"internal\"],", "grant = {"), "2027-01-01");
    assert!(codes(&r, Severity::Error).contains(&"waiver-not-waivable"), "{:#?}", r.findings);
}

#[test]
fn lint_against_a_parent_checks_the_pins() {
    let org_doc = format::parse(org().as_bytes()).unwrap();
    let project = format::parse(fixture("support.policy.toml").as_bytes()).unwrap();
    let waivers = format::parse(fixture("waivers.toml").as_bytes()).unwrap();

    let r = lint::lint(&project, Some(&org_doc), date("2027-01-01")).unwrap();
    assert_eq!(r.errors, 0, "{:#?}", r.findings);
    assert_eq!(r.parent.as_ref().unwrap().sha256, org_doc.sha256());
    let alone = lint::lint(&project, None, date("2027-01-01")).unwrap();
    assert!(codes(&alone, Severity::Warning).contains(&"unchecked-references"));

    let r = lint::lint(&waivers, Some(&org_doc), date("2027-01-01")).unwrap();
    assert_eq!(r.errors, 0, "{:#?}", r.findings);

    // A parent that is not the pinned one is refused before anything is linted.
    let other_org = format::parse(org_with("name = \"Corp", "name = \"Other").as_bytes()).unwrap();
    assert!(matches!(lint::lint(&project, Some(&other_org), date("2027-01-01")), Err(LintError::ParentDigest { .. })));
    let other_pin = org_with("file_sha256 = \"", &format!("file_sha256 = \"{}\" # \"", "0".repeat(64)));
    let other_pin = format::parse(other_pin.as_bytes()).unwrap();
    assert!(matches!(lint::lint(&waivers, Some(&other_pin), date("2027-01-01")), Err(LintError::WaiverDigest { .. })));
    let unpinned = format::parse(org_with("file_sha256 = \"", "# file_sha256 = \"").as_bytes()).unwrap();
    assert!(matches!(lint::lint(&waivers, Some(&unpinned), date("2027-01-01")), Err(LintError::WaiverUnpinned)));
    assert!(matches!(lint::lint(&org_doc, Some(&org_doc), date("2027-01-01")), Err(LintError::OrgWithParent)));
    assert!(matches!(lint::lint(&project, Some(&project), date("2027-01-01")), Err(LintError::ParentNotOrg)));

    // With the parent, the project's references are checked.
    let bad = fixture("support.policy.toml").replace("categories = [\"source-code\"]", "categories = [\"secret-sauce\"]");
    // Changing the project does not change the pin it holds on the org.
    let bad = format::parse(bad.as_bytes()).unwrap();
    let r = lint::lint(&bad, Some(&org_doc), date("2027-01-01")).unwrap();
    assert!(codes(&r, Severity::Error).contains(&"unknown-category"));
}

#[test]
fn lint_output_carries_no_free_text_beyond_validated_fields() {
    // Messages are built from ids, names and dates. Descriptions, reasons,
    // tickets, evidence links and label names never reach lint output.
    let marker = "ZQXJMARKER";
    let text = org()
        .replace("Published material", &format!("Published {marker}"))
        .replace("contracts.corp.invalid", &format!("{}.corp.invalid", marker.to_lowercase()))
        .replace("Corp-Restricted", &format!("Corp-{marker}"));
    let waiver = fixture("waivers.toml");
    let entry = waiver[waiver.find("[[waiver]]").unwrap()..].replace("Two-week", marker).replace("SEC-481", marker);
    let text = text + "\n" + &entry;
    for as_of in ["2027-01-01", "2027-01-25", "2030-01-01"] {
        let json = lint_text(&text, as_of).to_json();
        assert!(!json.to_lowercase().contains(&marker.to_lowercase()), "{json}");
    }
}

// ---------------------------------------------------------------------------
// Published schema

fn schemas_dir() -> PathBuf {
    repo().join("schemas")
}

#[test]
fn data_policy_schema_is_current() {
    let path = schemas_dir().join("aegisq-policy.v2.schema.json");
    let generated = format::schema();
    if std::env::var_os(UPDATE_VAR).is_some_and(|v| v == "1") {
        std::fs::write(&path, &generated).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!("{}: {e} (generate it with {UPDATE_VAR}=1 cargo test -p aegisq-policy --test data_policy)", path.display())
    });
    assert!(
        committed == generated,
        "{} is out of date with the Rust types; regenerate it with {UPDATE_VAR}=1 cargo test -p aegisq-policy --test data_policy and review the diff",
        path.display()
    );
}

#[test]
fn the_schema_rejects_unknown_keys_everywhere_and_reuses_v1_rules() {
    let s: Value = serde_json::from_str(&format::schema()).unwrap();
    assert_eq!(s["$schema"], "https://json-schema.org/draft/2020-12/schema");
    let defs = s["$defs"].as_object().unwrap();
    let policy = &defs["PolicyFile"];
    assert_eq!(policy["properties"]["schema_version"]["const"], 2);
    assert_eq!(policy["properties"]["kind"]["const"], "aegisq-policy");
    assert_eq!(defs["WaiverFile"]["properties"]["kind"]["const"], "aegisq-policy-waivers");
    let mut objects = 0;
    for (name, def) in defs {
        if def.get("properties").is_some() {
            objects += 1;
            assert_eq!(def["additionalProperties"], false, "{name} allows unknown keys");
        }
    }
    assert!(objects > 25, "{objects}");
    assert_eq!(defs["Crypto"]["properties"]["rule"]["items"]["$ref"], "#/$defs/Rule");
    let v1: Value = serde_json::from_str(&rules::rules_schema()).unwrap();
    assert_eq!(defs["Rule"], v1["$defs"]["Rule"]);
    let mut required: Vec<&str> = defs["Waiver"]["required"].as_array().unwrap().iter().map(|r| r.as_str().unwrap()).collect();
    required.sort();
    assert_eq!(required, ["approved_by", "grant", "granted_on", "id", "loosens", "reason", "until"]);
}

#[test]
fn fp_4_lint_warns_on_reroute_rules_that_can_meet_with_different_targets() {
    const CODE: &str = "reroute-conflict";
    let found = |r: &LintReport| r.findings.iter().filter(|f| f.code == CODE).map(|f| f.location.clone()).collect::<Vec<_>>();
    let reroute = |id: &str, m: &str, to: &str| {
        format!("\n[[flow]]\nid = \"{id}\"\nmatch = {{ {m} }}\noutcome = \"reroute\"\nreroute_to = \"{to}\"\n")
    };
    // The org's own reroute is alone: nothing to report.
    assert_eq!(found(&lint_text(&org(), "2027-01-01")), Vec::<String>::new());
    // A second reroute that can meet it, to another target.
    let text = org() + &reroute("r-pii-eu", "categories = [\"pii\"], destination = [\"anthropic-us\"]", "openai-eu-gpt");
    let r = lint_text(&text, "2027-01-01");
    assert_eq!(found(&r), vec!["flow 'r-pii-eu'".to_string()], "{:?}", r.findings);
    let f = r.findings.iter().find(|f| f.code == CODE).unwrap();
    assert_eq!(f.severity, Severity::Warning);
    assert!(f.message.contains("restricted-stays-internal") && f.message.contains("aegisq.reroute-failed"), "{}", f.message);
    // The same target, or classes that cannot meet: nothing.
    let same = org() + &reroute("r-same", "destination = [\"anthropic-us\"]", "internal-llm");
    assert_eq!(found(&lint_text(&same, "2027-01-01")), Vec::<String>::new());
    let apart = org() + &reroute("r-public", "class = [\"public\"], destination = [\"anthropic-us\"]", "openai-eu-gpt");
    assert_eq!(found(&lint_text(&apart, "2027-01-01")), Vec::<String>::new());
}
