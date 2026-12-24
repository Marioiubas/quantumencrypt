//! Org -> project inheritance (docs/PLAN_2.0.md W1-05-policy-resolve;
//! docs/design/data-policy.md section 6): the effective policy, the closed
//! list of section 6.2, the outcome-based check of threat rows P24 and P25,
//! and differential tests over generated facts.
//!
//! Fixtures are synthetic: every host is under `.invalid`, every name is
//! made up.

use aegisq_policy::data::format::{self, Class, DataPolicy, Document, Level};
use aegisq_policy::data::resolve::{self, ResolveError, Resolved};
use aegisq_policy::rules::sha256_hex;
use std::path::Path;

const UPDATE_VAR: &str = "AEGISQ_UPDATE_SCHEMAS";

fn fixture(name: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data_policy").join(name)).unwrap()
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

/// A project policy pinned to `org`, with `body` after its header.
fn project(org: &str, body: &str) -> String {
    format!(
        "schema_version = 2\nkind = \"aegisq-policy\"\nlevel = \"project\"\nname = \"Support\"\nproject = \"support\"\n\
         extends = {{ sha256 = \"{}\" }}\n{body}",
        sha256_hex(org.as_bytes())
    )
}

fn ok(org: &str, child: &str) -> Resolved {
    match resolve::resolve(org.as_bytes(), child.as_bytes()) {
        Ok(r) => r,
        Err(e) => panic!("{e}\n--- child:\n{child}"),
    }
}

/// The codes of every refusal.
fn refused(org: &str, child: &str) -> Vec<&'static str> {
    match resolve::resolve(org.as_bytes(), child.as_bytes()) {
        Ok(r) => panic!("resolved:\n{}\n--- child:\n{child}", r.text),
        Err(ResolveError::Refused(r)) => r.iter().map(|r| r.code).collect(),
        Err(e) => panic!("refused, but not by a check: {e}"),
    }
}

fn refused_with(org: &str, child: &str, code: &str) -> String {
    let codes = refused(org, child);
    assert!(codes.contains(&code), "expected {code}, got {codes:?}\n--- child:\n{child}");
    resolve::resolve(org.as_bytes(), child.as_bytes()).unwrap_err().to_string()
}

fn policy(text: &str) -> Box<DataPolicy> {
    match format::parse(text.as_bytes()).unwrap() {
        Document::Policy(p) => p,
        Document::Waivers(_) => panic!("a waiver file"),
    }
}

/// The effective text without the copy of the org file it carries.
fn merged(r: &Resolved) -> String {
    let mut t: toml::Table = toml::from_str(&r.text).unwrap();
    assert!(t["resolved_from"].as_table_mut().unwrap().remove("parent").is_some());
    toml::to_string(&t).unwrap()
}

// ---------------------------------------------------------------------------
// The effective policy

#[test]
fn the_design_example_resolves_to_an_effective_policy() {
    let org = org();
    let support = fixture("support.policy.toml");
    let r = ok(&org, &support);
    assert!(r.text.starts_with(resolve::EFFECTIVE_HEADER), "{}", r.text);
    assert!(r.text.contains("UNREVIEWED"));
    assert_eq!(r.sha256, sha256_hex(r.text.as_bytes()));
    assert_eq!(r.parent_sha256, sha256_hex(org.as_bytes()));
    assert_eq!(r.child_sha256, sha256_hex(support.as_bytes()));

    let e = &r.policy;
    assert_eq!(e.level(), Level::Effective);
    assert_eq!(e.file.project.as_deref(), Some("support"));
    let from = e.file.resolved_from.as_ref().unwrap();
    assert_eq!((from.parent_sha256.as_str(), from.child_sha256.as_str()), (r.parent_sha256.as_str(), r.child_sha256.as_str()));
    assert!(e.file.extends.is_none());
    // The project's warn raises the org's observe; the org's scope stays.
    let mode = e.file.mode.as_ref().unwrap();
    assert_eq!(mode.default, Some(format::Mode::Warn));
    assert_eq!(mode.scopes.as_ref().unwrap().len(), 1);
    // The org's flows first, then the project's.
    let flows: Vec<&str> = e.file.flow.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(
        flows,
        ["public-internal-anywhere-declared", "conf-pii-to-eu-llm-redacted", "restricted-stays-internal", "support-no-source-code-out"]
    );
    // The same limit id lowers the maximum and keeps the org's other maxima.
    assert_eq!(e.file.limit.len(), 1);
    assert_eq!(e.file.limit[0].max_distinct_entities, Some(50));
    assert_eq!(e.file.limit[0].max_bytes.map(|b| b.0), Some(50_000_000));
    // Everything else is the org's.
    assert_eq!(e.file.default_class, Some(Class::Confidential));
    assert_eq!(e.file.destination.len(), 3);
    assert_eq!(e.waiver_file_sha256(), policy(&org).waiver_file_sha256());
    assert!(e.crypto_rules.is_some() && e.crypto_policy.is_some());
    assert_eq!(e.file.kill_switch.as_ref().unwrap().operators.as_ref().unwrap().len(), 1);
}

#[test]
fn the_effective_policy_and_its_digest_are_byte_identical_across_runs() {
    let org = org();
    let support = fixture("support.policy.toml");
    let first = ok(&org, &support);
    for _ in 0..5 {
        let again = ok(&org, &support);
        assert_eq!(again.text, first.text);
        assert_eq!(again.sha256, first.sha256);
    }
    // Pinned: a change to the writer shows up here and must be reviewed.
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data_policy/support.effective.toml");
    if std::env::var_os(UPDATE_VAR).is_some_and(|v| v == "1") {
        std::fs::write(&path, &first.text).unwrap();
    }
    let pinned = std::fs::read_to_string(&path).unwrap_or_default();
    assert_eq!(
        first.text,
        pinned,
        "the effective policy changed; review it and regenerate {} with {UPDATE_VAR}=1 cargo test -p aegisq-policy --test data_resolve",
        path.display()
    );
}

#[test]
fn an_effective_policy_lints_like_an_org_and_is_never_a_parent() {
    let org = org();
    let r = ok(&org, &fixture("support.policy.toml"));
    let doc = format::parse(r.text.as_bytes()).unwrap();
    let report = aegisq_policy::data::lint::lint(&doc, None, aegisq_policy::rules::parse_date("2027-01-01").unwrap()).unwrap();
    assert_eq!(report.errors, 0, "{}", report.to_json());
    assert!(aegisq_policy::data::lint::lint(&doc, Some(&doc), aegisq_policy::rules::parse_date("2027-01-01").unwrap()).is_err());
    // Neither side of resolve accepts it.
    let child = project(&r.text, "");
    assert!(matches!(resolve::resolve(r.text.as_bytes(), child.as_bytes()), Err(ResolveError::ParentNotOrg)));
    assert!(matches!(resolve::resolve(org.as_bytes(), r.text.as_bytes()), Err(ResolveError::ChildNotProject)));
}

#[test]
fn an_effective_policy_needs_its_provenance() {
    let org = org();
    let r = ok(&org, &fixture("support.policy.toml"));
    for (from, to) in
        [("level = \"effective\"", "level = \"org\""), ("[resolved_from]", "[resolved_from_x]"), ("project = \"support\"", "")]
    {
        let text = r.text.replacen(from, to, 1);
        assert!(format::parse(text.as_bytes()).is_err(), "accepted with {from:?} -> {to:?}");
    }
    // resolved_from and hide_destinations belong to their own levels.
    let o = org_with("default_class = \"confidential\"", "default_class = \"confidential\"\nhide_destinations = [\"anthropic-us\"]");
    assert!(format::parse(o.as_bytes()).unwrap_err().to_string().contains("hide_destinations belongs to a project policy"));
    let c = project(&org, &format!("[resolved_from]\nparent_sha256 = \"{0}\"\nchild_sha256 = \"{0}\"\nparent = \"\"\n", "0".repeat(64)));
    assert!(format::parse(c.as_bytes()).unwrap_err().to_string().contains("resolved_from belongs to an effective policy"));
}

#[test]
fn an_effective_policy_carries_its_org_policy_word_for_word() {
    // The org's own decision is the floor of the effective one (S-11.6), so
    // the file carries it, whatever its line ends and quotes.
    for org in [org(), org().replace('\n', "\r\n"), format!("\n\n{}\n# '\u{27}\u{27} \"\"\" \\ \\u0041 \u{e9}\t.  \n\n", org())] {
        let r = ok(&org, &project(&org, ""));
        assert_eq!(r.policy.file.resolved_from.as_ref().unwrap().parent, org);
        let read = policy(&r.text);
        let floor = read.org.as_ref().expect("the org policy is read with it");
        assert_eq!((floor.sha256.as_str(), floor.level()), (sha256_hex(org.as_bytes()).as_str(), Level::Org));
        assert!(policy(&org).org.is_none());
    }
}

#[test]
fn an_effective_policy_whose_org_policy_is_changed_or_missing_is_refused() {
    let org = org();
    let r = ok(&org, &project(&org, ""));
    let edit = |f: &dyn Fn(&mut toml::Table)| {
        let mut t: toml::Table = toml::from_str(&r.text).unwrap();
        f(t["resolved_from"].as_table_mut().unwrap());
        format::parse(toml::to_string(&t).unwrap().as_bytes()).map(|_| ()).unwrap_err().to_string()
    };
    // A file written before the copy was added: resolve it again.
    let e = edit(&|t| drop(t.remove("parent")));
    assert!(e.contains("missing field `parent`"), "{e}");
    // One word changed: the digest no longer matches.
    let looser = org.replacen("outcome = \"reroute\"\nreroute_to = \"internal-llm\"", "outcome = \"allow\"", 1);
    let e = edit(&|t| drop(t.insert("parent".into(), looser.clone().into())));
    assert!(e.contains("parent"), "{e}");
    // A project or effective policy, or no policy, is no floor.
    for text in [project(&org, ""), r.text.clone(), "schema_version = 2\n".to_string(), String::new()] {
        let e = edit(&|t| {
            t.insert("parent".into(), text.clone().into());
            t.insert("parent_sha256".into(), sha256_hex(text.as_bytes()).into());
        });
        assert!(e.contains("parent"), "{e}");
    }
}

#[test]
fn an_empty_project_changes_nothing_but_its_name_and_provenance() {
    let org = org();
    let r = ok(&org, &project(&org, ""));
    let e = &r.policy;
    let o = policy(&org);
    assert_eq!(e.file.flow.len(), o.file.flow.len());
    assert_eq!(e.file.source.len(), o.file.source.len());
    assert_eq!(e.file.destination.len(), o.file.destination.len());
    assert_eq!(e.file.mode.as_ref().unwrap().default, o.file.mode.as_ref().unwrap().default);
    assert_eq!(e.file.name.as_deref(), Some("Support"));
}

// ---------------------------------------------------------------------------
// Pins

#[test]
fn the_parent_must_be_the_pinned_org() {
    let org = org();
    let child = project(&org, "");
    let other = org_with("name = \"Corp", "name = \"Other corp");
    match resolve::resolve(other.as_bytes(), child.as_bytes()) {
        Err(ResolveError::ParentDigest { expected, actual }) => {
            assert_eq!(expected, sha256_hex(org.as_bytes()));
            assert_eq!(actual, sha256_hex(other.as_bytes()));
        }
        other => panic!("{other:?}"),
    }
    // An org as the child, a project as the parent, a waiver file as either.
    assert!(matches!(resolve::resolve(org.as_bytes(), org.as_bytes()), Err(ResolveError::ChildNotProject)));
    assert!(matches!(resolve::resolve(child.as_bytes(), child.as_bytes()), Err(ResolveError::ParentNotOrg)));
    let waivers = fixture("waivers.toml");
    assert!(matches!(resolve::resolve(waivers.as_bytes(), child.as_bytes()), Err(ResolveError::ParentNotOrg)));
    // Malformed input fails cleanly, as a parse error of the right file.
    assert!(matches!(resolve::resolve(b"\xff", child.as_bytes()), Err(ResolveError::Parent(_))));
    assert!(matches!(resolve::resolve(org.as_bytes(), b"kind = 3"), Err(ResolveError::Child(_))));
    // An org without default_class cannot be judged.
    let bare = org_with("default_class = \"confidential\"\n", "");
    assert!(matches!(resolve::resolve(bare.as_bytes(), project(&bare, "").as_bytes()), Err(ResolveError::NoDefaultClass)));
}

// ---------------------------------------------------------------------------
// P25: a project cannot waive the policy that restricts it

#[test]
fn p25_a_waiver_in_a_project_file_is_refused() {
    let org = org();
    let child = project(
        &org,
        "[[waiver]]\nid = \"self\"\nloosens = \"flow\"\ngrant = { class = [\"internal\"], destination = [\"anthropic-us\"], outcome = \"allow\" }\n\
         approved_by = \"Someone\"\nreason = \"x\"\ngranted_on = 2027-01-01\nuntil = 2027-01-31\n",
    );
    let e = resolve::resolve(org.as_bytes(), child.as_bytes()).unwrap_err();
    assert!(matches!(e, ResolveError::Child(_)), "{e}");
    assert!(e.to_string().contains("a project policy cannot waive"), "{e}");
    let child = project(&org, "[kill_switch]\noperators = [\"oidc:me@corp.invalid\"]\n");
    assert!(matches!(resolve::resolve(org.as_bytes(), child.as_bytes()), Err(ResolveError::Child(_))));
}

#[test]
fn org_waivers_reach_only_the_project_they_name() {
    let base =
        org_with("[waivers]\nmax_days = 90\nfile_sha256 = \"cdaf105068501813625df5d9dc98856efa483ffd9526e8cc16806e52902805b6\"\n", "");
    let waiver = |id: &str, project: &str| {
        format!(
            "\n[[waiver]]\nid = \"{id}\"\nloosens = \"flow\"\ngrant = {{ class = [\"internal\"], destination = [\"anthropic-us\"], outcome = \"allow\" }}\n\
             scope = {{ project = \"{project}\" }}\napproved_by = \"A person\"\nreason = \"evaluation\"\ngranted_on = 2027-01-01\nuntil = 2027-01-31\n"
        )
    };
    let org = format!("{base}{}{}", waiver("for-support", "support"), waiver("for-payments", "payments"));
    let r = ok(&org, &project(&org, ""));
    let ids: Vec<&str> = r.policy.file.waiver.iter().map(|w| w.id.as_str()).collect();
    assert_eq!(ids, ["for-support"]);
}

// ---------------------------------------------------------------------------
// P24: loosening through inheritance

#[test]
fn p24_a_binding_below_the_default_class_is_refused() {
    let org = org();
    // No org binding covers crm/get_notes: the org classifies it as
    // confidential (default_class), and the project says internal.
    let child =
        project(&org, "[[source]]\nid = \"crm-notes\"\nmatch = { mcp_server = [\"crm\"], tool = [\"get_notes\"] }\nclass = \"internal\"\n");
    let msg = refused_with(&org, &child, "binding-below-default");
    assert!(msg.contains("source 'crm-notes'") && msg.contains("default_class confidential"), "{msg}");
    // Raised default_class counts.
    let child = project(
        &org,
        "default_class = \"restricted\"\n[[source]]\nid = \"crm-notes\"\nmatch = { mcp_server = [\"crm\"], tool = [\"get_notes\"] }\nclass = \"confidential\"\n",
    );
    assert!(refused(&org, &child).contains(&"binding-below-default"));
    // At the default class, and inside an org binding at that binding's
    // class, a new binding is fine.
    let child = project(
        &org,
        "[[source]]\nid = \"crm-notes\"\nmatch = { mcp_server = [\"crm\"], tool = [\"get_notes\"] }\nclass = \"confidential\"\n",
    );
    ok(&org, &child);
    let child = project(
        &org,
        "[[source]]\nid = \"crm-one\"\nmatch = { mcp_server = [\"crm\"], tool = [\"get_customer\"] }\nclass = \"confidential\"\ncategories = [\"pii\"]\n",
    );
    ok(&org, &child);
}

#[test]
fn p24_a_binding_below_an_overlapping_org_binding_is_refused() {
    let org = org();
    // payments-db binds payments.cards* to restricted; a project binding of
    // the whole payments database to confidential covers those tables.
    let child = project(&org, "[[source]]\nid = \"payments-all\"\nmatch = { db = [\"payments\"] }\nclass = \"confidential\"\n");
    let msg = refused_with(&org, &child, "binding-below-parent");
    assert!(msg.contains("source 'payments-db'") && msg.contains("restricted"), "{msg}");
    // An org id keeps its match and may only be raised.
    let child = project(
        &org,
        "[[source]]\nid = \"payments-db\"\nmatch = { db = [\"payments\"], table = [\"cards*\"] }\nclass = \"confidential\"\n",
    );
    assert!(refused(&org, &child).contains(&"binding-lowered"));
    let child = project(
        &org,
        "[[source]]\nid = \"payments-db\"\nmatch = { db = [\"payments\"] }\nclass = \"restricted\"\ncategories = [\"pci\"]\n",
    );
    assert!(refused(&org, &child).contains(&"binding-match-changed"));
    let child =
        project(&org, "[[source]]\nid = \"crm-customers\"\nmatch = { mcp_server = [\"crm\"], tool = [\"get_customer\", \"search_customers\"] }\nclass = \"confidential\"\ncategories = [\"pii\"]\n");
    assert!(refused(&org, &child).contains(&"binding-categories-removed"));
    // Restated unchanged (the order of globs does not matter), it resolves.
    let child = project(
        &org,
        "[[source]]\nid = \"payments-db\"\nmatch = { table = [\"cards*\"], db = [\"payments\"] }\nclass = \"restricted\"\ncategories = [\"pci\"]\n",
    );
    ok(&org, &child);
}

#[test]
fn p24_hiding_a_reroute_or_fallback_target_is_refused() {
    let org = org();
    // internal-llm is the target of restricted-stays-internal and of the
    // kill-switch fallback for openai-eu-gpt.
    let msg = refused_with(&org, &project(&org, "hide_destinations = [\"internal-llm\"]\n"), "hidden-protected-destination");
    assert!(msg.contains("'internal-llm'"), "{msg}");
    // Only a fallback target.
    let o = org_with("outcome = \"reroute\"\nreroute_to = \"internal-llm\"", "outcome = \"deny\"");
    assert!(refused(&o, &project(&o, "hide_destinations = [\"internal-llm\"]\n")).contains(&"hidden-protected-destination"));
    // Only a reroute target of a limit.
    let o = org_with("fallback = { default = \"deny\", \"openai-eu-gpt\" = \"internal-llm\" }", "fallback = { default = \"deny\" }")
        .replacen("outcome = \"reroute\"\nreroute_to = \"internal-llm\"", "outcome = \"deny\"", 1)
        .replacen(
            "max_bytes = \"50MB\"\non_exceed = \"deny\"",
            "max_bytes = \"50MB\"\non_exceed = \"reroute\"\nreroute_to = \"internal-llm\"",
            1,
        );
    assert!(refused(&o, &project(&o, "hide_destinations = [\"internal-llm\"]\n")).contains(&"hidden-protected-destination"));
    // Nothing reroutes to it any more: it may be hidden, with every reference.
    let o = org_with("fallback = { default = \"deny\", \"openai-eu-gpt\" = \"internal-llm\" }", "fallback = { default = \"deny\" }")
        .replacen("outcome = \"reroute\"\nreroute_to = \"internal-llm\"", "outcome = \"deny\"", 1);
    let r = ok(&o, &project(&o, "hide_destinations = [\"internal-llm\"]\n"));
    assert!(r.policy.destination("internal-llm").is_none());
    assert!(!merged(&r).contains("internal-llm"), "{}", r.text);
    // Hiding an unprotected destination removes it and its references.
    let r = ok(&org, &project(&org, "hide_destinations = [\"anthropic-us\"]\n"));
    assert!(r.policy.destination("anthropic-us").is_none() && !merged(&r).contains("anthropic-us"));
    // A project cannot hide what the org does not declare, nor refer to what it hid.
    assert!(refused(&org, &project(&org, "hide_destinations = [\"nowhere\"]\n")).contains(&"unknown-destination"));
    let child = project(
        &org,
        "hide_destinations = [\"anthropic-us\"]\n[[flow]]\nid = \"x\"\nmatch = { destination = [\"anthropic-us\"] }\noutcome = \"deny\"\n",
    );
    assert!(refused(&org, &child).contains(&"unknown-destination"));
}

#[test]
fn p24_unlisted_elements_are_refused() {
    let org = org();
    let cases: &[(&str, &str)] = &[
        ("[class.restricted]\nwaivable = true\n", "org-only-element"),
        ("[discovery.ai]\napproved_hosts = [\"other.corp.invalid\"]\n", "org-only-element"),
        ("[labels]\nlabel_asserters = [\"spiffe://corp/ns/support/sa/agent\"]\n", "org-only-element"),
        ("[crypto.thresholds]\nhigh = 0.1\n", "org-only-element"),
        ("[[crypto.scope]]\nname = \"x\"\npaths = [\"**\"]\n", "org-only-element"),
        ("[crypto.mosca]\ncrqc_cdf = [[5.0, 0.5]]\n", "org-only-element"),
        (
            "[[destination]]\nid = \"new-llm\"\nkind = \"llm\"\nprovider = \"x\"\napi = \"openai-chat\"\ndeployments = [\"m\"]\n\
             endpoints = [\"new.example.invalid:443\"]\ntls = { server_names = [\"new.example.invalid\"] }\nregion = \"eu\"\n\
             jurisdictions = [\"eu\"]\nretention = \"zdr-contracted\"\ntraining_use = \"excluded-by-contract\"\n\
             declared_by = \"x\"\ndeclared_on = 2026-11-30\nreview_by = 2027-11-30\n",
            "new-destination",
        ),
        (
            "[[flow]]\nid = \"declassify\"\nmatch = { class = [\"public\"], destination = [\"internal-llm\"] }\n\
             transform = { kind = \"redact\" }\ndeclassifies_to = \"public\"\noutcome = \"allow-with-transform\"\n",
            "declassification",
        ),
        ("[[flow]]\nid = \"restricted-stays-internal\"\nmatch = { class = [\"restricted\"] }\noutcome = \"deny\"\n", "duplicate-flow"),
        ("[[crypto.rule]]\nid = \"waive-sha1\"\ndescription = \"x\"\naction = \"waive\"\npaths = [\"**\"]\n", "crypto-waiver"),
    ];
    for (body, code) in cases {
        let codes = refused(&org, &project(&org, body));
        assert!(codes.contains(code), "{body}: expected {code}, got {codes:?}");
    }
}

#[test]
fn p24_destinations_may_only_narrow() {
    let org = org();
    let decl = |endpoints: &str, deployments: &str, review_by: &str, retention: &str| {
        format!(
            "[[destination]]\nid = \"openai-eu-gpt\"\nkind = \"llm\"\nprovider = \"openai\"\napi = \"openai-chat\"\n\
             deployments = [{deployments}]\nendpoints = [{endpoints}]\ntls = {{ server_names = [\"api.example-provider.invalid\"] }}\n\
             region = \"eu-west\"\njurisdictions = [\"eu\"]\nretention = \"{retention}\"\ntraining_use = \"excluded-by-contract\"\n\
             credential_ref = \"openai-eu-prod\"\ndeclared_by = \"Procurement, contract C-2027-014\"\ndeclared_on = 2026-11-30\n\
             review_by = {review_by}\nevidence = \"https://contracts.corp.invalid/C-2027-014\"\n"
        )
    };
    let same = decl("\"api.example-provider.invalid:443\"", "\"gpt-example-2027-01\"", "2027-11-30", "zdr-contracted");
    ok(&org, &project(&org, &same));
    let shorter = decl("\"api.example-provider.invalid:443\"", "\"gpt-example-2027-01\"", "2027-06-30", "zdr-contracted");
    let r = ok(&org, &project(&org, &shorter));
    assert_eq!(aegisq_policy::rules::format_date(r.policy.destination("openai-eu-gpt").unwrap().review_by.0), "2027-06-30");
    for (body, code) in [
        (decl("\"api.example-provider.invalid:443\"", "\"gpt-example-2027-01\"", "2028-11-30", "zdr-contracted"), "destination-widened"),
        (
            decl(
                "\"api.example-provider.invalid:443\", \"api2.example-provider.invalid:443\"",
                "\"gpt-example-2027-01\"",
                "2027-11-30",
                "zdr-contracted",
            ),
            "destination-widened",
        ),
        (decl("\"api.example-provider.invalid:443\"", "\"gpt-other\"", "2027-11-30", "zdr-contracted"), "destination-widened"),
        (decl("\"api.example-provider.invalid:443\"", "\"gpt-example-2027-01\"", "2027-11-30", "days:30"), "destination-changed"),
    ] {
        assert!(refused(&org, &project(&org, &body)).contains(&code), "{body}");
    }
}

#[test]
fn p24_a_project_flow_cannot_weaken_an_org_decision() {
    let org = org();
    // The org has no rule for confidential data without pii to
    // anthropic-us: it is denied by default. A project allow, warn or
    // reroute there would loosen it.
    for outcome in ["outcome = \"allow\"", "outcome = \"warn\"", "outcome = \"reroute\"\nreroute_to = \"internal-llm\""] {
        let child = project(
            &org,
            &format!("[[flow]]\nid = \"conf-to-anthropic\"\nmatch = {{ class = [\"confidential\"], destination = [\"anthropic-us\"] }}\n{outcome}\n"),
        );
        let msg = refused_with(&org, &child, "flow-loosens");
        assert!(msg.contains("confidential data") && msg.contains("'anthropic-us'") && msg.contains("org decides deny"), "{msg}");
    }
    // A flow without a class is as wide as every class.
    let child = project(&org, "[[flow]]\nid = \"warn-all\"\nmatch = { destination = [\"*external\"] }\noutcome = \"warn\"\n");
    assert!(refused(&org, &child).contains(&"flow-loosens"));
    // Warn where the org allows, and deny anywhere, are tightening.
    let child = project(
        &org,
        "[[flow]]\nid = \"warn-public\"\nmatch = { class = [\"public\", \"internal\"], destination = [\"anthropic-us\"] }\noutcome = \"warn\"\n\
         [[flow]]\nid = \"deny-all\"\nmatch = { categories = [\"phi\"] }\noutcome = \"deny\"\n",
    );
    ok(&org, &child);
    // A transform-allow inside the org's cell, with a stricter require.
    let child = project(
        &org,
        "[[flow]]\nid = \"conf-pii-redact-eu\"\nmatch = { class = [\"confidential\"], categories = [\"pii\"], destination = [\"openai-eu-gpt\"] }\n\
         require = { jurisdictions = [\"eu\"], training_use = [\"excluded-by-contract\"] }\ntransform = { kind = \"drop-field\" }\noutcome = \"allow-with-transform\"\n",
    );
    ok(&org, &child);
    // The same flow for every category is wider than the org's cell.
    let child = project(
        &org,
        "[[flow]]\nid = \"conf-redact-eu\"\nmatch = { class = [\"confidential\"], destination = [\"openai-eu-gpt\"] }\n\
         transform = { kind = \"redact\" }\noutcome = \"allow-with-transform\"\n",
    );
    assert!(refused(&org, &child).contains(&"flow-loosens"));
}

#[test]
fn p24_an_org_require_that_lapses_later_is_checked_in_every_window() {
    // An org flow that allows only while retention reads as unknown (after
    // the declaration lapses): shortening review_by would make it allow
    // earlier, which loosens the decision between the two dates.
    let org =
        org_with("require = { retention = [\"zdr-contracted\"], jurisdictions = [\"eu\"] }", "require = { retention = [\"unknown\"] }");
    let shorter = "[[destination]]\nid = \"openai-eu-gpt\"\nkind = \"llm\"\nprovider = \"openai\"\napi = \"openai-chat\"\n\
         deployments = [\"gpt-example-2027-01\"]\nendpoints = [\"api.example-provider.invalid:443\"]\n\
         tls = { server_names = [\"api.example-provider.invalid\"] }\nregion = \"eu-west\"\njurisdictions = [\"eu\"]\n\
         retention = \"zdr-contracted\"\ntraining_use = \"excluded-by-contract\"\ncredential_ref = \"openai-eu-prod\"\n\
         declared_by = \"Procurement, contract C-2027-014\"\ndeclared_on = 2026-11-30\nreview_by = 2027-06-30\n\
         evidence = \"https://contracts.corp.invalid/C-2027-014\"\n";
    assert!(refused(&org, &project(&org, shorter)).contains(&"flow-loosens"));
    // With the fixture's require, shortening only denies earlier.
    let org = self::org();
    ok(&org, &project(&org, shorter));
}

#[test]
fn a_class_require_is_part_of_the_outcome_check() {
    // W1-06b: the outcome check decides as the engine does, a class's own
    // `require` (section 5.4) included.
    let org = org();
    // The email detector raised to restricted: restricted data is rerouted
    // only where the class require holds (openai-eu-gpt, before its review
    // date) and denied elsewhere. Confidential PII alone is redacted there
    // and denied once it lapses, but confidential PII with a category no
    // flow covers is denied (section 5.3, PR-policy-design-1), and rerouted
    // once raised: the raise is refused.
    let raise = "[[detector]]\nname = \"email\"\nraises_to = \"restricted\"\nadds = [\"pii\"]\n";
    let msg = refused_with(&org, &project(&org, raise), "classification-loosens");
    assert!(msg.contains("(any other category)") && msg.contains("deny before the change and reroute after"), "{msg}");
    // With every restricted request denied in the project, it holds.
    let deny = "[[flow]]\nid = \"restricted-nowhere\"\nmatch = { class = [\"restricted\"] }\noutcome = \"deny\"\n";
    ok(&org, &project(&org, &format!("{raise}{deny}")));
    // Internal data may only go to US destinations: internal PII to
    // openai-eu-gpt is denied by the class require. A label that makes the
    // same data confidential meets the redaction rule there, which loosens;
    // without that class require the same label is a tightening.
    let label = "[labels]\nmap = { \"Corp-Internal\" = \"confidential\" }\n";
    let org = self::org().replace("map = { ", "map = { \"Corp-Internal\" = \"internal\", ");
    let harm = "description = \"Internal, low harm if disclosed\"";
    assert!(org.contains(harm));
    let us_only = org.replacen(harm, &format!("{harm}\nrequire = {{ jurisdictions = [\"us\"] }}"), 1);
    let msg = refused_with(&us_only, &project(&us_only, label), "classification-loosens");
    assert!(msg.contains("labels.map") && msg.contains("deny before the change and allow-with-transform (redact) after"), "{msg}");
    ok(&org, &project(&org, label));
}

#[test]
fn p24_a_higher_class_that_meets_a_weaker_rule_is_refused() {
    let org = org();
    // In the org, confidential data without pii to openai-eu-gpt is denied
    // by default, but restricted data is rerouted to internal-llm. Raising
    // default_class to restricted would turn that deny into a reroute.
    let msg = refused_with(&org, &project(&org, "default_class = \"restricted\"\n"), "classification-loosens");
    assert!(msg.contains("default_class") && msg.contains("deny before the change and reroute after"), "{msg}");
    // A binding that adds pii to confidential data meets the redact rule.
    let child = project(
        &org,
        "[[source]]\nid = \"tickets\"\nmatch = { mcp_server = [\"tickets\"] }\nclass = \"confidential\"\ncategories = [\"pii\"]\n",
    );
    let msg = refused_with(&org, &child, "classification-loosens");
    assert!(msg.contains("source 'tickets'") && msg.contains("allow-with-transform (redact) after"), "{msg}");
    // A label mapped higher: the same.
    let child = project(&org, "[labels]\nmap = { \"Corp-Confidential\" = \"restricted\" }\n");
    assert!(refused(&org, &child).contains(&"classification-loosens"));
    // With a deny for restricted data in the project, the raise holds:
    // each change is judged against the effective flows.
    let child = project(
        &org,
        "default_class = \"restricted\"\n[[flow]]\nid = \"restricted-nowhere\"\nmatch = { class = [\"restricted\"] }\noutcome = \"deny\"\n",
    );
    ok(&org, &child);
    // Raising internal data to confidential only denies more.
    let child = project(&org, "[[source]]\nid = \"wiki\"\nmatch = { path = [\"wiki/**\"] }\nclass = \"confidential\"\n");
    ok(&org, &child);
}

#[test]
fn p24_labels_detectors_modes_limits_and_fallbacks_only_tighten() {
    let org = org();
    let cases: &[(&str, &str)] = &[
        ("default_class = \"internal\"\n", "default-class-lowered"),
        ("[labels]\nmap = { \"Corp-Restricted\" = \"confidential\" }\n", "label-lowered"),
        ("[labels]\nmap = { \"Corp-Public\" = \"public\" }\n", "label-lowered"),
        ("[[detector]]\nname = \"email\"\nraises_to = \"internal\"\nadds = [\"pii\"]\n", "detector-lowered"),
        ("[[detector]]\nname = \"email\"\nraises_to = \"confidential\"\n", "detector-categories-removed"),
        ("[mode]\nscopes = [{ project = \"payments\", mode = \"warn\" }]\n", "mode-lowered"),
        ("[mode]\nscopes = [{ env = \"prod\", mode = \"warn\" }]\n", "mode-lowered"),
        (
            "[[limit]]\nid = \"pii-entities-per-hour\"\nmatch = { categories = [\"pii\"], destination = [\"*external\"] }\nwindow = \"1h\"\nmax_distinct_entities = 500\non_exceed = \"deny\"\n",
            "limit-raised",
        ),
        (
            "[[limit]]\nid = \"pii-entities-per-hour\"\nmatch = { categories = [\"pii\"], destination = [\"*external\"] }\nwindow = \"1m\"\nmax_distinct_entities = 50\non_exceed = \"deny\"\n",
            "limit-changed",
        ),
        (
            "[[limit]]\nid = \"pii-entities-per-hour\"\nmatch = { categories = [\"pii\"], destination = [\"*external\"] }\nwindow = \"1h\"\nmax_distinct_entities = 50\non_exceed = \"warn\"\n",
            "limit-action",
        ),
        (
            "[[limit]]\nid = \"tool-calls\"\nmatch = { destination = [\"*external\"] }\nwindow = \"1h\"\nmax_tool_calls = 5\non_exceed = \"reroute\"\nreroute_to = \"internal-llm\"\n",
            "limit-action",
        ),
        ("[kill_switch]\nfallback = { \"openai-eu-gpt\" = \"anthropic-us\" }\n", "fallback-loosened"),
        ("[kill_switch]\nfallback = { default = \"internal-llm\" }\n", "fallback-loosened"),
        ("[crypto.mosca]\nmigration_years = 2\n", "crypto-loosened"),
        ("[crypto.mosca]\nsignature_validity_years = 20\n", "crypto-loosened"),
        ("[crypto.tls]\nmin_version = \"1.2\"\n", "crypto-loosened"),
        ("[crypto.tls]\nallowed_groups = [\"x25519\", \"ffdhe2048\"]\n", "crypto-loosened"),
        ("[[crypto.rule]]\nid = \"no-sha1\"\ndescription = \"x\"\nmatch = { family = [\"sha1\"] }\nseverity = \"low\"\n", "duplicate-rule"),
    ];
    for (body, code) in cases {
        let codes = refused(&org, &project(&org, body));
        assert!(codes.contains(code), "{body}: expected {code}, got {codes:?}");
    }
    // And the tightening counterparts resolve.
    let child = project(
        &org,
        "[labels]\nmap = { \"Corp-Confidential\" = \"confidential\" }\n\
         [mode]\ndefault = \"fail-closed\"\nscopes = [{ project = \"payments\", mode = \"fail-closed\" }, { env = \"prod\", mode = \"fail-closed\" }]\n\
         [[limit]]\nid = \"pii-entities-per-hour\"\nmatch = { destination = [\"*external\"], categories = [\"pii\"] }\nwindow = \"1h\"\nmax_requests = 10\non_exceed = \"deny\"\n\
         [[limit]]\nid = \"tool-calls\"\nmatch = { destination = [\"*external\"] }\nwindow = \"1h\"\nmax_tool_calls = 5\non_exceed = \"deny\"\n\
         [kill_switch]\nfallback = { \"openai-eu-gpt\" = \"deny\", default = \"deny\" }\n\
         [crypto.mosca]\ndata_lifetime_years = 25\nmigration_years = 6\n\
         [crypto.tls]\nmin_version = \"1.3\"\nallowed_groups = [\"x25519\"]\n\
         [[crypto.rule]]\nid = \"no-md5\"\ndescription = \"No MD5\"\nmatch = { family = [\"md5\"] }\nseverity = \"high\"\n",
    );
    let r = ok(&org, &child);
    let e = &r.policy.file;
    let limit = e.limit.iter().find(|l| l.id == "pii-entities-per-hour").unwrap();
    assert_eq!((limit.max_distinct_entities, limit.max_requests), (Some(200), Some(10)));
    assert_eq!(e.limit.len(), 2);
    assert_eq!(e.mode.as_ref().unwrap().default, Some(format::Mode::FailClosed));
    assert_eq!(e.kill_switch.as_ref().unwrap().fallback.as_ref().unwrap()["openai-eu-gpt"], "deny");
    assert_eq!(r.policy.crypto_rules.as_ref().unwrap().rules().len(), 2);
    assert_eq!(e.crypto.as_ref().unwrap().mosca.as_ref().unwrap().data_lifetime_years, Some(25.0));
}

#[test]
fn every_refusal_is_reported_at_once_and_names_only_validated_ids() {
    let org = org();
    let marker = "MARKER-do-not-print-7f3a";
    let child = project(
        &org,
        &format!(
            "description = \"{marker}\"\ndefault_class = \"public\"\n[class.public]\ndescription = \"{marker}\"\n\
             [labels]\nmap = {{ \"{marker}\" = \"public\" }}\n"
        ),
    );
    let e = resolve::resolve(org.as_bytes(), child.as_bytes()).unwrap_err();
    let ResolveError::Refused(r) = &e else { panic!("{e}") };
    assert!(r.len() >= 3, "{e}");
    let text = e.to_string();
    for window in marker.as_bytes().windows(8) {
        assert!(!text.contains(std::str::from_utf8(window).unwrap()), "{text}");
    }
}

// ---------------------------------------------------------------------------
// Differential tests over generated facts
//
// A reference model, written apart from the resolver: classify a concrete
// raw input (a source, a label, detector hits) with a policy's bindings,
// labels, detectors and default_class, then decide with its flows (most
// restrictive match, default deny, a flow or class require that is not met
// denies). For
// every generated project the resolver accepts, the effective decision is
// at least as restrictive as the org's for every raw input, destination,
// operation and date. A negative control shows the model finds loosenings.

mod model {
    use aegisq_policy::data::format::{Class, DataPolicy, Destination, Operation, EXTERNAL_SET};
    use globset::Glob;
    use std::collections::BTreeSet;
    use time::Date;

    pub const OPS: [Operation; 5] =
        [Operation::LlmChat, Operation::LlmEmbed, Operation::McpToolCall, Operation::ToolResult, Operation::RagRetrieve];

    /// A raw input: where a data part came from and what detectors saw.
    #[derive(Clone, Debug)]
    pub struct Raw {
        pub server: Option<&'static str>,
        pub tool: Option<&'static str>,
        pub label: Option<&'static str>,
        pub hits: Vec<&'static str>,
    }

    pub struct Facts {
        pub class: Class,
        pub categories: BTreeSet<String>,
        pub sources: BTreeSet<String>,
    }

    fn glob_any(globs: &Option<Vec<String>>, value: Option<&str>) -> bool {
        match (globs, value) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(g), Some(v)) => {
                g.iter().any(|g| if g.contains('*') { Glob::new(g).unwrap().compile_matcher().is_match(v) } else { g == v })
            }
        }
    }

    pub fn classify(p: &DataPolicy, raw: &Raw) -> Facts {
        let mut provenance: Vec<Class> = Vec::new();
        let mut categories = BTreeSet::new();
        let mut sources = BTreeSet::new();
        for s in &p.file.source {
            let m = &s.matcher;
            let only_mcp = m.path.is_none() && m.db.is_none() && m.schema.is_none() && m.table.is_none();
            let only_mcp = only_mcp && m.column.is_none() && m.bucket.is_none() && m.collection.is_none();
            if only_mcp && glob_any(&m.mcp_server, raw.server) && glob_any(&m.tool, raw.tool) {
                provenance.push(s.class);
                categories.extend(s.categories.iter().flatten().cloned());
                sources.insert(s.id.clone());
            }
        }
        if let (Some(l), Some(map)) = (raw.label, p.file.labels.as_ref().and_then(|l| l.map.as_ref())) {
            if let Some(c) = map.get(l) {
                provenance.push(*c);
            }
        }
        let mut class = if provenance.is_empty() { p.file.default_class.unwrap() } else { *provenance.iter().max().unwrap() };
        for d in &p.file.detector {
            if raw.hits.contains(&d.name.as_str()) {
                class = class.max(d.raises_to);
                categories.extend(d.adds.iter().flatten().cloned());
            }
        }
        // A part that gets no category carries `uncategorised` (W1-19a).
        if categories.is_empty() {
            categories.insert("uncategorised".to_string());
        }
        Facts { class, categories, sources }
    }

    fn dest_ok(list: &Option<Vec<String>>, d: &Destination) -> bool {
        list.as_ref().is_none_or(|l| l.iter().any(|x| *x == d.id || (x == EXTERNAL_SET && d.is_external())))
    }

    fn any(list: &Option<Vec<String>>, set: &BTreeSet<String>) -> bool {
        list.as_ref().is_none_or(|l| l.iter().any(|x| set.contains(x)))
    }

    /// Restrictiveness of the decision (4 is deny) and, for
    /// allow-with-transform, the transform kinds of every matching transform
    /// flow. A destination the policy does not declare is denied, and so is
    /// a request with a category no matching permissive flow covers (a
    /// flow's match names it, or names no categories unless it is
    /// `uncategorised` (W1-19c), and, for a transform, its transform does), or
    /// with a source or detection no matching permissive flow names
    /// (W1-19a: all-of, as categories).
    pub fn decide(p: &DataPolicy, raw: &Raw, dest: &str, op: Operation, as_of: Date) -> (u8, BTreeSet<&'static str>) {
        let deny = (4, BTreeSet::new());
        let Some(d) = p.destination(dest) else { return deny };
        let f = classify(p, raw);
        let hits: BTreeSet<String> = raw.hits.iter().map(|h| h.to_string()).collect();
        let mut matched = Vec::new();
        for fl in &p.file.flow {
            let m = &fl.matcher;
            let ok = m.class.as_ref().is_none_or(|c| c.contains(&f.class))
                && dest_ok(&m.destination, d)
                && m.operation.as_ref().is_none_or(|o| o.contains(&op))
                && any(&m.categories, &f.categories)
                && any(&m.source, &f.sources)
                && any(&m.detected, &hits);
            if ok {
                // The flow's require and its class's require (section 5.4).
                let class_req = p.file.class.get(f.class).and_then(|c| c.require.as_ref());
                let o = if fl.require.iter().chain(class_req).any(|r| !r.met_by(d, as_of)) { 4 } else { fl.outcome.restrictiveness() };
                matched.push((fl, o));
            }
        }
        let Some(best) = matched.iter().map(|(_, o)| *o).max() else { return deny };
        if best >= 3 {
            return (best, BTreeSet::new());
        }
        let names = |l: &Option<Vec<String>>, c: &String| l.as_ref().is_none_or(|l| l.contains(c));
        // W1-19c: only a match that names `uncategorised` covers it.
        let match_names = |l: &Option<Vec<String>>, c: &String| {
            if c == "uncategorised" {
                l.as_ref().is_some_and(|l| l.contains(c))
            } else {
                names(l, c)
            }
        };
        for c in &f.categories {
            let covered = matched.iter().any(|(fl, o)| {
                match_names(&fl.matcher.categories, c) && (*o != 2 || fl.transform.as_ref().is_none_or(|t| names(&t.categories, c)))
            });
            if !covered {
                return deny;
            }
        }
        for s in &f.sources {
            if !matched.iter().any(|(fl, _)| names(&fl.matcher.source, s)) {
                return deny;
            }
        }
        for h in &hits {
            if !matched.iter().any(|(fl, _)| names(&fl.matcher.detected, h)) {
                return deny;
            }
        }
        let kinds = matched.iter().filter(|(_, o)| *o == 2).filter_map(|(fl, _)| fl.transform.as_ref()).map(|t| t.kind.0.label()).collect();
        (best, kinds)
    }

    /// Whether decision `a` is less restrictive than `b`: a lower outcome,
    /// or both allow-with-transform and `a` drops a transform `b` requires.
    pub fn looser(a: &(u8, BTreeSet<&'static str>), b: &(u8, BTreeSet<&'static str>)) -> bool {
        a.0 < b.0 || (a.0 == 2 && b.0 == 2 && !b.1.is_subset(&a.1))
    }
}

/// A small deterministic generator (xorshift), so failures reproduce.
struct Gen(u64);

impl Gen {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a>(&mut self, xs: &[&'a str]) -> &'a str {
        xs[self.below(xs.len())]
    }
    fn some<'a>(&mut self, xs: &[&'a str]) -> Vec<&'a str> {
        let mut out: Vec<&str> = xs.iter().copied().filter(|_| self.below(2) == 0).collect();
        if out.is_empty() {
            out.push(self.pick(xs));
        }
        out
    }
}

const CLASSES: [&str; 4] = ["public", "internal", "confidential", "restricted"];
const CATEGORIES: [&str; 3] = ["pii", "pci", "source-code"];
/// What a flow may name: the declared categories and the built-in `uncategorised` (W1-19a).
const FLOW_CATEGORIES: [&str; 4] = ["pii", "pci", "source-code", "uncategorised"];
const SERVERS: [&str; 3] = ["crm", "tickets", "wiki"];
const TOOLS: [&str; 4] = ["get", "search", "put", "g*"];
const LABELS: [&str; 2] = ["L-high", "L-low"];
const DETECTORS: [&str; 2] = ["email", "iban"];
const DESTS: [&str; 3] = ["ext-a", "ext-b", "internal-llm"];
const OUTCOMES: [&str; 5] = ["allow", "warn", "deny", "reroute", "allow-with-transform"];

fn quoted(xs: &[&str]) -> String {
    xs.iter().map(|x| format!("\"{x}\"")).collect::<Vec<_>>().join(", ")
}

fn gen_match(g: &mut Gen, with_source: &[&str]) -> String {
    let mut keys = Vec::new();
    if g.below(3) > 0 {
        let classes = if g.below(3) > 0 { vec![g.pick(&CLASSES)] } else { g.some(&CLASSES) };
        keys.push(format!("class = [{}]", quoted(&classes)));
    }
    if g.below(3) == 0 {
        keys.push(format!("categories = [{}]", quoted(&g.some(&FLOW_CATEGORIES))));
    }
    if g.below(3) > 0 {
        let d = if g.below(4) == 0 { vec!["*external"] } else { g.some(&DESTS) };
        keys.push(format!("destination = [{}]", quoted(&d)));
    }
    if g.below(4) == 0 {
        keys.push(format!("operation = [{}]", quoted(&g.some(&["llm.chat", "mcp.tool_call"]))));
    }
    if !with_source.is_empty() && g.below(4) == 0 {
        keys.push(format!("source = [{}]", quoted(&g.some(with_source))));
    }
    if g.below(5) == 0 {
        keys.push(format!("detected = [{}]", quoted(&g.some(&DETECTORS))));
    }
    format!("{{ {} }}", keys.join(", "))
}

fn gen_flow(g: &mut Gen, id: &str, sources: &[&str]) -> String {
    let outcome = g.pick(&OUTCOMES);
    let mut s = format!("[[flow]]\nid = \"{id}\"\nmatch = {}\n", gen_match(g, sources));
    if g.below(5) == 0 {
        s.push_str("require = { retention = [\"zdr-contracted\"] }\n");
    }
    if outcome == "reroute" {
        s.push_str("outcome = \"reroute\"\nreroute_to = \"internal-llm\"\n");
    } else if outcome == "allow-with-transform" {
        let kind = g.pick(&["redact", "drop-field"]);
        let cats = if g.below(2) == 0 { format!(", categories = [{}]", quoted(&g.some(&FLOW_CATEGORIES))) } else { String::new() };
        s.push_str(&format!("transform = {{ kind = \"{kind}\"{cats} }}\noutcome = \"allow-with-transform\"\n"));
    } else {
        s.push_str(&format!("outcome = \"{outcome}\"\n"));
    }
    s
}

fn gen_source(g: &mut Gen, id: &str) -> String {
    let mut m = format!("mcp_server = [{}]", quoted(&g.some(&SERVERS)));
    if g.below(2) == 0 {
        m.push_str(&format!(", tool = [{}]", quoted(&g.some(&TOOLS))));
    }
    let mut s = format!("[[source]]\nid = \"{id}\"\nmatch = {{ {m} }}\nclass = \"{}\"\n", g.pick(&CLASSES));
    if g.below(2) == 0 {
        s.push_str(&format!("categories = [{}]\n", quoted(&g.some(&CATEGORIES))));
    }
    s
}

fn destination(id: &str, kind: &str, retention: &str, review_by: &str) -> String {
    format!(
        "[[destination]]\nid = \"{id}\"\nkind = \"{kind}\"\nprovider = \"made-up\"\napi = \"openai-chat\"\ndeployments = [\"m-1\"]\n\
         endpoints = [\"{id}.example.invalid:443\"]\ntls = {{ server_names = [\"{id}.example.invalid\"] }}\nregion = \"eu-west\"\n\
         jurisdictions = [\"eu\"]\nretention = \"{retention}\"\ntraining_use = \"excluded-by-contract\"\ndeclared_by = \"Test\"\n\
         declared_on = 2026-01-01\nreview_by = {review_by}\n"
    )
}

fn gen_org(g: &mut Gen) -> String {
    let mut s = format!(
        "schema_version = 2\nkind = \"aegisq-policy\"\nlevel = \"org\"\nname = \"Generated\"\ndefault_class = \"{}\"\n\
         [categories]\nnames = [{}]\n[labels]\nmap = {{ \"L-high\" = \"restricted\", \"L-low\" = \"internal\" }}\n",
        g.pick(&["internal", "confidential", "confidential"]),
        quoted(&CATEGORIES)
    );
    if g.below(3) == 0 {
        // A class's own require (section 5.4), which every flow for it inherits.
        s.push_str(&format!("[class.{}]\nrequire = {{ retention = [\"zdr-contracted\"] }}\n", g.pick(&CLASSES)));
    }
    s.push_str(&destination("ext-a", "llm", "zdr-contracted", "2027-06-30"));
    s.push_str(&destination("ext-b", "llm", "days:30", "2027-06-30"));
    s.push_str(&destination("internal-llm", "internal-model", "days:0", "2027-06-30"));
    let n = 1 + g.below(2);
    let sources: Vec<String> = (0..n).map(|i| format!("org-src-{i}")).collect();
    for id in &sources {
        s.push_str(&gen_source(g, id));
    }
    s.push_str("[[detector]]\nname = \"email\"\nraises_to = \"confidential\"\nadds = [\"pii\"]\n");
    let refs: Vec<&str> = sources.iter().map(String::as_str).collect();
    for i in 0..(2 + g.below(4)) {
        s.push_str(&gen_flow(g, &format!("org-flow-{i}"), &refs));
    }
    s
}

fn gen_child(g: &mut Gen, org: &str) -> String {
    let mut body = String::new();
    if g.below(4) == 0 {
        body.push_str(&format!("default_class = \"{}\"\n", g.pick(&CLASSES)));
    }
    if g.below(3) == 0 {
        body.push_str(&format!("[labels]\nmap = {{ \"{}\" = \"{}\" }}\n", g.pick(&LABELS), g.pick(&CLASSES)));
    }
    if g.below(2) == 0 {
        if g.below(2) == 0 {
            body.push_str(&gen_source(g, "child-src"));
        } else {
            // A source no org binding names: the org classifies it by default_class.
            body.push_str(&format!(
                "[[source]]\nid = \"child-src\"\nmatch = {{ mcp_server = [\"billing\"] }}\nclass = \"{}\"\n",
                g.pick(&CLASSES)
            ));
        }
    }
    if g.below(4) == 0 {
        let name = g.pick(&DETECTORS);
        body.push_str(&format!("[[detector]]\nname = \"{name}\"\nraises_to = \"{}\"\nadds = [\"pii\"]\n", g.pick(&CLASSES)));
    }
    if g.below(4) == 0 {
        body.push_str(&destination("ext-a", "llm", "zdr-contracted", "2027-03-31"));
    }
    let sources = ["org-src-0", "child-src"];
    for i in 0..g.below(3) {
        body.push_str(&gen_flow(g, &format!("child-flow-{i}"), &sources));
    }
    project(org, &body)
}

fn raws() -> Vec<model::Raw> {
    let mut out = Vec::new();
    let servers = [None, Some("crm"), Some("tickets"), Some("wiki"), Some("billing")];
    let tools = [None, Some("get"), Some("gather"), Some("put")];
    let labels = [None, Some("L-high"), Some("L-low")];
    let hits: [&[&str]; 3] = [&[], &["email"], &["email", "iban"]];
    for server in servers {
        for tool in tools {
            if server.is_none() && tool.is_some() {
                continue;
            }
            for label in labels {
                for h in hits {
                    out.push(model::Raw { server, tool, label, hits: h.to_vec() });
                }
            }
        }
    }
    out
}

/// Every raw input, destination, operation and date where `after` decides
/// less restrictively than `before`, up to `limit`.
fn loosenings(before: &DataPolicy, after: &DataPolicy, limit: usize) -> Vec<String> {
    let dates = ["2027-01-01", "2027-04-15", "2027-08-01"].map(|d| aegisq_policy::rules::parse_date(d).unwrap());
    let mut out = Vec::new();
    for raw in raws() {
        for dest in DESTS {
            for op in model::OPS {
                for as_of in dates {
                    let (b, a) = (model::decide(before, &raw, dest, op, as_of), model::decide(after, &raw, dest, op, as_of));
                    if model::looser(&a, &b) {
                        out.push(format!("{raw:?} to {dest} for {op:?} on {as_of}: {b:?} -> {a:?}"));
                        if out.len() >= limit {
                            return out;
                        }
                    }
                }
            }
        }
    }
    out
}

#[test]
fn differential_every_resolved_project_is_at_least_as_restrictive_as_its_org() {
    let mut g = Gen(0x9e37_79b9_7f4a_7c15);
    let (mut resolved, mut refused_n, mut caught) = (0, 0, 0);
    for case in 0..600 {
        let org = gen_org(&mut g);
        let child = gen_child(&mut g, &org);
        let parent = policy(&org);
        match resolve::resolve(org.as_bytes(), child.as_bytes()) {
            Ok(r) => {
                resolved += 1;
                let bad = loosenings(&parent, &r.policy, 3);
                assert!(bad.is_empty(), "case {case}: resolved, but loosens:\n{}\n--- org:\n{org}\n--- child:\n{child}", bad.join("\n"));
            }
            Err(ResolveError::Refused(_)) => {
                refused_n += 1;
                // Negative control: the naive merge of a refused project
                // (the effective policy written without the outcome checks)
                // loosens in the model often enough to show the model bites.
                if let Some(naive) = naive_merge(&org, &child) {
                    if !loosenings(&parent, &naive, 1).is_empty() {
                        caught += 1;
                    }
                }
            }
            Err(e) => panic!("case {case}: {e}\n--- org:\n{org}\n--- child:\n{child}"),
        }
    }
    assert!(resolved >= 100 && refused_n >= 50, "resolved {resolved}, refused {refused_n}: the generator needs tuning");
    eprintln!("differential: {resolved} resolved, {refused_n} refused, {caught} of them loosen when merged without checks");
    assert!(caught >= 20, "the model found a loosening in only {caught} of {refused_n} refused projects");
}

/// The org with the project's sources, detectors, labels, default_class
/// and flows appended, as a resolver without checks would: the negative
/// control of the differential test.
fn naive_merge(org: &str, child: &str) -> Option<Box<DataPolicy>> {
    let mut o: toml::Table = toml::from_str(org).ok()?;
    let c: toml::Table = toml::from_str(child).ok()?;
    for key in ["source", "flow"] {
        if let Some(extra) = c.get(key).and_then(|v| v.as_array()) {
            let arr = o.entry(key).or_insert_with(|| toml::Value::Array(vec![])).as_array_mut()?;
            arr.extend(extra.iter().cloned());
        }
    }
    if let Some(d) = c.get("detector").and_then(|v| v.as_array()) {
        o.insert("detector".into(), toml::Value::Array(d.clone()));
    }
    if let Some(d) = c.get("default_class") {
        o.insert("default_class".into(), d.clone());
    }
    if let Some(m) = c.get("labels").and_then(|l| l.get("map")).and_then(|m| m.as_table()) {
        let map = o.get_mut("labels")?.get_mut("map")?.as_table_mut()?;
        for (k, v) in m {
            map.insert(k.clone(), v.clone());
        }
    }
    match format::parse(toml::to_string(&o).ok()?.as_bytes()).ok()? {
        Document::Policy(p) => Some(p),
        Document::Waivers(_) => None,
    }
}

// ---------------------------------------------------------------------------
// Pre-review findings (W1-18c)

/// The refusal codes, or none when the child resolves.
fn codes(org: &str, child: &str) -> Vec<&'static str> {
    match resolve::resolve(org.as_bytes(), child.as_bytes()) {
        Ok(_) => Vec::new(),
        Err(ResolveError::Refused(r)) => r.iter().map(|r| r.code).collect(),
        Err(e) => panic!("refused, but not by a check: {e}"),
    }
}

const RAISE_DEFAULT: &str = "default_class = \"restricted\"\n";

#[test]
fn pr_policy_engine_1_a_classification_change_that_leaves_a_class_keyed_mode_scope_is_refused() {
    let scopes = "scopes = [{ project = \"payments\", mode = \"fail-closed\" }]";
    let org = org_with(
        scopes,
        "scopes = [{ project = \"payments\", mode = \"fail-closed\" }, { class = \"confidential\", mode = \"fail-closed\" }]",
    );
    let msg = refused_with(&org, &project(&org, RAISE_DEFAULT), "classification-leaves-scope");
    assert!(msg.contains("out of mode.scopes[1]"), "{msg}");
    // A scope that keeps the mode for the new class: no such refusal.
    let org = org_with(
        scopes,
        "scopes = [{ project = \"payments\", mode = \"fail-closed\" }, { class = \"confidential\", mode = \"fail-closed\" }, \
         { class = \"restricted\", mode = \"fail-closed\" }]",
    );
    assert!(!codes(&org, &project(&org, RAISE_DEFAULT)).contains(&"classification-leaves-scope"));
}

#[test]
fn pr_policy_engine_2_a_classification_change_that_leaves_a_class_keyed_limit_or_enters_a_waiver_is_refused() {
    let m = "match = { categories = [\"pii\"], destination = [\"*external\"] }\nwindow = \"1h\"";
    let org = org_with(m, "match = { class = [\"confidential\"], categories = [\"pii\"], destination = [\"*external\"] }\nwindow = \"1h\"");
    refused_with(&org, &project(&org, RAISE_DEFAULT), "classification-leaves-limit");
    let org = org_with(
        m,
        "match = { class = [\"confidential\", \"restricted\"], categories = [\"pii\"], destination = [\"*external\"] }\nwindow = \"1h\"",
    );
    assert!(!codes(&org, &project(&org, RAISE_DEFAULT)).contains(&"classification-leaves-limit"));

    // A waiver for restricted data, which confidential data does not reach.
    let waiver = |classes: &str| {
        format!(
            "\n[[waiver]]\nid = \"eval\"\nloosens = \"flow\"\n\
             grant = {{ class = [{classes}], destination = [\"anthropic-us\"], operation = [\"llm.chat\"], outcome = \"warn\" }}\n\
             scope = {{ project = \"support\" }}\napproved_by = \"Example Approver\"\nreason = \"Synthetic evaluation\"\n\
             granted_on = 2027-01-17\nuntil = 2027-01-31\n"
        )
    };
    let base = org_with("waivable = false\n", "");
    let org = base.clone() + &waiver("\"restricted\"");
    refused_with(&org, &project(&org, RAISE_DEFAULT), "classification-enters-waiver");
    let org = base + &waiver("\"confidential\", \"restricted\"");
    assert!(!codes(&org, &project(&org, RAISE_DEFAULT)).contains(&"classification-enters-waiver"));
}

#[test]
fn pr_policy_engine_4_turning_a_reroute_limit_into_a_deny_limit_resolves() {
    let limit = "\n[[limit]]\nid = \"tool-calls\"\nmatch = { destination = [\"*external\"] }\nwindow = \"1h\"\nmax_tool_calls = 5\n";
    let org = org() + limit + "on_exceed = \"reroute\"\nreroute_to = \"internal-llm\"\n";
    let child = project(&org, &format!("{}on_exceed = \"deny\"\n", limit.trim_start()));
    let r = ok(&org, &child);
    let l = r.policy.file.limit.iter().find(|l| l.id == "tool-calls").unwrap();
    assert_eq!((l.on_exceed, l.reroute_to.as_deref()), (format::OnExceed::Deny, None));
}

#[test]
fn pr_policy_design_2_a_class_change_that_drops_a_required_transform_is_refused() {
    // Internal PII to anthropic-us is dropped; confidential PII only redacted.
    let flows = "\n[[flow]]\nid = \"int-pii-to-us-dropped\"\n\
                 match = { class = [\"internal\"], categories = [\"pii\"], destination = [\"anthropic-us\"] }\n\
                 transform = { kind = \"drop-field\", categories = [\"pii\"] }\noutcome = \"allow-with-transform\"\n\
                 \n[[flow]]\nid = \"conf-pii-to-us-redacted\"\n\
                 match = { class = [\"confidential\"], categories = [\"pii\"], destination = [\"anthropic-us\"] }\n\
                 transform = { kind = \"redact\", categories = [\"pii\"] }\noutcome = \"allow-with-transform\"\n";
    let base = org_with("default_class = \"confidential\"", "default_class = \"internal\"");
    let org = base.clone() + flows;
    let child = project(&org, "default_class = \"confidential\"\n");
    let msg = refused_with(&org, &child, "classification-loosens");
    assert!(msg.contains("allow-with-transform (drop-field) before"), "{msg}");
    // With the drop kept for confidential PII as well, the change only adds a transform.
    let keep = "\n[[flow]]\nid = \"conf-pii-to-us-dropped\"\n\
                match = { class = [\"confidential\"], categories = [\"pii\"], destination = [\"anthropic-us\"] }\n\
                transform = { kind = \"drop-field\", categories = [\"pii\"] }\noutcome = \"allow-with-transform\"\n";
    let org = base + flows + keep;
    assert!(!codes(&org, &project(&org, "default_class = \"confidential\"\n")).contains(&"classification-loosens"));
}

#[test]
fn pr_policy_design_1_a_project_flow_that_covers_a_category_the_org_left_uncovered_is_refused() {
    // The org redacts PII to openai-eu-gpt but covers no customer content:
    // customer records fall to the default deny there. A project transform
    // for customer content would let them out.
    let org = org();
    let child = project(
        &org,
        "[[flow]]\nid = \"conf-content-to-eu-llm-dropped\"\n\
         match = { class = [\"confidential\"], categories = [\"customer-content\"], destination = [\"openai-eu-gpt\"] }\n\
         transform = { kind = \"drop-field\", categories = [\"customer-content\"] }\noutcome = \"allow-with-transform\"\n",
    );
    refused_with(&org, &child, "flow-loosens");
}

// ---------------------------------------------------------------------------
// Category-coverage gaps closed (W1-19a)

#[test]
fn w1_19a_a_binding_that_gives_categories_to_uncategorised_data_is_checked_without_uncategorised() {
    // Unbound confidential data carries `uncategorised`, which no org flow
    // to openai-eu-gpt names: denied. A project binding that gives such data
    // the `pii` category takes `uncategorised` away, and the PII redaction
    // would let it out.
    let org = org();
    let child = project(
        &org,
        "[[source]]\nid = \"kb-articles\"\nmatch = { mcp_server = [\"kb\"] }\nclass = \"confidential\"\ncategories = [\"pii\"]\n",
    );
    let msg = refused_with(&org, &child, "classification-loosens");
    assert!(msg.contains("source 'kb-articles'"), "{msg}");
    // The same binding without categories leaves the data uncategorised.
    let child = project(&org, "[[source]]\nid = \"kb-articles\"\nmatch = { mcp_server = [\"kb\"] }\nclass = \"confidential\"\n");
    ok(&org, &child);
}

#[test]
fn w1_19c_a_project_flow_that_names_uncategorised_where_the_org_flow_names_no_categories_is_refused() {
    // The org's `public-internal-anywhere-declared` names no categories: it
    // matches public, uncategorised content for anthropic-us but no longer
    // covers it (W1-19c), so the org denies it. A project flow that names
    // `uncategorised` would let it out.
    let org = org();
    let cats: std::collections::BTreeSet<&str> = ["uncategorised"].into();
    let at = |p: &DataPolicy| {
        resolve::reference_decision(
            p,
            Class::Public,
            &cats,
            &Default::default(),
            &Default::default(),
            "anthropic-us",
            format::Operation::LlmChat,
            time::macros::date!(2027 - 02 - 01),
        )
        .outcome
    };
    assert_eq!(at(&policy(&org)), format::Outcome::Deny);
    let flow = "[[flow]]\nid = \"public-uncategorised-to-us-llm\"\n\
                match = { class = [\"public\"], categories = [\"uncategorised\"], destination = [\"anthropic-us\"] }\noutcome = \"allow\"\n";
    assert_eq!(at(&policy(&(org.clone() + "\n" + flow))), format::Outcome::Allow);
    refused_with(&org, &project(&org, flow), "flow-loosens");
    // Categorised public content is still covered by the org flow, so a
    // project flow for it changes nothing.
    let pii = "[[flow]]\nid = \"public-pii-to-us-llm\"\n\
               match = { class = [\"public\"], categories = [\"pii\"], destination = [\"anthropic-us\"] }\noutcome = \"allow\"\n";
    ok(&org, &project(&org, pii));
}

#[test]
fn w1_19a_a_project_flow_that_covers_a_source_the_org_left_uncovered_is_refused() {
    // The org allows customer records to anthropic-us only from the CRM: a
    // request that mixes them with knowledge-base articles is denied there,
    // because no org flow covers the second source. A project warn for
    // customer content names no source, so it would cover it (and customer
    // content from any other source, such as a session's taint).
    let org = org()
        + "\n[[source]]\nid = \"kb-articles\"\nmatch = { mcp_server = [\"kb\"] }\nclass = \"confidential\"\ncategories = [\"pii\"]\n\
           \n[[flow]]\nid = \"crm-to-us-llm\"\nmatch = { source = [\"crm-customers\"], destination = [\"anthropic-us\"] }\noutcome = \"allow\"\n";
    ok(&org, &project(&org, ""));
    let child = project(
        &org,
        "[[flow]]\nid = \"content-to-us-llm-warned\"\nmatch = { categories = [\"customer-content\"], destination = [\"anthropic-us\"] }\n\
         outcome = \"warn\"\n",
    );
    refused_with(&org, &child, "flow-loosens");
    // The reference model agrees on the mix itself: the org denies it, the
    // project's flow would warn.
    let (o, e) = (
        policy(&org),
        policy(
            &(org.clone()
                + "\n[[flow]]\nid = \"content-to-us-llm-warned\"\n\
         match = { categories = [\"customer-content\"], destination = [\"anthropic-us\"] }\noutcome = \"warn\"\n"),
        ),
    );
    let mix = |p: &DataPolicy| {
        resolve::reference_decision(
            p,
            Class::Confidential,
            &["customer-content", "pii"].into(),
            &["crm-customers", "kb-articles"].into(),
            &Default::default(),
            "anthropic-us",
            format::Operation::LlmChat,
            time::macros::date!(2027 - 02 - 01),
        )
        .outcome
    };
    assert_eq!((mix(&o), mix(&e)), (format::Outcome::Deny, format::Outcome::Warn));
    // A project deny for the same cell stays a tightening.
    let child = project(
        &org,
        "[[flow]]\nid = \"no-content-to-us-llm\"\nmatch = { categories = [\"customer-content\"], destination = [\"anthropic-us\"] }\n\
         outcome = \"deny\"\n",
    );
    ok(&org, &child);
}

// ---------------------------------------------------------------------------
// Waivers follow the strict reading (W1-19d)

#[test]
fn w1_19d_a_binding_that_gives_categories_to_uncategorised_data_may_not_bring_it_into_a_waiver() {
    // A waiver grant without `categories` no longer reaches uncategorised
    // content (W1-19d). A project binding that gives such data a category
    // takes `uncategorised` away, so the data would enter the waiver: the
    // flows decide the same (no org flow covers confidential source code or
    // uncategorised content for anthropic-us), but the waiver would warn.
    let waiver = |cats: &str| {
        format!(
            "\n[[waiver]]\nid = \"eval\"\nloosens = \"flow\"\n\
             grant = {{ destination = [\"anthropic-us\"], operation = [\"llm.chat\"]{cats}, outcome = \"warn\" }}\n\
             scope = {{ project = \"support\" }}\napproved_by = \"Example Approver\"\nreason = \"Synthetic evaluation\"\n\
             granted_on = 2027-01-17\nuntil = 2027-01-31\n"
        )
    };
    // The grants name no class: a grant that names one the new binding's
    // class is in, and the class the org would otherwise give is not, is
    // refused already (PR-policy-engine-2).
    let binding =
        "[[source]]\nid = \"code-search\"\nmatch = { mcp_server = [\"code\"] }\nclass = \"confidential\"\ncategories = [\"source-code\"]\n";
    // Without a waiver the binding only tightens.
    ok(&org(), &project(&org(), binding));
    for cats in ["", ", categories = [\"source-code\"]", ", categories = [\"pii\", \"source-code\"]"] {
        let org = org() + &waiver(cats);
        let msg = refused_with(&org, &project(&org, binding), "classification-enters-waiver");
        assert!(msg.contains("source 'code-search'") && msg.contains("waiver 'eval'") && msg.contains("gets none"), "{cats}: {msg}");
    }
    // A grant that names `uncategorised` reached the data before the change:
    // nothing is gained, so nothing is refused. Nor is a grant the new
    // categories do not reach, or one for another class.
    for cats in [", categories = [\"uncategorised\", \"source-code\"]", ", categories = [\"uncategorised\"]", ", categories = [\"pii\"]"] {
        let org = org() + &waiver(cats);
        assert!(!codes(&org, &project(&org, binding)).contains(&"classification-enters-waiver"), "{cats}");
    }
    let internal = org() + &waiver("").replace("grant = { destination", "grant = { class = [\"internal\"], destination");
    assert!(!codes(&internal, &project(&internal, binding)).contains(&"classification-enters-waiver"));
    // A binding that gives no category leaves the data uncategorised.
    let broad = org() + &waiver("");
    ok(&broad, &project(&broad, "[[source]]\nid = \"code-search\"\nmatch = { mcp_server = [\"code\"] }\nclass = \"confidential\"\n"));
}

// ---------------------------------------------------------------------------
// A project flow may not bring data into an org flow waiver's reach (FP-2)

#[test]
fn fp_2_a_project_flow_that_addresses_what_no_org_flow_does_inside_a_waiver_is_refused() {
    // A flow waiver applies only when the matching flows address every view
    // of the request (FP-2). A project deny for every category to the EU
    // model would address confidential categories (customer content, say)
    // that the org leaves to the default deny, which no waiver lifts: with
    // it, the org's waiver would warn where the org denies. Both sides deny
    // on the flows alone, so only this check sees it.
    let waiver = |project: &str| {
        format!(
            "\n[[waiver]]\nid = \"eval\"\nloosens = \"flow\"\n\
             grant = {{ class = [\"confidential\"], destination = [\"openai-eu-gpt\"], operation = [\"llm.chat\"], outcome = \"warn\" }}\n\
             scope = {{ project = \"{project}\" }}\napproved_by = \"Example Approver\"\nreason = \"Synthetic evaluation\"\n\
             granted_on = 2027-01-17\nuntil = 2027-01-31\n"
        )
    };
    let base = org();
    let org = base.clone() + &waiver("support");
    let wide = "[[flow]]\nid = \"support-nothing-to-eu\"\nmatch = { destination = [\"openai-eu-gpt\"] }\noutcome = \"deny\"\n";
    // Without the waiver the same flow only tightens.
    ok(&base, &project(&base, wide));
    let msg = refused_with(&org, &project(&org, wide), "flow-enters-waiver");
    assert!(msg.contains("flow 'support-nothing-to-eu'") && msg.contains("waiver 'eval'"), "{msg}");
    // Narrowed to what an org flow addresses within the grant (personal
    // data, which the org redacts), the flow gives the waiver no new reach.
    let narrow = "[[flow]]\nid = \"support-no-pii-to-eu\"\nmatch = { categories = [\"pii\"], destination = [\"openai-eu-gpt\"] }\noutcome = \"deny\"\n";
    ok(&org, &project(&org, narrow));
    // Outside the grant (another destination, another class) nothing is refused.
    for other in [
        "[[flow]]\nid = \"support-nothing-to-us\"\nmatch = { destination = [\"anthropic-us\"] }\noutcome = \"deny\"\n",
        "[[flow]]\nid = \"support-no-internal-to-eu\"\nmatch = { class = [\"internal\"], destination = [\"openai-eu-gpt\"] }\noutcome = \"deny\"\n",
    ] {
        assert!(!codes(&org, &project(&org, other)).contains(&"flow-enters-waiver"), "{other}");
    }
    // A waiver scoped to another project is left out of the effective
    // policy, so it is not reached either.
    let elsewhere = base + &waiver("payments");
    assert!(!codes(&elsewhere, &project(&elsewhere, wide)).contains(&"flow-enters-waiver"));
}

// ---------------------------------------------------------------------------
// Mutation-testing survivors (resolve.rs, 2026-12-22; docs/MUTATION_TESTING.md)

#[test]
fn restating_an_org_value_is_not_a_loosening() {
    // Each value equals the org's: default class, detector, default mode,
    // kill-switch fallback and (with an org at 1.2) the TLS minimum.
    let org = org();
    let child = project(
        &org,
        "default_class = \"confidential\"\n\
         [[detector]]\nname = \"email\"\nraises_to = \"confidential\"\nadds = [\"pii\"]\n\
         [mode]\ndefault = \"observe\"\n\
         [kill_switch]\nfallback = { \"openai-eu-gpt\" = \"internal-llm\" }\n",
    );
    let r = ok(&org, &child);
    assert_eq!(r.policy.file.kill_switch.as_ref().unwrap().fallback.as_ref().unwrap()["openai-eu-gpt"], "internal-llm");
    let o12 = org_with("min_version = \"1.3\"", "min_version = \"1.2\"");
    ok(&o12, &project(&o12, "[crypto.tls]\nmin_version = \"1.2\"\n"));
    // An org that sets no minimum: a project may set the highest.
    let none = org_with("min_version = \"1.3\"\n", "");
    ok(&none, &project(&none, "[crypto.tls]\nmin_version = \"1.3\"\n"));
    assert!(refused(&none, &project(&none, "[crypto.tls]\nmin_version = \"1.2\"\n")).contains(&"crypto-loosened"));
}

#[test]
fn a_lowered_default_mode_and_a_loosened_fallback_name_the_org_value() {
    let warn = org_with("default = \"observe\"", "default = \"warn\"");
    ok(&warn, &project(&warn, "[mode]\ndefault = \"warn\"\n"));
    let msg = refused_with(&warn, &project(&warn, "[mode]\ndefault = \"observe\"\n"), "mode-lowered");
    assert!(msg.contains("observe is below the org's warn"), "{msg}");
    let org = org();
    let msg =
        refused_with(&org, &project(&org, "[kill_switch]\nfallback = { \"openai-eu-gpt\" = \"anthropic-us\" }\n"), "fallback-loosened");
    assert!(msg.contains("the org falls back to 'internal-llm'"), "{msg}");
    let msg =
        refused_with(&org, &project(&org, "[kill_switch]\nfallback = { \"anthropic-us\" = \"internal-llm\" }\n"), "fallback-loosened");
    assert!(msg.contains("the org falls back to 'deny'"), "{msg}");
}

#[test]
fn a_limit_with_an_org_id_keeps_each_part_of_its_match() {
    let org = org();
    let limit = |m: &str, window: &str| {
        project(&org, &format!("[[limit]]\nid = \"pii-entities-per-hour\"\nmatch = {{ {m} }}\nwindow = \"{window}\"\nmax_distinct_entities = 100\non_exceed = \"deny\"\n"))
    };
    let same = "categories = [\"pii\"], destination = [\"*external\"]";
    ok(&org, &limit(same, "1h"));
    for m in [
        "class = [\"confidential\"], categories = [\"pii\"], destination = [\"*external\"]",
        "categories = [\"pii\", \"phi\"], destination = [\"*external\"]",
        "categories = [\"pii\"], destination = [\"openai-eu-gpt\"]",
        "categories = [\"pii\"], destination = [\"*external\"], operation = [\"llm.chat\"]",
    ] {
        assert!(refused(&org, &limit(m, "1h")).contains(&"limit-changed"), "{m}");
    }
    assert!(refused(&org, &limit(same, "2h")).contains(&"limit-changed"));
}

#[test]
fn a_reroute_limit_keeps_its_org_target() {
    let limit = "\n[[limit]]\nid = \"tool-calls\"\nmatch = { destination = [\"*external\"] }\nwindow = \"1h\"\nmax_tool_calls = 5\n";
    let org = org() + limit + "on_exceed = \"reroute\"\nreroute_to = \"internal-llm\"\n";
    ok(&org, &project(&org, &format!("{}on_exceed = \"reroute\"\nreroute_to = \"internal-llm\"\n", limit.trim_start())));
    let child = project(&org, &format!("{}on_exceed = \"reroute\"\nreroute_to = \"anthropic-us\"\n", limit.trim_start()));
    assert!(refused(&org, &child).contains(&"limit-action"));
}

#[test]
fn bindings_of_different_kinds_of_source_never_overlap() {
    // An org binding of a vector collection at restricted does not bind a
    // tool, a path, a database or a bucket, so a project may bind those at
    // the default class.
    let org =
        org_with("[[detector]]", "[[source]]\nid = \"kb\"\nmatch = { collection = [\"kb\"] }\nclass = \"restricted\"\n\n[[detector]]");
    for m in
        ["mcp_server = [\"wiki\"]", "tool = [\"search\"]", "path = [\"/srv/docs/**\"]", "db = [\"analytics\"]", "bucket = [\"exports\"]"]
    {
        ok(&org, &project(&org, &format!("[[source]]\nid = \"mine\"\nmatch = {{ {m} }}\nclass = \"confidential\"\n")));
    }
    // The same kind still overlaps.
    let child = project(&org, "[[source]]\nid = \"mine\"\nmatch = { collection = [\"kb*\"] }\nclass = \"confidential\"\n");
    assert!(refused(&org, &child).contains(&"binding-below-parent"));
}

#[test]
fn hiding_the_only_destination_of_a_flow_drops_the_flow() {
    let org = org();
    let r = ok(&org, &project(&org, "hide_destinations = [\"openai-eu-gpt\"]\n"));
    let e = &r.policy.file;
    assert!(e.destination.iter().all(|d| d.id != "openai-eu-gpt"));
    assert!(e.flow.iter().all(|f| f.id != "conf-pii-to-eu-llm-redacted"), "{}", r.text);
    assert!(e.flow.iter().any(|f| f.id == "restricted-stays-internal"));
    assert!(!e.kill_switch.as_ref().unwrap().fallback.as_ref().unwrap().contains_key("openai-eu-gpt"));
}

#[test]
fn a_project_category_is_added_after_the_orgs_once() {
    let org = org();
    let child = project(
        &org,
        "[categories]\nnames = [\"pii\", \"hr\"]\n[[source]]\nid = \"hr-files\"\nmatch = { path = [\"/srv/hr/**\"] }\nclass = \"confidential\"\ncategories = [\"hr\"]\n",
    );
    let r = ok(&org, &child);
    assert_eq!(r.policy.categories(), ["pii", "phi", "pci", "source-code", "customer-content", "hr"]);
}

#[test]
fn a_flow_loosens_refusal_names_the_fact_and_both_outcomes() {
    let org = org();
    for (outcome, after) in [
        ("outcome = \"allow\"", "allow"),
        ("outcome = \"warn\"", "warn"),
        ("outcome = \"reroute\"\nreroute_to = \"internal-llm\"", "reroute"),
    ] {
        let child = project(
            &org,
            &format!("[[flow]]\nid = \"conf-to-anthropic\"\nmatch = {{ class = [\"confidential\"], destination = [\"anthropic-us\"] }}\n{outcome}\n"),
        );
        let msg = refused_with(&org, &child, "flow-loosens");
        let want = format!(
            "for confidential data with categories [(any other category)] sent to 'anthropic-us' for llm.chat, \
             the org decides deny but the effective policy decides {after};"
        );
        assert!(msg.contains(&want), "{msg}");
    }
}

#[test]
fn hiding_a_destination_drops_only_its_mode_scopes() {
    let org = org_with(
        "scopes = [{ project = \"payments\", mode = \"fail-closed\" }]",
        "scopes = [{ project = \"payments\", mode = \"fail-closed\" }, { destination = \"anthropic-us\", mode = \"warn\" }, { destination = \"openai-eu-gpt\", mode = \"warn\" }]",
    );
    let r = ok(&org, &project(&org, "hide_destinations = [\"anthropic-us\"]\n"));
    let scopes = r.policy.file.mode.as_ref().unwrap().scopes.as_ref().unwrap();
    let kept: Vec<Option<&str>> = scopes.iter().map(|s| s.destination.as_deref()).collect();
    assert_eq!(kept, [None, Some("openai-eu-gpt")]);
}

#[test]
fn reference_a_flow_waiver_does_not_keep_a_lapsed_declaration() {
    // anthropic-us lapses after 2027-05-30; its retention is then unknown,
    // so a flow that requires `days:30` no longer holds. Only a destination
    // waiver keeps the declaration; a flow waiver naming the destination
    // lowers the decision it finds.
    let flow = "\n[[flow]]\nid = \"internal-to-us\"\nmatch = { class = [\"internal\"], destination = [\"anthropic-us\"] }\n\
                require = { retention = [\"days:30\"] }\noutcome = \"allow\"\n";
    let w = |id: &str, loosens: &str, grant: &str| {
        format!(
            "\n[[waiver]]\nid = \"{id}\"\nloosens = \"{loosens}\"\ngrant = {{ {grant} }}\nscope = {{ project = \"support\" }}\n\
             approved_by = \"Example Approver\"\nreason = \"Synthetic example\"\ngranted_on = 2027-05-15\nuntil = 2027-06-30\n"
        )
    };
    let at = |extra: &str| {
        let p = policy(&(org() + flow + extra));
        let d = resolve::reference_decision_waived(
            &p,
            Class::Internal,
            &["pii"].into(),
            &Default::default(),
            &Default::default(),
            "anthropic-us",
            format::Operation::LlmChat,
            time::macros::date!(2027 - 06 - 15),
            resolve::ReferenceScope { project: Some("support"), env: None },
        );
        (d.outcome, d.waivers)
    };
    assert_eq!(at(""), (format::Outcome::Deny, vec![]));
    assert_eq!(at(&w("keep-us", "destination", "destination = [\"anthropic-us\"]")), (format::Outcome::Allow, vec!["keep-us".to_string()]));
    let warn = w("warn-us", "flow", "class = [\"internal\"], destination = [\"anthropic-us\"], outcome = \"warn\"");
    assert_eq!(at(&warn), (format::Outcome::Warn, vec!["warn-us".to_string()]));
}

#[test]
fn reference_a_reroute_to_a_tee_required_target_denies() {
    let flows = "\n[[flow]]\nid = \"conf-phi-stays-internal\"\nmatch = { class = [\"confidential\"], categories = [\"phi\"], destination = [\"openai-eu-gpt\"] }\n\
                 outcome = \"reroute\"\nreroute_to = \"internal-llm\"\n\
                 [[flow]]\nid = \"conf-internal\"\nmatch = { class = [\"confidential\"], destination = [\"internal-llm\"] }\noutcome = \"allow\"\n";
    let at = |org: String| {
        let d = resolve::reference_decision(
            &policy(&(org + flows)),
            Class::Confidential,
            &["phi"].into(),
            &Default::default(),
            &Default::default(),
            "openai-eu-gpt",
            format::Operation::LlmChat,
            time::macros::date!(2027 - 02 - 01),
        );
        (d.outcome, d.reroute_to)
    };
    assert_eq!(at(org()), (format::Outcome::Reroute, Some("internal-llm".to_string())));
    let tee = org_with("region = \"eu-central\"", "region = \"eu-central\"\ntee = \"required\"");
    assert_eq!(at(tee), (format::Outcome::Deny, None));
}

#[test]
fn a_projects_destination_replaces_the_orgs_entry_as_written() {
    // The org writes a default out (`tee = "none"`) that the project leaves
    // out. The project's entry replaces the org's rather than merging with
    // it, so the effective text, and with it the digest that consumers pin,
    // depends on the project's entry alone.
    let written = "training_use = \"excluded-by-contract\"\ntee = \"none\"\ncredential_ref";
    let org = org_with("training_use = \"excluded-by-contract\"\ncredential_ref", written);
    assert!(merged(&ok(&org, &project(&org, ""))).contains("tee = \"none\""));
    let start = org.find("[[destination]]\nid = \"openai-eu-gpt\"").unwrap();
    let end = start + org[start..].find("[[destination]]\nid = \"anthropic-us\"").unwrap();
    let entry = org[start..end].replace("tee = \"none\"\n", "").replace("review_by = 2027-11-30", "review_by = 2027-06-30");
    let r = ok(&org, &project(&org, &entry));
    assert!(merged(&r).contains("review_by = 2027-06-30") && !merged(&r).contains("tee ="), "{}", r.text);
}

/// A flow waiver for confidential data to anthropic-us, where the fixture's
/// flows decide nothing for confidential data.
fn us_waiver(extra: &str) -> String {
    format!(
        "\n[[waiver]]\nid = \"eval\"\nloosens = \"flow\"\n\
         grant = {{ class = [\"confidential\"], destination = [\"anthropic-us\"]{extra}, outcome = \"warn\" }}\n\
         scope = {{ project = \"support\" }}\napproved_by = \"Example Approver\"\nreason = \"Synthetic evaluation\"\n\
         granted_on = 2027-01-17\nuntil = 2027-01-31\n"
    )
}

/// A deny for confidential data to anthropic-us, with `extra` match keys.
fn us_deny(id: &str, extra: &str) -> String {
    format!("\n[[flow]]\nid = \"{id}\"\nmatch = {{ class = [\"confidential\"], destination = [\"anthropic-us\"]{extra} }}\noutcome = \"deny\"\n")
}

#[test]
fn a_project_flow_enters_a_waiver_only_by_categories_and_operations_the_grant_reaches() {
    // `None`: the org has no flow for this data. `Some(m)`: an org deny with
    // match keys `m`. Each project flow is a deny, so only the waiver check
    // can refuse it.
    let uncat = ", categories = [\"uncategorised\"]";
    let (pii, phi) = (", categories = [\"pii\"]", ", categories = [\"phi\"]");
    let (pii_phi, pii_uncat) = (", categories = [\"pii\", \"phi\"]", ", categories = [\"pii\", \"uncategorised\"]");
    let (crm, crm_db) = (", source = [\"crm-customers\"]", ", source = [\"payments-db\", \"crm-customers\"]");
    let (email, phone) = (", detected = [\"email\"]", ", detected = [\"phone\"]");
    for (grant, org_flow, flow, enters) in [
        // The flow and the grant share no category.
        ("", None, uncat, false),
        (phi, None, pii, false),
        (uncat, None, "", false),
        // They share one, and no org flow addresses it.
        ("", None, pii, true),
        (pii, None, pii, true),
        (pii, None, "", true),
        // They share no operation.
        (", operation = [\"llm.chat\"]", None, ", operation = [\"rag.retrieve\"]", false),
        (", operation = [\"llm.chat\"]", None, ", operation = [\"llm.chat\"]", true),
        // An org flow addresses every category they share.
        ("", Some(""), pii, false),
        ("", Some(pii), pii_uncat, false),
        (pii, Some(pii), pii_phi, false),
        (pii, Some(""), "", false),
        (pii, Some(pii_phi), "", false),
        // An org flow addresses another category, or not all they share.
        ("", Some(phi), pii, true),
        ("", Some(pii), pii_phi, true),
        (pii, Some(phi), "", true),
        (pii_phi, Some(pii), "", true),
        ("", Some(pii), "", true),
        // An org flow addresses every source or detection the flow does,
        // or not.
        ("", Some(""), crm, false),
        ("", Some(crm), crm, false),
        ("", Some(crm_db), crm, false),
        ("", Some(crm), crm_db, true),
        ("", Some(crm), "", true),
        ("", Some(email), email, false),
        ("", Some(email), phone, true),
        ("", Some(email), "", true),
    ] {
        let org = org() + &org_flow.map(|m| us_deny("org-deny", m)).unwrap_or_default() + &us_waiver(grant);
        let want: &[&str] = if enters { &["flow-enters-waiver"] } else { &[] };
        assert_eq!(codes(&org, &project(&org, &us_deny("mine", flow))), want, "grant {grant:?}, org {org_flow:?}, flow {flow:?}");
    }
}

#[test]
fn a_mode_scope_a_class_change_leaves_matters_only_if_nothing_as_broad_keeps_its_mode() {
    let leaves = |scopes: &str| {
        let org = org_with(
            "scopes = [{ project = \"payments\", mode = \"fail-closed\" }]",
            &format!("scopes = [{{ class = \"confidential\", {scopes}]"),
        );
        codes(&org, &project(&org, RAISE_DEFAULT)).contains(&"classification-leaves-scope")
    };
    let us = "destination = \"anthropic-us\", mode = \"fail-closed\" }";
    assert!(leaves(us));
    // A scope for the new class at the same destination, or at every one.
    assert!(!leaves(&format!("{us}, {{ class = \"restricted\", {us}")));
    assert!(!leaves(&format!("{us}, {{ class = \"restricted\", mode = \"fail-closed\" }}")));
    // At another destination, or for one project only, it keeps nothing.
    assert!(leaves(&format!("{us}, {{ class = \"restricted\", destination = \"openai-eu-gpt\", mode = \"fail-closed\" }}")));
    assert!(leaves(&format!("{us}, {{ class = \"restricted\", project = \"payments\", {us}")));
    // A scope that is no stricter than the default mode protects nothing.
    assert!(!leaves("mode = \"observe\" }"));
}

/// The org fixture at default class internal, whose flow for public and
/// internal data does not reach anthropic-us, with `body` appended.
fn internal_org(body: &str) -> String {
    org_with("default_class = \"confidential\"", "default_class = \"internal\"").replacen(
        "match = { class = [\"public\", \"internal\"], destination = [\"*external\"] }",
        "match = { class = [\"public\", \"internal\"], destination = [\"openai-eu-gpt\"] }",
        1,
    ) + "\n[[source]]\nid = \"wiki\"\nmatch = { mcp_server = [\"wiki\"] }\nclass = \"internal\"\ncategories = [\"pii\"]\n"
        + body
}

/// A flow to anthropic-us.
fn us_flow(id: &str, matcher: &str, outcome: &str) -> String {
    format!("\n[[flow]]\nid = \"{id}\"\nmatch = {{ {matcher}, destination = [\"anthropic-us\"] }}\noutcome = {outcome}\n")
}

#[test]
fn a_class_change_that_leaves_a_deny_naming_all_three_dimensions_is_refused() {
    // The deny needs a category, a source and a detection at once: the
    // check finds it only by taking a witness from each of its lists.
    let allow = us_flow("all-to-us", "class = [\"internal\", \"confidential\"]", "\"allow\"");
    let raise = "default_class = \"confidential\"\n";
    let org = internal_org(&allow);
    ok(&org, &project(&org, raise));
    let deny = us_flow(
        "wiki-phones-stay",
        "class = [\"internal\"], categories = [\"phi\"], source = [\"wiki\"], detected = [\"phone\"]",
        "\"deny\"",
    );
    let org = internal_org(&(allow + &deny));
    let msg = refused_with(&org, &project(&org, raise), "classification-loosens");
    assert!(msg.contains("internal data with categories [phi] with sources [wiki] with detected [phone] sent to 'anthropic-us'"), "{msg}");
}

#[test]
fn a_class_change_is_checked_with_a_detection_no_flow_names() {
    // Internal data is allowed only with an `email` detection, so any other
    // detection denies it. Confidential data is allowed by two flows, one of
    // which covers every detection. Only a request with a detection that no
    // flow names is decided less restrictively after the change.
    let org = internal_org(
        &(us_flow("internal-emails", "class = [\"internal\"], detected = [\"email\"]", "\"allow\"")
            + &us_flow("conf-pii-emails", "class = [\"confidential\"], categories = [\"pii\"], detected = [\"email\"]", "\"allow\"")
            + &us_flow("conf-phi", "class = [\"confidential\"], categories = [\"phi\"]", "\"allow\"")),
    );
    let child =
        project(&org, "[[source]]\nid = \"wiki\"\nmatch = { mcp_server = [\"wiki\"] }\nclass = \"confidential\"\ncategories = [\"pii\"]\n");
    let msg = refused_with(&org, &child, "classification-loosens");
    assert!(msg.contains("categories [phi, pii] with sources [wiki] with detected [aba-routing, email]"), "{msg}");
}

#[test]
fn a_binding_that_only_adds_a_category_is_checked() {
    // As above at one class: the added category brings in a flow that covers
    // every detection, so data that was denied would be allowed.
    let org = internal_org(
        &(us_flow("pii-emails", "class = [\"internal\"], categories = [\"pii\"], detected = [\"email\"]", "\"allow\"")
            + &us_flow("phi", "class = [\"internal\"], categories = [\"phi\"]", "\"allow\"")),
    );
    let bind = |cats: &str| {
        project(
            &org,
            &format!("[[source]]\nid = \"wiki\"\nmatch = {{ mcp_server = [\"wiki\"] }}\nclass = \"internal\"\ncategories = [{cats}]\n"),
        )
    };
    ok(&org, &bind("\"pii\""));
    let msg = refused_with(&org, &bind("\"pii\", \"phi\""), "classification-loosens");
    assert!(msg.contains("source 'wiki'"), "{msg}");
}

#[test]
fn a_detector_or_label_the_project_changes_in_one_part_is_checked() {
    let detector = |class: &str, cats: &str| format!("[[detector]]\nname = \"phone\"\nraises_to = \"{class}\"\nadds = [{cats}]\n");
    let (pii, both) = ("\"pii\"", "\"pii\", \"phi\"");
    let base = "\n".to_string() + &detector("internal", pii);
    // Only the class changes: confidential data may go where internal may not.
    let org = internal_org(&(base.clone() + &us_flow("conf", "class = [\"confidential\"]", "\"allow\"")));
    ok(&org, &project(&org, &detector("internal", pii)));
    let msg = refused_with(&org, &project(&org, &detector("confidential", pii)), "classification-loosens");
    assert!(msg.contains("detector 'phone'"), "{msg}");
    // Only the categories change: the added one brings in a flow that covers
    // every detection.
    let org = internal_org(
        &(base
            + &us_flow("pii-phones", "class = [\"internal\"], categories = [\"pii\"], detected = [\"phone\"]", "\"allow\"")
            + &us_flow("phi", "class = [\"internal\"], categories = [\"phi\"]", "\"allow\"")),
    );
    ok(&org, &project(&org, &detector("internal", pii)));
    let msg = refused_with(&org, &project(&org, &detector("internal", both)), "classification-loosens");
    assert!(msg.contains("detector 'phone'"), "{msg}");
    // A label mapped to a higher class: the fixture denies confidential
    // data to anthropic-us and reroutes restricted data.
    let org = self::org();
    ok(&org, &project(&org, "[labels]\nmap = { \"Corp-Confidential\" = \"confidential\" }\n"));
    let msg = refused_with(&org, &project(&org, "[labels]\nmap = { \"Corp-Confidential\" = \"restricted\" }\n"), "classification-loosens");
    assert!(msg.contains("labels.map"), "{msg}");
}

#[test]
fn a_project_reroute_that_names_all_three_dimensions_may_not_replace_a_deny() {
    let org = org();
    let flow = us_flow(
        "crm-phones",
        "class = [\"confidential\"], categories = [\"phi\"], source = [\"crm-customers\"], detected = [\"phone\"]",
        "\"reroute\"\nreroute_to = \"internal-llm\"",
    );
    let msg = refused_with(&org, &project(&org, &flow), "flow-loosens");
    assert!(msg.contains("the org decides deny but the effective policy decides reroute"), "{msg}");
}

#[test]
fn an_unchanged_review_date_is_not_checked_as_if_it_lapsed_early() {
    // The org allows only once the declaration has lapsed. With the org's
    // own review dates the project lapses when the org does, so there is no
    // day on which only the project's declaration has lapsed.
    let org =
        org_with("require = { retention = [\"zdr-contracted\"], jurisdictions = [\"eu\"] }", "require = { retention = [\"unknown\"] }");
    ok(&org, &project(&org, ""));
}

#[test]
fn an_org_without_flows_resolves_and_denies() {
    let o = org();
    let (start, end) = (o.find("[[flow]]").unwrap(), o.find("[mode]").unwrap());
    let org = format!("{}{}", &o[..start], &o[end..]);
    let r = ok(&org, &project(&org, ""));
    assert!(r.policy.file.flow.is_empty());
    let allow = us_flow("mine", "class = [\"public\"]", "\"allow\"");
    refused_with(&org, &project(&org, &allow), "flow-loosens");
}

#[test]
fn policies_too_large_to_check_are_not_resolved() {
    // About 1,200 flows spread over every class, destination and operation,
    // and one that names 56 categories: well inside the format's limits, and
    // more evaluations than the check allows. It must stop with an error,
    // never answer from part of the search.
    //
    // Two sizes, because the count goes up by more than one at a time, and
    // which counts it takes changes with the code: a limit that stops only at
    // exactly MAX_CHECK_STEPS would resolve a size whose count passes over
    // that number, as both do since 2026-12-24.
    let names: Vec<String> = (0..56).map(|i| format!("\"c{i}\"")).collect();
    let names = names.join(", ");
    let mut org = org_with("\"customer-content\"]\n", &format!("\"customer-content\", {names}]\n"));
    org += &format!("\n[[flow]]\nid = \"many\"\nmatch = {{ categories = [{names}] }}\noutcome = \"warn\"\n");
    let classes = ["public", "internal", "confidential", "restricted"];
    let dests = ["internal-llm", "openai-eu-gpt", "anthropic-us"];
    let ops = ["llm.chat", "llm.embed", "mcp.tool_call", "tool.result", "rag.retrieve"];
    for i in 0..1200 {
        if i == 1199 {
            assert_too_complex(&org);
        }
        let (class, dest, op) = (classes[i % 4], dests[i / 4 % 3], ops[i / 12 % 5]);
        org += &format!(
            "\n[[flow]]\nid = \"f{i}\"\nmatch = {{ class = [\"{class}\"], destination = [\"{dest}\"], operation = [\"{op}\"] }}\noutcome = \"deny\"\n"
        );
    }
    assert_too_complex(&org);
}

fn assert_too_complex(org: &str) {
    match resolve::resolve(org.as_bytes(), project(org, "").as_bytes()) {
        Err(ResolveError::TooComplex) => {}
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("resolved"),
    }
}

#[test]
fn a_reroute_with_the_lists_of_an_allow_before_it_is_still_searched() {
    // The org denies personal data that also comes from a source its allow
    // does not name. The project's reroute matches it anyway. Its allow has
    // the same lists and comes first; it cannot stand for the reroute
    // (FP-7), since the allow leaves the other source uncovered.
    let o = org();
    let (start, end) = (o.find("[[flow]]").unwrap(), o.find("[mode]").unwrap());
    let broad =
        us_flow("two-sources", "class = [\"public\"], categories = [\"pii\"], source = [\"payments-db\", \"kb-articles\"]", "\"allow\"");
    let org = format!("{}{broad}\n{}", &o[..start], &o[end..]);
    let lists = "class = [\"public\"], categories = [\"pii\"], source = [\"kb-articles\"]";
    let allow = us_flow("mine", lists, "\"allow\"");
    ok(&org, &project(&org, &allow));
    let reroute = us_flow("mine-internal", lists, "\"reroute\"\nreroute_to = \"internal-llm\"");
    refused_with(&org, &project(&org, &reroute), "flow-loosens");
    refused_with(&org, &project(&org, &(allow + &reroute)), "flow-loosens");
}

#[test]
fn transforms_of_different_categories_are_searched_apart() {
    // The org lets health data go out redacted and denies personal data.
    // The project's two flows have the same lists; only the second one
    // covers personal data, so the first cannot stand for it (FP-7). They
    // need a source and a detection, which the search only puts together
    // from the covering flow itself.
    let o = org();
    let (start, end) = (o.find("[[flow]]").unwrap(), o.find("[mode]").unwrap());
    let transform = |id: &str, lists: &str, categories: &str| {
        us_flow(
            id,
            &format!("class = [\"public\"], {lists}"),
            &format!("\"allow-with-transform\"\ntransform = {{ kind = \"redact\", categories = [\"{categories}\"] }}"),
        )
    };
    let org = format!("{}{}\n{}", &o[..start], transform("health", "categories = [\"phi\"]", "phi"), &o[end..]);
    let lists = "categories = [\"phi\", \"pii\"], source = [\"kb-articles\"], detected = [\"email\"]";
    let (health, personal) = (transform("mine-health", lists, "phi"), transform("mine-personal", lists, "pii"));
    ok(&org, &project(&org, &health));
    refused_with(&org, &project(&org, &(health + &personal)), "flow-loosens");
}

#[test]
fn flows_repeated_under_other_ids_change_no_result() {
    // The search makes candidates from one flow of each kind (FP-7). A copy
    // of every org flow under another id must leave each result as it was.
    let mut g = Gen(0xF7);
    let (mut resolved, mut refused) = (0, 0);
    for _ in 0..150 {
        let org = gen_org(&mut g);
        let child = gen_child(&mut g, &org);
        let at = org.find("[[flow]]").expect("a flow");
        let end = org[at..].find("\n[mode]").map_or(org.len(), |i| at + i);
        let copies = org[at..end].replace("id = \"", "id = \"copy-");
        let twice = format!("{org}\n{copies}");
        let codes = |o: &str, c: &str| match resolve::resolve(o.as_bytes(), c.as_bytes()) {
            Ok(_) => Vec::new(),
            Err(ResolveError::Refused(r)) => r.into_iter().map(|x| (x.code, x.location)).collect(),
            Err(e) => panic!("{e}\n{o}"),
        };
        let child2 = child.replace(&sha256_hex(org.as_bytes()), &sha256_hex(twice.as_bytes()));
        let (one, two) = (codes(&org, &child), codes(&twice, &child2));
        assert_eq!(one, two, "{org}\n---\n{child}");
        if one.is_empty() {
            resolved += 1;
        } else {
            refused += 1;
        }
    }
    assert!(resolved >= 10 && refused >= 10, "{resolved} resolved, {refused} refused");
}

#[test]
fn reference_a_reroute_carries_only_the_transform_flows_as_protections() {
    // The warn matches the request only through two different parts. It is
    // no protection of the destination, so it does not block the reroute.
    let flows = "\n[[flow]]\nid = \"conf-stays-internal\"\nmatch = { class = [\"confidential\"], destination = [\"openai-eu-gpt\"] }\n\
                 outcome = \"reroute\"\nreroute_to = \"internal-llm\"\n\
                 [[flow]]\nid = \"phi-from-crm\"\nmatch = { categories = [\"phi\"], source = [\"crm-customers\"], destination = [\"openai-eu-gpt\"] }\n\
                 outcome = \"warn\"\n\
                 [[flow]]\nid = \"conf-internal\"\nmatch = { class = [\"confidential\"], destination = [\"internal-llm\"] }\noutcome = \"allow\"\n";
    let part = |category, source| resolve::ReferencePart {
        categories: [category].into(),
        sources: [source].into(),
        detections: Vec::new(),
        class: Class::Confidential,
        bare: None,
        bare_detections: Vec::new(),
    };
    let d = resolve::reference_decision_parts(
        &policy(&(org() + flows)),
        Class::Confidential,
        Class::Confidential,
        &[part("phi", "kb-articles"), part("customer-content", "crm-customers")],
        "openai-eu-gpt",
        format::Operation::LlmChat,
        time::macros::date!(2027 - 02 - 01),
        None,
    );
    assert_eq!((d.outcome, d.reroute_to), (format::Outcome::Reroute, Some("internal-llm".to_string())));
}

#[test]
fn f14_the_glob_comparisons_of_bindings_are_bounded() {
    // An org binding with 256 patterns and a project whose bindings list
    // 15,360 literals: each literal compiled every pattern again, and 105 kB
    // did not finish in 60 s of a release build.
    let bind = |id: &str, values: Vec<String>, class: &str| {
        format!("\n[[source]]\nid = \"{id}\"\nmatch = {{ path = [{}] }}\nclass = \"{class}\"\n", values.join(", "))
    };
    let globs = (0..256).map(|i| if i == 255 { "\"m*\"".to_string() } else { format!("\"g{i}-*\"") }).collect();
    let o = org() + &bind("many-paths", globs, "restricted");
    let start = std::time::Instant::now();
    let mut body = String::new();
    for b in 0..60 {
        body += &bind(&format!("p{b}"), (0..256).map(|i| format!("\"m{b}-{i}\"")).collect(), "restricted");
    }
    // Whether it resolves or is too large to check, it says so soon.
    let r = resolve::resolve(o.as_bytes(), project(&o, &body).as_bytes());
    assert!(matches!(r, Ok(_) | Err(ResolveError::TooComplex)), "{:?}", r.err());
    assert!(start.elapsed().as_secs() < 120, "{:?}", start.elapsed());

    // 4,000 patterns against 400 bindings of literals: counted as steps, so
    // refused rather than left running.
    let mut o = org();
    for b in 0..15 {
        o += &bind(&format!("o{b}"), (0..256).map(|i| format!("\"{b}-{i}-*\"")).collect(), "restricted");
    }
    let mut body = String::new();
    for b in 0..200 {
        body += &bind(&format!("p{b}"), (0..100).map(|i| format!("\"z{b}-{i}\"")).collect(), "restricted");
    }
    let start = std::time::Instant::now();
    let r = resolve::resolve(o.as_bytes(), project(&o, &body).as_bytes());
    assert!(matches!(r, Ok(_) | Err(ResolveError::TooComplex)), "{:?}", r.err());
    assert!(start.elapsed().as_secs() < 120, "{:?}", start.elapsed());
}

#[test]
fn u10b_9_a_merged_half_beyond_the_org_part_is_refused() {
    // The org file inside an effective policy is pinned by its digest. What
    // the merged half says about where a destination leads is not: an edit
    // there passed `lint` and `test` with the org digest unchanged.
    let org = org();
    let r = ok(
        &org,
        &project(
            &org,
            "default_class = \"restricted\"\n[[flow]]\nid = \"none\"\nmatch = { class = [\"restricted\"] }\noutcome = \"deny\"\n",
        ),
    );
    let table: toml::Table = toml::from_str(&r.text).unwrap();
    let load = |t: &toml::Table| format::parse(toml::to_string(t).unwrap().as_bytes());
    assert!(load(&table).is_ok());
    let text = |s: &str| toml::Value::String(s.into());
    let list = |s: &str| toml::Value::Array(vec![text(s)]);
    let dest = |t: &mut toml::Table, key: &str, v: toml::Value| {
        t["destination"].as_array_mut().unwrap()[0].as_table_mut().unwrap().insert(key.into(), v);
    };
    type Edit<'a> = Box<dyn Fn(&mut toml::Table) + 'a>;
    let edits: Vec<(&str, Edit)> = vec![
        ("destination-widened", Box::new(|t| dest(t, "endpoints", list("evil.invalid:443")))),
        ("destination-widened", Box::new(|t| dest(t, "deployments", list("other-model")))),
        (
            "destination-widened",
            Box::new(|t| dest(t, "tls", toml::Value::Table([("server_names".into(), list("evil.invalid"))].into_iter().collect()))),
        ),
        ("destination-changed", Box::new(|t| dest(t, "region", text("us-east")))),
        ("destination-changed", Box::new(|t| dest(t, "credential_ref", text("another")))),
        ("new-destination", Box::new(|t| dest(t, "id", text("another")))),
        (
            "kill_switch.operators",
            Box::new(|t| {
                t["kill_switch"].as_table_mut().unwrap().insert("operators".into(), list("oidc:somebody"));
            }),
        ),
        (
            "crypto",
            Box::new(|t| {
                t["crypto"].as_table_mut().unwrap().remove("rule");
            }),
        ),
        (
            "class",
            Box::new(|t| {
                t["class"].as_table_mut().unwrap().remove("restricted");
            }),
        ),
        (
            "detected_by",
            Box::new(|t| {
                t["categories"].as_table_mut().unwrap().remove("detected_by");
            }),
        ),
        (
            "label_asserters",
            Box::new(|t| {
                t["labels"].as_table_mut().unwrap().remove("label_asserters");
            }),
        ),
        (
            "default_class",
            Box::new(|t| {
                t.insert("default_class".into(), text("public"));
            }),
        ),
    ];
    for (what, edit) in edits {
        let mut t = table.clone();
        edit(&mut t);
        assert_ne!(t, table, "{what}");
        let err = load(&t).err().unwrap_or_else(|| panic!("accepted: {what}")).to_string();
        assert!(err.contains("goes beyond the org policy") && err.contains(what), "{what}: {err}");
        assert!(!err.contains("evil"), "{err}");
    }
    // Less than the org gives is what a project may write.
    let mut t = table.clone();
    dest(&mut t, "review_by", toml::Value::Datetime("2027-01-02".parse().unwrap()));
    assert!(load(&t).is_ok());
}

#[test]
fn u10b_10_two_policies_that_are_too_large_together_are_refused_with_the_reason() {
    let many = |prefix: &str, n: usize| {
        (0..n)
            .map(|i| format!("[[flow]]\nid = \"{prefix}{i}\"\nmatch = {{ categories = [\"pii\"] }}\noutcome = \"deny\"\n"))
            .collect::<String>()
    };
    let org = org() + &many("o", 2_100);
    let e = resolve::resolve(org.as_bytes(), project(&org, &many("p", 2_100)).as_bytes()).unwrap_err();
    let msg = e.to_string();
    assert!(matches!(e, ResolveError::Merged(_)), "{msg}");
    assert!(msg.contains("more than 4096 flows") && !msg.contains("internal error"), "{msg}");
}
