//! Fuzz entry points (not part of the library API).
//!
//! Each function takes arbitrary bytes, runs one parser of untrusted input
//! and checks the invariants that must hold for every input; a violation
//! panics, which libFuzzer reports as a crash. The cargo-fuzz targets in
//! `fuzz/` call these, and `crates/aegisq-cli/tests/fuzz_corpus.rs` replays
//! the committed corpora through them on stable Rust.

use crate::rules::{self, RuleSet, State, PRIVATE_KEY_RULE_ID};
use crate::{assess_all, AssessedFinding, Policy};
use aegisq_core::algorithm as alg;
use aegisq_core::{AssetKind, Finding, KeyMaterialKind, Location, Usage};
use std::sync::LazyLock;
use time::macros::date;
use time::Date;

fn at(path: &str, line: usize) -> Location {
    Location { path: path.into(), line: Some(line) }
}

/// A small inventory with one finding of each kind a rule can match, plus a
/// private key that is marked suppressed, as a hand-edited report could
/// mark it.
fn findings() -> Vec<Finding> {
    let mut private = Finding::new(
        AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, format: "PKCS#1 RSA".into() },
        Some(alg::rsa(Some(2048))),
        Usage::Unknown,
        at("secrets/hsm.pem", 1),
        "pem.private-key",
    );
    private.suppressed = Some("waive me".into());
    let mut suppressed = Finding::new(AssetKind::Algorithm, Some(alg::md5()), Usage::Integrity, at("src/cache.py", 3), "python.hashlib");
    suppressed.suppressed = Some("cache key".into());
    vec![
        private,
        Finding::new(
            AssetKind::Algorithm,
            Some(alg::rsa(Some(2048))),
            Usage::KeyEstablishment,
            at("archive/wrap.py", 7),
            "python.cryptography",
        ),
        Finding::new(
            AssetKind::Algorithm,
            Some(alg::ecdsa(Some("P-256"))),
            Usage::Authentication,
            at("payments/Sign.java", 12),
            "java.jca",
        ),
        Finding::new(AssetKind::Algorithm, Some(alg::ml_kem(768)), Usage::KeyEstablishment, at("pq/kem.go", 4), "go.mlkem"),
        Finding::new(
            AssetKind::Algorithm,
            Some(alg::aes(Some(128), Some("GCM"))),
            Usage::DataEncryption,
            at("archive/blob.py", 9),
            "python.cryptography",
        ),
        suppressed,
    ]
}

static ASSESSED: LazyLock<Vec<AssessedFinding>> = LazyLock::new(|| assess_all(findings(), &Policy::default()));

/// Dates before, between and after typical deadlines.
const DATES: [Date; 4] = [date!(2020 - 01 - 01), date!(2027 - 06 - 30), date!(2027 - 07 - 01), date!(2040 - 01 - 01)];

fn is_private_key(f: &AssessedFinding) -> bool {
    matches!(f.finding.asset, AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, .. })
}

/// `RuleSet::from_bytes`: a `policy check` rule file. A rule set that loads
/// is evaluated on a fixed inventory on several dates: a private key is
/// always a violation of the built-in rule, and no rule waives or
/// suppresses it.
pub fn fuzz_rules(data: &[u8]) {
    let Ok(rules) = RuleSet::from_bytes(data) else { return };
    assert_eq!(rules.sha256(), rules::sha256_hex(data));
    for as_of in DATES {
        let eval = rules::evaluate(&rules, &ASSESSED, as_of).expect("a few findings stay within the limits");
        for f in ASSESSED.iter().filter(|f| is_private_key(f)) {
            let mine: Vec<_> = eval.entries.iter().filter(|e| e.finding.fingerprint == f.fingerprint).collect();
            assert!(
                mine.iter().any(|e| &*e.rule_id == PRIVATE_KEY_RULE_ID && e.state == State::Violation),
                "a private key is not a violation on {as_of}"
            );
            assert!(
                mine.iter().all(|e| matches!(e.state, State::Violation | State::Pending)),
                "a rule waived or suppressed a private key on {as_of}"
            );
        }
        assert!(eval.violations_at_or_above(None) >= 1);
        let report = rules::ReportInfo {
            subject: "fuzz".into(),
            generated: "2026-01-01T00:00:00Z".into(),
            version: "0".into(),
            ..Default::default()
        };
        let _ = rules::PolicyCheck::new(&rules, None, report, eval, None).to_json();
        #[cfg(feature = "ai")]
        ai::check(&rules, as_of);
    }
}

/// The AI rule keys (feature `ai`): a rule file that loads is also
/// evaluated on a fixed AI inventory. Every AI credential, including one a
/// hand-edited report marks suppressed, gets an `aegisq.ai-credential`
/// entry that is a violation, or waived only by a rule that names
/// `ai-credential` with paths and an `until` date not yet passed; no entry
/// about a credential is ever `suppressed`. Approval lists hold exact names.
#[cfg(feature = "ai")]
mod ai {
    use super::{at, ASSESSED};
    use crate::rules::{self, Action, RuleSet, State, AI_CREDENTIAL_RULE_ID};
    use aegisq_core::{AiAsset, AiEndpoint, AiKind, AiRoute, Confidence};
    use std::sync::LazyLock;
    use time::Date;

    static ASSETS: LazyLock<Vec<AiAsset>> = LazyLock::new(|| {
        let a = |kind, name: &str, path: &str, line| AiAsset::new(kind, name, at(path, line), "fuzz.ai", Confidence::High);
        let mut endpoint = a(AiKind::AiEndpoint, "api.openai.com", "src/app.py", 2);
        endpoint.provider = Some("openai".into());
        endpoint.endpoint = Some(AiEndpoint { scheme: "https".into(), host: "api.openai.com".into(), port: None });
        let mut sdk = a(AiKind::AiSdk, "openai", "src/app.py", 1);
        sdk.route = Some(AiRoute::DefaultProvider);
        let mut mcp = a(AiKind::McpServer, "gh", ".mcp.json", 3);
        mcp.package = Some("@modelcontextprotocol/server-github".into());
        let mut hidden = a(AiKind::AiCredential, "openai-project-key", "src/keys.py", 4);
        hidden.suppressed = Some("waive me".into());
        let mut v = vec![endpoint, sdk, mcp, hidden, a(AiKind::AiCredential, "anthropic-key", "tests/fixtures/k.py", 1)];
        aegisq_core::ai::assign_fingerprints(&mut v);
        v
    });

    pub(super) fn check(rules: &RuleSet, as_of: Date) {
        let eval = rules::evaluate_with_ai(rules, &ASSESSED, Some(&ASSETS), as_of).expect("a few findings stay within the limits");
        for a in ASSETS.iter().filter(|a| a.kind == AiKind::AiCredential) {
            let mine: Vec<_> = eval.entries.iter().filter(|e| e.finding.fingerprint == a.fingerprint).collect();
            let builtin: Vec<_> = mine.iter().filter(|e| &*e.rule_id == AI_CREDENTIAL_RULE_ID).collect();
            assert_eq!(builtin.len(), 1, "a credential has no {AI_CREDENTIAL_RULE_ID} entry on {as_of}");
            assert!(mine.iter().all(|e| e.state != State::Suppressed), "a credential was suppressed on {as_of}");
            for e in mine.iter().filter(|e| e.state == State::Waived) {
                let by = e.waived_by.as_deref().expect("a waived entry names its waiver");
                let w = rules.rules().iter().find(|r| r.id == by).expect("the waiver is a rule of the file");
                assert_eq!(w.action, Action::Waive);
                assert!(!w.paths.is_empty() && w.until.is_some_and(|u| as_of <= u), "{by} waived a credential without paths or date");
            }
        }
        let report = rules::ReportInfo {
            subject: "fuzz".into(),
            generated: "2026-01-01T00:00:00Z".into(),
            version: "0".into(),
            ..Default::default()
        };
        let json = rules::PolicyCheck::new(rules, None, report, eval, None).to_json();
        assert!(!json.contains("waive me"), "a credential's suppression reason reached the output");
    }
}

/// `Policy::from_toml`: an `aegisq.toml`. A policy that loads assesses the
/// fixed inventory with every exposure a probability in [0, 1] over a finite
/// horizon.
pub fn fuzz_config(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let Ok(policy) = Policy::from_toml(text) else { return };
    for f in assess_all(findings(), &policy) {
        if let Some(e) = &f.assessment.exposure {
            assert!((0.0..=1.0).contains(&e.probability), "exposure probability {}", e.probability);
            assert!(e.horizon_years.is_finite() && e.horizon_years >= 0.0, "horizon {}", e.horizon_years);
        }
        assert!(f.assessment.score <= 100, "score {}", f.assessment.score);
        let _ = policy.inputs_for(&f.finding.location.path);
    }
}

/// `data::format::parse`: a unified data-policy document or waiver file
/// (`schema_version = 2`). A document that parses is linted on several dates,
/// alone and against itself as parent: its SHA-256 is that of the input; a
/// project never carries waivers; every destination declaration past its
/// `review_by` reads as `unknown` retention and training use; lint findings
/// are bounded and free of control characters; and the lint JSON renders.
/// A project is then resolved against the design example's org, and an org
/// with a project that changes nothing (`data::resolve`, without the pin).
/// An org or effective policy decides the example fixtures (`data::engine`):
/// deterministically, `fail-closed` enforces `would_be`, and credentials
/// are always denied. The same bytes are also read as a fixture file of
/// `aegisq policy test` (`data::fixture`) and replayed against the example
/// effective policy (`data::replay`). A document that is refused gets one
/// bounded line without control characters that matches no credential shape.
pub fn fuzz_data_policy(data: &[u8]) {
    use crate::data::format::{self, Document, Level, Retention, TrainingUse};
    use crate::data::lint;
    check_fixture(data);
    let doc = match format::parse(data) {
        Ok(doc) => doc,
        Err(e) => {
            // A refusal is one bounded line that quotes no TOML source line
            // and no credential-shaped text (W1-18b).
            let msg = e.to_string();
            assert!(msg.chars().count() <= 2048, "a data-policy error is unbounded");
            assert!(!msg.chars().any(char::is_control), "a data-policy error has control characters or several lines");
            assert!(!quotes_credential(&msg), "a data-policy error quotes a credential shape");
            return;
        }
    };
    assert_eq!(doc.sha256(), rules::sha256_hex(data));
    if let Document::Policy(p) = &doc {
        if p.level() == Level::Project {
            assert!(p.file.waiver.is_empty() && p.file.waivers.is_none(), "a project policy carries waivers");
            assert!(p.file.kill_switch.as_ref().is_none_or(|k| k.operators.is_none()), "a project names kill-switch operators");
        }
        for d in &p.file.destination {
            assert!(format::valid_destination_id(&d.id));
            assert!(d.endpoints.iter().all(|e| format::valid_endpoint(e)), "an endpoint is not exact");
            assert!(d.tls.server_names.iter().all(|n| format::valid_host(n)), "a server name is not exact");
        }
        for h in p.file.discovery.iter().flat_map(|d| d.ai.iter()).flat_map(|a| a.approved_hosts.iter().flatten()) {
            assert!(format::valid_host(h), "an approved host is not exact");
        }
    }
    for as_of in DATES {
        for parent in [None, Some(&doc)] {
            let Ok(report) = lint::lint(&doc, parent, as_of) else { continue };
            for f in &report.findings {
                assert!(f.message.chars().count() <= 1024 && f.location.chars().count() <= 256, "a lint finding is too long");
                assert!(!f.message.chars().chain(f.location.chars()).any(char::is_control), "a lint finding has control characters");
            }
            if let Document::Policy(p) = &doc {
                for d in &p.file.destination {
                    if as_of > d.review_by.0 {
                        assert_eq!(d.effective_retention(as_of), Retention::Unknown);
                        assert_eq!(d.effective_training_use(as_of), TrainingUse::Unknown);
                        let s = report.destinations.iter().find(|s| s.id == d.id).expect("every destination is listed");
                        assert!(s.lapsed && s.retention == "unknown" && s.training_use == "unknown");
                    }
                }
            }
            let _ = report.to_json();
        }
    }
    if let Document::Policy(p) = &doc {
        match p.level() {
            Level::Project => check_resolved(ORG_POLICY, data),
            Level::Org => check_resolved(data, MINIMAL_PROJECT),
            Level::Effective => {
                let refused = crate::data::resolve::resolve_unpinned(data, MINIMAL_PROJECT);
                assert!(refused.is_err(), "an effective policy was resolved as a parent");
            }
        }
        if p.level() != Level::Project {
            check_decisions(p);
        }
    }
}

/// What a data-policy error names by its id, in front of a colon.
const NAMED_BY_ID: [&str; 7] = ["source", "detector", "destination", "flow", "limit", "waiver", "rule"];

/// Whether a data-policy error holds credential-shaped text. The error
/// `flow 'db-passwd': match.destination[0]: ...` has the form of an
/// assignment, but is made of an id, which may be any word, and of the
/// words of AegisQ behind it. The colon between the two is left out before
/// the shapes are looked for, if what follows is written as a key or a word
/// of an error is: in small letters, without digits but for an index.
fn quotes_credential(msg: &str) -> bool {
    use crate::data::{fixture::credential_shapes, format::valid_id};
    let own_word = |text: &str| {
        let word = text.split(' ').next().unwrap_or_default().trim_end_matches([':', ',', ';']);
        let key = word.strip_suffix(']').and_then(|w| w.rsplit_once('[')).filter(|(_, n)| n.bytes().all(|b| b.is_ascii_digit()));
        let key = key.map_or(word, |(key, _)| key);
        !key.is_empty() && key.bytes().all(|b| b.is_ascii_lowercase() || matches!(b, b'.' | b'_' | b'-'))
    };
    let mut plain = String::with_capacity(msg.len());
    let mut rest = msg;
    while let Some((head, tail)) = rest.split_once("': ") {
        let named = head.rsplit_once(" '").map_or(("", ""), |(before, id)| (before.rsplit(' ').next().unwrap_or_default(), id));
        plain.push_str(head);
        plain.push_str(if NAMED_BY_ID.contains(&named.0) && valid_id(named.1) && own_word(tail) { "' " } else { "': " });
        rest = tail;
    }
    plain.push_str(rest);
    !credential_shapes(&plain).is_empty()
}

/// The example fixtures of `aegisq policy test`, with the org and project
/// they test.
const FIXTURES: &[u8] = include_bytes!("../../../examples/data-policy/support.fixtures.toml");
const EXAMPLE_ORG: &[u8] = include_bytes!("../../../examples/data-policy/org.policy.toml");
const EXAMPLE_PROJECT: &[u8] = include_bytes!("../../../examples/data-policy/support.policy.toml");

static EXAMPLE_CASES: LazyLock<Vec<crate::data::fixture::Case>> =
    LazyLock::new(|| crate::data::fixture::parse(FIXTURES).expect("the example fixtures parse").cases);

static EFFECTIVE: LazyLock<Box<crate::data::format::DataPolicy>> =
    LazyLock::new(|| crate::data::resolve::resolve(EXAMPLE_ORG, EXAMPLE_PROJECT).expect("the example project resolves").policy);

/// `data::engine`: invariants that hold for every policy.
fn check_decisions(p: &crate::data::format::DataPolicy) {
    use crate::data::engine;
    use crate::data::format::{Mode, Outcome};
    for c in EXAMPLE_CASES.iter() {
        for as_of in [DATES[1], DATES[3]] {
            let mut f = c.facts(as_of);
            let d = engine::evaluate(p, &f);
            assert_eq!(engine::evaluate(p, &f), d, "evaluation is not deterministic");
            assert!(d.rules.len() <= 4096 && d.waivers.len() <= 4096);
            if d.mode == Mode::FailClosed {
                assert_eq!(d.outcome, d.would_be, "fail-closed did not enforce would_be");
            }
            if d.outcome == Outcome::Reroute {
                assert!(d.reroute_to.is_some(), "a reroute without a target");
            }
            let _ = serde_json::to_string(&d);
            f.parts.push(engine::Part {
                detections: vec![engine::Detection { detector: "private-key-pem".into(), count: 1 }],
                ..Default::default()
            });
            let d = engine::evaluate(p, &f);
            assert_eq!((d.outcome, d.rule()), (Outcome::Deny, engine::CREDENTIAL_EGRESS), "a credential was not denied");
        }
    }
}

/// `data::fixture` and `data::replay`: a fixture file that parses has
/// valid ids and replays; a refused one never quotes credential-shaped
/// text.
fn check_fixture(data: &[u8]) {
    use crate::data::fixture::{self, FixtureError};
    use crate::data::replay;
    match fixture::parse(data) {
        Ok(file) => {
            assert!(!file.cases.is_empty() && file.cases.len() <= fixture::MAX_CASES);
            assert!(file.cases.iter().all(|c| crate::data::format::valid_id(&c.id)));
            let p = &**EFFECTIVE;
            let info = replay::PolicyInfo { file: None, sha256: p.sha256.clone(), level: "effective", name: None, parent: None };
            let fixtures = [("fuzz".to_string(), file)];
            let run = |baseline: Option<&[u8]>| {
                replay::run(replay::Run {
                    policy: p,
                    policy_info: info.clone(),
                    fixtures: &fixtures,
                    as_of: DATES[1],
                    baseline: baseline.map(|b| (b, None)),
                    require_coverage: true,
                    fail_on_change: Some(replay::FailOnChange::Any),
                })
            };
            if let Ok(report) = run(None) {
                let json = report.to_json();
                let again = run(Some(json.as_bytes())).expect("a report is a valid baseline");
                assert!(!again.change_gate_failed(), "a run changed against its own report");
            }
        }
        Err(e) => {
            let msg = e.to_string();
            assert!(msg.chars().count() <= 4096 && !msg.contains('\n'), "a fixture error is unbounded or multi-line");
            if let FixtureError::Credential(_) = e {
                assert!(fixture::credential_shapes(&msg).is_empty(), "a refusal quotes a credential shape");
            }
        }
    }
}

/// The org policy of the design example: the parent a fuzzed project is
/// resolved against.
const ORG_POLICY: &[u8] = include_bytes!("../tests/data_policy/org.policy.toml");

/// A project that changes nothing: the child a fuzzed org is resolved with.
const MINIMAL_PROJECT: &[u8] = b"schema_version = 2\nkind = \"aegisq-policy\"\nlevel = \"project\"\nproject = \"fuzz\"\n\
extends = { sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\" }\n";

/// Requests that a fuzzed org and its effective policy both decide: every
/// destination either declares and one that none does, with a part of each
/// source binding, a labelled one and an unbound one, alone and together,
/// with and without a detection.
fn floor_requests(org: &crate::data::format::DataPolicy) -> Vec<crate::data::engine::Facts> {
    use crate::data::engine::{Detection, Facts, Part, SourceFacts};
    use crate::data::format::Operation;
    let first = |l: &Option<Vec<String>>| l.as_ref().and_then(|l| l.first()).map(|g| g.replace(['*', '?'], "x"));
    let mut parts = vec![Part::default()];
    for b in org.file.source.iter().take(4) {
        let m = &b.matcher;
        let source = SourceFacts {
            mcp_server: first(&m.mcp_server),
            tool: first(&m.tool),
            path: first(&m.path),
            db: first(&m.db),
            schema: first(&m.schema),
            table: first(&m.table),
            column: first(&m.column),
            bucket: first(&m.bucket),
            collection: first(&m.collection),
        };
        parts.push(Part { source: Some(source), ..Part::default() });
    }
    let label = org.file.labels.iter().flat_map(|l| l.map.iter()).flat_map(|m| m.keys()).next();
    parts.extend(label.map(|l| Part { label: Some(l.clone()), ..Part::default() }));
    let mut requests: Vec<Vec<Part>> = parts.iter().map(|p| vec![p.clone()]).collect();
    requests.push(parts);
    for i in 0..requests.len() {
        let mut detected = requests[i].clone();
        detected[0].detections.push(Detection { detector: "email".into(), count: 1 });
        requests.push(detected);
    }
    let dests = org.file.destination.iter().take(4).map(|d| d.id.as_str()).chain(["not-declared"]);
    dests
        .flat_map(|d| {
            requests.iter().map(|parts| Facts {
                as_of: DATES[1],
                principal: None,
                scope: Default::default(),
                operation: Operation::LlmChat,
                destination: d.to_string(),
                parts: parts.clone(),
                session_taint: None,
                kill_switch: Vec::new(),
                drift: Vec::new(),
                counters: Default::default(),
                limit_counters: None,
                transform_fails: false,
                unreachable: Vec::new(),
            })
        })
        .collect()
}

/// S-11.6: whatever the project said, the effective decision is at least as
/// restrictive as the org's own.
fn check_floor(org: &crate::data::format::DataPolicy, effective: &crate::data::format::DataPolicy) {
    use crate::data::engine::evaluate;
    for mut f in floor_requests(org) {
        // The project the effective policy is for: the org policy alone
        // takes a request without one to be in every project (U10b-8).
        f.scope.project = effective.file.project.clone();
        let (o, e) = (evaluate(org, &f), evaluate(effective, &f));
        assert!(e.outcome.restrictiveness() >= o.outcome.restrictiveness(), "a project loosened the org's decision");
        assert!(e.would_be.restrictiveness() >= o.would_be.restrictiveness(), "a project loosened the org's would-be decision");
        if e.outcome == o.outcome {
            assert!(e.reroute_to == o.reroute_to, "a project moved a reroute");
            assert!(o.transforms.iter().all(|t| e.transforms.contains(t)), "a project dropped a transform");
        }
    }
}

/// `data::resolve`: an effective policy is written deterministically, names
/// the digest of its own bytes, parses back as an effective policy, and
/// decides no request looser than its org.
fn check_resolved(parent: &[u8], child: &[u8]) {
    use crate::data::format::{self, Document, Level};
    use crate::data::resolve;
    let Ok(r) = resolve::resolve_unpinned(parent, child) else { return };
    assert_eq!(r.sha256, rules::sha256_hex(r.text.as_bytes()));
    assert!(r.text.starts_with(resolve::EFFECTIVE_HEADER));
    assert_eq!(r.policy.level(), Level::Effective);
    match format::parse(r.text.as_bytes()) {
        Ok(Document::Policy(p)) => {
            assert_eq!(p.level(), Level::Effective);
            check_floor(p.org.as_deref().expect("an effective policy carries its org policy"), &p);
        }
        _ => panic!("the effective policy does not parse back"),
    }
    let again = resolve::resolve_unpinned(parent, child).expect("resolving is deterministic");
    assert_eq!(again.text, r.text, "resolving twice wrote different bytes");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_points_accept_empty_and_arbitrary_input() {
        for data in [
            &b""[..],
            b"\xff",
            b"schema_version = 1\n",
            b"[mosca]\nmigration_years = 3\n",
            b"schema_version = 2\nkind = \"aegisq-policy\"\n",
        ] {
            fuzz_rules(data);
            fuzz_config(data);
            fuzz_data_policy(data);
        }
    }

    /// Found by fuzzing (`regression-id-before-a-colon`): a flow with the id
    /// `se-outpasswd` and a mistake in it. The error has the form of an
    /// assignment, and quotes nothing but the id.
    #[test]
    fn an_id_in_front_of_a_colon_is_no_credential_and_a_quoted_one_is() {
        use crate::data::fixture::credential_shapes;
        let data = include_bytes!("../../../fuzz/corpus/data_policy/regression-id-before-a-colon");
        let found = crate::data::format::parse(data).expect_err("a destination that is no id").to_string();
        assert!(found.contains("flow 'se-outpasswd': match.destination[0]: ") && !credential_shapes(&found).is_empty(), "{found}");
        fuzz_data_policy(data);
        for named in NAMED_BY_ID {
            for text in ["match.destination[12]: not an id", "outcome reroute needs reroute_to", "credential_ref is a name"] {
                let msg = format!("invalid data-policy file: {named} 'db-passwd': {text}");
                assert!(!quotes_credential(&msg), "{msg}");
            }
        }
        // Made up here in parts, so that no scanner takes them for real ones.
        let (value, upper, key) = (format!("hunter{}", 22222), "Correct-Horse", format!("AKIA{}", "Q".repeat(16)));
        for msg in [
            format!("flow 'db-passwd': {value}"),
            format!("flow 'db-passwd': {upper}"),
            format!("flow 'db-passwd': outcome: passwd = {value}"),
            format!("flow 'db-passwd': outcome {key}"),
            format!("flow '{key}': outcome"),
            format!("key 'db-passwd': {}", "correcthorse"),
            format!("flow 'db passwd': {}", "correcthorse"),
            format!("line 3: passwd = '{value}': outcome"),
        ] {
            assert!(quotes_credential(&msg), "{msg}");
        }
    }

    #[test]
    fn the_resolve_checks_are_not_vacuous() {
        // Both fixed sides resolve, so a fuzzed org or project reaches the
        // effective-policy checks; the fixtures themselves pass them.
        let support = include_bytes!("../tests/data_policy/support.policy.toml");
        assert!(crate::data::resolve::resolve_unpinned(ORG_POLICY, MINIMAL_PROJECT).is_ok());
        assert!(crate::data::resolve::resolve_unpinned(ORG_POLICY, support).is_ok());
        fuzz_data_policy(ORG_POLICY);
        fuzz_data_policy(support);
        fuzz_data_policy(include_bytes!("../tests/data_policy/support.effective.toml"));
    }

    #[test]
    fn the_inventory_has_a_private_key_and_a_waivable_finding() {
        assert_eq!(ASSESSED.iter().filter(|f| is_private_key(f)).count(), 1);
        assert!(ASSESSED.iter().any(|f| !is_private_key(f) && f.is_active()));
    }

    #[test]
    fn a_rule_file_that_denies_and_waives_everything_still_leaves_the_private_key_a_violation() {
        let data = br#"schema_version = 1
[[rule]]
id = "deny-rsa"
description = "RSA"
match = { family = ["rsa"] }
severity = "high"

[[rule]]
id = "waive-all"
description = "every path"
action = "waive"
paths = ["**"]
"#;
        let rules = RuleSet::from_bytes(data).expect("a valid rule file");
        let eval = rules::evaluate(&rules, &ASSESSED, DATES[3]).expect("a few findings stay within the limits");
        assert!(eval.entries.iter().any(|e| e.state == State::Waived), "the waiver applies to the other RSA finding");
        fuzz_rules(data);
    }

    #[cfg(feature = "ai")]
    #[test]
    fn the_ai_seed_loads_and_exercises_a_credential_waiver() {
        let data = include_bytes!("../../../fuzz/corpus/policy_rules/seed-ai-gate.toml");
        let rules = RuleSet::from_bytes(data).expect("the AI seed is a valid rule file");
        assert!(rules.uses_ai());
        fuzz_rules(data);
    }
}
