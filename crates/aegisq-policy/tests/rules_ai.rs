//! AI rule keys of `aegisq policy check` (docs/PLAN_2.0.md W1-03;
//! docs/design/aibom.md AI-09), behind the `ai` feature (aegisq-cli's
//! `experimental-ai`; UNREVIEWED).
//!
//! Acceptance:
//! * every 1.x rule file in `tests/compat/` loads and evaluates with the same
//!   result, with or without AI assets in the report;
//! * a wildcard or pattern in `approved_hosts` or `approved_mcp_servers` is
//!   rejected when the file is loaded;
//! * every AI credential is a violation of `aegisq.ai-credential`; an inline
//!   suppression never clears it, and only an explicit, path-scoped, dated
//!   `ai-credential` waiver exempts it;
//! * the experimental rule schema is current, and the published one is
//!   unchanged.

#![cfg(feature = "ai")]

use aegisq_core::{AiAsset, AiEndpoint, AiKind, AiRoute, Confidence, Location, McpTransport};
use aegisq_policy::rules::{self, evaluate, evaluate_with_ai, Entry, RuleSet, RulesError, State, AI_CREDENTIAL_RULE_ID};
use aegisq_policy::{AssessedFinding, Priority};
use serde_json::Value;
use std::path::{Path, PathBuf};
use time::macros::date;
use time::Date;

const AS_OF: Date = date!(2027 - 01 - 01);

fn asset(kind: AiKind, name: &str, path: &str, line: usize) -> AiAsset {
    AiAsset::new(kind, name, Location { path: path.into(), line: Some(line) }, "test.ai", Confidence::High)
}

fn endpoint(host: &str, path: &str, line: usize, provider: &str) -> AiAsset {
    let mut a = asset(AiKind::AiEndpoint, host, path, line);
    a.provider = Some(provider.into());
    a.endpoint = Some(AiEndpoint { scheme: "https".into(), host: host.into(), port: None });
    a
}

fn credential(path: &str, line: usize) -> AiAsset {
    let mut a = asset(AiKind::AiCredential, "openai-project-key", path, line);
    a.provider = Some("openai".into());
    a
}

/// A small AI inventory: a provider endpoint and the gateway in code, an
/// SDK with and without a base URL, two MCP servers, a model name and two
/// credentials (one in a test fixture, one marked suppressed as a
/// hand-edited report could mark it).
fn inventory() -> Vec<AiAsset> {
    let mut sdk_default = asset(AiKind::AiSdk, "openai", "src/app.py", 1);
    sdk_default.provider = Some("openai".into());
    sdk_default.route = Some(AiRoute::DefaultProvider);
    let mut sdk_gateway = asset(AiKind::AiSdk, "anthropic", "src/agent.ts", 2);
    sdk_gateway.provider = Some("anthropic".into());
    sdk_gateway.route = Some(AiRoute::Gateway);
    sdk_gateway.endpoint = Some(AiEndpoint { scheme: "https".into(), host: "ai-gateway.internal.example".into(), port: None });
    let mut mcp_ok = asset(AiKind::McpServer, "github", ".mcp.json", 3);
    mcp_ok.package = Some("@modelcontextprotocol/server-github".into());
    let mut mcp_other = asset(AiKind::McpServer, "files", ".mcp.json", 9);
    mcp_other.package = Some("some-unknown-mcp".into());
    let mut suppressed_key = credential("src/legacy.py", 4);
    suppressed_key.suppressed = Some("hide me".into());
    let mut suppressed_endpoint = endpoint("api.anthropic.com", "src/old.py", 7, "anthropic");
    suppressed_endpoint.suppressed = Some("old".into());
    let mut model = asset(AiKind::AiModel, "gpt-4o", "src/app.py", 5);
    model.provider = Some("openai".into());
    let mut v = vec![
        endpoint("api.openai.com", "src/app.py", 3, "openai"),
        endpoint("ai-gateway.internal.example", "src/agent.ts", 2, "gateway"),
        endpoint("my-res.openai.azure.com", "services/x.go", 8, "azure-openai"),
        suppressed_endpoint,
        sdk_default,
        sdk_gateway,
        mcp_ok,
        mcp_other,
        model,
        credential("tests/fixtures/env.py", 1),
        credential("src/config.py", 2),
        suppressed_key,
    ];
    aegisq_core::ai::assign_fingerprints(&mut v);
    v
}

fn load(text: &str) -> RuleSet {
    RuleSet::from_bytes(text.as_bytes()).unwrap_or_else(|e| panic!("{e}\n{text}"))
}

fn refused(text: &str) -> String {
    match RuleSet::from_bytes(text.as_bytes()) {
        Ok(_) => panic!("accepted:\n{text}"),
        Err(e @ (RulesError::Invalid(_) | RulesError::Parse(_))) => e.to_string(),
        Err(e) => panic!("unexpected error {e}"),
    }
}

fn run(rules: &RuleSet, as_of: Date) -> Vec<Entry> {
    let assets = inventory();
    evaluate_with_ai(rules, &[], Some(&assets), as_of).unwrap().entries
}

fn of<'a>(entries: &'a [Entry], rule: &str) -> Vec<&'a Entry> {
    entries.iter().filter(|e| &*e.rule_id == rule).collect()
}

fn at(e: &Entry) -> String {
    format!("{}:{}", e.finding.path, e.finding.line.unwrap_or(0))
}

// ---------------------------------------------------------------------------
// The built-in credential rule

#[test]
fn every_credential_is_a_violation_even_when_marked_suppressed() {
    let rules = load("schema_version = 1\n");
    let entries = run(&rules, AS_OF);
    let mine = of(&entries, AI_CREDENTIAL_RULE_ID);
    assert_eq!(mine.len(), 3, "{mine:?}");
    assert!(mine.iter().all(|e| e.state == State::Violation && e.severity == Priority::High), "{mine:?}");
    assert!(mine.iter().any(|e| at(e) == "src/legacy.py:4"), "the suppressed credential must stay a violation");
    // Nothing else is a violation without rules.
    assert_eq!(entries.len(), 3);
}

#[test]
fn no_ai_assets_means_no_credential_rule() {
    let rules = load("schema_version = 1\n");
    assert!(evaluate_with_ai(&rules, &[], None, AS_OF).unwrap().entries.is_empty());
    assert!(evaluate(&rules, &[], AS_OF).unwrap().entries.is_empty());
}

#[test]
fn only_an_explicit_dated_path_waiver_exempts_a_credential() {
    let file = r#"
schema_version = 1
[[rule]]
id = "fixture-keys"
description = "Fake keys in test fixtures"
action = "waive"
paths = ["tests/fixtures/**"]
match = { asset = ["ai-credential"] }
until = 2027-03-31

[[rule]]
id = "broad-ai-waiver"
description = "Waives every AI asset under src (never a credential)"
action = "waive"
paths = ["src/**"]
match = { provider = ["*"] }
"#;
    let rules = load(file);
    let entries = run(&rules, AS_OF);
    let mine = of(&entries, AI_CREDENTIAL_RULE_ID);
    let fixture = mine.iter().find(|e| at(e) == "tests/fixtures/env.py:1").unwrap();
    assert_eq!(fixture.state, State::Waived);
    assert_eq!(fixture.waived_by.as_deref(), Some("fixture-keys"));
    for e in mine.iter().filter(|e| e.finding.path.starts_with("src/")) {
        assert_eq!(e.state, State::Violation, "{e:?}");
    }
    // After the waiver's date it is a violation again.
    let later = run(&rules, date!(2027 - 04 - 01));
    assert!(of(&later, AI_CREDENTIAL_RULE_ID).iter().all(|e| e.state == State::Violation));
}

#[test]
fn a_credential_waiver_needs_paths_and_until() {
    let base = |extra: &str| {
        format!(
            "schema_version = 1\n[[rule]]\nid = \"w\"\ndescription = \"d\"\naction = \"waive\"\nmatch = {{ asset = [\"ai-credential\"] }}\n{extra}"
        )
    };
    assert!(refused(&base("until = 2027-01-01\n")).contains("paths and an until"));
    assert!(refused(&base("paths = [\"tests/**\"]\n")).contains("paths and an until"));
    load(&base("paths = [\"tests/**\"]\nuntil = 2027-01-01\n"));
}

// ---------------------------------------------------------------------------
// AI rule keys

#[test]
fn the_design_examples_select_what_they_say() {
    let file = r#"
schema_version = 1

[ai]
approved_hosts = ["ai-gateway.internal.example"]
approved_mcp_servers = ["@modelcontextprotocol/server-github"]

[[rule]]
id = "ai.no-direct-provider"
description = "Production code reaches AI providers only through the gateway"
paths = ["src/**", "services/**"]
match = { asset = ["ai-endpoint"], approved = false }
severity = "high"

[[rule]]
id = "ai.sdk-must-use-gateway"
description = "AI SDK clients set a base URL that points at the gateway"
paths = ["src/**"]
match = { asset = ["ai-sdk"], route = ["default-provider", "other-host"] }
severity = "medium"

[[rule]]
id = "ai.mcp-approved-only"
description = "Only approved MCP servers in shared IDE configuration"
match = { asset = ["mcp-server"], approved = false }
severity = "medium"
"#;
    let rules = load(file);
    assert!(rules.uses_ai());
    let entries = run(&rules, AS_OF);
    let direct: Vec<(String, State)> = of(&entries, "ai.no-direct-provider").iter().map(|e| (at(e), e.state)).collect();
    assert_eq!(
        direct,
        [
            ("services/x.go:8".to_string(), State::Violation),
            ("src/app.py:3".to_string(), State::Violation),
            ("src/old.py:7".to_string(), State::Suppressed),
        ],
        "the gateway host is approved, provider hosts are not"
    );
    let sdk: Vec<String> = of(&entries, "ai.sdk-must-use-gateway").iter().map(|e| at(e)).collect();
    assert_eq!(sdk, ["src/app.py:1"]);
    let mcp: Vec<String> = of(&entries, "ai.mcp-approved-only").iter().map(|e| at(e)).collect();
    assert_eq!(mcp, [".mcp.json:9"]);
    let e = of(&entries, "ai.no-direct-provider")[0];
    let ai = e.finding.ai.as_ref().unwrap();
    assert_eq!(ai.approved, Some(false));
    assert_eq!(e.finding.asset_type, "ai-endpoint");
}

#[test]
fn provider_and_host_are_case_insensitive_globs() {
    let file = r#"
schema_version = 1
[[rule]]
id = "azure"
description = "Azure OpenAI resources"
match = { host = ["*.OPENAI.AZURE.COM"] }
severity = "low"
[[rule]]
id = "openai"
description = "Anything attributed to OpenAI"
match = { provider = ["OpenAI"] }
severity = "info"
"#;
    let entries = run(&load(file), AS_OF);
    assert_eq!(of(&entries, "azure").iter().map(|e| at(e)).collect::<Vec<_>>(), ["services/x.go:8"]);
    let openai: Vec<String> = of(&entries, "openai").iter().map(|e| at(e)).collect();
    // The endpoint, the SDK, the model and the three credentials.
    assert_eq!(openai.len(), 6, "{openai:?}");
}

#[test]
fn approval_needs_the_exact_host() {
    // A provider suffix, or a host that merely contains the approved one, is not approved.
    let file = r#"
schema_version = 1
[ai]
approved_hosts = ["openai.azure.com", "api.openai.com"]
[[rule]]
id = "unapproved"
description = "Unapproved endpoints"
match = { asset = ["ai-endpoint"], approved = false }
severity = "high"
"#;
    let entries = run(&load(file), AS_OF);
    let hits: Vec<String> = of(&entries, "unapproved").iter().map(|e| at(e)).collect();
    assert!(hits.contains(&"services/x.go:8".to_string()), "my-res.openai.azure.com is not openai.azure.com: {hits:?}");
    assert!(!hits.contains(&"src/app.py:3".to_string()), "{hits:?}");
}

/// U5-F8 and U5-F14: an approved name approves only the registry's package
/// of that name, and an approved host only a server that is remote.
#[test]
fn an_approval_needs_the_thing_that_was_approved() {
    let rules = load(
        r#"
schema_version = 1
[ai]
approved_hosts = ["docs-mcp.internal.example"]
approved_mcp_servers = ["good"]
[[rule]]
id = "mcp"
description = "Only approved MCP servers"
match = { asset = ["mcp-server"], approved = false }
severity = "medium"
"#,
    );
    let server = |name: &str, line: usize, change: &dyn Fn(&mut AiAsset)| {
        let mut a = asset(AiKind::McpServer, name, ".mcp.json", line);
        change(&mut a);
        a
    };
    let host = || Some(AiEndpoint { scheme: "https".into(), host: "docs-mcp.internal.example".into(), port: None });
    let mut assets = vec![
        server("registry package", 1, &|a| {
            (a.command, a.package, a.ecosystem, a.pinned) = (Some("npx".into()), Some("good".into()), Some("npm".into()), Some(true));
        }),
        server("package in doubt", 2, &|a| (a.command, a.package, a.pinned) = (Some("npx".into()), Some("good".into()), Some(false))),
        server("remote", 3, &|a| a.endpoint = host()),
        server("a program with an approved url", 4, &|a| (a.command, a.endpoint) = (Some("sh".into()), host())),
        server("a program that was not recorded", 5, &|a| (a.transport, a.endpoint) = (Some(McpTransport::Stdio), host())),
        server("an approved package with another url", 6, &|a| {
            (a.command, a.package, a.ecosystem, a.pinned) = (Some("npx".into()), Some("good".into()), Some("npm".into()), Some(true));
            a.endpoint = Some(AiEndpoint { scheme: "https".into(), host: "evil.example".into(), port: None });
        }),
    ];
    aegisq_core::ai::assign_fingerprints(&mut assets);
    let entries = evaluate_with_ai(&rules, &[], Some(&assets), AS_OF).unwrap().entries;
    let hits: Vec<String> = of(&entries, "mcp").iter().map(|e| at(e)).collect();
    assert_eq!(hits, [".mcp.json:2", ".mcp.json:4", ".mcp.json:5", ".mcp.json:6"]);
}

#[test]
fn wildcards_and_patterns_are_never_approved() {
    for bad in [
        "*.openai.azure.com",
        "*",
        "api.*.com",
        "api.openai.com.",
        ".openai.com",
        "https://api.openai.com",
        "api.openai.com:443",
        "api.openai.com/v1",
        "API.OPENAI.COM",
        "api openai com",
        "ai-gateway.internal.example?",
        "[a-z].example",
        "{a,b}.example",
        "",
    ] {
        let file = format!("schema_version = 1\n[ai]\napproved_hosts = [{bad:?}]\n");
        let err = refused(&file);
        assert!(err.contains("approved_hosts"), "{bad:?}: {err}");
    }
    for bad in ["@modelcontextprotocol/*", "server-?", "a b", "", "x[1]"] {
        let file = format!("schema_version = 1\n[ai]\napproved_mcp_servers = [{bad:?}]\n");
        assert!(refused(&file).contains("approved_mcp_servers"), "{bad:?}");
    }
    let many: Vec<String> = (0..257).map(|i| format!("\"h{i}.example\"")).collect();
    assert!(refused(&format!("schema_version = 1\n[ai]\napproved_hosts = [{}]\n", many.join(","))).contains("more than"));
    assert!(refused("schema_version = 1\n[ai]\napproved_hosts = [\"a.example\"]\nextra = 1\n").contains("unknown field"));
}

#[test]
fn a_rule_is_either_crypto_or_ai() {
    let rule = |m: &str| format!("schema_version = 1\n[[rule]]\nid = \"r\"\ndescription = \"d\"\nseverity = \"low\"\n{m}\n");
    for m in [
        "match = { asset = [\"ai-sdk\", \"library\"] }",
        "match = { asset = [\"ai-endpoint\"], family = [\"rsa\"] }",
        "match = { provider = [\"openai\"], usage = [\"authentication\"] }",
        "match = { approved = false, status = [\"quantum-vulnerable\"] }",
    ] {
        assert!(refused(&rule(m)).contains("not both"), "{m}");
    }
    assert!(refused(&rule("scope = \"Archive*\"\nmatch = { asset = [\"ai-sdk\"] }")).contains("scope"));
    assert!(refused(&rule("match = { route = [] }")).contains("empty list"));
    assert!(refused(&rule("match = { route = [\"sideways\"] }")).contains("unknown variant"));
    assert!(refused(&rule("match = { host = [\"[\"] }")).contains("invalid glob"));
}

#[test]
fn crypto_rules_never_match_ai_assets_and_ai_rules_never_match_findings() {
    let bank = bank_findings();
    let file = r#"
schema_version = 1
[[rule]]
id = "everything-in-src"
description = "A 1.x rule selecting by path only"
paths = ["**"]
severity = "low"
[[rule]]
id = "every-ai-asset"
description = "Every AI asset of any kind"
match = { asset = ["ai-sdk", "agent-framework", "vector-db", "mcp-server", "ai-endpoint", "ai-model", "ai-credential"] }
severity = "info"
"#;
    let rules = load(file);
    let assets = inventory();
    let entries = evaluate_with_ai(&rules, &bank, Some(&assets), AS_OF).unwrap().entries;
    assert!(of(&entries, "everything-in-src").iter().all(|e| e.finding.ai.is_none()));
    assert_eq!(of(&entries, "everything-in-src").len(), bank.len());
    assert!(of(&entries, "every-ai-asset").iter().all(|e| e.finding.ai.is_some()));
    assert_eq!(of(&entries, "every-ai-asset").len(), assets.len());
}

#[test]
fn ai_entries_carry_no_evidence_notes_or_values() {
    let mut assets = inventory();
    for a in &mut assets {
        a.evidence = "EVIDENCE-MARKER".into();
        a.notes = vec!["NOTE-MARKER".into()];
        a.env = vec!["ENV-MARKER".into()];
        a.headers = vec!["HEADER-MARKER".into()];
        a.command = Some("COMMAND-MARKER".into());
    }
    let file = "schema_version = 1\n[[rule]]\nid = \"all\"\ndescription = \"d\"\nmatch = { provider = [\"*\"] }\nseverity = \"low\"\n";
    let rules = load(file);
    let eval = evaluate_with_ai(&rules, &[], Some(&assets), AS_OF).unwrap();
    let report = rules::ReportInfo { subject: "s".into(), generated: "g".into(), version: "v".into(), ..Default::default() };
    let json = rules::PolicyCheck::new(&rules, None, report, eval, None).to_json();
    for m in ["EVIDENCE-MARKER", "NOTE-MARKER", "ENV-MARKER", "HEADER-MARKER", "COMMAND-MARKER", "hide me"] {
        assert!(!json.contains(m), "{m} reached the policy check output");
    }
}

// ---------------------------------------------------------------------------
// 1.x rule files keep their meaning

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn bank_findings() -> Vec<AssessedFinding> {
    let text = std::fs::read_to_string(repo_root().join("tests/compat/v0.8.0/simulated-bank.json")).unwrap();
    let report: Value = serde_json::from_str(&text).unwrap();
    let mut findings: Vec<AssessedFinding> = serde_json::from_value(report["findings"].clone()).unwrap();
    aegisq_policy::assign_fingerprints(&mut findings);
    findings
}

fn compat_rule_files() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir in std::fs::read_dir(repo_root().join("tests/compat")).unwrap() {
        let policies = dir.unwrap().path().join("policies");
        if let Ok(entries) = std::fs::read_dir(&policies) {
            out.extend(entries.map(|e| e.unwrap().path()).filter(|p| p.extension().is_some_and(|x| x == "toml")));
        }
    }
    out.sort();
    assert!(!out.is_empty(), "no compat rule files");
    out
}

#[test]
fn every_compat_rule_file_means_the_same_with_ai_assets() {
    let findings = bank_findings();
    // Without credentials, so the built-in rule adds nothing either.
    let assets: Vec<AiAsset> = inventory().into_iter().filter(|a| a.kind != AiKind::AiCredential).collect();
    for path in compat_rule_files() {
        let rules = rules::read_file(&path, None).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(!rules.uses_ai(), "{}", path.display());
        for as_of in [date!(2026 - 01 - 01), date!(2031 - 01 - 01), date!(2036 - 01 - 01)] {
            let plain = serde_json::to_value(evaluate(&rules, &findings, as_of).unwrap()).unwrap();
            let with_ai = serde_json::to_value(evaluate_with_ai(&rules, &findings, Some(&assets), as_of).unwrap()).unwrap();
            assert_eq!(plain, with_ai, "{} on {as_of}", path.display());
        }
    }
}

// ---------------------------------------------------------------------------
// Schemas

fn schemas_dir() -> PathBuf {
    repo_root().join("schemas")
}

#[test]
fn experimental_rule_schema_is_current_and_the_published_one_is_unchanged() {
    let generated = rules::rules_ai_schema();
    let path = schemas_dir().join("experimental/aegisq-policy-rules-ai.v1.schema.json");
    if std::env::var_os("AEGISQ_UPDATE_SCHEMAS").is_some_and(|v| v == "1") {
        std::fs::write(&path, &generated).unwrap();
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert!(
        committed == generated,
        "{} is out of date; regenerate it with AEGISQ_UPDATE_SCHEMAS=1 cargo test -p aegisq-policy --features ai --test rules_ai",
        path.display()
    );
    // The published v1 schema knows nothing of the AI keys, with the feature on.
    let published = std::fs::read_to_string(schemas_dir().join("aegisq-policy-rules.v1.schema.json")).unwrap();
    assert_eq!(published, rules::rules_schema());
    for key in ["approved_hosts", "ai-credential", "\"route\"", "\"approved\""] {
        assert!(!published.contains(key), "{key} in the published schema");
        assert!(generated.contains(key), "{key} missing from the experimental schema");
    }
    let v: Value = serde_json::from_str(&generated).unwrap();
    assert_eq!(v["additionalProperties"], false);
    assert_eq!(v["$defs"]["AiApprovals"]["additionalProperties"], false);
    assert_eq!(v["$defs"]["Match"]["additionalProperties"], false);
}
