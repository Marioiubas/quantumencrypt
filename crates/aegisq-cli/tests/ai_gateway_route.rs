//! Approved gateway hosts reach `aegisq scan --ai` (docs/PLAN_2.0.md
//! W1-08c-ai-gateway-route), behind the non-default `experimental-ai`
//! feature.
//!
//! * `--ai-gateway-host HOST` (repeatable, exact host names) and the
//!   `[discovery.ai] approved_hosts` of a data-policy v2 file named with
//!   `--data-policy` fill the approved gateway hosts: a literal or (with syntax
//!   analysis) constant-resolved base URL to one of them is `gateway` in
//!   each of the six grammar families; a host that only shares a suffix
//!   with one is not.
//! * The flag and the policy file give the same report.
//! * An invalid host, in the flag or the file, is a usage error (exit 2)
//!   that does not echo the value; a project-level policy is refused.
//! * An explicit base URL to a built-in provider API host is `provider`,
//!   never `gateway`, even when listed as approved.
//! * An unresolved base URL stays `unresolved`.

#![cfg(feature = "experimental-ai")]

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A marker for values that must never be echoed.
const MARKER: &str = "QZ7MARKERVX3";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn aegisq(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq"))
        .args(args)
        .current_dir(repo())
        .env("SOURCE_DATE_EPOCH", "1767225600")
        .output()
        .expect("run aegisq")
}

/// One file per grammar family. Each has a client whose base URL is a
/// literal to the gateway, one whose base URL is a constant bound to the
/// gateway, one to a host that only shares a suffix with it, one to a
/// provider host and one that does not resolve.
fn tree(dir: &Path) {
    let gw = "https://gw.corp.example/v1";
    let near = "https://xgw.corp.example";
    let files = [
        (
            "app.py",
            format!(
                "GW = \"{gw}\"\n\
                 a = OpenAI(base_url=\"{gw}\")\n\
                 b = OpenAI(base_url=GW)\n\
                 c = OpenAI(base_url=\"{near}\")\n\
                 d = OpenAI(base_url=\"https://api.openai.com/v1\")\n\
                 e = OpenAI(base_url=os.environ[\"OPENAI_BASE_URL\"])\n"
            ),
        ),
        (
            "App.java",
            format!(
                "class App {{\n  static final String GW = \"{gw}\";\n\
                 OpenAIClient a = OpenAIOkHttpClient.builder().baseUrl(\"{gw}\").build();\n\
                 OpenAIClient b = OpenAIOkHttpClient.builder().baseUrl(GW).build();\n\
                 OpenAIClient c = OpenAIOkHttpClient.builder().baseUrl(\"{near}\").build();\n\
                 OpenAIClient d = OpenAIOkHttpClient.builder().baseUrl(\"https://api.openai.com/v1\").build();\n\
                 OpenAIClient e = OpenAIOkHttpClient.builder().baseUrl(base).build();\n}}\n"
            ),
        ),
        (
            "main.go",
            format!(
                "package main\nconst gw = \"{gw}\"\nfunc main() {{\n\
                 \ta := openai.NewClient(option.WithBaseURL(\"{gw}\"))\n\
                 \tb := openai.NewClient(option.WithBaseURL(gw))\n\
                 \tc := openai.NewClient(option.WithBaseURL(\"{near}\"))\n\
                 \td := anthropic.NewClient(option.WithBaseURL(\"https://api.anthropic.com\"))\n\
                 \te := openai.NewClient(option.WithBaseURL(base))\n\t_, _, _, _, _ = a, b, c, d, e\n}}\n"
            ),
        ),
        (
            "server.ts",
            format!(
                "const GW = \"{gw}\";\n\
                 const a = new OpenAI({{ baseURL: \"{gw}\" }});\n\
                 const b = new OpenAI({{ baseURL: GW }});\n\
                 const c = new OpenAI({{ baseURL: \"{near}\" }});\n\
                 const d = new Anthropic({{ baseURL: \"https://api.anthropic.com\" }});\n\
                 const e = new OpenAI({{ baseURL: `https://${{h}}/v1` }});\n"
            ),
        ),
        (
            "App.cs",
            format!(
                "class App {{\n  const string Gw = \"{gw}\";\n  void F() {{\n\
                 var a = new AzureOpenAIClient(new Uri(\"{gw}\"), cred);\n\
                 var b = new AzureOpenAIClient(new Uri(Gw), cred);\n\
                 var c = new AzureOpenAIClient(new Uri(\"{near}\"), cred);\n\
                 var d = new AzureOpenAIClient(new Uri(\"https://res.openai.azure.com\"), cred);\n\
                 var e = new AzureOpenAIClient(endpoint, cred);\n  }}\n}}\n"
            ),
        ),
        (
            "main.rs",
            format!(
                "use async_openai::Client;\nconst GW: &str = \"{gw}\";\nfn main() {{\n\
                 let a = Client::with_config(OpenAIConfig::new().with_api_base(\"{gw}\"));\n\
                 let b = Client::with_config(OpenAIConfig::new().with_api_base(GW));\n\
                 let c = Client::with_config(OpenAIConfig::new().with_api_base(\"{near}\"));\n\
                 let d = Client::with_config(OpenAIConfig::new().with_api_base(\"https://api.openai.com/v1\"));\n\
                 let e = Client::with_config(OpenAIConfig::new().with_api_base(base));\n}}\n"
            ),
        ),
    ];
    for (name, text) in files {
        std::fs::write(dir.join(name), text).unwrap();
    }
}

/// (path, line, route) of every call-site asset of a JSON report.
fn routes(report: &str) -> Vec<(String, u64, String)> {
    let r: Value = serde_json::from_str(report).unwrap();
    r["ai_assets"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["detector"] == "ai.callsite")
        .map(|a| {
            (
                a["location"]["path"].as_str().unwrap().to_string(),
                a["location"]["line"].as_u64().unwrap(),
                a["route"].as_str().unwrap_or("-").to_string(),
            )
        })
        .collect()
}

/// The JSON report of `scan --ai` over `root` with `extra` flags.
fn scan(root: &Path, extra: &[&str]) -> String {
    let mut args = vec!["scan", root.to_str().unwrap(), "--ai", "--format", "json"];
    args.extend(extra);
    let out = aegisq(&args);
    assert_eq!(out.status.code(), Some(0), "aegisq {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// The expected routes: per file, the first SDK line, then gateway
/// literal, gateway constant, suffix host, provider, unresolved.
fn expected(gateway: bool) -> Vec<(String, u64, String)> {
    let ast = cfg!(feature = "ast");
    let gw = if gateway { "gateway" } else { "other-host" };
    // A constant resolves only with syntax analysis.
    let constant = if ast { gw } else { "unresolved" };
    let mut want = Vec::new();
    for (path, first) in [("App.cs", 4), ("App.java", 3), ("app.py", 2), ("main.go", 4), ("main.rs", 4), ("server.ts", 2)] {
        for (i, r) in [gw, constant, "other-host", "provider", "unresolved"].into_iter().enumerate() {
            want.push((path.to_string(), first + i as u64, r.to_string()));
        }
    }
    want
}

fn org_policy(approved: &str) -> String {
    let org = std::fs::read_to_string(repo().join("examples/data-policy/org.policy.toml")).unwrap();
    format!("{org}\n[discovery.ai]\napproved_hosts = [{approved}]\n")
}

#[test]
fn approved_gateway_hosts_from_the_flag_give_gateway_in_each_language() {
    let dir = tempfile::tempdir().unwrap();
    tree(dir.path());
    assert_eq!(routes(&scan(dir.path(), &[])), expected(false), "without approved hosts nothing is gateway");
    let with_flag = scan(dir.path(), &["--ai-gateway-host", "other.corp.example", "--ai-gateway-host", "gw.corp.example"]);
    assert_eq!(routes(&with_flag), expected(true));
    // Listing a provider host never makes a provider call `gateway`.
    let listed = scan(dir.path(), &["--ai-gateway-host", "gw.corp.example", "--ai-gateway-host", "api.openai.com"]);
    assert_eq!(routes(&listed), expected(true));
}

#[test]
fn approved_hosts_from_a_policy_file_give_the_same_report_as_the_flag() {
    let dir = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    tree(dir.path());
    let policy = files.path().join("org.policy.toml");
    std::fs::write(&policy, org_policy("\"gw.corp.example\"")).unwrap();
    let from_policy = scan(dir.path(), &["--data-policy", policy.to_str().unwrap()]);
    assert_eq!(routes(&from_policy), expected(true));
    let from_flag = scan(dir.path(), &["--ai-gateway-host", "gw.corp.example"]);
    let ai = |r: &str| serde_json::from_str::<Value>(r).unwrap()["ai_assets"].clone();
    assert_eq!(ai(&from_policy), ai(&from_flag));
    // The flag adds to the file's list.
    std::fs::write(&policy, org_policy("\"other.corp.example\"")).unwrap();
    let both = scan(dir.path(), &["--data-policy", policy.to_str().unwrap(), "--ai-gateway-host", "gw.corp.example"]);
    assert_eq!(ai(&both), ai(&from_flag));
}

#[test]
fn an_invalid_gateway_host_is_a_usage_error_that_does_not_echo_it() {
    let dir = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    tree(dir.path());
    let m = MARKER.to_ascii_lowercase();
    for bad in [
        format!("*.{m}.example"),
        format!("{m}.Example"),
        format!("https://{m}.example"),
        format!("{m}.example:8443"),
        format!("{m}.example/v1"),
        format!("{m} .example"),
        format!("{m}.example."),
        String::new(),
    ] {
        let out = aegisq(&["scan", dir.path().to_str().unwrap(), "--ai", "--ai-gateway-host", &bad]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{bad:?}: {stderr}");
        assert!(stderr.contains("--ai-gateway-host"), "{stderr}");
        assert!(!stderr.to_ascii_lowercase().contains(&m), "{bad:?} echoed: {stderr}");
        assert!(out.stdout.is_empty());
    }
    // The same in the policy file: refused when the file is read.
    let policy = files.path().join("org.policy.toml");
    std::fs::write(&policy, org_policy(&format!("\"*.{m}.example\""))).unwrap();
    let out = aegisq(&["scan", dir.path().to_str().unwrap(), "--ai", "--data-policy", policy.to_str().unwrap()]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("approved_hosts"), "{stderr}");
    assert!(!stderr.to_ascii_lowercase().contains(&m), "echoed: {stderr}");
}

#[test]
fn only_an_org_or_effective_policy_approves_hosts_and_the_flags_need_ai() {
    let dir = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    tree(dir.path());
    // A project policy cannot approve hosts (resolve refuses it as an
    // org-only element), so `scan` refuses one rather than read its list.
    let project = files.path().join("project.policy.toml");
    std::fs::write(
        &project,
        format!(
            "schema_version = 2\nkind = \"aegisq-policy\"\nlevel = \"project\"\nproject = \"p\"\n\
             extends = {{ sha256 = \"{}\" }}\n[discovery.ai]\napproved_hosts = [\"gw.corp.example\"]\n",
            "0".repeat(64)
        ),
    )
    .unwrap();
    let out = aegisq(&["scan", dir.path().to_str().unwrap(), "--ai", "--data-policy", project.to_str().unwrap()]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("policy resolve"), "{stderr}");
    // Without --ai the flags are usage errors.
    for args in [vec!["--ai-gateway-host", "gw.corp.example"], vec!["--data-policy", project.to_str().unwrap()]] {
        let mut all = vec!["scan", dir.path().to_str().unwrap()];
        all.extend(args);
        assert_eq!(aegisq(&all).status.code(), Some(2), "{all:?}");
    }
    // A missing policy file is an error, never an empty list.
    let missing = files.path().join("missing.toml");
    assert_eq!(aegisq(&["scan", dir.path().to_str().unwrap(), "--ai", "--data-policy", missing.to_str().unwrap()]).status.code(), Some(2));
}

#[test]
fn the_old_policy_flag_of_scan_is_an_unknown_flag() {
    // W1-08f: `--policy` became `--data-policy`, with no deprecated alias,
    // so it cannot be confused with the 1.x crypto policy of `--config`.
    // The old spelling is refused as an unknown argument (exit 2), with or
    // without `--ai`, before any file is read.
    let dir = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    tree(dir.path());
    let policy = files.path().join("org.policy.toml");
    std::fs::write(&policy, org_policy("\"gw.corp.example\"")).unwrap();
    for with_ai in [true, false] {
        let mut args = vec!["scan", dir.path().to_str().unwrap()];
        if with_ai {
            args.push("--ai");
        }
        args.extend(["--policy", policy.to_str().unwrap()]);
        let out = aegisq(&args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(stderr.contains("unexpected argument '--policy'"), "{stderr}");
        assert!(out.stdout.is_empty());
    }
    // No abbreviation of the new flag is accepted either.
    let out = aegisq(&["scan", dir.path().to_str().unwrap(), "--ai", "--data-pol", policy.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
}
