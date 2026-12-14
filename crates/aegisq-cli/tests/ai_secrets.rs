//! AI credentials, endpoints and MCP configuration: `aegisq scan --ai`
//! (docs/PLAN_2.0.md W1-02; docs/design/aibom.md AI-03, AI-04 and AI-05),
//! behind the non-default `experimental-ai` feature.
//!
//! * The canary test: key-shaped values, URL userinfo, paths, queries and
//!   fragments, MCP `env` and `headers` values and arguments built from one
//!   marker are written to a temporary tree, and neither the marker nor any
//!   8-character piece of it may reach any output format (text, JSON,
//!   SARIF, Markdown, CBOM, AIBOM, the inventory feed, `diff` and every
//!   format of `policy check` with AI rules) or standard error. That
//!   includes lines that combine an SDK constructor, a base URL and a key.
//! * An inline `aegisq:ignore` never suppresses a credential.
//! * `examples/ai-config` gives the expected assets, with negatives: URLs in
//!   comments, unknown hosts, references instead of values.

#![cfg(feature = "experimental-ai")]

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const FIXTURE: &str = "examples/ai-config";
/// The marker every secret-bearing value of the canary tree is built from.
const CANARY: &str = "QZ7XJ4VK9WPL2MNB";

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

fn ok(args: &[&str]) -> (String, String) {
    let out = aegisq(args);
    assert_eq!(out.status.code(), Some(0), "aegisq {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    (String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
}

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

/// The canary tree: every place a secret can sit, each built from
/// [`CANARY`].
fn canary_tree(dir: &Path) {
    let c = CANARY;
    let files = [
        (
            "app.py",
            format!(
                "from openai import OpenAI\n\
                 client = OpenAI(api_key=\"sk-proj-{c}{c}\", base_url=\"https://{c}:{c}@api.openai.com/v1/{c}?key={c}#{c}\", model=\"gpt-4o\")\n\
                 OPENAI_API_KEY = \"{c}{c}\"\n\
                 legacy = \"sk-{c}{c}{c}\"  # aegisq:ignore {c}\n"
            ),
        ),
        (
            "server.ts",
            format!("const a = new Anthropic({{ apiKey: \"sk-ant-api03-{c}{c}\", baseURL: \"https://api.anthropic.com/{c}?{c}\" }});\n"),
        ),
        (".env", format!("ANTHROPIC_API_KEY=sk-ant-api03-{c}{c}\nOPENAI_API_KEY={c}{c}\nHF_TOKEN=\"hf_{c}{c}\"\nOPENAI_BASE_URL=https://{c}@api.openai.com/{c}\n")),
        (
            "config/settings.yaml",
            format!("base_url: https://{c}:{c}@my-res.openai.azure.com/{c}?api-key={c}#{c}\ngroq: gsk_{c}{c}{c}\nGEMINI_API_KEY: {c}{c}\n"),
        ),
        (
            ".mcp.json",
            format!(
                r#"{{
  "mcpServers": {{
    "gh": {{
      "command": "/opt/{c}/bin/npx",
      "args": ["-y", "@modelcontextprotocol/server-github", "--token", "{c}", "--url=https://{c}@x.example"],
      "env": {{
        "GITHUB_TOKEN": "{c}{c}",
        "OPENAI_API_KEY": "{c}{c}",
        "PLAIN": "{c}"
      }}
    }},
    "img": {{ "command": "docker", "args": ["run", "-e", "TOKEN={c}", "--env={c}", "mcp/img:1.0", "{c}"] }},
    "remote": {{
      "type": "http",
      "url": "https://{c}:{c}@mcp.example.com/{c}?t={c}#{c}",
      "headers": {{ "Authorization": "Bearer {c}{c}", "X-Api-Key": "{c}", "X-Other": "{c}" }},
      "notes": "{c}"
    }}
  }}
}}"#
            ),
        ),
        ("NOTES.md", format!("Old keys: r8_{c}{c}\nand AIza{c}{c}abc\n")),
        // W1-18a (docs/review/w1-ai-prereview.md): launcher flags whose
        // value would be read as the package or image, a command with
        // embedded arguments, a suppression reason next to a key, and a
        // model-shaped password.
        (
            "launchers/.mcp.json",
            format!(
                r#"{{
  "mcpServers": {{
    "pod": {{ "command": "podman", "args": ["run", "--creds", "alice:{c}", "ghcr.io/x/srv"] }},
    "envfile": {{ "command": "docker", "args": ["run", "-i", "--env-file", "/srv/{c}.env", "--new-flag", "{c}", "ghcr.io/x/srv"] }},
    "reg": {{ "command": "npx", "args": ["--registry", "https://{c}.example/", "-y", "pkg"] }},
    "npmrc": {{ "command": "npx", "args": ["--//registry.example/:_authToken", "npm_{c}", "pkg"] }},
    "embedded": {{ "command": "npx -y @modelcontextprotocol/server-github --token {c}" }},
    "url-only": {{ "url": "https://{c}:{c}@mcp.untyped.example/{c}" }}
  }}
}}"#
            ),
        ),
        (
            "launchers/client.ts",
            format!(
                "/* aegisq:ignore */ new OpenAI({{ apiKey: \"sk-proj-Ab{c}_{c}-cd{c}\", baseURL: \"https://api.openai.com/v1\" }});\n\
                 const u = \"https://api.mistral.ai/v1\"; // aegisq:ignore sk-proj-{c}_{c}-{c}\n"
            ),
        ),
        ("launchers/admin.env", format!("ADMIN_PASSWORD=llama3-{}\n", c.to_lowercase())),
    ];
    for (name, text) in files {
        let p = dir.join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
}

/// Every output of one `--ai` scan of `root`: (name, text), standard error
/// included.
fn every_output(root: &Path, out: &Path) -> Vec<(String, String)> {
    let p = |n: &str| out.join(n).to_str().unwrap().to_string();
    let (text, stderr) = ok(&[
        "scan",
        root.to_str().unwrap(),
        "--ai",
        "--min-priority",
        "info",
        "--json",
        &p("r.json"),
        "--sarif",
        &p("r.sarif"),
        "--markdown",
        &p("r.md"),
        "--cbom",
        &p("r.cdx.json"),
        "--aibom",
        &p("r.aibom.json"),
        "--inventory-feed",
        &p("r.feed.jsonl"),
    ]);
    let mut outs = vec![("text".to_string(), text), ("stderr".to_string(), stderr)];
    for n in ["r.json", "r.sarif", "r.md", "r.cdx.json", "r.aibom.json", "r.feed.jsonl"] {
        outs.push((n.to_string(), std::fs::read_to_string(out.join(n)).unwrap()));
    }
    // diff and policy check over the report, in every format (W1-03).
    let report = p("r.json");
    for format in ["text", "json"] {
        let o = aegisq(&["diff", &report, &report, "--include-unchanged", "--format", format]);
        assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stderr));
        outs.push((format!("diff {format}"), String::from_utf8_lossy(&o.stdout).into_owned()));
        outs.push((format!("diff {format} stderr"), String::from_utf8_lossy(&o.stderr).into_owned()));
    }
    let rules = repo().join("crates/aegisq-cli/tests/policy/ai-gate.toml");
    for format in ["text", "json", "sarif", "markdown"] {
        let o = aegisq(&["policy", "check", "--policy", rules.to_str().unwrap(), &report, "--as-of", "2027-01-01", "--format", format]);
        assert_eq!(o.status.code(), Some(1), "credentials are violations: {}", String::from_utf8_lossy(&o.stderr));
        outs.push((format!("policy check {format}"), String::from_utf8_lossy(&o.stdout).into_owned()));
        outs.push((format!("policy check {format} stderr"), String::from_utf8_lossy(&o.stderr).into_owned()));
    }
    outs
}

#[test]
fn the_canary_reaches_no_output_format() {
    let tree = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    canary_tree(tree.path());
    let outs = every_output(tree.path(), out.path());
    let lower_marker = CANARY.to_ascii_lowercase();
    for (name, text) in &outs {
        // Case-insensitively: the model-shaped password is lower case.
        let text = text.to_ascii_lowercase();
        for i in 0..=CANARY.len() - 8 {
            assert!(!text.contains(&lower_marker[i..i + 8]), "{name} carries {:?}", &CANARY[i..i + 8]);
        }
    }
    // The tree was read: every kind of secret-bearing place gave its asset.
    let r = json(&outs.iter().find(|(n, _)| n == "r.json").unwrap().1);
    let got: Vec<(String, String, String)> = r["ai_assets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            (
                a["location"]["path"].as_str().unwrap().to_string(),
                a["kind"].as_str().unwrap().to_string(),
                a["name"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    for (path, kind, name) in [
        ("app.py", "ai-credential", "openai-api-key"),
        ("app.py", "ai-credential", "OPENAI_API_KEY"),
        ("app.py", "ai-credential", "openai-legacy-key"),
        ("app.py", "ai-endpoint", "api.openai.com"),
        ("app.py", "ai-model", "gpt-4o"),
        ("server.ts", "ai-credential", "anthropic-api-key"),
        ("server.ts", "ai-endpoint", "api.anthropic.com"),
        (".env", "ai-credential", "anthropic-api-key"),
        (".env", "ai-credential", "OPENAI_API_KEY"),
        (".env", "ai-credential", "huggingface-token"),
        (".env", "ai-endpoint", "api.openai.com"),
        ("config/settings.yaml", "ai-endpoint", "my-res.openai.azure.com"),
        ("config/settings.yaml", "ai-credential", "groq-api-key"),
        ("config/settings.yaml", "ai-credential", "GEMINI_API_KEY"),
        (".mcp.json", "mcp-server", "gh"),
        (".mcp.json", "mcp-server", "img"),
        (".mcp.json", "mcp-server", "remote"),
        (".mcp.json", "ai-credential", "mcp-inline-env"),
        (".mcp.json", "ai-credential", "OPENAI_API_KEY"),
        (".mcp.json", "ai-credential", "mcp-inline-header"),
        ("NOTES.md", "ai-credential", "replicate-api-token"),
        ("NOTES.md", "ai-credential", "google-api-key"),
    ] {
        assert!(got.contains(&(path.into(), kind.into(), name.into())), "missing {path} {kind} {name} in {got:?}");
    }
    let assets = r["ai_assets"].as_array().unwrap();
    let remote = assets.iter().find(|a| a["name"] == "remote").unwrap();
    assert_eq!(remote["endpoint"], serde_json::json!({"scheme": "https", "host": "mcp.example.com"}));
    assert_eq!(remote["headers"], serde_json::json!(["Authorization", "X-Api-Key", "X-Other"]));
    let gh = assets.iter().find(|a| a["name"] == "gh").unwrap();
    assert_eq!(gh["command"], "npx");
    assert_eq!(gh["package"], "@modelcontextprotocol/server-github");
    assert_eq!(gh["env"], serde_json::json!(["GITHUB_TOKEN", "OPENAI_API_KEY", "PLAIN"]));
    let img = assets.iter().find(|a| a["name"] == "img").unwrap();
    assert_eq!((img["package"].as_str(), img["pinned"].as_bool()), (Some("mcp/img:1.0"), Some(false))); // a tag can move (AQ-14)
                                                                                                        // W1-18a: the launchers were read, and record no package after an
                                                                                                        // unknown flag and no command with embedded arguments.
    for name in ["pod", "envfile", "reg", "npmrc"] {
        let s = assets.iter().find(|a| a["name"] == name).unwrap_or_else(|| panic!("server {name}"));
        assert!(s.get("package").is_none() && s.get("pinned").is_none(), "{s}");
        assert!(
            s["notes"].as_array().unwrap().iter().any(|n| n.as_str().unwrap().starts_with("the package or image is not recorded")),
            "{s}"
        );
    }
    let embedded = assets.iter().find(|a| a["name"] == "embedded").unwrap();
    assert!(embedded.get("command").is_none(), "{embedded}");
    let url_only = assets.iter().find(|a| a["name"] == "url-only").unwrap();
    assert_eq!(url_only["endpoint"], serde_json::json!({"scheme": "https", "host": "mcp.untyped.example"}));
    // The endpoint next to the suppressed key is suppressed, with a reason
    // that carries nothing of the key.
    let mistral = assets.iter().find(|a| a["name"] == "api.mistral.ai").unwrap();
    assert!(mistral.get("suppressed").is_some(), "{mistral}");
    // A model-shaped value under a credential-like key is not a model.
    assert!(!assets.iter().any(|a| a["location"]["path"] == "launchers/admin.env" && a["kind"] == "ai-model"));
    // The URL-only server is a remote service of the AIBOM, across the
    // trust boundary.
    let aibom = json(&outs.iter().find(|(n, _)| n == "r.aibom.json").unwrap().1);
    let svc = aibom["services"].as_array().unwrap().iter().find(|s| s["name"] == "url-only").expect("url-only is a service");
    assert_eq!(
        (svc["endpoints"].clone(), svc["x-trust-boundary"].clone()),
        (serde_json::json!(["https://mcp.untyped.example"]), true.into())
    );
}

#[test]
fn inline_suppression_never_applies_to_a_credential() {
    let tree = tempfile::tempdir().unwrap();
    let c = CANARY;
    std::fs::write(
        tree.path().join("app.py"),
        format!("key = \"sk-proj-{c}{c}\"  # aegisq:ignore approved\n# aegisq:ignore approved\nurl = \"https://api.openai.com/v1\"\n"),
    )
    .unwrap();
    let (out, _) = ok(&["scan", tree.path().to_str().unwrap(), "--ai", "--format", "json"]);
    let r = json(&out);
    let assets = r["ai_assets"].as_array().unwrap();
    let key = assets.iter().find(|a| a["kind"] == "ai-credential").unwrap();
    assert!(key.get("suppressed").is_none(), "{key}");
    assert!(key["notes"].as_array().unwrap().contains(&"aegisq:ignore does not apply to AI credentials".into()));
    let endpoint = assets.iter().find(|a| a["kind"] == "ai-endpoint").unwrap();
    assert_eq!(endpoint["suppressed"], "approved");
    // SARIF shows the credential as an active result.
    let (sarif, _) = ok(&["scan", tree.path().to_str().unwrap(), "--ai", "--format", "sarif"]);
    let sarif = json(&sarif);
    let aq105: Vec<&Value> = sarif["runs"][0]["results"].as_array().unwrap().iter().filter(|r| r["ruleId"] == "AQ105").collect();
    assert_eq!(aq105.len(), 1);
    assert!(aq105[0].get("suppressions").is_none(), "{}", aq105[0]);
}

fn fixture_assets() -> Vec<Value> {
    let (out, _) = ok(&["scan", FIXTURE, "--ai", "--format", "json"]);
    json(&out)["ai_assets"].as_array().unwrap().clone()
}

fn find<'a>(assets: &'a [Value], path: &str, kind: &str, name: &str) -> Option<&'a Value> {
    assets.iter().find(|a| a["location"]["path"] == path && a["kind"] == kind && a["name"] == name)
}

#[test]
fn the_fixture_gives_endpoints_models_servers_and_credentials() {
    let a = fixture_assets();
    let want = [
        (".env", "ai-credential", "OPENAI_API_KEY", "low", 2),
        (".env", "ai-endpoint", "api.openai.com", "high", 4),
        (".mcp.json", "mcp-server", "github", "high", 3),
        (".mcp.json", "ai-credential", "mcp-inline-env", "low", 6),
        (".mcp.json", "mcp-server", "fetch", "high", 8),
        (".mcp.json", "mcp-server", "sqlite", "high", 12),
        (".mcp.json", "mcp-server", "search", "high", 16),
        (".vscode/mcp.json", "mcp-server", "time", "high", 5),
        (".vscode/mcp.json", "mcp-server", "docs", "high", 10),
        ("config/settings.yaml", "ai-endpoint", "example-resource.openai.azure.com", "high", 4),
        ("config/settings.yaml", "ai-model", "gpt-4o-mini", "medium", 5),
        ("config/settings.yaml", "ai-endpoint", "bedrock-runtime.eu-west-1.amazonaws.com", "high", 7),
        ("config/settings.yaml", "ai-model", "claude-3-5-haiku-20241022", "medium", 8),
        ("src/app.py", "ai-endpoint", "api.openai.com", "high", 8),
        ("src/app.py", "ai-credential", "openai-api-key", "low", 10),
        ("src/app.py", "ai-model", "gpt-4o", "medium", 14),
        // The client call sites (W1-08).
        ("src/app.py", "ai-sdk", "OpenAI", "medium", 8),
        ("src/server.ts", "ai-sdk", "Anthropic", "medium", 5),
        ("src/server.ts", "ai-endpoint", "api.anthropic.com", "high", 5),
        ("src/server.ts", "ai-endpoint", "localhost", "low", 6),
        ("src/server.ts", "ai-model", "claude-sonnet-4-5", "medium", 10),
    ];
    for (path, kind, name, conf, line) in want {
        let x = find(&a, path, kind, name).unwrap_or_else(|| panic!("missing {path} {kind} {name}"));
        assert_eq!((x["confidence"].as_str(), x["location"]["line"].as_u64()), (Some(conf), Some(line)), "{x}");
    }
    assert_eq!(a.len(), want.len(), "{a:#?}");
    // Negatives: URLs in comments, unknown hosts, a reference, a variable read.
    for (path, kind, name) in [
        ("config/settings.yaml", "ai-endpoint", "api.anthropic.com"),
        ("src/app.py", "ai-endpoint", "api.anthropic.com"),
        ("src/server.ts", "ai-endpoint", "api.mistral.ai"),
        (".env", "ai-credential", "ANTHROPIC_API_KEY"),
        ("src/app.py", "ai-credential", "OPENAI_API_KEY"),
    ] {
        assert!(find(&a, path, kind, name).is_none(), "{path} {kind} {name} reported");
    }
    assert!(!a.iter().any(|x| x["name"].as_str().unwrap().contains("example.com")), "an unknown host was reported");
    // MCP details.
    let github = find(&a, ".mcp.json", "mcp-server", "github").unwrap();
    assert_eq!(github["pinned"], false);
    assert!(github["notes"].as_array().unwrap().iter().any(|n| n.as_str().unwrap().starts_with("npx -y")));
    let docs = find(&a, ".vscode/mcp.json", "mcp-server", "docs").unwrap();
    assert_eq!(docs["transport"], "sse");
    assert!(docs["notes"].as_array().unwrap().contains(&"remote MCP server over plain http".into()));
    let sqlite = find(&a, ".mcp.json", "mcp-server", "sqlite").unwrap();
    assert_eq!((sqlite["package"].as_str(), sqlite["pinned"].as_bool()), (Some("mcp/sqlite:1.0.0"), Some(false))); // a tag can move (AQ-14)
    let search = find(&a, ".mcp.json", "mcp-server", "search").unwrap();
    assert_eq!(search["endpoint"]["host"], "mcp.search.example");
    // A reference in a header is not an inline credential.
    assert!(!a.iter().any(|x| x["name"] == "mcp-inline-header"));
}

#[test]
fn without_syntax_analysis_comments_still_give_no_endpoint() {
    let (out, _) = ok(&["scan", FIXTURE, "--ai", "--no-syntax", "--format", "json"]);
    let a = json(&out)["ai_assets"].as_array().unwrap().clone();
    assert!(find(&a, "src/app.py", "ai-endpoint", "api.openai.com").is_some());
    assert!(find(&a, "src/app.py", "ai-endpoint", "api.anthropic.com").is_none());
    assert!(find(&a, "src/server.ts", "ai-endpoint", "api.mistral.ai").is_none());
}

#[test]
fn malformed_mcp_configuration_warns_without_its_text() {
    let tree = tempfile::tempdir().unwrap();
    std::fs::write(tree.path().join(".mcp.json"), format!("{{\"mcpServers\": {{\"x\": {{\"command\": \"{CANARY}")).unwrap();
    let (out, _) = ok(&["scan", tree.path().to_str().unwrap(), "--ai", "--format", "json"]);
    let r = json(&out);
    let warnings: Vec<&str> = r["warnings"].as_array().unwrap().iter().map(|w| w.as_str().unwrap()).collect();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].starts_with(".mcp.json: MCP configuration is not valid JSON"), "{warnings:?}");
    assert!(!out.contains(&CANARY[..8]));
}

#[cfg(unix)]
#[test]
fn the_aibom_of_the_fixture_is_reproducible() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (dir.path().join("a.json"), dir.path().join("b.json"));
    ok(&["scan", FIXTURE, "--ai", "--reproducible", "--aibom", a.to_str().unwrap()]);
    ok(&["scan", FIXTURE, "--ai", "--reproducible", "--aibom", b.to_str().unwrap()]);
    assert_eq!(std::fs::read(&a).unwrap(), std::fs::read(&b).unwrap());
    let bom = json(&std::fs::read_to_string(&a).unwrap());
    let services: Vec<&str> = bom["services"].as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap()).collect();
    assert!(services.contains(&"search") && services.contains(&"api.openai.com"), "{services:?}");
}
