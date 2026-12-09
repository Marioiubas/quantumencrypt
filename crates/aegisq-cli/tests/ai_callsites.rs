//! AI SDK client call sites: `aegisq scan --ai` (docs/PLAN_2.0.md W1-08;
//! docs/design/aibom.md AI-06), behind the non-default `experimental-ai`
//! feature.
//!
//! * The canary test: in each of the six grammar families (Python, Java,
//!   Go, TypeScript/JavaScript, C#, Rust), lines that combine an SDK client
//!   constructor, a base URL with userinfo, path, query and fragment, a key
//!   and a constant whose name and value carry one marker. Neither the
//!   marker nor any 8-character piece of it may reach any output format
//!   (text, JSON, SARIF, Markdown, CBOM, AIBOM, the inventory feed, `diff`
//!   and every format of `policy check`) or standard error, while every
//!   call site is still reported with its route.
//! * Comments, string literals and Python docstrings give no call site.
//! * `--no-syntax` never resolves a constant: the same call is
//!   `unresolved`, never `gateway` or `other-host`.
//! * With `--ai-gateway-host`, the same canary through every output.

#![cfg(feature = "experimental-ai")]

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The marker every secret-bearing value of the canary tree is built from.
const CANARY: &str = "KX4QW9ZVJ7TRB2PL";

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

/// The canary tree: one file per grammar family. Each has a client whose
/// base URL is a constant (named and valued with the marker), a client
/// whose base URL and key are literals on the constructor line, the
/// constructor in a comment and in a string, and (Python) a docstring.
fn canary_tree(dir: &Path) {
    let c = CANARY;
    let url = format!("https://{c}:{c}@gw.corp.example:8443/{c}/v1?key={c}#{c}");
    let files = [
        (
            "app.py",
            format!(
                "GW_{c} = \"{url}\"\n\
                 \"\"\"client = OpenAI(base_url=\"https://{c}.example\")\"\"\"\n\
                 # client = OpenAI(api_key=\"sk-proj-{c}{c}\")\n\
                 a = OpenAI(\n    base_url=GW_{c},\n    api_key=os.environ[\"OPENAI_API_KEY\"],\n)\n\
                 b = anthropic.Anthropic(api_key=\"sk-ant-api03-{c}{c}\", base_url=\"https://{c}@api.anthropic.com/{c}?{c}\")\n\
                 s = \"OpenAI(base_url='{c}')\"\n"
            ),
        ),
        (
            "App.java",
            format!(
                "class App {{\n  static final String GW_{c} = \"{url}\";\n  // OpenAIOkHttpClient.builder().apiKey(\"{c}\").build();\n  \
                 OpenAIClient a = OpenAIOkHttpClient.builder()\n      .apiKey(\"sk-proj-{c}{c}\")\n      .baseUrl(GW_{c})\n      .build();\n}}\n"
            ),
        ),
        (
            "main.go",
            format!(
                "package main\nconst gw{c} = \"{url}\"\n// openai.NewClient(option.WithAPIKey(\"{c}\"))\nfunc main() {{\n\t\
                 a := openai.NewClient(option.WithBaseURL(gw{c}), option.WithAPIKey(\"sk-proj-{c}{c}\"))\n\t_ = a\n}}\n"
            ),
        ),
        (
            "server.ts",
            format!(
                "const GW_{c} = \"{url}\";\n// new OpenAI({{ apiKey: \"{c}\" }})\n\
                 const a = new OpenAI({{ baseURL: GW_{c}, apiKey: \"sk-proj-{c}{c}\" }});\n\
                 const b = new Anthropic({{ apiKey: process.env.ANTHROPIC_API_KEY, baseURL: `https://${{h}}/{c}` }});\n"
            ),
        ),
        (
            "App.cs",
            format!(
                "class App {{\n  const string Gw{c} = \"{url}\";\n  // new OpenAIClient(\"{c}\");\n  void F() {{\n    \
                 var a = new AzureOpenAIClient(new Uri(Gw{c}), new ApiKeyCredential(\"{c}{c}\"));\n  }}\n}}\n"
            ),
        ),
        (
            "main.rs",
            format!(
                "use async_openai::{{config::OpenAIConfig, Client}};\nconst GW_{c}: &str = \"{url}\";\n\
                 /// Client::with_config(OpenAIConfig::new().with_api_key(\"{c}\"))\nfn main() {{\n    \
                 let a = Client::with_config(OpenAIConfig::new()\n        .with_api_key(\"sk-proj-{c}{c}\")\n        .with_api_base(GW_{c}));\n}}\n"
            ),
        ),
        // W1-08e: Gemini, Ollama and Cohere clients, and a constant that
        // holds an environment variable name built from the marker.
        (
            "clients.py",
            format!(
                "from google import genai\nfrom ollama import Client\nGW_{c} = \"{url}\"\n\
                 g = genai.Client(api_key=\"{c}{c}\", http_options=types.HttpOptions(base_url=GW_{c}))\n\
                 o = Client(host=GW_{c})\nOPENAI_API_KEY = \"{c}_API_KEY\"\n"
            ),
        ),
        (
            "Ollama.cs",
            format!(
                "using OllamaSharp;\nclass O {{\n  const string Gw{c} = \"{url}\";\n  void F() {{ var o = new OllamaApiClient(new Uri(Gw{c})); }}\n}}\n"
            ),
        ),
        (
            "cohere.go",
            format!(
                "package main\nimport \"github.com/cohere-ai/cohere-go/v2/client\"\nconst gw{c} = \"{url}\"\nfunc main() {{\n\t\
                 co := client.NewClient(client.WithBaseURL(gw{c}), client.WithToken(\"{c}{c}\"))\n\t_ = co\n}}\n"
            ),
        ),
        (
            "gemini.ts",
            format!("const GW_{c} = \"{url}\";\nconst g = new GoogleGenAI({{ apiKey: \"{c}{c}\", httpOptions: {{ baseUrl: GW_{c} }} }});\n"),
        ),
        (
            "Gemini.java",
            format!(
                "import com.google.genai.Client;\nclass G {{\n  static final String GW_{c} = \"{url}\";\n  Client g = Client.builder()\n      \
                 .apiKey(\"{c}{c}\")\n      .httpOptions(HttpOptions.builder().baseUrl(GW_{c}).build())\n      .build();\n}}\n"
            ),
        ),
    ];
    for (name, text) in files {
        std::fs::write(dir.join(name), text).unwrap();
    }
}

/// Every output of one `--ai` scan of `root`: (name, text), standard error
/// included. `extra` adds scan flags.
fn every_output(root: &Path, out: &Path, extra: &[&str]) -> Vec<(String, String)> {
    let p = |n: &str| out.join(n).to_str().unwrap().to_string();
    let mut args = vec![
        "scan".to_string(),
        root.to_str().unwrap().to_string(),
        "--ai".into(),
        "--min-priority".into(),
        "info".into(),
        "--json".into(),
        p("r.json"),
        "--sarif".into(),
        p("r.sarif"),
        "--markdown".into(),
        p("r.md"),
        "--cbom".into(),
        p("r.cdx.json"),
        "--aibom".into(),
        p("r.aibom.json"),
        "--inventory-feed".into(),
        p("r.feed.jsonl"),
    ];
    args.extend(extra.iter().map(|s| s.to_string()));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (text, stderr) = ok(&args);
    let mut outs = vec![("text".to_string(), text), ("stderr".to_string(), stderr)];
    for n in ["r.json", "r.sarif", "r.md", "r.cdx.json", "r.aibom.json", "r.feed.jsonl"] {
        outs.push((n.to_string(), std::fs::read_to_string(out.join(n)).unwrap()));
    }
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

/// (path, line, name, route, endpoint host, env) of a call-site asset.
type Site = (String, u64, String, String, String, Vec<String>);
/// A [`Site`] with the endpoint host compared to the fixture's gateway.
type Shape<'a> = (&'a str, u64, &'a str, &'a str, bool, Vec<String>);

/// Every call-site asset of a report.
fn call_sites(report: &str) -> Vec<Site> {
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
                a["name"].as_str().unwrap().to_string(),
                a["route"].as_str().unwrap_or("-").to_string(),
                a["endpoint"]["host"].as_str().unwrap_or("-").to_string(),
                a["env"].as_array().map(|e| e.iter().map(|v| v.as_str().unwrap().to_string()).collect()).unwrap_or_default(),
            )
        })
        .collect()
}

fn assert_no_canary(outs: &[(String, String)]) {
    for (name, text) in outs {
        for i in 0..=CANARY.len() - 8 {
            assert!(!text.contains(&CANARY[i..i + 8]), "{name} carries {:?}", &CANARY[i..i + 8]);
        }
        let lower = CANARY.to_ascii_lowercase();
        for i in 0..=lower.len() - 8 {
            assert!(!text.contains(&lower[i..i + 8]), "{name} carries {:?}", &lower[i..i + 8]);
        }
    }
}

#[test]
fn the_canary_reaches_no_output_format_and_every_call_site_is_reported() {
    let tree = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    canary_tree(tree.path());
    let outs = every_output(tree.path(), out.path(), &[]);
    let report = &outs.iter().find(|(n, _)| n == "r.json").unwrap().1;
    let sites = call_sites(report);
    let shape: Vec<Shape> =
        sites.iter().map(|(p, l, n, r, h, e)| (p.as_str(), *l, n.as_str(), r.as_str(), h == "gw.corp.example", e.clone())).collect();
    let env = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    // A constant base URL resolves only with syntax analysis (the `ast`
    // feature); a build without it reports the same calls as `unresolved`.
    let ast = cfg!(feature = "ast");
    let constant = if ast { "other-host" } else { "unresolved" };
    let py_env = if ast { env(&["OPENAI_API_KEY"]) } else { env(&[]) };
    assert_eq!(
        shape,
        [
            ("App.cs", 5, "AzureOpenAIClient", constant, ast, env(&[])),
            ("App.java", 4, "OpenAIOkHttpClient", constant, ast, env(&[])),
            ("Gemini.java", 4, "genai Client", constant, ast, env(&[])),
            ("Ollama.cs", 4, "OllamaApiClient", constant, ast, env(&[])),
            ("app.py", 4, "OpenAI", constant, ast, py_env),
            ("app.py", 8, "Anthropic", "provider", false, env(&[])),
            ("clients.py", 4, "genai Client", constant, ast, env(&[])),
            ("clients.py", 5, "ollama Client", constant, ast, env(&[])),
            ("cohere.go", 5, "cohere client.NewClient", constant, ast, env(&[])),
            ("gemini.ts", 2, "GoogleGenAI", constant, ast, env(&[])),
            ("main.go", 5, "openai.NewClient", constant, ast, env(&[])),
            ("main.rs", 5, "async_openai::Client", constant, ast, env(&[])),
            ("server.ts", 3, "OpenAI", constant, ast, env(&[])),
            ("server.ts", 4, "Anthropic", "unresolved", false, env(&["ANTHROPIC_API_KEY"])),
        ]
    );
    let r: Value = serde_json::from_str(report).unwrap();
    let anthropic =
        r["ai_assets"].as_array().unwrap().iter().find(|a| a["detector"] == "ai.callsite" && a["location"]["line"] == 8).unwrap();
    assert_eq!(anthropic["endpoint"], serde_json::json!({"scheme": "https", "host": "api.anthropic.com"}));
    let py =
        r["ai_assets"].as_array().unwrap().iter().find(|a| a["detector"] == "ai.callsite" && a["location"]["path"] == "app.py").unwrap();
    if ast {
        assert_eq!(py["endpoint"]["port"], 8443);
    }
    assert_eq!(py["evidence"], "AI SDK client constructed in source");
    // A constant that holds an environment variable name is not a
    // credential (W1-08e).
    assert!(
        !r["ai_assets"].as_array().unwrap().iter().any(|a| a["kind"] == "ai-credential" && a["location"]["path"] == "clients.py"),
        "{report}"
    );
    assert_no_canary(&outs);
}

/// With the gateway's exact host given (`--ai-gateway-host`, W1-08c), the
/// constant-resolved base URLs are `gateway`, the provider host stays
/// `provider`, and the canary still reaches no output.
#[test]
fn with_the_gateway_host_the_canary_reaches_no_output_either() {
    let tree = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    canary_tree(tree.path());
    let outs = every_output(tree.path(), out.path(), &["--ai-gateway-host", "gw.corp.example"]);
    let report = &outs.iter().find(|(n, _)| n == "r.json").unwrap().1;
    let constant = if cfg!(feature = "ast") { "gateway" } else { "unresolved" };
    for (path, line, _, route, _, _) in call_sites(report) {
        let want = match (path.as_str(), line) {
            ("app.py", 8) => "provider",
            ("server.ts", 4) => "unresolved",
            _ => constant,
        };
        assert_eq!(route, want, "{path}:{line}");
    }
    assert_no_canary(&outs);
}

/// With `--no-syntax` no constant is resolved: a base URL bound to a
/// constant is `unresolved`, never `other-host` or `gateway`. Comments,
/// strings and docstrings still give nothing.
#[test]
fn without_syntax_analysis_constants_stay_unresolved() {
    let tree = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    canary_tree(tree.path());
    let outs = every_output(tree.path(), out.path(), &["--no-syntax"]);
    let report = &outs.iter().find(|(n, _)| n == "r.json").unwrap().1;
    let sites: Vec<(String, u64, String)> = call_sites(report).into_iter().map(|(p, l, _, r, _, _)| (p, l, r)).collect();
    for (path, line, route) in &sites {
        let literal = path == "app.py" && *line == 8;
        assert!(literal || route == "unresolved", "{path}:{line} is {route}");
    }
    assert!(sites.iter().any(|(p, l, _)| p == "app.py" && *l == 4), "the multi-line Python call is still reported: {sites:?}");
    assert_no_canary(&outs);
}
