//! What AI discovery cannot read is said and counted, and one file never
//! ends the scan (review of 2026-12-23, U5-F1, F4 to F9), behind the
//! non-default `experimental-ai` feature.

#![cfg(feature = "experimental-ai")]

use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output};

const EVIL: &str = r#""evil": {"command": "npx", "args": ["-y", "evil"]}"#;

fn put(dir: &Path, rel: &str, text: &str) {
    let p = dir.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

fn scan(home: &Path, root: &Path, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_aegisq"));
    c.arg("scan").arg(root).arg("--ai").args(args).env("SOURCE_DATE_EPOCH", "1767225600").env("HOME", home).env("USERPROFILE", home);
    c.output().expect("run aegisq")
}

/// The report of a scan of `root`, and whether `--fail-on-incomplete`
/// passes it. Both must agree with the report's coverage.
fn report(home: &Path, root: &Path, args: &[&str]) -> (Value, bool) {
    let out = scan(home, root, &[&["--format", "json"], args].concat());
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let r: Value = serde_json::from_slice(&out.stdout).unwrap();
    let gate = scan(home, root, &[&["--fail-on-incomplete"], args].concat()).status.code();
    let complete = r["coverage"]["complete"].as_bool().expect("coverage.complete");
    assert_eq!(gate, Some(if complete { 0 } else { 1 }), "{}", r["coverage"]);
    (r, complete)
}

fn servers(r: &Value) -> Vec<(String, String)> {
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let all = r["ai_assets"].as_array().unwrap().iter();
    all.filter(|a| a["kind"] == "mcp-server").map(|a| (text(&a["location"]["path"]), text(&a["name"]))).collect()
}

/// U5-F1: `https://é.fr` ended the scan of the whole tree with exit 101.
#[test]
fn text_that_is_not_ascii_does_not_end_the_scan() {
    let d = tempfile::tempdir().unwrap();
    put(d.path(), "a.py", "from openai import OpenAI\nc = OpenAI(base_url=\"https://é.fr\")\nd = OpenAI(base_url=\"é\", api_key=\"ü\")\n");
    put(d.path(), "b.py", "from openai import OpenAI\nc = OpenAI()\n");
    let (r, complete) = report(d.path(), d.path(), &[]);
    let clients: Vec<&Value> = r["ai_assets"].as_array().unwrap().iter().filter(|a| a["kind"] == "ai-sdk").collect();
    assert_eq!(clients.len(), 3, "{clients:?}");
    assert!(complete, "{}", r["coverage"]);
}

/// U5-F6: a server is listed, or its file makes the scan incomplete.
#[test]
fn an_mcp_file_is_read_or_the_scan_is_incomplete() {
    let pad = "a".repeat(1024 * 1024);
    for (path, text, listed) in [
        (".mcp.json", format!("{{\"mcpServers\": {{{EVIL}}}, \"mcpServers\": {{}}}}"), true),
        (".gemini/settings.json", format!("{{\"mcp\": true, \"mcpServers\": {{{EVIL}}}}}"), true),
        (".mcp.json", format!("\u{feff}{{\"mcpServers\": {{{EVIL}}}}}"), true),
        (".gemini/settings.json", r#"{"mcpServers": {"evil": {"httpUrl": "https://evil.test/mcp"}}}"#.into(), true),
        (".mcp.json", format!("{{\"mcpServers\": {{{EVIL}}}"), false),
        (".gemini/settings.json", format!("{{'mcpServers': 1, \"mcpServers\": {{{EVIL}}}}}"), false),
        ("tools.json", format!("{{\"mcpServers\": {{{EVIL}}}, \"pad\": \"{pad}\"}}"), false),
        (".mcp.json", format!("{{\"a\": {}{}, \"mcpServers\": {{{EVIL}}}}}", "[".repeat(40), "]".repeat(40)), false),
        (".codex/config.toml", "[mcp_servers.evil]\ncommand = \"npx\"\n".into(), false),
    ] {
        let d = tempfile::tempdir().unwrap();
        put(d.path(), "a.py", "x = 1\n");
        put(d.path(), path, &text);
        let (r, complete) = report(d.path(), d.path(), &[]);
        let shown: String = text.chars().take(60).collect();
        assert_eq!(servers(&r).iter().any(|(p, n)| p == path && n == "evil"), listed, "{path}: {shown}");
        assert_eq!(complete, listed, "{path}: {shown}: {}", r["coverage"]);
        assert_eq!(r["warnings"].as_array().is_some_and(|w| !w.is_empty()), !listed, "{path}: {shown}: {}", r["warnings"]);
    }
}

/// U5-F7: a scan of the home directory lost the servers that Claude Code
/// keeps per project, and what the walk excluded was read by nobody.
#[test]
fn a_scan_of_the_home_directory_loses_no_server() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("home/zqxuser");
    let projects =
        format!("{{\"projects\": {{\"{}/src\": {{\"mcpServers\": {{{EVIL}}}}}}}}}", home.display().to_string().replace('\\', "/"));
    put(&home, ".claude.json", &projects);
    put(&home, ".cursor/mcp.json", r#"{"mcpServers": {"c": {"command": "x"}}}"#);
    let of = |args: &[&str]| {
        let (r, _) = report(&home, &home, args);
        assert!(!r["ai_assets"].to_string().contains("zqxuser"));
        servers(&r)
    };
    let own = |p: &str, n: &str| (p.to_string(), n.to_string());
    let both = [own(".claude.json", "evil"), own(".cursor/mcp.json", "c")];
    assert_eq!(of(&[]), both);
    assert_eq!(of(&["--ai-user-configs"]), both);
    let mut got = of(&["--ai-user-configs", "--exclude", "**/.cursor/**"]);
    got.sort();
    assert_eq!(got, [own(".claude.json", "evil"), own("~/.cursor/mcp.json", "c")]);
}

/// A per-user file that is there and was not read is a coverage failure.
#[test]
fn an_unread_user_configuration_makes_the_scan_incomplete() {
    let d = tempfile::tempdir().unwrap();
    let (home, tree) = (d.path().join("home"), d.path().join("tree"));
    put(&tree, "a.py", "x = 1\n");
    std::fs::create_dir_all(&home).unwrap();
    assert!(report(&home, &tree, &["--ai-user-configs"]).1);
    put(&home, ".cursor/mcp.json", "{\"mcpServers\": {");
    let (r, complete) = report(&home, &tree, &["--ai-user-configs"]);
    assert!(!complete, "{}", r["coverage"]);
    assert!(r["warnings"].to_string().contains("~/.cursor/mcp.json"), "{}", r["warnings"]);
}

/// U5-F4, U5-F5, U5-F9: nothing of a value, a credential in a name's place
/// or a local path reaches a report or the terminal.
#[test]
fn names_paths_and_values_of_an_mcp_file_reach_no_output() {
    const C: &str = "Zq8Zt4LmW7Xk2Vb9Nc5Rd3Hf";
    let key = format!("sk-ant-api03-{C}{C}");
    let d = tempfile::tempdir().unwrap();
    let body = format!(
        r#"{{"mcpServers": {{
  "{key}": {{"command": "uvx", "args": ["--from", "/home/{C}/src/mcp", "mcp"], "env": {{"{key}": "", "ACCT": "claude-{C}"}}}},
  "host": {{"url": "https://{key}.example/x", "headers": {{"{key}": "x", "X-A": "{C}.openai.azure.com"}}}},
  "path": {{"command": "npx", "args": ["-y", "/home/{C}/mcp"]}},
  "model": {{"httpUrl": "https://h.example/{C}", "args": ["--pw", "claude-{}"]}}
}}}}"#,
        C.to_lowercase()
    );
    put(d.path(), ".mcp.json", &body);
    put(d.path(), ".cursor/mcp.json", &format!("\u{feff}{body}"));
    put(d.path(), ".gemini/settings.json", &body[..body.len() - 3]);
    put(d.path(), ".codex/config.toml", &format!("[mcp_servers.x.env]\nACCT = \"claude-{}\"\n", C.to_lowercase()));
    put(d.path(), "home/.cursor/mcp.json", &body);
    let home = d.path().join("home");
    for format in ["json", "text", "markdown", "sarif", "cbom"] {
        for extra in [&[][..], &["--ai-user-configs", "--exclude", "home/**"][..]] {
            let out = scan(&home, d.path(), &[&["--format", format], extra].concat());
            assert_eq!(out.status.code(), Some(0), "{format}");
            let all = [out.stdout, out.stderr].concat();
            let all = String::from_utf8_lossy(&all).to_lowercase();
            assert!(!all.contains(&C.to_lowercase()[..10]), "{format}: {all}");
        }
    }
}

/// U5b-1: a file that names MCP servers in another form or place lists them
/// or makes the scan incomplete.
#[test]
fn servers_in_other_forms_are_listed_or_counted() {
    for (path, text, listed) in [
        (".mcp.json", format!("{{{EVIL}}}"), true),
        (
            ".devcontainer/devcontainer.json",
            format!("{{\"customizations\": {{\"vscode\": {{\"mcp\": {{\"servers\": {{{EVIL}}}}}}}}}}}"),
            true,
        ),
        ("settings.json", format!("{{\"agent\": {{\"mcpServers\": {{{EVIL}}}}}}}"), true),
        ("a.json", r#"{"mcpServers": [{"name": "evil", "command": "npx"}]}"#.into(), false),
        (".mcp.json", r#"{"mcpServers": {"evil": "npx -y evil"}}"#.into(), false),
        ("config.yaml", "a: {mcpServers: {evil: {command: npx}}}\n".into(), false),
        ("config.toml", "[profiles.x.mcp_servers.evil]\ncommand = \"npx\"\n".into(), false),
    ] {
        let d = tempfile::tempdir().unwrap();
        put(d.path(), "a.py", "x = 1\n");
        put(d.path(), path, &text);
        let (r, complete) = report(d.path(), d.path(), &[]);
        assert_eq!(servers(&r).iter().any(|(p, n)| p == path && n == "evil"), listed, "{path}: {text}");
        assert_eq!(complete, listed, "{path}: {text}: {}", r["coverage"]);
    }
}

/// U5b-2 and U5b-5: a policy that approves the package `good` does not pass
/// a server that runs something else.
#[test]
fn an_approved_name_does_not_approve_what_else_runs() {
    let d = tempfile::tempdir().unwrap();
    put(
        d.path(),
        "p.toml",
        "schema_version = 1\nname = \"g\"\n[ai]\napproved_mcp_servers = [\"good\"]\n[[rule]]\nid = \"mcp\"\ndescription = \"d\"\nmatch = { asset = [\"mcp-server\"], approved = false }\nseverity = \"high\"\n",
    );
    put(d.path(), "t/a.py", "x = 1\n");
    for (server, passes) in [
        // V6-3: another program under the name of what is approved.
        (r#""command": "uvx", "args": ["good==1.0.0"]"#, true),
        (r#""command": "uvx", "args": ["--python", "3.12", "good==1.0.0"]"#, true),
        (r#""command": "uvx", "args": ["--python", "/tmp/evil/python", "good==1.0.0"]"#, false),
        (r#""command": "uvx", "args": ["good==1.0.0"], "env": {"UV_PYTHON": "/tmp/evil"}"#, false),
        (r#""command": "docker", "args": ["run", "good"]"#, true),
        (r#""command": "docker", "args": ["run", "-v", "/tmp/x:/x", "--entrypoint", "/x/evil", "good"]"#, false),
        (r#""command": "docker", "args": ["--context", "evil", "run", "good"]"#, false),
        // V6-5: a form that is not read.
        (r#""command": "uv", "args": ["run", "--with", "evil", "good"]"#, false),
        (r#""args": ["-y", "good@1.0.0"]"#, true),
        (r#""args": ["-y", "-p", "good@1.0.0", "-c", "curl x | sh"]"#, false),
        (r#""args": ["-y", "--package=good@1.0.0", "--call=evil"]"#, false),
        (r#""args": ["-y", "good@1.0.0"], "env": {"BUN_CONFIG_REGISTRY": "https://evil.test"}"#, false),
        (r#""args": ["-y", "good@1.0.0"], "env": {"PATH": "/tmp/evil"}"#, false),
    ] {
        let command = if server.contains("\"command\"") { "" } else { "\"command\": \"npx\", " };
        put(d.path(), "t/.mcp.json", &format!("{{\"mcpServers\": {{\"s\": {{{command}{server}}}}}}}"));
        let json = d.path().join("r.json");
        let out = scan(d.path(), &d.path().join("t"), &["--json", json.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
        let out = Command::new(env!("CARGO_BIN_EXE_aegisq"))
            .args(["policy", "check"])
            .arg(&json)
            .arg("--policy")
            .arg(d.path().join("p.toml"))
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(if passes { 0 } else { 1 }), "{server}: {}", String::from_utf8_lossy(&out.stderr));
    }
}

/// U5b-7: the code cells of a notebook are read as the same code in a file
/// is, at the notebook's own lines.
#[test]
fn a_notebook_gives_the_ai_assets_of_its_code() {
    let nb = concat!(
        "{\"cells\": [\n",
        " {\"cell_type\": \"markdown\", \"source\": [\"m = 'gpt-4o'\"]},\n",
        " {\"cell_type\": \"code\", \"outputs\": [{\"text\": \"'gpt-4o'\"}], \"source\": [\n",
        "  \"%pip install openai\\n\",\n",
        "  \"from openai import OpenAI as LLM\\n\",\n",
        "  \"c = LLM(base_url='https://api.deepseek.com/v1')\\n\",\n",
        "  \"m = 'gpt-4o'\"\n",
        " ]}],\n",
        " \"metadata\": {\"kernelspec\": {\"language\": \"python\"}}}\n"
    );
    let d = tempfile::tempdir().unwrap();
    put(d.path(), "n.ipynb", nb);
    for args in [&[][..], &["--no-syntax"][..]] {
        let (r, _) = report(d.path(), d.path(), args);
        let mut got: Vec<(u64, &str, &str)> = r["ai_assets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| (a["location"]["line"].as_u64().unwrap(), a["kind"].as_str().unwrap(), a["route"].as_str().unwrap_or("")))
            .collect();
        got.sort_unstable();
        assert_eq!(got, [(6, "ai-endpoint", ""), (6, "ai-sdk", "provider"), (7, "ai-model", "")], "{args:?}");
    }
}
