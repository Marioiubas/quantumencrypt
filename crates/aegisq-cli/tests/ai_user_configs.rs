//! Per-user MCP client configurations: `aegisq scan --ai --ai-user-configs`
//! (docs/PLAN_2.0.md W1-09), behind the non-default `experimental-ai`
//! feature.
//!
//! * Without the flag, nothing outside the scanned tree is read: a fake
//!   HOME full of configurations changes nothing.
//! * With it, the fake HOME's configurations are found and reported as
//!   `~/...`; the absolute HOME path and the user name reach no output
//!   format (the canary), and neither do `env` or `headers` values,
//!   arguments, URL paths or the project paths of `~/.claude.json`.
//! * A symbolic link is not followed (a warning); a missing HOME is an
//!   error, never a silent empty inventory.

#![cfg(feature = "experimental-ai")]

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The marker every secret-bearing value of the fake HOME is built from.
const SECRET: &str = "WK3PZ8RT6YHQ5CND";
/// The fake user's name: the last component of the fake HOME.
const USER: &str = "qzuserMV2XB7LS";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn aegisq(home: Option<&Path>, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_aegisq"));
    c.args(args).current_dir(repo()).env("SOURCE_DATE_EPOCH", "1767225600").env_remove("HOME").env_remove("USERPROFILE");
    if let Some(h) = home {
        c.env("HOME", h).env("USERPROFILE", h);
    }
    c.output().expect("run aegisq")
}

fn ok(home: Option<&Path>, args: &[&str]) -> (String, String) {
    let out = aegisq(home, args);
    assert_eq!(out.status.code(), Some(0), "aegisq {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    (String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
}

fn put(home: &Path, rel: &str, text: &str) {
    let p = home.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

/// The location of the platform's VS Code user `mcp.json`, below HOME.
fn vscode_mcp() -> &'static str {
    if cfg!(target_os = "macos") {
        "Library/Application Support/Code/User/mcp.json"
    } else if cfg!(windows) {
        "AppData/Roaming/Code/User/mcp.json"
    } else {
        ".config/Code/User/mcp.json"
    }
}

/// A fake HOME under `dir`, named [`USER`], with configurations whose
/// every value names the home directory or carries [`SECRET`].
fn fake_home(dir: &Path) -> PathBuf {
    let home = dir.join("home").join(USER);
    let h = home.to_str().unwrap().replace('\\', "/");
    let s = SECRET;
    put(
        &home,
        ".claude.json",
        &format!(
            r#"{{
  "numStartups": 4,
  "oauthAccount": {{ "emailAddress": "{USER}@example.com" }},
  "projects": {{
    "{h}/src/app": {{
      "history": [{{ "display": "{s} {h}" }}],
      "mcpServers": {{
        "local-db": {{ "command": "{h}/bin/db-mcp", "args": ["--data", "{h}/{s}"], "env": {{ "DB_PASSWORD": "{s}{s}", "HOME_DIR": "{h}" }} }}
      }}
    }}
  }},
  "mcpServers": {{
    "gh": {{ "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github", "--token", "{s}"], "env": {{ "OPENAI_API_KEY": "{s}{s}" }} }}
  }}
}}"#
        ),
    );
    put(
        &home,
        ".cursor/mcp.json",
        &format!(
            r#"{{"mcpServers": {{"remote": {{"url": "https://{USER}:{s}@mcp.example.com/{USER}/{s}?t={s}#{s}",
  "headers": {{"Authorization": "Bearer sk-ant-api03-{s}{s}", "X-Home": "{h}"}}}}}}}}"#
        ),
    );
    put(
        &home,
        vscode_mcp(),
        &format!("// {USER}\n{{\"servers\": {{\"time\": {{\"type\": \"stdio\", \"command\": \"{h}/.local/bin/uvx\", \"args\": [\"mcp-server-time\"]}}}}}}\n"),
    );
    // Not a known location: never read.
    put(&home, "projects/notes/.mcp.json", r#"{"mcpServers": {"unlisted": {"command": "x"}}}"#);
    home
}

/// A scanned tree with nothing of AI in it, apart from the home directory.
fn plain_tree(dir: &Path) {
    put(dir, "main.py", "print('hello')\n");
}

/// Every output of one `--ai --ai-user-configs` scan: (name, text).
fn every_output(home: &Path, root: &Path, out: &Path) -> Vec<(String, String)> {
    let p = |n: &str| out.join(n).to_str().unwrap().to_string();
    let (text, stderr) = ok(
        Some(home),
        &[
            "scan",
            root.to_str().unwrap(),
            "--ai",
            "--ai-user-configs",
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
        ],
    );
    let mut outs = vec![("text".to_string(), text), ("stderr".to_string(), stderr)];
    for n in ["r.json", "r.sarif", "r.md", "r.cdx.json", "r.aibom.json", "r.feed.jsonl"] {
        outs.push((n.to_string(), std::fs::read_to_string(out.join(n)).unwrap()));
    }
    let report = p("r.json");
    for format in ["text", "json"] {
        let o = aegisq(None, &["diff", &report, &report, "--include-unchanged", "--format", format]);
        assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stderr));
        outs.push((format!("diff {format}"), String::from_utf8_lossy(&o.stdout).into_owned()));
    }
    let rules = repo().join("crates/aegisq-cli/tests/policy/ai-gate.toml");
    for format in ["text", "json", "sarif", "markdown"] {
        let o =
            aegisq(None, &["policy", "check", "--policy", rules.to_str().unwrap(), &report, "--as-of", "2027-01-01", "--format", format]);
        assert_eq!(o.status.code(), Some(1), "credentials are violations: {}", String::from_utf8_lossy(&o.stderr));
        outs.push((format!("policy check {format}"), String::from_utf8_lossy(&o.stdout).into_owned()));
    }
    outs
}

fn assets(report: &Value) -> Vec<(String, String, String)> {
    report["ai_assets"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|x| {
                    (
                        x["location"]["path"].as_str().unwrap().to_string(),
                        x["kind"].as_str().unwrap().to_string(),
                        x["name"].as_str().unwrap().to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn without_the_flag_nothing_outside_the_tree_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let home = fake_home(dir.path());
    // A broken known file would warn if it were read.
    put(&home, ".gemini/settings.json", "{\"mcpServers\": ");
    let tree = tempfile::tempdir().unwrap();
    plain_tree(tree.path());
    let (out, stderr) = ok(Some(&home), &["scan", tree.path().to_str().unwrap(), "--ai", "--format", "json"]);
    let r: Value = serde_json::from_str(&out).unwrap();
    assert!(assets(&r).is_empty(), "{:?}", assets(&r));
    let warnings = r["warnings"].to_string();
    assert!(!warnings.contains("~/") && !stderr.contains("--ai-user-configs"), "{warnings} {stderr}");
    // The same HOME is read with the flag: the test above means something.
    let (out, _) = ok(Some(&home), &["scan", tree.path().to_str().unwrap(), "--ai", "--ai-user-configs", "--format", "json"]);
    let r: Value = serde_json::from_str(&out).unwrap();
    assert!(!assets(&r).is_empty());
    assert!(r["warnings"].to_string().contains("~/.gemini/settings.json: MCP configuration is not valid JSON"));
}

#[test]
fn the_home_path_user_name_and_values_reach_no_output() {
    let dir = tempfile::tempdir().unwrap();
    let home = fake_home(dir.path());
    let tree = tempfile::tempdir().unwrap();
    plain_tree(tree.path());
    let out = tempfile::tempdir().unwrap();
    let outs = every_output(&home, tree.path(), out.path());
    let home_str = home.to_str().unwrap().to_string();
    let dir_str = dir.path().to_str().unwrap().to_string();
    for (name, text) in &outs {
        assert!(!text.contains(&home_str) && !text.contains(&dir_str), "{name} carries the home path");
        for marker in [SECRET, USER] {
            for i in 0..=marker.len() - 8 {
                assert!(!text.contains(&marker[i..i + 8]), "{name} carries {:?}", &marker[i..i + 8]);
            }
        }
    }
    // The configurations were read, and are reported under `~/`.
    let r: Value = serde_json::from_str(&outs.iter().find(|(n, _)| n == "r.json").unwrap().1).unwrap();
    let got = assets(&r);
    let vscode = format!("~/{}", vscode_mcp());
    for (path, kind, name) in [
        ("~/.claude.json", "mcp-server", "gh"),
        ("~/.claude.json", "ai-credential", "OPENAI_API_KEY"),
        ("~/.claude.json", "mcp-server", "local-db"),
        ("~/.claude.json", "ai-credential", "mcp-inline-env"),
        ("~/.cursor/mcp.json", "mcp-server", "remote"),
        ("~/.cursor/mcp.json", "ai-credential", "anthropic-api-key"),
        (vscode.as_str(), "mcp-server", "time"),
    ] {
        assert!(got.contains(&(path.into(), kind.into(), name.into())), "missing {path} {kind} {name} in {got:?}");
    }
    assert!(got.iter().all(|(p, _, _)| p.starts_with("~/")), "{got:?}");
    assert!(!got.iter().any(|(_, _, n)| n == "unlisted"), "{got:?}");
    // Only allow-listed fields: the command's base name, env names.
    let a = r["ai_assets"].as_array().unwrap();
    let db = a.iter().find(|x| x["name"] == "local-db").unwrap();
    assert_eq!(db["command"], "db-mcp");
    let time = a.iter().find(|x| x["name"] == "time").unwrap();
    assert_eq!(time["command"], "uvx");
    // The notice says what was read.
    let stderr = &outs.iter().find(|(n, _)| n == "stderr").unwrap().1;
    assert!(stderr.contains("--ai-user-configs reads per-user MCP client configurations"), "{stderr}");
}

#[cfg(unix)]
#[test]
fn a_symlinked_configuration_is_skipped_with_a_warning() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home").join(USER);
    let elsewhere = dir.path().join("elsewhere");
    put(&elsewhere, "mcp.json", r#"{"mcpServers": {"linked": {"command": "x"}}}"#);
    std::fs::create_dir_all(home.join(".cursor")).unwrap();
    std::os::unix::fs::symlink(elsewhere.join("mcp.json"), home.join(".cursor/mcp.json")).unwrap();
    let tree = tempfile::tempdir().unwrap();
    plain_tree(tree.path());
    let (out, _) = ok(Some(&home), &["scan", tree.path().to_str().unwrap(), "--ai", "--ai-user-configs", "--format", "json"]);
    let r: Value = serde_json::from_str(&out).unwrap();
    assert!(assets(&r).is_empty(), "{:?}", assets(&r));
    let w = r["warnings"].to_string();
    assert!(w.contains("~/.cursor/mcp.json: a symbolic link on its path is not followed"), "{w}");
    assert!(!w.contains(dir.path().to_str().unwrap()), "{w}");
}

#[test]
fn a_missing_home_or_a_missing_ai_flag_is_a_usage_error() {
    let tree = tempfile::tempdir().unwrap();
    plain_tree(tree.path());
    let t = tree.path().to_str().unwrap();
    let o = aegisq(None, &["scan", t, "--ai", "--ai-user-configs"]);
    assert_eq!(o.status.code(), Some(2), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("home directory is not known"));
    let o = aegisq(Some(Path::new("relative/home")), &["scan", t, "--ai", "--ai-user-configs"]);
    assert_eq!(o.status.code(), Some(2));
    let o = aegisq(None, &["scan", t, "--ai-user-configs"]);
    assert_eq!(o.status.code(), Some(2), "--ai-user-configs needs --ai");
    // --ai works with --image (W1-08b), but the image scan never reads the
    // home directory: the combination is refused rather than ignored.
    let home = fake_home(tree.path());
    let o = aegisq(Some(&home), &["scan", "--image", t, "--ai", "--ai-user-configs"]);
    assert_eq!(o.status.code(), Some(2), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("--ai-user-configs"), "{}", String::from_utf8_lossy(&o.stderr));
}

#[test]
fn a_home_inside_the_scanned_tree_is_reported_once() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home").join(USER);
    put(&home, ".cursor/mcp.json", r#"{"mcpServers": {"s": {"command": "x"}}}"#);
    let (out, _) = ok(Some(&home), &["scan", home.to_str().unwrap(), "--ai", "--ai-user-configs", "--format", "json"]);
    let r: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(assets(&r), [(".cursor/mcp.json".to_string(), "mcp-server".to_string(), "s".to_string())]);
}
