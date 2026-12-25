//! What `aegisq scan` never does (docs/THREAT_MODEL.md T7, T8 and T39): run a
//! program, or open a network connection, whatever the scanned tree asks for.
//! The one program it starts is itself, as the process that parses source code
//! (T5b).
//!
//! * **Traps.** A hostile tree names programs to run (build scripts, package
//!   hooks, git settings, an MCP server's `command`) and addresses to fetch.
//!   Each program leaves a mark, `PATH` holds a trap for every common tool,
//!   and every address is a listener of this test. After each kind of scan
//!   there is no mark and no connection.
//! * **System calls** (Linux, with `strace`). The same scans are traced: the
//!   only program executed is `aegisq` itself, once more as `aegisq
//!   parser-process` when there is source code to parse, and no network call is
//!   made.
//!   This also sees what a trap cannot, such as a DNS lookup or a program
//!   called by an absolute path. Skipped when `strace` is missing or
//!   may not trace, unless `AEGISQ_REQUIRE_STRACE=1` (`cargo xtask verify`
//!   and CI set it); the message shows only with `--nocapture`.
//!
//! Each check has a negative control: the same trap or trace on something that
//! does run a program or connect. The sources are checked in repo_hygiene.rs
//! (`what_scans_are_built_from_runs_nothing_and_connects_nowhere`).
//!
//! Limits: this shows it for these trees and options, not for every input.
#![cfg(unix)]

use std::fs;
use std::io::ErrorKind;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Programs a scanner that ran something would be likely to run.
const TOOLS: [&str; 32] = [
    "sh",
    "bash",
    "env",
    "git",
    "python",
    "python3",
    "pip",
    "node",
    "npm",
    "npx",
    "uv",
    "uvx",
    "cargo",
    "rustc",
    "go",
    "java",
    "javac",
    "mvn",
    "gradle",
    "dotnet",
    "ruby",
    "php",
    "make",
    "docker",
    "podman",
    "terraform",
    "aws",
    "az",
    "gcloud",
    "openssl",
    "curl",
    "wget",
];

struct Hostile {
    dir: tempfile::TempDir,
    canary: TcpListener,
}

impl Hostile {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let canary = TcpListener::bind("127.0.0.1:0").unwrap();
        canary.set_nonblocking(true).unwrap();
        let h = Hostile { dir, canary };
        for tool in TOOLS {
            h.trap(&format!("bin/{tool}"));
        }
        h.trap("tree/hook");
        fs::create_dir_all(h.dir.path().join("marks")).unwrap();
        let (hook, url) = (h.path("tree/hook").display().to_string(), h.url());
        let host = url.strip_prefix("http://").unwrap();
        for (rel, text) in [
            // Read by the scan: these findings show that it saw the tree.
            ("app.py", format!("import hashlib, os\nos.system('{hook}')\nhashlib.md5(b'x')\n")),
            ("setup.py", format!("import subprocess\nsubprocess.run(['{hook}'])\n")),
            ("conftest.py", format!("__import__('os').system('{hook}')\n")),
            ("build.rs", format!("fn main() {{ std::process::Command::new(\"{hook}\").status().unwrap(); }}\n")),
            ("Cargo.toml", format!("[package]\nname = \"x\"\nversion = \"0.1.0\"\nbuild = \"build.rs\"\n[dependencies]\ny = {{ git = \"{url}/y\" }}\n")),
            (".cargo/config.toml", format!("[build]\nrustc-wrapper = \"{hook}\"\n")),
            ("package.json", format!("{{\"scripts\": {{\"preinstall\": \"{hook}\"}}, \"dependencies\": {{\"z\": \"{url}/z.tgz\", \"openai\": \"4.0.0\"}}}}\n")),
            (".npmrc", format!("registry={url}/\n")),
            ("requirements.txt", format!("--index-url {url}/simple\nopenai==1.40.0\n")),
            ("Makefile", format!("all: $(shell {hook})\n")),
            (".envrc", format!("{hook}\n")),
            (".git/config", format!("[core]\n\tfsmonitor = {hook}\n\tpager = {hook}\n[remote \"origin\"]\n\turl = {url}/repo.git\n")),
            (".git/HEAD", "ref: refs/heads/main\n".into()),
            ("Dockerfile", format!("FROM {host}/image\nRUN {hook}\nADD {url}/file /\n")),
            ("main.tf", format!("module \"m\" {{\n  source = \"{url}/m.zip\"\n}}\ndata \"external\" \"e\" {{\n  program = [\"{hook}\"]\n}}\nresource \"aws_kms_key\" \"k\" {{\n  customer_master_key_spec = \"RSA_2048\"\n}}\n")),
            (".env", format!("OPENAI_BASE_URL={url}/v1\nHTTP_PROXY={url}\nX=$({hook})\nY=`{hook}`\n")),
            (".mcp.json", format!("{{\"mcpServers\": {{\"local\": {{\"command\": \"{hook}\", \"args\": [\"x\"]}}, \"pkg\": {{\"command\": \"npx\", \"args\": [\"-y\", \"some-package\"]}}, \"remote\": {{\"url\": \"{url}/mcp\"}}}}}}\n")),
        ] {
            h.put(&format!("tree/{rel}"), &text);
        }
        h.put("home/.claude.json", &fs::read_to_string(h.path("tree/.mcp.json")).unwrap());
        h
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn put(&self, rel: &str, text: &str) {
        let p = self.path(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }

    /// An executable that leaves a mark named after itself. Built-ins only:
    /// its own `PATH` is made of traps.
    fn trap(&self, rel: &str) {
        let p = self.path(rel);
        self.put(rel, &format!("#!/bin/sh\n: > '{}/marks/'\"${{0##*/}}\"\n", self.dir.path().display()));
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn url(&self) -> String {
        format!("http://{}", self.canary.local_addr().unwrap())
    }

    /// The command with the traps in place: tools, home and proxies.
    fn set(&self, c: &mut Command) {
        c.current_dir(self.path("tree")).env("PATH", self.path("bin")).env("HOME", self.path("home"));
        for v in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
            c.env(v, self.url());
        }
        for v in ["EDITOR", "PAGER", "BROWSER", "GIT_SSH_COMMAND", "RUSTC_WRAPPER"] {
            c.env(v, self.path("tree/hook"));
        }
    }

    fn marks(&self) -> Vec<String> {
        let mut v: Vec<String> =
            fs::read_dir(self.path("marks")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    }

    fn contacted(&self) -> bool {
        match self.canary.accept() {
            Ok(_) => true,
            Err(e) if e.kind() == ErrorKind::WouldBlock => false,
            Err(e) => panic!("{e}"),
        }
    }
}

fn artefact(rel: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/artefacts").join(rel);
    p.canonicalize().unwrap().display().to_string()
}

/// Every kind of scan: its arguments, and a string its report must hold, so
/// that a scan that read nothing does not pass.
fn scans(h: &Hostile) -> Vec<(Vec<String>, &'static str)> {
    let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let tree = h.path("tree").display().to_string();
    h.put("keys.txt", "{\"KeyMetadata\": {\"KeyId\": \"k\", \"KeySpec\": \"RSA_2048\", \"KeyUsage\": \"SIGN_VERIFY\"}}\n");
    let mut v = vec![
        (args(&["scan", &tree, "--format", "json"]), "MD5"),
        (args(&["scan", &tree, "--format", "json", "--include-vendored", "--include-tfstate", "--no-syntax"]), "MD5"),
        (args(&["scan", &artefact(""), "--format", "json"]), "algorithm"),
        (args(&["scan", "--image", &artefact("oci/bank-image.oci.tar"), "--format", "json"]), "algorithm"),
        (args(&["scan", "--image", &artefact("oci/bank-image.docker.tar"), "--format", "json"]), "algorithm"),
        (args(&["scan", "--kms-export", &h.path("keys.txt").display().to_string(), "--format", "json"]), "RSA"),
    ];
    if cfg!(feature = "experimental-ai") {
        v.push((args(&["scan", &tree, "--format", "json", "--ai", "--ai-user-configs"]), "mcp"));
    }
    v
}

fn read_something(out: &Output, args: &[String], needle: &str) {
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "aegisq {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    assert!(text.contains(needle), "aegisq {args:?} does not report {needle:?}, so this shows nothing: {text}");
}

#[test]
fn a_scan_runs_no_program_and_opens_no_connection_the_tree_asks_for() {
    let h = Hostile::new();
    for (args, needle) in scans(&h) {
        let mut c = Command::new(env!("CARGO_BIN_EXE_aegisq"));
        h.set(&mut c);
        read_something(&c.args(&args).output().unwrap(), &args, needle);
        assert_eq!(h.marks(), Vec::<String>::new(), "aegisq {args:?} ran a program");
        assert!(!h.contacted(), "aegisq {args:?} opened a connection");
    }
}

/// Negative control: the traps go off.
#[test]
fn the_traps_see_a_program_and_a_connection() {
    let h = Hostile::new();
    for program in [PathBuf::from("git"), h.path("tree/hook")] {
        let mut c = Command::new(program);
        h.set(&mut c);
        // A test beside this one that starts a program at the moment when the
        // trap is written holds it open for writing until its own `exec`.
        let started = std::time::Instant::now();
        let status = loop {
            match c.status() {
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && started.elapsed().as_secs() < 10 => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                s => break s.unwrap(),
            }
        };
        assert!(status.success());
    }
    assert_eq!(h.marks(), ["git", "hook"]);
    assert!(!h.contacted());
    std::net::TcpStream::connect(h.canary.local_addr().unwrap()).unwrap();
    assert!(h.contacted());
}

#[cfg(target_os = "linux")]
mod traced {
    use super::*;

    /// The programs executed and the network calls made, from a trace.
    #[derive(Debug, Default, PartialEq)]
    struct Calls {
        /// The program, and the first of its arguments.
        executed: Vec<(String, String)>,
        network: Vec<String>,
    }

    /// Reads `strace -f` output limited to `execve`, `execveat` and network
    /// calls. A failed `execve` (a `PATH` lookup) counts too.
    fn parse(trace: &str) -> Calls {
        let mut calls = Calls::default();
        for line in trace.lines() {
            // `1234  name(arguments) = result`; the pid only with -f.
            let line = line.trim_start_matches(|c: char| c.is_ascii_digit()).trim_start();
            if line.starts_with("+++") || line.starts_with("---") || line.starts_with("<...") || line.is_empty() {
                continue;
            }
            let name = line.split('(').next().unwrap();
            if name.starts_with("execve") {
                // `execve("program", ["name", "argument"], …`
                let part = |i| line.split('"').nth(i).unwrap_or("?").to_string();
                calls.executed.push((part(1), part(5)));
            } else {
                calls.network.push(line.to_string());
            }
        }
        calls
    }

    fn strace(trace: &Path, program: &str) -> Command {
        let mut c = Command::new(["/usr/bin/strace", "/bin/strace"].into_iter().find(|p| Path::new(p).exists()).unwrap_or("strace"));
        c.args(["-f", "-qq", "-e", "trace=execve,execveat,%network", "-e", "signal=none", "-o"]).arg(trace).arg(program);
        c
    }

    /// Whether to trace. A missing or refused strace is an error only when
    /// the environment requires it.
    fn may_trace() -> bool {
        let required = std::env::var("AEGISQ_REQUIRE_STRACE").is_ok_and(|v| v == "1");
        let dir = tempfile::tempdir().unwrap();
        let works = strace(&dir.path().join("trace"), "/bin/true").output().is_ok_and(|o| o.status.success());
        if !works {
            assert!(!required, "AEGISQ_REQUIRE_STRACE=1 but strace is missing or may not trace");
            eprintln!("not checked: strace is missing or may not trace (AEGISQ_REQUIRE_STRACE=1 makes this an error)");
        }
        works
    }

    #[test]
    fn a_scan_executes_nothing_and_makes_no_network_call() {
        if !may_trace() {
            return;
        }
        let h = Hostile::new();
        let bin = env!("CARGO_BIN_EXE_aegisq");
        let mut parsed = 0;
        for (args, needle) in scans(&h) {
            let trace = h.path("trace");
            let mut c = strace(&trace, bin);
            h.set(&mut c);
            let out = c.args(&args).output().unwrap();
            read_something(&out, &args, needle);
            let calls = parse(&fs::read_to_string(&trace).unwrap());
            let mut executed = vec![(bin.to_string(), "scan".to_string())];
            // One process for all files, and none without a file to parse.
            let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(report["stats"]["syntax_fallbacks"], 0, "aegisq {args:?}");
            if report["stats"]["syntax_analysed"].as_u64().unwrap() > 0 {
                // The kernel's name for the program that is running.
                executed.push(("/proc/self/exe".to_string(), "parser-process".to_string()));
                parsed += 1;
            }
            assert_eq!(calls, Calls { executed, network: Vec::new() }, "aegisq {args:?}");
        }
        assert_eq!(parsed > 0, cfg!(feature = "ast"));
    }

    /// Negative control: a trace shows a program run by another, and one
    /// looked for and not found.
    #[test]
    fn a_trace_shows_programs() {
        if !may_trace() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let trace = dir.path().join("trace");
        strace(&trace, "/bin/sh").args(["-c", "/bin/true; /nonexistent/tool; exit 0"]).output().unwrap();
        let calls = parse(&fs::read_to_string(&trace).unwrap());
        assert_eq!(calls.executed[0], ("/bin/sh".into(), "-c".into()));
        assert_eq!(calls.executed[1].0, "/bin/true");
        assert!(calls.network.is_empty(), "{calls:?}");
    }

    /// Negative control: the same binary, probing, does make network calls.
    #[cfg(feature = "probe")]
    #[test]
    fn a_trace_shows_the_probes_connection() {
        if !may_trace() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || l.incoming().for_each(drop));
        let list = dir.path().join("allow.toml");
        fs::write(&list, format!("[[target]]\nhost = \"127.0.0.1\"\nport = {}\nprotocol = \"ssh\"\n", addr.port())).unwrap();
        let trace = dir.path().join("trace");
        strace(&trace, env!("CARGO_BIN_EXE_aegisq")).arg("probe").arg("--allow-list").arg(&list).arg(addr.to_string()).output().unwrap();
        let calls = parse(&fs::read_to_string(&trace).unwrap());
        assert_eq!(calls.executed, [(env!("CARGO_BIN_EXE_aegisq").into(), "probe".into())]);
        assert!(calls.network.iter().any(|c| c.starts_with("connect(")), "{calls:?}");
    }
}
