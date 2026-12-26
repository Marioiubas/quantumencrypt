//! Repository hygiene checks that keep the supply-chain and safety rules from
//! drifting: `#![forbid(unsafe_code)]` in every crate root, third-party
//! GitHub Actions pinned by commit SHA, `--locked` on cargo calls in CI and
//! scripts/verify.sh, vendored CycloneDX schemas listed in SHA256SUMS, and a
//! single checkout script shared by the composite action and ci.yml.
//!
//! These read files only; they never touch the network.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().expect("repository root")
}

fn read(rel: &str) -> String {
    let path = repo_root().join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Workspace members, read from the `members = [...]` list of the root Cargo.toml.
fn workspace_members() -> Vec<String> {
    let manifest = read("Cargo.toml");
    let start = manifest.find("members = [").expect("workspace members list");
    let rest = &manifest[start..];
    let end = rest.find(']').expect("end of members list");
    let members: Vec<String> = rest[..end].split('"').enumerate().filter(|(i, _)| i % 2 == 1).map(|(_, s)| s.to_string()).collect();
    assert!(!members.is_empty(), "no workspace members found");
    members
}

/// src/lib.rs, src/main.rs and src/bin/*.rs of a package, whichever exist.
fn crate_roots(member: &str) -> Vec<PathBuf> {
    let src = repo_root().join(member).join("src");
    let mut roots: Vec<PathBuf> = ["lib.rs", "main.rs"].iter().map(|f| src.join(f)).filter(|p| p.is_file()).collect();
    if let Ok(entries) = fs::read_dir(src.join("bin")) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "rs") {
                roots.push(path);
            } else if path.join("main.rs").is_file() {
                roots.push(path.join("main.rs"));
            }
        }
    }
    roots
}

fn forbids_unsafe(source: &str) -> bool {
    source.lines().map(str::trim).any(|l| l == "#![forbid(unsafe_code)]")
}

#[test]
fn forbid_unsafe_detector_sees_only_the_inner_attribute() {
    assert!(forbids_unsafe("//! doc\n\n#![forbid(unsafe_code)]\n\npub mod a;\n"));
    // A comment, a string or an outer attribute does not count.
    assert!(!forbids_unsafe("// #![forbid(unsafe_code)] is missing\npub mod a;\n"));
    assert!(!forbids_unsafe("const S: &str = \"#![forbid(unsafe_code)]\";\n"));
    assert!(!forbids_unsafe("#[forbid(unsafe_code)]\nfn f() {}\n"));
    assert!(!forbids_unsafe("#![deny(unsafe_code)]\n"));
}

#[test]
fn every_crate_root_forbids_unsafe_code() {
    let mut missing = Vec::new();
    let mut checked = 0;
    for member in workspace_members() {
        let roots = crate_roots(&member);
        assert!(!roots.is_empty(), "{member} has no crate root");
        for root in roots {
            checked += 1;
            let source = fs::read_to_string(&root).expect("crate root");
            if !forbids_unsafe(&source) {
                missing.push(root.display().to_string());
            }
        }
    }
    assert!(checked >= 7, "expected at least 7 crate roots, found {checked}");
    assert!(missing.is_empty(), "crate roots without #![forbid(unsafe_code)]: {missing:#?}");
}

/// The action reference of a `uses:` line, if the line is one.
fn uses_ref(line: &str) -> Option<&str> {
    let t = line.trim_start().trim_start_matches("- ").trim_start();
    let value = t.strip_prefix("uses:")?.trim();
    let value = value.split(" #").next().unwrap_or(value).trim();
    Some(value.trim_matches(|c| c == '"' || c == '\''))
}

/// Local actions (`./...`) need no pin; anything else must name a full
/// 40-hex (SHA-1) or 64-hex (SHA-256) commit.
fn pinned(action: &str) -> bool {
    if action.starts_with("./") {
        return true;
    }
    match action.rsplit_once('@') {
        Some((_, rev)) => (rev.len() == 40 || rev.len() == 64) && rev.bytes().all(|b| b.is_ascii_hexdigit()),
        None => false,
    }
}

#[test]
fn pin_detector_accepts_only_full_commit_shas() {
    assert_eq!(uses_ref("      - uses: actions/setup-go@v5"), Some("actions/setup-go@v5"));
    assert!(!pinned("actions/setup-go@v5"));
    assert!(!pinned("dtolnay/rust-toolchain@stable"));
    assert!(!pinned("actions/setup-go@40f1582b"));
    assert!(!pinned("actions/setup-go"));
    assert!(pinned("actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff"));
    assert!(pinned(&format!("owner/repo/path@{}", "a".repeat(64))));
    assert!(pinned("./.github/actions/checkout-sha256"));
    assert_eq!(
        uses_ref("        uses: actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff # v5.6.0"),
        Some("actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff")
    );
    assert_eq!(uses_ref("      # uses: something@v1"), None);
}

fn workflow_files() -> Vec<PathBuf> {
    let root = repo_root();
    let mut files = Vec::new();
    for entry in fs::read_dir(root.join(".github/workflows")).expect("workflows dir").flatten() {
        let p = entry.path();
        if p.extension().is_some_and(|e| e == "yml" || e == "yaml") {
            files.push(p);
        }
    }
    for entry in fs::read_dir(root.join(".github/actions")).expect("actions dir").flatten() {
        for name in ["action.yml", "action.yaml"] {
            let p = entry.path().join(name);
            if p.is_file() {
                files.push(p);
            }
        }
    }
    files
}

#[test]
fn every_third_party_action_is_pinned_by_commit_sha() {
    let mut unpinned = Vec::new();
    let mut seen = 0;
    for file in workflow_files() {
        let text = fs::read_to_string(&file).unwrap();
        for (n, line) in text.lines().enumerate() {
            if line.trim_start().starts_with('#') {
                continue;
            }
            if let Some(action) = uses_ref(line) {
                seen += 1;
                if !pinned(action) {
                    unpinned.push(format!("{}:{}: {action}", file.display(), n + 1));
                }
            }
        }
    }
    assert!(seen > 0, "no `uses:` lines found");
    assert!(unpinned.is_empty(), "actions not pinned by a full commit SHA: {unpinned:#?}");
}

/// Lines that pick a runner which is not one of GitHub's own: `runs-on:` or a
/// matrix `runner:` whose value is not a hosted label. An expression other
/// than `${{ matrix.runner }}` can name anything (a repository variable, an
/// input), so it is refused too.
fn foreign_runners(text: &str) -> Vec<String> {
    let hosted = |v: &str| ["ubuntu-", "macos-", "windows-"].iter().any(|p| v.starts_with(p)) && !v.contains(char::is_whitespace);
    text.lines()
        .map(|l| l.split(" #").next().unwrap_or(l).trim().trim_start_matches("- ").trim())
        .filter(|l| !l.starts_with('#'))
        .filter(|l| match (l.strip_prefix("runs-on:"), l.strip_prefix("runner:")) {
            (Some(v), _) => !hosted(v.trim()) && v.trim() != "${{ matrix.runner }}",
            (_, Some(v)) => !hosted(v.trim()),
            _ => l.contains("self-hosted"),
        })
        .map(str::to_string)
        .collect()
}

#[test]
fn foreign_runner_detector() {
    for ok in [
        "runs-on: ubuntu-latest",
        "  runs-on: ubuntu-24.04 # pinned",
        "runs-on: ${{ matrix.runner }}",
        "- runner: macos-15",
        "# self-hosted",
    ] {
        assert!(foreign_runners(ok).is_empty(), "{ok}");
    }
    for bad in [
        "runs-on: self-hosted",
        "runs-on: [self-hosted, linux]",
        "runs-on: ${{ vars.AEGISQ_RUNNER || 'ubuntu-latest' }}",
        "runs-on: ${{ inputs.runner }}",
        "runs-on:",
        "- runner: my-mac",
        "labels: self-hosted",
    ] {
        assert_eq!(foreign_runners(bad).len(), 1, "{bad}");
    }
}

/// The repository is public and ci.yml runs on pull requests: on a runner of
/// the owner's, anyone's pull request would run its code there.
#[test]
fn every_job_runs_on_a_github_hosted_runner() {
    let mut jobs = 0;
    for path in workflow_files() {
        let text = fs::read_to_string(&path).unwrap();
        jobs += text.matches("runs-on:").count();
        let bad = foreign_runners(&text);
        assert!(bad.is_empty(), "{}: not a GitHub-hosted runner: {bad:?}", path.display());
    }
    assert!(jobs >= 10, "only {jobs} jobs found");
}

/// Logical command lines (with `\` continuations joined) that run cargo.
fn cargo_calls(text: &str) -> Vec<String> {
    let mut joined = Vec::new();
    let mut current = String::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(body) = t.strip_suffix('\\') {
            current.push_str(body);
            current.push(' ');
            continue;
        }
        current.push_str(t);
        joined.push(std::mem::take(&mut current));
    }
    joined
        .into_iter()
        .filter(|l| !l.starts_with('#') && !l.starts_with("//"))
        .filter_map(|l| {
            let i = l.find("cargo ")?;
            // `cargo` as a word, not part of another word or a path.
            let before = l[..i].chars().last();
            if before.is_some_and(|c| c.is_alphanumeric() || c == '-' || c == '_' || c == '/') {
                return None;
            }
            Some(l[i..].to_string())
        })
        .collect()
}

/// cargo subcommands that resolve the dependency graph and so take `--locked`.
fn needs_locked(call: &str) -> bool {
    let mut words = call.split_whitespace().skip(1).skip_while(|w| w.starts_with('+'));
    matches!(words.next(), Some("build" | "check" | "clippy" | "test" | "run" | "tree" | "deny" | "metadata" | "doc"))
}

#[test]
fn locked_detector() {
    let calls =
        cargo_calls("  - run: cargo clippy --all-targets \\\n      --locked -- -D warnings\n  # cargo test\n  cargo fmt --all --check\n");
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert!(needs_locked(&calls[0]) && calls[0].contains("--locked"));
    assert!(!needs_locked(&calls[1]));
    assert!(needs_locked("cargo +1.90 check --workspace"));
    assert!(!needs_locked("cargo-deny --version"));
}

#[test]
fn every_cargo_call_in_ci_and_verify_is_locked() {
    let mut unlocked = Vec::new();
    // The local gates are `cargo xtask verify` (xtask/src/verify.rs), each
    // gate a command line in a string literal; scripts/verify.sh is its shim.
    for rel in [".github/workflows/ci.yml", "xtask/src/verify.rs", "scripts/verify.sh"] {
        let text = read(rel);
        // The gates, not the parser's unit tests.
        let text = text.split("#[cfg(test)]").next().unwrap();
        let calls = cargo_calls(text);
        assert!(!calls.is_empty(), "{rel}: no cargo calls found");
        for call in calls {
            if needs_locked(&call) && !call.split_whitespace().any(|w| w.trim_end_matches([')', ';', '"', '\'', '?', ',']) == "--locked") {
                unlocked.push(format!("{rel}: {call}"));
            }
        }
    }
    assert!(unlocked.is_empty(), "cargo calls without --locked: {unlocked:#?}");
}

#[test]
fn verify_sh_is_a_shim_for_cargo_xtask_verify() {
    let shim = read("scripts/verify.sh");
    let code: Vec<&str> = shim.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')).collect();
    assert_eq!(
        code,
        ["set -euo pipefail", "cd \"$(dirname \"$0\")/..\"", "exec cargo run --locked -q -p xtask -- verify \"$@\""],
        "scripts/verify.sh must only hand over to `cargo xtask verify`"
    );
}

#[test]
fn verify_mirrors_the_ci_gates() {
    let verify = read("xtask/src/verify.rs");
    let ci = read(".github/workflows/ci.yml");
    for needle in [
        "cargo fmt --all --check",
        "gofmt -l",
        "go vet",
        "--no-default-features",
        "AEGISQ_REQUIRE_INTEROP",
        "AEGISQ_REQUIRE_STRACE",
        "cargo tree -p aegisq-cli --no-default-features",
        "--features aegisq-cli/experimental-signing",
        "cargo tree -p aegisq-cli --no-default-features --features experimental-signing",
        "+1.90",
        "cargo deny",
        "cargo test --locked --manifest-path tools/providers/libcrux-pq/Cargo.toml",
        "--config tools/providers/libcrux-pq/deny.toml",
        "cargo test --locked -p xtask",
        "cargo test --locked --manifest-path vendor/hcl-edit/Cargo.toml",
        "cargo xtask validate-cbom",
        "cargo xtask validate-report",
        "cargo xtask policy-packs",
        "policy check --policy crates/aegisq-cli/tests/policy/archive-key-transport.toml",
        "cargo xtask review-gates",
        "cargo xtask acvp-vectors fetch --out",
        "cargo xtask openssl-build",
        "interop_openssl",
        "cargo xtask openssl-harness --sanitize",
        "openssl35_kat",
        "cargo xtask openssl-report",
        "cargo xtask fuzz-targets --self-test",
        "cargo xtask synth-repo measure --aegisq",
        "cargo xtask corpus fetch",
        "cargo xtask corpus --manifest tests/corpus/AI_MANIFEST.toml fetch",
        "cargo xtask corpus-eval --aegisq target/release/aegisq",
        "cargo xtask corpus-eval-ai --aegisq target/release/aegisq",
        "--lines 50000 --max-seconds 60 --max-rss-mib 512",
    ] {
        assert!(verify.contains(needle), "xtask/src/verify.rs lacks `{needle}`");
        assert!(ci.contains(needle), "ci.yml lacks `{needle}`");
    }
    for job in ["lint:", "test:", "pure-rust:", "msrv:", "deny:", "cbom:", "acvp-full:", "interop-openssl35:"] {
        assert!(ci.lines().any(|l| l.trim_end() == format!("  {job}")), "ci.yml has no `{job}` job");
    }
}

/// Every file below `dir`, as paths relative to `root`.
fn files_below(root: &Path, dir: &Path, out: &mut Vec<String>) {
    for e in fs::read_dir(dir).unwrap().flatten() {
        let kind = e.file_type().unwrap();
        if kind.is_dir() {
            files_below(root, &e.path(), out);
        } else {
            assert!(kind.is_file(), "{} is neither a file nor a directory", e.path().display());
            out.push(e.path().strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/"));
        }
    }
}

#[test]
fn vendored_crates_differ_from_upstream_only_where_the_readme_says() {
    let vendor = repo_root().join("vendor");
    let upstream: BTreeMap<String, String> = read("vendor/UPSTREAM.sha256")
        .lines()
        .map(|l| {
            let (hash, name) = l.split_once("  ").expect("`<sha256>  <file>` lines");
            (name.to_string(), hash.to_string())
        })
        .collect();
    let mut present = Vec::new();
    files_below(&vendor, &vendor, &mut present);
    let mut differs: Vec<String> = Vec::new();
    for f in &present {
        let hash: String = Sha256::digest(fs::read(vendor.join(f)).unwrap()).iter().map(|b| format!("{b:02x}")).collect();
        match upstream.get(f) {
            Some(h) if *h == hash => {}
            Some(_) => differs.push(format!("changed {f}")),
            None => differs.push(format!("added {f}")),
        }
    }
    differs.extend(upstream.keys().filter(|f| !present.contains(f)).map(|f| format!("missing {f}")));
    differs.sort();
    assert_eq!(
        differs,
        [
            "added README.md",
            "added UPSTREAM.sha256",
            "added hcl-edit/rustfmt.toml",
            "changed hcl-edit/src/parser/expr.rs",
            "changed hcl-edit/src/parser/nesting.rs",
            "changed hcl-edit/src/parser/template.rs"
        ],
        "vendor/ must be the published crate and the changes vendor/README.md names"
    );
    // The fuzz targets are built from the same copy.
    for manifest in ["Cargo.toml", "fuzz/Cargo.toml"] {
        assert!(read(manifest).contains("vendor/hcl-edit\" }"), "{manifest} does not use vendor/hcl-edit");
    }
}

#[test]
fn vendored_cyclonedx_schemas_are_listed_in_sha256sums() {
    let dir = repo_root().join("schemas/cyclonedx");
    let sums = read("schemas/cyclonedx/SHA256SUMS");
    let mut listed: Vec<String> = sums
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let (hash, name) = l.split_once("  ").expect("`<sha256>  <file>` lines");
            assert!(hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()), "bad hash in {l}");
            name.to_string()
        })
        .collect();
    listed.sort();
    let mut present: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".json"))
        .collect();
    present.sort();
    assert_eq!(listed, ["bom-1.6.schema.json", "jsf-0.82.schema.json", "spdx.schema.json"]);
    assert_eq!(present, listed, "every vendored schema must be listed in SHA256SUMS");
}

#[test]
fn validators_never_fetch() {
    // The schema validators and the policy-pack check are xtask commands
    // (xtask/src/). No network API in their source, and jsonschema without
    // its default features, which are the HTTP and file reference resolvers.
    for rel in ["xtask/src/validate_cbom.rs", "xtask/src/validate_report.rs", "xtask/src/policy_packs.rs", "xtask/src/common.rs"] {
        let full = read(rel);
        // The code itself, not its unit tests (which name the banned APIs).
        let source = full.split("#[cfg(test)]").next().unwrap_or(&full);
        for banned in ["std::net", "TcpStream", "UdpSocket", "reqwest", "ureq", "hyper", "/master/"] {
            assert!(!source.contains(banned), "{rel} mentions `{banned}`");
        }
        if rel != "xtask/src/common.rs" {
            assert!(source.contains(".offline()"), "{rel} builds a validator without .offline()");
        }
    }
    let manifest = read("Cargo.toml");
    let line = manifest.lines().find(|l| l.starts_with("jsonschema =")).expect("jsonschema in [workspace.dependencies]");
    assert!(line.contains("default-features = false"), "jsonschema must not enable its resolvers: {line}");
    let xtask = read("xtask/Cargo.toml");
    assert!(!xtask.contains("features"), "xtask must not turn jsonschema features back on:\n{xtask}");
}

/// The `.rs` files below `dir`, with their text up to the unit tests and
/// without comment lines.
fn product_sources(dir: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut stack = vec![repo_root().join(dir)];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|e| e == "rs") {
                out.push((p.strip_prefix(repo_root()).unwrap().display().to_string(), without_tests(&fs::read_to_string(&p).unwrap())));
            }
        }
    }
    out
}

/// `source` without its comment lines and its trailing unit-test module.
fn without_tests(source: &str) -> String {
    let end = source.find("\n#[cfg(test)]\nmod ").or_else(|| source.find("\n#[cfg(all(test")).unwrap_or(source.len());
    source[..end].lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n")
}

/// The names in `source` that run a program, load code or use the network.
fn runs_or_connects(source: &str) -> Vec<&'static str> {
    let banned = [
        "process::Command",
        "Command::new",
        "CommandExt",
        "posix_spawn",
        "libc::exec",
        "libc::fork",
        "libc::vfork",
        "libc::system",
        "libc::popen",
        "libc::dlopen",
        "libloading",
        "std::net",
        "cap_std::net",
        "TcpStream",
        "TcpListener",
        "UdpSocket",
        "UnixStream",
        "UnixDatagram",
        "ToSocketAddrs",
        "libc::socket",
        "libc::connect",
        "libc::getaddrinfo",
    ];
    banned.into_iter().filter(|b| source.contains(b)).collect()
}

#[test]
fn the_run_and_connect_detector() {
    for bad in ["use std::process::Command;", "let s = std::net::TcpStream::connect(a);", "libc::execvp(p, a)", "cap_std::net::Pool::new()"]
    {
        assert!(!runs_or_connects(bad).is_empty(), "{bad}");
    }
    assert!(runs_or_connects("std::process::exit(2)").is_empty());
    let source = "// std::net\nfn f() {}\n#[cfg(test)]\nmod tests { use std::process::Command; }\n";
    assert!(runs_or_connects(&without_tests(source)).is_empty());
    // A test-only item in the middle does not hide the code after it.
    let source = "\n#[cfg(test)]\nfn helper() {}\nfn f() { std::net::TcpStream::connect(a); }\n";
    assert!(!runs_or_connects(&without_tests(source)).is_empty());
}

/// THREAT_MODEL T7, T8 and T39: the crates and command a scan is built from
/// name nothing that runs a program, loads code or uses the network. The one
/// exception is `ast/process.rs`, which starts the program that the caller
/// names; the command names only itself (T5b). The behaviour is tested in nothing_runs.rs. Dependencies are outside this
/// check, except that none of these crates may depend on the probe or on a
/// network library directly.
#[test]
fn what_scans_are_built_from_runs_nothing_and_connects_nowhere() {
    let crates = ["aegisq-core", "aegisq-discovery", "aegisq-policy", "aegisq-report"];
    let mut sources: Vec<(String, String)> = crates.iter().flat_map(|c| product_sources(&format!("crates/{c}/src"))).collect();
    let scan = "crates/aegisq-cli/src/cmd/scan.rs";
    sources.push((scan.into(), without_tests(&read(scan))));
    assert!(sources.len() > 40, "expected the scan's sources, found {}", sources.len());
    for (rel, text) in &sources {
        // An address is parsed there, not connected to.
        let text = text.replace("std::net::Ipv6Addr", "").replace("std::net::Ipv4Addr", "").replace("std::net::IpAddr", "");
        let found: Vec<&str> = runs_or_connects(&text);
        if rel == "crates/aegisq-discovery/src/ast/process.rs" {
            assert!(!found.is_empty() && found.iter().all(|f| f.contains("ommand") || f.contains("process")), "{rel}: {found:?}");
            assert_eq!(text.matches("Command::new").count(), 1, "{rel} starts one program");
            continue;
        }
        assert_eq!(found, Vec::<&str>::new(), "{rel}: a scan runs nothing and opens no connection (T7, T8)");
    }
    let command = without_tests(&read(scan));
    assert_eq!(command.matches("parser: ").count(), 1);
    // The running program itself, by either of its two names, or nothing that
    // can be started.
    assert!(command.contains(
        "let itself = Path::new(\"/proc/self/exe\");\n    let program = if cfg!(target_os = \"linux\") && itself.exists() { Ok(itself.to_path_buf()) } else { std::env::current_exe() };\n    Some((program.unwrap_or_default(), vec![\"parser-process\".into()]))"
    ));
    for c in crates {
        for line in normal_dependencies(&read(&format!("crates/{c}/Cargo.toml"))).lines() {
            let name = line.split(['.', ' ', '=']).next().unwrap();
            let network = [
                "aegisq-probe",
                "rustls",
                "tokio",
                "mio",
                "socket2",
                "hyper",
                "reqwest",
                "ureq",
                "curl",
                "native-tls",
                "openssl",
                "libloading",
            ];
            assert!(!network.contains(&name), "crates/{c} depends on {name}");
        }
    }
}

/// xtask reaches the network in one module, fetch.rs, and only through
/// `curl` with https:// URLs; every other command works offline.
#[test]
fn xtask_fetches_only_through_fetch_rs() {
    let dir = repo_root().join("xtask/src");
    let mut seen = 0;
    for entry in fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if !name.ends_with(".rs") || name == "fetch.rs" {
            continue;
        }
        seen += 1;
        let full = fs::read_to_string(&path).unwrap();
        let source = full.split("#[cfg(test)]").next().unwrap_or(&full);
        for banned in ["std::net", "TcpStream", "UdpSocket", "reqwest", "ureq", "hyper", "\"curl\"", "\"wget\""] {
            assert!(!source.contains(banned), "xtask/src/{name} mentions `{banned}`; fetch through fetch.rs");
        }
    }
    assert!(seen >= 10, "expected the xtask sources, found {seen}");
    let fetch = read("xtask/src/fetch.rs");
    for needle in ["\"=https\"", "--proto-redir", "--max-filesize", "starts_with(\"https://\")"] {
        assert!(fetch.contains(needle), "xtask/src/fetch.rs lacks `{needle}`");
    }
}

#[test]
fn dependabot_covers_cargo_gomod_and_actions() {
    let text = read(".github/dependabot.yml");
    for eco in ["cargo", "gomod", "github-actions"] {
        assert!(text.contains(&format!("package-ecosystem: \"{eco}\"")), "dependabot.yml lacks {eco}");
    }
}

/// The bodies of the `run: |` blocks that follow each line containing
/// `marker`, dedented.
fn run_blocks(text: &str, marker: &str) -> Vec<Vec<String>> {
    let lines: Vec<&str> = text.lines().collect();
    let mut blocks = Vec::new();
    for (i, _) in lines.iter().enumerate().filter(|(_, l)| l.contains(marker)) {
        let Some(run_at) = lines[i + 1..].iter().position(|l| l.trim() == "run: |").map(|p| p + i + 1) else {
            continue;
        };
        let run_indent = lines[run_at].len() - lines[run_at].trim_start().len();
        let body: Vec<&str> = lines[run_at + 1..]
            .iter()
            .copied()
            .take_while(|l| l.trim().is_empty() || l.len() - l.trim_start().len() > run_indent)
            .collect();
        let indent = body.iter().filter(|l| !l.trim().is_empty()).map(|l| l.len() - l.trim_start().len()).min().unwrap_or(0);
        let mut out: Vec<String> = body.iter().map(|l| l.get(indent..).unwrap_or("").to_string()).collect();
        while out.last().is_some_and(|l| l.is_empty()) {
            out.pop();
        }
        blocks.push(out);
    }
    blocks
}

#[test]
fn ci_checkout_matches_the_composite_action() {
    const MARKER: &str = "- name: Check out (SHA-256 repository)";
    let action = read(".github/actions/checkout-sha256/action.yml");
    let ci = read(".github/workflows/ci.yml");
    let canonical = run_blocks(&action, MARKER);
    assert_eq!(canonical.len(), 1, "the composite action has one checkout step");
    let canonical = &canonical[0];
    assert!(canonical.iter().any(|l| l.contains("--object-format=sha256")), "{canonical:#?}");

    let jobs = ci
        .lines()
        .skip_while(|l| l.trim_end() != "jobs:")
        .skip(1)
        .take_while(|l| l.is_empty() || l.starts_with(' ') || l.starts_with('#'))
        .filter(|l| l.starts_with("  ") && !l.starts_with("   ") && l.trim_end().ends_with(':'))
        .count();
    assert!(jobs >= 7, "expected at least 7 jobs in ci.yml, found {jobs}");
    let copies = run_blocks(&ci, MARKER);
    assert_eq!(copies.len(), jobs, "every ci.yml job checks out with the SHA-256 checkout step");
    for copy in &copies {
        assert_eq!(copy, canonical, "ci.yml's checkout step must match the composite action");
    }
}

/// The `[dependencies]` table of a manifest (not dev- or build-dependencies),
/// as text.
fn normal_dependencies(manifest: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for line in manifest.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            inside = t == "[dependencies]" || t.starts_with("[target.") && t.ends_with(".dependencies]");
            continue;
        }
        if inside {
            out.push_str(t);
            out.push('\n');
        }
    }
    out
}

/// SECURITY_INVARIANTS H-3 (Noetform N-12): the probe's record-only
/// certificate verifier is structurally unavailable to anything but the
/// probe. Only `aegisq-cli`, behind its optional `probe` feature, depends on
/// `aegisq-probe` (`aegisq-bench` only in its tests, and the fuzz targets,
/// which are no workspace member and are never shipped); the verifier type is
/// private; and no other source file accepts a server certificate without
/// validating it.
#[test]
fn the_probes_record_only_verifier_stays_in_the_probe() {
    // Every line of a manifest that names the probe's crate or its folder,
    // whatever the dependency is called and whichever table it is in.
    let mut manifests: Vec<String> = workspace_members().iter().map(|m| format!("{m}/Cargo.toml")).collect();
    manifests.push("Cargo.toml".into());
    manifests.push("fuzz/Cargo.toml".into());
    manifests.sort();
    let mut naming = Vec::new();
    for path in &manifests {
        let manifest = read(path);
        let named = |l: &&str| !l.starts_with('#') && l.contains("aegisq-probe");
        naming.extend(manifest.lines().map(str::trim).filter(named).map(|l| format!("{path}: {l}")));
        if path == "crates/aegisq-bench/Cargo.toml" {
            assert!(!normal_dependencies(&manifest).contains("aegisq-probe"), "aegisq-bench uses the probe in its tests only");
        }
    }
    let expected = [
        "Cargo.toml: \"crates/aegisq-probe\",",
        "Cargo.toml: aegisq-probe = { path = \"crates/aegisq-probe\" }",
        "crates/aegisq-bench/Cargo.toml: aegisq-probe.workspace = true",
        "crates/aegisq-cli/Cargo.toml: aegisq-probe = { workspace = true, optional = true }",
        "crates/aegisq-cli/Cargo.toml: probe = [\"dep:aegisq-probe\"]",
        "crates/aegisq-probe/Cargo.toml: name = \"aegisq-probe\"",
        "fuzz/Cargo.toml: aegisq-probe = { path = \"../crates/aegisq-probe\" }",
    ];
    assert_eq!(naming, expected, "only the CLI's optional probe feature may depend on aegisq-probe (SECURITY_INVARIANTS H-3)");
    let tls = read("crates/aegisq-probe/src/tls.rs");
    assert!(tls.contains("struct RecordOnly(") && !tls.contains("pub struct RecordOnly") && !tls.contains("pub(crate) struct RecordOnly"));
    // Built at run time, so that this file does not match itself.
    let needles = [["ServerCertVerified", "::assertion"].concat(), ["HandshakeSignatureValid", "::assertion"].concat()];
    let mut accepting = Vec::new();
    let mut stack = vec![repo_root().join("crates"), repo_root().join("xtask"), repo_root().join("fuzz")];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap().flatten() {
            let p = entry.path();
            if p.is_dir() {
                if p.file_name().is_some_and(|n| n != "target" && n != "fixtures" && n != "golden" && n != "corpus") {
                    stack.push(p);
                }
            } else if p.extension().is_some_and(|e| e == "rs")
                && fs::read_to_string(&p).is_ok_and(|s| needles.iter().any(|n| s.contains(n)))
            {
                accepting.push(p.strip_prefix(repo_root()).unwrap().display().to_string());
            }
        }
    }
    assert_eq!(accepting, ["crates/aegisq-probe/src/tls.rs"], "only the probe accepts a certificate without validating it");
}

/// SECURITY_INVARIANTS H-1 (PLAN_2.0 hard stop): no gateway or vault code
/// before P0a and the item's own approval. A tripwire, not a proof: a
/// workspace member named for either fails here, so adding one is a visible
/// change to this test, which the owner reviews.
#[test]
fn no_gateway_or_vault_crate_before_p0a() {
    for member in workspace_members() {
        let name = member.rsplit('/').next().unwrap().to_ascii_lowercase();
        assert!(
            !name.contains("gateway") && !name.contains("vault"),
            "{member}: gateway and vault code waits for P0a and its item-specific approval (docs/PLAN_2.0.md, SECURITY_INVARIANTS H-1)"
        );
    }
}
