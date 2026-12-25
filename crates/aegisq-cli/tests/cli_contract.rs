//! The CLI contract (docs/PLAN_1.0.md, "Stability contract"):
//!
//! * the flag set of every subcommand, as `--help` prints it: short and long
//!   names, whether a flag takes a value, its default and its possible
//!   values, and the positional arguments in order;
//! * exit codes: 0 means OK, 1 means a gate tripped (`--fail-on`, which
//!   since 1.1 also fails an incomplete scan, `--fail-on-incomplete`,
//!   `--fail-on-new`, a policy violation, a KAT failure), 2 means a usage,
//!   config or allow-list error;
//! * `aegisq diff` reads the reports of every earlier release: each native
//!   JSON report under `tests/compat/<version>/` is compared with the current
//!   output for the same input and must show no change, and each CBOM there
//!   must keep its components and `aegisq:*` property names.
//!
//! Removing or renaming a flag, a possible value or a subcommand, or changing
//! a default or an exit code, makes this test fail. Such a change needs a
//! deprecation period and a major release. A new flag or subcommand is a
//! minor change: add it to the pinned lists below in the same commit.

use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

/// Run aegisq from the repository root without SOURCE_DATE_EPOCH, unless
/// `epoch` sets it.
fn run(args: &[&str], epoch: Option<&str>) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_aegisq"));
    c.args(args).current_dir(repo()).env_remove("SOURCE_DATE_EPOCH");
    if let Some(e) = epoch {
        c.env("SOURCE_DATE_EPOCH", e);
    }
    c.output().expect("run aegisq")
}

fn aegisq(args: &[&str]) -> Output {
    run(args, None)
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("aegisq exited normally, not by a signal")
}

fn expect_code(args: &[&str], want: i32) {
    let out = aegisq(args);
    assert_eq!(
        code(&out),
        want,
        "aegisq {args:?} exited {}, expected {want}\nstdout: {}\nstderr: {}",
        code(&out),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

// ---------------------------------------------------------------------------
// Flag sets

/// The interface `--help` documents, one line per item:
/// * `cmd NAME` for each subcommand;
/// * `arg <NAME>` / `arg [NAME]...` for each positional argument, in order;
/// * `-s, --long <value> default=D values=a|b` for each option (parts
///   present only when they apply). Value names are not pinned: renaming the
///   placeholder in the help text is not an interface change.
fn interface(help: &str) -> Vec<String> {
    #[derive(PartialEq)]
    enum Section {
        None,
        Commands,
        Arguments,
        Options,
    }
    let mut section = Section::None;
    let mut items: Vec<String> = Vec::new();
    // The option being read: its signature and the help text seen so far.
    let mut option: Option<(String, String)> = None;
    let finish = |option: &mut Option<(String, String)>, items: &mut Vec<String>| {
        if let Some((sig, text)) = option.take() {
            let mut line = sig;
            if let Some(d) = bracketed(&text, "[default: ") {
                line.push_str(&format!(" default={d}"));
            }
            if let Some(v) = bracketed(&text, "[possible values: ") {
                line.push_str(&format!(" values={}", v.replace(", ", "|")));
            }
            items.push(line);
        }
    };
    for raw in help.lines() {
        match raw.trim_end() {
            "Commands:" | "Arguments:" | "Options:" => {
                finish(&mut option, &mut items);
                section = match raw.trim_end() {
                    "Commands:" => Section::Commands,
                    "Arguments:" => Section::Arguments,
                    _ => Section::Options,
                };
                continue;
            }
            "" => {
                finish(&mut option, &mut items);
                section = Section::None;
                continue;
            }
            _ => {}
        }
        match section {
            Section::None => {}
            Section::Commands => {
                let name = raw.split_whitespace().next().unwrap();
                if raw.starts_with("  ") && !raw.starts_with("   ") {
                    items.push(format!("cmd {name}"));
                }
            }
            Section::Arguments => {
                if raw.starts_with("  ") && !raw.starts_with("   ") {
                    items.push(format!("arg {}", raw.split_whitespace().next().unwrap()));
                }
            }
            Section::Options => {
                // An entry is `  -s, --long <V>  help` or `      --long <V>  help`;
                // help on its own line is indented further.
                let rest = raw.strip_prefix("  ").unwrap_or("");
                let entry = rest.starts_with("    --") || (rest.starts_with('-') && rest.get(2..6) == Some(", --"));
                if entry {
                    finish(&mut option, &mut items);
                    let mut words = rest.split_whitespace().peekable();
                    let mut sig = Vec::new();
                    while let Some(w) = words.next() {
                        if w.starts_with('-') {
                            sig.push(w.to_string());
                        } else if w.starts_with('<') {
                            sig.push("<value>".to_string());
                            break;
                        } else {
                            break;
                        }
                        if words.peek().is_some_and(|n| !n.starts_with('-') && !n.starts_with('<')) {
                            break;
                        }
                    }
                    option = Some((sig.join(" "), rest.to_string()));
                } else if let Some((_, text)) = option.as_mut() {
                    text.push(' ');
                    text.push_str(raw.trim());
                }
            }
        }
    }
    finish(&mut option, &mut items);
    items
}

/// The text between `open` and the next `]`.
fn bracketed(text: &str, open: &str) -> Option<String> {
    let start = text.find(open)? + open.len();
    let end = text[start..].find(']')? + start;
    Some(text[start..end].to_string())
}

fn help_of(path: &[&str]) -> Vec<String> {
    let mut args = path.to_vec();
    args.push("--help");
    let out = aegisq(&args);
    assert_eq!(code(&out), 0, "aegisq {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    interface(&String::from_utf8(out.stdout).unwrap())
}

fn assert_interface(path: &[&str], expected: &[&str]) {
    let actual = help_of(path);
    let expected: Vec<String> = expected.iter().map(|s| s.to_string()).collect();
    if actual != expected {
        let a: BTreeSet<&String> = actual.iter().collect();
        let e: BTreeSet<&String> = expected.iter().collect();
        panic!(
            "the documented interface of `aegisq {}` changed.\n  missing (a breaking change): {:?}\n  unexpected (new: pin it here): {:?}\n  actual, in order: {actual:#?}",
            path.join(" "),
            e.difference(&a).collect::<Vec<_>>(),
            a.difference(&e).collect::<Vec<_>>(),
        );
    }
}

const HELP: &str = "-h, --help";

/// Options shared by `scan` and `probe` (report output and policy).
const OUTPUT_AND_POLICY: &[&str] = &[
    "-f, --format <value> default=text values=text|json|cbom|sarif|markdown",
    "-o, --output <value>",
    "--cbom <value>",
    "--sarif <value>",
    "--markdown <value>",
    "--json <value>",
    "--min-priority <value> default=low",
    "--fail-on <value>",
    "-c, --config <value>",
    "--data-lifetime <value>",
    "--migration-years <value>",
];

#[test]
fn interface_parser_reads_both_help_layouts() {
    let same_line = "Usage: x [OPTIONS] <PATH>\n\nArguments:\n  <PATH>  The path\n\nOptions:\n  -f, --format <FORMAT>  Format [default: text] [possible values: text, json]\n      --flag             A flag\n  -h, --help             Print help\n";
    let next_line = "Usage: x\n\nOptions:\n  -f, --format <FORMAT>\n          Format [default: text] [possible values: text, json]\n      --flag\n          A flag that mentions --other in its help\n  -h, --help\n          Print help\n";
    assert_eq!(interface(same_line), ["arg <PATH>", "-f, --format <value> default=text values=text|json", "--flag", "-h, --help"]);
    assert_eq!(interface(next_line), ["-f, --format <value> default=text values=text|json", "--flag", "-h, --help"]);
}

#[test]
fn top_level_commands_are_pinned() {
    let mut expected = vec!["cmd scan"];
    if cfg!(feature = "probe") {
        expected.push("cmd probe");
    }
    if cfg!(feature = "bench") {
        expected.push("cmd bench");
    }
    expected.extend(["cmd diff", "cmd policy", "cmd classify", "cmd mosca"]);
    // attest and verify are outside the contract while experimental-signing
    // is off by default; they are listed so a change is still noticed.
    if cfg!(feature = "experimental-signing") {
        expected.extend(["cmd attest", "cmd verify"]);
    }
    expected.extend(["cmd help", HELP, "-V, --version"]);
    assert_interface(&[], &expected);
}

#[test]
fn scan_flags_are_pinned() {
    let mut expected = vec!["arg [PATH]", "--image <value>"];
    expected.extend_from_slice(OUTPUT_AND_POLICY);
    expected.extend([
        "--subject <value>",
        "--exclude <value>",
        "--include-vendored",
        "--no-suppressions",
        "--no-syntax",
        "--fail-on-incomplete",
        "--allow-incomplete",
        "--include-tfstate",
        "--kms-export <value>",
        "--reproducible",
    ]);
    // Outside the contract while experimental-ai is off by default (PLAN_2.0
    // W1-00); listed so a change is still noticed.
    if cfg!(feature = "experimental-ai") {
        expected.extend([
            "--ai",
            "--aibom <value>",
            "--inventory-feed <value>",
            "--feed-subject <value>",
            "--ai-user-configs",
            "--ai-gateway-host <value>",
            "--data-policy <value>",
        ]);
    }
    expected.push(HELP);
    assert_interface(&["scan"], &expected);
}

#[cfg(feature = "probe")]
#[test]
fn probe_flags_are_pinned() {
    let mut expected = vec!["arg [TARGETS]...", "--allow-list <value>", "--timeout <value> default=5", "--audit-log <value>"];
    expected.extend(["--fail-on-incomplete", "--allow-incomplete"]);
    expected.extend_from_slice(OUTPUT_AND_POLICY);
    expected.push(HELP);
    assert_interface(&["probe"], &expected);
}

#[cfg(feature = "bench")]
#[test]
fn bench_flags_are_pinned() {
    assert_interface(&["bench"], &["cmd kat", "cmd sizes", "cmd help", HELP]);
    assert_interface(
        &["bench", "kat"],
        &[
            "--vectors <value>",
            "--provider <value>",
            "--provider-cmd <value>",
            "--provider-arg <value>",
            "--provider-timeout <value> default=30",
            "-f, --format <value> default=text values=text|json",
            "-o, --output <value>",
            HELP,
        ],
    );
    assert_interface(&["bench", "sizes"], &["-f, --format <value> default=text values=text|json", "-o, --output <value>", HELP]);
}

#[test]
fn diff_flags_are_pinned() {
    let mut expected = vec![
        "arg <BEFORE>",
        "arg <AFTER>",
        "-f, --format <value> default=text values=text|json|markdown",
        "-o, --output <value>",
        "--include-unchanged",
        "--fail-on-new <value>",
        "--allow-incomplete",
        "--reproducible",
    ];
    // Outside the contract while experimental-signing is off by default.
    if cfg!(feature = "experimental-signing") {
        expected.extend([
            "--require-signed",
            "--allowed-signers <value>",
            "--signer <value>",
            "--before-signer <value>",
            "--after-signer <value>",
            "--before-sha256 <value>",
            "--after-sha256 <value>",
            "--after-not-before <value>",
            "--subject <value>",
            "--allow-unordered",
            "--allow-subject-change",
        ]);
    }
    expected.push(HELP);
    assert_interface(&["diff"], &expected);
}

#[cfg(feature = "experimental-signing")]
#[test]
fn attest_and_verify_flags_are_pinned() {
    // Outside the contract while experimental-signing is off by default.
    assert_interface(
        &["attest"],
        &[
            "arg <REPORT>",
            "-f, --format <value> default=statement values=statement|dsse|predicate",
            "-o, --output <value>",
            "--policy <value>",
            "--reproducible",
            HELP,
        ],
    );
    assert_interface(
        &["verify"],
        &["arg <REPORT>", "--sig <value>", "--allowed-signers <value>", "--signer <value>", "--statement <value>", HELP],
    );
}

#[test]
fn policy_flags_are_pinned() {
    let mut commands = vec!["cmd check"];
    // Outside the contract while experimental-data-policy is off by default
    // (PLAN_2.0 W1-00); listed so a change is still noticed.
    if cfg!(feature = "experimental-data-policy") {
        commands.extend(["cmd lint", "cmd resolve", "cmd test"]);
    }
    commands.extend(["cmd help", HELP]);
    assert_interface(&["policy"], &commands);
    assert_interface(
        &["policy", "check"],
        &[
            "arg <REPORT>",
            "--policy <value>",
            "--as-of <value>",
            "--fail-on <value>",
            "--allow-incomplete",
            "--policy-sha256 <value>",
            "--trust-scanned-scopes",
            "--max-age <value>",
            "--subject <value>",
            "-f, --format <value> default=text values=text|json|sarif|markdown",
            "-o, --output <value>",
            HELP,
        ],
    );
}

#[cfg(feature = "experimental-data-policy")]
#[test]
fn data_policy_flags_are_pinned() {
    // Outside the contract while experimental-data-policy is off by default.
    assert_interface(
        &["policy", "lint"],
        &[
            "arg <POLICY>",
            "--parent <value>",
            "--as-of <value>",
            "-f, --format <value> default=text values=text|json",
            "-o, --output <value>",
            HELP,
        ],
    );
    assert_interface(&["policy", "resolve"], &["arg <CHILD>", "--parent <value>", "--parent-sha256 <value>", "-o, --output <value>", HELP]);
    assert_interface(
        &["policy", "test"],
        &[
            "arg <FIXTURES>...",
            "--policy <value>",
            "--parent <value>",
            "--as-of <value>",
            "--policy-sha256 <value>",
            "-f, --format <value> default=text values=text|json|sarif|markdown",
            "-o, --output <value>",
            "--baseline <value>",
            "--fail-on-change <value> values=loosening|any",
            "--require-coverage",
            HELP,
        ],
    );
}

#[test]
fn classify_and_mosca_flags_are_pinned() {
    assert_interface(&["classify"], &["arg [NAMES]...", HELP]);
    assert_interface(&["mosca"], &["-x, --data-lifetime <value>", "-y, --migration-years <value>", "--config <value>", HELP]);
}

// ---------------------------------------------------------------------------
// Exit codes

const BANK: &str = "examples/simulated-bank";
const COMPAT_BANK: &str = "tests/compat/v0.4.0/simulated-bank.json";
const COMPAT_CBOM: &str = "tests/compat/v0.4.0/simulated-bank.cdx.json";

#[test]
fn exit_0_when_nothing_trips() {
    expect_code(&["--version"], 0);
    expect_code(&["--help"], 0);
    expect_code(&["scan", BANK], 0);
    expect_code(&["scan", BANK, "--format", "json", "--min-priority", "info"], 0);
    expect_code(&["classify", "RSA-2048", "X25519MLKEM768"], 0);
    expect_code(&["mosca", "-x", "10", "-y", "5"], 0);
    expect_code(&["diff", COMPAT_BANK, COMPAT_BANK, "--fail-on-new", "info"], 0);
    // A CBOM is accepted wherever a report is; one from before 0.5 (no
    // per-occurrence identity) is read best effort.
    expect_code(&["diff", COMPAT_CBOM, COMPAT_BANK], 0);
    // Before its deadline a rule's matches are pending, not violations. The
    // compat report's only private key (always a violation) is under
    // secrets/, which is left out here.
    let tmp = tempfile::tempdir().unwrap();
    let rules = policy_rules(&tmp);
    let no_secrets = report_without_secrets(&tmp);
    expect_code(&["policy", "check", "--policy", &rules, &no_secrets, "--as-of", "2027-06-01"], 0);
}

/// The acceptance rule of 05-02-policy, written into `dir`.
fn policy_rules(dir: &tempfile::TempDir) -> String {
    let path = dir.path().join("rules.toml");
    let rules = r#"schema_version = 1
[[rule]]
id = "archive-rsa-key-transport"
description = "No RSA key transport in scope Archive after 2027-06-30"
scope = "Archive*"
match = { family = ["rsa"], usage = ["key-establishment"] }
after = 2027-06-30
severity = "high"
"#;
    std::fs::write(&path, rules).unwrap();
    path.to_str().unwrap().to_string()
}

/// The v0.4.0 compat report without its findings under secrets/, written into `dir`.
fn report_without_secrets(dir: &tempfile::TempDir) -> String {
    let mut doc: Value = serde_json::from_str(&std::fs::read_to_string(repo().join(COMPAT_BANK)).unwrap()).unwrap();
    doc["findings"].as_array_mut().unwrap().retain(|f| !f["location"]["path"].as_str().unwrap().starts_with("secrets/"));
    let path = dir.path().join("no-secrets.json");
    std::fs::write(&path, doc.to_string()).unwrap();
    path.to_str().unwrap().to_string()
}

/// An incomplete scan says so, `--fail-on` fails it, and
/// `--fail-on-incomplete` fails it alone (crates/aegisq-cli/tests/incomplete_gate.rs
/// covers the gate in full).
#[test]
fn an_incomplete_scan_says_so_and_fails_the_gate() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("x.swift"), "import CryptoKit\nlet k = P256.Signing.PrivateKey()\n").unwrap();
    std::fs::create_dir(tmp.path().join("node_modules")).unwrap();
    std::fs::write(tmp.path().join("node_modules/k.js"), "crypto.generateKeyPairSync('rsa', { modulusLength: 1024 })\n").unwrap();
    let dir = tmp.path().to_str().unwrap();
    let out = aegisq(&["scan", dir]);
    assert_eq!(code(&out), 0);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("INCOMPLETE SCAN"), "{text}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("aegisq: incomplete scan"));
    expect_code(&["scan", dir, "--fail-on", "low"], 1);
    expect_code(&["scan", dir, "--fail-on", "low", "--allow-incomplete"], 0);
    expect_code(&["scan", dir, "--fail-on-incomplete"], 1);
    let json: Value = serde_json::from_slice(&aegisq(&["scan", dir, "--format", "json"]).stdout).unwrap();
    assert_eq!(json["coverage"]["complete"], false);
    // Scanning the dependency directory as well leaves only the Swift file.
    let json: Value = serde_json::from_slice(&aegisq(&["scan", dir, "--include-vendored", "--format", "json"]).stdout).unwrap();
    assert_eq!(json["coverage"]["coverage_failures"].as_array().unwrap().len(), 1, "{}", json["coverage"]);
    // A complete scan passes the gate.
    expect_code(&["scan", BANK, "--fail-on-incomplete"], 0);
}

#[test]
fn exit_1_when_a_gate_trips() {
    // The simulated bank has high-priority findings.
    expect_code(&["scan", BANK, "--fail-on", "high"], 1);
    // Every finding is new against a report with none.
    let tmp = tempfile::tempdir().unwrap();
    let mut empty: Value = serde_json::from_str(&std::fs::read_to_string(repo().join(COMPAT_BANK)).unwrap()).unwrap();
    empty["findings"] = Value::Array(vec![]);
    let before = tmp.path().join("empty.json");
    std::fs::write(&before, empty.to_string()).unwrap();
    expect_code(&["diff", before.to_str().unwrap(), COMPAT_BANK, "--fail-on-new", "info"], 1);
    // Without the gate the same diff is OK.
    expect_code(&["diff", before.to_str().unwrap(), COMPAT_BANK], 0);
    // A policy violation: a deadline that has passed, or a private key.
    let rules = policy_rules(&tmp);
    let no_secrets = report_without_secrets(&tmp);
    expect_code(&["policy", "check", "--policy", &rules, &no_secrets, "--as-of", "2027-07-01"], 1);
    expect_code(&["policy", "check", "--policy", &rules, COMPAT_BANK, "--as-of", "2027-06-01"], 1);
    expect_code(&["policy", "check", "--policy", &rules, COMPAT_CBOM, "--as-of", "2027-06-01"], 1);
}

#[test]
fn exit_2_on_usage_and_config_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("missing");
    let missing = missing.to_str().unwrap();
    expect_code(&[], 2);
    expect_code(&["no-such-command"], 2);
    expect_code(&["scan", BANK, "--no-such-flag"], 2);
    expect_code(&["scan", BANK, "--format", "yaml"], 2);
    expect_code(&["scan", BANK, "--fail-on", "urgent"], 2);
    expect_code(&["scan", missing], 2);
    expect_code(&["scan", BANK, "--config", missing], 2);
    expect_code(&["scan", BANK, "--data-lifetime", "500"], 2);
    expect_code(&["classify"], 2);
    expect_code(&["mosca", "-x", "500", "-y", "5"], 2);
    expect_code(&["diff", COMPAT_BANK], 2);
    expect_code(&["diff", COMPAT_BANK, missing], 2);
    // A CBOM of an unsupported CycloneDX version is refused, not misread.
    let old_cbom = tmp.path().join("old.cdx.json");
    std::fs::write(&old_cbom, r#"{"bomFormat": "CycloneDX", "specVersion": "1.4", "components": []}"#).unwrap();
    let old_cbom = old_cbom.to_str().unwrap();
    expect_code(&["diff", old_cbom, COMPAT_BANK], 2);
    expect_code(&["diff", COMPAT_BANK, COMPAT_BANK, "--fail-on-new", "urgent"], 2);
    let rules = policy_rules(&tmp);
    let zeros = "0".repeat(64);
    expect_code(&["policy", "check", "--policy", &rules, COMPAT_BANK, "--policy-sha256", &zeros], 2);
    expect_code(&["policy", "check", "--policy", &rules, COMPAT_BANK, "--as-of", "2027-02-30"], 2);
    expect_code(&["policy", "check", "--policy", &rules, COMPAT_BANK, "--fail-on", "urgent"], 2);
    expect_code(&["policy", "check", "--policy", missing, COMPAT_BANK], 2);
    expect_code(&["policy", "check", "--policy", &rules, old_cbom], 2);
    expect_code(&["policy", "check", COMPAT_BANK], 2);

    // A report from a future major version is refused, not misread.
    let mut future: Value = serde_json::from_str(&std::fs::read_to_string(repo().join(COMPAT_BANK)).unwrap()).unwrap();
    future["schema_version"] = Value::String("2".into());
    let future_path = tmp.path().join("future.json");
    std::fs::write(&future_path, future.to_string()).unwrap();
    expect_code(&["diff", future_path.to_str().unwrap(), COMPAT_BANK], 2);

    // A malformed SOURCE_DATE_EPOCH is a usage error.
    let out = run(&["scan", BANK, "--format", "json"], Some("yesterday"));
    assert_eq!(code(&out), 2, "{}", String::from_utf8_lossy(&out.stderr));
}

#[cfg(feature = "probe")]
#[test]
fn probe_exit_2_on_allow_list_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let list = tmp.path().join("allow.toml");
    std::fs::write(&list, "[[target]]\nhost = \"127.0.0.1\"\nport = 9\nprotocol = \"tls\"\n").unwrap();
    let list = list.to_str().unwrap();
    // A target that is not on the allow-list is refused without connecting.
    expect_code(&["probe", "--allow-list", list, "tls://192.0.2.1:443"], 2);
    expect_code(&["probe", "--allow-list", tmp.path().join("missing.toml").to_str().unwrap()], 2);
    expect_code(&["probe", "--allow-list", list, "--timeout", "0"], 2);
}

#[cfg(feature = "bench")]
#[test]
fn bench_exit_codes() {
    let tmp = tempfile::tempdir().unwrap();
    let set = std::fs::read_to_string(repo().join("crates/aegisq-bench/vectors/ML-KEM-keyGen-FIPS203.json")).unwrap();
    let good = tmp.path().join("good");
    std::fs::create_dir(&good).unwrap();
    std::fs::write(good.join("ML-KEM-keyGen-FIPS203.json"), &set).unwrap();
    expect_code(&["bench", "kat", "--provider", "rustcrypto", "--vectors", good.to_str().unwrap()], 0);

    // Negative control: one expected encapsulation key altered, so the
    // provider's correct answer no longer matches and the run fails.
    let mut doc: Value = serde_json::from_str(&set).unwrap();
    let ek = doc["testGroups"][0]["tests"][0]["ek"].as_str().unwrap().to_string();
    let (first, rest) = ek.split_at(1);
    let flipped = format!("{}{rest}", if first == "0" { "1" } else { "0" });
    doc["testGroups"][0]["tests"][0]["ek"] = Value::String(flipped);
    let bad = tmp.path().join("bad");
    std::fs::create_dir(&bad).unwrap();
    std::fs::write(bad.join("ML-KEM-keyGen-FIPS203.json"), doc.to_string()).unwrap();
    expect_code(&["bench", "kat", "--provider", "rustcrypto", "--vectors", bad.to_str().unwrap()], 1);

    expect_code(&["bench", "kat", "--provider", "no-such-provider"], 2);
    expect_code(&["bench", "kat", "--vectors", tmp.path().join("missing").to_str().unwrap()], 2);
    expect_code(&["bench", "sizes", "--format", "yaml"], 2);
    expect_code(&["bench"], 2);
}

// ---------------------------------------------------------------------------
// Reports from earlier releases

/// Every `tests/compat/<version>/` directory.
fn compat_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(repo().join("tests/compat"))
        .expect("tests/compat exists")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    assert!(!dirs.is_empty(), "no compat fixtures under tests/compat");
    dirs
}

/// The SOURCE_DATE_EPOCH the fixtures in `dir` were made with, so the
/// current scan measures certificate lifetimes from the same date.
fn fixture_epoch(dir: &Path) -> String {
    let raw = std::fs::read_to_string(dir.join("SOURCE_DATE_EPOCH")).expect("each compat directory records its SOURCE_DATE_EPOCH");
    let epoch = raw.trim().to_string();
    assert!(!epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()), "bad SOURCE_DATE_EPOCH in {}", dir.display());
    epoch
}

/// Native JSON reports (`<example>.json`) and CBOMs (`<example>.cdx.json`)
/// in a compat directory, as (example name, path).
fn fixtures(dir: &Path, suffix: &str) -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let example = name.strip_suffix(suffix)?;
            if suffix == ".json" && example.ends_with(".cdx") {
                return None;
            }
            Some((example.to_string(), e.path()))
        })
        .collect();
    out.sort();
    out
}

fn current_scan(example: &str, format: &str, epoch: &str, out: &Path) {
    let path = format!("examples/{example}");
    let o = run(&["scan", &path, "--format", format, "--output", out.to_str().unwrap()], Some(epoch));
    assert_eq!(code(&o), 0, "scan {path}: {}", String::from_utf8_lossy(&o.stderr));
}

/// What a scan of the simulated bank says differently since the fixtures were
/// made, because the older answer was wrong: (change, asset, location,
/// status), each with the finding of docs/review/ai/2026-12-23.
const CORRECTIONS: [(&str, &str, &str, &str); 4] = [
    // C1-F8: `KeyPairGenerator.getInstance("EC")` was no finding.
    ("new", "EC", "services/payments/src/main/java/bank/payments/PaymentSigner.java:13", "quantum-vulnerable"),
    // C1-F5: the MAC of `DES-CBC3-SHA` is HMAC-SHA-1, not a bare SHA-1.
    ("new", "HMAC-SHA-1", "infra/nginx/nginx.conf:10", "reduced-margin"),
    ("resolved", "SHA-1", "infra/nginx/nginx.conf:10", "classically-broken"),
    // C1b-4 of 2026-12-24: the RSA of `DES-CBC3-SHA` encrypts the key, beside
    // the one of the ECDHE suites that signs.
    ("new", "RSA", "infra/nginx/nginx.conf:10", "quantum-vulnerable"),
];

/// The algorithm that C1-F8 adds to the CBOM of the simulated bank.
const ADDED_COMPONENTS: [&str; 1] = ["crypto/algorithm/ec"];

#[test]
fn diff_from_every_compat_report_shows_no_spurious_change() {
    let tmp = tempfile::tempdir().unwrap();
    let mut checked = 0;
    for dir in compat_dirs() {
        let epoch = fixture_epoch(&dir);
        for (example, fixture) in fixtures(&dir, ".json") {
            let current = tmp.path().join(format!("{example}.json"));
            current_scan(&example, "json", &epoch, &current);
            let out = aegisq(&["diff", fixture.to_str().unwrap(), current.to_str().unwrap(), "--format", "json", "--fail-on-new", "info"]);
            let what = format!("aegisq diff {} <current {example}>", fixture.display());
            // `--fail-on-new` reports the findings the corrections add.
            assert_eq!(code(&out), 1, "{what}: {}", String::from_utf8_lossy(&out.stderr));
            let d: Value = serde_json::from_slice(&out.stdout).unwrap();
            let field = |e: &Value, k: &str| e[k].as_str().unwrap_or_default().to_string();
            let entries: BTreeSet<[String; 4]> =
                d["entries"].as_array().unwrap().iter().map(|e| ["change", "asset", "location", "status"].map(|k| field(e, k))).collect();
            let want: BTreeSet<[String; 4]> = CORRECTIONS.iter().map(|&(a, b, c, d)| [a, b, c, d].map(String::from)).collect();
            assert_eq!(entries, want, "{what}");

            let old: Value = serde_json::from_str(&std::fs::read_to_string(&fixture).unwrap()).unwrap();
            let active = old["findings"].as_array().unwrap().iter().filter(|f| f.get("suppressed").is_none_or(Value::is_null)).count();
            for (change, n) in d["counts"].as_object().unwrap() {
                let corrected = |c: &str| CORRECTIONS.iter().filter(|x| x.0 == c).count();
                let want = if change == "unchanged" { active - corrected("resolved") } else { corrected(change) };
                assert_eq!(n.as_u64(), Some(want as u64), "{what}: {change} = {n}, expected {want}; entries: {:#}", d["entries"]);
            }
            // Only the note that the versions differ is expected; any other
            // warning (different policy assumptions, ...) is spurious.
            for w in d["warnings"].as_array().unwrap() {
                assert!(
                    w.as_str().unwrap().starts_with("The scans were made with different AegisQ versions"),
                    "{what}: unexpected warning {w}"
                );
            }
            checked += 1;
        }
    }
    assert!(checked > 0, "no native JSON compat fixtures found");
}

/// Component bom-refs and the names of every `aegisq:*` property in a CBOM.
fn cbom_identity(cbom: &Value) -> (BTreeSet<String>, BTreeSet<String>) {
    fn props(v: &Value, out: &mut BTreeSet<String>) {
        match v {
            Value::Object(m) => {
                if let (Some(Value::String(name)), true) = (m.get("name"), m.contains_key("value")) {
                    if name.starts_with("aegisq:") {
                        out.insert(name.clone());
                    }
                }
                m.values().for_each(|x| props(x, out));
            }
            Value::Array(a) => a.iter().for_each(|x| props(x, out)),
            _ => {}
        }
    }
    let refs = cbom["components"].as_array().unwrap().iter().map(|c| c["bom-ref"].as_str().unwrap().to_string()).collect();
    let mut names = BTreeSet::new();
    props(cbom, &mut names);
    (refs, names)
}

#[test]
fn every_compat_cbom_keeps_its_components_and_property_names() {
    let tmp = tempfile::tempdir().unwrap();
    let mut checked = 0;
    for dir in compat_dirs() {
        let epoch = fixture_epoch(&dir);
        for (example, fixture) in fixtures(&dir, ".cdx.json") {
            let current = tmp.path().join(format!("{example}.cdx.json"));
            current_scan(&example, "cbom", &epoch, &current);
            let old: Value = serde_json::from_str(&std::fs::read_to_string(&fixture).unwrap()).unwrap();
            let new: Value = serde_json::from_str(&std::fs::read_to_string(&current).unwrap()).unwrap();
            let (mut old_refs, old_props) = cbom_identity(&old);
            old_refs.extend(ADDED_COMPONENTS.map(String::from));
            let (new_refs, new_props) = cbom_identity(&new);
            assert!(!old_props.is_empty(), "{} has no aegisq:* properties", fixture.display());
            assert_eq!(old_refs, new_refs, "{}: component bom-refs changed", fixture.display());
            let lost: Vec<&String> = old_props.difference(&new_props).collect();
            assert!(lost.is_empty(), "{}: aegisq:* properties no longer written: {lost:?}", fixture.display());
            checked += 1;
        }
    }
    assert!(checked > 0, "no CBOM compat fixtures found");
}
