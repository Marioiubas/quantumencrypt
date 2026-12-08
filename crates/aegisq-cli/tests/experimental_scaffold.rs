//! The W1-00 scaffold of docs/PLAN_2.0.md: the `experimental-ai` and
//! `experimental-data-policy` features, off by default.
//!
//! * Without the features, the new flags and subcommands do not exist: they
//!   are usage errors (exit 2), and every 1.0 output stays as it was (the
//!   golden files of `golden_help`, `reproducible` and `simulated_bank`).
//! * With them, each new flag and subcommand parses but is a stub: it
//!   refuses to run (exit 2) and writes nothing, so a build with the feature
//!   never silently ignores a flag the user gave. The workstream that
//!   implements a stub replaces its case here with real tests (`--ai` and
//!   `--aibom`: W1-01, tests/ai_manifests.rs).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BANK: &str = "examples/simulated-bank";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn aegisq(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).current_dir(repo()).env_remove("SOURCE_DATE_EPOCH").output().expect("run aegisq")
}

fn expect_usage_error(args: &[&str], stderr_has: &str) {
    let out = aegisq(args);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "aegisq {args:?}: {stderr}");
    assert!(out.stdout.is_empty(), "aegisq {args:?} wrote to stdout: {}", String::from_utf8_lossy(&out.stdout));
    assert!(stderr.contains(stderr_has), "aegisq {args:?}: stderr lacks {stderr_has:?}: {stderr}");
}

fn policy_file(dir: &tempfile::TempDir) -> String {
    let path = dir.path().join("policy.toml");
    std::fs::write(&path, "schema_version = 2\nkind = \"aegisq-policy\"\n").unwrap();
    path.to_str().unwrap().to_string()
}

#[cfg(not(feature = "experimental-ai"))]
#[test]
fn ai_flags_do_not_exist_without_the_feature() {
    for flag in [&["--ai"][..], &["--aibom", "out.json"], &["--inventory-feed", "out.jsonl"]] {
        let mut args = vec!["scan", BANK];
        args.extend_from_slice(flag);
        expect_usage_error(&args, "unexpected argument");
    }
}

#[cfg(feature = "experimental-ai")]
#[test]
fn inventory_feed_is_a_stub_that_refuses_to_run() {
    // --ai and --aibom are implemented (W1-01; tests/ai_manifests.rs);
    // --inventory-feed waits for W1-03.
    let tmp = tempfile::tempdir().unwrap();
    let aibom = tmp.path().join("bank.aibom.json");
    let feed = tmp.path().join("bank.feed.jsonl");
    let json = tmp.path().join("bank.json");
    let cases: [Vec<&str>; 2] = [
        vec!["--inventory-feed", feed.to_str().unwrap()],
        vec!["--ai", "--aibom", aibom.to_str().unwrap(), "--inventory-feed", feed.to_str().unwrap()],
    ];
    for flags in cases {
        let mut args = vec!["scan", BANK, "--json", json.to_str().unwrap()];
        args.extend(flags);
        expect_usage_error(&args, "not implemented yet");
    }
    // Nothing is scanned and nothing is written.
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0, "a stub wrote a file");
    // Without the new flags the feature changes nothing.
    let out = aegisq(&["scan", BANK, "--json", json.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
}

#[cfg(not(feature = "experimental-data-policy"))]
#[test]
fn data_policy_subcommands_do_not_exist_without_the_feature() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = policy_file(&tmp);
    expect_usage_error(&["policy", "lint", &policy], "unrecognized subcommand");
    expect_usage_error(&["policy", "resolve", "--parent", &policy, &policy], "unrecognized subcommand");
    expect_usage_error(&["policy", "test", "--policy", &policy, &policy], "unrecognized subcommand");
}

#[cfg(feature = "experimental-data-policy")]
#[test]
fn data_policy_subcommands_are_stubs_that_refuse_to_run() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = policy_file(&tmp);
    let out = tmp.path().join("out");
    let out = out.to_str().unwrap();
    expect_usage_error(&["policy", "lint", &policy, "--output", out], "not implemented yet");
    expect_usage_error(&["policy", "resolve", "--parent", &policy, &policy, "--output", out], "not implemented yet");
    expect_usage_error(&["policy", "test", "--policy", &policy, &policy, "--output", out], "not implemented yet");
    assert!(!Path::new(out).exists(), "a stub wrote its output file");
    // The arguments the design documents are required.
    expect_usage_error(&["policy", "lint"], "required");
    expect_usage_error(&["policy", "resolve", &policy], "required");
    expect_usage_error(&["policy", "test", &policy], "required");
    expect_usage_error(&["policy", "test", "--policy", &policy, &policy, "--fail-on-change", "some"], "invalid value");
}
