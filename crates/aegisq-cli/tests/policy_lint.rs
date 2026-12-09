//! `aegisq policy lint` (docs/PLAN_2.0.md W1-04-policy-format): exit codes,
//! formats and the acceptance criteria that show on the command line. The
//! parser's own cases are in crates/aegisq-policy/tests/data_policy.rs.
//! Behind the non-default `experimental-data-policy` feature.

#![cfg(feature = "experimental-data-policy")]

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const FIXTURES: &str = "crates/aegisq-policy/tests/data_policy";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn aegisq(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).current_dir(repo()).output().expect("run aegisq")
}

fn fixture(name: &str) -> String {
    format!("{FIXTURES}/{name}")
}

fn read(name: &str) -> String {
    std::fs::read_to_string(repo().join(fixture(name))).unwrap()
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("aegisq exited normally")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn write(dir: &tempfile::TempDir, name: &str, text: &str) -> String {
    let p = dir.path().join(name);
    std::fs::write(&p, text).unwrap();
    p.to_str().unwrap().to_string()
}

#[test]
fn a_clean_policy_exits_0_and_names_its_digest() {
    let org = fixture("org.policy.toml");
    let out = aegisq(&["policy", "lint", &org, "--as-of", "2027-01-01"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("UNREVIEWED"), "{text}");
    assert!(text.contains("As of:    2027-01-01"), "{text}");
    let digest = aegisq_policy::rules::sha256_hex(read("org.policy.toml").as_bytes());
    assert!(text.contains(&digest), "{text}");
    // One warning: an allowing flow without categories and no flow naming uncategorised (W1-19c).
    assert!(text.contains("Result: 0 error(s), 1 warning(s)") && text.contains("uncategorised-not-covered"), "{text}");

    // A project and a waiver file against their pinned org.
    let out = aegisq(&["policy", "lint", &fixture("support.policy.toml"), "--parent", &org, "--as-of", "2027-01-01"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let out = aegisq(&["policy", "lint", &fixture("waivers.toml"), "--parent", &org, "--as-of", "2027-01-01", "--format", "json"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let json: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(json["kind"], "aegisq-policy-waivers");
    assert_eq!(json["parent"]["sha256"], digest);
    assert_eq!(json["waivers"][0]["days_left"], 30);
}

#[test]
fn a_declaration_past_review_by_reads_as_unknown_in_lint_output() {
    let org = fixture("org.policy.toml");
    let out = aegisq(&["policy", "lint", &org, "--as-of", "2027-12-01", "--format", "json"]);
    // Lapsed declarations are warnings, not errors.
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let json: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(json["format"], "aegisq-policy-lint");
    assert_eq!(json["status"], "UNREVIEWED");
    assert_eq!(json["as_of"], "2027-12-01");
    let dest = json["destinations"].as_array().unwrap().iter().find(|d| d["id"] == "openai-eu-gpt").unwrap();
    assert_eq!(dest["lapsed"], true);
    assert_eq!(dest["declared_retention"], "zdr-contracted");
    assert_eq!(dest["retention"], "unknown");
    assert_eq!(dest["training_use"], "unknown");
    let codes: Vec<&str> = json["findings"].as_array().unwrap().iter().map(|f| f["code"].as_str().unwrap()).collect();
    assert!(codes.contains(&"declaration-lapsed"), "{codes:?}");

    let out = aegisq(&["policy", "lint", &org, "--as-of", "2027-12-01"]);
    let text = stdout(&out);
    assert!(text.contains("openai-eu-gpt: retention unknown, training_use unknown [lapsed after 2027-11-30"), "{text}");
    // The day before, the declaration holds.
    let out = aegisq(&["policy", "lint", &org, "--as-of", "2027-11-30"]);
    assert!(stdout(&out).contains("openai-eu-gpt: retention zdr-contracted, training_use excluded-by-contract (review by 2027-11-30)"));
}

#[test]
fn lint_errors_exit_1() {
    let tmp = tempfile::tempdir().unwrap();
    let org = read("org.policy.toml").replacen("default_class = \"confidential\"\n", "", 1);
    let path = write(&tmp, "org.toml", &org);
    let out = aegisq(&["policy", "lint", &path, "--as-of", "2027-01-01"]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(stdout(&out).contains("error   missing-default-class"), "{}", stdout(&out));
    assert!(stderr(&out).contains("1 lint error(s)"));
}

#[test]
fn unusable_documents_and_wrong_parents_exit_2() {
    let tmp = tempfile::tempdir().unwrap();
    let org = fixture("org.policy.toml");
    // A waiver in a project file.
    let waiver = read("waivers.toml");
    let entry = &waiver[waiver.find("[[waiver]]").unwrap()..];
    let project = write(&tmp, "project.toml", &format!("{}\n{entry}", read("support.policy.toml")));
    let out = aegisq(&["policy", "lint", &project]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("cannot waive"), "{}", stderr(&out));
    assert!(out.stdout.is_empty());

    // Unknown keys, a v1 rule file, a missing file, a bad date.
    let unknown = write(&tmp, "unknown.toml", &format!("{}\ncolour = \"blue\"\n", read("org.policy.toml")));
    for args in [
        vec!["policy", "lint", unknown.as_str()],
        vec!["policy", "lint", "crates/aegisq-cli/tests/policy/archive-key-transport.toml"],
        vec!["policy", "lint", "no/such/file.toml"],
        vec!["policy", "lint", org.as_str(), "--as-of", "2027-13-01"],
    ] {
        let out = aegisq(&args);
        assert_eq!(code(&out), 2, "{args:?}: {}", stderr(&out));
        assert!(out.stdout.is_empty(), "{args:?}");
    }

    // A parent that is not the pinned one.
    let other = write(&tmp, "other-org.toml", &read("org.policy.toml").replacen("name = \"Corp", "name = \"Other", 1));
    let out = aegisq(&["policy", "lint", &fixture("support.policy.toml"), "--parent", &other]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("extends.sha256"), "{}", stderr(&out));
    let out = aegisq(&["policy", "lint", &fixture("waivers.toml"), "--parent", &other]);
    assert_eq!(code(&out), 0, "the other org still pins the same waiver file: {}", stderr(&out));
    let unpinned = write(&tmp, "unpinned.toml", &read("org.policy.toml").replacen("file_sha256 = \"", "# file_sha256 = \"", 1));
    let out = aegisq(&["policy", "lint", &fixture("waivers.toml"), "--parent", &unpinned]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("does not pin"), "{}", stderr(&out));
    let out = aegisq(&["policy", "lint", &org, "--parent", &org]);
    assert_eq!(code(&out), 2);
}

#[test]
fn output_files_are_written_only_on_success() {
    let tmp = tempfile::tempdir().unwrap();
    let out_path = tmp.path().join("lint.json");
    let out_str = out_path.to_str().unwrap();
    let out = aegisq(&["policy", "lint", &fixture("org.policy.toml"), "--as-of", "2027-01-01", "-f", "json", "-o", out_str]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(out.stdout.is_empty());
    let json: Value = serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    assert_eq!(json["errors"], 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&out_path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let bad = tmp.path().join("bad.json");
    let project = write(&tmp, "p.toml", &format!("{}\n[waivers]\nmax_days = 9\n", read("support.policy.toml")));
    let out = aegisq(&["policy", "lint", &project, "-o", bad.to_str().unwrap()]);
    assert_eq!(code(&out), 2);
    assert!(!bad.exists());
}
