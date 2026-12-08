//! `aegisq policy resolve` (docs/PLAN_2.0.md W1-05-policy-resolve): exit
//! codes, the effective policy and its SHA-256 on the command line. The
//! resolver's own cases, including the differential tests, are in
//! crates/aegisq-policy/tests/data_resolve.rs. Behind the non-default
//! `experimental-data-policy` feature.

#![cfg(feature = "experimental-data-policy")]

use aegisq_policy::rules::sha256_hex;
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

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn write(dir: &tempfile::TempDir, name: &str, text: &str) -> String {
    let p = dir.path().join(name);
    std::fs::write(&p, text).unwrap();
    p.to_str().unwrap().to_string()
}

#[test]
fn resolving_writes_the_effective_policy_and_names_its_digest() {
    let org = fixture("org.policy.toml");
    let support = fixture("support.policy.toml");
    let out = aegisq(&["policy", "resolve", "--parent", &org, &support]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = String::from_utf8(out.stdout.clone()).unwrap();
    assert_eq!(text, read("support.effective.toml"));
    let err = stderr(&out);
    assert!(err.contains(&format!("effective policy SHA-256 {}", sha256_hex(text.as_bytes()))), "{err}");
    assert!(err.contains("UNREVIEWED") && err.contains(&sha256_hex(read("org.policy.toml").as_bytes())), "{err}");

    // Byte-identical across runs, to a file as to stdout, and the pin holds.
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("effective.toml");
    let digest = sha256_hex(read("org.policy.toml").as_bytes());
    let again = aegisq(&["policy", "resolve", "--parent", &org, "--parent-sha256", &digest, &support, "--output", path.to_str().unwrap()]);
    assert_eq!(code(&again), 0, "{}", stderr(&again));
    assert!(again.stdout.is_empty());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // The effective policy lints clean as an org would.
    let lint = aegisq(&["policy", "lint", path.to_str().unwrap(), "--as-of", "2027-01-01"]);
    assert_eq!(code(&lint), 0, "{}", String::from_utf8_lossy(&lint.stdout));
    assert!(String::from_utf8_lossy(&lint.stdout).contains("Kind:     aegisq-policy (effective)"));
}

#[test]
fn a_wrong_parent_or_pin_exits_2_and_writes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let out_path = tmp.path().join("effective.toml");
    let out_s = out_path.to_str().unwrap();
    let org = fixture("org.policy.toml");
    let support = fixture("support.policy.toml");
    let other = write(&tmp, "other.toml", &read("org.policy.toml").replacen("name = \"Corp", "name = \"Other corp", 1));
    let zeros = "0".repeat(64);
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (vec!["--parent", &other, &support], "but the project pins"),
        (vec!["--parent", &org, "--parent-sha256", "00", &support], "64 hexadecimal digits"),
        (vec!["--parent", &org, "--parent-sha256", &zeros, &support], "but --parent-sha256 is"),
        (vec!["--parent", &support, &support], "must be an org data policy"),
        (vec!["--parent", &org, &org], "must be a project data policy"),
        (vec!["--parent", &org, "missing.toml"], "missing.toml"),
    ];
    for (args, needle) in cases {
        let mut all = vec!["policy", "resolve", "--output", out_s];
        all.extend(args.iter().copied());
        let out = aegisq(&all);
        assert_eq!(code(&out), 2, "{all:?}: {}", stderr(&out));
        assert!(stderr(&out).contains(needle), "{all:?}: {}", stderr(&out));
        assert!(out.stdout.is_empty());
        assert!(!out_path.exists(), "{all:?} wrote its output");
    }
}

#[test]
fn a_loosening_project_exits_2_with_every_refusal() {
    let tmp = tempfile::tempdir().unwrap();
    let org_text = read("org.policy.toml");
    let child = format!(
        "schema_version = 2\nkind = \"aegisq-policy\"\nlevel = \"project\"\nproject = \"support\"\n\
         extends = {{ sha256 = \"{}\" }}\ndefault_class = \"internal\"\nhide_destinations = [\"internal-llm\"]\n\
         [[source]]\nid = \"notes\"\nmatch = {{ mcp_server = [\"notes\"] }}\nclass = \"public\"\n",
        sha256_hex(org_text.as_bytes())
    );
    let child = write(&tmp, "child.toml", &child);
    let out_path = tmp.path().join("effective.toml");
    let out = aegisq(&["policy", "resolve", "--parent", &fixture("org.policy.toml"), &child, "-o", out_path.to_str().unwrap()]);
    assert_eq!(code(&out), 2, "{}", stderr(&out));
    let err = stderr(&out);
    for code in ["default-class-lowered", "hidden-protected-destination", "binding-below-default"] {
        assert!(err.contains(code), "{code}: {err}");
    }
    assert!(out.stdout.is_empty() && !out_path.exists());
}
