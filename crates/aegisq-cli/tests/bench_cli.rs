//! End-to-end: `aegisq bench kat` exit codes and report formats.
#![cfg(feature = "bench")]

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

fn aegisq(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).output().unwrap()
}

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../aegisq-bench/vectors")
}

#[test]
fn embedded_vectors_pass_and_report_as_json() {
    let out = aegisq(&["bench", "kat", "--format", "json"]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["format"], "aegisq-bench-kat/1");
    assert_eq!(doc["schema_version"], "1");
    assert_eq!(doc["totals"]["fail"], 0);
    assert!(doc["totals"]["pass"].as_u64().unwrap() > 100);
    let names: Vec<_> = doc["providers"].as_array().unwrap().iter().map(|p| p["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["aws-lc-rs", "rustcrypto"]);
}

#[test]
fn one_provider_into_a_text_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("kat.txt");
    let out = aegisq(&["bench", "kat", "--provider", "rustcrypto", "--output", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty());
    let text = std::fs::read_to_string(file).unwrap();
    assert!(text.contains("0 failed"), "{text}");
    assert!(!text.contains("aws-lc-rs"), "{text}");
}

#[test]
fn a_wrong_expected_value_exits_1() {
    let dir = tempfile::tempdir().unwrap();
    let name = "ML-KEM-encapDecap-FIPS203.json";
    let mut set: Value = serde_json::from_str(&std::fs::read_to_string(vectors().join(name)).unwrap()).unwrap();
    let group = set["testGroups"].as_array_mut().unwrap().iter_mut().find(|g| g["function"] == "decapsulation").unwrap();
    let k = group["tests"][0]["k"].as_str().unwrap();
    let flipped = format!("{}{}", &k[..k.len() - 1], if k.ends_with('0') { '1' } else { '0' });
    group["tests"][0]["k"] = Value::String(flipped);
    std::fs::write(dir.path().join(name), set.to_string()).unwrap();

    let out = aegisq(&["bench", "kat", "--vectors", dir.path().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Failures:") && text.contains("k differs"), "{text}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("known-answer test(s) failed"));
}

#[test]
fn usage_errors_exit_2() {
    let out = aegisq(&["bench", "kat", "--provider", "openssl"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown provider 'openssl' (known: aws-lc-rs, rustcrypto)"));

    let dir = tempfile::tempdir().unwrap();
    let out = aegisq(&["bench", "kat", "--vectors", dir.path().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("holds no ACVP vector sets"));
}

/// Names and values of a vector file reach the text report on their own line
/// and without escape codes (review of 2026-12-23, U78-F8 and EXT-F8). The
/// JSON report keeps the value and escapes it.
#[test]
fn text_from_a_vector_file_cannot_forge_report_lines() {
    let dir = tempfile::tempdir().unwrap();
    let set = |param: &str| {
        serde_json::json!({"algorithm": "ML-KEM", "mode": "keyGen", "revision": "FIPS203", "testGroups": [
        {"tgId": 1, "testType": "AFT", "parameterSet": param, "tests": [{"tcId": 1}]}]})
    };
    let forged = "ML-KEM-512\n  999 passed, 0 failed\u{1b}[2J\u{202e}\u{9b}";
    std::fs::write(dir.path().join("a.json"), set(forged).to_string()).unwrap();
    let run = |format: &str| aegisq(&["bench", "kat", "--vectors", dir.path().to_str().unwrap(), "--format", format]);
    let out = run("text");
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.lines().any(|l| l.trim_start().starts_with("999 passed")), "{text}");
    for out in [text, String::from_utf8(run("json").stdout).unwrap()] {
        assert!(!out.contains(['\u{1b}', '\u{202e}', '\u{9b}']), "{out:?}");
    }
    let doc: Value = serde_json::from_slice(&run("json").stdout).unwrap();
    assert_eq!(doc["results"][0]["parameter_set"], forged);
}

/// `--vectors` names a `*.json` file it did not run, and refuses a set the
/// manifest lists that is gone (U78-F6, EXT-F2).
#[test]
fn a_vector_set_never_drops_out_unseen() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["ML-KEM-keyGen-FIPS203.json", "ML-KEM-encapDecap-FIPS203.json"] {
        std::fs::copy(vectors().join(name), dir.path().join(name)).unwrap();
    }
    let run = || aegisq(&["bench", "kat", "--vectors", dir.path().to_str().unwrap()]);
    std::fs::write(dir.path().join("ML-DSA-sigVer-FIPS204.json"), "").unwrap();
    let out = run();
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stderr).contains("ML-DSA-sigVer-FIPS204.json is not an ACVP vector set"));
    // With the repository's manifest, which lists all eight sets.
    std::fs::copy(vectors().join("MANIFEST.json"), dir.path().join("MANIFEST.json")).unwrap();
    assert_eq!(run().status.code(), Some(2), "the emptied set");
    std::fs::remove_file(dir.path().join("ML-DSA-sigVer-FIPS204.json")).unwrap();
    let out = run();
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("is listed in MANIFEST.json but is not there"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A provider that was asked for and ran nothing was not tested (U78-F10).
#[test]
fn a_named_provider_that_ran_nothing_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let name = "SLH-DSA-keyGen-FIPS205.json";
    std::fs::copy(vectors().join(name), dir.path().join(name)).unwrap();
    let run = |extra: &[&str]| aegisq(&[&["bench", "kat", "--vectors", dir.path().to_str().unwrap()], extra].concat());
    // aws-lc-rs has no SLH-DSA. There by default, it is only named.
    let out = run(&[]);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(err.contains("no known-answer test ran for the provider aws-lc-rs"), "{err}");
    let out = run(&["--provider", "aws-lc-rs", "--provider", "rustcrypto"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("no known-answer test ran for the provider aws-lc-rs"));
}

/// One that ran a part is named with the number of the others (U78b-10).
#[test]
fn a_named_provider_that_skipped_a_part_is_named() {
    let out = aegisq(&["bench", "kat", "--provider", "aws-lc-rs"]);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(err.contains("the provider aws-lc-rs answered") && err.contains("were not tested"), "{err}");
    // Nobody asked for one that is there by default.
    let out = aegisq(&["bench", "kat"]);
    assert!(!String::from_utf8_lossy(&out.stderr).contains("were not tested"));
}
