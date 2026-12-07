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
