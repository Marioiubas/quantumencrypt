//! End-to-end: `aegisq bench sizes` report formats, labelling and exit code.
#![cfg(feature = "bench")]

use serde_json::Value;
use std::process::{Command, Output};

fn aegisq(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).output().unwrap()
}

#[test]
fn json_report_into_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("sizes.json");
    let out = aegisq(&["bench", "sizes", "--format", "json", "--output", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty());
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(doc["format"], "aegisq-bench-sizes/1");
    assert_eq!(doc["schema_version"], "1");
    assert!(doc["note"].as_str().unwrap().starts_with("capacity-planning data, not a security property"));
    assert_eq!(doc["totals"]["fail"], 0);

    let set = |name: &str| doc["parameter_sets"].as_array().unwrap().iter().find(|p| p["name"] == name).cloned().unwrap();
    assert_eq!(set("ML-KEM-768")["public_key"], 1184);
    assert_eq!(set("ML-KEM-768")["ciphertext"], 1088);
    assert_eq!(set("ML-DSA-65")["signature"], 3309);
    assert_eq!(set("SLH-DSA-SHA2-128s")["signature"], 7856);
    assert_eq!(set("SLH-DSA-SHA2-128f")["signature"], 17088);

    let hs = doc["handshake"]["results"].as_array().unwrap();
    let hello = |g: &str, k: &str| hs.iter().find(|h| h["group"] == g).unwrap()[k].as_u64().unwrap();
    assert!(hello("X25519MLKEM768", "client_hello") >= hello("X25519", "client_hello") + 1184);
    assert!(hello("MLKEM768", "server_hello") >= hello("X25519", "server_hello") + 1088 - 32);
    assert!(hs.iter().all(|h| h["verdict"] == "pass" && h["negotiated"] == h["group"]), "{hs:?}");
}

#[test]
fn text_report_is_labelled_and_listed_in_help() {
    let out = aegisq(&["bench", "sizes"]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("capacity-planning data, not a security property"), "{text}");
    assert!(text.contains("SecP256r1MLKEM768") && text.contains("ML-DSA-87"), "{text}");
    assert!(text.contains("skipped aws-lc-rs: not exposed by aws-lc-rs 1.19"), "{text}");

    let help = aegisq(&["bench", "--help"]);
    assert!(String::from_utf8_lossy(&help.stdout).contains("sizes"), "bench sizes is no longer hidden");
}

#[test]
fn usage_errors_exit_2() {
    assert_eq!(aegisq(&["bench", "sizes", "--format", "yaml"]).status.code(), Some(2));
    assert_eq!(aegisq(&["bench", "sizes", "--bogus"]).status.code(), Some(2));
}
