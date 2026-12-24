//! End-to-end: what syntax-aware analysis adds over line rules, on
//! examples/syntax-cases (multi-line calls, constants in another statement,
//! and algorithm names inside strings and comments).
#![cfg(feature = "ast")]

use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

fn findings(extra: &[&str]) -> Vec<(String, usize, String)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/syntax-cases");
    let mut args = vec!["scan", dir.to_str().unwrap(), "-f", "json"];
    args.extend_from_slice(extra);
    let out = Command::new(env!("CARGO_BIN_EXE_aegisq")).args(&args).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let r: Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut v: Vec<(String, usize, String)> = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["location"]["path"].as_str().unwrap().to_string(),
                f["location"]["line"].as_u64().unwrap() as usize,
                f["algorithm"]["name"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    v.sort();
    v
}

fn has(v: &[(String, usize, String)], path: &str, line: usize, name: &str) -> bool {
    v.iter().any(|(p, l, n)| p == path && *l == line && n == name)
}

#[test]
fn syntax_analysis_fixes_what_line_rules_get_wrong() {
    let ast = findings(&[]);
    let lines = findings(&["--no-syntax"]);

    // Multi-line call + constant: key size resolved to 1024 (classically broken).
    assert!(has(&ast, "keys.py", 11, "RSA-1024"));
    assert!(has(&lines, "keys.py", 11, "RSA") && !has(&lines, "keys.py", 11, "RSA-1024"));
    assert!(has(&ast, "signer.go", 13, "RSA-1024"));
    assert!(has(&lines, "signer.go", 13, "RSA") && !has(&lines, "signer.go", 13, "RSA-1024"));
    assert!(has(&ast, "LegacyCrypto.java", 16, "RSA-1024"));

    // Transformation string held in a constant, call split over two lines.
    assert!(has(&ast, "LegacyCrypto.java", 10, "3DES"));
    assert!(!has(&lines, "LegacyCrypto.java", 10, "3DES"));

    // Names in a string literal and in a trailing comment are not findings.
    assert!(has(&lines, "keys.py", 18, "MD5") && !has(&ast, "keys.py", 18, "MD5"));
    assert!(has(&lines, "keys.py", 22, "SHA-1") && !has(&ast, "keys.py", 22, "SHA-1"));
    assert!(has(&ast, "keys.py", 22, "SHA-256"));
}
