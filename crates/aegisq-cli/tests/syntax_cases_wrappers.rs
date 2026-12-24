//! End-to-end: one-level wrapper following on examples/syntax-cases/wrappers.
//!
//! Each file defines a function that passes its parameter straight into a
//! key-size (or curve) argument, and calls it with a literal or a constant:
//! with syntax analysis (the default) the call gives the sized finding at
//! the line of the call, with a note naming the wrapper. A wrapper of a
//! wrapper (two levels), a parameter reassigned in the body, and calls
//! inside strings and comments give nothing. With `--no-syntax` only the
//! wrappers' own bodies are reported, with the size unknown.
#![cfg(feature = "ast")]

use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

type Row = (String, usize, String, String);

fn report(extra: &[&str]) -> Value {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/syntax-cases/wrappers");
    let mut args = vec!["scan", dir.to_str().unwrap(), "-f", "json"];
    args.extend_from_slice(extra);
    let out = Command::new(env!("CARGO_BIN_EXE_aegisq")).args(&args).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let r: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(r["warnings"].as_array().is_none_or(|w| w.is_empty()), "warnings: {}", r["warnings"]);
    r
}

fn findings(extra: &[&str]) -> Vec<Row> {
    let mut v: Vec<Row> = report(extra)["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["location"]["path"].as_str().unwrap().to_string(),
                f["location"]["line"].as_u64().unwrap() as usize,
                f["algorithm"]["name"].as_str().unwrap().to_string(),
                f["detector"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    v.sort();
    v
}

fn rows(expected: &[(&str, usize, &str, &str)]) -> Vec<Row> {
    let mut v: Vec<Row> = expected.iter().map(|(p, l, n, d)| (p.to_string(), *l, n.to_string(), d.to_string())).collect();
    v.sort();
    v
}

const PY: &str = "keys.py";
const JAVA: &str = "KeyFactory.java";
const GO: &str = "keys.go";
const TS: &str = "keys.ts";
const CS: &str = "KeyFactory.cs";
const RS: &str = "keys.rs";

/// What the wrappers' bodies give on their own, in both modes.
const BODIES: &[(&str, usize, &str, &str)] = &[
    (PY, 8, "RSA", "py.crypto.rsa.keygen"),
    (PY, 18, "RSA", "py.crypto.rsa.keygen"),
    (JAVA, 10, "RSA", "jvm.keypairgen"),
    (JAVA, 11, "RSA", "jvm.rsa.init.unsized"),
    (GO, 11, "RSA", "go.rsa.keygen.unsized"),
    (TS, 6, "RSA", "js.keypair"),
    (TS, 10, "RSA", "js.webcrypto"),
    (TS, 10, "SHA-256", "js.webcrypto.hash"),
    (CS, 7, "RSA", "cs.rsa"),
    (RS, 6, "RSA", "rs.openssl.rsa"),
];

#[test]
fn wrapper_calls_resolve_the_key_size_at_the_call() {
    let mut want = BODIES.to_vec();
    want.extend_from_slice(&[
        // Python: a literal, a module constant and a keyword argument. Not
        // line 24 (two levels), 25 (the parameter is reassigned), 26 (a
        // string) or 27 (a comment).
        (PY, 21, "RSA-1024", "py.crypto.rsa.keygen.bits"),
        (PY, 22, "RSA-1024", "py.crypto.rsa.keygen.bits"),
        (PY, 23, "RSA-3072", "py.crypto.rsa.keygen.bits"),
        // Java: a static final field, and a call through `this`. Not line 23
        // (two levels) or 24 (a string).
        (JAVA, 21, "RSA-1024", "jvm.rsa.init"),
        (JAVA, 22, "RSA-2048", "jvm.rsa.init"),
        // Go: a const and a literal. Not line 22 (two levels) or 23 (a
        // string and a comment).
        (GO, 20, "RSA-1024", "go.rsa.keygen"),
        (GO, 21, "RSA-2048", "go.rsa.keygen"),
        // TypeScript: a shorthand property, a WebCrypto algorithm object (its
        // hash is reported once, in the body) and a curve. Not line 24 (two
        // levels) or 25 (a template literal and a comment).
        (TS, 21, "RSA-1024", "js.node.keypair.rsa.bits"),
        (TS, 22, "RSA-2048", "js.webcrypto.rsa-sig.bits"),
        (TS, 23, "ECDH-secp256k1", "js.ecdh"),
        // C#: an expression-bodied method, a const field, a named argument
        // through `this`. Not line 19 (two levels) or 20 (a string and a
        // comment).
        (CS, 17, "RSA-1024", "cs.rsa.bits"),
        (CS, 18, "RSA-2048", "cs.rsa.bits"),
        // Rust (beyond the plan's list): a const and a literal. Not line 17
        // (two levels) or 18 (a string and a comment).
        (RS, 15, "RSA-1024", "rs.openssl.rsa.bits"),
        (RS, 16, "RSA-3072", "rs.openssl.rsa.bits"),
    ]);
    // With `experimental-helpers`, a call to a function whose body uses an
    // algorithm is itself a use (tests/corpus/README.md, "Direct and
    // transitive uses"): the two-level wrappers' calls to the one-level
    // wrapper, and the call whose parameter is reassigned, which the size
    // rules leave out, report the wrapper's algorithm, unsized.
    // The same rows are in tests/golden/experimental-helpers/syntax-cases.json.
    #[cfg(feature = "experimental-helpers")]
    want.extend_from_slice(&[
        (CS, 12, "RSA", "cs.rsa"),
        (GO, 16, "RSA", "go.rsa.keygen.unsized"),
        (JAVA, 17, "RSA", "jvm.keypairgen"),
        (PY, 13, "RSA", "py.crypto.rsa.keygen"),
        (PY, 25, "RSA", "py.crypto.rsa.keygen"),
        (RS, 11, "RSA", "rs.openssl.rsa"),
        (TS, 18, "RSA", "js.keypair"),
    ]);
    assert_eq!(findings(&[]), rows(&want));
}

#[test]
fn line_rules_alone_report_only_the_wrappers_bodies() {
    assert_eq!(findings(&["--no-syntax"]), rows(BODIES));
}

#[test]
fn notes_name_the_constant_and_the_wrapper() {
    let r = report(&[]);
    let note = |path: &str, line: u64| -> String {
        let f = r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["location"]["path"] == path && f["location"]["line"] == line)
            .unwrap_or_else(|| panic!("no finding at {path}:{line}"));
        f["notes"].as_array().unwrap().iter().map(|n| n.as_str().unwrap()).collect::<Vec<_>>().join(" | ")
    };
    let resolved = |path: &str, line: u64, what: &str| {
        let n = note(path, line);
        assert!(n.contains(&format!("syntax analysis resolved {what}")), "{path}:{line}: {n}");
    };
    resolved(PY, 21, "make_key(bits) = 1024 (line 7)");
    resolved(PY, 22, "ARCHIVE_KEY_BITS = 1024 (line 4), make_key(bits) = 1024 (line 7)");
    resolved(JAVA, 21, "LEGACY_BITS = 1024 (line 7), generator(bits) = 1024 (line 9)");
    resolved(GO, 21, "newKey(bits) = 2048 (line 10)");
    resolved(TS, 21, "LEGACY_MODULUS = 1024 (line 3), rsaKeys(modulusLength) = 1024 (line 5)");
    resolved(TS, 23, "agreement(curve) = \"secp256k1\" (line 12)");
    resolved(CS, 18, "Make(bits) = 2048 (line 7)");
    resolved(RS, 15, "LEGACY_BITS = 1024 (line 3), generate(bits) = 1024 (line 5)");
}
