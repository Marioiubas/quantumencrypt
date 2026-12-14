//! End-to-end: the Rust syntax rules on examples/syntax-cases/rust, and a
//! scan of this repository's own Rust sources.
//!
//! Every finding is listed: with syntax analysis (the default) the scan must
//! produce exactly these, and with `--no-syntax` exactly the line-rule
//! findings below, so the difference is what the Rust grammar adds
//! (multi-line calls, method chains, `const` and `static` items, immutable
//! `let` bindings) and removes (names inside strings, raw strings, macro
//! string arguments and comments).
#![cfg(feature = "ast")]

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

type Row = (String, usize, String, String);

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn scan(dir: &Path, extra: &[&str]) -> Value {
    let mut args = vec!["scan", dir.to_str().unwrap(), "-f", "json"];
    args.extend_from_slice(extra);
    let out = Command::new(env!("CARGO_BIN_EXE_aegisq")).args(&args).output().unwrap();
    assert!(matches!(out.status.code(), Some(0 | 1)), "{}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_slice(&out.stdout).unwrap()
}

/// Algorithm findings as (path, line, algorithm, detector), sorted.
fn rows_of(r: &Value) -> Vec<Row> {
    let mut v: Vec<Row> = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["algorithm"].is_object())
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

fn findings(extra: &[&str]) -> Vec<Row> {
    let r = scan(&repo().join("examples/syntax-cases/rust"), extra);
    assert!(r["warnings"].as_array().is_none_or(|w| w.is_empty()), "warnings: {}", r["warnings"]);
    assert_eq!(r["findings"].as_array().unwrap().len(), rows_of(&r).len(), "only algorithm findings expected");
    rows_of(&r)
}

fn rows(expected: &[(&str, usize, &str, &str)]) -> Vec<Row> {
    let mut v: Vec<Row> = expected.iter().map(|(p, l, n, d)| (p.to_string(), *l, n.to_string(), d.to_string())).collect();
    v.sort();
    v
}

const KEYS: &str = "keys.rs";
const TLS: &str = "tls.rs";
const PQ: &str = "pq.rs";

#[test]
fn rust_syntax_cases_produce_exactly_the_expected_findings() {
    let want = rows(&[
        (KEYS, 4, "RSA", "rs.rsa.pkcs1v15.encrypt"),
        // A `const` resolved into a call.
        (KEYS, 11, "RSA-1024", "rs.rsa.keygen"),
        // A `static`, in a call that is the receiver of `.expect(…)` on the next line.
        (KEYS, 15, "RSA-2048", "rs.openssl.rsa.bits"),
        // `RsaPrivateKey::new(` split over four lines.
        (KEYS, 20, "RSA-1024", "rs.rsa.keygen"),
        (KEYS, 27, "RSA", "rs.rsa.pkcs1v15.encrypt"),
        // A parameter and a `let mut` are never resolved.
        (KEYS, 31, "RSA", "rs.rsa"),
        (KEYS, 37, "RSA", "rs.rsa"),
        // An immutable `let`.
        (KEYS, 42, "RSA-3072", "rs.rsa.keygen"),
        (KEYS, 46, "ECDSA-secp256k1", "rs.openssl.nid.curve"),
        (KEYS, 50, "SHA-1", "rs.openssl.md"),
        // `LEGACY_BITS as u32`.
        (KEYS, 54, "RSA-1024", "rs.openssl.rsa.bits"),
        (TLS, 4, "ECDSA-P256", "rs.ring.ecdsa"),
        (TLS, 8, "X25519MLKEM768", "rs.rustls.kx_group"),
        (TLS, 9, "X25519", "rs.rustls.kx_group"),
        (TLS, 12, "ECDSA-P256", "rs.ring.ecdsa"),
        (TLS, 12, "RSA", "rs.ring.rsa"),
        (TLS, 12, "SHA-1", "rs.ring.rsa"),
        (TLS, 15, "ECDSA-P256", "rs.ring.ecdsa"),
        (TLS, 19, "ChaCha20-Poly1305", "rs.ring.aead"),
        (TLS, 23, "SHA-1", "rs.ring.digest"),
        (TLS, 27, "ML-KEM-768", "rs.awslc.mlkem"),
        // A groups list held in a `const` declared after its use.
        (TLS, 35, "X25519MLKEM768", "rs.openssl.groups"),
        (TLS, 35, "X25519", "rs.openssl.groups"),
        (TLS, 41, "RSA-2048", "rs.awslc.rsa.keysize"),
        (PQ, 3, "Ed25519", "rs.ed25519"),
        (PQ, 4, "ECDSA-secp256k1", "rs.k256"),
        (PQ, 5, "ML-DSA-65", "rs.mldsa"),
        (PQ, 6, "ML-KEM-1024", "rs.mlkem"),
        // `p256::{ecdh::…}`: a use list.
        (PQ, 7, "ECDH-P256", "rs.ecdh.use_list"),
        (PQ, 14, "ML-KEM-1024", "rs.mlkem"),
        (PQ, 15, "ML-DSA-65", "rs.mldsa"),
        (PQ, 21, "ML-KEM-768", "rs.mlkem.params"),
        (PQ, 24, "HMAC-SHA-1", "rs.hmac"),
        (PQ, 25, "HMAC-SHA-1", "rs.hmac"),
    ]);
    assert_eq!(findings(&[]), want);
}

#[test]
fn line_rules_alone_get_these_wrong() {
    let want = rows(&[
        (KEYS, 4, "RSA", "rs.rsa.pkcs1v15.encrypt"),
        // False positives from a string constant.
        (KEYS, 8, "MD5", "rs.hash"),
        (KEYS, 8, "RSA-512", "rs.rsa.keygen"),
        // Key size unknown without the constants.
        (KEYS, 11, "RSA", "rs.rsa"),
        (KEYS, 15, "RSA", "rs.openssl.rsa"),
        (KEYS, 20, "RSA", "rs.rsa"),
        // The trailing comment counts as code.
        (KEYS, 27, "MD5", "rs.hash"),
        (KEYS, 27, "RSA", "rs.rsa.pkcs1v15.encrypt"),
        (KEYS, 31, "RSA", "rs.rsa"),
        (KEYS, 37, "RSA", "rs.rsa"),
        (KEYS, 42, "RSA", "rs.rsa"),
        (KEYS, 46, "ECDSA-secp256k1", "rs.openssl.nid.curve"),
        (KEYS, 50, "SHA-1", "rs.openssl.md"),
        (KEYS, 54, "RSA", "rs.openssl.rsa"),
        // A line inside a block comment, and one inside a raw string.
        (KEYS, 58, "DSA", "rs.openssl.dsa"),
        (KEYS, 61, "RSA-768", "rs.openssl.rsa.bits"),
        (TLS, 4, "ECDSA-P256", "rs.ring.ecdsa"),
        (TLS, 8, "X25519MLKEM768", "rs.rustls.kx_group"),
        (TLS, 9, "ECDH-P384", "rs.rustls.kx_group"),
        (TLS, 9, "X25519", "rs.rustls.kx_group"),
        (TLS, 12, "ECDSA-P256", "rs.ring.ecdsa"),
        (TLS, 12, "RSA", "rs.ring.rsa"),
        (TLS, 12, "SHA-1", "rs.ring.rsa"),
        (TLS, 15, "ECDSA-P256", "rs.ring.ecdsa"),
        (TLS, 19, "ChaCha20-Poly1305", "rs.ring.aead"),
        (TLS, 23, "SHA-1", "rs.ring.digest"),
        (TLS, 27, "ML-KEM-768", "rs.awslc.mlkem"),
        // A string argument of `println!`.
        (TLS, 31, "ECDH-P256", "rs.rustls.named_group"),
        (TLS, 31, "SecP256r1MLKEM768", "rs.rustls.kx_group"),
        (TLS, 41, "RSA-2048", "rs.awslc.rsa.keysize"),
        (PQ, 3, "Ed25519", "rs.ed25519"),
        (PQ, 4, "ECDSA-secp256k1", "rs.k256"),
        (PQ, 5, "ML-DSA-65", "rs.mldsa"),
        (PQ, 6, "ML-KEM-1024", "rs.mlkem"),
        (PQ, 7, "ECDH-P256", "rs.ecdh.use_list"),
        (PQ, 14, "ML-KEM-1024", "rs.mlkem"),
        (PQ, 15, "ML-DSA-65", "rs.mldsa"),
        (PQ, 18, "ML-KEM-768", "rs.mlkem"),
        (PQ, 18, "X25519", "rs.x25519"),
        (PQ, 21, "ECDSA-P384", "rs.ecdsa"),
        (PQ, 21, "ML-KEM-768", "rs.mlkem.params"),
        (PQ, 24, "HMAC-SHA-1", "rs.hmac"),
        (PQ, 25, "HMAC-SHA-1", "rs.hmac"),
    ]);
    assert_eq!(findings(&["--no-syntax"]), want);
}

/// Acceptance: scanning this repository does not report the algorithm names
/// that its own Rust test fixtures and rule tables hold in string literals.
/// The discovery crate's sources name crypto APIs only in strings (rule
/// patterns, test inputs) and comments, so with syntax analysis none of them
/// is an algorithm finding; with line rules alone (the negative control)
/// they are. Private-key PEM headers are a different detector and are kept
/// on purpose: a private key pasted into a string literal is still a leak.
#[test]
fn scanning_this_repository_ignores_fixtures_in_rust_string_literals() {
    let crates = repo().join("crates");
    // Source-rule findings (not the private-key header detector) in the discovery crate.
    let in_discovery = |rows: &[Row]| -> Vec<Row> {
        rows.iter().filter(|r| r.0.starts_with("aegisq-discovery/") && r.3 != "pem.private-key").cloned().collect()
    };

    let with = scan(&crates, &[]);
    let syntax = rows_of(&with);
    // The one real use (AQ-09): binary/digest.rs hashes image layers with
    // SHA-256 and SHA-512, and syntax analysis must report exactly that.
    let digest = "aegisq-discovery/src/binary/digest.rs";
    let (real, rest): (Vec<Row>, Vec<Row>) = in_discovery(&syntax).into_iter().partition(|r| r.0 == digest);
    assert_eq!(rest, Vec::<Row>::new());
    let named: Vec<(&str, &str)> = real.iter().map(|r| (r.2.as_str(), r.3.as_str())).collect();
    assert_eq!(named, [("SHA-256", "rs.hash"), ("SHA-512", "rs.hash")], "{real:?}");
    // Every .rs file was parsed; none fell back to line rules.
    assert_eq!(with["stats"]["syntax_fallbacks"], 0, "{}", with["stats"]);
    // Code that does use crypto APIs is still reported (aegisq-bench names
    // the rustls key-exchange groups it measures).
    assert!(syntax.iter().any(|r| r.0.starts_with("aegisq-bench/") && r.2 == "X25519MLKEM768"), "{syntax:?}");

    let lines = rows_of(&scan(&crates, &["--no-syntax"]));
    let control = in_discovery(&lines);
    assert!(control.len() >= 20, "line rules should report the fixtures: {control:?}");
    for name in ["RSA-2048", "ML-KEM-768", "ECDSA-P256", "X25519MLKEM768"] {
        assert!(control.iter().any(|r| r.2 == name && r.0.ends_with(".rs")), "{name}: {control:?}");
    }
    // Private-key headers in test strings are reported in both modes.
    let pem = |r: &Value| r["findings"].as_array().unwrap().iter().filter(|f| f["detector"] == "pem.private-key").count();
    assert!(pem(&with) > 0);
}
