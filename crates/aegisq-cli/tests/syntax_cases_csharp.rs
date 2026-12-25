//! End-to-end: the C# syntax rules on examples/syntax-cases/csharp.
//!
//! Every finding is listed: with syntax analysis (the default) the scan must
//! produce exactly these, and with `--no-syntax` exactly the line-rule
//! findings below, so the difference is what the C# grammar adds (multi-line
//! calls, `const` fields, named arguments) and removes (names inside strings,
//! verbatim strings, raw strings, interpolated-string text and comments).
#![cfg(feature = "ast")]

use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

type Row = (String, usize, String, String);

fn findings(extra: &[&str]) -> Vec<Row> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/syntax-cases/csharp");
    let mut args = vec!["scan", dir.to_str().unwrap(), "-f", "json"];
    args.extend_from_slice(extra);
    let out = Command::new(env!("CARGO_BIN_EXE_aegisq")).args(&args).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let r: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(r["warnings"].as_array().is_none_or(|w| w.is_empty()), "warnings: {}", r["warnings"]);
    let mut v: Vec<Row> = r["findings"]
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

const LEGACY: &str = "LegacyKeys.cs";
const BOUNCY: &str = "BouncyLegacy.cs";
const PQ: &str = "PostQuantum.cs";

#[test]
fn csharp_syntax_cases_produce_exactly_the_expected_findings() {
    let want = rows(&[
        // const field resolved into a call.
        (LEGACY, 9, "RSA-1024", "cs.rsa.bits"),
        // `new RSACryptoServiceProvider(` split over two lines, const field.
        (LEGACY, 12, "RSA-1024", "cs.rsa.bits"),
        // Named argument.
        (LEGACY, 15, "RSA-2048", "cs.rsa.bits.named"),
        (LEGACY, 17, "ECDSA-P384", "cs.ecdsa.curve"),
        (LEGACY, 19, "RSA", "cs.rsa.padding.pkcs1"),
        (LEGACY, 21, "SHA-1", "cs.hash"),
        // Interpolated string: the hole is code, the text is not.
        (LEGACY, 27, "SHA-256", "cs.hash"),
        // A parameter is never resolved.
        (LEGACY, 33, "RSA", "cs.rsa"),
        (BOUNCY, 14, "RSA", "cs.bc.rsa.keygen"),
        // Multi-line BouncyCastle parameters with a const field.
        (BOUNCY, 15, "RSA-1024", "cs.bc.rsa.params"),
        // Transformation held in a const field, call split over two lines.
        (BOUNCY, 23, "3DES", "cs.bc.cipher"),
        (BOUNCY, 26, "RSA", "cs.bc.signer"),
        (BOUNCY, 26, "SHA-1", "cs.bc.signer"),
        (BOUNCY, 30, "ECDSA", "cs.bc.keypairgen"),
        (BOUNCY, 31, "ECDSA-secp256k1", "cs.bc.curve"),
        (BOUNCY, 36, "SHA-256", "cs.bc.digest"),
        // .NET 10 ML-KEM: the parameter set on the next line is resolved for
        // the call; the line naming it reports it too.
        (PQ, 7, "ML-KEM-1024", "cs.mlkem.generate"),
        (PQ, 8, "ML-KEM-1024", "cs.mlkem.param"),
        (PQ, 10, "ML-DSA-65", "cs.mldsa.generate"),
        (PQ, 12, "ECDH-P256", "cs.ecdh.curve"),
    ]);
    assert_eq!(findings(&[]), want);
}

#[test]
fn line_rules_alone_get_these_wrong() {
    let want = rows(&[
        // False positives from a string constant.
        (LEGACY, 7, "MD5", "cs.hash"),
        (LEGACY, 7, "RSA-512", "cs.rsa.bits"),
        // Key size unknown without the const field.
        (LEGACY, 9, "RSA", "cs.rsa"),
        (LEGACY, 12, "RSA", "cs.rsa"),
        (LEGACY, 15, "RSA-2048", "cs.rsa.bits.named"),
        (LEGACY, 17, "ECDSA-P384", "cs.ecdsa.curve"),
        (LEGACY, 19, "RSA", "cs.rsa.padding.pkcs1"),
        // The trailing comment counts as code.
        (LEGACY, 21, "MD5", "cs.hash"),
        (LEGACY, 21, "SHA-1", "cs.hash"),
        // A line inside a verbatim string.
        (LEGACY, 24, "3DES", "cs.symmetric"),
        // The text of an interpolated string.
        (LEGACY, 27, "MD5", "cs.hash"),
        (LEGACY, 27, "SHA-256", "cs.hash"),
        (LEGACY, 33, "RSA", "cs.rsa"),
        (BOUNCY, 14, "RSA", "cs.bc.rsa.keygen"),
        // The size is on a later line.
        (BOUNCY, 15, "RSA", "cs.bc.rsa.params.unsized"),
        (BOUNCY, 26, "RSA", "cs.bc.signer"),
        (BOUNCY, 26, "SHA-1", "cs.bc.signer"),
        (BOUNCY, 30, "ECDSA", "cs.bc.keypairgen"),
        (BOUNCY, 31, "ECDSA-secp256k1", "cs.bc.curve"),
        (BOUNCY, 36, "SHA-256", "cs.bc.digest"),
        // The class alone does not name the parameter set; the call does, with
        // its argument on the next line.
        (PQ, 7, "ML-KEM", "cs.mlkem"),
        (PQ, 7, "ML-KEM-1024", "cs.mlkem.generate"),
        (PQ, 8, "ML-KEM-1024", "cs.mlkem.param"),
        (PQ, 10, "ML-DSA-65", "cs.mldsa.generate"),
        (PQ, 12, "ECDH-P256", "cs.ecdh.curve"),
        // A line inside a raw string.
        (PQ, 15, "ECDH", "cs.ecdh"),
        (PQ, 15, "ML-KEM-768", "cs.mlkem.generate"),
    ]);
    assert_eq!(findings(&["--no-syntax"]), want);
}
