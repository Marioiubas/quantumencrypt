//! What the AI review of `a05e150` (2026-12-29) found. Every value is made up.

use super::tenth::stays;
use super::*;

const ESCAPES: [&str; 12] = ["%2f", "%2F", "%2b", "%3d", "%3D", "%253D", "\\u002f", "\\u003d", "\\u002B", "\\x2f", "\\x3D", "\\/"];

fn hidden(text: &str, value: &str) {
    for shown in [redact(text), mask_secrets(text).into_owned()] {
        assert!(!shown.contains(value) && shown.contains("[REDACTED]"), "{text} -> {shown}");
    }
}

/// A-4: a token with a known prefix, and a value that looks random, are masked
/// beside every escape, on either side and on both.
#[test]
fn a_token_beside_an_escape_is_masked() {
    let values = [
        "AKIAIOSFODNN7EXAMPLE",
        "ASIAIOSFODNN7EXAMPLE",
        "eyJhbGciOi7",
        "xoxb-made-up-1234567890",
        "ghp_16C7e42F292c6912E7710c838347Ae178B4a",
        "npm_59fNcRyz59fNcRyz59fNcRyz59fNcRyz59fN",
        "gkaoqgaf7oeweuru",
        "q7Xz2LpV9mKd4RtYb8Wz",
    ];
    for value in values {
        hidden(&format!("x {value} y"), value);
        for escape in ESCAPES {
            for (before, after) in [("", ""), ("a", ""), ("", "us"), ("api", "get"), ("", "9451838606091059"), ("v1", "123456789012")] {
                hidden(&format!("x {before}{escape}{value} y"), value);
                hidden(&format!("x {value}{escape}{after} y"), value);
                hidden(&format!("x {before}{escape}{value}{escape}{after} y"), value);
            }
        }
    }
    // What is no part of the token stays.
    for (text, want) in [
        ("x AKIAIOSFODNN7EXAMPLE%2Fus y", "x [REDACTED]%2Fus y"),
        // With a number beside it the whole run looks random.
        ("x AKIAIOSFODNN7EXAMPLE/20130524/us-east-1 y", "x [REDACTED] y"),
        ("x AKIAIOSFODNN7EXAMPLE/AKIAFDRGAAJBCIFAVNRY/us y", "x [REDACTED]/[REDACTED]/us y"),
        ("x a%3dAKIAIOSFODNN7EXAMPLE y", "x a%3d[REDACTED] y"),
    ] {
        assert_eq!(redact(text), want, "{text}");
    }
}

/// B-14: a name, an operator or an address with escapes in it means what it
/// stands for.
#[test]
fn what_an_escape_stands_for_is_read() {
    for text in [
        "x password%3Dhunter2hunter y",
        "x password%253Dhunter2hunter y",
        "x password\\u003dhunter2hunter y",
        "{\\\"token\\\"\\u003a\\\"hunter2hunter\\\"}",
        "\\u0022token\\u0022\\u003a\\u0022hunter2hunter\\u0022",
        "%7B%22password%22%3A%22hunter2hunter%22%7D",
        "x https%3A%2F%2Fuser%3Ahunter2hunter%40host.example%2Fx y",
        "x https:\\/\\/user:hunter2hunter@host.example\\/x y",
    ] {
        hidden(text, "hunter2hunter");
    }
}

/// B-15, B-18 and B-19.
#[test]
fn what_stands_beside_a_value_does_not_decide_on_it() {
    for (text, value) in [
        ("x: 9qehtlrirkjryph03ufmo=", "9qehtlrirkjryph03ufmo"),
        ("x AKIAIOSFODNN7EXAMPLE= y", "AKIAIOSFODNN7EXAMPLE"),
        ("x gkaoqgaf7oeweuru\\/q7Xz2LpV9mKd4RtYb8Wz", "gkaoqgaf7oeweuru"),
        ("x gkaoqgaf7oeweuru\\/q7Xz2LpV9mKd4RtYb8Wz", "q7Xz2LpV9mKd4RtYb8Wz"),
    ] {
        hidden(text, value);
    }
    for escape in ["%3a", "%20", "%26", "%252f", "\\x3D", "\\u0026"] {
        hidden(&format!("x id{escape}gkaoqgaf7oeweuru y"), "gkaoqgaf7oeweuru");
    }
}

/// The text around a masked value, and text without a secret, stay as written.
#[test]
fn text_with_escapes_that_holds_no_secret_stays() {
    stays(&[
        "printf(\"%3d of %20s: md5\", n, name)",
        "url = \"https%3A%2F%2Fexample.org%2Fdocs%2Fmd5\"",
        "\"https:\\/\\/example.org\\/docs\\/sha256\"",
        "alg%3DRSA-OAEP%26enc%3DA256GCM",
        "path = \"C:\\\\users\\\\x3d\\\\md5\"",
        "\"algorithm\\u003dAES-128-CBC\"",
        "100% of 25% md5",
        "%é%2é\\u00é\\x md5",
        "key%2Fvalue%3Fversion%3D2",
    ]);
}

/// Many escapes take no more than time in proportion.
#[test]
fn escapes_are_read_in_linear_time() {
    let time = |n: usize| {
        let text = "a%2fgkaoqgaf7oeweuru\\u003d".repeat(n);
        (0..3)
            .map(|_| {
                let start = std::time::Instant::now();
                assert!(!mask_secrets(&text).contains("gkaoqgaf"));
                start.elapsed()
            })
            .min()
            .unwrap()
    };
    let (small, large) = (time(2_000), time(16_000));
    assert!(large < small * 24 + std::time::Duration::from_millis(50), "{small:?} {large:?}");
}
