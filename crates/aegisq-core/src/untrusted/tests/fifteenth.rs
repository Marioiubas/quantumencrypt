//! What the AI review of `876d2dd` (2026-12-28) found. Every value is made up.

use super::tenth::stays;
use super::*;

/// A-1: a value that is masked alone is masked next to an escape too, whatever
/// the run looks like as a whole. The rest of the run stays.
#[test]
fn a_value_between_escapes_is_masked() {
    let value = "gkaoqgaf7oeweuru";
    for escape in ["%2f", "%2F", "%2b", "%3d", "\\u002f", "\\u003d", "\\/"] {
        for text in [format!("x={value}{escape}"), format!("x: api{escape}v1{escape}{value}{escape}get")] {
            for shown in [redact(&text), mask_secrets(&text).into_owned()] {
                assert_eq!(shown, text.replace(value, "[REDACTED]"));
            }
        }
        // The digits of the escape can go with it.
        let shown = redact(&format!("x {escape}{value}"));
        assert!(shown.ends_with("[REDACTED]"), "{shown}");
    }
    for (text, want) in [
        ("a 12345678901234567890%2fn", "a [REDACTED]%2fn"),
        ("(30909905930128728276298121562604%3dkey", "([REDACTED]%3dkey"),
        ("%2fcCBNNAUiXUQL75Jg", "%2f[REDACTED]"),
        ("api%2fv1%2fkey%2fq7Xz2LpV9mKd4RtYb8Wz", "api%2fv1%2fkey%2f[REDACTED]"),
        ("%2\\/00fa7aa07707f0f0affa\\/%2FCJXYFJGICUZHPUBRZEIDT", "%2\\/[REDACTED]/%2F[REDACTED]"),
        // Only the part with the digits of the escape (B-5).
        ("account\\u003d123456789012", "account\\u003d[REDACTED]"),
        ("u=https%3A%2F%2Fweb.example.org%2Fweb%2F20210921155107%2Fdoc", "u=https%3A%2F%2Fweb.example.org%2Fweb%2F[REDACTED]%2Fdoc"),
    ] {
        assert_eq!(redact(text), want, "{text}");
    }
    stays(&[
        "3%2fgohixykdeytguu md5",
        "-%2Bmd5aaaaa1//md5",
        "proxy%2fv0.0.0-20210921155107-089bfa567519%2fmd5",
        "arn%2fkey%2f1234abcd-12ab-34cd-56ef-1234567890ab%2fmd5",
        "docs%2fgetting_started%2finstallation%2fmd5",
    ]);
}

/// A-3: the name of a value can stand before a part of the file that is left out
/// where the value counts.
#[test]
fn a_value_is_masked_by_what_stands_before_it_in_any_reading() {
    let part = "\"swordfish42\"; f();\n";
    let text = format!("var password =\n{part}\"hunter2xyzzy\"; md5();\n");
    let without = text.replace(part, &format!("{}\n", " ".repeat(part.len() - 1)));
    let at = text.find("\"hunter").unwrap();
    let line = text[at..].trim_end();
    assert_eq!(Context::new(&text).redact(line, at, 0), line);
    assert_eq!(Context::with(&text, vec![&without]).redact(line, at, 0), "\"[REDACTED]\"; md5();");
    // And what the whole text says still counts.
    let at = text.find("\"sword").unwrap();
    assert_eq!(Context::with(&text, vec![&" ".repeat(text.len())]).redact(part.trim_end(), at, 0), "\"[REDACTED]\"; f();");
}
