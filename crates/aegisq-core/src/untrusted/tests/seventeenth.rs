//! What the AI review of `540d041` (2026-12-29) found. Every value is made up.

use super::tenth::stays;
use super::*;

/// A-7: what follows an AWS key ID is a part of the credential where `Bearer` or
/// `Basic` stands before it, or a dot after the ID.
#[test]
fn what_goes_on_after_a_key_id_is_masked() {
    for (text, want) in [
        ("Bearer AKIAIOSFODNN7EXAMPLE-tiger-lily-9", "Bearer [REDACTED]"),
        ("Bearer v1-AKIAIOSFODNN7EXAMPLE-tiger-lily-9", "Bearer [REDACTED]"),
        ("Bearer AKIAIOSFODNN7EXAMPLE-tiger.lily-9", "Bearer [REDACTED]"),
        ("AKIAIOSFODNN7EXAMPLE.hunter2x", "[REDACTED]"),
        ("ASIAIOSFODNN7EXAMPLE.hunter2x.tiger-lily", "[REDACTED]"),
        ("x AKIAIOSFODNN7EXAMPLE%2Fus y", "x [REDACTED]%2Fus y"),
    ] {
        assert_eq!(mask_secrets(text), want, "{text}");
        assert_eq!(redact(text), want, "{text}");
    }
    let secret = "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY";
    for text in [
        format!("CN=AKIAIOSFODNN7EXAMPLE.{secret}"),
        format!("AKIAIOSFODNN7EXAMPLE.{secret}"),
        format!("Authorization: Basic AKIAIOSFODNN7EXAMPLE/{secret}"),
    ] {
        let shown = safe_identifier(&text, 200);
        assert!(shown.contains("[REDACTED]") && !shown.contains("wJal") && !shown.contains("AKIA"), "{text} -> {shown}");
    }
}

/// B-23: a quotation mark that is escaped does not end the literal it is in.
#[test]
fn an_escaped_quotation_mark_hides_nothing_after_its_literal() {
    for (text, want) in [
        ("var token = s.Replace(\"\\u0022\", \"\"); h = SHA1.Create();", "var token = s.Replace(\"[REDACTED]\", \"\"); h = SHA1.Create();"),
        (
            "password = q.replace('%27', \"'\"); md = hashlib.md5(password)",
            "password = q.replace('[REDACTED]', \"'\"); md = hashlib.md5(password)",
        ),
        (
            "apiKey = unescape(\"%22\"); c = createCipheriv(\"aes-128-cbc\", k)",
            "apiKey = unescape(\"[REDACTED]\"); c = createCipheriv(\"aes-128-cbc\", k)",
        ),
        ("x = '{%22token%22:%22hunter2 hunter%22}'; md5(x)", "x = '{%22token%22:%22[REDACTED]%22}'; md5(x)"),
        ("x = \"{\\x27token\\x27: \\x27hunter2 hunter\\x27}\"; md5(x)", "x = \"{\\x27token\\x27: \\x27[REDACTED]\\x27}\"; md5(x)"),
        ("password=%22hunter2 hunter%22 md5", "password=[REDACTED]%22 md5"),
    ] {
        assert_eq!(redact(text), want, "{text}");
    }
}

/// B-25: a format of numbers or of text is no escape.
#[test]
fn a_format_after_a_name_hides_nothing_after_it() {
    stays(&["printf(\"key=%20s\", md5(x));", "print(\"key=%64s\" % hashlib.md5(k).hexdigest())"]);
    assert_eq!(redact("log.Printf(\"secret=%64x\", sha256.Sum256(b))"), "log.Printf(\"secret=[REDACTED]\", sha256.Sum256(b))");
    // `@` and the quotation marks are escapes there.
    assert_eq!(redact("https%3A%2F%2Fuser%3Ahunter2hunter%40x"), "https%3A%2F%2F[REDACTED]%40x");
    assert_eq!(redact("{%22token%22:%22hunter2hunter%22}"), "{%22token%22:%22[REDACTED]%22}");
}

/// A password that looks random only with the escaped quotation mark in it.
#[test]
fn a_password_with_an_escaped_quotation_mark_is_masked() {
    for text in [
        "connect(\"Rv7h6N\\x27$~VU_z#uA\"); h = md5(x)",
        "connect('9WnDv~i2_Q\\u00227aXKq'); h = md5(x)",
        "db: \"keKej!rBKP.u5X8\\x27CM\", md5",
        "db: '!Vbt8ze:a%22bzW,vY4s', md5",
    ] {
        let shown = redact(text);
        assert!(shown.contains("[REDACTED]") && shown.contains("md5"), "{text} -> {shown}");
        assert!(!["Rv7h", "VU_z", "9WnD", "aXKq", "keKe", "u5X8", "Vbt8", "vY4s"].iter().any(|p| shown.contains(p)), "{text} -> {shown}");
    }
}
