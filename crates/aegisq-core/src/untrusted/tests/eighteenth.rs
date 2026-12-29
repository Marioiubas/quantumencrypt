//! What the AI review of `ace308a` (2026-12-29) found. Every value is made up.

use super::tenth::stays;
use super::*;

/// A-9: `%20s` is a space where a value goes on after the letter.
#[test]
fn a_secret_that_begins_like_a_format_is_masked() {
    for text in [
        "--password%20s!lver-moon",
        "--password%20s:lver-moon",
        "--password%20s\"lver-moon\" x",
        "docker%20login%20--password%20d@tigerlily-moon",
        "\"cmd=login%20--token%20x$ilver-moon\"",
        "--password%20s\u{f6}me-moon9",
        "ENV%20DB_PASSWORD%20s!lver-moon",
        "login%20--password%20s$lver-moon%20--user%20bob",
    ] {
        let shown = redact(text);
        assert!(shown.contains("[REDACTED]") && !shown.contains("moon") && !shown.contains("lver"), "{text} -> {shown}");
    }
    stays(&["printf(\"key=%20s, %64x).\", md5(x));", "print('key=%20s: %64x' % hashlib.md5(k))", "log(`key=%20s`, md5(x))"]);
}

/// B-32: an escaped quotation mark of the other kind ends nothing and hides
/// nothing after the literal that it stands in.
#[test]
fn an_escaped_mark_of_the_other_kind_hides_nothing_after_its_literal() {
    for (text, want) in [
        ("password = \"it%27s\"; h = md5(x)", "password = \"[REDACTED]\"; h = md5(x)"),
        ("password = \"tiger-lily%27\"; h = md5(x)", "password = \"[REDACTED]\"; h = md5(x)"),
        ("f('{\"token\": \"hunter2%27\", \"alg\": \"RS256\"}', x)", "f('{\"token\": \"[REDACTED]\", \"alg\": \"RS256\"}', x)"),
        ("apiKey = \"x1y%27\"; h = md5(x); g(\"it%27s\")", "apiKey = \"[REDACTED]\"; h = md5(x); g(\"it%27s\")"),
        ("password = 'a\\\"b'; h = md5(x)", "password = '[REDACTED]'; h = md5(x)"),
        ("{\"password\":\"O\\u0027Brien9x\",\"alg\":\"RS256\"}", "{\"password\":\"[REDACTED]\",\"alg\":\"RS256\"}"),
        (
            "String apiKey = \"tiger\\u0027lily\"; MessageDigest.getInstance(\"MD5\")",
            "String apiKey = \"[REDACTED]\"; MessageDigest.getInstance(\"MD5\")",
        ),
        (
            "c = AES.new(b\"\\x1b\\x27\\x93\\x6c\\xda\\x31\\x18\\x51\\xa6\\xf7\\x96\\xff\\xd5\\x19\\x8c\\x02\", AES.MODE_ECB)",
            "c = AES.new(b\"[REDACTED]\", AES.MODE_ECB)",
        ),
        (
            "c = AES.new(b'\\x1b\\x22\\x93\\x6c\\xda\\x31\\x18\\x51\\xa6\\xf7\\x96\\xff\\xd5\\x19\\x8c\\x02', AES.MODE_ECB)",
            "c = AES.new(b'[REDACTED]', AES.MODE_ECB)",
        ),
    ] {
        assert_eq!(redact(text), want, "{text}");
    }
    // The apostrophe of a word starts no literal that could end in the value, and
    // a value with an end of its own ends there.
    for text in [
        "don't send {\\\"password\\\": \\\"tiger it's lily\\\"}",
        "the users' config = \"{\\\"password\\\": \\\"it's tiger lily\\\"}\"",
        "the users' config = \"{\\\"password\\\": \\\"it's tiger lily",
        "f<'x>(k: 'x) \"{\\\"password\\\": \\\"tiger's lily\\\"}\" 'x",
    ] {
        let shown = redact(text);
        assert!(!shown.contains("tiger") && !shown.contains("lily"), "{text} -> {shown}");
    }
}
