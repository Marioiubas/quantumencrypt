//! What the AI reviews of `ace308a` and `c259816` (2026-12-29) found. Every value is made up.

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

/// B-40 of the review of `c259816`: nor is it a format before a sign that an
/// escape stands for.
#[test]
fn a_sign_that_is_escaped_after_the_letter_is_of_the_secret() {
    for text in [
        "--password%20s.%21lver-moon",
        "--password%20s:%40lver-moon",
        "--password%20s.\\u0021lver-moon",
        "--password%20s.\\x21lver-moon",
        "ENV%20DB_PASSWORD%20s,%24lver-moon",
    ] {
        let shown = redact(text);
        assert!(shown.contains("[REDACTED]") && !shown.contains("moon") && !shown.contains("ver"), "{text} -> {shown}");
    }
    stays(&[
        "printf(\"key=%20s:%20s:%64x\\n\", a, b, md5(x));",
        "printf(\"key=%20s.%s\\n\", a, md5(x));",
        "printf('key=%20s,\\t%64x', a, md5(x));",
    ]);
}

/// A-11 of the review of `c259816`: a value that an escaped quotation mark opens
/// can go on in the next literal.
#[test]
fn a_secret_in_the_literal_after_an_escaped_mark_of_the_other_kind_is_masked() {
    for text in [
        "$q = \"UPDATE u SET password = \\'\" . md5(\"tiger-lily\") . \"\\'\";",
        "sb.append(\"ALTER USER bob IDENTIFIED BY \\'\").append(\"tiger lily\").append(\"\\'\");",
        "cout << \"password=\\'\" << \"tiger-lily\" << \"\\'\";",
        "echo \"password=\\'\", \"tiger lily\", \"\\'\";",
        "s = \"password=\\'\"; s += \"tiger lily\"; s += \"\\'\";",
        "strcpy(s, \"password=\\'\"); strcat(s, \"tiger lily\"); strcat(s, \"\\'\");",
        "x = \"password=\\'\" + (a ? \"tiger lily\" : \"moon\") + \"\\'\"",
        "s = \"password=\\'\" + getenv(\"DB\", \"tiger lily\") + \"\\'\"",
        "[\"mysql -u root --password=\\'\", \"tiger lily\", \"\\'\"].join(\"\")",
        "const q = \"password=\\u0027\".concat(\"tiger-lily\").concat(\"\\u0027\");",
        "q = 'password=\\\"' << 'tiger-lily' << '\\\"'",
        // B-38: marks that do not pair up.
        "curl -d '{\\\"password\\\": \\\"it'\\''s tiger lily",
        "'POST /login' body '{\\\"password\\\": \\\"it's tiger lily...",
        "5\" 'IDENTIFIED BY \\'tiger\"lilymoon\\''",
        "$q = \"password = \\'tiger {$a[\"k\"]} lily\\'\";",
        // B-32: what comes after the literal is hidden with it.
        "password = \"tiger%27lily\"; h = md5(x)",
        "password = 'tiger\\\"lily'; h = md5(x)",
        "{\"password\":\"tiger\\u0027lily\",\"alg\":\"RS256\"}",
        // The apostrophe of a word.
        "don't send {\\\"password\\\": \\\"tiger it's lily\\\"}",
        "the users' config = \"{\\\"password\\\": \\\"it's tiger lily\\\"}\"",
        "the users' config = \"{\\\"password\\\": \\\"it's tiger lily",
    ] {
        let shown = redact(text);
        assert!(shown.contains("[REDACTED]") && !shown.contains("tiger") && !shown.contains("lily"), "{text} -> {shown}");
    }
}
