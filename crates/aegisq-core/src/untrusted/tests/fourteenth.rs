//! What the fuzz campaign on `c2c2a5e` (2026-12-28) found. Every value is made up.

use super::tenth::stays;
use super::*;

/// `\u002f` is a slash, and twelve digits after it are short of a secret. But
/// the report shows sixteen digits in a row, which are always masked.
#[test]
fn digits_that_go_on_after_those_of_an_escape_are_masked() {
    for text in [
        "sn\\u002ffffffffffff7tace",
        "sn\\u002bffffffffffff7",
        "a\\u003daaaaaaaaaaa1",
        "sn%2ffffffffffffff7",
        "x = \"sn\\u002ffffffffffff7\" # md5",
    ] {
        for shown in [redact(text), mask_secrets(text).into_owned()] {
            assert!(shown.contains("[REDACTED]") && !shown.contains("fffffff") && !shown.contains("aaaaaaa"), "{text}: {shown}");
        }
    }
    stays(&[
        "path\\u002fdeadbeefca md5",
        "application\\u002fjson md5",
        "https:\\u002f\\u002fexample.com\\u002fdocs\\u002fmd5",
        "https%3a%2f%2fexample.com%2fdocs%2fmd5",
    ]);
}
