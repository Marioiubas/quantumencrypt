//! No sign that the reading of source code knows makes it take the square of a
//! line's length, however often it is repeated: T-1, T-2 and T-3 of the review of
//! `97dccee`. Three reviews in a row found one that a list of known slow inputs
//! did not have, so this takes every sign, every pair of signs and every token,
//! in every language.

use aegisq_discovery::{scan_bytes_with, ScanStats};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const SIGNS: &[char] = &[
    '/', '*', '#', '\'', '"', '`', '(', ')', '[', ']', '{', '}', '@', '$', '%', '\\', '<', '>', '?', '!', ';', ':', ',', '=', '-', '_',
    '.', '+', '~', '^', '&', '|', 'a', '0', ' ',
];

/// What some language gives a meaning that its signs do not have alone.
const TOKENS: &[&str] = &[
    "/**/",
    "/*a*/ ",
    "/**/ ",
    "/* ",
    "*/",
    "/*/",
    "//a ",
    "%q(",
    "%w[",
    "%q{",
    "%q<",
    "%q!",
    "%r{",
    "%(a",
    "a %w[",
    "'''",
    "\"\"\"",
    "$@\"",
    "$\"{",
    "$\"\"\"",
    "@\"",
    "@$\"",
    "r#\"",
    "r##",
    "R\"(",
    "R\"a(",
    "u8\"",
    "rb'",
    "f\"{",
    "b\"",
    "#{",
    "\"#{",
    "${",
    "`${",
    "{$",
    "\"{$",
    "\"${",
    "<?php ",
    "<?=",
    "?>",
    "<?php ?>",
    "<<<",
    "<<<A ",
    "<<~A ",
    "<<A",
    "#region ",
    "#if ",
    "#define a ",
    "<a ",
    "</a>",
    "<!--",
    "new ",
    "md5(",
    "md5 (",
    "md5",
    "sha1(/*",
    "(a,",
    "\"a\"+",
    "\"a\" ",
    "\"a\\",
    "'/*'",
    "\"/*\"",
    "return /",
    "(/",
    "=/",
    "/[",
    "=begin ",
    "0x1",
    "1e",
    "1_",
    "a::",
    "->a",
    "a?.",
    "a!.",
    "\\u0027",
    "\\u000a",
    "System.Security.Cryptography.",
];

const FILES: &[&str] = &["a.py", "A.java", "a.kt", "a.go", "a.js", "a.rs", "a.c", "A.cs", "a.sol", "a.rb", "a.php"];

/// The units of `units` that a file of one line, `length` bytes long, is slow with.
fn slow(units: &[String], length: usize, limit: Duration) -> Vec<String> {
    let time = |file: &str, unit: &str| {
        let start = if file == "a.php" { "<?php " } else { "" };
        let text = format!("{start}{}\n", unit.repeat(length / unit.len()));
        let started = Instant::now();
        scan_bytes_with(file, text.as_bytes(), time::OffsetDateTime::UNIX_EPOCH, false, &mut ScanStats::default());
        started.elapsed()
    };
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        let work = || {
            let mut slow = Vec::new();
            loop {
                let n = next.fetch_add(1, Ordering::Relaxed);
                let (Some(file), unit) = (FILES.get(n / units.len()), &units[n % units.len()]) else { return slow };
                // A machine with other work can be slow once.
                let took = (0..3).map(|_| time(file, unit)).find(|t| *t < limit);
                if took.is_none() {
                    slow.push(format!("{file} {unit:?}"));
                }
            }
        };
        let threads: Vec<_> = (0..4).map(|_| s.spawn(work)).collect();
        threads.into_iter().flat_map(|t| t.join().expect("reads")).collect()
    })
}

/// All pairs, on a line that takes a few milliseconds where the time grows as
/// the length does, and several seconds where it grows as the square and a
/// step is dear.
#[test]
fn a_sign_repeated_on_one_line_is_read_in_linear_time() {
    let pairs = SIGNS.iter().flat_map(|a| SIGNS.iter().map(move |b| format!("{a}{b}")));
    let more = TOKENS.iter().flat_map(|t| ["", "\\", "'", "\n"].map(|end| format!("{t}{end}")));
    let units: Vec<String> = pairs.chain(more).collect();
    let slow = slow(&units, 60_000, Duration::from_millis(1500));
    assert!(slow.is_empty(), "{} are slow: {:?}", slow.len(), &slow[..slow.len().min(40)]);
}

/// Fewer units on a line ten times as long, for squares with a cheap step.
#[test]
fn a_sign_repeated_on_a_very_long_line_is_read_in_linear_time() {
    let units: Vec<String> = SIGNS.iter().map(char::to_string).chain(TOKENS.iter().map(|t| t.to_string())).collect();
    let slow = slow(&units, 600_000, Duration::from_secs(5));
    assert!(slow.is_empty(), "{} are slow: {:?}", slow.len(), &slow[..slow.len().min(40)]);
}
