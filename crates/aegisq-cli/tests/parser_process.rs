//! `aegisq scan` parses source code in a process of its own (THREAT_MODEL
//! T5b): what that process may use, and that it changes no result.

#![cfg(feature = "ast")]

use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_aegisq");

/// The limit on memory holds before the first file is read.
#[cfg(target_os = "linux")]
#[test]
fn the_parser_process_has_limits() {
    use std::io::{Read, Write};
    let mut child = Command::new(BIN).arg("parser-process").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut to = child.stdin.take().unwrap();
    // Python, one byte of text.
    to.write_all(b"\0\x01\0\0\0a").unwrap();
    let mut length = [0; 4];
    child.stdout.as_mut().unwrap().read_exact(&mut length).unwrap();
    let limits = std::fs::read_to_string(format!("/proc/{}/limits", child.id())).unwrap();
    let limit = |name: &str| {
        let line = limits.lines().find(|l| l.starts_with(name)).unwrap_or_else(|| panic!("{name}: {limits}"));
        line[name.len()..].split_whitespace().take(2).map(String::from).collect::<Vec<_>>()
    };
    assert_eq!(limit("Max address space"), ["1073741824", "1073741824"]);
    assert_eq!(limit("Max core file size"), ["0", "0"]);
    // It ends when the scan does.
    drop(to);
    assert!(child.wait().unwrap().success());
}

/// Under a lower limit of the user's own, source is still parsed.
#[cfg(target_os = "linux")]
#[test]
fn a_lower_limit_on_memory_is_kept() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/syntax-cases");
    let script = "ulimit -v 800000 && exec \"$0\" scan \"$1\" --format json";
    let out = Command::new("/bin/sh").args(["-c", script, BIN, root]).output().unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["stats"]["syntax_fallbacks"], 0, "{}", report["stats"]);
    assert!(report["stats"]["syntax_analysed"].as_u64().unwrap() >= 20, "{}", report["stats"]);
}

/// The library parses in its own process; the command does not. Both find the
/// same in the examples of every grammar.
#[test]
fn the_parser_process_changes_no_result() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/syntax-cases");
    let out = Command::new(BIN).args(["scan", root, "--format", "json"]).output().unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let command: Vec<(String, u64, String, String)> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
            (text(&f["location"]["path"]), f["location"]["line"].as_u64().unwrap_or(0), text(&f["detector"]), text(&f["evidence"]))
        })
        .collect();
    let library = aegisq_discovery::scan(root.as_ref(), &aegisq_discovery::ScanOptions::default()).unwrap();
    let analysed = report["coverage"]["analysed"].clone();
    assert!(library.stats.syntax_analysed >= 20 && library.stats.syntax_fallbacks == 0, "{analysed}");
    let mut library: Vec<_> = library
        .findings
        .iter()
        .map(|f| (f.location.path.clone(), f.location.line.unwrap_or(0) as u64, f.detector.to_string(), f.evidence.clone()))
        .collect();
    let mut command = command;
    command.sort();
    library.sort();
    assert!(command.len() > 100, "{}", command.len());
    assert_eq!(command, library);
}
