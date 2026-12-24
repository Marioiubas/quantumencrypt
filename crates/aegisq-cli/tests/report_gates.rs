//! The gates that read a finished report, `diff --fail-on-new` and
//! `policy check`: what the report cannot show (an incomplete scan, a new
//! finding behind a suppression, scopes the scanned tree declared itself)
//! must not turn into a pass.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).env_remove("SOURCE_DATE_EPOCH").output().expect("run aegisq");
    let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
    (out.status.code().expect("aegisq exited normally"), text(out.stdout), text(out.stderr))
}

fn expect(args: &[&str], want: i32) -> (String, String) {
    let (got, stdout, stderr) = run(args);
    assert_eq!(got, want, "aegisq {args:?}\nstdout: {stdout}\nstderr: {stderr}");
    (stdout, stderr)
}

/// A temporary directory with a `tree` to scan and its reports beside it.
struct Dir(tempfile::TempDir);

impl Dir {
    fn new(files: &[(&str, &str)]) -> Dir {
        let d = Dir(tempfile::tempdir().unwrap());
        for (rel, body) in files {
            d.write(&format!("tree/{rel}"), body);
        }
        d
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.path().join(rel)
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.path(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    /// Scan `tree` into `<name>.json` and `<name>.cdx.json`.
    fn scan(&self, name: &str, extra: &[&str]) -> (String, String) {
        let (json, cbom) = (self.path(&format!("{name}.json")), self.path(&format!("{name}.cdx.json")));
        let tree = self.path("tree");
        let mut args = vec!["scan", s(&tree), "--json", s(&json), "--cbom", s(&cbom)];
        args.extend(extra);
        expect(&args, 0);
        (s(&json).to_string(), s(&cbom).to_string())
    }
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// A finding of priority `info`.
const SHA256: (&str, &str) = ("src/a.py", "import hashlib\nh = hashlib.sha256(b'x')\n");
/// A file in a language without rules: the scan is incomplete.
const SWIFT: &str = "import CryptoKit\nlet k = P256.Signing.PrivateKey()\n";

/// U78-F1. What an incomplete scan did not analyse is not in the report, so
/// "nothing new" is not known.
#[test]
fn a_diff_gate_does_not_pass_on_an_incomplete_scan() {
    let d = Dir::new(&[SHA256]);
    let before = d.scan("before", &[]);
    d.write("tree/app/x.swift", SWIFT);
    let after = d.scan("after", &[]);
    for (b, a) in [(&before.0, &after.0), (&before.1, &after.1), (&before.0, &after.1)] {
        let (stdout, _) = expect(&["diff", b, a], 0);
        assert!(stdout.contains("incomplete"), "{stdout}");
        let (_, stderr) = expect(&["diff", b, a, "--fail-on-new", "critical"], 1);
        assert!(stderr.contains("inconclusive") && stderr.contains("--fail-on-new also fails on an incomplete scan"), "{stderr}");
        let (_, stderr) = expect(&["diff", b, a, "--fail-on-new", "critical", "--allow-incomplete"], 0);
        assert!(stderr.contains("this is not a security pass"), "{stderr}");
        // A complete later scan passes; the older one may have been anything.
        let (_, stderr) = expect(&["diff", a, b, "--fail-on-new", "critical"], 0);
        assert!(!stderr.contains("does not say whether"), "{stderr}");
        let (json, _) = expect(&["diff", b, a, "-f", "json"], 0);
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!((&v["before"]["coverage_complete"], &v["after"]["coverage_complete"]), (&true.into(), &false.into()));
    }
    // Without a gate there is nothing to allow.
    expect(&["diff", &before.0, &after.0, "--allow-incomplete"], 2);
}

/// Reports of the releases before coverage was recorded still pass a gate,
/// with a note.
#[test]
fn a_report_without_coverage_is_named_and_still_gated_on_its_findings() {
    let d = Dir::new(&[SHA256]);
    let (json, _) = d.scan("now", &[]);
    let mut v: Value = serde_json::from_slice(&std::fs::read(&json).unwrap()).unwrap();
    v.as_object_mut().unwrap().remove("coverage");
    d.write("old.json", &v.to_string());
    let old = d.path("old.json");
    let (_, stderr) = expect(&["diff", &json, s(&old), "--fail-on-new", "info"], 0);
    assert!(stderr.contains("does not say whether its scan was complete"), "{stderr}");
}

/// U78-F2. Fingerprints number equal calls in a file by position, so a new
/// call placed above an old one takes over its fingerprint. Suppressing the
/// old one in the same change must not hide the new one.
#[test]
fn a_new_finding_is_not_hidden_by_suppressing_an_old_one() {
    let d = Dir::new(&[("a.py", "import hashlib\nold = hashlib.md5(b'x')\n")]);
    let (before, _) = d.scan("before", &[]);
    d.write("tree/a.py", "import hashlib\nnew = hashlib.md5(b'password')\n# aegisq:ignore legacy checksum\nold = hashlib.md5(b'x')\n");
    let (after, _) = d.scan("after", &[]);
    expect(&["diff", &before, &after, "--fail-on-new", "critical"], 1);
}

/// U78-F8. A file name cannot add a line, a link or a control sequence to
/// the text or Markdown of a diff.
#[cfg(unix)]
#[test]
fn a_hostile_file_name_stays_text_in_a_diff() {
    let d = Dir::new(&[SHA256]);
    let (before, _) = d.scan("before", &[]);
    d.write("tree/x`<img src=q>|\u{1b}[31m\n::error::pwned\u{202e}.py", "import hashlib\nh = hashlib.md5(b'x')\n");
    let (after, _) = d.scan("after", &[]);
    for f in ["text", "markdown"] {
        let (out, _) = expect(&["diff", &before, &after, "-f", f], 0);
        assert!(out.contains("pwned"), "{out}");
        assert!(!out.contains('\u{1b}') && !out.contains('\u{202e}'), "{out:?}");
        assert!(!out.lines().any(|l| l.starts_with("::error")), "{out}");
    }
}

/// U78-F9. A small CBOM that asks for millions of values is refused before
/// it is built in memory.
#[test]
fn a_cbom_with_too_many_parts_is_refused() {
    let d = Dir::new(&[]);
    let many = "{},".repeat(500_100);
    d.write("big.json", &format!(r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{}{{}}]}}"#, many));
    let big = d.path("big.json");
    let (_, stderr) = expect(&["diff", s(&big), s(&big)], 2);
    assert!(stderr.contains("cannot be read"), "{stderr}");
}
