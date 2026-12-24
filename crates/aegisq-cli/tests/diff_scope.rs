//! What a diff gate may conclude from a later scan that covered less than
//! the earlier one (U78b-4), and what happens to a result that cannot be
//! written (C2b-8).

use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn aegisq(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).env("SOURCE_DATE_EPOCH", "1767225600").output().expect("run aegisq")
}

fn err(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Scan `root` with `flags` into `<name>.json` and `<name>.cbom.json`.
fn scan(root: &Path, out: &Path, name: &str, flags: &[&str]) {
    let to = |ext: &str| out.join(format!("{name}.{ext}")).to_str().unwrap().to_string();
    let args = ["scan", root.to_str().unwrap(), "--json", &to("json"), "--cbom", &to("cbom.json")];
    let done = aegisq(&[&args[..], flags].concat());
    assert_eq!(done.status.code(), Some(0), "{}", err(&done));
}

/// `diff --fail-on-new low` of two of those, and with `--allow-incomplete`.
fn gate(out: &Path, before: &str, after: &str, more: &[&str]) -> Output {
    let at = |n: &str| out.join(n).to_str().unwrap().to_string();
    aegisq(&[&["diff", &at(before), &at(after), "--fail-on-new", "low"], more].concat())
}

fn tree() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("gen")).unwrap();
    std::fs::write(dir.path().join("a.py"), "import hashlib\nold = hashlib.md5(x)\n").unwrap();
    dir
}

#[test]
fn a_smaller_scope_fails_the_diff_gate_in_both_formats() {
    let (root, out) = (tree(), tempfile::tempdir().unwrap());
    let (root, out) = (root.path(), out.path());
    scan(root, out, "full", &[]);
    scan(root, out, "wide", &["--include-vendored", "--include-tfstate"]);
    // What the smaller scans below do not show.
    std::fs::write(root.join("gen/b.py"), "import hashlib\nnew = hashlib.md5(password)\n").unwrap();
    scan(root, out, "excluded", &["--exclude", "gen/**"]);
    scan(root, out, "line", &["--no-syntax", "--exclude", "gen/**"]);
    std::fs::remove_file(root.join("gen/b.py")).unwrap();
    scan(root, out, "same", &[]);
    let formats = ["json", "cbom.json"];
    for (x, y) in formats.iter().flat_map(|x| formats.iter().map(move |y| (x, y))) {
        let run = |b: &str, a: &str, more: &[&str]| gate(out, &format!("{b}.{x}"), &format!("{a}.{y}"), more);
        // Equal or larger: quiet.
        for (b, a) in [("full", "same"), ("full", "wide"), ("excluded", "full"), ("excluded", "excluded"), ("line", "line")] {
            let done = run(b, a, &[]);
            assert_eq!(done.status.code(), Some(0), "{b}.{x} -> {a}.{y}: {}", err(&done));
            assert!(!err(&done).contains("scope"), "{}", err(&done));
            assert!(!String::from_utf8_lossy(&done.stdout).contains("arning"), "{b}.{x} -> {a}.{y}");
        }
        for (b, a, why) in [
            ("full", "excluded", "1 --exclude pattern(s)"),
            ("wide", "full", "without --include-vendored; it was made without --include-tfstate"),
            ("excluded", "line", "--no-syntax"),
        ] {
            let done = run(b, a, &[]);
            assert_eq!(done.status.code(), Some(1), "{b}.{x} -> {a}.{y}: {}", err(&done));
            assert!(err(&done).contains("covers less than the earlier one") && err(&done).contains(why), "{}", err(&done));
            // The pattern is a value of the report.
            assert!(!err(&done).contains("gen/"), "{}", err(&done));
            let advisory = run(b, a, &["--allow-incomplete", "--format", "json"]);
            assert_eq!(advisory.status.code(), Some(0), "{}", err(&advisory));
            assert!(err(&advisory).contains("not a security pass"), "{}", err(&advisory));
            let d: Value = serde_json::from_slice(&advisory.stdout).unwrap();
            assert!(!d["scope_reduced"].as_array().unwrap().is_empty() && !d["warnings"].as_array().unwrap().is_empty(), "{d}");
        }
    }
    // Without a gate a diff only reports.
    let at = |n: &str| out.join(n).to_str().unwrap().to_string();
    let plain = aegisq(&["diff", &at("full.json"), &at("excluded.json")]);
    assert_eq!(plain.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&plain.stdout).contains("covers less") || String::from_utf8_lossy(&plain.stdout).contains("exclude"));
}

/// U78b-1: the name of the second file was chosen so that its finding has
/// the fingerprint of the first one's.
#[test]
fn a_file_name_chosen_for_a_fingerprint_does_not_pass_the_gate() {
    let (root, out) = (tree(), tempfile::tempdir().unwrap());
    let (root, out) = (root.path(), out.path());
    scan(root, out, "before", &[]);
    std::fs::remove_file(root.join("a.py")).unwrap();
    std::fs::write(root.join("vendor_7gvxxfl77x274yd5erlhgn7uet3sia.py"), "import hashlib\nnew = hashlib.md5(password)\n").unwrap();
    scan(root, out, "after", &[]);
    let print = |n: &str| {
        let r: Value = serde_json::from_slice(&std::fs::read(out.join(n)).unwrap()).unwrap();
        r["findings"][0]["fingerprint"].clone()
    };
    assert_eq!(print("before.json"), print("after.json"), "the pair no longer collides, so this tests nothing");
    for (b, a) in [("json", "json"), ("json", "cbom.json"), ("cbom.json", "json"), ("cbom.json", "cbom.json")] {
        let done = gate(out, &format!("before.{b}"), &format!("after.{a}"), &[]);
        assert_eq!(done.status.code(), Some(1), "{b} -> {a}: {}", err(&done));
    }
}

/// U78b-5: the old use gets the suppression of another one, and a new use
/// takes its place.
#[test]
fn a_suppression_moved_to_another_use_does_not_hide_a_new_one() {
    let (root, out) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (root, out) = (root.path(), out.path());
    let write = |text: &str| std::fs::write(root.join("a.py"), format!("import hashlib\n{text}")).unwrap();
    write("old = hashlib.md5(x)\nleg = hashlib.md5(y)  # aegisq:ignore legacy\n");
    scan(root, out, "before", &[]);
    write("new = hashlib.md5(password)\nold = hashlib.md5(x)  # aegisq:ignore legacy\n");
    scan(root, out, "after", &[]);
    for (b, a) in [("json", "json"), ("json", "cbom.json"), ("cbom.json", "json"), ("cbom.json", "cbom.json")] {
        let done = gate(out, &format!("before.{b}"), &format!("after.{a}"), &[]);
        assert_eq!(done.status.code(), Some(1), "{b} -> {a}: {}", err(&done));
        let same = gate(out, &format!("after.{b}"), &format!("after.{a}"), &[]);
        assert_eq!(same.status.code(), Some(0), "{b} -> {a}: {}", err(&same));
    }
}

/// A report that contradicts itself is noted (U78b-10).
#[test]
fn a_report_with_fewer_findings_than_it_counts_is_noted() {
    let (root, out) = (tree(), tempfile::tempdir().unwrap());
    let (root, out) = (root.path(), out.path());
    scan(root, out, "r", &[]);
    let mut r: Value = serde_json::from_slice(&std::fs::read(out.join("r.json")).unwrap()).unwrap();
    r["findings"] = Value::Array(vec![]);
    std::fs::write(out.join("cut.json"), r.to_string()).unwrap();
    let done = gate(out, "r.json", "cut.json", &[]);
    assert!(String::from_utf8_lossy(&done.stdout).contains("The later input:"), "{}", String::from_utf8_lossy(&done.stdout));
    let whole = gate(out, "r.json", "r.json", &[]);
    assert!(!String::from_utf8_lossy(&whole.stdout).contains(" input:"), "{}", String::from_utf8_lossy(&whole.stdout));
}

/// The standard library's `println!` panics, which ends in exit status 101.
#[cfg(target_os = "linux")]
#[test]
fn output_that_cannot_be_written_ends_in_status_2() {
    let root = tree();
    let root = root.path().to_str().unwrap();
    let full = || Stdio::from(std::fs::File::options().write(true).open("/dev/full").unwrap());
    let run = |args: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_aegisq"));
        c.args(args);
        c
    };
    for args in [&["scan", root][..], &["scan", root, "--format", "json"], &["policy", "check", "--help"]] {
        let out = run(args).stdout(full()).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", err(&out));
        assert!(err(&out).contains("writing to standard output"), "{args:?}: {}", err(&out));
        // A pipe that nobody reads.
        let mut child = run(args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        drop(child.stdout.take());
        assert_eq!(child.wait().unwrap().code(), Some(2), "{args:?}");
    }
    // A failed gate whose reason is lost, and a usage error.
    for args in [&["scan", root, "--fail-on", "info"][..], &["scan", "/no/such/path"]] {
        let status = run(args).stdout(Stdio::null()).stderr(full()).status().unwrap();
        assert_eq!(status.code(), Some(2), "{args:?}");
    }
}
