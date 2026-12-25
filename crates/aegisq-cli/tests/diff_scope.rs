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
    // The root of a repository, so that the place of a target in it is known.
    std::fs::create_dir(dir.path().join(".git")).unwrap();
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

/// V8-1: a later scan of a part of the tree, or without an export, covers
/// less, and the report never says where the repository is.
#[test]
fn a_scan_of_a_part_or_of_fewer_exports_fails_the_diff_gate() {
    let (root, out) = (tree(), tempfile::tempdir().unwrap());
    let (root, out) = (root.path(), out.path());
    let app = ["--subject", "app"];
    let export = out.join("kms.txt");
    std::fs::write(&export, r#"{"KeyMetadata": {"KeyId": "k", "KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY"}}"#).unwrap();
    let kms = ["--subject", "app", "--kms-export", export.to_str().unwrap()];
    std::fs::write(root.join("gen/b.py"), "x = 1\n").unwrap();
    // A submodule is a part of the repository around it.
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("sub/c.py"), "x = 1\n").unwrap();
    std::fs::write(root.join("sub/.git"), "gitdir: ../.git/modules/sub\n").unwrap();
    scan(root, out, "whole", &app);
    scan(root, out, "exports", &kms);
    scan(&root.join("gen"), out, "part", &app);
    scan(&root.join("sub"), out, "sub", &app);
    scan(&root.join("a.py"), out, "file", &app);
    let (plain, copy) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    std::fs::copy(root.join("a.py"), plain.path().join("a.py")).unwrap();
    scan(plain.path(), out, "nowhere", &app);
    std::fs::create_dir(copy.path().join(".git")).unwrap();
    std::fs::copy(root.join("a.py"), copy.path().join("a.py")).unwrap();
    scan(copy.path(), out, "copy", &app);
    for (x, y) in [("json", "json"), ("json", "cbom.json"), ("cbom.json", "json"), ("cbom.json", "cbom.json")] {
        let run = |b: &str, a: &str| gate(out, &format!("{b}.{x}"), &format!("{a}.{y}"), &[]);
        for (b, a, why) in [
            ("whole", "part", "not the part of the repository"),
            ("whole", "sub", "not the part of the repository"),
            ("part", "sub", "not the part of the repository"),
            ("whole", "file", "of another kind (file, and the earlier one directory)"),
            ("exports", "whole", "0 --kms-export file(s) and the earlier scan 1"),
        ] {
            let done = run(b, a);
            assert_eq!(done.status.code(), Some(1), "{b}.{x} -> {a}.{y}: {}", err(&done));
            assert!(err(&done).contains("covers less than the earlier one") && err(&done).contains(why), "{}", err(&done));
        }
        for (b, a) in [("whole", "copy"), ("part", "part"), ("exports", "exports")] {
            let done = run(b, a);
            assert_eq!(done.status.code(), Some(0), "{b}.{x} -> {a}.{y}: {}", err(&done));
            assert!(!String::from_utf8_lossy(&done.stdout).contains("arning"), "{b}.{x} -> {a}.{y}");
        }
        // It cannot be known: said, and no failure of its own.
        let done = run("whole", "nowhere");
        assert_eq!(done.status.code(), Some(0), "{}", err(&done));
        assert!(String::from_utf8_lossy(&done.stdout).contains("not in a repository"), "{}", String::from_utf8_lossy(&done.stdout));
    }
    // No absolute path, in any report.
    for name in ["whole", "part", "file", "nowhere", "exports"] {
        for ext in ["json", "cbom.json"] {
            let text = std::fs::read_to_string(out.join(format!("{name}.{ext}"))).unwrap();
            assert!(!text.contains(root.to_str().unwrap()), "{name}.{ext}");
        }
    }
    let r: Value = serde_json::from_slice(&std::fs::read(out.join("part.json")).unwrap()).unwrap();
    assert_eq!(
        (&r["coverage"]["scope"]["target"], &r["coverage"]["scope"]["target_path"]),
        (&Value::from("directory"), &Value::from("gen"))
    );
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
    for args in [&["scan", root][..], &["scan", root, "--format", "json"], &["classify", "RSA-2048"]] {
        let out = run(args).stdout(full()).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", err(&out));
        assert!(err(&out).contains("writing to standard output"), "{args:?}: {}", err(&out));
        // A pipe that nobody reads, from before the start: a short answer
        // could be written before a reader that goes away later is gone.
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = run(args).stdout(writer).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", err(&out));
    }
    // A failed gate whose reason is lost, and a usage error.
    for args in [&["scan", root, "--fail-on", "info"][..], &["scan", "/no/such/path"]] {
        let status = run(args).stdout(Stdio::null()).stderr(full()).status().unwrap();
        assert_eq!(status.code(), Some(2), "{args:?}");
    }
}

/// V8-4: one more broken version beside a broken one is worse, in a report
/// and in the CBOM of the same scan, which lists the versions for it.
#[test]
fn a_broken_version_added_to_another_one_is_worse() {
    let dir = tempfile::tempdir().unwrap();
    let write = |versions: &str, name: &str| {
        let root = dir.path().join("web");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("nginx.conf"), format!("server {{\n listen 443 ssl;\n ssl_protocols {versions};\n}}\n")).unwrap();
        for format in ["json", "cbom"] {
            let out = dir.path().join(format!("{name}.{format}"));
            let o = aegisq(&["scan", root.to_str().unwrap(), "--subject", "s", "--format", format, "-o", out.to_str().unwrap()]);
            assert!(out.exists(), "{}", err(&o));
        }
    };
    write("TLSv1.1 TLSv1.2", "one");
    write("SSLv2 SSLv3 TLSv1 TLSv1.1 TLSv1.2", "four");
    let old = std::fs::read_to_string(dir.path().join("one.cbom")).unwrap();
    assert_eq!(old.matches("aegisq:weakVersions").count(), 1);
    // As written before there was such a property.
    std::fs::write(dir.path().join("older.cbom"), old.replace("aegisq:weakVersions", "aegisq:other")).unwrap();
    for (before, after, code) in [
        ("one.json", "four.json", 1),
        ("one.cbom", "four.cbom", 1),
        ("one.json", "four.cbom", 1),
        ("one.cbom", "four.json", 1),
        ("one.json", "one.cbom", 0),
        ("one.cbom", "one.json", 0),
        ("four.json", "one.cbom", 0),
        ("four.cbom", "one.cbom", 0),
        ("older.cbom", "one.cbom", 0),
        ("older.cbom", "one.json", 0),
    ] {
        let path = |n: &str| dir.path().join(n).to_str().unwrap().to_string();
        let o = aegisq(&["diff", &path(before), &path(after), "--fail-on-new", "info"]);
        assert_eq!(o.status.code(), Some(code), "{before} {after}: {}{}", String::from_utf8_lossy(&o.stdout), err(&o));
    }
}
