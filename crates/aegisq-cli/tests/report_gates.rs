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

// ---------------------------------------------------------------------------
// policy check

const NO_SHA1: &str =
    "schema_version = 1\n[[rule]]\nid = 'no-sha1'\ndescription = 'No SHA-1'\nmatch = { family = ['sha1'] }\nseverity = 'high'\n";

/// U9-F1. The rule file is met by what the report holds, but the scan did
/// not look everywhere.
#[test]
fn a_policy_check_does_not_pass_on_an_incomplete_scan() {
    let d = Dir::new(&[SHA256, ("app/x.swift", SWIFT)]);
    let (json, cbom) = d.scan("r", &[]);
    d.write("rules.toml", NO_SHA1);
    let rules = d.path("rules.toml");
    for report in [&json, &cbom] {
        for f in ["text", "json", "markdown", "sarif"] {
            let args = ["policy", "check", report, "--policy", s(&rules), "-f", f];
            let (out, err) = expect(&args, 1);
            assert!(out.contains("incomplete scan"), "{f}: {out}");
            assert!(err.contains("inconclusive") && err.contains("--allow-incomplete"), "{err}");
            let mut advisory = args.to_vec();
            advisory.push("--allow-incomplete");
            let (out, err) = expect(&advisory, 0);
            assert!(out.contains("incomplete scan"), "{f}: {out}");
            assert!(err.contains("this is not a security pass"), "{err}");
            if f == "json" {
                let v: Value = serde_json::from_str(&out).unwrap();
                assert_eq!((&v["passed"], &v["report"]["coverage"]["complete"]), (&false.into(), &false.into()));
            }
        }
    }
}

/// U9-F2. The scopes that rules select by come from the scanned tree, so a
/// change under review can move its files into a waived one without touching
/// the pinned rule file.
#[test]
fn a_pinned_rule_file_is_not_evaluated_with_scopes_of_the_scanned_tree() {
    const WAIVED: &str =
        "schema_version = 1\n[[rule]]\nid = 'no-md5'\ndescription = 'No MD5'\nmatch = { family = ['md5'] }\nseverity = 'high'\n\
        [[rule]]\nid = 'legacy'\ndescription = 'Agreed'\naction = 'waive'\nscope = 'Legacy'\n";
    let d = Dir::new(&[("src/a.py", "import hashlib\nh = hashlib.md5(b'x')\n")]);
    d.write("rules.toml", WAIVED);
    d.write("org.toml", "[[scope]]\nname = 'Legacy'\npaths = ['old/**']\n");
    let (rules, org) = (d.path("rules.toml"), d.path("org.toml"));
    let pin = aegisq_policy::rules::sha256_hex(WAIVED.as_bytes());
    let check = |report: &str, extra: &[&str], want: i32| {
        let mut args = vec!["policy", "check", report, "--policy", s(&rules)];
        args.extend(extra);
        expect(&args, want)
    };
    // The organisation's own scopes: the finding is outside the waived one.
    let (named, named_cbom) = d.scan("named", &["--config", s(&org)]);
    check(&named, &["--policy-sha256", &pin], 1);
    check(&named_cbom, &["--policy-sha256", &pin], 1);
    // The change under review declares the waived scope for its own files.
    d.write("tree/aegisq.toml", "[[scope]]\nname = 'Legacy'\npaths = ['**']\n");
    let (own, own_cbom) = d.scan("own", &[]);
    let inside = d.path("tree/aegisq.toml");
    let (inside, _) = d.scan("inside", &["--config", s(&inside)]);
    for report in [&own, &own_cbom, &inside] {
        let (out, err) = check(report, &["--policy-sha256", &pin], 2);
        assert!(out.is_empty() && err.contains("rule legacy selects findings by scope") && err.contains("--trust-scanned-scopes"), "{err}");
        // Without a pin, or when accepted, it is evaluated and said.
        check(report, &["--policy-sha256", &pin, "--trust-scanned-scopes"], 0);
        let (out, err) = check(report, &[], 0);
        assert!(out.contains("in the scanned tree") && err.contains("in the scanned tree"), "{out}{err}");
    }
    // A link outside the tree to the file inside it is still that file.
    #[cfg(unix)]
    {
        let link = d.path("link.toml");
        std::os::unix::fs::symlink(d.path("tree/aegisq.toml"), &link).unwrap();
        let (linked, _) = d.scan("linked", &["--config", s(&link)]);
        check(&linked, &["--policy-sha256", &pin], 2);
    }
    // Rules without a scope do not depend on any of this.
    d.write("plain.toml", NO_SHA1);
    let plain = d.path("plain.toml");
    let pin = aegisq_policy::rules::sha256_hex(NO_SHA1.as_bytes());
    expect(&["policy", "check", &own, "--policy", s(&plain), "--policy-sha256", &pin], 0);
}

/// U9-F7. A file name in the Markdown and SARIF of a policy check.
#[cfg(unix)]
#[test]
fn a_hostile_file_name_stays_text_in_a_policy_check() {
    let d = Dir::new(&[("x`<img src=q>|\u{1b}[31m\n::error::pwned\u{202e}.py", "import hashlib\nh = hashlib.sha1(b'x')\n")]);
    let (json, _) = d.scan("r", &[]);
    d.write("rules.toml", NO_SHA1);
    let rules = d.path("rules.toml");
    for f in ["text", "markdown", "json", "sarif"] {
        let (out, _) = expect(&["policy", "check", &json, "--policy", s(&rules), "-f", f], 1);
        assert!(!out.contains('\u{1b}') && !out.contains('\u{202e}'), "{out:?}");
        assert!(!out.lines().any(|l| l.starts_with("::error")), "{out}");
        if f == "markdown" {
            // One backtick cannot end the code span the name is in.
            assert!(out.contains("| `` x`<img src=q>"), "{out}");
        }
    }
}

/// U9-F6. In every format.
#[test]
fn rules_that_matched_nothing_are_listed() {
    let d = Dir::new(&[SHA256]);
    let (json, _) = d.scan("r", &[]);
    d.write("rules.toml", &NO_SHA1.replace("match =", "paths = ['./src/**']\nmatch ="));
    let rules = d.path("rules.toml");
    for (f, want) in
        [("text", "MATCHED NOTHING (1)"), ("markdown", "matched nothing (1)"), ("json", "unmatched_rules"), ("sarif", "rulesWithoutMatch")]
    {
        let (out, err) = expect(&["policy", "check", &json, "--policy", s(&rules), "-f", f], 0);
        assert!(out.contains(want) && out.contains("no-sha1"), "{f}: {out}");
        assert!(err.contains("rule no-sha1 matched nothing: a pattern in paths starts with './'"), "{err}");
    }
}

/// U9-F3, U9-F5. An `aegisq.toml` in the scanned tree can neither hang the
/// scan nor write to the terminal.
#[test]
fn a_planted_aegisq_toml_is_bounded_and_not_quoted() {
    let d = Dir::new(&[SHA256]);
    d.write("tree/aegisq.toml", &"[[scope]]\nname = 's'\npaths = ['*x<i>?']\n".repeat(5000));
    let tree = d.path("tree");
    let (_, err) = expect(&["scan", s(&tree)], 2);
    assert!(err.contains("more than 256 scopes"), "{err}");
    d.write("tree/aegisq.toml", "[[scope]]\nname = \"x\\n::error::pwned\\u001b[31m\"\npaths = ['[']\n");
    let (_, err) = expect(&["scan", s(&tree)], 2);
    assert!(!err.contains('\u{1b}') && !err.lines().any(|l| l.starts_with("::error")), "{err:?}");
}

/// A rule file with a deny rule for one scope, and its pin.
const SCOPED: &str = "schema_version = 1\n[[rule]]\nid = 'pay-no-md5'\ndescription = 'No MD5 in payments'\nscope = 'Payments'\n\
    match = { family = ['md5'] }\nseverity = 'high'\n";
const MD5: (&str, &str) = ("pay/a.py", "import hashlib\nh = hashlib.md5(b'x')\n");

/// U9b-1, U9b-2. Deleting the `aegisq.toml`, or renaming the scope in it,
/// turns a pinned rule off as surely as widening a waived scope does.
#[test]
fn a_pinned_rule_whose_scope_the_scan_did_not_have_is_an_error() {
    let d = Dir::new(&[MD5]);
    d.write("rules.toml", SCOPED);
    let rules = d.path("rules.toml");
    let pin = aegisq_policy::rules::sha256_hex(SCOPED.as_bytes());
    let check = |report: &str, extra: &[&str], want: i32| {
        let mut args = vec!["policy", "check", report, "--policy", s(&rules)];
        args.extend(extra);
        expect(&args, want)
    };
    let pinned = ["--policy-sha256", pin.as_str()];
    let trusted = ["--policy-sha256", pin.as_str(), "--trust-scanned-scopes"];
    let config = d.path("org.toml");
    d.write("org.toml", "[[scope]]\nname = 'Payments'\npaths = ['pay/**']\n");
    let (json, cbom) = d.scan("named", &["--config", s(&config)]);
    check(&json, &pinned, 1);
    check(&cbom, &pinned, 1);

    // The scope is in the tree's own file, and then the file is gone.
    let (json, cbom) = d.scan("deleted", &[]);
    for report in [&json, &cbom] {
        for args in [&pinned[..], &trusted[..]] {
            let (out, err) = check(report, args, 2);
            assert!(out.is_empty() && err.contains("rule pay-no-md5 selects findings by a scope that the scan of"), "{err}");
        }
        // Without a pin it is a warning, in every output.
        for f in ["text", "json", "markdown", "sarif"] {
            let (out, err) = check(report, &["-f", f], 0);
            assert!(out.contains("that the scan did not have"), "{f}: {out}");
            assert!(err.contains("warning: rule pay-no-md5"), "{err}");
        }
    }
    // The scope is renamed. A CBOM names only the scopes of its findings.
    d.write("org.toml", "[[scope]]\nname = 'Payment'\npaths = ['pay/**']\n");
    let (json, cbom) = d.scan("renamed", &["--config", s(&config)]);
    check(&json, &pinned, 2);
    let (out, _) = check(&cbom, &pinned, 0);
    assert!(out.contains("does not say whether the scan had it"), "{out}");
    // A scope that exists and has no finding is no error.
    d.write("org.toml", "[[scope]]\nname = 'payments'\npaths = ['other/**']\n");
    let (json, _) = d.scan("empty", &["--config", s(&config)]);
    check(&json, &pinned, 0);
}

/// U9b-2. An origin that is missing, or that this version does not know, is
/// not an origin outside the scanned tree.
#[test]
fn a_scope_of_unknown_origin_is_not_trusted_under_a_pin() {
    let d = Dir::new(&[MD5]);
    d.write("rules.toml", SCOPED);
    d.write("org.toml", "[[scope]]\nname = 'Payments'\npaths = ['pay/**']\n");
    let (rules, config) = (d.path("rules.toml"), d.path("org.toml"));
    let pin = aegisq_policy::rules::sha256_hex(SCOPED.as_bytes());
    let (json, cbom) = d.scan("named", &["--config", s(&config)]);
    let edited = |report: &str, origin: Option<&str>| {
        let mut v: Value = serde_json::from_str(&std::fs::read_to_string(report).unwrap()).unwrap();
        if let Some(p) = v["metadata"]["properties"].as_array_mut() {
            let i = p.iter().position(|p| p["name"] == "aegisq:policy.origin").unwrap();
            match origin {
                Some(o) => p[i]["value"] = o.into(),
                None => drop(p.remove(i)),
            }
        } else {
            match origin {
                Some(o) => v["policy_origin"] = o.into(),
                None => drop(v.as_object_mut().unwrap().remove("policy_origin").unwrap()),
            }
        }
        d.write("edited", &v.to_string());
        d.path("edited")
    };
    for report in [&json, &cbom] {
        for (origin, want) in [(Some("from-the-moon"), "does not know"), (None, "does not say where its scopes come from")] {
            let file = edited(report, origin);
            let base = ["policy", "check", s(&file), "--policy", s(&rules)];
            let with = |extra: &[&'static str]| [&base[..], extra].concat();
            let mut args = with(&[]);
            args.extend(["--policy-sha256", &pin]);
            let (_, err) = expect(&args, 2);
            assert!(err.contains(want) && err.contains("--trust-scanned-scopes"), "{err}");
            args.push("--trust-scanned-scopes");
            expect(&args, 1);
            let (out, _) = expect(&with(&["-f", "json"]), 1);
            let v: Value = serde_json::from_str(&out).unwrap();
            assert!(v["warnings"].as_array().unwrap().iter().any(|w| w.as_str().unwrap().contains(want)), "{out}");
        }
    }
}

/// U9b-3, U9b-5. What a report does not say, or says against itself, is in
/// every output, not only on stderr.
#[test]
fn a_report_that_contradicts_itself_is_not_passed_in_silence() {
    let d = Dir::new(&[SHA256]);
    d.write("rules.toml", NO_SHA1);
    let rules = d.path("rules.toml");
    let (json, cbom) = d.scan("r", &[]);
    let read = |p: &str| -> Value { serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap() };
    let check = |v: &Value, want: i32, text: &str| {
        d.write("edited", &v.to_string());
        let file = d.path("edited");
        for f in ["text", "json", "markdown", "sarif"] {
            let (out, err) = expect(&["policy", "check", s(&file), "--policy", s(&rules), "-f", f], want);
            assert!(out.contains(text) && err.contains(text), "{f}: {text}\n{out}\n{err}");
        }
    };
    let clean = expect(&["policy", "check", &json, "--policy", s(&rules)], 0);
    assert!(!clean.0.contains("WARNING"), "{}", clean.0);

    let mut v = read(&json);
    v["findings"] = Vec::<Value>::new().into();
    check(&v, 0, "findings may have been taken out");
    let mut v = read(&json);
    v["coverage"]["evidence_status"] = "inconclusive".into();
    check(&v, 1, "calls its scan complete, but not its evidence");
    let mut v = read(&json);
    v.as_object_mut().unwrap().remove("coverage");
    check(&v, 0, "does not say whether its scan was complete");

    let edit = |change: &dyn Fn(&mut Vec<Value>)| {
        let mut v = read(&cbom);
        change(v["metadata"]["properties"].as_array_mut().unwrap());
        v
    };
    let set = |name: &'static str, value: &'static str| {
        move |p: &mut Vec<Value>| p.iter_mut().find(|p| p["name"] == name).unwrap()["value"] = value.into()
    };
    check(&edit(&set("aegisq:summary.findings", "7")), 0, "counts 7 finding");
    check(&edit(&set("aegisq:coverage.evidenceStatus", "inconclusive")), 1, "calls its scan complete, but not its evidence");
    // A reason without `complete`.
    let reason = |p: &mut Vec<Value>| {
        p.retain(|p| p["name"] != "aegisq:coverage.complete");
        p.push(serde_json::json!({ "name": "aegisq:coverage.failure", "value": "1 file could not be read" }));
    };
    check(&edit(&reason), 1, "1 file could not be read");
    // The occurrence names an algorithm that the CBOM does not have.
    let text = std::fs::read_to_string(&cbom).unwrap();
    let mut v: Value = serde_json::from_str(&text).unwrap();
    for c in v["components"].as_array_mut().unwrap() {
        if c["cryptoProperties"]["assetType"] == "algorithm" {
            c["bom-ref"] = "another".into();
        }
    }
    check(&v, 0, "that is no component of it");
}

const RULES: &str = "schema_version = 1\n[[rule]]\nid = \"no-md5\"\naction = \"deny\"\ndescription = \"d\"\nseverity = \"low\"\n\
                     match = { algorithm = [\"MD5\"] }\n";

/// V11-8: what a flag left out of the scan is in no finding, so the check
/// says that it was left out.
#[test]
fn a_policy_check_says_what_the_scan_was_told_to_leave_out() {
    let d = Dir::new(&[SHA256, ("old/b.py", "import hashlib\nh = hashlib.md5(b'x')\n"), ("gen/c.py", "x = 1\n")]);
    d.write("rules.toml", RULES);
    let rules = d.path("rules.toml");
    let whole = d.scan("whole", &[]);
    let part = d.scan("part", &["--exclude", "old/**", "--exclude", "gen/**"]);
    let lines = d.scan("lines", &["--no-syntax"]);
    for (w, p, l) in [(&whole.0, &part.0, &lines.0), (&whole.1, &part.1, &lines.1)] {
        let (stdout, _) = expect(&["policy", "check", w, "--policy", s(&rules)], 1);
        assert!(!stdout.contains("left out"), "{stdout}");
        for format in ["text", "json", "sarif", "markdown"] {
            let (stdout, _) = expect(&["policy", "check", p, "--policy", s(&rules), "--format", format], 0);
            assert!(stdout.contains("left out the files that 2 --exclude pattern"), "{format}: {stdout}");
        }
        let (stdout, _) = expect(&["policy", "check", l, "--policy", s(&rules)], 1);
        assert!(stdout.contains("line rules only"), "{stdout}");
    }
}

/// V11-10: an old report, or one of another system, passes as well as the
/// right one. The check can refuse both, and says when it did not look.
#[test]
fn a_policy_check_can_ask_for_a_recent_report_of_one_subject() {
    let d = Dir::new(&[SHA256]);
    d.write("rules.toml", RULES);
    let rules = d.path("rules.toml");
    let r = d.scan("r", &["--subject", "payments"]);
    for name in [&r.0, &r.1] {
        // Of 2026-01-10, late in the day in another time zone.
        let mut v: Value = serde_json::from_str(&std::fs::read_to_string(name).unwrap()).unwrap();
        let time = if v["metadata"].is_object() { &mut v["metadata"]["timestamp"] } else { &mut v["generated"] };
        *time = "2026-01-10T23:30:00-01:00".into();
        std::fs::write(name, v.to_string()).unwrap();
        let check = |more: &[&str], want: i32| expect(&[&["policy", "check", name, "--policy", s(&rules)], more].concat(), want);
        for format in ["text", "markdown"] {
            let (stdout, _) = check(&["--format", format], 0);
            assert!(stdout.contains("were not checked"), "{stdout}");
        }
        for (as_of, days, want) in [
            ("2026-01-11", "0", 0),
            ("2026-01-12", "0", 2),
            ("2026-02-10", "30", 0),
            ("2026-02-11", "30", 2),
            ("2026-01-10", "0", 0),
            ("2026-01-09", "9", 2),
        ] {
            let (stdout, stderr) = check(&["--as-of", as_of, "--max-age", days], want);
            assert_eq!(stderr.contains("--max-age"), want == 2, "{as_of} {days}: {stderr}");
            assert_eq!(stdout.contains(&format!("at most {days} day(s) old")), want == 0, "{as_of} {days}: {stdout}");
        }
        // Against today: 2026-01-10 is long ago.
        check(&["--max-age", "1"], 2);
        let (stdout, _) = check(&["--subject", "payments"], 0);
        assert!(stdout.contains("its age was not checked"), "{stdout}");
        let (stdout, stderr) = check(&["--subject", "ledger"], 2);
        assert!(stdout.is_empty() && stderr.contains("--subject"), "{stdout}{stderr}");
        check(&["--subject", " payments"], 2);
        check(&["--max-age", "-1"], 2);
        std::fs::write(name, v.to_string().replace("2026-01-10T23:30:00-01:00", "yesterday")).unwrap();
        let (_, stderr) = check(&["--max-age", "9000"], 2);
        assert!(stderr.contains("RFC 3339"), "{stderr}");
    }
}

/// CB-2: the summary counts the suppressed findings beside the others, so a
/// report with some is whole, and one that lost another finding is not.
#[test]
fn a_suppressed_finding_hides_no_finding_that_was_taken_out() {
    let d = Dir::new(&[SHA256, ("b.py", "import hashlib\nh = hashlib.md5(b'x')  # aegisq:ignore\nh = hashlib.sha1(b'x')\n")]);
    d.write("rules.toml", RULES);
    let rules = d.path("rules.toml");
    let (json, cbom) = d.scan("r", &[]);
    let says = |name: &str| run(&["policy", "check", name, "--policy", s(&rules)]).1;
    for name in [&json, &cbom] {
        assert!(!says(name).contains("summary counts"), "{}", says(name));
    }
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&json).unwrap()).unwrap();
    v["findings"].as_array_mut().unwrap().retain(|f| f["algorithm"]["name"] != "SHA-1");
    d.write("cut.json", &v.to_string());
    assert!(says(s(&d.path("cut.json"))).contains("may have been taken out"), "{}", says(s(&d.path("cut.json"))));
}

/// V8-6: a count that is too small, as one that is too large.
#[test]
fn a_summary_that_counts_too_few_findings_is_named() {
    let d = Dir::new(&[SHA256, ("b.py", "import hashlib\nh = hashlib.md5(b'x')\n")]);
    d.write("rules.toml", RULES);
    let rules = d.path("rules.toml");
    let (json, cbom) = d.scan("r", &[]);
    for name in [&json, &cbom] {
        let (stdout, _) = expect(&["policy", "check", name, "--policy", s(&rules)], 1);
        assert!(!stdout.contains("summary counts"), "{stdout}");
        let mut v: Value = serde_json::from_str(&std::fs::read_to_string(name).unwrap()).unwrap();
        if let Some(p) = v["metadata"]["properties"].as_array_mut() {
            p.iter_mut().find(|p| p["name"] == "aegisq:summary.findings").unwrap()["value"] = "0".into();
        } else {
            v["summary"]["total"] = 0.into();
        }
        std::fs::write(name, v.to_string()).unwrap();
        let (stdout, _) = expect(&["policy", "check", name, "--policy", s(&rules)], 1);
        assert!(stdout.contains("counts 0 finding(s) and the report has 2"), "{stdout}");
        let (stdout, _) = expect(&["diff", name, name], 0);
        assert!(stdout.contains("counts 0 finding(s)"), "{stdout}");
    }
}

/// V8-4: one weak use in the place of another is the same finding. The diff
/// says so, and names it when asked.
#[test]
fn an_unchanged_finding_with_another_line_is_named() {
    let d = Dir::new(&[("a.py", "import hashlib\ndef old():\n    a = hashlib.md5(b'x')\n")]);
    let before = d.scan("before", &[]);
    d.write("tree/a.py", "import hashlib\n\n\ndef old():\n    a = hashlib.md5(b'x')\n");
    let moved = d.scan("moved", &[]);
    d.write("tree/a.py", "import hashlib\ndef brand_new_password():\n    pw = hashlib.md5(secret)\n");
    let after = d.scan("after", &[]);
    for (b, m, a) in [(&before.0, &moved.0, &after.0), (&before.1, &moved.1, &after.1), (&before.0, &moved.1, &after.1)] {
        for format in ["text", "json", "markdown"] {
            let run = |later: &str| expect(&["diff", b, later, "--fail-on-new", "low", "--include-unchanged", "--format", format], 0).0;
            let (same, other) = (run(m), run(a));
            assert!(!same.contains("other_evidence") && !same.contains("another line"), "{format}: {same}");
            let note = if format == "json" { "\"unchanged_other_evidence\": 1" } else { "have another line or value than before" };
            assert!(other.contains(note), "{format}: {other}");
        }
        let (stdout, _) = expect(&["diff", b, a, "--include-unchanged"], 0);
        assert!(stdout.contains("unchanged, but the line is another one"), "{stdout}");
    }
}

/// U9A-2: the pattern that matches nothing is named where the check is read.
#[test]
fn a_misspelt_pattern_of_a_rule_that_matched_is_named() {
    let d = Dir::new(&[("a.py", "import hashlib\nh = hashlib.md5(b'x')\n"), ("b.py", "import hashlib\nh = hashlib.sha1(b'x')\n")]);
    let deny = "schema_version = 1\n[[rule]]\nid = \"weak\"\ndescription = \"d\"\naction = \"deny\"\nseverity = \"high\"\n\
                match = { algorithm = [\"SHA1*\", \"MD5\"] }\n";
    let waive = "[[rule]]\nid = \"w\"\ndescription = \"d\"\naction = \"waive\"\nmatch = { algorithm = [\"MD5\"] }\n";
    d.write("rules.toml", &format!("{deny}{waive}"));
    let rules = d.path("rules.toml");
    let r = d.scan("r", &[]);
    for name in [&r.0, &r.1] {
        for format in ["text", "json", "sarif", "markdown"] {
            let (stdout, stderr) = expect(&["policy", "check", name, "--policy", s(&rules), "--format", format], 0);
            assert!(stdout.contains("a part of rule weak matches nothing"), "{format}: {stdout}");
            assert!(stderr.contains("a part of rule weak matches nothing"), "{format}: {stderr}");
        }
    }
}

/// U9A-3, V11-8: the statement of the scope in a CBOM is cut when it is
/// long, and then nothing said that files were left out.
#[test]
fn a_scope_that_cannot_be_read_is_named() {
    let d = Dir::new(&[SHA256, ("sub/a.py", "import hashlib\nh = hashlib.md5(b'x')\n")]);
    d.write("rules.toml", RULES);
    let rules = d.path("rules.toml");
    let mut patterns = vec!["sub/**".to_string()];
    patterns.extend((0..45).map(|i| format!("services/component-{i}/generated/**")));
    let mut args = Vec::new();
    for p in &patterns {
        args.extend(["--exclude", p.as_str()]);
    }
    let r = d.scan("r", &args);
    let check = |name: &str| expect(&["policy", "check", name, "--policy", s(&rules)], 0).0;
    assert!(check(&r.0).contains("left out the files that 46 --exclude pattern"));
    let of_cbom = check(&r.1);
    let unknown = "what its scan was asked to cover";
    assert!(of_cbom.contains("left out the files that 46 --exclude pattern") || of_cbom.contains(unknown), "{of_cbom}");
    // A native report whose scope has another form.
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&r.0).unwrap()).unwrap();
    let short = d.scan("short", &["--exclude", "sub/**"]);
    assert!(!check(&short.0).contains(unknown) && !check(&short.1).contains(unknown));
    for scope in [Value::from("everything"), Value::Null, serde_json::json!({"excludes": 7})] {
        v["coverage"]["scope"] = scope;
        std::fs::write(d.path("odd.json"), v.to_string()).unwrap();
        let out = check(s(&d.path("odd.json")));
        assert!(out.contains(unknown), "{out}");
    }
}

/// U9A-5: a time that has no date in UTC was a panic.
#[test]
fn a_time_at_the_edge_of_the_calendar_is_an_error() {
    let d = Dir::new(&[SHA256]);
    d.write("rules.toml", RULES);
    let rules = d.path("rules.toml");
    let (json, _) = d.scan("r", &[]);
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&json).unwrap()).unwrap();
    for (time, want) in [
        ("9999-12-31T23:59:59-23:59", 2),
        ("0000-01-01T00:00:00+23:59", 2),
        ("9999-12-31T23:59:59Z", 2),
        ("0001-01-01T00:00:00Z", 2),
        ("2026-06-30T23:59:60Z", 0),
    ] {
        v["generated"] = time.into();
        std::fs::write(&json, v.to_string()).unwrap();
        let (_, stderr) = expect(&["policy", "check", &json, "--policy", s(&rules), "--max-age", "1", "--as-of", "2026-06-30"], want);
        assert!(!stderr.contains("panicked"), "{time}: {stderr}");
    }
}

/// U9A-6: findings and summary taken out together.
#[test]
fn a_native_report_without_a_summary_is_named() {
    let d = Dir::new(&[("b.py", "import hashlib\nh = hashlib.md5(b'x')\n")]);
    d.write("rules.toml", RULES);
    let rules = d.path("rules.toml");
    let (json, _) = d.scan("r", &[]);
    let whole: Value = serde_json::from_str(&std::fs::read_to_string(&json).unwrap()).unwrap();
    let edits: [fn(&mut Value); 4] = [
        |v| drop(v.as_object_mut().unwrap().remove("summary")),
        |v| v["summary"] = Value::Null,
        |v| v["summary"] = serde_json::json!({}),
        |v| drop(v["summary"].as_object_mut().unwrap().remove("total")),
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut v = whole.clone();
        v["findings"] = serde_json::json!([]);
        edit(&mut v);
        std::fs::write(d.path("cut.json"), v.to_string()).unwrap();
        let (code, stdout, stderr) = run(&["policy", "check", s(&d.path("cut.json")), "--policy", s(&rules)]);
        let said = stdout.contains("does not say how many findings");
        assert!(code == 2 || code == 0 && said, "{i}: {code} {stdout}{stderr}");
    }
}

/// U9A-7: every format says that age and subject were not checked, or what
/// they were checked against.
#[test]
fn every_format_says_whether_age_and_subject_were_checked() {
    let d = Dir::new(&[SHA256]);
    d.write("rules.toml", RULES);
    let rules = d.path("rules.toml");
    let r = d.scan("r", &["--subject", "payments"]);
    for name in [&r.0, &r.1] {
        for format in ["text", "json", "sarif", "markdown"] {
            let check = |more: &[&str]| {
                let base = ["policy", "check", name, "--policy", s(&rules), "--format", format];
                expect(&[&base[..], more].concat(), 0).0
            };
            assert!(check(&[]).contains("were not checked"), "{format}");
            assert!(check(&["--subject", "payments"]).contains("age was not checked"), "{format}");
            assert!(!check(&["--subject", "payments", "--max-age", "3"]).contains("not checked"), "{format}");
        }
    }
}

/// GX-1: the shipped policies say the same of a CBOM that gives the size and
/// the mode beside the name as of one that gives them in it.
#[test]
fn the_shipped_policies_read_the_cbom_of_another_tool() {
    let d = Dir::new(&[]);
    let policies = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/policies");
    let component = |name: &str, properties: Value| {
        serde_json::json!({"type": "cryptographic-asset", "bom-ref": "a", "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": properties}})
    };
    let check = |policy: &str, c: Value| {
        let doc = serde_json::json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": [c]});
        std::fs::write(d.path("b.json"), doc.to_string()).unwrap();
        run(&["policy", "check", s(&d.path("b.json")), "--policy", s(&policies.join(policy)), "--as-of", "2040-01-01"]).0
    };
    let set = |s: &str| serde_json::json!({"parameterSetIdentifier": s});
    for (name, properties, whole, cnsa) in [
        ("AES", serde_json::json!({"parameterSetIdentifier": "128", "mode": "gcm"}), "AES-128-GCM", 1),
        ("AES", serde_json::json!({"parameterSetIdentifier": "256", "mode": "gcm"}), "AES-256-GCM", 0),
        ("ML-KEM", set("512"), "ML-KEM-512", 1),
        ("ML-KEM", set("1024"), "ML-KEM-1024", 0),
        ("ML-DSA", set("65"), "ML-DSA-65", 1),
        ("SHA-2", set("256"), "SHA-256", 1),
        ("SHA-2", set("384"), "SHA-384", 0),
        ("RSA", set("1024"), "RSA-1024", 1),
        ("ECDSA", serde_json::json!({"curve": "P-256"}), "ECDSA-P256", 1),
    ] {
        assert_eq!(check("cnsa-2.0.toml", component(name, properties.clone())), cnsa, "{whole}");
        for policy in ["cnsa-2.0.toml", "eu-pqc-roadmap.toml", "nist-ir-8547.toml"] {
            let (beside, inside) =
                (check(policy, component(name, properties.clone())), check(policy, component(whole, serde_json::json!({}))));
            assert_eq!(beside, inside, "{policy}: {whole}");
        }
    }
}

/// U68A-2, GX-3: with the input of the review, through the gate.
#[test]
fn a_new_place_is_new_through_the_gate() {
    let d = Dir::new(&[]);
    let rsa = |at: Option<&str>| {
        let mut c = serde_json::json!({"type": "cryptographic-asset", "name": "RSA-1024", "cryptoProperties": {"assetType": "algorithm"}});
        if let Some(path) = at {
            c["evidence"] = serde_json::json!({"occurrences": [{"location": path, "line": 3}]});
        }
        c
    };
    let write = |name: &str, components: Vec<Value>| {
        let doc = serde_json::json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components});
        std::fs::write(d.path(name), doc.to_string()).unwrap();
    };
    write("b.json", vec![rsa(None), rsa(Some("old/a.c"))]);
    write("a.json", vec![rsa(None), rsa(Some("src/evil.c"))]);
    let (b, a) = (d.path("b.json"), d.path("a.json"));
    let (stdout, _) = expect(&["diff", s(&b), s(&a), "--fail-on-new", "low"], 1);
    assert!(stdout.contains("src/evil.c"), "{stdout}");
    expect(&["diff", s(&b), s(&b), "--fail-on-new", "low"], 0);
}
