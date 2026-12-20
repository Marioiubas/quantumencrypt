//! The completeness gate of `aegisq scan` (docs/MIGRATING.md, "--fail-on
//! also fails an incomplete scan"):
//!
//! * without a gate flag a scan is exploratory: exit status 0 whatever it
//!   found, with the completeness verdict in every output format;
//! * `--fail-on X` fails on a finding at or above X and on an incomplete
//!   scan;
//! * `--fail-on-incomplete` fails on an incomplete scan alone;
//! * `--allow-incomplete` (with `--fail-on` only) lets an incomplete scan
//!   exit 0 for advisory runs, but never changes the reported coverage: the
//!   evidence stays `inconclusive` and the gate outcome is never a pass;
//! * intentional, declared scope exclusions (`--exclude`, documented
//!   defaults) are reported apart from coverage failures and do not make a
//!   scan incomplete.

use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output};

fn aegisq(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).env_remove("SOURCE_DATE_EPOCH").output().expect("run aegisq")
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("aegisq exited normally")
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = aegisq(args);
    (code(&out), String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
}

fn expect(args: &[&str], want: i32) -> (String, String) {
    let (got, stdout, stderr) = run(args);
    assert_eq!(got, want, "aegisq {args:?}\nstdout: {stdout}\nstderr: {stderr}");
    (stdout, stderr)
}

fn json(args: &[&str]) -> Value {
    let mut a = args.to_vec();
    a.extend(["--format", "json"]);
    let (_, stdout, stderr) = run(&a);
    serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout}\n{stderr}"))
}

/// A tree with one finding of priority `info` (SHA-256), plus whatever
/// `extra` adds.
fn tree(extra: &[(&str, &str)]) -> tempfile::TempDir {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "src/a.py", "import hashlib\nh = hashlib.sha256(b'x')\n");
    for (p, body) in extra {
        write(t.path(), p, body);
    }
    t
}

fn write(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

const SWIFT: (&str, &str) = ("app/x.swift", "import CryptoKit\nlet k = P256.Signing.PrivateKey()\n");
const VENDORED: (&str, &str) = ("node_modules/k/k.js", "crypto.generateKeyPairSync('rsa', { modulusLength: 1024 })\n");
const RSA: (&str, &str) = (
    "src/b.py",
    "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
);

fn s(p: &tempfile::TempDir) -> &str {
    p.path().to_str().unwrap()
}

#[test]
fn without_a_gate_an_incomplete_scan_is_exploratory_and_says_so() {
    let t = tree(&[SWIFT, VENDORED]);
    let (stdout, stderr) = expect(&["scan", s(&t)], 0);
    assert!(stdout.contains("INCOMPLETE SCAN (evidence: inconclusive)"), "{stdout}");
    assert!(stdout.contains("1 file in languages AegisQ has no rules for (swift 1)"), "{stdout}");
    assert!(stdout.contains("1 dependency or build directory was not entered"), "{stdout}");
    assert!(stdout.contains("Scope: every file under the scan target"), "{stdout}");
    assert!(stdout.contains("Gate: not gated"), "{stdout}");
    assert!(stderr.contains("incomplete scan, the evidence is inconclusive"), "{stderr}");
    let r = json(&["scan", s(&t)]);
    let c = &r["coverage"];
    assert_eq!(c["complete"], false);
    assert_eq!(c["evidence_status"], "inconclusive");
    assert_eq!(c["gate"]["outcome"], "not-gated");
    let kinds: Vec<&str> = c["coverage_failures"].as_array().unwrap().iter().map(|i| i["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["unsupported-language", "dependency-directory"]);
    assert_eq!(r["stats"]["skipped_directories"], serde_json::json!(["node_modules"]));
}

#[test]
fn fail_on_implies_fail_on_incomplete() {
    let t = tree(&[SWIFT]);
    // Only an `info` finding: below every threshold, so only incompleteness trips.
    for threshold in ["critical", "high", "medium", "low", "info"] {
        let (_, stderr) = expect(&["scan", s(&t), "--fail-on", threshold], 1);
        assert!(stderr.contains("--fail-on also fails an incomplete scan"), "{stderr}");
    }
    let g = &json(&["scan", s(&t), "--fail-on", "high"])["coverage"]["gate"];
    assert_eq!(g["outcome"], "tripped");
    assert_eq!(g["fail_on_incomplete"], true);
    assert_eq!(g["tripped_by"], serde_json::json!(["incomplete scan: the evidence is inconclusive"]));
}

#[test]
fn an_incomplete_scan_without_findings_fails_the_gate() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), SWIFT.0, SWIFT.1);
    let r = json(&["scan", s(&t)]);
    assert_eq!(r["findings"].as_array().unwrap().len(), 0);
    let (stdout, _) = expect(&["scan", s(&t), "--fail-on", "critical"], 1);
    assert!(stdout.contains("in what was analysed"), "{stdout}");
    expect(&["scan", s(&t), "--fail-on-incomplete"], 1);
    expect(&["scan", s(&t)], 0);
}

#[test]
fn severity_thresholds_on_a_complete_scan() {
    let low = tree(&[]);
    expect(&["scan", s(&low), "--fail-on", "high"], 0);
    expect(&["scan", s(&low), "--fail-on", "info"], 1);
    let g = &json(&["scan", s(&low), "--fail-on", "high"])["coverage"]["gate"];
    assert_eq!(g["outcome"], "passed-for-declared-scope");
    let high = tree(&[RSA]);
    expect(&["scan", s(&high), "--fail-on", "high"], 1);
    expect(&["scan", s(&high), "--fail-on", "critical"], 0);
    expect(&["scan", s(&high), "--fail-on-incomplete"], 0);
    let g = &json(&["scan", s(&high), "--fail-on", "medium"])["coverage"]["gate"];
    assert_eq!(g["tripped_by"], serde_json::json!(["1 finding(s) at or above 'medium'"]));
}

#[test]
fn allow_incomplete_changes_the_exit_status_only() {
    let t = tree(&[SWIFT, VENDORED]);
    let (stdout, stderr) = expect(&["scan", s(&t), "--fail-on", "high", "--allow-incomplete"], 0);
    assert!(stdout.contains("INCOMPLETE SCAN (evidence: inconclusive)"), "{stdout}");
    assert!(stdout.contains("Gate: inconclusive"), "{stdout}");
    assert!(stderr.contains("this is not a security pass"), "{stderr}");
    let plain = json(&["scan", s(&t)]);
    let allowed = json(&["scan", s(&t), "--fail-on", "high", "--allow-incomplete"]);
    for key in ["complete", "evidence_status", "scope", "coverage_failures", "scope_exclusions"] {
        assert_eq!(allowed["coverage"][key], plain["coverage"][key], "{key}");
    }
    assert_eq!(allowed["coverage"]["evidence_status"], "inconclusive");
    let g = &allowed["coverage"]["gate"];
    assert_eq!(
        (g["outcome"].as_str(), g["allow_incomplete"].as_bool(), g["fail_on_incomplete"].as_bool()),
        (Some("inconclusive"), Some(true), Some(false))
    );
    // Findings at or above the threshold still fail.
    let t = tree(&[SWIFT, RSA]);
    expect(&["scan", s(&t), "--fail-on", "high", "--allow-incomplete"], 1);
    // On a complete scan it changes nothing.
    let t = tree(&[]);
    let g = &json(&["scan", s(&t), "--fail-on", "high", "--allow-incomplete"])["coverage"]["gate"];
    assert_eq!(g["outcome"], "passed-for-declared-scope");
}

#[test]
fn conflicting_or_meaningless_flags_are_usage_errors() {
    let t = tree(&[SWIFT]);
    let (_, stderr) = expect(&["scan", s(&t), "--allow-incomplete"], 2);
    assert!(stderr.contains("--fail-on"), "{stderr}");
    expect(&["scan", s(&t), "--fail-on-incomplete", "--allow-incomplete"], 2);
    expect(&["scan", s(&t), "--fail-on", "high", "--fail-on-incomplete", "--allow-incomplete"], 2);
    // Both gates together are consistent: the stricter one.
    expect(&["scan", s(&t), "--fail-on", "critical", "--fail-on-incomplete"], 1);
}

#[test]
fn declared_scope_exclusions_are_not_coverage_failures() {
    let t = tree(&[VENDORED, ("plan.tfstate", "{}"), ("docs/x.swift", SWIFT.1)]);
    // node_modules is a coverage failure until --exclude declares it out of scope.
    expect(&["scan", s(&t), "--fail-on", "high", "--exclude", "docs/**"], 1);
    let args = ["scan", s(&t), "--fail-on", "high", "--exclude", "docs/**", "--exclude", "node_modules"];
    let (stdout, _) = expect(&args, 0);
    assert!(stdout.contains("Coverage: complete for the declared scope"), "{stdout}");
    assert!(stdout.contains("Declared out of scope:"), "{stdout}");
    let r = json(&args);
    let c = &r["coverage"];
    assert_eq!(c["evidence_status"], "complete-for-declared-scope");
    assert_eq!(c["coverage_failures"], serde_json::json!([]));
    assert_eq!(c["scope"]["exclude"], serde_json::json!(["docs/**", "node_modules"]));
    let x: Vec<(&str, &str)> = c["scope_exclusions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| (i["kind"].as_str().unwrap(), i["declared_by"].as_str().unwrap()))
        .collect();
    assert!(x.contains(&("excluded-path", "--exclude")), "{x:?}");
    assert!(x.contains(&("excluded-directory", "--exclude")), "{x:?}");
    assert!(x.iter().any(|(k, d)| *k == "terraform-state" && d.contains("--include-tfstate")), "{x:?}");
    assert_eq!(c["gate"]["outcome"], "passed-for-declared-scope");
}

#[test]
fn every_output_format_carries_the_verdict_the_scope_and_the_gate() {
    let t = tree(&[SWIFT]);
    let dir = tempfile::tempdir().unwrap();
    let out = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    let (cbom, sarif, md, js) = (out("r.cdx.json"), out("r.sarif"), out("r.md"), out("r.json"));
    let (text, _) = expect(
        &["scan", s(&t), "--fail-on", "high", "--allow-incomplete", "--cbom", &cbom, "--sarif", &sarif, "--markdown", &md, "--json", &js],
        0,
    );
    let read = |p: &str| std::fs::read_to_string(p).unwrap();
    // Text.
    for want in ["INCOMPLETE SCAN (evidence: inconclusive)", "Scope: ", "Gate: inconclusive"] {
        assert!(text.contains(want), "text lacks {want:?}: {text}");
    }
    // Markdown.
    let md = read(&md);
    for want in ["**Incomplete scan: the evidence is inconclusive.**", "**Scope:**", "**Gate:** inconclusive"] {
        assert!(md.contains(want), "markdown lacks {want:?}: {md}");
    }
    // JSON.
    let js: Value = serde_json::from_str(&read(&js)).unwrap();
    assert_eq!(js["coverage"]["evidence_status"], "inconclusive");
    assert!(js["coverage"]["scope"]["statement"].as_str().unwrap().starts_with("every file under the scan target"));
    assert_eq!(js["coverage"]["gate"]["outcome"], "inconclusive");
    // SARIF: a warning notification, and the whole coverage in the run's properties.
    let sarif: Value = serde_json::from_str(&read(&sarif)).unwrap();
    let run = &sarif["runs"][0];
    let note = &run["invocations"][0]["toolExecutionNotifications"][0];
    assert_eq!(note["level"], "warning");
    assert!(note["message"]["text"].as_str().unwrap().starts_with("Incomplete scan (evidence inconclusive)"));
    assert_eq!(run["properties"]["aegisq:coverage"], js["coverage"]);
    // CycloneDX: metadata properties.
    let cbom: Value = serde_json::from_str(&read(&cbom)).unwrap();
    let props: Vec<(String, String)> = cbom["metadata"]["properties"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["name"].as_str().unwrap().into(), p["value"].as_str().unwrap().into()))
        .collect();
    let has = |n: &str, v: &str| props.iter().any(|(pn, pv)| pn == n && pv.starts_with(v));
    assert!(has("aegisq:coverage.complete", "false"), "{props:?}");
    assert!(has("aegisq:coverage.evidenceStatus", "inconclusive"), "{props:?}");
    assert!(has("aegisq:coverage.scope", "every file under the scan target"), "{props:?}");
    assert!(has("aegisq:coverage.failure", "1 file in languages"), "{props:?}");
    assert!(has("aegisq:coverage.gate", "inconclusive"), "{props:?}");
}

/// DA-6: a member of an archive that is not analysed (here, a source file
/// over the 2 MiB text cap inside a tar) makes the scan incomplete, as the
/// same file on disk would: `--fail-on` fails on it and every format says
/// why. Before, the scan read as complete with only a warning.
#[test]
fn content_not_analysed_inside_an_archive_fails_the_gate() {
    let t = tempfile::tempdir().unwrap();
    let mut big = String::from(RSA.1);
    big.push_str(&"#".repeat(3 * 1024 * 1024));
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_mode(0o644);
    h.set_size(big.len() as u64);
    b.append_data(&mut h, "big.py", big.as_bytes()).unwrap();
    std::fs::write(t.path().join("app.tar"), b.into_inner().unwrap()).unwrap();

    let (_, stderr) = expect(&["scan", s(&t), "--fail-on", "low"], 1);
    assert!(stderr.contains("incomplete scan"), "{stderr}");
    let r = json(&["scan", s(&t)]);
    assert_eq!(r["coverage"]["complete"], false, "{}", r["coverage"]);
    assert_eq!(r["coverage"]["coverage_failures"][0]["kind"], "artefact-content", "{}", r["coverage"]);
    assert_eq!(r["stats"]["artefact_parts_not_analysed"], 1);
    assert!(r["findings"].as_array().unwrap().is_empty());
    expect(&["scan", s(&t), "--fail-on", "low", "--allow-incomplete"], 0);
}

/// DA-7: a scan that analysed nothing, and an archive in a format AegisQ
/// does not read, are coverage failures that reach the gate and every
/// output format. Before, both scans read as complete with no findings.
#[test]
fn nothing_analysed_and_unread_archives_are_failures_in_every_format() {
    let empty = tempfile::tempdir().unwrap();
    let xz = tempfile::tempdir().unwrap();
    std::fs::write(xz.path().join("src.tar.xz"), b"\xfd7zXZ\x00\x00\x04").unwrap();
    for (t, why) in
        [(&empty, "no file was analysed (0 seen)"), (&xz, "1 archive or compressed file in a format AegisQ does not read (xz 1)")]
    {
        let (text, _) = expect(&["scan", s(t), "--fail-on", "critical"], 1);
        assert!(text.contains("INCOMPLETE SCAN (evidence: inconclusive)") && text.contains(why), "{text}");
        let dir = tempfile::tempdir().unwrap();
        let out = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
        let (cbom, sarif, md, js) = (out("r.cdx.json"), out("r.sarif"), out("r.md"), out("r.json"));
        expect(&["scan", s(t), "--cbom", &cbom, "--sarif", &sarif, "--markdown", &md, "--json", &js], 0);
        for path in [&cbom, &sarif, &md, &js] {
            let body = std::fs::read_to_string(path).unwrap();
            assert!(body.contains(why), "{path} lacks {why:?}");
        }
        let js: Value = serde_json::from_str(&std::fs::read_to_string(&js).unwrap()).unwrap();
        assert_eq!(js["coverage"]["complete"], false);
        assert_eq!(js["coverage"]["evidence_status"], "inconclusive");
    }
}

/// C16: an algorithm selected at run time is an uncertainty record in every
/// format: not a finding, not a coverage failure, and never hidden by a
/// passing gate.
#[test]
fn runtime_selected_algorithms_are_uncertain_in_every_format() {
    let t = tempfile::tempdir().unwrap();
    std::fs::write(t.path().join("a.py"), "import hashlib\ndef h(name, d):\n    return hashlib.new(name, d)\n").unwrap();
    let why =
        "1 call selects its algorithm at run time from a value the scan did not resolve (hashlib.new 1): what it uses is unknown, not safe";
    let (text, _) = expect(&["scan", s(&t), "--fail-on", "high"], 0);
    assert!(text.contains("Coverage: complete for the declared scope") && text.contains("Not complete detection"), "{text}");
    assert!(
        text.contains("Unresolved (not findings; unknown, not safe):") && text.contains(why) && text.contains("a.py:3  hashlib.new"),
        "{text}"
    );
    assert!(text.contains("Gate: passed for the declared scope; 1 runtime-selected algorithm was not evaluated"), "{text}");
    let dir = tempfile::tempdir().unwrap();
    let out = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    let (cbom, sarif, md, js) = (out("r.cdx.json"), out("r.sarif"), out("r.md"), out("r.json"));
    expect(&["scan", s(&t), "--cbom", &cbom, "--sarif", &sarif, "--markdown", &md, "--json", &js], 0);
    for path in [&cbom, &sarif, &md, &js] {
        let body = std::fs::read_to_string(path).unwrap();
        assert!(body.contains(why), "{path} lacks {why:?}");
    }
    let js: Value = serde_json::from_str(&std::fs::read_to_string(&js).unwrap()).unwrap();
    let c = &js["coverage"];
    assert_eq!((c["complete"].as_bool(), c["evidence_status"].as_str()), (Some(true), Some("complete-for-declared-scope")));
    assert_eq!(c["coverage_failures"], serde_json::json!([]));
    assert_eq!(c["uncertainties"][0]["kind"], "runtime-selected-algorithm");
    assert_eq!(
        c["runtime_selections"],
        serde_json::json!([{"kind": "runtime-selected-algorithm", "path": "a.py", "line": 3, "api": "hashlib.new", "evidence": "return hashlib.new(name, d)"}])
    );
    assert_eq!(js["findings"], serde_json::json!([]), "not a finding");
    // Nothing to record: the fields are left out.
    let none = tempfile::tempdir().unwrap();
    std::fs::write(none.path().join("a.py"), "x = 1\n").unwrap();
    let (body, _) = expect(&["scan", s(&none), "--format", "json"], 0);
    let c: Value = serde_json::from_str::<Value>(&body).unwrap()["coverage"].clone();
    assert!(c.get("uncertainties").is_none() && c.get("runtime_selections").is_none(), "{c}");
}
