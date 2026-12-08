//! CBOM input to `aegisq diff` and `aegisq policy check`, end to end
//! (docs/PLAN_1.0.md, 05-03-cbom-ingest):
//!
//! * scan -> CBOM -> diff against the native JSON of the same scan shows no
//!   change;
//! * `policy check` on the simulated bank's CBOM gives the same violations as
//!   on its JSON;
//! * a CBOM from another tool with key-material `value` fields: the value
//!   bytes reach no output (text, JSON, Markdown, SARIF);
//! * a 33 MiB CBOM is refused with exit 2.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

const RULES: &str = "crates/aegisq-cli/tests/policy/archive-key-transport.toml";
const FOREIGN: &str = "examples/cbom/other-tool.cdx.json";
/// The marker in the fixture's `value` fields (base64 of
/// `AEGISQ-TEST-VALUE-MARKER-not-a-key`), and a part of it.
const VALUE_MARKER: &str = "QUVHSVNRLVRFU1QtVkFMVUUtTUFSS0VSLW5vdC1hLWtleQ";
const VALUE_MARKER_PART: &str = "TUFSS0VS";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn aegisq(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).current_dir(repo()).env_remove("SOURCE_DATE_EPOCH").output().expect("run aegisq")
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("aegisq exited normally")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn expect(args: &[&str], want: i32) -> Output {
    let out = aegisq(args);
    assert_eq!(code(&out), want, "aegisq {args:?}\nstdout: {}\nstderr: {}", text(&out.stdout), text(&out.stderr));
    out
}

fn json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).expect("JSON output")
}

/// The simulated bank scanned once into JSON and a CBOM, whole and without
/// its private-key fixture.
struct Bank {
    dir: tempfile::TempDir,
    json: String,
    cbom: String,
    json_without_secrets: String,
    cbom_without_secrets: String,
}

fn bank() -> &'static Bank {
    static B: OnceLock<Bank> = OnceLock::new();
    B.get_or_init(|| {
        // A static is never dropped, so the directory outlives the run: keep
        // it under the target directory, not the system temporary directory.
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let p = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
        let (json, cbom, jws, cws) = (p("bank.json"), p("bank.cdx.json"), p("bank-ws.json"), p("bank-ws.cdx.json"));
        expect(&["scan", "examples/simulated-bank", "--json", &json, "--cbom", &cbom, "--format", "json", "--output", &p("x.json")], 0);
        expect(
            &[
                "scan",
                "examples/simulated-bank",
                "--exclude",
                "secrets/**",
                "--json",
                &jws,
                "--cbom",
                &cws,
                "-f",
                "json",
                "-o",
                &p("y.json"),
            ],
            0,
        );
        Bank { dir, json, cbom, json_without_secrets: jws, cbom_without_secrets: cws }
    })
}

/// Every count zero except `unchanged`, which is every active finding.
fn assert_no_change(d: &Value, active: u64, what: &str) {
    for (change, n) in d["counts"].as_object().unwrap() {
        let want = if change == "unchanged" { active } else { 0 };
        assert_eq!(n.as_u64(), Some(want), "{what}: {change}; entries {:#}", d["entries"]);
    }
    assert_eq!(d["entries"], Value::Array(vec![]), "{what}");
    assert_eq!(d["warnings"], Value::Array(vec![]), "{what}");
    assert!(d.get("best_effort").is_none(), "{what}");
}

#[test]
fn round_trip_scan_cbom_diff_shows_no_change() {
    let b = bank();
    let report: Value = serde_json::from_str(&std::fs::read_to_string(&b.json).unwrap()).unwrap();
    let active = report["summary"]["total"].as_u64().unwrap();
    assert!(active > 40);
    for (before, after) in [(&b.cbom, &b.json), (&b.json, &b.cbom), (&b.cbom, &b.cbom)] {
        let out = expect(&["diff", before, after, "--format", "json", "--include-unchanged", "--fail-on-new", "info"], 0);
        let d = json(&out);
        let unchanged: Vec<&Value> = d["entries"].as_array().unwrap().iter().collect();
        assert_eq!(unchanged.len() as u64, active);
        assert!(unchanged.iter().all(|e| e["change"] == "unchanged"));
        let out = expect(&["diff", before, after, "--format", "json"], 0);
        assert_no_change(&json(&out), active, &format!("diff {before} {after}"));
        assert_eq!(json(&out)["before"]["summary"], report["summary"]);
        assert_eq!(json(&out)["after"]["summary"], report["summary"]);
    }
}

fn policy_json(report: &str, as_of: &str, want: i32) -> Value {
    json(&expect(&["policy", "check", "--policy", RULES, report, "--as-of", as_of, "--format", "json"], want))
}

#[test]
fn policy_check_on_the_cbom_gives_the_same_violations_as_on_the_json() {
    let b = bank();
    for (as_of, json_report, cbom_report, want) in [
        ("2027-07-01", &b.json, &b.cbom, 1),
        ("2027-06-01", &b.json, &b.cbom, 1),
        ("2027-07-01", &b.json_without_secrets, &b.cbom_without_secrets, 1),
        ("2027-06-01", &b.json_without_secrets, &b.cbom_without_secrets, 0),
    ] {
        let from_json = policy_json(json_report, as_of, want);
        let from_cbom = policy_json(cbom_report, as_of, want);
        assert_eq!(from_cbom["entries"], from_json["entries"], "as of {as_of}");
        assert_eq!(from_cbom["summary"], from_json["summary"], "as of {as_of}");
        assert_eq!(from_cbom["report"], from_json["report"], "as of {as_of}");
        assert_eq!(from_cbom["passed"], from_json["passed"], "as of {as_of}");
    }
    // The acceptance rule fires on the CBOM after its deadline.
    let after = policy_json(&b.cbom, "2027-07-01", 1);
    let fired = |d: &Value, state: &str| {
        d["entries"].as_array().unwrap().iter().any(|e| e["rule_id"] == "archive-rsa-key-transport" && e["state"] == state)
    };
    assert!(fired(&after, "violation"));
    assert!(fired(&policy_json(&b.cbom, "2027-06-01", 1), "pending"));
}

#[test]
fn key_material_values_in_a_foreign_cbom_reach_no_output() {
    let b = bank();
    let fixture = std::fs::read_to_string(repo().join(FOREIGN)).unwrap();
    assert!(fixture.matches(VALUE_MARKER).count() >= 3, "the fixture carries the marker");
    let mut outputs = Vec::new();
    for format in ["text", "json", "markdown"] {
        for (before, after) in [(FOREIGN, FOREIGN), (FOREIGN, b.json.as_str()), (b.cbom.as_str(), FOREIGN)] {
            outputs.push(expect(&["diff", before, after, "--format", format, "--include-unchanged"], 0));
        }
    }
    for format in ["text", "json", "markdown", "sarif"] {
        // The fixture's private key is always a violation.
        outputs.push(expect(&["policy", "check", "--policy", RULES, FOREIGN, "--format", format, "--as-of", "2027-07-01"], 1));
    }
    let out_file = b.dir.path().join("foreign.diff.json");
    expect(&["diff", FOREIGN, FOREIGN, "-f", "json", "-o", out_file.to_str().unwrap()], 0);
    let written = std::fs::read_to_string(&out_file).unwrap();
    for out in &outputs {
        for stream in [text(&out.stdout), text(&out.stderr)] {
            assert!(!stream.contains(VALUE_MARKER_PART), "value bytes in output:\n{stream}");
        }
    }
    assert!(!written.contains(VALUE_MARKER_PART));

    // The findings themselves are there, labelled best effort.
    let d: Value = serde_json::from_str(&written).unwrap();
    assert_eq!(d["best_effort"], true);
    assert!(d["warnings"].as_array().unwrap().iter().any(|w| w.as_str().unwrap().contains("best effort")));
    let p = policy_json(FOREIGN, "2027-07-01", 1);
    let private: Vec<&Value> = p["entries"].as_array().unwrap().iter().filter(|e| e["rule_id"] == "aegisq.private-key").collect();
    assert_eq!(private.len(), 1);
    assert_eq!(private[0]["finding"]["path"], "src/main/resources/payments-key.pem");
    let note = text(&aegisq(&["policy", "check", "--policy", RULES, FOREIGN]).stderr);
    assert!(note.contains("best effort"), "{note}");
}

#[test]
fn a_33_mib_cbom_is_refused_with_exit_2() {
    let b = bank();
    let mut doc: Value = serde_json::from_str(&std::fs::read_to_string(&b.cbom).unwrap()).unwrap();
    doc["metadata"]["properties"].as_array_mut().unwrap().push(serde_json::json!({"name": "padding", "value": "x".repeat(33 << 20)}));
    let big = b.dir.path().join("big.cdx.json");
    std::fs::write(&big, serde_json::to_vec(&doc).unwrap()).unwrap();
    assert!(std::fs::metadata(&big).unwrap().len() >= 33 << 20);
    let big = big.to_str().unwrap();
    for args in [vec!["diff", big, &b.json], vec!["diff", &b.json, big], vec!["policy", "check", "--policy", RULES, big]] {
        let out = expect(&args, 2);
        assert!(text(&out.stderr).contains("larger than"), "{}", text(&out.stderr));
    }
    // The cap is for CBOMs: a native report of the same size is read.
    let mut report: Value = serde_json::from_str(&std::fs::read_to_string(&b.json).unwrap()).unwrap();
    report["warnings"] = Value::Array(vec![Value::String("x".repeat(33 << 20))]);
    let big_json = b.dir.path().join("big.json");
    std::fs::write(&big_json, serde_json::to_vec(&report).unwrap()).unwrap();
    expect(&["diff", big_json.to_str().unwrap(), &b.json], 0);
}

#[test]
fn unreadable_cboms_exit_2() {
    let b = bank();
    let p = |name: &str| b.dir.path().join(name).to_str().unwrap().to_string();
    let old = p("old-spec.cdx.json");
    std::fs::write(&old, r#"{"bomFormat": "CycloneDX", "specVersion": "1.4", "components": []}"#).unwrap();
    let truncated = p("truncated.cdx.json");
    let full = std::fs::read(&b.cbom).unwrap();
    std::fs::write(&truncated, &full[..full.len() / 2]).unwrap();
    for bad in [&old, &truncated] {
        expect(&["diff", bad, &b.json], 2);
        expect(&["policy", "check", "--policy", RULES, bad], 2);
    }
}
