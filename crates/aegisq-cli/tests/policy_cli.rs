//! `aegisq policy check`, end to end (docs/PLAN_1.0.md, 05-02-policy).
//!
//! The acceptance rule, "no RSA key transport in scope Archive after
//! 2027-06-30", is checked against a fresh scan of examples/simulated-bank.
//!
//! The simulated bank also holds a private-key fixture
//! (`secrets/legacy-hsm-export.pem`), and private-key findings are always a
//! violation, so a policy check of the whole bank exits 1 on any date. The
//! exit-code half of the acceptance (1 after the deadline, 0 before) is
//! therefore shown on the bank scanned with `--exclude 'secrets/**'`; on the
//! whole bank the test shows the rule firing and not firing in the JSON, and
//! the private key tripping the gate either way.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

/// The acceptance rule, also used by CI to validate `policy check` JSON.
const RULES_FIXTURE: &str = "crates/aegisq-cli/tests/policy/archive-key-transport.toml";
const ARCHIVE_RULES: &str = include_str!("policy/archive-key-transport.toml");

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn aegisq(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).current_dir(repo()).env_remove("SOURCE_DATE_EPOCH").output().expect("run aegisq")
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("aegisq exited normally")
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn expect(args: &[&str], want: i32) -> Output {
    let out = aegisq(args);
    assert_eq!(code(&out), want, "aegisq {args:?}\nstdout: {}\nstderr: {}", stdout(&out), stderr(&out));
    out
}

/// Scratch files shared by the tests: the two bank reports and the rules.
struct Fixtures {
    _dir: tempfile::TempDir,
    bank: String,
    bank_without_secrets: String,
    rules: String,
}

fn fixtures() -> &'static Fixtures {
    static F: OnceLock<Fixtures> = OnceLock::new();
    F.get_or_init(|| {
        // Held by a static, so never dropped: keep it under the target directory.
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let bank = dir.path().join("bank.json");
        let partial = dir.path().join("bank-without-secrets.json");
        let rules = repo().join(RULES_FIXTURE);
        let s = |p: &Path| p.to_str().unwrap().to_string();
        expect(&["scan", "examples/simulated-bank", "--reproducible", "--format", "json", "--output", &s(&bank)], 0);
        expect(
            &["scan", "examples/simulated-bank", "--reproducible", "--exclude", "secrets/**", "--format", "json", "--output", &s(&partial)],
            0,
        );
        Fixtures { bank: s(&bank), bank_without_secrets: s(&partial), rules: s(&rules), _dir: dir }
    })
}

fn check(report: &str, extra: &[&str]) -> Vec<String> {
    let f = fixtures();
    let mut args: Vec<String> = ["policy", "check", "--policy", &f.rules, report].iter().map(|s| s.to_string()).collect();
    args.extend(extra.iter().map(|s| s.to_string()));
    args
}

fn run_check(report: &str, extra: &[&str], want: i32) -> Output {
    let args = check(report, extra);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    expect(&refs, want)
}

fn json_of(out: &Output) -> Value {
    serde_json::from_str(&stdout(out)).unwrap_or_else(|e| panic!("not JSON ({e}): {}", stdout(out)))
}

fn entries(doc: &Value, rule: &str) -> Vec<Value> {
    doc["entries"].as_array().unwrap().iter().filter(|e| e["rule_id"] == rule).cloned().collect()
}

fn sha256_of_rules() -> String {
    aegisq_policy::rules::sha256_hex(ARCHIVE_RULES.as_bytes())
}

// ---------------------------------------------------------------------------
// Acceptance

#[test]
fn the_archive_rule_fires_after_its_deadline_and_sets_the_exit_code() {
    let f = fixtures();
    let after = run_check(&f.bank_without_secrets, &["--as-of", "2027-07-01", "--format", "json"], 1);
    let doc = json_of(&after);
    let hits = entries(&doc, "archive-rsa-key-transport");
    assert_eq!(hits.len(), 1, "{hits:#?}");
    assert_eq!(hits[0]["state"], "violation");
    assert_eq!(hits[0]["finding"]["path"], "services/archive/archive.py");
    assert_eq!(hits[0]["finding"]["scope"], "Archive protection");
    assert_eq!(doc["summary"]["violations"], 1);
    assert_eq!(doc["passed"], false);

    let before = run_check(&f.bank_without_secrets, &["--as-of", "2027-06-01", "--format", "json"], 0);
    let doc = json_of(&before);
    assert_eq!(entries(&doc, "archive-rsa-key-transport")[0]["state"], "pending");
    assert_eq!(doc["summary"]["violations"], 0);
    assert_eq!(doc["summary"]["pending"], 1);
    assert_eq!(doc["passed"], true);

    // Text output, the default, gives the same exit codes.
    run_check(&f.bank_without_secrets, &["--as-of", "2027-07-01"], 1);
    run_check(&f.bank_without_secrets, &["--as-of", "2027-06-01"], 0);
}

#[test]
fn on_the_whole_bank_the_private_key_is_always_a_violation() {
    let f = fixtures();
    for (as_of, archive_state) in [("2027-07-01", "violation"), ("2027-06-01", "pending")] {
        let out = run_check(&f.bank, &["--as-of", as_of, "--format", "json"], 1);
        let doc = json_of(&out);
        assert_eq!(entries(&doc, "archive-rsa-key-transport")[0]["state"], archive_state);
        let pk = entries(&doc, "aegisq.private-key");
        assert_eq!(pk.len(), 1, "{pk:#?}");
        assert_eq!(pk[0]["state"], "violation");
        assert_eq!(pk[0]["severity"], "critical");
        assert_eq!(pk[0]["finding"]["path"], "secrets/legacy-hsm-export.pem");
    }
    // No threshold lets it through.
    run_check(&f.bank, &["--as-of", "2027-06-01", "--fail-on", "critical"], 1);
}

#[test]
fn a_rule_that_waives_private_keys_is_rejected_with_exit_2() {
    let f = fixtures();
    let dir = tempfile::tempdir().unwrap();
    let rules = dir.path().join("waive.toml");
    std::fs::write(
        &rules,
        "schema_version = 1\n\n[[rule]]\nid = \"waive-fixture-keys\"\ndescription = \"the bank's key is a fixture\"\naction = \"waive\"\nmatch = { asset = [\"private-key\"] }\n",
    )
    .unwrap();
    let out = expect(&["policy", "check", "--policy", rules.to_str().unwrap(), &f.bank], 2);
    assert!(stderr(&out).contains("private-key findings cannot be waived"), "{}", stderr(&out));
    assert!(stdout(&out).is_empty(), "nothing is evaluated: {}", stdout(&out));
}

#[test]
fn a_policy_sha256_mismatch_exits_2_before_evaluation() {
    let f = fixtures();
    let wrong = "0".repeat(64);
    let out = run_check(&f.bank, &["--policy-sha256", &wrong, "--format", "json"], 2);
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("SHA-256") && err.contains(&sha256_of_rules()), "{err}");

    // Before evaluation means before the report is read, too.
    let args = ["policy", "check", "--policy", f.rules.as_str(), "/nonexistent/report.json", "--policy-sha256", wrong.as_str()];
    let out = expect(&args, 2);
    assert!(stderr(&out).contains("SHA-256"), "{}", stderr(&out));

    // A malformed pin is a usage error.
    run_check(&f.bank, &["--policy-sha256", "not-hex"], 2);
    // The right pin passes, in either case. The rule selects by a scope that
    // the scanned tree declares, which a pinned check must be told to trust.
    let pinned = |pin: &str, extra: &[&str], code: i32| {
        let mut args = vec!["--as-of", "2027-06-01", "--policy-sha256", pin];
        args.extend(extra);
        run_check(&f.bank_without_secrets, &args, code)
    };
    pinned(&sha256_of_rules(), &["--trust-scanned-scopes"], 0);
    pinned(&sha256_of_rules().to_uppercase(), &["--trust-scanned-scopes"], 0);
    let out = pinned(&sha256_of_rules(), &[], 2);
    assert!(stderr(&out).contains("come from an aegisq.toml in the scanned tree"), "{}", stderr(&out));
}

#[test]
fn every_format_prints_the_policy_sha256() {
    let f = fixtures();
    let digest = sha256_of_rules();
    for format in ["text", "json", "sarif", "markdown"] {
        let out = run_check(&f.bank_without_secrets, &["--as-of", "2027-07-01", "--format", format], 1);
        assert!(stdout(&out).contains(&digest), "{format} output lacks the policy SHA-256:\n{}", stdout(&out));
        assert!(stdout(&out).contains("2027-07-01"), "{format} output lacks the as-of date");
    }
}

#[test]
fn json_output_carries_schema_version_and_matches_the_published_schema_shape() {
    let f = fixtures();
    let doc = json_of(&run_check(&f.bank, &["--as-of", "2027-07-01", "--format", "json"], 1));
    assert_eq!(doc["tool"], "aegisq");
    assert_eq!(doc["schema_version"], "1");
    assert_eq!(doc["format"], "aegisq-policy-check");
    assert_eq!(doc["as_of"], "2027-07-01");
    assert_eq!(doc["policy"]["sha256"], sha256_of_rules());
    assert_eq!(doc["policy"]["name"], "Archive key transport");
    assert_eq!(doc["report"]["subject"], "simulated-bank");
    let schema: Value =
        serde_json::from_str(&std::fs::read_to_string(repo().join("schemas/aegisq-policy-check.v1.schema.json")).unwrap()).unwrap();
    for key in schema["required"].as_array().unwrap() {
        assert!(doc.get(key.as_str().unwrap()).is_some(), "missing required {key}");
    }
}

/// The parts of SARIF 2.1.0 (OASIS, sarif-schema-2.1.0.json) a consumer
/// relies on: the required properties of the log, run, tool, rule and
/// result objects, and the references between them.
fn assert_valid_sarif(s: &Value) {
    assert_eq!(s["version"], "2.1.0");
    assert_eq!(s["$schema"], "https://json.schemastore.org/sarif-2.1.0.json");
    let runs = s["runs"].as_array().expect("runs is an array");
    assert_eq!(runs.len(), 1);
    let run = &runs[0];
    let driver = &run["tool"]["driver"];
    assert!(driver["name"].is_string(), "tool.driver.name is required");
    let rules = driver["rules"].as_array().expect("driver.rules");
    let ids: Vec<&str> = rules.iter().map(|r| r["id"].as_str().expect("rule id is a string")).collect();
    for r in rules {
        if let Some(uri) = r.get("helpUri") {
            assert!(uri.as_str().unwrap().starts_with("http"), "{uri}");
        }
        assert!(r["shortDescription"]["text"].is_string());
    }
    let mut sorted = ids.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), ids.len(), "rule ids are unique");
    for result in run["results"].as_array().expect("results") {
        assert!(result["message"]["text"].as_str().is_some_and(|t| !t.is_empty()), "message.text is required");
        let id = result["ruleId"].as_str().unwrap();
        let index = result["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(ids[index], id, "ruleIndex points at ruleId");
        assert!(["error", "warning", "note", "none"].contains(&result["level"].as_str().unwrap()));
        for loc in result["locations"].as_array().unwrap() {
            let phys = &loc["physicalLocation"];
            assert!(phys["artifactLocation"]["uri"].is_string());
            if let Some(region) = phys.get("region") {
                assert!(region["startLine"].as_u64().unwrap() >= 1, "{region}");
            }
        }
        assert!(result["partialFingerprints"].is_object());
        if let Some(sup) = result.get("suppressions") {
            for s in sup.as_array().unwrap() {
                assert!(["inSource", "external"].contains(&s["kind"].as_str().unwrap()), "{s}");
            }
        }
    }
}

#[test]
fn sarif_output_is_valid_and_lists_violations() {
    let f = fixtures();
    let s: Value = serde_json::from_str(&stdout(&run_check(&f.bank, &["--as-of", "2027-07-01", "--format", "sarif"], 1))).unwrap();
    assert_valid_sarif(&s);
    let results = s["runs"][0]["results"].as_array().unwrap();
    let ids: Vec<&str> = results.iter().map(|r| r["ruleId"].as_str().unwrap()).collect();
    assert!(ids.contains(&"archive-rsa-key-transport") && ids.contains(&"aegisq.private-key"), "{ids:?}");
    assert_eq!(s["runs"][0]["properties"]["policySha256"], sha256_of_rules());

    // Before the deadline the archive rule has no result (pending is not a finding yet).
    let s: Value =
        serde_json::from_str(&stdout(&run_check(&f.bank_without_secrets, &["--as-of", "2027-06-01", "--format", "sarif"], 0))).unwrap();
    assert_valid_sarif(&s);
    assert!(s["runs"][0]["results"].as_array().unwrap().is_empty());
}

#[test]
fn output_goes_to_a_file_with_dash_o() {
    let f = fixtures();
    let dir = tempfile::tempdir().unwrap();
    let out_path = dir.path().join("check.md");
    let out = run_check(&f.bank_without_secrets, &["--as-of", "2027-07-01", "-f", "markdown", "-o", out_path.to_str().unwrap()], 1);
    assert!(stdout(&out).is_empty());
    let md = std::fs::read_to_string(&out_path).unwrap();
    assert!(md.starts_with("# Policy check"), "{md}");
    assert!(md.contains("archive-rsa-key-transport"));
}

#[test]
fn usage_and_input_errors_exit_2() {
    let f = fixtures();
    let dir = tempfile::tempdir().unwrap();
    let p = |name: &str| dir.path().join(name).to_str().unwrap().to_string();

    run_check(&f.bank, &["--as-of", "2027-13-01"], 2);
    run_check(&f.bank, &["--as-of", "tomorrow"], 2);
    run_check(&f.bank, &["--fail-on", "urgent"], 2);
    run_check(&f.bank, &["--format", "cbom"], 2);
    run_check(&p("missing.json"), &[], 2);
    expect(&["policy", "check", "--policy", &p("missing.toml"), &f.bank], 2);
    expect(&["policy", "check", &f.bank], 2);
    expect(&["policy"], 2);

    // A report from a future major version, a CBOM of an unsupported
    // CycloneDX version, and something that is not a report at all are
    // refused. (CycloneDX 1.6 CBOMs are read: tests/cbom_ingest.rs.)
    let mut future: Value = serde_json::from_str(&std::fs::read_to_string(&f.bank).unwrap()).unwrap();
    future["schema_version"] = Value::String("2".into());
    std::fs::write(p("future.json"), future.to_string()).unwrap();
    run_check(&p("future.json"), &[], 2);
    std::fs::write(p("cbom.json"), "{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.5\"}").unwrap();
    run_check(&p("cbom.json"), &[], 2);
    std::fs::write(p("garbage.json"), "{\"findings\": 5}").unwrap();
    run_check(&p("garbage.json"), &[], 2);

    // An oversized rule file is refused.
    let big = p("big.toml");
    std::fs::write(&big, vec![b'#'; aegisq_policy::rules::MAX_RULES_BYTES + 1]).unwrap();
    let out = expect(&["policy", "check", "--policy", &big, &f.bank], 2);
    assert!(stderr(&out).contains("larger than"), "{}", stderr(&out));
}

#[test]
fn outputs_never_echo_evidence() {
    // Policy output names findings by location, asset and fingerprint only,
    // so nothing from a report's evidence or notes (where a crafted report
    // could put anything) reaches it.
    let f = fixtures();
    let mut doc: Value = serde_json::from_str(&std::fs::read_to_string(&f.bank).unwrap()).unwrap();
    for finding in doc["findings"].as_array_mut().unwrap() {
        finding["evidence"] = Value::String("EVIDENCE-MARKER-9f8e".into());
        finding["notes"] = serde_json::json!(["NOTE-MARKER-7d6c"]);
    }
    let dir = tempfile::tempdir().unwrap();
    let report = dir.path().join("marked.json");
    std::fs::write(&report, doc.to_string()).unwrap();
    for format in ["text", "json", "sarif", "markdown"] {
        let out = run_check(report.to_str().unwrap(), &["--as-of", "2027-07-01", "--format", format], 1);
        let text = stdout(&out);
        assert!(!text.contains("EVIDENCE-MARKER") && !text.contains("NOTE-MARKER"), "{format}: {text}");
        assert!(!text.contains("BEGIN RSA PRIVATE KEY"), "{format}");
    }
}

#[test]
fn reports_without_schema_version_are_read() {
    // Reports written before 0.4 have no schema_version; like `diff`,
    // `policy check` reads them as schema 1.
    let f = fixtures();
    let mut doc: Value = serde_json::from_str(&std::fs::read_to_string(&f.bank_without_secrets).unwrap()).unwrap();
    doc.as_object_mut().unwrap().remove("schema_version");
    let dir = tempfile::tempdir().unwrap();
    let report = dir.path().join("old.json");
    std::fs::write(&report, doc.to_string()).unwrap();
    run_check(report.to_str().unwrap(), &["--as-of", "2027-07-01"], 1);
}
