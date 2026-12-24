//! `aegisq policy test` (docs/PLAN_2.0.md W1-06-policy-test): the examples
//! of design section 11.1, exit codes 0, 1 and 2 as for `diff` and
//! `policy check`, coverage, the baseline decision diff, refused fixtures,
//! and a canary over every output format. The engine's own cases are in
//! crates/aegisq-policy/tests/data_engine.rs. Behind the non-default
//! `experimental-data-policy` feature.

#![cfg(feature = "experimental-data-policy")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const EX: &str = "examples/data-policy";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn aegisq(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).current_dir(repo()).output().expect("run aegisq")
}

fn ex(name: &str) -> String {
    format!("{EX}/{name}")
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("aegisq exited normally")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn write(dir: &tempfile::TempDir, name: &str, text: &str) -> String {
    let p = dir.path().join(name);
    std::fs::write(&p, text).unwrap();
    p.to_str().unwrap().to_string()
}

fn support(extra: &[&str]) -> Output {
    let (policy, parent, fixtures) = (ex("support.policy.toml"), ex("org.policy.toml"), ex("support.fixtures.toml"));
    let mut args = vec!["policy", "test", "--policy", &policy, "--parent", &parent, &fixtures, "--as-of", "2027-02-01"];
    args.extend_from_slice(extra);
    aegisq(&args)
}

fn json(out: &Output) -> serde_json::Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("not JSON ({e}): {}", stdout(out)))
}

const CASE_HEAD: &str = "schema_version = 1\n[[case]]\nid = \"c\"\nscope = { project = \"support\" }\noperation = \"llm.chat\"\ndestination = \"openai-eu-gpt\"\n";

#[test]
fn the_examples_pass_with_full_coverage() {
    let out = support(&["--require-coverage"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("UNREVIEWED"), "{text}");
    assert!(
        text.contains("addresses-to-eu-llm-are-redacted")
            && text.contains("customer-records-are-not-lowered")
            && text.contains("credential-never-leaves"),
        "{text}"
    );
    assert!(text.contains("0 failed") && text.contains("0 uncovered"), "{text}");

    let org = aegisq(&["policy", "test", "--policy", &ex("org.policy.toml"), &ex("org.fixtures.toml"), "--as-of", "2027-02-01"]);
    assert_eq!(code(&org), 0, "{}{}", stdout(&org), stderr(&org));
}

#[test]
fn w1_19c_uncategorised_content_matched_only_by_a_flow_without_categories_is_denied() {
    // The example org's fixture case for uncategorised content passes with
    // the flow that names `uncategorised`, and fails without it: the flow
    // that names no categories still matches but does not cover it.
    let case = "uncategorised-content-needs-a-flow-that-names-it";
    let run = |policy: &str| {
        aegisq(&["policy", "test", "--policy", policy, &ex("org.fixtures.toml"), "--as-of", "2027-02-01", "--format", "json"])
    };
    let out = run(&ex("org.policy.toml"));
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));

    let org = std::fs::read_to_string(repo().join(ex("org.policy.toml"))).unwrap();
    let named = "match = { categories = [\"uncategorised\"], destination = [\"internal-llm\"] }";
    assert!(org.contains(named));
    let tmp = tempfile::tempdir().unwrap();
    let without = write(
        &tmp,
        "org.policy.toml",
        &org.replacen(named, "match = { categories = [\"source-code\"], destination = [\"internal-llm\"] }", 1),
    );
    let out = run(&without);
    assert_eq!(code(&out), 1, "{}{}", stdout(&out), stderr(&out));
    let v = json(&out);
    let failed: Vec<&serde_json::Value> = v["cases"].as_array().unwrap().iter().filter(|c| c["passed"] == false).collect();
    // The restricted reroute to the internal model fails as well: the
    // rerouted request is uncategorised content there too. So does that
    // reroute under an asserted label, and under a label that no map names:
    // denied as before, but by the failed reroute.
    let ids: Vec<&str> = failed.iter().filter_map(|c| c["id"].as_str()).collect();
    assert_eq!(
        ids,
        vec!["restricted-content-is-rerouted", "a-listed-asserter-raises-the-class", "an-unmapped-label-is-restricted", case],
        "{v:#}"
    );
    let c = failed[3];
    let rules: Vec<&str> = c["decision"]["rules"].as_array().unwrap().iter().filter_map(|r| r.as_str()).collect();
    assert_eq!(c["decision"]["outcome"], "deny", "{c:#}");
    // The default deny decides; the flow without categories matched.
    assert_eq!(rules, vec!["aegisq.default-deny", "anything-to-internal-model"], "{c:#}");
}

#[test]
fn w1_19d_uncategorised_content_is_not_waived_by_a_grant_without_categories() {
    // The example project's case for uncategorised content passes with the
    // org grant that names `uncategorised`, and fails without it: the grant
    // without categories reaches customer records, but not content that
    // gets no category.
    let case = "evaluation-waiver-warns";
    let org = std::fs::read_to_string(repo().join(ex("org.policy.toml"))).unwrap();
    let project = std::fs::read_to_string(repo().join(ex("support.policy.toml"))).unwrap();
    let named = "categories = [\"uncategorised\"], outcome = \"warn\"";
    assert!(org.contains(named));
    let without = org.replacen(named, "categories = [\"source-code\"], outcome = \"warn\"", 1);
    let tmp = tempfile::tempdir().unwrap();
    let parent = write(&tmp, "org.policy.toml", &without);
    let pin = aegisq_policy::rules::sha256_hex(org.as_bytes());
    assert!(project.contains(&pin), "the example project pins the example org");
    let child = write(&tmp, "support.policy.toml", &project.replacen(&pin, &aegisq_policy::rules::sha256_hex(without.as_bytes()), 1));
    let fixtures = ex("support.fixtures.toml");
    let out = aegisq(&["policy", "test", "--policy", &child, "--parent", &parent, &fixtures, "--as-of", "2027-02-01", "--format", "json"]);
    assert_eq!(code(&out), 1, "{}{}", stdout(&out), stderr(&out));
    let v = json(&out);
    let failed: Vec<&serde_json::Value> = v["cases"].as_array().unwrap().iter().filter(|c| c["passed"] == false).collect();
    let ids: Vec<&str> = failed.iter().filter_map(|c| c["id"].as_str()).collect();
    assert_eq!(ids, vec![case], "{v:#}");
    let c = failed[0];
    assert_eq!((&c["decision"]["outcome"], &c["decision"]["would_be"]), (&"deny".into(), &"deny".into()), "{c:#}");
    // The org's explicit evaluation deny decides, unwaived (FP-2: the waivers lift that rule).
    assert_eq!(c["decision"]["rules"][0], "conf-to-anthropic-us-denied", "{c:#}");
    assert_eq!(c["decision"]["waivers"], serde_json::json!([]), "{c:#}");
    // With the examples as committed, the case passes through the named grant.
    let out = support(&["--format", "json"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let v = json(&out);
    let c = v["cases"].as_array().unwrap().iter().find(|c| c["id"] == case).unwrap();
    assert_eq!(c["decision"]["waivers"], serde_json::json!(["support-eval-anthropic-uncategorised-2027q1"]), "{c:#}");
}

#[test]
fn the_three_design_examples_decide_as_section_11_1_says() {
    let out = support(&["--format", "json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let v = json(&out);
    let case = |id: &str| v["cases"].as_array().unwrap().iter().find(|c| c["id"] == id).unwrap_or_else(|| panic!("{id}")).clone();
    let a = case("addresses-to-eu-llm-are-redacted");
    assert_eq!(a["decision"]["outcome"], "allow-with-transform");
    assert_eq!(a["decision"]["transform"], "redact");
    assert_eq!(a["decision"]["effective_class"], "internal");
    assert_eq!(a["decision"]["rules"][0], "addresses-to-eu-llm-redacted");
    // The CRM record of section 11.1: redacting what the detectors find in it
    // does not make it internal (P0Ab-1), and the decision says which
    // categories are left.
    let n = case("customer-records-are-not-lowered");
    assert_eq!(n["decision"]["outcome"], "deny");
    assert_eq!(n["decision"]["rules"][0], "aegisq.class-not-lowered");
    assert_eq!(n["decision"]["not_lowered"], serde_json::json!([{ "part": 0, "categories": ["pii"] }]), "{n:#}");
    assert_eq!(case("restricted-session-cannot-call-web-tool")["decision"]["outcome"], "deny");
    let c = case("credential-never-leaves");
    assert_eq!(c["decision"]["outcome"], "deny");
    assert_eq!(c["decision"]["rules"][0], "aegisq.credential-egress");
    assert_eq!(v["kind"], "aegisq-policy-test");
    assert_eq!(v["passed"], true);
}

#[test]
fn a_case_that_decides_otherwise_exits_1() {
    let tmp = tempfile::tempdir().unwrap();
    let f = write(&tmp, "f.toml", &format!("{CASE_HEAD}parts = [{{ role = \"user\" }}]\nexpect = {{ outcome = \"allow\" }}\n"));
    let out = aegisq(&[
        "policy",
        "test",
        "--policy",
        &ex("support.policy.toml"),
        "--parent",
        &ex("org.policy.toml"),
        &f,
        "--as-of",
        "2027-02-01",
    ]);
    assert_eq!(code(&out), 1, "{}{}", stdout(&out), stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("FAIL") && text.contains("outcome: expected allow, got deny"), "{text}");
}

#[test]
fn transform_failure_in_transform_mode_denies() {
    let out = support(&["--format", "json"]);
    let v = json(&out);
    let c = v["cases"].as_array().unwrap().iter().find(|c| c["id"] == "transform-failure-denies").unwrap().clone();
    assert_eq!(c["decision"]["mode"], "transform");
    assert_eq!(c["decision"]["outcome"], "deny");
    assert_eq!(c["decision"]["rules"][0], "aegisq.transform-failed");
}

#[test]
fn usage_parse_and_pin_errors_exit_2_and_write_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let out_file = tmp.path().join("out.txt");
    let out_s = out_file.to_str().unwrap();
    let good = ex("support.fixtures.toml");
    let bad_toml = write(&tmp, "bad.toml", "schema_version = 1\n[[case]\n");
    let unknown_key = write(&tmp, "unknown.toml", &format!("{CASE_HEAD}colour = \"red\"\nexpect = {{ outcome = \"deny\" }}\n"));
    let wrong_pin =
        write(&tmp, "pin.toml", &format!("policy_sha256 = \"{}\"\n{CASE_HEAD}expect = {{ outcome = \"deny\" }}\n", "0".repeat(64)));
    let (policy, parent) = (ex("support.policy.toml"), ex("org.policy.toml"));
    let ones = "1".repeat(64);
    let cases: Vec<Vec<&str>> = vec![
        // A project without its parent.
        vec!["policy", "test", "--policy", &policy, &good],
        vec!["policy", "test", "--policy", &policy, "--parent", &parent, &bad_toml],
        vec!["policy", "test", "--policy", &policy, "--parent", &parent, &unknown_key],
        vec!["policy", "test", "--policy", &policy, "--parent", &parent, &wrong_pin],
        vec!["policy", "test", "--policy", &policy, "--parent", &parent, &good, "--policy-sha256", "abc"],
        vec!["policy", "test", "--policy", &policy, "--parent", &parent, &good, "--policy-sha256", &ones],
        vec!["policy", "test", "--policy", &policy, "--parent", &parent, &good, "--as-of", "tomorrow"],
        vec!["policy", "test", "--policy", &policy, "--parent", &parent, &good, "--fail-on-change", "loosening"],
        vec!["policy", "test", "--policy", &policy, "--parent", &parent, &good, "--baseline", &good],
        vec!["policy", "test", "--policy", &policy, "--parent", &parent, "/nonexistent/fixtures.toml"],
    ];
    for mut args in cases {
        args.extend(["--output", out_s]);
        let out = aegisq(&args);
        assert_eq!(code(&out), 2, "{args:?}: {}{}", stdout(&out), stderr(&out));
        assert!(!out_file.exists(), "{args:?} wrote its output");
    }
}

#[test]
fn the_policy_pin_holds_for_the_file_and_for_the_fixtures() {
    let org = std::fs::read(repo().join(ex("org.policy.toml"))).unwrap();
    let digest = aegisq_policy::rules::sha256_hex(&org);
    let tmp = tempfile::tempdir().unwrap();
    let f = write(
        &tmp,
        "f.toml",
        &format!("policy_sha256 = \"{digest}\"\n{CASE_HEAD}parts = [{{ role = \"user\" }}]\nexpect = {{ outcome = \"allow\", would_be = \"deny\" }}\n"),
    );
    let out = aegisq(&["policy", "test", "--policy", &ex("org.policy.toml"), &f, "--policy-sha256", &digest, "--as-of", "2027-02-01"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
}

#[test]
fn a_fixture_with_credential_shaped_text_is_refused_naming_only_the_pattern_and_case() {
    let tmp = tempfile::tempdir().unwrap();
    // Built at run time, so no credential-shaped literal is committed.
    let key = format!("{}{}", "AKIA", "QX7EXAMPLEZ2W4R6");
    let pem = format!("-----BEGIN {} KEY-----", "RSA PRIVATE");
    for (shape, value) in [("aws-access-key-id", key.as_str()), ("private-key-pem", pem.as_str())] {
        let f = write(
            &tmp,
            "f.toml",
            &format!("{CASE_HEAD}parts = [{{ role = \"user\", text = \"see {value} here\" }}]\nexpect = {{ outcome = \"deny\" }}\n"),
        );
        let out = aegisq(&["policy", "test", "--policy", &ex("support.policy.toml"), "--parent", &ex("org.policy.toml"), &f]);
        assert_eq!(code(&out), 2, "{}{}", stdout(&out), stderr(&out));
        let err = stderr(&out);
        assert!(err.contains(shape) && err.contains("case 'c'"), "{err}");
        let chars: Vec<char> = value.chars().collect();
        for w in chars.windows(8) {
            let piece: String = w.iter().collect();
            assert!(!err.contains(&piece) && !stdout(&out).contains(&piece), "the output repeats {piece:?}: {err}");
        }
    }
}

#[test]
fn coverage_lists_what_no_case_exercised_and_require_coverage_gates_on_it() {
    let tmp = tempfile::tempdir().unwrap();
    let f = write(&tmp, "f.toml", &format!("{CASE_HEAD}parts = [{{ role = \"user\" }}]\nexpect = {{ outcome = \"deny\" }}\n"));
    let base = ["policy", "test", "--policy", &ex("support.policy.toml"), "--parent", &ex("org.policy.toml"), &f, "--as-of", "2027-02-01"];
    let out = aegisq(&base);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    for id in [
        "conf-pii-to-eu-llm-redacted",
        "pii-entities-per-hour",
        "support-eval-anthropic-2027q1",
        "aegisq.credential-egress",
        "aegisq.kill-switch",
    ] {
        assert!(text.contains(id), "coverage does not list {id}: {text}");
    }
    let mut gated = base.to_vec();
    gated.push("--require-coverage");
    let out = aegisq(&gated);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
}

#[test]
fn a_loosening_against_the_baseline_exits_1_under_fail_on_change() {
    let tmp = tempfile::tempdir().unwrap();
    let base_out = tmp.path().join("base.json");
    let out = support(&["--format", "json", "--output", base_out.to_str().unwrap()]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let baseline = base_out.to_str().unwrap();

    // The same policy and fixtures: no change.
    let out = support(&["--baseline", baseline, "--fail-on-change", "loosening"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));

    // A baseline in which a decision was stricter than it is now: this run
    // loosens it. (A project cannot loosen its org through resolve, so the
    // looser side is the baseline here; in CI it is the policy change.)
    let mut v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&base_out).unwrap()).unwrap();
    let case = v["cases"].as_array_mut().unwrap().iter_mut().find(|c| c["id"] == "evaluation-waiver-warns").unwrap();
    case["decision"]["outcome"] = "deny".into();
    case["decision"]["would_be"] = "deny".into();
    let stricter = write(&tmp, "stricter.json", &v.to_string());
    let out = support(&["--baseline", &stricter]);
    assert_eq!(code(&out), 0, "without --fail-on-change the diff is reported only: {}{}", stdout(&out), stderr(&out));
    assert!(stdout(&out).contains("loosening") && stdout(&out).contains("evaluation-waiver-warns"), "{}", stdout(&out));
    let out = support(&["--baseline", &stricter, "--fail-on-change", "loosening"]);
    assert_eq!(code(&out), 1, "{}{}", stdout(&out), stderr(&out));
    let out = support(&["--baseline", &stricter, "--fail-on-change", "any"]);
    assert_eq!(code(&out), 1);

    // A removed or renamed case counts as a loosening.
    let renamed = std::fs::read_to_string(repo().join(ex("support.fixtures.toml")))
        .unwrap()
        .replace("id = \"drift-denies\"", "id = \"drift-denies-renamed\"");
    let f2 = write(&tmp, "renamed.toml", &renamed);
    let parent = ex("org.policy.toml");
    let policy = ex("support.policy.toml");
    let args = [
        "policy",
        "test",
        "--policy",
        &policy,
        "--parent",
        &parent,
        &f2,
        "--as-of",
        "2027-02-01",
        "--baseline",
        baseline,
        "--fail-on-change",
        "loosening",
    ];
    let out = aegisq(&args);
    assert_eq!(code(&out), 1, "{}{}", stdout(&out), stderr(&out));
    assert!(stdout(&out).contains("removed"), "{}", stdout(&out));
}

#[test]
fn a_tightening_fails_only_any() {
    let tmp = tempfile::tempdir().unwrap();
    let out = support(&["--format", "json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    // A baseline in which one case that now denies was allowed: against it,
    // this run tightens that decision.
    let mut v = json(&out);
    let case = v["cases"].as_array_mut().unwrap().iter_mut().find(|c| c["id"] == "drift-denies").unwrap();
    case["decision"]["outcome"] = "allow".into();
    case["decision"]["would_be"] = "allow".into();
    let baseline = write(&tmp, "base.json", &v.to_string());
    let loosening = support(&["--baseline", &baseline, "--fail-on-change", "loosening"]);
    assert_eq!(code(&loosening), 0, "{}{}", stdout(&loosening), stderr(&loosening));
    assert!(stdout(&loosening).contains("tightening"), "{}", stdout(&loosening));
    let any = support(&["--baseline", &baseline, "--fail-on-change", "any"]);
    assert_eq!(code(&any), 1, "{}{}", stdout(&any), stderr(&any));
}

#[test]
fn canary_fixture_content_reaches_no_output_format() {
    // Text, descriptions and labels from fixtures are content: none of it
    // may appear in any output.
    let marker = "Qv9Canary7Marker3Xk";
    let tmp = tempfile::tempdir().unwrap();
    let f = write(
        &tmp,
        "f.toml",
        &format!(
            "description = \"{marker}\"\n{CASE_HEAD}description = \"{marker}\"\n\
             parts = [{{ role = \"user\", text = \"hello {marker} there\", label = \"{marker}\", asserted_label = \"{marker}\", \
             source = {{ mcp_server = \"{marker}\", tool = \"{marker}\" }} }}]\nexpect = {{ outcome = \"allow\" }}\n"
        ),
    );
    for format in ["text", "json", "sarif", "markdown"] {
        let out = aegisq(&[
            "policy",
            "test",
            "--policy",
            &ex("support.policy.toml"),
            "--parent",
            &ex("org.policy.toml"),
            &f,
            "--as-of",
            "2027-02-01",
            "--format",
            format,
        ]);
        assert_eq!(code(&out), 1, "{format}: {}", stderr(&out));
        let all = format!("{}{}", stdout(&out), stderr(&out));
        let chars: Vec<char> = marker.chars().collect();
        for w in chars.windows(8) {
            let piece: String = w.iter().collect();
            assert!(!all.contains(&piece), "{format} output contains {piece:?}");
        }
    }
}

#[test]
fn every_format_names_the_policy_digest_and_is_well_formed() {
    for format in ["text", "json", "sarif", "markdown"] {
        let out = support(&["--format", format]);
        assert_eq!(code(&out), 0, "{format}: {}", stderr(&out));
        let s = stdout(&out);
        assert!(s.contains("UNREVIEWED"), "{format}: {s}");
        if format == "json" || format == "sarif" {
            let v: serde_json::Value = serde_json::from_str(&s).unwrap();
            if format == "sarif" {
                assert_eq!(v["version"], "2.1.0");
            }
        }
    }
    // Output to a file is the same as stdout and owner-only.
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("o.json");
    assert_eq!(code(&support(&["--format", "json", "--output", p.to_str().unwrap()])), 0);
    assert_eq!(std::fs::read_to_string(&p).unwrap(), stdout(&support(&["--format", "json"])));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
    }
}
