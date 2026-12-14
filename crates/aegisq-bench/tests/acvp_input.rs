//! What a vector set must be before its cases count (code review of
//! 2026-12-14, AQ-15): every case has its own tcId, no group is empty, the
//! ML-DSA and SLH-DSA signature groups say which interface they test
//! instead of falling back to one, a set the harness cannot run is refused
//! rather than skipped, and a directory with a MANIFEST.json is checked
//! against it.

use aegisq_bench::acvp::VectorSet;
use aws_lc_rs::digest::{digest, SHA256};
use serde_json::{json, Value};

fn sig_ver(group: Value) -> String {
    json!({"algorithm": "ML-DSA", "mode": "sigVer", "revision": "FIPS204", "testGroups": [group]}).to_string()
}

fn group(fields: Value, tests: Value) -> Value {
    let mut g = json!({"tgId": 1, "testType": "AFT", "parameterSet": "ML-DSA-44", "tests": tests});
    for (k, v) in fields.as_object().unwrap() {
        g[k] = v.clone();
    }
    g
}

fn refused(text: &str, why: &str) {
    let e = VectorSet::from_json(text).expect_err(why);
    assert!(e.contains(why), "expected {why:?}: {e}");
}

const EXTERNAL: &str = r#"{"signatureInterface": "external", "preHash": "pure", "externalMu": false}"#;

#[test]
fn a_well_formed_group_loads() {
    let ok = sig_ver(group(serde_json::from_str(EXTERNAL).unwrap(), json!([{"tcId": 1}, {"tcId": 2}])));
    assert!(VectorSet::from_json(&ok).is_ok());
}

#[test]
fn every_case_needs_its_own_tc_id() {
    let fields: Value = serde_json::from_str(EXTERNAL).unwrap();
    refused(&sig_ver(group(fields.clone(), json!([{"tcId": 1}, {"message": "00"}]))), "tcId");
    refused(&sig_ver(group(fields.clone(), json!([{"tcId": "1"}]))), "tcId");
    refused(&sig_ver(group(fields, json!([{"tcId": 1}, {"tcId": 1}]))), "tcId 1 appears more than once");
}

#[test]
fn no_group_or_set_is_empty() {
    refused(&sig_ver(group(serde_json::from_str(EXTERNAL).unwrap(), json!([]))), "has no test cases");
    refused(r#"{"algorithm": "ML-KEM", "mode": "keyGen", "revision": "FIPS203", "testGroups": []}"#, "has no test groups");
    let two = json!({"algorithm": "ML-KEM", "mode": "keyGen", "revision": "FIPS203", "testGroups": [
        {"tgId": 1, "testType": "AFT", "parameterSet": "ML-KEM-512", "tests": [{"tcId": 1}]},
        {"tgId": 1, "testType": "AFT", "parameterSet": "ML-KEM-512", "tests": [{"tcId": 2}]}]});
    refused(&two.to_string(), "tgId 1 appears more than once");
}

/// The old harness ran a signature group with no `signatureInterface` as
/// external and pure, so it counted passes for an interface the set never
/// named.
#[test]
fn signature_groups_name_their_interface() {
    let tests = json!([{"tcId": 1}]);
    refused(&sig_ver(group(json!({"preHash": "pure", "externalMu": false}), tests.clone())), "signatureInterface");
    refused(&sig_ver(group(json!({"signatureInterface": "external", "externalMu": false}), tests.clone())), "preHash");
    refused(&sig_ver(group(json!({"signatureInterface": "external", "preHash": "pure"}), tests.clone())), "externalMu");
    refused(
        &sig_ver(group(json!({"signatureInterface": "sideways", "preHash": "pure", "externalMu": false}), tests.clone())),
        "signatureInterface",
    );
    refused(&sig_ver(group(json!({"signatureInterface": "internal", "preHash": "pure", "externalMu": false}), tests.clone())), "preHash");
    refused(&sig_ver(group(json!({"signatureInterface": "external", "preHash": "none", "externalMu": false}), tests.clone())), "preHash");
    refused(&sig_ver(group(json!({"signatureInterface": "external", "preHash": "pure", "externalMu": true}), tests.clone())), "externalMu");
    let sig_gen = json!({"algorithm": "SLH-DSA", "mode": "sigGen", "revision": "FIPS205", "testGroups": [
        {"tgId": 1, "testType": "AFT", "parameterSet": "SLH-DSA-SHA2-128f", "signatureInterface": "external", "preHash": "pure", "tests": [{"tcId": 1}]}]});
    refused(&sig_gen.to_string(), "deterministic");
}

/// A set of an algorithm or mode the harness has no runner for used to be
/// skipped case by case, and the run still passed on the other sets.
#[test]
fn a_set_the_harness_cannot_run_is_refused() {
    let set = VectorSet::from_json(
        r#"{"algorithm": "ML-KEM", "mode": "keyCheck", "revision": "FIPS203", "testGroups": [
        {"tgId": 1, "testType": "AFT", "parameterSet": "ML-KEM-512", "tests": [{"tcId": 1}]}]}"#,
    )
    .unwrap();
    let e = aegisq_bench::kat::check_runnable(&[("x.json".into(), set)]).unwrap_err();
    assert!(e.contains("ML-KEM keyCheck") && e.contains("x.json"), "{e}");
    assert!(aegisq_bench::kat::check_runnable(&aegisq_bench::embedded()).is_ok());
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

const SET: &str = r#"{"algorithm": "ML-KEM", "mode": "keyGen", "revision": "FIPS203", "testGroups": [
    {"tgId": 1, "testType": "AFT", "parameterSet": "ML-KEM-512", "tests": [{"tcId": 1}]}]}"#;

#[test]
fn a_manifest_in_the_directory_is_checked() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("set.json"), SET).unwrap();
    let loaded = aegisq_bench::load_dir(dir.path()).unwrap();
    assert!(!loaded.manifest_checked, "no manifest: loaded, but not checked");

    let sha = hex(digest(&SHA256, SET.as_bytes()).as_ref());
    std::fs::write(dir.path().join("MANIFEST.json"), json!({"sets": {"set": {"sha256": sha}}}).to_string()).unwrap();
    let loaded = aegisq_bench::load_dir(dir.path()).unwrap();
    assert!(loaded.manifest_checked);
    assert_eq!(loaded.sets.len(), 1);

    std::fs::write(dir.path().join("MANIFEST.json"), json!({"sets": {"set": {"sha256": "00".repeat(32)}}}).to_string()).unwrap();
    let e = aegisq_bench::load_dir(dir.path()).unwrap_err();
    assert!(e.contains("does not match MANIFEST.json"), "{e}");

    std::fs::write(dir.path().join("MANIFEST.json"), json!({"sets": {"other": {"sha256": sha}}}).to_string()).unwrap();
    let e = aegisq_bench::load_dir(dir.path()).unwrap_err();
    assert!(e.contains("not listed in MANIFEST.json"), "{e}");
}
