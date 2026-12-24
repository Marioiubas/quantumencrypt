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

/// A pre-hash case without its `hashAlg` ran as the pure signature and was
/// counted as a pre-hash pass, and a key-check group without its `function`
/// was skipped while the run passed on the others (review of 2026-12-23,
/// U78-F7, EXT-F1 and EXT-F5).
#[test]
fn a_group_that_does_not_say_what_it_tests_is_refused() {
    for (alg, param) in [("ML-DSA", "ML-DSA-44"), ("SLH-DSA", "SLH-DSA-SHA2-128f")] {
        for bad in
            [json!({"tcId": 2}), json!({"tcId": 2, "hashAlg": 5}), json!({"tcId": 2, "hashAlg": "none"}), json!({"tcId": 2, "hashAlg": ""})]
        {
            let set = json!({"algorithm": alg, "mode": "sigVer", "revision": "x", "testGroups": [
                {"tgId": 1, "testType": "AFT", "parameterSet": param, "signatureInterface": "external", "preHash": "preHash",
                 "externalMu": false, "tests": [{"tcId": 1, "hashAlg": "SHA2-256"}, bad]}]});
            refused(&set.to_string(), "tcId 2");
        }
        // The other way round: a hash named in a group that is not pre-hash
        // would not be used.
        let set = json!({"algorithm": alg, "mode": "sigVer", "revision": "x", "testGroups": [
            {"tgId": 1, "testType": "AFT", "parameterSet": param, "signatureInterface": "external", "preHash": "pure",
             "externalMu": false, "tests": [{"tcId": 1, "hashAlg": "none"}, {"tcId": 2, "hashAlg": "SHA2-256"}]}]});
        refused(&set.to_string(), "tcId 2");
    }
    let kem = |function: Value| {
        let mut g = json!({"tgId": 1, "testType": "VAL", "parameterSet": "ML-KEM-512", "tests": [{"tcId": 1}]});
        if !function.is_null() {
            g["function"] = function;
        }
        json!({"algorithm": "ML-KEM", "mode": "encapDecap", "revision": "FIPS203", "testGroups": [g]}).to_string()
    };
    refused(&kem(Value::Null), "function");
    refused(&kem(json!("decapsulationKeycheck")), "function");
    for f in ["encapsulation", "decapsulation", "encapsulationKeyCheck", "decapsulationKeyCheck"] {
        assert!(VectorSet::from_json(&kem(json!(f))).is_ok(), "{f}");
    }
}

/// A set named in the manifest that is missing, emptied or no longer looks
/// like a vector set was skipped in silence, and the run passed without it
/// (U78-F6, EXT-F2).
#[test]
fn every_set_the_manifest_lists_must_be_there() {
    let dir = tempfile::tempdir().unwrap();
    let sha = hex(digest(&SHA256, SET.as_bytes()).as_ref());
    std::fs::write(dir.path().join("a.json"), SET).unwrap();
    let manifest = json!({"sets": {"a": {"sha256": sha}, "b": {"sha256": sha}}}).to_string();
    std::fs::write(dir.path().join("MANIFEST.json"), &manifest).unwrap();
    let load = || aegisq_bench::load_dir(dir.path());
    let e = load().unwrap_err();
    assert!(e.contains("b.json") && e.contains("listed in MANIFEST.json"), "missing: {e}");
    for (what, text) in [("empty", ""), ("object", "{}"), ("escaped", r#"{"\u0074estGroups": []}"#)] {
        std::fs::write(dir.path().join("b.json"), text).unwrap();
        let e = load().unwrap_err();
        assert!(e.contains("b.json") && e.contains("does not match MANIFEST.json"), "{what}: {e}");
    }
    std::fs::write(dir.path().join("b.json"), SET).unwrap();
    assert_eq!(load().unwrap().sets.len(), 2);

    // A listed file that has the right digest but is no vector set.
    let text = r#"{"vsId": 1}"#;
    std::fs::write(dir.path().join("b.json"), text).unwrap();
    let sha_b = hex(digest(&SHA256, text.as_bytes()).as_ref());
    std::fs::write(dir.path().join("MANIFEST.json"), json!({"sets": {"a": {"sha256": sha}, "b": {"sha256": sha_b}}}).to_string()).unwrap();
    assert!(load().unwrap_err().contains("b.json"));

    // A manifest that lists nothing vouches for nothing.
    for m in ["{}", r#"{"sets": {}}"#, r#"{"sets": []}"#, "[]"] {
        std::fs::write(dir.path().join("MANIFEST.json"), m).unwrap();
        assert!(load().unwrap_err().contains("MANIFEST.json"), "{m}");
    }
}

/// Without a manifest a file that is no vector set is still left out, but it
/// is named. An emptied set looks the same as an unrelated file.
#[test]
fn a_json_file_left_out_is_named() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.json"), SET).unwrap();
    std::fs::write(dir.path().join("b.json"), "").unwrap();
    std::fs::write(dir.path().join("notes.json"), "{}").unwrap();
    let loaded = aegisq_bench::load_dir(dir.path()).unwrap();
    assert_eq!(loaded.sets.len(), 1);
    let left_out: Vec<String> = loaded.left_out.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
    assert_eq!(left_out, ["b.json", "notes.json"]);
}

/// A set that names a file by another case, or lies one directory deeper,
/// dropped out of the run unseen (U78b-10).
#[test]
fn a_set_in_the_wrong_place_is_named_or_refused() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.json"), SET).unwrap();
    std::fs::write(dir.path().join("c.JSON"), SET).unwrap();
    std::fs::create_dir(dir.path().join("more")).unwrap();
    std::fs::write(dir.path().join("more/b.json"), SET).unwrap();
    std::fs::create_dir(dir.path().join("other")).unwrap();
    std::fs::write(dir.path().join("other/readme.txt"), "text").unwrap();
    let load = || aegisq_bench::load_dir(dir.path());
    let loaded = load().unwrap();
    assert_eq!(loaded.sets.len(), 1);
    let left_out: Vec<String> = loaded.left_out.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
    assert_eq!(left_out, ["c.JSON", "more"]);

    // With a manifest, a set it does not list is refused wherever it is.
    let sha = hex(digest(&SHA256, SET.as_bytes()).as_ref());
    std::fs::write(dir.path().join("MANIFEST.json"), json!({"sets": {"a": {"sha256": sha}}}).to_string()).unwrap();
    assert!(load().unwrap_err().contains("c.JSON"));
    std::fs::remove_file(dir.path().join("c.JSON")).unwrap();
    assert!(load().unwrap_err().contains("more"));
    std::fs::write(dir.path().join("more/b.json"), "{}").unwrap();
    assert_eq!(load().unwrap().sets.len(), 1);
}

/// A key given twice, or a list where the format has an object, reads as one
/// thing here and as another elsewhere; and no error repeats the file.
#[test]
fn a_set_has_one_reading_and_errors_do_not_quote_it() {
    let good = sig_ver(group(serde_json::from_str(EXTERNAL).unwrap(), json!([{"tcId": 1}])));
    assert!(VectorSet::from_json(&good).is_ok());
    let twice = good.replacen("\"tcId\":1", "\"tcId\":1,\"secret-a\":1,\"secret-a\":2", 1);
    assert_ne!(twice, good);
    let list = r#"["ML-KEM", "keyGen", "FIPS203", [{"tgId": 1, "testType": "AFT", "parameterSet": "ML-KEM-512", "tests": [{"tcId": 1}]}]]"#;
    let group_list = r#"{"algorithm": "ML-KEM", "mode": "keyGen", "revision": "FIPS203",
        "testGroups": [[1, "AFT", "ML-KEM-512", null, null, null, null, null, [{"tcId": 1}]]]}"#;
    let field = |k: &str| {
        let mut f: Value = serde_json::from_str(EXTERNAL).unwrap();
        f[k] = json!("secret-b");
        sig_ver(group(f, json!([{"tcId": 1}])))
    };
    let function = json!({"algorithm": "ML-KEM", "mode": "encapDecap", "revision": "FIPS203", "testGroups": [
        {"tgId": 1, "testType": "AFT", "parameterSet": "ML-KEM-512", "function": "secret-c", "tests": [{"tcId": 1}]}]});
    for text in [
        twice.clone(),
        list.into(),
        group_list.into(),
        field("signatureInterface"),
        field("preHash"),
        field("externalMu"),
        function.to_string(),
        good.replacen("\"tgId\":1", "\"tgId\":\"secret-d\"", 1),
        format!("{good} secret-e"),
    ] {
        let e = VectorSet::from_json(&text).expect_err(&text);
        assert!(!e.contains("secret"), "{e}");
    }
    refused(&twice, "repeat");
}
