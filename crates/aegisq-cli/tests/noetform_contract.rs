//! AegisQ's side of the Noetform authority-composition contract
//! (IntelligenceOS `contracts/authority-composition`, proposed, unreviewed,
//! synthetic only; docs/NOETFORM_INTEGRATION_SPEC.md section 4, I-9).
//!
//! The contract's fixtures embed AegisQ decisions as AegisQ's answer. Those
//! decisions are `examples/noetform/aegisq-answers.json`, the output of
//! `aegisq policy test` over `examples/noetform/aegisq-answers.fixtures.toml`.
//! This test keeps that file equal to the engine's output byte for byte, so a
//! change to the engine that changes an answer fails here until the file, and
//! the contract fixtures that embed it, are regenerated and reviewed.
//!
//! It also checks the contract's mapping of an AegisQ decision into the
//! common lattice (NOETFORM_INTEGRATION_SPEC section 3), written here apart
//! from the engine: only an enforced `allow` with no obligation maps to
//! `allow`; `allow-with-transform` and `reroute` carry obligations and are
//! not executable until they are verified (N-3, N-4); a decision made in a
//! relaxed mode (`observe`, `warn`) is not an authorization (N-6) and maps
//! to `deny`. Behind the non-default `experimental-data-policy` feature.

#![cfg(feature = "experimental-data-policy")]

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const POLICY: &str = "examples/data-policy/org.policy.toml";
const FIXTURES: &str = "examples/noetform/aegisq-answers.fixtures.toml";
const ANSWERS: &str = "examples/noetform/aegisq-answers.json";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

/// The lattice point of one AegisQ decision, as the contract maps it.
fn lattice(d: &Value) -> &'static str {
    let enforced = matches!(d["mode"].as_str(), Some("fail-closed" | "transform"));
    match (enforced, d["outcome"].as_str()) {
        (false, _) => "deny",
        (true, Some("allow")) if d["obligations"].as_array().is_some_and(Vec::is_empty) => "allow",
        (true, Some("allow-with-transform" | "reroute")) => "allow-with-obligations",
        // `deny`, an `allow` that somehow carries obligations, or anything
        // unknown: an outcome that cannot be mapped is a deny.
        _ => "deny",
    }
}

#[test]
fn the_answers_are_the_engines_output_byte_for_byte() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("answers.json");
    let run = Command::new(env!("CARGO_BIN_EXE_aegisq"))
        .args(["policy", "test", "--policy", POLICY, FIXTURES, "--as-of", "2027-02-01", "-f", "json", "-o"])
        .arg(&out)
        .current_dir(repo())
        .output()
        .expect("run aegisq");
    assert_eq!(run.status.code(), Some(0), "{}", String::from_utf8_lossy(&run.stderr));
    let fresh = std::fs::read(&out).unwrap();
    let pinned = std::fs::read(repo().join(ANSWERS)).unwrap();
    assert!(
        fresh == pinned,
        "{ANSWERS} differs from the engine's output: regenerate it (see {FIXTURES}), then update the contract fixtures that embed it"
    );
}

#[test]
fn every_answer_maps_into_the_lattice_as_the_contract_says() {
    let v: Value = serde_json::from_slice(&std::fs::read(repo().join(ANSWERS)).unwrap()).unwrap();
    assert_eq!(v["status"], "experimental, UNREVIEWED");
    let want = [
        ("aegisq-allow", "allow"),
        ("aegisq-allow-with-transform", "allow-with-obligations"),
        ("aegisq-allow-with-transform-at-internal-llm", "allow"),
        ("aegisq-two-parts-redacted", "allow-with-obligations"),
        ("aegisq-reroute", "allow-with-obligations"),
        ("aegisq-deny", "deny"),
        ("aegisq-observe", "deny"),
    ];
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), want.len(), "every answer is mapped here");
    for (case, (id, point)) in cases.iter().zip(want) {
        assert_eq!(case["id"], id);
        assert_eq!(case["passed"], true, "{id}");
        let d = &case["decision"];
        assert_eq!(lattice(d), point, "{id}: {d}");
        // An obligated answer names what it obliges: per-part transforms, or
        // the target the request must be decided afresh for.
        if point == "allow-with-obligations" {
            let parts = d["obligations"].as_array().is_some_and(|a| !a.is_empty());
            assert!(parts || d["reroute_to"].is_string(), "{id}: {d}");
        }
    }
    // The observe-mode answer forwards in AegisQ's own terms; the contract
    // must still read it as a deny, since it is a would-be deny recorded in
    // a relaxed mode.
    let observe = &cases[6]["decision"];
    assert_eq!((observe["outcome"].as_str(), observe["would_be"].as_str()), (Some("allow"), Some("deny")));
}

#[test]
fn the_mapping_has_no_way_to_allow_a_relaxed_or_obligated_decision() {
    // Negative controls for `lattice`: each of these must not map to allow.
    let base = serde_json::json!({ "outcome": "allow", "mode": "fail-closed", "obligations": [] });
    assert_eq!(lattice(&base), "allow");
    for (key, value) in [
        ("mode", Value::from("observe")),
        ("mode", Value::from("warn")),
        ("mode", Value::Null),
        ("outcome", Value::from("allow-with-transform")),
        ("outcome", Value::from("reroute")),
        ("outcome", Value::from("deny")),
        ("outcome", Value::from("something-new")),
        ("obligations", serde_json::json!([{ "part": 0, "kind": "redact" }])),
        ("obligations", Value::Null),
    ] {
        let mut d = base.clone();
        d[key] = value.clone();
        assert_ne!(lattice(&d), "allow", "{key} = {value}");
    }
}
