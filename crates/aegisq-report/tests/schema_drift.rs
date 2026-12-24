//! The published JSON Schemas of the native report and diff formats must
//! match the Rust types that write them.
//!
//! `schemas/aegisq-report.v1.schema.json` and
//! `schemas/aegisq-diff.v1.schema.json` are generated from the types with
//! schemars. This test regenerates them and fails if the committed files
//! differ, so a renamed, removed or retyped field cannot ship without the
//! schema (and a reviewer) noticing. After an intended change, regenerate
//! with
//!
//!   `AEGISQ_UPDATE_SCHEMAS=1 cargo test -p aegisq-report --test schema_drift`
//!
//! and review the diff: adding a field is a minor change; renaming or
//! removing one needs a new `schema_version` (docs/PLAN_1.0.md, "Stability
//! contract").

use serde_json::Value;
use std::path::{Path, PathBuf};

const UPDATE_VAR: &str = "AEGISQ_UPDATE_SCHEMAS";

fn schemas_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas")
}

/// Compare `generated` with the committed schema `name`, or rewrite it when
/// AEGISQ_UPDATE_SCHEMAS=1.
fn check(name: &str, generated: &str) {
    let path = schemas_dir().join(name);
    if std::env::var_os(UPDATE_VAR).is_some_and(|v| v == "1") {
        std::fs::write(&path, generated).unwrap_or_else(|e| panic!("writing {}: {e}", path.display()));
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!("{}: {e} (generate it with {UPDATE_VAR}=1 cargo test -p aegisq-report --test schema_drift)", path.display())
    });
    assert!(
        committed == generated,
        "{} is out of date with the Rust types that write the format. If the change is intended, regenerate it with \
         {UPDATE_VAR}=1 cargo test -p aegisq-report --test schema_drift and review the diff; renaming or removing a field \
         needs a new schema_version.",
        path.display()
    );
}

#[test]
fn report_schema_is_current() {
    check("aegisq-report.v1.schema.json", &aegisq_report::schema::report());
}

#[test]
fn report_ai_schema_is_current() {
    check("experimental/aegisq-report-ai.v1.schema.json", &aegisq_report::schema::report_ai());
}

#[test]
fn inventory_feed_schema_is_current() {
    check("experimental/aegisq-inventory.v1.schema.json", &aegisq_report::schema::inventory());
}

#[test]
fn diff_ai_schema_is_current() {
    check("experimental/aegisq-diff-ai.v1.schema.json", &aegisq_report::schema::diff_ai());
}

#[test]
fn diff_signed_schema_is_current() {
    check("experimental/aegisq-diff-signed.v1.schema.json", &aegisq_report::schema::diff_signed());
}

#[test]
fn diff_schema_is_current() {
    check("aegisq-diff.v1.schema.json", &aegisq_report::schema::diff());
}

fn parse(s: &str) -> Value {
    serde_json::from_str(s).expect("schema is JSON")
}

#[test]
fn schemas_pin_the_tool_and_schema_version() {
    for s in [aegisq_report::schema::report(), aegisq_report::schema::diff()] {
        let v = parse(&s);
        assert_eq!(v["$schema"], "https://json-schema.org/draft/2020-12/schema");
        assert_eq!(v["properties"]["tool"]["const"], "aegisq");
        assert_eq!(v["properties"]["schema_version"]["const"], aegisq_report::SCHEMA_VERSION);
        let required: Vec<&str> = v["required"].as_array().unwrap().iter().map(|r| r.as_str().unwrap()).collect();
        assert!(required.contains(&"schema_version") && required.contains(&"tool"), "{required:?}");
    }
}

#[test]
fn report_schema_describes_findings_and_their_fingerprints() {
    let v = parse(&aegisq_report::schema::report());
    let finding = &v["$defs"]["AssessedFinding"];
    let props = finding["properties"].as_object().expect("AssessedFinding has properties");
    // The flattened discovery finding and the assessment sit side by side,
    // as they do in the JSON.
    for key in ["asset", "algorithm", "usage", "location", "detector", "assessment", "fingerprint"] {
        assert!(props.contains_key(key), "AssessedFinding lacks {key}: {:?}", props.keys().collect::<Vec<_>>());
    }
    // Generation is deterministic: two runs give the same bytes.
    assert_eq!(aegisq_report::schema::report(), aegisq_report::schema::report());
}
