//! The published JSON Schema of the bench formats must match the Rust types
//! that write them.
//!
//! `schemas/aegisq-bench.v1.schema.json` covers both `aegisq bench kat
//! --format json` (`"format": "aegisq-bench-kat/1"`) and `aegisq bench sizes
//! --format json` (`"format": "aegisq-bench-sizes/1"`). It is generated with
//! schemars; this test regenerates it and fails if the committed file differs.
//! The report and diff schemas have the same test in
//! `crates/aegisq-report/tests/schema_drift.rs`; this one lives here because
//! aegisq-report must build without the bench crate's C dependencies. After
//! an intended change, regenerate with
//!
//!   `AEGISQ_UPDATE_SCHEMAS=1 cargo test -p aegisq-bench --test schema_drift`
//!
//! and review the diff.

use aegisq_bench::kat::KatReport;
use aegisq_bench::measure::SizesReport;
use serde_json::Value;
use std::path::Path;

const UPDATE_VAR: &str = "AEGISQ_UPDATE_SCHEMAS";
const NAME: &str = "aegisq-bench.v1.schema.json";

#[test]
fn bench_schema_is_current() {
    let generated = aegisq_bench::schema::bench();
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas").join(NAME);
    if std::env::var_os(UPDATE_VAR).is_some_and(|v| v == "1") {
        std::fs::write(&path, &generated).unwrap_or_else(|e| panic!("writing {}: {e}", path.display()));
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!("{}: {e} (generate it with {UPDATE_VAR}=1 cargo test -p aegisq-bench --test schema_drift)", path.display())
    });
    assert!(
        committed == generated,
        "{} is out of date with the Rust types that write the bench formats. If the change is intended, regenerate it with \
         {UPDATE_VAR}=1 cargo test -p aegisq-bench --test schema_drift and review the diff; renaming or removing a field \
         needs a new schema_version.",
        path.display()
    );
}

fn schema() -> Value {
    serde_json::from_str(&aegisq_bench::schema::bench()).unwrap()
}

/// The variant of the root `anyOf` whose `format` is `format`, with `$ref`
/// resolved.
fn variant(schema: &Value, format: &str) -> Value {
    for v in schema["anyOf"].as_array().expect("the bench schema is an anyOf over the two formats") {
        let resolved = match v["$ref"].as_str() {
            Some(r) => schema["$defs"][r.trim_start_matches("#/$defs/")].clone(),
            None => v.clone(),
        };
        if resolved["properties"]["format"]["const"] == format {
            return resolved;
        }
    }
    panic!("no variant with format {format}");
}

/// Top-level keys of a JSON document, sorted.
fn keys(doc: &Value) -> Vec<String> {
    let mut k: Vec<String> = doc.as_object().unwrap().keys().cloned().collect();
    k.sort();
    k
}

#[test]
fn kat_json_has_exactly_the_keys_the_schema_declares() {
    let schema = schema();
    let kat = variant(&schema, "aegisq-bench-kat/1");
    assert_eq!(kat["properties"]["schema_version"]["const"], "1");
    let empty = KatReport { providers: vec![], vector_sets: vec![], results: vec![] };
    let doc: Value = serde_json::from_str(&empty.to_json()).unwrap();
    assert_eq!(keys(&doc), keys(&kat["properties"]));
    let mut required: Vec<String> = kat["required"].as_array().unwrap().iter().map(|r| r.as_str().unwrap().to_string()).collect();
    required.sort();
    assert_eq!(required, keys(&doc), "every top-level key of the kat report is always present");
}

#[test]
fn sizes_json_has_exactly_the_keys_the_schema_declares() {
    let schema = schema();
    let sizes = variant(&schema, "aegisq-bench-sizes/1");
    assert_eq!(sizes["properties"]["schema_version"]["const"], "1");
    let empty = SizesReport { provider_checks: vec![], handshakes: vec![] };
    let doc: Value = serde_json::from_str(&empty.to_json()).unwrap();
    assert_eq!(keys(&doc), keys(&sizes["properties"]));
}
