//! JSON Schema of the bench formats, generated from the types that write
//! them: [`crate::kat::KatDocument`] (`aegisq bench kat --format json`) and
//! [`crate::measure::SizesDocument`] (`aegisq bench sizes --format json`).
//!
//! The generated schema is committed as `schemas/aegisq-bench.v1.schema.json`
//! and checked by `tests/schema_drift.rs`. Like the report and diff schemas
//! (`aegisq_report::schema`), it does not forbid unknown properties: adding a
//! field is a minor, compatible change.

use crate::kat::KatDocument;
use crate::measure::SizesDocument;
use schemars::generate::SchemaSettings;
use schemars::JsonSchema;
use serde::Serialize;

/// Either bench document, told apart by `format`. Only used to describe them.
#[derive(JsonSchema)]
#[schemars(untagged)]
#[allow(dead_code)]
enum BenchDocument<'a> {
    Kat(KatDocument<'a>),
    Sizes(SizesDocument<'a>),
}

/// The schema of both bench formats, as pretty JSON ending in a newline.
pub fn bench() -> String {
    let mut schema = SchemaSettings::draft2020_12().for_serialize().into_generator().into_root_schema_for::<BenchDocument>();
    schema.insert("title".into(), "AegisQ bench reports, schema_version 1".into());
    schema.insert(
        "description".into(),
        "The JSON written by `aegisq bench kat --format json` (format aegisq-bench-kat/1) and `aegisq bench sizes --format json` \
         (format aegisq-bench-sizes/1). Generated from the Rust types; adding a field keeps schema_version 1, renaming or \
         removing one raises it."
            .into(),
    );
    to_pretty_json(&schema)
}

/// Pretty JSON ending in a newline, with object keys in name order: the
/// document goes through `serde_json::Value`, whose maps are sorted. The
/// bench reports were built that way before they had types, so their bytes
/// did not change when the types were introduced.
pub(crate) fn to_pretty_json<T: Serialize>(doc: &T) -> String {
    let value = serde_json::to_value(doc).expect("a bench document serialises");
    aegisq_core::untrusted::json_document(serde_json::to_string_pretty(&value).expect("a JSON value serialises") + "\n")
}
