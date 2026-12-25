//! JSON Schemas of the native JSON formats, generated from the types that
//! write them.
//!
//! The generated schemas are committed as `schemas/aegisq-report.v1.schema.json`
//! and `schemas/aegisq-diff.v1.schema.json`; a drift test
//! (`tests/schema_drift.rs`) fails when they no longer match the types. The
//! bench formats have theirs in `aegisq_bench::schema`.
//!
//! The schemas describe version 1 of each format (`"schema_version": "1"`).
//! They do not forbid unknown properties, because adding a field is a minor,
//! compatible change: a consumer that validates a newer 1.x report against an
//! older 1.x schema keeps working.

use crate::diff::Diff;
use crate::{AiFields, Report};
use schemars::generate::SchemaSettings;
use schemars::JsonSchema;
#[cfg(feature = "signing")]
use std::collections::BTreeSet;

/// Draft 2020-12 schema for `T`, with a fixed title and description, as
/// pretty JSON ending in a newline. The output is deterministic (properties
/// in name order).
fn render<T: JsonSchema>(title: &str, description: &str) -> String {
    let mut schema = SchemaSettings::draft2020_12().for_serialize().into_generator().into_root_schema_for::<T>();
    schema.insert("title".into(), title.into());
    schema.insert("description".into(), description.into());
    serde_json::to_string_pretty(&schema).expect("a schema serialises") + "\n"
}

/// The names of every field of the native report, with those of the AI
/// assets, as their schemas give them.
#[cfg(feature = "signing")]
pub(crate) fn report_fields() -> BTreeSet<String> {
    fn collect(v: &serde_json::Value, out: &mut BTreeSet<String>) {
        match v {
            serde_json::Value::Object(o) => {
                if let Some(serde_json::Value::Object(p)) = o.get("properties") {
                    out.extend(p.keys().cloned());
                }
                o.values().for_each(|v| collect(v, out));
            }
            serde_json::Value::Array(a) => a.iter().for_each(|v| collect(v, out)),
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    for schema in [report(), report_ai()] {
        collect(&serde_json::from_str(&schema).expect("a schema is JSON"), &mut out);
    }
    out
}

/// The schema of the native JSON report (`aegisq scan --format json`,
/// `aegisq probe --format json`).
pub fn report() -> String {
    render::<Report>(
        "AegisQ scan report, schema_version 1",
        "The native JSON report written by `aegisq scan --format json` and `aegisq probe --format json`. Generated from the \
         Rust types; adding a field keeps schema_version 1, renaming or removing one raises it.",
    )
}

/// The schema of the AI fields a native report carries with
/// `aegisq scan --ai` (`ai_assets`, `ai_summary`). Experimental and
/// UNREVIEWED: it is published apart from the report schema, which keeps
/// describing every 1.x report; a report with AI fields is valid against
/// both.
pub fn report_ai() -> String {
    render::<AiFields>(
        "AegisQ scan report AI fields, schema_version 1 (experimental, UNREVIEWED)",
        "The `ai_assets` and `ai_summary` fields that `aegisq scan --ai --format json` adds to the native report. \
         Experimental and outside the stability contract until reviewed. Generated from the Rust types; a report with \
         these fields is also valid against aegisq-report.v1.schema.json, which does not forbid unknown properties. \
         New asset kinds may be added; a consumer must treat an unknown kind as opaque.",
    )
}

/// The schema of one line of the inventory feed
/// (`aegisq scan --inventory-feed`; experimental, UNREVIEWED), published as
/// `schemas/experimental/aegisq-inventory.v1.schema.json`.
pub fn inventory() -> String {
    render::<crate::feed::Record>(
        "AegisQ inventory feed record, schema_version 1 (experimental, UNREVIEWED)",
        "One line of the JSON Lines file written by `aegisq scan --inventory-feed`: one record per cryptographic finding \
         and per AI asset. Experimental and outside the stability contract until reviewed. `subject` and `fingerprint` \
         together identify a record across scans. No evidence, notes or suppression reason is ever written. Generated \
         from the Rust types; adding a field keeps schema_version 1, renaming or removing one raises it.",
    )
}

/// The schema of the `ai` field a diff carries when its reports have
/// `ai_assets` (experimental, UNREVIEWED), published apart from the diff
/// schema as [`report_ai`] is from the report schema.
pub fn diff_ai() -> String {
    render::<crate::diff::DiffAiFields>(
        "AegisQ diff report AI field, schema_version 1 (experimental, UNREVIEWED)",
        "The `ai` object that `aegisq diff --format json` adds when at least one of its reports carries `ai_assets` \
         (`aegisq scan --ai`). Experimental and outside the stability contract until reviewed. Generated from the Rust \
         types; a diff with this field is also valid against aegisq-diff.v1.schema.json, which does not forbid unknown \
         properties. New asset kinds and changes may be added; a consumer must treat an unknown value as opaque.",
    )
}

/// The schema of the `signed` field that `aegisq diff --require-signed`
/// adds (experimental, UNREVIEWED), published apart as [`diff_ai`] is.
pub fn diff_signed() -> String {
    render::<crate::diff::DiffSignedFields>(
        "AegisQ diff report signed field, schema_version 1 (experimental, UNREVIEWED)",
        "The `signed` object that `aegisq diff --require-signed --format json` adds: who signed each input, what was accepted \
         by an exception and what the signatures do not show. Experimental and outside the stability contract until reviewed. \
         Generated from the Rust types; a diff with this field is also valid against aegisq-diff.v1.schema.json, which does \
         not forbid unknown properties.",
    )
}

/// The schema of the diff report (`aegisq diff --format json`).
pub fn diff() -> String {
    render::<Diff>(
        "AegisQ diff report, schema_version 1",
        "The JSON written by `aegisq diff --format json`. Generated from the Rust types; adding a field keeps \
         schema_version 1, renaming or removing one raises it.",
    )
}
