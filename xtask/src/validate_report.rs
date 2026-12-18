//! `cargo xtask validate-report`: validate AegisQ native JSON against the
//! published AegisQ JSON Schemas.
//!
//!     cargo xtask validate-report REPORT.json [MORE.json ...] [--kind KIND] [--schema-dir DIR]
//!
//! Each file is one of AegisQ's native JSON formats, recognised by its
//! content (or named with --kind):
//!   report  `aegisq scan --format json`, `aegisq probe --format json`
//!           -> schemas/aegisq-report.v1.schema.json; a report with the AI
//!           fields of `aegisq scan --ai` (`ai_assets`, `ai_summary`;
//!           experimental, UNREVIEWED) is also validated against
//!           schemas/experimental/aegisq-report-ai.v1.schema.json
//!   diff    `aegisq diff --format json`  -> schemas/aegisq-diff.v1.schema.json;
//!           a diff with the `ai` field of reports with AI assets
//!           (experimental, UNREVIEWED) is also validated against
//!           schemas/experimental/aegisq-diff-ai.v1.schema.json
//!   bench   `aegisq bench kat|sizes --format json`
//!           -> schemas/aegisq-bench.v1.schema.json
//!   policy  `aegisq policy check --format json`
//!           -> schemas/aegisq-policy-check.v1.schema.json
//!   inventory
//!           `aegisq scan --inventory-feed FILE` (JSON Lines, one record per
//!           line; experimental, UNREVIEWED) -> every line against
//!           schemas/experimental/aegisq-inventory.v1.schema.json
//!
//! The schemas are generated from the Rust types (a drift test keeps them
//! current) and are read from --schema-dir, which defaults to schemas/ in
//! this repository. They are self-contained: nothing is ever downloaded, a
//! schema that refers to another document is refused, and the validator is
//! built offline. Input and schema files are read with a size cap.
//!
//! Exit status: 0 every file is valid, 1 a file is invalid or is not AegisQ
//! JSON, 2 usage or setup error (unreadable file, input that is not JSON, a
//! missing or malformed schema).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::common::{read_capped, repo, schema_errors, split_flag};

const KINDS: [(&str, &str); 5] = [
    ("bench", "aegisq-bench.v1.schema.json"),
    ("diff", "aegisq-diff.v1.schema.json"),
    ("inventory", "experimental/aegisq-inventory.v1.schema.json"),
    ("policy", "aegisq-policy-check.v1.schema.json"),
    ("report", "aegisq-report.v1.schema.json"),
];
/// The AI fields of a report (`aegisq scan --ai`), published apart from the
/// report schema, under experimental/, while AI discovery is experimental.
pub const AI_SCHEMA: &str = "experimental/aegisq-report-ai.v1.schema.json";
/// The same for the `ai` field of a diff (`aegisq diff` of `--ai` reports).
pub const DIFF_AI_SCHEMA: &str = "experimental/aegisq-diff-ai.v1.schema.json";
/// Inputs larger than this are refused rather than parsed.
const MAX_REPORT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_SCHEMA_BYTES: u64 = 8 * 1024 * 1024;

const HELP: &str = "usage: cargo xtask validate-report REPORT [REPORT ...] [--kind KIND] [--schema-dir DIR]

Validate AegisQ native JSON against the published AegisQ JSON Schemas.

options:
  --kind KIND       format of every file: bench, diff, inventory, policy or report
                    (default: recognised from the content)
  --schema-dir DIR  directory holding the aegisq-*.v1.schema.json files (default: schemas)";

fn schema_for(kind: &str) -> &'static str {
    KINDS.iter().find(|(k, _)| *k == kind).map_or("", |(_, s)| s)
}

/// Kind -> (extra schema, fields whose presence calls for it).
fn extra_schema(kind: &str) -> Option<(&'static str, &'static [&'static str])> {
    match kind {
        "report" => Some((AI_SCHEMA, &["ai_assets", "ai_summary"])),
        "diff" => Some((DIFF_AI_SCHEMA, &["ai"])),
        _ => None,
    }
}

fn is_feed_record(doc: &Value) -> bool {
    doc.as_object().is_some_and(|o| {
        matches!(o.get("record").and_then(Value::as_str), Some("crypto" | "ai"))
            && o.contains_key("fingerprint")
            && o.contains_key("schema_version")
    })
}

/// Lines as Python's `bytes.splitlines` cuts them: at \n, \r\n and \r.
fn lines(data: &[u8]) -> Vec<&[u8]> {
    let mut out = vec![];
    let mut start = 0;
    let mut i = 0;
    while i < data.len() {
        match data[i] {
            b'\n' => {
                out.push(&data[start..i]);
                start = i + 1;
            }
            b'\r' => {
                out.push(&data[start..i]);
                if data.get(i + 1) == Some(&b'\n') {
                    i += 1;
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start < data.len() {
        out.push(&data[start..]);
    }
    out
}

/// Every non-empty line of a JSON Lines file, parsed.
fn parse_json_lines(data: &[u8]) -> Result<Vec<Value>, String> {
    let mut records = vec![];
    for (n, line) in lines(data).into_iter().enumerate() {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        records.push(serde_json::from_slice(line).map_err(|e| format!("line {}: {e}", n + 1))?);
    }
    Ok(records)
}

/// The format of a parsed document, or None when it is not AegisQ JSON.
fn detect_kind(doc: &Value) -> Option<&'static str> {
    if let Some(list) = doc.as_array() {
        return (!list.is_empty() && list.iter().all(is_feed_record)).then_some("inventory");
    }
    let doc = doc.as_object()?;
    let format = doc.get("format");
    let aegisq = doc.get("tool").and_then(Value::as_str) == Some("aegisq");
    if format.and_then(Value::as_str).is_some_and(|f| f.starts_with("aegisq-bench-")) {
        return Some("bench");
    }
    if aegisq && format.and_then(Value::as_str) == Some("aegisq-policy-check") {
        return Some("policy");
    }
    if aegisq && ["before", "after", "entries"].iter().all(|k| doc.contains_key(*k)) {
        return Some("diff");
    }
    if aegisq && doc.contains_key("findings") {
        return Some("report");
    }
    None
}

/// Every $ref in a schema that does not point inside the same document.
fn external_refs(node: &Value, out: &mut BTreeSet<String>) {
    match node {
        Value::Object(o) => {
            if let Some(r) = o.get("$ref").and_then(Value::as_str).filter(|r| !r.starts_with('#')) {
                out.insert(r.to_string());
            }
            o.values().for_each(|v| external_refs(v, out));
        }
        Value::Array(a) => a.iter().for_each(|v| external_refs(v, out)),
        _ => {}
    }
}

/// A published schema, checked to be self-contained and valid, and its validator.
pub fn load_schema_file(dir: &Path, name: &str) -> Result<(Value, jsonschema::Validator), String> {
    let path = dir.join(name);
    let shown = path.display();
    let data = read_capped(&path, MAX_SCHEMA_BYTES).map_err(|e| format!("cannot read schema {shown}: {e}"))?;
    let schema: Value = serde_json::from_slice(&data).map_err(|e| format!("schema {shown} is not JSON: {e}"))?;
    let mut refs = BTreeSet::new();
    external_refs(&schema, &mut refs);
    if !refs.is_empty() {
        let refs: Vec<String> = refs.into_iter().collect();
        return Err(format!("schema {shown} refers to other documents ({}); AegisQ schemas are self-contained", refs.join(", ")));
    }
    jsonschema::draft202012::meta::validate(&schema).map_err(|e| format!("schema {shown} is not a valid JSON Schema: {e}"))?;
    let validator =
        jsonschema::draft202012::options().offline().build(&schema).map_err(|e| format!("schema {shown} cannot be used: {e}"))?;
    Ok((schema, validator))
}

fn len_of(value: Option<&Value>) -> usize {
    match value {
        Some(Value::Array(a)) => a.len(),
        Some(Value::Object(o)) => o.len(),
        Some(Value::String(s)) => s.chars().count(),
        _ => 0,
    }
}

fn describe(kind: &str, doc: &Value) -> String {
    match kind {
        "report" => {
            let extra = match doc.get("ai_assets") {
                Some(Value::Array(a)) => format!(", {} AI assets", a.len()),
                _ => String::new(),
            };
            format!("AegisQ report ({} findings{extra})", len_of(doc.get("findings")))
        }
        "diff" => format!("AegisQ diff ({} entries)", len_of(doc.get("entries"))),
        "policy" => format!("AegisQ policy check ({} entries)", len_of(doc.get("entries"))),
        "inventory" => {
            let all = doc.as_array().map_or(&[][..], Vec::as_slice);
            let ai = all.iter().filter(|r| r.get("record").and_then(Value::as_str) == Some("ai")).count();
            format!("AegisQ inventory feed ({} records, {ai} AI)", all.len())
        }
        _ => format!("AegisQ bench report ({})", crate::common::py_str(doc.get("format"))),
    }
}

/// Reads and parses one input; `Err` is a setup error (exit 2).
fn read_doc(path: &Path, kind: Option<&str>, cap: u64) -> Result<Value, String> {
    let data = read_capped(path, cap)?;
    if kind == Some("inventory") {
        return parse_json_lines(&data).map(Value::Array);
    }
    let doc = match serde_json::from_slice::<Value>(&data) {
        Ok(doc) => doc,
        Err(e) if kind.is_some() => return Err(e.to_string()),
        // Not one document: perhaps JSON Lines (an inventory feed).
        Err(e) => match parse_json_lines(&data) {
            Ok(records) if detect_kind(&Value::Array(records.clone())).is_some() => Value::Array(records),
            _ => return Err(e.to_string()),
        },
    };
    // A feed of one record.
    Ok(if kind.is_none() && is_feed_record(&doc) { Value::Array(vec![doc]) } else { doc })
}

/// Runs the command with its output streams and the input size cap.
pub fn run(args: Vec<String>, cap: u64, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let mut reports: Vec<PathBuf> = vec![];
    let mut kind: Option<&'static str> = None;
    let mut schema_dir = repo().join("schemas");
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        let (flag, inline) = split_flag(&arg);
        match flag.as_str() {
            "--kind" => match inline.or_else(|| it.next()) {
                Some(v) => match KINDS.iter().find(|(k, _)| *k == v) {
                    Some((k, _)) => kind = Some(k),
                    None => return usage(err, &format!("--kind: invalid choice: {v}")),
                },
                None => return usage(err, "--kind needs a value"),
            },
            "--schema-dir" => match inline.or_else(|| it.next()) {
                Some(v) => schema_dir = v.into(),
                None => return usage(err, "--schema-dir needs a value"),
            },
            "-h" | "--help" => {
                let _ = writeln!(out, "{HELP}");
                return 0;
            }
            f if f.starts_with('-') && f != "-" => return usage(err, &format!("unknown argument: {arg}")),
            _ => reports.push(arg.into()),
        }
    }
    if reports.is_empty() {
        return usage(err, "at least one REPORT is required");
    }
    let mut schemas: BTreeMap<&str, jsonschema::Validator> = BTreeMap::new();
    let mut invalid = 0;
    for path in &reports {
        let shown = path.display();
        let doc = match read_doc(path, kind, cap) {
            Ok(doc) => doc,
            Err(e) => {
                let _ = writeln!(err, "error: {shown}: {e}");
                return 2;
            }
        };
        let Some(this) = kind.or_else(|| detect_kind(&doc)) else {
            let hint = if doc.get("bomFormat").is_some() && doc.is_object() {
                " (it looks like a CBOM: use cargo xtask validate-cbom)"
            } else {
                ""
            };
            let _ = writeln!(out, "INVALID: {shown} is not AegisQ native JSON (report, diff, bench, policy check or inventory feed){hint}");
            invalid += 1;
            continue;
        };
        let mut checks = vec![schema_for(this)];
        if let Some((extra, fields)) = extra_schema(this) {
            if fields.iter().any(|f| doc.get(*f).is_some() && doc.is_object()) {
                checks.push(extra);
            }
        }
        for name in &checks {
            if !schemas.contains_key(name) {
                match load_schema_file(&schema_dir, name) {
                    Ok((_, v)) => {
                        schemas.insert(name, v);
                    }
                    Err(e) => {
                        let _ = writeln!(err, "error: {e}");
                        return 2;
                    }
                }
            }
        }
        let names = checks.join(" and ");
        let mut problems = vec![];
        for name in &checks {
            let validator = &schemas[name];
            if this == "inventory" {
                // Each line is validated on its own, against the record schema.
                for (n, record) in doc.as_array().into_iter().flatten().enumerate() {
                    problems.extend(schema_errors(validator, record).into_iter().map(|e| format!("record {}: {e}", n + 1)));
                }
            } else {
                problems.extend(schema_errors(validator, &doc));
            }
        }
        if problems.is_empty() {
            let _ = writeln!(out, "OK: {shown} is a valid {} against {names}", describe(this, &doc));
        } else {
            for p in &problems {
                let _ = writeln!(out, "schema: {p}");
            }
            let _ = writeln!(out, "INVALID: {} problem(s) in {shown} against {names}", problems.len());
            invalid += 1;
        }
    }
    u8::from(invalid > 0)
}

fn usage(err: &mut dyn Write, why: &str) -> u8 {
    let _ = writeln!(err, "error: {why}\n{HELP}");
    2
}

/// Runs the command; returns the exit status.
pub fn main(args: Vec<String>) -> u8 {
    run(args, MAX_REPORT_BYTES, &mut std::io::stdout(), &mut std::io::stderr())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::TempDir;
    use serde_json::json;

    fn compat_report() -> Value {
        serde_json::from_str(&std::fs::read_to_string(repo().join("tests/compat/v0.4.0/simulated-bank.json")).unwrap()).unwrap()
    }

    fn minimal_diff() -> Value {
        let side = json!({
            "subject": "bank",
            "generated": "2026-01-01T00:00:00Z",
            "summary": {"total": 0, "by_priority": {}, "by_status": {}, "by_asset": {}, "action_required": 0, "pq_safe": 0, "suppressed": 0},
        });
        json!({
            "tool": "aegisq", "schema_version": "1", "version": "0.5.0",
            "before": side, "after": side, "counts": {"new": 1},
            "entries": [{
                "change": "new", "fingerprint": "0123456789abcdef", "asset": "MD5", "location": "a.py:1",
                "status": "classically-broken", "priority_before": null, "priority_after": "high",
            }],
            "warnings": [],
        })
    }

    fn minimal_sizes() -> Value {
        json!({
            "format": "aegisq-bench-sizes/1", "schema_version": "1",
            "note": "capacity-planning data, not a security property",
            "parameter_sets": [{
                "name": "ML-KEM-768", "scheme": "ML-KEM", "standard": "FIPS 203", "public_key": 1184,
                "secret_key": 2400, "ciphertext": 1088, "shared_secret": 32, "signature": null,
            }],
            "provider_checks": [{
                "provider": "aws-lc-rs", "parameter_set": "ML-KEM-768", "quantity": "public_key",
                "published": 1184, "measured": 1184, "verdict": "pass",
            }],
            "handshake": {"setup": "in-memory", "results": [{"group": "X25519", "verdict": "skip", "detail": "why"}]},
            "totals": {"pass": 1, "fail": 0, "skip": 1},
        })
    }

    fn minimal_policy_check() -> Value {
        let finding = json!({
            "fingerprint": "0123456789abcdef", "path": "services/archive/archive.py", "line": 16, "asset": "RSA",
            "asset_type": "algorithm", "algorithm": "RSA", "family": "rsa", "usage": "key-establishment",
            "status": "quantum-vulnerable", "priority": "high", "scope": "Archive protection",
        });
        json!({
            "tool": "aegisq", "schema_version": "1", "format": "aegisq-policy-check", "version": "0.5.0",
            "policy": {
                "path": "rules.toml", "sha256": "0".repeat(64), "name": null, "description": null, "schema_version": 1,
                "rules": [{
                    "id": "archive-rsa-key-transport", "action": "deny", "severity": "high",
                    "description": "No RSA key transport in scope Archive after 2027-06-30", "scope": "Archive*",
                    "paths": [], "after": "2027-06-30", "until": null, "source": null,
                }],
            },
            "report": {"subject": "bank", "generated": "2026-01-01T00:00:00Z", "version": "0.5.0"},
            "as_of": "2027-07-01", "fail_on": null, "passed": false,
            "summary": {"violations": 1, "by_severity": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0}, "pending": 0, "waived": 0, "suppressed": 0},
            "entries": [{
                "state": "violation", "rule_id": "archive-rsa-key-transport", "severity": "high",
                "description": "No RSA key transport in scope Archive after 2027-06-30", "source": null,
                "deadline": "2027-06-30", "waived_by": null, "suppression_reason": null, "finding": finding,
            }],
        })
    }

    fn ai_asset() -> Value {
        json!({
            "kind": "ai-sdk", "provider": "openai", "name": "openai", "ecosystem": "pypi", "version": "1.40.0",
            "purl": "pkg:pypi/openai@1.40.0", "location": {"path": "requirements.txt", "line": 2},
            "detector": "ai.manifest.dependency", "confidence": "high",
            "evidence": "AI SDK package declared in a dependency manifest", "notes": [], "fingerprint": "0123456789abcdef",
        })
    }

    fn ai_summary() -> Value {
        json!({"review_status": "UNREVIEWED", "total": 1, "suppressed": 0, "by_kind": {"ai-sdk": 1}, "by_provider": {"openai": 1}, "by_confidence": {"high": 1}})
    }

    fn feed_record() -> Value {
        json!({
            "schema_version": "1", "record": "ai", "subject": "service-a", "generated": "2026-01-01T00:00:00Z",
            "fingerprint": "0123456789abcdef", "kind": "ai-sdk", "name": "openai", "provider": "openai",
            "path": "src/app.py", "line": 3, "confidence": "high", "suppressed": false,
        })
    }

    fn with(mut doc: Value, key: &str, value: Value) -> Value {
        doc[key] = value;
        doc
    }

    struct Tmp(TempDir);

    impl Tmp {
        fn new() -> Self {
            Tmp(TempDir::new("report"))
        }

        fn write(&self, doc: &Value, name: &str) -> String {
            self.raw(name, doc.to_string().as_bytes())
        }

        fn raw(&self, name: &str, data: &[u8]) -> String {
            let path = self.0 .0.join(name);
            std::fs::write(&path, data).unwrap();
            path.display().to_string()
        }

        fn lines(&self, records: &[Value], name: &str) -> String {
            let text: String = records.iter().map(|r| format!("{r}\n")).collect();
            self.raw(name, text.as_bytes())
        }

        fn copy_schemas(&self) -> String {
            let target = self.0 .0.join("schemas");
            std::fs::create_dir_all(target.join("experimental")).unwrap();
            for name in KINDS.iter().map(|(_, s)| *s).chain([AI_SCHEMA, DIFF_AI_SCHEMA]) {
                std::fs::copy(repo().join("schemas").join(name), target.join(name)).unwrap();
            }
            target.display().to_string()
        }
    }

    fn run_args(args: &[&str]) -> (u8, String) {
        run_capped(args, MAX_REPORT_BYTES)
    }

    fn run_capped(args: &[&str], cap: u64) -> (u8, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(args.iter().map(|a| a.to_string()).collect(), cap, &mut out, &mut err);
        (code, String::from_utf8(out).unwrap() + &String::from_utf8(err).unwrap())
    }

    #[test]
    fn published_schemas_are_valid_and_self_contained() {
        for name in KINDS.iter().map(|(_, s)| *s).chain([AI_SCHEMA, DIFF_AI_SCHEMA]) {
            let (schema, _) = load_schema_file(&repo().join("schemas"), name).unwrap();
            assert_eq!(schema["$schema"], "https://json-schema.org/draft/2020-12/schema", "{name}");
        }
        let (ai, _) = load_schema_file(&repo().join("schemas"), AI_SCHEMA).unwrap();
        assert!(ai["title"].as_str().unwrap().contains("UNREVIEWED"));
    }

    #[test]
    fn ai_fields_are_validated_against_the_ai_schema() {
        let t = Tmp::new();
        let mut doc = with(with(compat_report(), "ai_assets", json!([ai_asset()])), "ai_summary", ai_summary());
        let (code, output) = run_args(&[&t.write(&doc, "a.json")]);
        assert_eq!(code, 0, "{output}");
        assert!(output.contains(AI_SCHEMA) && output.contains("1 AI assets"), "{output}");
        // A malformed asset fails against the AI schema, though the report
        // schema alone would accept it as an unknown field.
        doc["ai_assets"][0]["kind"] = json!("crystal-ball");
        let (code, output) = run_args(&[&t.write(&doc, "b.json")]);
        assert_eq!(code, 1, "{output}");
        assert!(output.contains("ai_assets/0/kind"), "{output}");
        // The two fields come together.
        doc.as_object_mut().unwrap().remove("ai_summary");
        doc["ai_assets"][0]["kind"] = json!("ai-sdk");
        let (code, output) = run_args(&[&t.write(&doc, "c.json")]);
        assert_eq!(code, 1, "{output}");
        assert!(output.contains("ai_summary"), "{output}");
    }

    #[test]
    fn every_route_validates_and_the_provider_route_is_additive() {
        let t = Tmp::new();
        for route in ["default-provider", "gateway", "other-host", "unresolved", "provider", "provider-direct"] {
            let mut asset = ai_asset();
            asset["detector"] = json!("ai.callsite");
            asset["route"] = json!(route);
            let doc = with(with(compat_report(), "ai_assets", json!([asset])), "ai_summary", ai_summary());
            let (code, output) = run_args(&[&t.write(&doc, "r.json")]);
            if route == "provider-direct" {
                assert_eq!(code, 1, "{output}");
                assert!(output.contains("ai_assets/0/route"), "{output}");
            } else {
                assert_eq!(code, 0, "{route}: {output}");
            }
        }
    }

    #[test]
    fn report_without_ai_fields_does_not_need_the_ai_schema() {
        let t = Tmp::new();
        let schemas = t.copy_schemas();
        std::fs::remove_file(Path::new(&schemas).join(AI_SCHEMA)).unwrap();
        let compat = repo().join("tests/compat/v0.4.0/simulated-bank.json").display().to_string();
        assert_eq!(run_args(&[&compat, "--schema-dir", &schemas]).0, 0);
        let doc = with(with(compat_report(), "ai_assets", json!([])), "ai_summary", ai_summary());
        assert_eq!(run_args(&[&t.write(&doc, "a.json"), "--schema-dir", &schemas]).0, 2);
    }

    #[test]
    fn report_changes() {
        let t = Tmp::new();
        let compat = repo().join("tests/compat/v0.4.0/simulated-bank.json").display().to_string();
        let (code, output) = run_args(&[&compat]);
        assert_eq!(code, 0, "{output}");
        assert!(output.contains("valid AegisQ report"), "{output}");

        let mut doc = compat_report();
        let findings = doc.as_object_mut().unwrap().remove("findings").unwrap();
        doc["finding"] = findings;
        let (code, output) = run_args(&[&t.write(&doc, "a.json"), "--kind", "report"]);
        assert_eq!(code, 1, "{output}");
        assert!(output.contains("findings"), "{output}");

        let mut doc = compat_report();
        let assessment = doc["findings"][0]["assessment"].as_object_mut().unwrap();
        let priority = assessment.remove("priority").unwrap();
        assessment.insert("prio".into(), priority);
        let (code, output) = run_args(&[&t.write(&doc, "b.json")]);
        assert_eq!(code, 1, "{output}");
        assert!(output.contains("priority"), "{output}");

        let mut doc = compat_report();
        doc["findings"][0]["usage"] = json!("telepathy");
        assert_eq!(run_args(&[&t.write(&doc, "c.json")]).0, 1);

        let (code, output) = run_args(&[&t.write(&with(compat_report(), "schema_version", json!("2")), "d.json")]);
        assert_eq!(code, 1, "{output}");
        assert!(output.contains("schema_version"), "{output}");

        // Adding a field is a minor change: a 1.x consumer keeps validating.
        let doc = with(compat_report(), "a_future_field", json!({"anything": true}));
        assert_eq!(run_args(&[&t.write(&doc, "e.json")]).0, 0);
    }

    #[test]
    fn diff_is_recognised_and_validated() {
        let t = Tmp::new();
        let (code, output) = run_args(&[&t.write(&minimal_diff(), "a.json")]);
        assert_eq!(code, 0, "{output}");
        assert!(output.contains("valid AegisQ diff"), "{output}");
        let mut bad = minimal_diff();
        bad["entries"][0]["change"] = json!("teleported");
        assert_eq!(run_args(&[&t.write(&bad, "b.json")]).0, 1);
    }

    #[test]
    fn diff_ai_field_is_validated_against_the_diff_ai_schema() {
        let t = Tmp::new();
        let mut doc = with(
            minimal_diff(),
            "ai",
            json!({
                "counts": {"new": 0, "changed": 1, "unsuppressed": 0, "suppressed": 0, "resolved": 0, "unchanged": 0},
                "entries": [{
                    "change": "changed", "fingerprint": "0123456789abcdef", "kind": "ai-sdk", "asset": "AI SDK OpenAI",
                    "location": "app/client.py:12", "changed": ["route"], "route_before": "gateway", "route_after": "default-provider",
                }],
            }),
        );
        let (code, output) = run_args(&[&t.write(&doc, "a.json")]);
        assert_eq!(code, 0, "{output}");
        assert!(output.contains(DIFF_AI_SCHEMA), "{output}");
        doc["ai"]["entries"][0]["route_after"] = json!("somewhere");
        let (code, output) = run_args(&[&t.write(&doc, "b.json")]);
        assert_eq!(code, 1, "{output}");
        assert!(output.contains("ai/entries/0/route_after"), "{output}");
        let schemas = t.copy_schemas();
        std::fs::remove_file(Path::new(&schemas).join(DIFF_AI_SCHEMA)).unwrap();
        assert_eq!(run_args(&[&t.write(&minimal_diff(), "c.json"), "--schema-dir", &schemas]).0, 0);
    }

    #[test]
    fn bench_and_policy_checks_are_recognised_and_validated() {
        let t = Tmp::new();
        let (code, output) = run_args(&[&t.write(&minimal_sizes(), "a.json")]);
        assert_eq!(code, 0, "{output}");
        assert!(output.contains("aegisq-bench-sizes/1"), "{output}");
        let mut bad = minimal_sizes();
        bad["provider_checks"][0]["verdict"] = json!("maybe");
        assert_eq!(run_args(&[&t.write(&bad, "b.json")]).0, 1);

        let (code, output) = run_args(&[&t.write(&minimal_policy_check(), "c.json")]);
        assert_eq!(code, 0, "{output}");
        assert!(output.contains("valid AegisQ policy check"), "{output}");
        let mut bad = minimal_policy_check();
        bad["entries"][0]["state"] = json!("forgiven");
        assert_eq!(run_args(&[&t.write(&bad, "d.json")]).0, 1);
        assert_eq!(run_args(&[&t.write(&with(minimal_policy_check(), "schema_version", json!("2")), "e.json")]).0, 1);
    }

    #[test]
    fn inventory_feed_is_recognised_and_every_line_validated() {
        let t = Tmp::new();
        let mut crypto = feed_record();
        for (k, v) in [
            ("record", "crypto"),
            ("kind", "algorithm"),
            ("name", "RSA-2048"),
            ("algorithm", "RSA-2048"),
            ("status", "quantum-vulnerable"),
            ("usage", "authentication"),
            ("fingerprint", "fedcba9876543210"),
        ] {
            crypto[k] = json!(v);
        }
        crypto.as_object_mut().unwrap().remove("provider");
        let (code, output) = run_args(&[&t.lines(&[crypto, feed_record()], "a.jsonl")]);
        assert_eq!(code, 0, "{output}");
        assert!(output.contains("valid AegisQ inventory feed (2 records, 1 AI)"), "{output}");
        assert_eq!(run_args(&[&t.lines(&[feed_record()], "b.jsonl")]).0, 0);
        let (code, output) = run_args(&[&t.lines(&[feed_record(), with(feed_record(), "fingerprint", json!("not-hex"))], "c.jsonl")]);
        assert_eq!(code, 1, "{output}");
        assert!(output.contains("record 2: fingerprint"), "{output}");
        let (code, output) = run_args(&[&t.lines(&[with(feed_record(), "suppressed", json!("yes"))], "d.jsonl")]);
        assert_eq!(code, 1, "{output}");
        assert!(output.contains("record 1:"), "{output}");
        assert_eq!(run_args(&[&t.lines(&[with(feed_record(), "schema_version", json!("2"))], "e.jsonl")]).0, 1);
    }

    #[test]
    fn inventory_kind_needs_json_lines() {
        let t = Tmp::new();
        let broken = t.raw("broken.jsonl", format!("{}\n{{not json\n", feed_record()).as_bytes());
        assert_eq!(run_args(&[&broken]).0, 2);
        let (code, output) = run_args(&[&broken, "--kind", "inventory"]);
        assert_eq!(code, 2, "{output}");
        assert!(output.contains("line 2"), "{output}");
        // An empty feed (a scan with nothing found) is valid when named.
        let empty = t.raw("empty.jsonl", b"");
        let (code, output) = run_args(&[&empty, "--kind", "inventory"]);
        assert_eq!(code, 0, "{output}");
    }

    #[test]
    fn json_lines_split_like_python() {
        assert_eq!(lines(b"a\nb\r\nc\rd"), vec![&b"a"[..], b"b", b"c", b"d"]);
        assert_eq!(lines(b"a\n"), vec![&b"a"[..]]);
        assert!(lines(b"").is_empty());
    }

    #[test]
    fn several_files_fail_if_any_fails() {
        let t = Tmp::new();
        let good = t.write(&minimal_diff(), "good.json");
        let bad = t.write(&with(minimal_diff(), "schema_version", json!("9")), "bad.json");
        let (code, output) = run_args(&[&good, &bad]);
        assert_eq!(code, 1, "{output}");
        assert!(output.contains("OK:") && output.contains("INVALID"), "{output}");
    }

    #[test]
    fn inputs_that_are_not_aegisq_json_fail_cleanly() {
        let t = Tmp::new();
        let cbom = repo().join("tests/compat/v0.4.0/simulated-bank.cdx.json").display().to_string();
        let (code, output) = run_args(&[&cbom]);
        assert_eq!(code, 1, "{output}");
        assert!(output.contains("validate-cbom"), "{output}");
        let (code, output) = run_args(&[&t.write(&json!([1, 2, 3]), "list.json")]);
        assert_eq!(code, 1, "{output}");
        assert!(output.contains("INVALID"), "{output}");
        let (code, output) = run_args(&[&t.raw("broken.json", br#"{"tool": "aegisq", "#)]);
        assert_eq!(code, 2, "{output}");
        assert!(output.contains("error:"), "{output}");
        let absent = t.0 .0.join("absent.json").display().to_string();
        assert_eq!(run_args(&[&absent]).0, 2);
        let (code, output) = run_capped(&[&t.write(&minimal_diff(), "d.json")], 16);
        assert_eq!(code, 2, "{output}");
        assert!(output.contains("larger than"), "{output}");
    }

    #[test]
    fn bad_schemas_are_refused() {
        let t = Tmp::new();
        let diff = t.write(&minimal_diff(), "d.json");
        let schemas = t.copy_schemas();
        let path = Path::new(&schemas).join("aegisq-diff.v1.schema.json");
        let original = std::fs::read_to_string(&path).unwrap();

        std::fs::remove_file(&path).unwrap();
        let (code, output) = run_args(&[&diff, "--schema-dir", &schemas]);
        assert_eq!(code, 2, "{output}");
        assert!(output.contains("aegisq-diff.v1.schema.json"), "{output}");

        let mut schema: Value = serde_json::from_str(&original).unwrap();
        schema["properties"]["tool"] = json!({"$ref": "https://example.invalid/tool.json"});
        std::fs::write(&path, schema.to_string()).unwrap();
        let (code, output) = run_args(&[&diff, "--schema-dir", &schemas]);
        assert_eq!(code, 2, "{output}");
        assert!(output.contains("self-contained"), "{output}");

        std::fs::write(&path, r#"{"type": 12}"#).unwrap();
        let (code, output) = run_args(&[&diff, "--schema-dir", &schemas]);
        assert_eq!(code, 2, "{output}");
        assert!(output.contains("not a valid JSON Schema"), "{output}");
    }

    #[test]
    fn usage_errors() {
        assert_eq!(run_args(&[]).0, 2);
        assert_eq!(run_args(&["--kind", "cbom", "a.json"]).0, 2);
        assert_eq!(run_args(&["--bogus", "a.json"]).0, 2);
    }

    #[test]
    fn nothing_here_uses_the_network_or_starts_a_process() {
        let src = include_str!("validate_report.rs");
        let body = &src[..src.find("#[cfg(test)]").unwrap()];
        assert!(body.contains(".offline()"));
        for banned in ["std::net", "TcpStream", "std::process", "Command::new"] {
            assert!(!body.contains(banned), "{banned}");
        }
    }
}
