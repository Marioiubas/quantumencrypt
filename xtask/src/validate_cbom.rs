//! `cargo xtask validate-cbom`: validate an AegisQ CBOM against the vendored
//! CycloneDX 1.6 JSON schema.
//!
//!     cargo xtask validate-cbom bank.cbom.json [--schema-dir DIR]
//!     cargo xtask validate-cbom --aibom bank.aibom.json [--schema-dir DIR]
//!
//! The release SBOM is checked with the same code. The CycloneDX schemas
//! (bom-1.6, spdx, jsf-0.82) are read from --schema-dir, which defaults to
//! the copies vendored in schemas/cyclonedx/. Nothing is ever downloaded:
//! the validator is built offline, from those three documents only. Every
//! schema must match its SHA-256 in the directory's SHA256SUMS file, or the
//! validator refuses to run.
//!
//! Beyond schema validity it checks AegisQ's own invariants:
//!   * bom-refs are unique,
//!   * every dependency ref points at an existing component (or at the
//!     component the document describes, metadata.component),
//!   * no related-crypto-material component carries a `value` (no key material).
//!
//! Services (`services[]`) define bom-refs too. With --aibom, for the AIBOM
//! of `aegisq scan --ai --aibom` (experimental, UNREVIEWED), also:
//!   * no `cryptoProperties`, `modelCard` or service `data` anywhere,
//!   * every `aegisq:ai.credential` property is `provider:rule@location`
//!     (never a value).
//!
//! Exit status: 0 valid, 1 invalid, 2 usage or setup error (including a
//! schema whose hash does not match).

use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::common::{hex, py_str, read_capped, repo, schema_errors, split_flag, truthy};

const FILES: [&str; 3] = ["bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"];
const SUMS: &str = "SHA256SUMS";
/// A CBOM larger than this is refused rather than parsed.
const MAX_CBOM_BYTES: u64 = 256 * 1024 * 1024;
const MAX_SCHEMA_BYTES: u64 = 8 * 1024 * 1024;
const CREDENTIAL_PROPERTY: &str = "aegisq:ai.credential";

const HELP: &str = "usage: cargo xtask validate-cbom CBOM [--aibom] [--schema-dir DIR]

Validate an AegisQ CBOM against the vendored CycloneDX 1.6 JSON schema.

options:
  --aibom           the document is an AegisQ AIBOM: check its invariants too
  --schema-dir DIR  directory with the schemas and SHA256SUMS (default: schemas/cyclonedx)";

fn read_sums(dir: &Path) -> Result<BTreeMap<String, String>, String> {
    let text = read_capped(&dir.join(SUMS), 64 * 1024)
        .and_then(|d| String::from_utf8(d).map_err(|e| e.to_string()))
        .map_err(|e| format!("cannot read {SUMS} in {}: {e}", dir.display()))?;
    let mut sums = BTreeMap::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let parsed = line.split_once("  ").filter(|(digest, name)| {
            digest.len() == 64
                && digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && !name.is_empty()
                && !name.contains('/')
                && *name != "."
                && *name != ".."
        });
        let Some((digest, name)) = parsed else {
            return Err(format!("{SUMS} line {} is not `<sha256>  <file name>`: {line:?}", n + 1));
        };
        if sums.insert(name.to_string(), digest.to_string()).is_some() {
            return Err(format!("{SUMS} lists {name} twice"));
        }
    }
    Ok(sums)
}

/// The schemas, refusing any whose SHA-256 differs from SHA256SUMS.
fn load_schemas(dir: &Path) -> Result<Vec<Value>, String> {
    let sums = read_sums(dir)?;
    let mut schemas = vec![];
    for name in FILES {
        let Some(expected) = sums.get(name) else {
            return Err(format!("{name} is not listed in {}", dir.join(SUMS).display()));
        };
        let path = dir.join(name);
        let data = read_capped(&path, MAX_SCHEMA_BYTES).map_err(|e| format!("cannot read schema {name}: {e}"))?;
        let actual = hex(&Sha256::digest(&data));
        if actual != *expected {
            return Err(format!("SHA-256 mismatch for {}: expected {expected}, found {actual}", path.display()));
        }
        schemas.push(serde_json::from_slice(&data).map_err(|e| format!("schema {name} is not JSON: {e}"))?);
    }
    Ok(schemas)
}

fn validator(schemas: &[Value]) -> Result<jsonschema::Validator, String> {
    let mut registry = jsonschema::Registry::new();
    for schema in schemas {
        let id = schema.get("$id").and_then(Value::as_str).ok_or("a CycloneDX schema has no $id")?;
        registry = registry.add(id, schema.clone()).map_err(|e| e.to_string())?;
    }
    let registry = registry.prepare().map_err(|e| e.to_string())?;
    jsonschema::draft7::options()
        .offline()
        .should_validate_formats(false)
        .with_registry(&registry)
        .build(&schemas[0])
        .map_err(|e| format!("the CycloneDX schema cannot be used: {e}"))
}

/// Every object in a `components` (or `services`) tree, depth first.
fn walk<'a>(list: Option<&'a Value>, child: &str, out: &mut Vec<&'a serde_json::Map<String, Value>>) {
    for item in list.and_then(Value::as_array).into_iter().flatten() {
        if let Some(obj) = item.as_object() {
            out.push(obj);
            walk(obj.get(child), child, out);
        }
    }
}

fn components(list: Option<&Value>) -> Vec<&serde_json::Map<String, Value>> {
    let mut out = vec![];
    walk(list, "components", &mut out);
    out
}

fn services(list: Option<&Value>) -> Vec<&serde_json::Map<String, Value>> {
    let mut out = vec![];
    walk(list, "services", &mut out);
    out
}

/// Whether `key` is a property name anywhere in `node`.
fn has_key(node: &Value, key: &str) -> bool {
    let mut stack = vec![node];
    while let Some(item) = stack.pop() {
        match item {
            Value::Object(o) => {
                if o.contains_key(key) {
                    return true;
                }
                stack.extend(o.values());
            }
            Value::Array(a) => stack.extend(a),
            _ => {}
        }
    }
    false
}

/// `provider:rule@path[:line]`, with provider and rule plain identifiers.
fn credential_property_ok(value: Option<&Value>) -> bool {
    let Some((head, location)) = value.and_then(Value::as_str).and_then(|v| v.split_once('@')) else {
        return false;
    };
    let plain = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_alphanumeric() || "-_.".contains(c));
    head.split_once(':').is_some_and(|(provider, rule)| plain(provider) && plain(rule)) && !location.is_empty()
}

fn aibom_problems(bom: &serde_json::Map<String, Value>) -> Vec<String> {
    let mut problems = vec![];
    let whole = Value::Object(bom.clone());
    for key in ["cryptoProperties", "modelCard"] {
        if has_key(&whole, key) {
            problems.push(format!("{key} present in an AIBOM"));
        }
    }
    let svcs = services(bom.get("services"));
    for svc in &svcs {
        if svc.contains_key("data") {
            problems.push(format!("service data classification present in {}", py_str(svc.get("bom-ref"))));
        }
    }
    let described = bom.get("metadata").and_then(Value::as_object).and_then(|m| m.get("component"));
    let mut holders: Vec<Option<&serde_json::Map<String, Value>>> = vec![described.and_then(Value::as_object)];
    holders.extend(components(bom.get("components")).into_iter().map(Some));
    holders.extend(svcs.into_iter().map(Some));
    for holder in holders.into_iter().flatten() {
        for p in holder.get("properties").and_then(Value::as_array).into_iter().flatten() {
            let Some(p) = p.as_object() else { continue };
            if p.get("name").and_then(Value::as_str) == Some(CREDENTIAL_PROPERTY) && !credential_property_ok(p.get("value")) {
                problems.push(format!("malformed {CREDENTIAL_PROPERTY} property in {}", py_str(holder.get("bom-ref"))));
            }
        }
    }
    problems
}

fn invariant_problems(bom: &Value) -> Vec<String> {
    let Some(bom) = bom.as_object() else { return vec!["the document is not a JSON object".into()] };
    let mut problems = vec![];
    let comps = components(bom.get("components"));
    // The component the document describes (metadata.component, as an SBOM
    // from cargo-cyclonedx has) defines bom-refs that dependencies may name.
    let described = match bom.get("metadata").and_then(Value::as_object) {
        Some(m) => components(Some(&Value::Array(m.get("component").into_iter().cloned().collect()))).into_iter().cloned().collect(),
        None => vec![],
    };
    let mut seen: HashSet<String> = HashSet::new();
    let svcs = services(bom.get("services"));
    for item in described.iter().chain(comps.iter().copied()).chain(svcs.iter().copied()) {
        let r = item.get("bom-ref");
        if !truthy(r) {
            continue;
        }
        if !seen.insert(r.map(Value::to_string).unwrap_or_default()) {
            problems.push(format!("duplicate bom-ref: {}", py_str(r)));
        }
    }
    for dep in bom.get("dependencies").and_then(Value::as_array).into_iter().flatten() {
        let Some(dep) = dep.as_object() else { continue };
        let mut refs = vec![dep.get("ref")];
        for key in ["dependsOn", "provides"] {
            refs.extend(dep.get(key).and_then(Value::as_array).into_iter().flatten().map(Some));
        }
        for r in refs {
            let known = r.is_some_and(|v| v.is_string() && seen.contains(&v.to_string()));
            if !known {
                problems.push(format!("dangling dependency ref: {}", py_str(r)));
            }
        }
    }
    for comp in &comps {
        let props = comp
            .get("cryptoProperties")
            .and_then(Value::as_object)
            .and_then(|c| c.get("relatedCryptoMaterialProperties"))
            .and_then(Value::as_object);
        if props.is_some_and(|p| p.contains_key("value")) {
            problems.push(format!("key material value present in {}", py_str(comp.get("bom-ref"))));
        }
    }
    problems
}

/// The problems with a parsed document: schema, invariants and, for an
/// AIBOM, the AIBOM invariants.
pub fn problems(validator: &jsonschema::Validator, bom: &Value, aibom: bool) -> Vec<String> {
    let mut problems: Vec<String> = schema_errors(validator, bom).into_iter().map(|e| format!("schema: {e}")).collect();
    problems.extend(invariant_problems(bom));
    if let (true, Some(obj)) = (aibom, bom.as_object()) {
        problems.extend(aibom_problems(obj));
    }
    problems
}

/// The validator for the vendored (or given) schema directory.
pub fn load(schema_dir: &Path) -> Result<jsonschema::Validator, String> {
    validator(&load_schemas(schema_dir)?)
}

/// Runs the command with its output streams and the CBOM size cap.
pub fn run(args: Vec<String>, max_cbom: u64, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let mut cbom: Option<PathBuf> = None;
    let mut aibom = false;
    let mut schema_dir = repo().join("schemas/cyclonedx");
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        let (flag, inline) = split_flag(&arg);
        match flag.as_str() {
            "--aibom" if inline.is_none() => aibom = true,
            "--schema-dir" => match inline.or_else(|| it.next()) {
                Some(v) => schema_dir = v.into(),
                None => return usage(err, "--schema-dir needs a value"),
            },
            "-h" | "--help" => {
                let _ = writeln!(out, "{HELP}");
                return 0;
            }
            f if f.starts_with('-') && f != "-" => return usage(err, &format!("unknown argument: {arg}")),
            _ if cbom.is_none() => cbom = Some(arg.into()),
            _ => return usage(err, &format!("unexpected argument: {arg}")),
        }
    }
    let Some(cbom) = cbom else { return usage(err, "the CBOM file is required") };
    let loaded = load(&schema_dir).and_then(|v| {
        let data = read_capped(&cbom, max_cbom)?;
        let bom: Value = serde_json::from_slice(&data).map_err(|e| format!("{}: not JSON: {e}", cbom.display()))?;
        Ok((v, bom))
    });
    let (validator, bom) = match loaded {
        Ok(x) => x,
        Err(e) => {
            let _ = writeln!(err, "error: {e}");
            return 2;
        }
    };
    let found = problems(&validator, &bom, aibom);
    if !found.is_empty() {
        for p in &found {
            let _ = writeln!(out, "{p}");
        }
        let _ = writeln!(out, "INVALID: {} problem(s) in {}", found.len(), cbom.display());
        return 1;
    }
    let count = components(bom.get("components")).len();
    let svcs = services(bom.get("services")).len();
    let extra = if svcs > 0 { format!(", {svcs} services") } else { String::new() };
    let _ = writeln!(out, "OK: {} is valid CycloneDX {} ({count} components{extra})", cbom.display(), py_str(bom.get("specVersion")));
    0
}

fn usage(err: &mut dyn Write, why: &str) -> u8 {
    let _ = writeln!(err, "error: {why}\n{HELP}");
    2
}

/// Runs the command; returns the exit status.
pub fn main(args: Vec<String>) -> u8 {
    run(args, MAX_CBOM_BYTES, &mut std::io::stdout(), &mut std::io::stderr())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn minimal_bom() -> Value {
        json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [{
                "type": "cryptographic-asset",
                "bom-ref": "crypto/algorithm/rsa-2048",
                "name": "RSA-2048",
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "pke"}},
            }],
            "dependencies": [{"ref": "crypto/algorithm/rsa-2048", "dependsOn": []}],
        })
    }

    fn aibom() -> Value {
        json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {"component": {
                "type": "application",
                "bom-ref": "subject",
                "name": "app",
                "properties": [{"name": "aegisq:ai.credential", "value": "openai:ai.cred.openai@.env:3"}],
            }},
            "components": [
                {"type": "library", "bom-ref": "ai/ai-sdk/pypi/openai", "name": "openai"},
                {"type": "machine-learning-model", "bom-ref": "ai/ai-model/-/gpt-4o", "name": "gpt-4o"},
            ],
            "services": [{
                "bom-ref": "ai/ai-endpoint/-/api.openai.com",
                "name": "api.openai.com",
                "endpoints": ["https://api.openai.com"],
                "x-trust-boundary": true,
            }],
            "dependencies": [{"ref": "subject", "dependsOn": ["ai/ai-sdk/pypi/openai", "ai/ai-endpoint/-/api.openai.com"]}],
        })
    }

    struct Tmp(crate::common::TempDir);

    impl Tmp {
        fn new(name: &str) -> Self {
            Tmp(crate::common::TempDir::new(&format!("cbom-{name}")))
        }

        fn bom(&self, bom: &Value) -> String {
            self.file("bom.json", bom.to_string().as_bytes())
        }

        fn file(&self, name: &str, data: &[u8]) -> String {
            let path = self.0 .0.join(name);
            std::fs::write(&path, data).unwrap();
            path.display().to_string()
        }

        fn copy_schemas(&self) -> PathBuf {
            let target = self.0 .0.join("schemas");
            std::fs::create_dir_all(&target).unwrap();
            for entry in std::fs::read_dir(repo().join("schemas/cyclonedx")).unwrap() {
                let entry = entry.unwrap();
                std::fs::copy(entry.path(), target.join(entry.file_name())).unwrap();
            }
            target
        }
    }

    fn run_args(args: &[&str]) -> (u8, String) {
        run_capped(args, MAX_CBOM_BYTES)
    }

    fn run_capped(args: &[&str], cap: u64) -> (u8, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(args.iter().map(|a| a.to_string()).collect(), cap, &mut out, &mut err);
        (code, String::from_utf8(out).unwrap() + &String::from_utf8(err).unwrap())
    }

    fn check(bom: &Value, aibom: bool) -> (u8, String) {
        let t = Tmp::new("check");
        let path = t.bom(bom);
        if aibom {
            run_args(&["--aibom", &path])
        } else {
            run_args(&[&path])
        }
    }

    #[test]
    fn vendored_schemas_match_their_pinned_hashes() {
        assert_eq!(load_schemas(&repo().join("schemas/cyclonedx")).unwrap().len(), FILES.len());
    }

    #[test]
    fn valid_bom_passes_offline() {
        let (code, output) = check(&minimal_bom(), false);
        assert_eq!(code, 0, "{output}");
        assert!(output.contains("OK:") && output.contains("valid CycloneDX 1.6 (1 components)"), "{output}");
    }

    #[test]
    fn schema_violation_fails() {
        let mut bom = minimal_bom();
        bom["bomFormat"] = json!("SPDX");
        let (code, output) = check(&bom, false);
        assert_eq!(code, 1, "{output}");
        assert!(output.contains("schema:"), "{output}");
    }

    #[test]
    fn key_material_value_fails() {
        let mut bom = minimal_bom();
        bom["components"].as_array_mut().unwrap().push(json!({
            "type": "cryptographic-asset",
            "bom-ref": "crypto/key/1",
            "name": "private key",
            "cryptoProperties": {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": {"type": "private-key", "value": "redacted"},
            },
        }));
        let (code, output) = check(&bom, false);
        assert_eq!(code, 1, "{output}");
        assert!(output.contains("key material"), "{output}");
    }

    #[test]
    fn duplicate_and_dangling_refs_fail() {
        let mut bom = minimal_bom();
        let first = bom["components"][0].clone();
        bom["components"].as_array_mut().unwrap().push(first);
        bom["dependencies"].as_array_mut().unwrap().push(json!({"ref": "crypto/missing", "dependsOn": []}));
        let (code, output) = check(&bom, false);
        assert_eq!(code, 1, "{output}");
        assert!(output.contains("duplicate bom-ref") && output.contains("dangling dependency ref"), "{output}");
    }

    #[test]
    fn dependency_on_the_metadata_component_is_not_dangling() {
        let mut bom = minimal_bom();
        bom["metadata"] = json!({"component": {
            "type": "application",
            "bom-ref": "app#1.0",
            "name": "app",
            "components": [{"type": "application", "bom-ref": "app#1.0 bin-target-0", "name": "app"}],
        }});
        let deps = bom["dependencies"].as_array_mut().unwrap();
        deps.push(json!({"ref": "app#1.0", "dependsOn": ["crypto/algorithm/rsa-2048"]}));
        deps.push(json!({"ref": "app#1.0 bin-target-0", "dependsOn": []}));
        let (code, output) = check(&bom, false);
        assert_eq!(code, 0, "{output}");
        bom["dependencies"].as_array_mut().unwrap().push(json!({"ref": "app#2.0", "dependsOn": []}));
        let (code, output) = check(&bom, false);
        assert_eq!(code, 1, "{output}");
        assert!(output.contains("dangling dependency ref: app#2.0"), "{output}");
        bom["dependencies"].as_array_mut().unwrap().pop();
        bom["components"].as_array_mut().unwrap().push(json!({"type": "library", "bom-ref": "app#1.0", "name": "app"}));
        let (code, output) = check(&bom, false);
        assert_eq!(code, 1, "{output}");
        assert!(output.contains("duplicate bom-ref: app#1.0"), "{output}");
    }

    #[test]
    fn dependency_on_a_service_is_not_dangling() {
        let mut bom = minimal_bom();
        bom["services"] = json!([{"bom-ref": "ai/ai-endpoint/-/api.openai.com", "name": "api.openai.com"}]);
        bom["dependencies"]
            .as_array_mut()
            .unwrap()
            .push(json!({"ref": "crypto/algorithm/rsa-2048", "dependsOn": ["ai/ai-endpoint/-/api.openai.com"]}));
        let (code, output) = check(&bom, false);
        assert_eq!(code, 0, "{output}");
        assert!(output.contains("1 services"), "{output}");
    }

    #[test]
    fn aibom_invariants() {
        let (code, output) = check(&aibom(), true);
        assert_eq!(code, 0, "{output}");
        type Change = fn(&mut Value);
        let cases: [(Change, &str); 4] = [
            (|b| b["components"][1]["modelCard"] = json!({"modelParameters": {}}), "modelCard present"),
            (|b| b["services"][0]["data"] = json!([{"flow": "outbound", "classification": "PII"}]), "service data"),
            (
                |b| b["components"][0]["cryptoProperties"] = json!({"assetType": "algorithm", "algorithmProperties": {"primitive": "pke"}}),
                "cryptoProperties present",
            ),
            (|b| b["metadata"]["component"]["properties"][0]["value"] = json!("sk-proj-not-a-location"), "malformed aegisq:ai.credential"),
        ];
        for (change, message) in cases {
            let mut bom = aibom();
            change(&mut bom);
            let (code, output) = check(&bom, true);
            assert_eq!(code, 1, "{message}: {output}");
            assert!(output.contains(message), "{output}");
            // Without --aibom these are not AIBOM invariants.
            if message != "cryptoProperties present" {
                assert!(!check(&bom, false).1.contains(message));
            }
        }
    }

    #[test]
    fn credential_property_shape() {
        for ok in ["openai:ai.cred.openai@.env:3", "a-b:c_d@x"] {
            assert!(credential_property_ok(Some(&json!(ok))), "{ok}");
        }
        for bad in [json!("sk-proj-x"), json!(":r@x"), json!("p:@x"), json!("p:r@"), json!("p r:x@y"), json!(5)] {
            assert!(!credential_property_ok(Some(&bad)), "{bad}");
        }
    }

    #[test]
    fn schema_directory_problems_are_refused() {
        let t = Tmp::new("schemas");
        let bom = t.bom(&minimal_bom());
        type Change = fn(&Path);
        let cases: [(Change, &str); 5] = [
            (
                |d| {
                    let p = d.join("spdx.schema.json");
                    let data = std::fs::read(&p).unwrap();
                    let mut data = String::from_utf8(data).unwrap().trim_end().to_string();
                    data.push_str("\n\n");
                    std::fs::write(p, data).unwrap();
                },
                "SHA-256 mismatch for",
            ),
            (|d| std::fs::remove_file(d.join("jsf-0.82.schema.json")).unwrap(), "jsf-0.82.schema.json"),
            (|d| std::fs::remove_file(d.join("SHA256SUMS")).unwrap(), "SHA256SUMS"),
            (
                |d| {
                    let sums = std::fs::read_to_string(d.join("SHA256SUMS")).unwrap();
                    let kept: String = sums.lines().filter(|l| !l.contains("bom-1.6.schema.json")).map(|l| format!("{l}\n")).collect();
                    std::fs::write(d.join("SHA256SUMS"), kept).unwrap();
                },
                "bom-1.6.schema.json",
            ),
            (
                |d| {
                    let mut sums = std::fs::read_to_string(d.join("SHA256SUMS")).unwrap();
                    sums.push_str(&format!("{}  ../outside.json\n", "0".repeat(64)));
                    std::fs::write(d.join("SHA256SUMS"), sums).unwrap();
                },
                "SHA256SUMS",
            ),
        ];
        for (change, needle) in cases {
            let dir = t.copy_schemas();
            change(&dir);
            let (code, output) = run_args(&[&bom, "--schema-dir", &dir.display().to_string()]);
            assert_eq!(code, 2, "{needle}: {output}");
            assert!(output.contains(needle), "{needle}: {output}");
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn malformed_non_object_and_oversized_cboms_fail_cleanly() {
        let t = Tmp::new("bad");
        let broken = t.file("broken.json", br#"{"bomFormat": "CycloneDX", "#);
        let (code, output) = run_args(&[&broken]);
        assert_eq!(code, 2, "{output}");
        assert!(output.contains("error:"), "{output}");
        let list = t.file("list.json", b"[1, 2, 3]");
        let (code, output) = run_args(&[&list]);
        assert_eq!(code, 1, "{output}");
        assert!(output.contains("INVALID"), "{output}");
        let ok = t.bom(&minimal_bom());
        let (code, output) = run_capped(&[&ok], 16);
        assert_eq!(code, 2, "{output}");
        assert!(output.contains("larger than"), "{output}");
    }

    #[test]
    fn usage_errors() {
        assert_eq!(run_args(&[]).0, 2);
        assert_eq!(run_args(&["a.json", "b.json"]).0, 2);
        assert_eq!(run_args(&["--bogus", "a.json"]).0, 2);
    }

    #[test]
    fn nothing_here_uses_the_network_or_starts_a_process() {
        let src = include_str!("validate_cbom.rs");
        let body = &src[..src.find("#[cfg(test)]").unwrap()];
        assert!(body.contains(".offline()"));
        for banned in ["std::net", "TcpStream", "std::process", "Command::new"] {
            assert!(!body.contains(banned), "{banned}");
        }
    }
}
