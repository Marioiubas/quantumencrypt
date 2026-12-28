//! Reading CBOMs back (`aegisq_report::cbom_in`): per-occurrence identity in
//! AegisQ's own CBOMs, best-effort identity for other tools' CBOMs, and the
//! bounds of the parser.
//!
//! The end-to-end checks (the simulated bank through `aegisq diff` and
//! `aegisq policy check`, and the 33 MiB refusal with exit 2) are in
//! `crates/aegisq-cli/tests/cbom_ingest.rs`.

use aegisq_core::{
    algorithm, Algorithm, AssetKind, CertificateInfo, Finding, KeyMaterialKind, LibraryInfo, Location, ProtocolInfo, QuantumStatus, Usage,
};
use aegisq_policy::rules::{self, RuleSet};
use aegisq_policy::{assess_all, Policy};
use aegisq_report::cbom::{to_cbom, to_cbom_reproducible};
use aegisq_report::cbom_in::{self, CbomError, MAX_CBOM_BYTES};
use aegisq_report::diff::{self, Change, InputFormat, Snapshot};
use aegisq_report::Report;
use serde_json::{json, Value};
use std::path::PathBuf;

const POLICY: &str = r#"
[[scope]]
name = "Archive protection"
paths = ["services/archive/**"]
data_lifetime_years = 25
migration_years = 6
"#;

fn at(path: &str, line: usize) -> Location {
    Location { path: path.into(), line: Some(line) }
}

fn alg(a: Algorithm, usage: Usage, path: &str, line: usize) -> Finding {
    Finding::new(AssetKind::Algorithm, Some(a), usage, at(path, line), "test.rule").with_evidence("call(site)")
}

fn library(path: &str, line: usize) -> Finding {
    Finding::new(
        AssetKind::Library(LibraryInfo {
            ecosystem: "pypi".into(),
            name: "cryptography".into(),
            version: Some("43.0.3".into()),
            purl: Some("pkg:pypi/cryptography@43.0.3".into()),
            description: "general-purpose (pyca)".into(),
            experimental: false,
        }),
        Some(algorithm::rsa(None)),
        Usage::Unknown,
        at(path, line),
        "manifest.dependency",
    )
}

/// Every asset kind, an algorithm with occurrences of different usages and
/// scopes, a suppressed occurrence, and one library in two manifests.
fn findings() -> Vec<Finding> {
    let mut sig = algorithm::rsa(None);
    sig.name = "RSA-with-SHA-1".into();
    sig.status = QuantumStatus::ClassicallyBroken;
    let cert = CertificateInfo {
        subject: "C=EU, O=Example, CN=partner.example".into(),
        issuer: "C=EU, O=Example, CN=Example Root".into(),
        not_before: "2026-01-01T00:00:00Z".into(),
        not_after: "2036-01-01T00:00:00Z".into(),
        remaining_years: 10.0,
        is_ca: false,
        self_signed: false,
        signature_algorithm: Some(sig),
        public_key_algorithm: Some(algorithm::rsa(Some(1024))),
        public_key_bits: Some(1024),
        format: "X.509 (PEM)".into(),
    };
    let tls = ProtocolInfo {
        protocol: "tls".into(),
        directive: "ssl_ecdh_curve".into(),
        offered: vec!["X25519".into(), "prime256v1".into()],
        pq_offered: false,
        classical_offered: true,
        weak_versions: vec![],
    };
    let mut silenced = alg(algorithm::md5(), Usage::Integrity, "services/id/id.py", 3);
    silenced.suppressed = Some("not a security boundary".into());
    vec![
        alg(algorithm::rsa(Some(2048)), Usage::KeyEstablishment, "services/archive/seal.py", 10),
        alg(algorithm::rsa(Some(2048)), Usage::Authentication, "services/archive/seal.py", 20),
        alg(algorithm::rsa(Some(2048)), Usage::KeyEstablishment, "services/archive/seal.py", 30),
        alg(algorithm::rsa(Some(2048)), Usage::DataEncryption, "services/web/app.py", 5),
        alg(algorithm::md5(), Usage::Integrity, "services/id/id.py", 9),
        silenced,
        alg(algorithm::aes(Some(256), Some("gcm")), Usage::DataEncryption, "services/web/app.py", 7),
        Finding::new(
            AssetKind::Certificate(Box::new(cert)),
            Some(algorithm::rsa(Some(1024))),
            Usage::Authentication,
            at("pki/partner.pem", 1),
            "x509.certificate",
        ),
        Finding::new(AssetKind::Protocol(tls), None, Usage::KeyEstablishment, at("infra/nginx.conf", 11), "config.tls.groups"),
        Finding::new(
            AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, format: "PKCS#1 RSA".into() },
            Some(algorithm::rsa(None)),
            Usage::Unknown,
            at("secrets/hsm.pem", 1),
            "pem.private-key",
        ),
        Finding::new(
            AssetKind::KeyMaterial { kind: KeyMaterialKind::PublicKey, format: "OpenSSH ssh-ed25519".into() },
            Some(algorithm::ed25519()),
            Usage::Authentication,
            at("infra/ssh/authorized_keys", 2),
            "ssh.public-key",
        ),
        library("requirements.txt", 1),
        library("tools/requirements.txt", 4),
    ]
}

fn report() -> Report {
    let policy = Policy::from_toml(POLICY).unwrap();
    Report::new("bank".into(), "2026-01-01T00:00:00Z".into(), &policy, None, assess_all(findings(), &policy), json!({}), vec![])
}

fn native(r: &Report) -> Snapshot {
    Snapshot::from_bytes(r.to_json().as_bytes()).expect("native JSON reads")
}

fn cbom_bytes(r: &Report) -> Vec<u8> {
    serde_json::to_vec_pretty(&to_cbom_reproducible(r)).unwrap()
}

fn read_cbom(bytes: &[u8]) -> Snapshot {
    Snapshot::from_bytes(bytes).unwrap_or_else(|e| panic!("CBOM reads: {e}"))
}

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn foreign_fixture() -> Vec<u8> {
    std::fs::read(repo().join("examples/cbom/other-tool.cdx.json")).unwrap()
}

/// The marker in the fixture's `relatedCryptoMaterialProperties.value`
/// fields, and a part of it short enough to survive any re-encoding.
const VALUE_MARKER: &str = "QUVHSVNRLVRFU1QtVkFMVUUtTUFSS0VSLW5vdC1hLWtleQ";
const VALUE_MARKER_PART: &str = "TUFSS0VS";

#[test]
fn every_occurrence_carries_its_fingerprint() {
    let r = report();
    let doc = to_cbom(&r, "00000000-0000-4000-8000-000000000000");
    let mut fingerprints = Vec::new();
    for c in doc["components"].as_array().unwrap() {
        let occurrences = c["evidence"]["occurrences"].as_array().map(Vec::len).unwrap_or(0);
        let props: Vec<&Value> = c["properties"].as_array().map(|p| p.iter().collect()).unwrap_or_default();
        let fps: Vec<&str> = props.iter().filter(|p| p["name"] == "aegisq:fingerprint").map(|p| p["value"].as_str().unwrap()).collect();
        assert_eq!(fps.len(), occurrences, "{}: one aegisq:fingerprint per occurrence", c["bom-ref"]);
        let occ = props.iter().filter(|p| p["name"] == "aegisq:occurrenceIdentity").count();
        assert_eq!(occ, occurrences, "{}: one aegisq:occurrenceIdentity per occurrence", c["bom-ref"]);
        fingerprints.extend(fps.into_iter().map(str::to_string));
    }
    let mut want: Vec<String> = r.findings.iter().map(|f| f.fingerprint.clone()).collect();
    want.sort();
    fingerprints.sort();
    assert_eq!(fingerprints, want, "every finding, once");
}

#[test]
fn a_library_in_two_manifests_keeps_both_occurrences() {
    let doc = to_cbom(&report(), "x");
    let lib: Vec<&Value> = doc["components"].as_array().unwrap().iter().filter(|c| c["bom-ref"] == "library/pypi/cryptography").collect();
    assert_eq!(lib.len(), 1, "one component per library");
    let locations: Vec<&str> =
        lib[0]["evidence"]["occurrences"].as_array().unwrap().iter().map(|o| o["location"].as_str().unwrap()).collect();
    assert_eq!(locations, ["requirements.txt", "tools/requirements.txt"]);
    let deps: Vec<&Value> = doc["dependencies"].as_array().unwrap().iter().filter(|d| d["ref"] == "library/pypi/cryptography").collect();
    assert_eq!(deps.len(), 1, "one dependency entry per library");
}

#[test]
fn round_trip_through_the_cbom_shows_no_change() {
    let r = report();
    let json = native(&r);
    let cbom = read_cbom(&cbom_bytes(&r));
    assert_eq!(cbom.format, InputFormat::Cbom);
    assert!(!cbom.best_effort, "an AegisQ CBOM has per-occurrence identity");
    assert_eq!(cbom.subject, "bank");
    assert_eq!(cbom.generated, "2026-01-01T00:00:00Z");
    assert_eq!(cbom.version, aegisq_core::VERSION);
    assert_eq!(cbom.findings.len(), json.findings.len());

    for (before, after) in [(&json, &cbom), (&cbom, &json), (&cbom, &cbom)] {
        let d = diff::diff(before, after, true);
        for (change, n) in &d.counts {
            let want = if change == "unchanged" { r.active().count() } else { 0 };
            assert_eq!(*n, want, "{change}: {:#?}", d.entries);
        }
        assert!(!d.best_effort);
        assert!(d.warnings.is_empty(), "{:?}", d.warnings);
        assert_eq!(serde_json::to_value(&d.before.summary).unwrap(), serde_json::to_value(&d.after.summary).unwrap());
    }

    // What diff and policy check look at, finding by finding.
    let key = |s: &Snapshot| {
        let mut v: Vec<Value> = s
            .findings
            .iter()
            .map(|f| {
                json!({
                    "fingerprint": f.fingerprint,
                    "name": f.finding.name(),
                    "asset": f.finding.asset.label(),
                    "location": f.finding.location.to_string(),
                    "usage": f.finding.usage,
                    "algorithm": f.finding.algorithm.as_ref().map(|a| (a.name.clone(), a.family)),
                    "suppressed": f.finding.suppressed,
                    "priority": f.assessment.priority,
                    "score": f.assessment.score,
                    "status": f.assessment.status,
                    "scope": f.assessment.scope,
                })
            })
            .collect();
        v.sort_by_key(|x| x["fingerprint"].as_str().unwrap().to_string());
        v
    };
    assert_eq!(key(&cbom), key(&json));
}

fn rule_set(text: &str) -> RuleSet {
    RuleSet::from_bytes(text.as_bytes()).unwrap()
}

#[test]
fn policy_rules_see_the_same_findings_in_the_cbom() {
    let r = report();
    let json = native(&r);
    let cbom = read_cbom(&cbom_bytes(&r));
    let rules = rule_set(
        r#"schema_version = 1
[[rule]]
id = "archive-rsa-key-transport"
description = "No RSA key transport in scope Archive after 2027-06-30"
scope = "Archive*"
match = { family = ["rsa"], usage = ["key-establishment"] }
after = 2027-06-30
severity = "high"

[[rule]]
id = "no-sha1-signed-certificates"
description = "No certificate signed with SHA-1"
match = { asset = ["certificate"], algorithm = ["*SHA-1*"] }
severity = "critical"

[[rule]]
id = "no-md5"
description = "No MD5"
match = { family = ["md5"] }
severity = "medium"

[[rule]]
id = "libraries"
description = "Libraries are listed"
match = { asset = ["library", "protocol", "public-key"] }
severity = "low"
"#,
    );
    for date in ["2027-06-01", "2027-07-01"] {
        let as_of = rules::parse_date(date).unwrap();
        let a = serde_json::to_value(rules::evaluate(&rules, &json.findings, as_of).unwrap()).unwrap();
        let b = serde_json::to_value(rules::evaluate(&rules, &cbom.findings, as_of).unwrap()).unwrap();
        assert_eq!(a, b, "as of {date}");
        assert!(a["summary"]["violations"].as_u64().unwrap() >= 3, "{a:#}");
    }
}

#[test]
fn format_is_detected_from_the_content() {
    let r = report();
    assert_eq!(native(&r).format, InputFormat::AegisqJson);
    assert_eq!(read_cbom(&cbom_bytes(&r)).format, InputFormat::Cbom);
    // A native report that merely mentions "bomFormat" in its evidence is
    // still a native report.
    let mut f = findings();
    f[0].evidence = "\"bomFormat\": \"CycloneDX\"".into();
    let policy = Policy::default();
    let mentions = Report::new("s".into(), "t".into(), &policy, None, assess_all(f, &policy), json!({}), vec![]);
    assert_eq!(native(&mentions).format, InputFormat::AegisqJson);
}

#[test]
fn a_foreign_cbom_is_read_best_effort_and_never_keeps_key_values() {
    let bytes = foreign_fixture();
    let text = String::from_utf8(bytes.clone()).unwrap();
    assert!(text.contains(VALUE_MARKER), "the fixture carries the marker in a value field");
    let s = read_cbom(&bytes);
    assert!(s.best_effort);
    assert_eq!(s.subject, "payments-service");
    assert!(s.version.is_empty(), "not written by AegisQ");
    // Nothing read from the CBOM holds the value bytes.
    let everything = format!("{s:?}") + &serde_json::to_string(&s.findings).unwrap();
    assert!(!everything.contains(VALUE_MARKER_PART), "{everything}");

    let names: Vec<String> = s.findings.iter().map(|f| f.finding.name()).collect();
    for want in ["RSA-2048", "SHA-1", "AES-128-GCM", "private key (PEM)", "certificate payments.example"] {
        assert!(names.iter().any(|n| n == want), "{want} missing from {names:?}");
    }
    // Our own classification and default assumptions apply.
    let rsa = s.findings.iter().find(|f| f.finding.name() == "RSA-2048").unwrap();
    assert_eq!(rsa.assessment.status, QuantumStatus::QuantumVulnerable);
    assert_eq!(rsa.finding.location, at("src/main/java/com/example/Payments.java", 42));
    assert!(s.findings.iter().any(|f| matches!(f.finding.asset, AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, .. })));
    // A secret key, a nonce and a library are not findings, and say so.
    assert!(s.notes.iter().any(|n| n.contains("not compared")), "{:?}", s.notes);

    // Identity is stable from one read to the next, so the diff is empty.
    let d = diff::diff(&s, &read_cbom(&bytes), false);
    assert_eq!(d.count(Change::Unchanged), s.findings.len());
    assert!(d.best_effort);
    assert!(d.warnings.iter().any(|w| w.contains("best effort")), "{:?}", d.warnings);
    let text = diff::to_text(&d) + &diff::to_markdown(&d) + &d.to_json();
    assert!(!text.contains(VALUE_MARKER_PART));
}

#[test]
fn an_older_aegisq_cbom_without_occurrence_identity_is_best_effort() {
    let old = std::fs::read(repo().join("tests/compat/v0.4.0/simulated-bank.cdx.json")).unwrap();
    let s = read_cbom(&old);
    assert!(s.best_effort);
    assert!(!s.findings.is_empty());
    assert_eq!(s.version, "0.4.0");
}

#[test]
fn oversized_input_is_refused_before_parsing() {
    let mut big = cbom_bytes(&report());
    big.resize(MAX_CBOM_BYTES + 1, b' ');
    match cbom_in::read(&big) {
        Err(CbomError::TooLarge { len, limit }) => assert_eq!((len, limit), (MAX_CBOM_BYTES + 1, MAX_CBOM_BYTES)),
        other => panic!("expected TooLarge, got {other:?}"),
    }
    let e = Snapshot::from_bytes(&big).unwrap_err().to_string();
    assert!(e.contains("larger than"), "{e}");
    // At the limit it is read.
    big.truncate(MAX_CBOM_BYTES);
    assert!(cbom_in::read(&big).is_ok());
}

#[test]
fn malformed_input_fails_cleanly() {
    let good = cbom_bytes(&report());
    // Every truncation is an error, never a panic.
    for n in (0..good.len()).step_by(97) {
        assert!(Snapshot::from_bytes(&good[..n]).is_err(), "truncated at {n}");
    }
    // Random bytes, deep nesting and wrong shapes.
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    for _ in 0..200 {
        let junk: Vec<u8> = (0..256)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        assert!(Snapshot::from_bytes(&junk).is_err());
    }
    let deep =
        format!("{{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"components\":{}{}}}", "[".repeat(10_000), "]".repeat(10_000));
    assert!(Snapshot::from_bytes(deep.as_bytes()).is_err());

    let base: Value = serde_json::from_slice(&good).unwrap();
    let mutate = |f: &dyn Fn(&mut Value)| {
        let mut v = base.clone();
        f(&mut v);
        serde_json::to_vec(&v).unwrap()
    };
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("not CycloneDX", mutate(&|v| v["bomFormat"] = json!("SPDX"))),
        ("spec 1.4", mutate(&|v| v["specVersion"] = json!("1.4"))),
        ("components not a list", mutate(&|v| v["components"] = json!({"a": 1}))),
        ("line not a number", mutate(&|v| v["components"][0]["evidence"]["occurrences"][0]["line"] = json!("ten"))),
        (
            "occurrence identity count mismatch",
            mutate(&|v| {
                let c = v["components"].as_array_mut().unwrap().iter_mut().find(|c| c["evidence"].is_object()).unwrap();
                c["evidence"]["occurrences"].as_array_mut().unwrap().push(json!({"location": "extra.py"}));
            }),
        ),
        (
            "occurrence identity not JSON",
            mutate(&|v| {
                for c in v["components"].as_array_mut().unwrap() {
                    for p in c["properties"].as_array_mut().into_iter().flatten() {
                        if p["name"] == "aegisq:occurrenceIdentity" {
                            p["value"] = json!("{nope");
                        }
                    }
                }
            }),
        ),
        (
            "unknown priority",
            mutate(&|v| {
                for c in v["components"].as_array_mut().unwrap() {
                    for p in c["properties"].as_array_mut().into_iter().flatten() {
                        if p["name"] == "aegisq:occurrenceIdentity" {
                            let mut o: Value = serde_json::from_str(p["value"].as_str().unwrap()).unwrap();
                            o["priority"] = json!("urgent");
                            p["value"] = json!(o.to_string());
                        }
                    }
                }
            }),
        ),
    ];
    for (what, bytes) in cases {
        let e = Snapshot::from_bytes(&bytes).expect_err(what);
        assert!(!e.to_string().is_empty(), "{what}");
    }
}

#[test]
fn foreign_strings_are_capped_and_stripped_of_control_characters() {
    let doc = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"type": "application", "name": "evil\u{1b}[2Japp"}},
        "components": [{
            "type": "cryptographic-asset",
            "bom-ref": "a",
            "name": format!("RSA-2048{}", "x".repeat(100_000)),
            "cryptoProperties": {"assetType": "algorithm"},
            "evidence": {"occurrences": [{"location": "src/\u{7}a.py", "line": 3}]},
        }],
    });
    let s = read_cbom(&serde_json::to_vec(&doc).unwrap());
    assert_eq!(s.subject, "evil [2Japp");
    let f = &s.findings[0];
    assert!(f.finding.name().chars().count() <= cbom_in::MAX_STRING_CHARS + 1);
    assert_eq!(f.finding.location.path, "src/ a.py");
}

/// AQ-06: four inputs that used to make a finding read as resolved, so a
/// diff or a policy gate passed on a CBOM read only in part. Each is now
/// refused.
#[test]
fn aq_06_a_cbom_read_only_in_part_is_refused() {
    let good: Value = serde_json::from_slice(&cbom_bytes(&report())).unwrap();
    let refused = |doc: &Value, why: &str| {
        let e = Snapshot::from_bytes(&serde_json::to_vec(doc).unwrap()).map(|_| ()).unwrap_err().to_string();
        assert!(e.contains(why), "expected {why:?}: {e}");
    };
    let comps = |d: &mut Value| d["components"].as_array_mut().unwrap().clone();
    let first_with =
        |d: &Value, pred: &dyn Fn(&Value) -> bool| d["components"].as_array().unwrap().iter().position(pred).expect("such a component");
    let identified = |c: &Value| {
        c["type"] == "cryptographic-asset"
            && c["properties"].as_array().is_some_and(|p| p.iter().any(|p| p["name"] == "aegisq:occurrenceIdentity"))
    };

    // 1. A reportable asset without identities beside identified ones.
    let mut d = good.clone();
    let i = first_with(&d, &identified);
    d["components"][i]["properties"].as_array_mut().unwrap().retain(|p| p["name"] != "aegisq:occurrenceIdentity");
    refused(&d, "no aegisq:occurrenceIdentity");

    // 2. A misspelt component type on a component with cryptoProperties.
    let mut d = good.clone();
    let i = first_with(&d, &identified);
    d["components"][i]["type"] = json!("cryptographic_asset");
    refused(&d, "has cryptoProperties but type");

    // 3. A duplicate bom-ref.
    let mut d = good.clone();
    let mut all = comps(&mut d);
    let i = first_with(&d, &identified);
    let mut twin = all[i].clone();
    twin["evidence"] = json!({});
    twin["properties"] = json!([]);
    all.push(twin);
    d["components"] = Value::Array(all);
    refused(&d, "appears more than once");

    // 4. Two occurrences under one fingerprint.
    let mut d = good.clone();
    let mut ids: Vec<(usize, usize)> = Vec::new();
    for (ci, c) in d["components"].as_array().unwrap().iter().enumerate() {
        for (pi, p) in c["properties"].as_array().map(|v| v.as_slice()).unwrap_or_default().iter().enumerate() {
            if p["name"] == "aegisq:occurrenceIdentity" {
                ids.push((ci, pi));
            }
        }
    }
    assert!(ids.len() >= 2);
    let first: Value = serde_json::from_str(d["components"][ids[0].0]["properties"][ids[0].1]["value"].as_str().unwrap()).unwrap();
    let (ci, pi) = ids[1];
    let mut second: Value = serde_json::from_str(d["components"][ci]["properties"][pi]["value"].as_str().unwrap()).unwrap();
    second["fingerprint"] = first["fingerprint"].clone();
    d["components"][ci]["properties"][pi]["value"] = json!(second.to_string());
    refused(&d, "appears more than once");

    // The unchanged CBOM still reads.
    read_cbom(&serde_json::to_vec(&good).unwrap());
}

/// A foreign CBOM with these components.
fn foreign(components: Value) -> Snapshot {
    read_cbom(&foreign_bytes(components))
}

fn foreign_bytes(components: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components})).unwrap()
}

fn asset(bom_ref: &str, name: &str, crypto: Value) -> Value {
    json!({
        "type": "cryptographic-asset", "bom-ref": bom_ref, "name": name, "cryptoProperties": crypto,
        "evidence": {"occurrences": [{"location": format!("{bom_ref}.py"), "line": 1}]},
    })
}

fn algorithm_asset(name: &str, primitive: Option<&str>, oid: Option<&str>) -> Value {
    let mut c = json!({"assetType": "algorithm"});
    if let Some(p) = primitive {
        c["algorithmProperties"] = json!({"primitive": p, "nistQuantumSecurityLevel": 5});
    }
    if let Some(o) = oid {
        c["oid"] = json!(o);
    }
    asset("a", name, c)
}

fn status_of(s: &Snapshot, bom_ref: &str) -> QuantumStatus {
    let path = format!("{bom_ref}.py");
    s.findings.iter().find(|f| f.finding.location.path == path).unwrap_or_else(|| panic!("no finding at {path}")).assessment.status
}

/// U78-F4: a safe word in a name does not make the algorithm safe, and a
/// safe name does not outweigh what the OID, the primitive or an
/// `aegisq:quantumStatus` property says.
#[test]
fn the_worst_of_what_a_component_says_is_its_status() {
    use QuantumStatus::*;
    const RSA: &str = "1.2.840.113549.1.1.1";
    for (name, primitive, oid, want) in [
        ("ElGamal-SHA256", None, None, QuantumVulnerable),
        ("SM2-with-SHA256", None, None, QuantumVulnerable),
        ("ECIES-AES256-GCM", None, None, QuantumVulnerable),
        ("DHE-AES256", None, None, QuantumVulnerable),
        ("Paillier-SHA256", None, None, Unknown),
        ("ML-KEM-768", None, Some(RSA), QuantumVulnerable),
        ("AES-256-GCM", Some("ae"), Some(RSA), QuantumVulnerable),
        ("SHA-256", Some("hash"), Some("1.3.14.3.2.26"), ClassicallyBroken),
        ("RSA-2048", Some("signature"), Some("1.2.840.113549.1.1.5"), ClassicallyBroken),
        ("RSA-2048", Some("pke"), Some("2.16.840.1.101.3.4.4.2"), QuantumVulnerable),
        // Contradicted, or not understood: unknown at best.
        ("SHA-256", Some("signature"), None, Unknown),
        ("AES-256", Some("key-agree"), None, Unknown),
        ("ML-KEM-768", Some("signature"), None, Unknown),
        ("ML-KEM-768", Some("kem"), Some("1.2.3.4"), Unknown),
        (&format!("SHA-256{}RSA", " ".repeat(300)), None, None, Unknown),
        // Consistent.
        ("ML-KEM-768", Some("kem"), Some("2.16.840.1.101.3.4.4.2"), QuantumResistant),
        ("ML-DSA-65", Some("signature"), Some("2.16.840.1.101.3.4.3.18"), QuantumResistant),
        ("AES-256-GCM", Some("ae"), Some("2.16.840.1.101.3.4.1.46"), QuantumResistant),
        ("SHA-256", Some("hash"), Some("2.16.840.1.101.3.4.2.1"), QuantumResistant),
        ("RSA-2048", Some("other"), Some(RSA), QuantumVulnerable),
        ("MD5", None, None, ClassicallyBroken),
        ("something", None, None, Unknown),
    ] {
        let s = foreign(json!([algorithm_asset(name, primitive, oid)]));
        assert_eq!(status_of(&s, "a"), want, "{} {primitive:?} {oid:?}", name.trim());
        let a = s.findings[0].finding.algorithm.clone().unwrap();
        assert!(want.is_pq_safe() || a.nist_quantum_level == 0 || a.status == ReducedMargin, "{a:?}");
    }
    // The family follows what decides, so a rule on it matches.
    let s = foreign(json!([algorithm_asset("ML-KEM-768", None, Some(RSA))]));
    assert_eq!(s.findings[0].finding.algorithm.as_ref().unwrap().family, aegisq_core::Family::Rsa);
    // A property cannot make it better, only worse.
    let mut c = algorithm_asset("RSA-2048", None, None);
    c["properties"] = json!([{"name": "aegisq:quantumStatus", "value": "quantum-resistant"}]);
    assert_eq!(status_of(&foreign(json!([c])), "a"), QuantumVulnerable);
    let mut c = algorithm_asset("ML-KEM-768", None, None);
    c["properties"] = json!([{"name": "aegisq:quantumStatus", "value": "classically-broken"}]);
    assert_eq!(status_of(&foreign(json!([c])), "a"), ClassicallyBroken);
}

/// U78-F4: certificates and protocols take the worst of what they refer to,
/// and a reference to nothing is unknown.
#[test]
fn references_count_and_a_dangling_one_is_unknown() {
    use QuantumStatus::*;
    let alg = |r: &str, name: &str| json!({"type": "cryptographic-asset", "bom-ref": r, "name": name, "cryptoProperties": {"assetType": "algorithm"}});
    let algorithms =
        [alg("mldsa", "ML-DSA-65"), alg("mlkem", "ML-KEM-768"), alg("rsa", "RSA-2048"), alg("rc4", "RC4"), alg("odd", "Frobnicate")];
    let with = |c: Value| foreign(Value::Array(algorithms.iter().cloned().chain([c]).collect()));

    let cert = |sig: Value, key: Value| {
        asset(
            "c",
            "c",
            json!({"assetType": "certificate", "certificateProperties": {"signatureAlgorithmRef": sig, "subjectPublicKeyRef": key}}),
        )
    };
    for (sig, key, want) in [
        ("mldsa", "nowhere", Unknown),
        ("mldsa", "rsa", QuantumVulnerable),
        ("mldsa", "mldsa", QuantumResistant),
        ("nowhere", "rsa", QuantumVulnerable),
        ("odd", "mldsa", Unknown),
    ] {
        assert_eq!(status_of(&with(cert(json!(sig), json!(key))), "c"), want, "{sig} {key}");
    }
    assert_eq!(status_of(&with(cert(json!("mldsa"), Value::Null)), "c"), Unknown, "no key at all");
    let s = with(cert(json!("mldsa"), json!("nowhere")));
    // As a reason why the CBOM is not whole, and not as a note (V11-2).
    let why = &s.coverage.as_ref().unwrap().incomplete_because;
    assert!(why.iter().any(|n| n.contains("1 reference(s) of the CBOM name no component")), "{why:?}");

    let protocol = |p: Value| asset("p", "p", json!({"assetType": "protocol", "protocolProperties": p}));
    for (p, want) in [
        (json!({"type": "tls", "cryptoRefArray": ["rc4", "mlkem"]}), ClassicallyBroken),
        (json!({"type": "tls", "cryptoRefArray": ["mlkem", "nowhere"]}), Unknown),
        (json!({"type": "tls", "cryptoRefArray": ["mlkem", "odd"]}), Unknown),
        (json!({"type": "tls", "cryptoRefArray": ["rsa", "nowhere", "mlkem"]}), QuantumVulnerable),
        (json!({"type": "tls", "cryptoRefArray": ["mlkem", "mldsa"]}), Hybrid),
        (json!({"type": "tls", "version": "1.0", "cryptoRefArray": ["mlkem"]}), ClassicallyBroken),
        (json!({"type": "tls", "version": "TLSv1.1"}), ClassicallyBroken),
        (json!({"type": "tls", "version": "SSL 3.0"}), ClassicallyBroken),
        (json!({"type": "ssh", "version": "1.99", "cryptoRefArray": ["mlkem"]}), ClassicallyBroken),
        (json!({"type": "tls", "version": "1.3", "cryptoRefArray": ["mlkem"]}), Hybrid),
        (
            json!({"type": "tls", "version": "1.2", "cipherSuites": [{"name": "TLS_RSA_WITH_RC4_128_SHA"}], "cryptoRefArray": ["mlkem"]}),
            ClassicallyBroken,
        ),
        (json!({"type": "tls", "cipherSuites": [{"name": "AES", "algorithms": ["rsa"]}]}), QuantumVulnerable),
        (json!({"type": "ike", "ikev2TransformTypes": {"ke": ["rsa"]}, "cryptoRefArray": ["mlkem"]}), Unknown),
    ] {
        assert_eq!(status_of(&with(protocol(p.clone())), "p"), want, "{p}");
    }
}

fn private_key_component() -> Value {
    json!({
        "type": "cryptographic-asset", "bom-ref": "key-1", "name": "signing key",
        "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "private-key", "format": "PEM"}},
    })
}

fn private_keys(s: &Snapshot) -> usize {
    s.findings.iter().filter(|f| matches!(f.finding.asset, AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, .. })).count()
}

/// U78-F3: a private key is a finding even when the CBOM does not say where
/// it is, in both readers, and wherever it stands.
#[test]
fn a_private_key_without_an_occurrence_is_a_finding() {
    let s = foreign(json!([private_key_component()]));
    assert_eq!(private_keys(&s), 1);
    assert_eq!(s.findings[0].finding.location, Location { path: "bom-ref:key-1".into(), line: None });
    assert_eq!(s.findings[0].assessment.priority, aegisq_policy::Priority::Critical);

    // In a CBOM of AegisQ, beside identified findings.
    let r = report();
    let before = read_cbom(&cbom_bytes(&r));
    let mut doc: Value = serde_json::from_slice(&cbom_bytes(&r)).unwrap();
    doc["components"].as_array_mut().unwrap().push(private_key_component());
    let after = read_cbom(&serde_json::to_vec(&doc).unwrap());
    assert_eq!(private_keys(&after), private_keys(&before) + 1);
    assert_eq!(diff::diff(&before, &after, false).count(Change::New), 1);

    // Under metadata.component, and nested.
    let doc = json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": {
        "type": "application", "name": "app", "components": [{"type": "application", "name": "part", "components": [private_key_component()]}]}}});
    let s = read_cbom(&serde_json::to_vec(&doc).unwrap());
    assert_eq!((s.subject.as_str(), private_keys(&s)), ("app", 1));
}

/// U78-F3: a kind of asset spelt in another way is an error, not something
/// AegisQ does not report.
#[test]
fn kinds_that_cyclonedx_does_not_define_are_refused() {
    let material =
        |kind: &str| asset("m", "m", json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": kind}}));
    for bad in [
        material("Private-Key"),
        material("privateKey"),
        material("private-key "),
        asset("a", "RSA-2048", json!({"assetType": "Algorithm"})),
        asset("a", "RSA-2048", json!({"assetType": "algorithm "})),
        asset("a", "RSA-2048", json!({})),
    ] {
        let e = Snapshot::from_bytes(&foreign_bytes(json!([bad]))).expect_err(&bad.to_string()).to_string();
        assert!(e.contains("does not define"), "{e}");
    }
    for good in ["secret-key", "nonce", "seed", "password", "other", "unknown", "key"] {
        let s = foreign(json!([material(good)]));
        assert!(s.findings.is_empty() && !s.notes.is_empty(), "{good}");
    }
    // What may be a private key without saying so is counted apart.
    let s = foreign(json!([material("key")]));
    assert!(s.notes[0].contains("do not say whether they hold a private key"), "{:?}", s.notes);
}

/// U78-F3: an asset in a CBOM of AegisQ that is neither a finding nor part
/// of one is named, by its place.
#[test]
fn an_asset_without_identity_is_named_in_a_cbom_that_has_them() {
    let r = report();
    let clean = read_cbom(&cbom_bytes(&r));
    assert_eq!(clean.notes, Vec::<String>::new(), "what AegisQ writes needs no note");
    let mut doc: Value = serde_json::from_slice(&cbom_bytes(&r)).unwrap();
    doc["components"].as_array_mut().unwrap().push(json!({
        "type": "cryptographic-asset", "bom-ref": "extra-rsa", "name": "RSA-1024", "cryptoProperties": {"assetType": "algorithm"}}));
    let s = read_cbom(&serde_json::to_vec(&doc).unwrap());
    let place = format!("components[{}]", doc["components"].as_array().unwrap().len() - 1);
    assert!(s.notes.iter().any(|n| n.contains("1 cryptographic asset(s)") && n.contains(&place)), "{:?}", s.notes);
    assert!(diff::diff(&clean, &s, false).warnings.iter().any(|w| w.contains(&place)));
}

/// U78-F5: what a small file would take in memory is counted first.
#[test]
fn parts_and_occurrences_are_bounded() {
    let refused = |bytes: Vec<u8>, why: &str| {
        let e = Snapshot::from_bytes(&bytes).map(|_| ()).expect_err(why).to_string();
        assert!(e.contains(why), "expected {why:?}: {e}");
    };
    let list = |item: &str, n: usize| vec![item; n].join(",");
    let doc = |components: &str| format!(r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{components}]}}"#).into_bytes();
    refused(doc(&list("{}", cbom_in::MAX_OBJECTS)), "JSON objects");
    refused(doc(&format!(r#"{{"properties":[],"x":[{}]}}"#, list("1", cbom_in::MAX_VALUES))), "JSON values");
    let component = |text: usize, n: usize| {
        let t = "é ".repeat(text / 2);
        doc(&format!(
            r#"{{"type":"cryptographic-asset","bom-ref":"c","cryptoProperties":{{"assetType":"certificate","certificateProperties":
               {{"subjectName":"{t}","issuerName":"{t}"}}}},"evidence":{{"occurrences":[{}]}}}}"#,
            list("{}", n)
        ))
    };
    refused(component(2, cbom_in::MAX_FINDINGS + 1), "occurrences");
    refused(component(1000, 100_000), "repeat more than");
    // Brackets and commas in a string are text.
    let s = format!(r#"{{"type":"library","name":"{}"}}"#, "{,[\\\"".repeat(cbom_in::MAX_OBJECTS));
    assert!(Snapshot::from_bytes(&doc(&s)).is_ok());
    assert_eq!(read_cbom(&component(2, 1000)).findings.len(), 1000);
}

/// U78-F9: an error names a place in the CBOM and never a value, and an
/// array is not read as an object.
#[test]
fn errors_do_not_quote_what_stands_in_the_wrong_place() {
    let material = |m: Value| asset("m", "m", json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": m}));
    for bad in [
        material(json!(VALUE_MARKER)),
        material(json!(["private-key", "alg", 128, VALUE_MARKER])),
        material(json!({"type": "private-key", "size": VALUE_MARKER})),
        asset("m", "m", json!(VALUE_MARKER)),
        asset("m", "m", json!(["related-crypto-material", null, null, ["private-key", null, 1, VALUE_MARKER]])),
        json!({"type": "cryptographic-asset", "evidence": VALUE_MARKER}),
        json!({"type": "cryptographic-asset", "evidence": {"occurrences": [VALUE_MARKER]}}),
        json!({"type": "cryptographic-asset", "properties": [VALUE_MARKER]}),
        json!(VALUE_MARKER),
    ] {
        let e = Snapshot::from_bytes(&foreign_bytes(json!([bad]))).expect_err(&bad.to_string()).to_string();
        assert!(!e.contains(VALUE_MARKER_PART), "{e}");
        assert!(e.contains("line 1 column"), "{e}");
    }
    let e = Snapshot::from_bytes(format!(r#"{{"subject": ["{VALUE_MARKER}"]}}"#).as_bytes()).unwrap_err().to_string();
    assert!(!e.contains(VALUE_MARKER_PART), "{e}");
    assert!(Snapshot::from_bytes(br#"["CycloneDX", "1.6"]"#).is_err());
    let e = Snapshot::from_bytes(b"{\"schema_version\": \"9\\u001b[2J\", \"subject\": \"\", \"generated\": \"\", \"findings\": []}");
    let e = e.unwrap_err().to_string();
    assert!(e.contains("unsupported schema_version: this AegisQ reads"), "{e}");
    assert!(!e.contains('9'), "{e}");
}

/// U78-F11: two components or paths that differ have two identities, however
/// the fields are cut and whatever is replaced for display.
#[test]
fn best_effort_identities_do_not_run_into_each_other() {
    let one = |bom_ref: &str, name: &str, path: &str| {
        foreign(json!([{"type": "cryptographic-asset", "bom-ref": bom_ref, "name": name, "cryptoProperties": {"assetType": "algorithm"},
            "evidence": {"occurrences": [{"location": path}]}}]))
    };
    let long = "d/".repeat(600);
    for (a, b) in [
        (one("x", "RSA-2048", "rsa-3072|new.py"), one("x|rsa-2048", "RSA-3072", "new.py")),
        (one("x", "RSA-2048", &format!("{long}a.py")), one("x", "RSA-2048", &format!("{long}b.py"))),
        (one(&format!("{long}a"), "RSA-2048", "a.py"), one(&format!("{long}b"), "RSA-2048", "a.py")),
        (one("x", "RSA-2048", "a\tb"), one("x", "RSA-2048", "a\nb")),
    ] {
        let d = diff::diff(&a, &b, false);
        assert_eq!((d.count(Change::New), d.count(Change::Resolved)), (1, 1), "{:?} {:?}", a.findings[0].finding, b.findings[0].finding);
        assert_eq!(diff::diff(&a, &a, false).count(Change::Unchanged), 1);
    }
}

/// U78-F1: a CBOM of AegisQ says whether its scan was complete, as the
/// native report does.
#[test]
fn coverage_travels_in_the_cbom() {
    use aegisq_report::{Coverage, CoverageItem, Scope};
    // As `aegisq scan` writes it.
    let statement = "every file under the scan target, dependency and build directories included (not entered without \
                     --include-vendored), except: Terraform state (without --include-tfstate); version-control and tool-cache \
                     directories; links. Analysed with the rules for source in Go, Python and the configuration, manifest formats \
                     AegisQ reads.";
    let languages_with_rules = vec!["Go".into(), "Python".into()];
    let scope = Scope {
        statement: statement.into(),
        syntax_analysis: true,
        languages_with_rules,
        target: Some(aegisq_policy::evidence::TargetKind::Directory),
        target_path: Some("services/pay".into()),
        kms_exports: Some(2),
        ..Scope::default()
    };
    let failure = CoverageItem { kind: "oversized".into(), count: 1, detail: "1 file over the size limit".into(), declared_by: None };
    for (failures, complete) in [(vec![], true), (vec![failure], false)] {
        let r = report().with_coverage(Coverage::new(scope.clone(), failures, vec![]));
        let (json, cbom) = (native(&r), read_cbom(&cbom_bytes(&r)));
        assert_eq!(json.coverage, cbom.coverage);
        assert_eq!(cbom.coverage.as_ref().unwrap().complete, complete);
        let d = diff::diff(&json, &cbom, false);
        assert_eq!((d.before.coverage_complete, d.is_inconclusive()), (Some(complete), !complete));
        assert_eq!(d.warnings.len(), if complete { 0 } else { 2 }, "{:?}", d.warnings);
        if !complete {
            assert!(d.warnings.iter().all(|w| w.contains("inconclusive: 1 file over the size limit.")), "{:?}", d.warnings);
        }
    }
    assert_eq!(read_cbom(&cbom_bytes(&report())).coverage, None);
    // Anything but `true` is not complete.
    let mut doc: Value = serde_json::from_slice(&cbom_bytes(&report())).unwrap();
    doc["metadata"]["properties"].as_array_mut().unwrap().push(json!({"name": "aegisq:coverage.complete", "value": "yes"}));
    assert!(!read_cbom(&serde_json::to_vec(&doc).unwrap()).coverage.unwrap().complete);
}

const RULES: &str = r#"
schema_version = 1
[[rule]]
id = "no-weak-digest-or-cipher"
description = "No MD5, SHA-1, RC4 or DES."
action = "deny"
severity = "high"
match.family = ["md5", "sha1", "rc4", "des", "triple-des"]
"#;

/// The states of [`RULES`] with `more` over the findings of `s`.
fn states(s: &Snapshot, more: &str) -> Vec<rules::State> {
    let as_of = rules::parse_date("2027-01-01").unwrap();
    let e = rules::evaluate(&rule_set(&format!("{RULES}{more}")), &s.findings, as_of).unwrap();
    e.entries.iter().map(|e| e.state).collect()
}

/// U78b-2: a rule on a family matches every algorithm that a name or an OID
/// gives, not only the first.
#[test]
fn a_rule_matches_every_algorithm_a_name_or_an_oid_gives() {
    use rules::State::*;
    for name in [
        "SHA1withRSA",
        "MD5withRSA",
        "RSA-OAEP-SHA1",
        "sha1WithRSAEncryption",
        "ecdsa-with-SHA1",
        "RSA-SHA1",
        "TLS_RSA_WITH_RC4_128_MD5",
        "PBEWithMD5AndDES",
        "SHA-256, MD5",
    ] {
        assert_eq!(states(&foreign(json!([algorithm_asset(name, None, None)])), ""), [Violation], "{name}");
    }
    // The OID says it, whatever the name says.
    for name in ["RSA", "RSA-2048", "SHA-256", "Signature A"] {
        let s = foreign(json!([algorithm_asset(name, None, Some("1.2.840.113549.1.1.5"))]));
        assert_eq!(states(&s, ""), [Violation], "{name}");
    }
    for name in ["SHA256withRSA", "RSA-2048", "AES-256-GCM"] {
        assert_eq!(states(&foreign(json!([algorithm_asset(name, None, None)])), ""), [], "{name}");
    }
    // The signature of a certificate, and what a protocol offers.
    let algorithm =
        json!({"type": "cryptographic-asset", "bom-ref": "x", "name": "SHA1withRSA", "cryptoProperties": {"assetType": "algorithm"}});
    let with = |c: Value| foreign(json!([algorithm.clone(), c]));
    let cert = json!({"assetType": "certificate", "certificateProperties": {"signatureAlgorithmRef": "x"}});
    assert_eq!(states(&with(asset("c", "c", cert)), ""), [Violation]);
    let tls =
        json!({"assetType": "protocol", "protocolProperties": {"type": "tls", "cipherSuites": [{"name": "TLS_RSA_WITH_RC4_128_MD5"}]}});
    // Nothing refers to `x` here, so it is a finding as well (V11-2).
    assert_eq!(states(&with(asset("p", "p", tls)), ""), [Violation, Violation]);
    let tls = json!({"assetType": "protocol", "protocolProperties": {"type": "tls", "cryptoRefArray": ["x"]}});
    assert_eq!(states(&with(asset("p", "p", tls)), ""), [Violation]);
}

/// U78b-2: a waiver exempts a finding only when it covers everything that is
/// recognised in it, not when it names one part.
#[test]
fn a_waiver_covers_every_algorithm_of_a_finding() {
    use rules::State::*;
    let s = foreign(json!([algorithm_asset("SHA1withRSA", None, None)]));
    let waive = |matcher: &str| format!("[[rule]]\nid = \"w\"\ndescription = \"exempt\"\naction = \"waive\"\n{matcher}\n");
    assert_eq!(states(&s, &waive(r#"match.family = ["rsa"]"#)), [Violation]);
    assert_eq!(states(&s, &waive(r#"match.family = ["sha1"]"#)), [Violation], "it does not name the algorithm itself");
    assert_eq!(states(&s, &waive(r#"match.algorithm = ["*RSA*"]"#)), [Violation]);
    assert_eq!(states(&s, &waive(r#"match.family = ["rsa", "sha1"]"#)), [Waived]);
    assert_eq!(states(&s, &waive(r#"match.algorithm = ["*RSA*", "SHA-1"]"#)), [Waived]);
    assert_eq!(states(&s, &waive(r#"match.algorithm = ["SHA1withRSA"]"#)), [Waived], "the name in full");
    // What only the OID says is not in the name.
    let sha1 = foreign(json!([algorithm_asset("RSA-2048", None, Some("1.2.840.113549.1.1.5"))]));
    assert_eq!(states(&sha1, &waive(r#"match.algorithm = ["RSA-2048"]"#)), [Violation]);
    assert_eq!(states(&sha1, &waive(r#"match.algorithm = ["RSA-2048", "SHA-1"]"#)), [Waived]);
    assert_eq!(states(&s, &waive(r#"paths = ["*.py"]"#)), [Waived]);
    // Another spelling of the same algorithm is no second one.
    let s = foreign(json!([algorithm_asset("SHA1", None, None)]));
    assert_eq!(states(&s, &waive(r#"match.algorithm = ["sha1"]"#)), [Waived]);
    // The recognised spelling is for deny rules: a waiver is no wider than it was.
    assert_eq!(states(&s, &waive(r#"match.algorithm = ["SHA-1"]"#)), [Violation]);
}

/// U78b-7: a property that is not understood, or does not fit the name,
/// never leaves the status of the name.
#[test]
fn a_property_that_does_not_fit_is_never_safe() {
    use QuantumStatus::*;
    let of = |name: &str, props: Value| {
        let s = foreign(json!([asset("a", name, json!({"assetType": "algorithm", "algorithmProperties": props}))]));
        s.findings[0].assessment.status
    };
    for (name, props, want) in [
        ("AES-256", json!({"parameterSetIdentifier": "3DES"}), ClassicallyBroken),
        ("AES-256", json!({"mode": "ecb"}), ClassicallyBroken),
        ("AES-256-GCM", json!({"mode": "ecb"}), ClassicallyBroken),
        ("AES-256-GCM", json!({"mode": "cbc"}), Unknown),
        ("AES-256", json!({"classicalSecurityLevel": 40}), Unknown),
        ("AES-256", json!({"parameterSetIdentifier": "128"}), Unknown),
        ("AES-256", json!({"parameterSetIdentifier": "56"}), Unknown),
        ("AES-256", json!({"parameterSetIdentifier": "strong"}), Unknown),
        ("AES-256", json!({"nistQuantumSecurityLevel": 0}), Unknown),
        ("AES-256", json!({"curve": "P-256"}), QuantumVulnerable),
        ("ML-KEM-768", json!({"curve": "secp256r1"}), QuantumVulnerable),
        ("ML-KEM-768", json!({"parameterSetIdentifier": "512"}), Unknown),
        ("ML-KEM-768", json!({"mode": "gcm"}), Unknown),
        ("RSA", json!({"parameterSetIdentifier": "1024"}), ClassicallyBroken),
        ("ECDSA", json!({"curve": "secp192r1"}), ClassicallyBroken),
        // Never better than the name.
        ("AES", json!({"parameterSetIdentifier": "256"}), Unknown),
        ("payload", json!({"parameterSetIdentifier": "AES-256"}), Unknown),
        // What fits changes nothing.
        (
            "AES-256",
            json!({"parameterSetIdentifier": "256", "classicalSecurityLevel": 256, "mode": "gcm", "nistQuantumSecurityLevel": 5}),
            QuantumResistant,
        ),
        ("AES-256-GCM", json!({"parameterSetIdentifier": "256", "mode": "gcm", "classicalSecurityLevel": 128}), QuantumResistant),
        ("AES-256", json!({"mode": "other"}), QuantumResistant),
        ("ML-KEM-768", json!({"parameterSetIdentifier": "768"}), QuantumResistant),
        ("ML-KEM-768", json!({"parameterSetIdentifier": "ML-KEM-768"}), QuantumResistant),
        ("SLH-DSA", json!({"parameterSetIdentifier": "SHA2-128s"}), QuantumResistant),
        ("SLH-DSA-SHA2-128s", json!({"parameterSetIdentifier": "SHA2-128s"}), QuantumResistant),
        ("SHA384", json!({"parameterSetIdentifier": "384", "classicalSecurityLevel": 192}), QuantumResistant),
        ("HMAC-SHA-256", json!({"parameterSetIdentifier": "256"}), QuantumResistant),
        ("X25519MLKEM768", json!({"curve": "x25519", "parameterSetIdentifier": "768"}), Hybrid),
        ("ECDSA", json!({"curve": "nist/P-256"}), QuantumVulnerable),
        ("RSA-PSS-SHA-256", json!({"parameterSetIdentifier": "3072"}), QuantumVulnerable),
    ] {
        assert_eq!(of(name, props.clone()), want, "{name} {props}");
    }
    // The family of the property that decides leads.
    let s = foreign(json!([asset(
        "a",
        "AES-256",
        json!({"assetType": "algorithm", "algorithmProperties": {"parameterSetIdentifier": "3DES"}})
    )]));
    assert_eq!(states(&s, ""), [rules::State::Violation]);
}

/// U78b-7: what a protocol gives and AegisQ does not understand is unknown.
#[test]
fn a_protocol_is_read_by_everything_it_says() {
    use QuantumStatus::*;
    let algorithm = |r: &str, name: &str| json!({"type": "cryptographic-asset", "bom-ref": r, "name": name, "cryptoProperties": {"assetType": "algorithm"}});
    let session = json!({"type": "cryptographic-asset", "bom-ref": "session", "name": "session key", "cryptoProperties": {
        "assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "secret-key", "algorithmRef": "des"}}});
    let nonce = json!({"type": "cryptographic-asset", "bom-ref": "nonce", "name": "n", "cryptoProperties": {
        "assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "nonce"}}});
    let of = |name: &str, mut p: Value| {
        let refs = p["cryptoRefArray"].as_array().cloned().unwrap_or_default();
        p["cryptoRefArray"] = json!([vec![json!("mlkem")], refs].concat());
        let c = asset("p", name, json!({"assetType": "protocol", "protocolProperties": p}));
        status_of(&foreign(json!([algorithm("mlkem", "ML-KEM-768"), algorithm("des", "DES"), session, nonce, c])), "p")
    };
    for (name, p, want) in [
        ("p", json!({"type": "tls", "cipherSuites": [{"identifiers": ["0x00", "0x05"]}]}), Unknown),
        ("p", json!({"type": "tls", "cipherSuites": [{"name": "", "identifiers": ["0x00", "0x05"]}]}), Unknown),
        ("p", json!({"type": "tls", "cipherSuites": [{}]}), Unknown),
        ("p", json!({"type": "tls", "version": "1.0, 1.3"}), ClassicallyBroken),
        ("p", json!({"type": "tls", "version": "1.0-1.3"}), ClassicallyBroken),
        ("p", json!({"type": "tls", "version": "1.0\u{2013}1.3"}), ClassicallyBroken),
        ("p", json!({"type": "tls", "version": "1.3 (1.0)"}), ClassicallyBroken),
        ("p", json!({"type": "tls", "version": "1.0.0"}), ClassicallyBroken),
        ("p", json!({"type": "tls", "version": "TLSv1"}), ClassicallyBroken),
        ("p", json!({"type": "tls", "version": "legacy1.0"}), ClassicallyBroken),
        ("p", json!({"type": "tls", "version": "<= 1.2"}), Unknown),
        ("p", json!({"type": "tls", "version": "1.2 and below"}), Unknown),
        ("p", json!({"type": "tls", "version": "any"}), Unknown),
        ("p", json!({"type": "tls", "version": "0x0301"}), Unknown),
        ("p", json!({"type": "tlsv1", "version": "1.0"}), ClassicallyBroken),
        ("p", json!({"type": "tlsv1"}), ClassicallyBroken),
        ("p", json!({"type": "tlsv1.3"}), Hybrid),
        ("p", json!({"type": "ssl"}), ClassicallyBroken),
        ("p", json!({"type": "quic"}), Unknown),
        ("TLSv1.0", json!({"type": "tls"}), ClassicallyBroken),
        ("TLS 1.3, 1.1 listener", json!({"type": "tls", "version": "1.3"}), ClassicallyBroken),
        ("SSL 3.0", json!({"type": "tls"}), ClassicallyBroken),
        ("p", json!({"type": "tls", "cryptoRefArray": ["session"]}), ClassicallyBroken),
        ("p", json!({"type": "ssh", "version": "SSH-1.99"}), ClassicallyBroken),
        ("p", json!({"type": "ssh", "version": "3"}), Unknown),
        // Understood.
        ("TLS 1.3 listener", json!({"type": "tls", "version": "1.2, 1.3"}), Hybrid),
        ("p", json!({"type": "tls", "version": "TLSv1_2"}), Hybrid),
        ("p", json!({"type": "tls", "version": "TLSv1.2 TLSv1.3"}), Hybrid),
        ("p", json!({"type": "tls", "version": "1.2-1.3"}), Hybrid),
        ("p", json!({"type": "tls", "version": "1.3.0", "cryptoRefArray": ["nonce"]}), Hybrid),
        ("OpenSSL 3.5 server", json!({"type": "ssh", "version": "SSH-2.0"}), Hybrid),
        ("ssl_protocols", json!({"type": "tls"}), Hybrid),
    ] {
        assert_eq!(of(name, p.clone()), want, "{name} {p}");
    }
}

/// U78b-8: a private key on a component that calls itself something else is
/// refused, not passed over.
#[test]
fn a_private_key_under_another_asset_type_is_refused() {
    for kind in ["algorithm", "certificate", "protocol"] {
        let c = asset("m", "m", json!({"assetType": kind, "relatedCryptoMaterialProperties": {"type": "private-key"}}));
        let e = Snapshot::from_bytes(&foreign_bytes(json!([c]))).expect_err(kind).to_string();
        assert!(e.contains("components[0] holds a private-key"), "{e}");
    }
}

/// U78b-9: components are read wherever CycloneDX has them.
#[test]
fn components_are_read_wherever_they_stand() {
    let key = private_key_component();
    let app = |more: Value| {
        let mut c = json!({"type": "application", "name": "app"});
        c.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        c
    };
    for (what, more) in [
        ("formulation", json!({"formulation": [{}, {"components": [key]}]})),
        ("variants", json!({"components": [app(json!({"pedigree": {"variants": [key]}}))]})),
        ("ancestors", json!({"components": [app(json!({"pedigree": {"ancestors": [app(json!({"components": [key]}))]}}))]})),
        ("descendants", json!({"metadata": {"component": app(json!({"pedigree": {"descendants": [key]}}))}})),
        ("tools", json!({"metadata": {"tools": {"components": [key]}}})),
        ("targets", json!({"declarations": {"targets": {"components": [key]}}})),
    ] {
        let mut doc = json!({"bomFormat": "CycloneDX", "specVersion": "1.6"});
        doc.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        assert_eq!(private_keys(&read_cbom(&serde_json::to_vec(&doc).unwrap())), 1, "{what}");
    }
    // A misspelt list is no list.
    for bad in ["Components", "component", "x-components"] {
        let doc = json!({"bomFormat": "CycloneDX", "specVersion": "1.6", bad: [private_key_component()]});
        let e = Snapshot::from_bytes(&serde_json::to_vec(&doc).unwrap()).expect_err(bad).to_string();
        assert!(e.contains("a field that the format does not define") && !e.contains(bad), "{e}");
    }
    // A part that calls itself incomplete.
    let with = |aggregate: &str| {
        let doc = json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "compositions": [{"aggregate": aggregate, "assemblies": ["x"]}]});
        Snapshot::from_bytes(&serde_json::to_vec(&doc).unwrap()).map_err(|e| e.to_string())
    };
    for aggregate in ["incomplete", "incomplete_third_party_only", "incomplete_first_party_opensource_only"] {
        assert_eq!(with(aggregate).unwrap().coverage.map(|c| c.complete), Some(false), "{aggregate}");
    }
    for aggregate in ["complete", "unknown", "not_specified"] {
        assert_eq!(with(aggregate).unwrap().coverage, None, "{aggregate}");
    }
    let e = with("Incomplete").unwrap_err();
    assert!(e.contains("compositions[0]") && !e.contains("Incomplete"), "{e}");
}

/// U78b-6: no message quotes what the CBOM says, in a field that is read
/// either.
#[test]
fn no_message_quotes_a_value() {
    let good: Value = serde_json::from_slice(&cbom_bytes(&report())).unwrap();
    let m = VALUE_MARKER;
    let mut docs: Vec<(&str, Value)> = Vec::new();
    let mut change = |what, f: &dyn Fn(&mut Value)| {
        let mut d = good.clone();
        f(&mut d);
        docs.push((what, d));
    };
    change("bomFormat", &|d| d["bomFormat"] = json!(m));
    change("specVersion", &|d| d["specVersion"] = json!(m));
    change("a top-level field", &|d| d[m] = json!(1));
    let push = |d: &mut Value, c: Value| d["components"].as_array_mut().unwrap().push(c);
    let crypto = json!({"assetType": "algorithm"});
    change("bom-ref", &|d| {
        push(d, json!({"type": "library", "name": "a", "bom-ref": m}));
        push(d, json!({"type": "library", "name": "b", "bom-ref": m}));
    });
    change("type", &|d| push(d, json!({"type": m, "name": m, "bom-ref": m, "cryptoProperties": crypto})));
    change("assetType", &|d| push(d, asset(m, m, json!({"assetType": m}))));
    change("material", &|d| {
        push(d, asset(m, m, json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": m}})))
    });
    change("no identity", &|d| push(d, asset(m, m, crypto.clone())));
    let identity = |f: &dyn Fn(&mut Value)| {
        let mut id = json!({"fingerprint": "00", "usage": "unknown", "priority": "low", "score": 1, "status": "unknown"});
        f(&mut id);
        let mut c = asset(m, m, crypto.clone());
        c["properties"] = json!([{"name": "aegisq:occurrenceIdentity", "value": id.to_string()}]);
        c
    };
    for field in ["fingerprint", "usage", "priority", "status", "score"] {
        change(field, &|d| push(d, identity(&|id| id[field] = json!(m))));
    }
    change("count", &|d| {
        let mut c = identity(&|_| {});
        c["evidence"]["occurrences"].as_array_mut().unwrap().push(json!({"location": m}));
        push(d, c)
    });
    change("twice", &|d| {
        push(d, identity(&|_| {}));
        let mut c = identity(&|_| {});
        c["bom-ref"] = json!("other");
        push(d, c)
    });
    let mut notes = 0;
    change("unused", &|d| push(d, json!({"type": "cryptographic-asset", "name": m, "bom-ref": m, "cryptoProperties": crypto})));
    for (what, d) in docs {
        let said = match Snapshot::from_bytes(&serde_json::to_vec(&d).unwrap()) {
            Err(e) => e.to_string(),
            Ok(s) => {
                notes += 1;
                assert!(!s.notes.is_empty(), "{what}");
                s.notes.join(" ")
            }
        };
        assert!(!said.contains(VALUE_MARKER_PART), "{what}: {said}");
    }
    assert_eq!(notes, 1);
}

/// An OID is what it is written as: `+46` and `046` are no arcs.
#[test]
fn an_arc_with_a_sign_or_a_zero_names_nothing() {
    let status = |arc: &str| {
        let oid = format!("2.16.840.1.101.3.4.1.{arc}");
        status_of(&foreign(json!([algorithm_asset("AES-256-GCM", Some("ae"), Some(&oid))])), "a")
    };
    assert_eq!(status("46"), QuantumStatus::QuantumResistant);
    assert_eq!((status("+46"), status("046")), (QuantumStatus::Unknown, QuantumStatus::Unknown));
}

/// `c` without its occurrences.
fn nowhere(mut c: Value) -> Value {
    c.as_object_mut().unwrap().remove("evidence");
    c
}

/// V11-2, V8-3: `evidence.occurrences` is optional, and a CBOM without it
/// passed every rule. An asset without a place is a finding without one.
#[test]
fn an_asset_without_an_occurrence_is_a_finding() {
    use rules::State::*;
    let md5 = || nowhere(algorithm_asset("MD5", None, None));
    let s = foreign(json!([md5()]));
    assert_eq!(states(&s, ""), [Violation]);
    let f = &s.findings[0];
    assert_eq!((f.finding.location.path.as_str(), f.finding.location.line), ("bom-ref:a", None));
    assert!(s.notes.iter().any(|n| n.contains("1 cryptographic asset(s)") && n.contains("components[0]")), "{:?}", s.notes);
    // A deny rule by path is about files, so it says nothing of it.
    let everywhere =
        nowhere(asset("c", "leaf", json!({"assetType": "certificate", "certificateProperties": {"signatureAlgorithmRef": "gone"}})));
    let s = foreign(json!([everywhere]));
    assert_eq!((s.findings.len(), s.findings[0].assessment.status), (1, QuantumStatus::Unknown));
    // The first few are named, and all are findings.
    let many: Vec<Value> = (0..9).map(|i| nowhere(asset(&format!("a{i}"), "MD5", json!({"assetType": "algorithm"})))).collect();
    let s = foreign(json!(many));
    assert_eq!(states(&s, "").len(), 9);
    assert!(s.notes.iter().any(|n| n.contains("components[4], ...") && !n.contains("components[5]")), "{:?}", s.notes);
    // What is left out is named too.
    let key = asset("k", "k", json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "key"}}));
    let s = foreign(json!([md5(), key]));
    assert!(s.notes.iter().any(|n| n.contains("not compared: 1") && n.contains("components[1]")), "{:?}", s.notes);
}

/// V8-3: the type says that it is a cryptographic asset, and its name which.
#[test]
fn an_asset_without_crypto_properties_is_classified_by_its_name() {
    let bare = |name: &str| {
        let mut c = algorithm_asset(name, None, None);
        c.as_object_mut().unwrap().remove("cryptoProperties");
        c
    };
    for (name, want) in [
        ("MD5", QuantumStatus::ClassicallyBroken),
        ("RSA-1024", QuantumStatus::ClassicallyBroken),
        ("RSA-2048", QuantumStatus::QuantumVulnerable),
        ("server key", QuantumStatus::Unknown),
    ] {
        for c in [bare(name), nowhere(bare(name))] {
            let s = foreign(json!([c]));
            assert_eq!((s.findings.len(), s.findings[0].assessment.status), (1, want), "{name}");
        }
    }
    // A reference to it is a reference to that algorithm.
    let tls = json!({"assetType": "protocol", "protocolProperties": {"type": "tls", "cryptoRefArray": ["a"]}});
    let s = foreign(json!([nowhere(bare("MD5")), asset("p", "p", tls)]));
    assert_eq!((s.findings.len(), status_of(&s, "p")), (1, QuantumStatus::ClassicallyBroken));
}

/// A part of another finding is not a second one, and nothing covers itself.
#[test]
fn a_component_that_another_finding_holds_is_listed_once() {
    let algorithm = |r: &str, name: &str| nowhere(asset(r, name, json!({"assetType": "algorithm"})));
    let material = |r: &str, kind: &str, of: &str| {
        let m = json!({"type": kind, "algorithmRef": of});
        nowhere(asset(r, r, json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": m})))
    };
    let certificate = |r: &str, key: &str| {
        let c = json!({"signatureAlgorithmRef": "sig", "subjectPublicKeyRef": key});
        asset(r, r, json!({"assetType": "certificate", "certificateProperties": c}))
    };
    let names = |components: Value| {
        let mut v: Vec<String> = foreign(components).findings.iter().map(|f| f.finding.name()).collect();
        v.sort();
        v
    };
    let parts = json!([
        algorithm("sig", "SHA1withRSA"),
        algorithm("rsa", "RSA-2048"),
        material("key", "public-key", "rsa"),
        certificate("c", "key")
    ]);
    assert_eq!(names(parts), ["certificate c"]);
    // A private key stays a finding of its own.
    let parts =
        json!([algorithm("sig", "RSA"), algorithm("rsa", "RSA-2048"), material("key", "private-key", "rsa"), certificate("c", "key")]);
    assert_eq!(names(parts), ["certificate c", "private key (format not given)"]);
    // A secret key is no finding, so what it refers to is one.
    assert_eq!(names(json!([algorithm("des", "DES"), material("s", "secret-key", "des")])), ["DES"]);
    // Two protocols that name each other are both there.
    let tls = |r: &str, other: &str| {
        nowhere(asset(r, r, json!({"assetType": "protocol", "protocolProperties": {"type": "tls", "cryptoRefArray": [other]}})))
    };
    assert_eq!(names(json!([tls("a", "b"), tls("b", "a")])).len(), 2);
    // In a CBOM that identifies its occurrences, too.
    let mut doc: Value = serde_json::from_slice(&cbom_bytes(&report())).unwrap();
    let before = read_cbom(&serde_json::to_vec(&doc).unwrap()).findings.len();
    let more = doc["components"].as_array_mut().unwrap();
    more.extend([algorithm("sig", "SHA1withRSA"), algorithm("alone", "MD5"), certificate("c", "alone")].map(nowhere));
    let s = read_cbom(&serde_json::to_vec(&doc).unwrap());
    assert_eq!(s.findings.len(), before + 1, "{:?}", s.notes);
}

/// V8-3: a finding is not resolved while the later CBOM still has its
/// component, without saying where.
#[test]
fn a_component_that_lost_its_occurrences_is_not_resolved() {
    let md5 = |r: &str| asset(r, "MD5", json!({"assetType": "algorithm"}));
    let twice = |mut c: Value| {
        c["evidence"]["occurrences"].as_array_mut().unwrap().push(json!({"location": "other.py", "line": 7}));
        c
    };
    let counts = |before: Value, after: Value| {
        let d = diff::diff(&foreign(before), &foreign(after), true);
        let warned = d.warnings.iter().any(|w| w.contains("not counted as resolved"));
        ([Change::New, Change::Resolved, Change::Unchanged].map(|c| d.count(c)), warned)
    };
    assert_eq!(counts(json!([md5("a")]), json!([nowhere(md5("a"))])), ([0, 0, 1], false));
    assert_eq!(counts(json!([nowhere(md5("a"))]), json!([md5("a")])), ([0, 0, 1], false));
    assert_eq!(counts(json!([twice(md5("a"))]), json!([nowhere(md5("a"))])), ([0, 0, 1], true));
    assert_eq!(counts(json!([nowhere(md5("a"))]), json!([twice(md5("a"))])), ([1, 0, 1], false));
    // It is there as something that is not compared.
    let key = asset("a", "MD5", json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "key"}}));
    assert_eq!(counts(json!([md5("a")]), json!([key])), ([0, 0, 0], true));
    // As part of a protocol.
    let tls = json!({"assetType": "protocol", "protocolProperties": {"type": "tls", "cryptoRefArray": ["a"]}});
    assert_eq!(counts(json!([md5("a")]), json!([nowhere(md5("a")), asset("p", "p", tls)])), ([1, 0, 0], true));
    // Gone, moved to another file, or another algorithm: resolved.
    assert_eq!(counts(json!([md5("a")]), json!([])), ([0, 1, 0], false));
    assert_eq!(counts(json!([md5("a")]), json!([md5("b")])), ([1, 1, 0], false));
    let sha = nowhere(asset("a", "SHA-256", json!({"assetType": "algorithm"})));
    assert_eq!(counts(json!([md5("a")]), json!([sha])), ([1, 1, 0], false));
    let mut moved = md5("a");
    moved["evidence"]["occurrences"][0]["location"] = json!("moved.py");
    assert_eq!(counts(json!([md5("a")]), json!([moved])), ([1, 1, 0], false));
}

/// V8-2: the size of a key and the security level count like the name, and
/// the worst of them decides.
#[test]
fn the_size_of_a_key_counts() {
    use QuantumStatus::*;
    let algorithm = |name: &str| asset("a", name, json!({"assetType": "algorithm"}));
    let key = |kind: &str, size: Value| {
        let m = json!({"type": kind, "algorithmRef": "a", "size": size});
        asset("k", "k", json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": m}))
    };
    let certificate = asset("c", "c", json!({"assetType": "certificate", "certificateProperties": {"subjectPublicKeyRef": "k"}}));
    let protocol = asset("p", "p", json!({"assetType": "protocol", "protocolProperties": {"type": "tls", "cryptoRefArray": ["k"]}}));
    for (name, size, want, called) in [
        ("RSA", 1024, ClassicallyBroken, "RSA-1024"),
        ("RSA", 512, ClassicallyBroken, "RSA-512"),
        ("RSA", 2047, ClassicallyBroken, "RSA-2047"),
        ("RSA", 2048, QuantumVulnerable, "RSA-2048"),
        ("RSA-2048", 1024, ClassicallyBroken, "RSA-1024"),
        ("RSA-1024", 4096, ClassicallyBroken, "RSA-1024"),
        ("RSA-2048", 2048, QuantumVulnerable, "RSA-2048"),
        ("SHA256withRSA", 1024, ClassicallyBroken, "SHA256withRSA"),
        ("DH", 1024, ClassicallyBroken, "FFDH-1024"),
        ("DSA", 1024, ClassicallyBroken, "DSA-1024"),
        ("ECDSA", 192, ClassicallyBroken, "ECDSA"),
        ("EC", 160, ClassicallyBroken, "EC"),
        ("ECDSA-P256", 192, ClassicallyBroken, "ECDSA-P256"),
        ("ECDSA", 224, QuantumVulnerable, "ECDSA"),
        ("ECDSA-P256", 256, QuantumVulnerable, "ECDSA-P256"),
        ("Ed25519", 256, QuantumVulnerable, "Ed25519"),
        ("ML-KEM-768", 9472, QuantumResistant, "ML-KEM-768"),
        // No size, or none that can be read.
        ("RSA", 0, QuantumVulnerable, "RSA"),
    ] {
        let s = foreign(json!([algorithm(name), key("public-key", json!(size)), certificate, protocol]));
        assert_eq!(status_of(&s, "k"), want, "{name} {size}");
        // Nothing says who signed the certificate, so at best it is unknown.
        assert_eq!(status_of(&s, "c"), if want == QuantumResistant { Unknown } else { want }, "{name} {size} in a certificate");
        let of = |f: &&aegisq_policy::AssessedFinding| f.finding.name().starts_with("public key");
        let f = s.findings.iter().find(of).unwrap();
        assert_eq!(f.finding.algorithm.as_ref().unwrap().name, called, "{name} {size}");
        assert_eq!(status_of(&s, "p") == ClassicallyBroken, want == ClassicallyBroken, "{name} {size} in a protocol");
        let private = foreign(json!([algorithm(name), key("private-key", json!(size))]));
        assert_eq!(status_of(&private, "k"), want, "{name} {size} private");
    }
    // The strength that the algorithm itself gives.
    let level = |name: &str, bits: u32| {
        let props = json!({"assetType": "algorithm", "algorithmProperties": {"classicalSecurityLevel": bits}});
        foreign(json!([asset("a", name, props)])).findings[0].assessment.status
    };
    for (name, bits, want) in [
        ("RSA", 80, ClassicallyBroken),
        ("RSA-3072", 80, ClassicallyBroken),
        ("RSA", 111, ClassicallyBroken),
        ("RSA", 112, QuantumVulnerable),
        ("DH", 80, ClassicallyBroken),
        ("ECDH", 80, ClassicallyBroken),
        ("ECDSA-P256", 96, ClassicallyBroken),
        ("AES-256", 80, Unknown),
    ] {
        assert_eq!(level(name, bits), want, "{name} {bits}");
    }
    // One `bom-ref`, and the key behind it got weaker: a regression.
    let with = |size: u32| foreign(json!([algorithm("RSA"), key("public-key", json!(size))]));
    let d = diff::diff(&with(2048), &with(512), false);
    assert_eq!(d.regressions_at_or_above(aegisq_policy::Priority::High), 1, "{:#?}", d.entries);
}

/// V8-5: a scan of AegisQ that found nothing has no occurrence to identify,
/// and is no other tool's.
#[test]
fn a_clean_cbom_of_aegisq_is_its_own() {
    let policy = Policy::default();
    let r = Report::new("s".into(), "t".into(), &policy, None, assess_all(vec![], &policy), json!({}), vec![]);
    let s = read_cbom(&cbom_bytes(&r));
    assert!(!s.best_effort && s.findings.is_empty() && s.notes.is_empty(), "{:?}", s.notes);
    assert!(foreign(json!([])).best_effort, "of another tool");
    // The name alone is not enough when there are occurrences.
    let mut doc: Value = serde_json::from_slice(&cbom_bytes(&r)).unwrap();
    doc["components"] = json!([algorithm_asset("MD5", None, None)]);
    let s = read_cbom(&serde_json::to_vec(&doc).unwrap());
    assert!(s.best_effort && s.findings.len() == 1);
    // And an asset without an occurrence is a finding there too.
    doc["components"] = json!([nowhere(algorithm_asset("MD5", None, None))]);
    assert_eq!(read_cbom(&serde_json::to_vec(&doc).unwrap()).findings.len(), 1);
}

// ---------------------------------------------------------------------------
// The review of the ninth candidate (2026-12-25)

/// A component with these `algorithmProperties`.
fn with_fields(r: &str, name: &str, set: Option<&str>, curve: Option<&str>, mode: Option<&str>) -> Value {
    let mut p = json!({});
    for (key, value) in [("parameterSetIdentifier", set), ("curve", curve), ("mode", mode)] {
        if let Some(v) = value {
            p[key] = json!(v);
        }
    }
    asset(r, name, json!({"assetType": "algorithm", "algorithmProperties": p}))
}

/// GX-1: other tools give the size, the curve and the mode beside the name.
/// Every rule of the shipped policies says the same of both forms.
#[test]
fn a_rule_sees_what_stands_beside_the_name() {
    let forms = [
        (with_fields("a", "AES", Some("128"), None, Some("gcm")), "AES-128-GCM"),
        (with_fields("a", "AES", Some("192"), None, None), "AES-192"),
        (with_fields("a", "AES", Some("256"), None, Some("gcm")), "AES-256-GCM"),
        (with_fields("a", "aes", Some("128"), None, Some("other")), "AES-128"),
        (with_fields("a", "ML-KEM", Some("512"), None, None), "ML-KEM-512"),
        (with_fields("a", "ML-KEM", Some("1024"), None, None), "ML-KEM-1024"),
        (with_fields("a", "MLKEM", Some("ML-KEM-768"), None, None), "ML-KEM-768"),
        (with_fields("a", "ML-DSA", Some("44"), None, None), "ML-DSA-44"),
        (with_fields("a", "ML-DSA", Some("87"), None, None), "ML-DSA-87"),
        (with_fields("a", "SHA-2", Some("256"), None, None), "SHA-256"),
        (with_fields("a", "SHA-2", Some("384"), None, None), "SHA-384"),
        (with_fields("a", "SHA-3", Some("256"), None, None), "SHA3-256"),
        (with_fields("a", "SLH-DSA", Some("SHA2-128s"), None, None), "SLH-DSA-SHA2-128s"),
        (with_fields("a", "RSA", Some("1024"), None, None), "RSA-1024"),
        (with_fields("a", "RSA", Some("3072"), None, None), "RSA-3072"),
        (with_fields("a", "DSA", Some("1024"), None, None), "DSA-1024"),
        (with_fields("a", "DH", Some("1024"), None, None), "DH-1024"),
        (with_fields("a", "ECDSA", None, Some("P-256"), None), "ECDSA-P256"),
        (with_fields("a", "ECDSA", None, Some("nist/P-256"), None), "ECDSA-P256"),
        (with_fields("a", "ECDH", None, Some("secp112r1"), None), "ECDH-secp112r1"),
    ];
    let as_of = rules::parse_date("2040-01-01").unwrap();
    for file in ["cnsa-2.0.toml", "eu-pqc-roadmap.toml", "nist-ir-8547.toml"] {
        let set = RuleSet::from_bytes(&std::fs::read(repo().join("examples/policies").join(file)).unwrap()).unwrap();
        let rules_of = |s: &Snapshot| {
            let e = rules::evaluate(&set, &s.findings, as_of).unwrap();
            let mut v: Vec<(String, rules::State)> = e.entries.iter().map(|e| (e.rule_id.to_string(), e.state)).collect();
            v.sort_by(|a, b| a.0.cmp(&b.0));
            v
        };
        for (fields, name) in &forms {
            let named = rules_of(&foreign(json!([algorithm_asset(name, None, None)])));
            assert_eq!(rules_of(&foreign(json!([fields]))), named, "{file}: {name} {fields}");
        }
        // The one where the name alone decided.
        if file == "cnsa-2.0.toml" {
            for (i, denied) in [(0, true), (1, true), (2, false), (4, true), (5, false), (7, true), (9, true), (10, false)] {
                assert_eq!(!rules_of(&foreign(json!([forms[i].0]))).is_empty(), denied, "{}", forms[i].1);
            }
        }
    }
    // What a rule of one's own says, and what it must not say.
    for (pattern, c, want) in [
        ("RSA-1024", with_fields("a", "RSA", Some("1024"), None, None), true),
        ("*ECB", with_fields("a", "AES", Some("128"), None, Some("ecb")), true),
        ("AES-128*", with_fields("a", "AES", Some("128"), None, Some("cbc")), true),
        ("*secp112r1", with_fields("a", "ECDSA", None, Some("secp112r1"), None), true),
        ("RSA-1024", with_fields("a", "RSA-4096", Some("1024"), None, None), true),
        ("AES-128*", with_fields("a", "AES-256-GCM", Some("128"), None, None), true),
        ("AES-256*", with_fields("a", "AES-256-GCM", Some("128"), None, None), true),
        ("RSA", with_fields("a", "RSA", Some("1024"), None, None), true),
        ("RSA-1024", with_fields("a", "RSA", Some("2048"), None, None), false),
        ("AES-128*", with_fields("a", "AES", Some("256"), None, Some("gcm")), false),
        ("AES-128*", with_fields("a", "AES", Some("unknown"), None, None), false),
    ] {
        let rule = format!("schema_version = 1\n[[rule]]\nid = \"d\"\ndescription = \"d\"\naction = \"deny\"\nseverity = \"high\"\nmatch.algorithm = [\"{pattern}\"]\n");
        let e = rules::evaluate(&rule_set(&rule), &foreign(json!([c.clone()])).findings, as_of).unwrap();
        assert_eq!(!e.entries.is_empty(), want, "{pattern} {c}");
    }
}

/// GX-2: a waiver for one size, curve or mode is none for another.
#[test]
fn a_waiver_names_what_stands_beside_the_name() {
    use rules::State::*;
    let all = "schema_version = 1\n[[rule]]\nid = \"all\"\ndescription = \"d\"\naction = \"deny\"\nseverity = \"high\"\npaths = [\"**\"]\n";
    let state = |waived: &str, c: Value| {
        let text = format!("{all}[[rule]]\nid = \"w\"\ndescription = \"exempt\"\naction = \"waive\"\nmatch.algorithm = [{waived}]\n");
        let e = rules::evaluate(&rule_set(&text), &foreign(json!([c])).findings, rules::parse_date("2027-01-01").unwrap()).unwrap();
        e.entries[0].state
    };
    for (waived, name, set, curve, mode) in [
        ("\"RSA-4096\"", "RSA-4096", Some("1024"), None, None),
        ("\"RSA\"", "RSA", Some("1024"), None, None),
        ("\"ECDSA-P256\"", "ECDSA-P256", None, Some("secp112r1"), None),
        ("\"AES-256-GCM\"", "AES-256-GCM", None, None, Some("ecb")),
        ("\"AES-256*\"", "AES-256-GCM", Some("40"), None, None),
        ("\"ML-KEM-1024\"", "ML-KEM-1024", Some("512"), None, None),
        // What is not understood is named in full or not at all.
        ("\"RSA\"", "RSA", Some("frobnicate"), None, None),
    ] {
        assert_eq!(state(waived, with_fields("a", name, set, curve, mode)), Violation, "{waived} {name} {set:?} {curve:?} {mode:?}");
    }
    for (waived, name, set, curve, mode) in [
        ("\"RSA-1024\"", "RSA", Some("1024"), None, None),
        ("\"RSA-*\"", "RSA-4096", Some("1024"), None, None),
        ("\"RSA-4096\", \"RSA-1024\"", "RSA-4096", Some("1024"), None, None),
        ("\"RSA-4096\"", "RSA-4096", Some("4096"), None, None),
        ("\"RSA-4096\"", "RSA", Some("4096"), None, None),
        ("\"AES-256-GCM\"", "AES", Some("256"), None, Some("gcm")),
        ("\"AES-256-GCM\"", "AES-256-GCM", Some("256"), None, Some("gcm")),
        ("\"ECDSA-P256\"", "ECDSA-P256", None, Some("nist/P-256"), None),
        ("\"RSA\"", "RSA", None, None, None),
    ] {
        assert_eq!(state(waived, with_fields("a", name, set, curve, mode)), Waived, "{waived} {name} {set:?} {curve:?} {mode:?}");
    }
}

/// U68A-2, GX-3: a use at a new place is new, whatever other component of
/// that name has no place. With and without a `bom-ref`, in both orders, with
/// several equal ones.
#[test]
fn a_new_place_is_new_beside_a_component_without_one() {
    let bare = |mut c: Value| {
        c.as_object_mut().unwrap().remove("bom-ref");
        c
    };
    let place = |path: &str, line: usize| {
        let mut c = asset("r", "RSA-1024", json!({"assetType": "algorithm"}));
        c["evidence"]["occurrences"] = json!([{"location": path, "line": line}]);
        c
    };
    // Every order of two or three components, with or without `bom-ref`s
    // that are the same for the same position before and after.
    let orders = |list: Vec<Value>, refs: bool| -> Vec<Value> {
        let named: Vec<Value> = list
            .into_iter()
            .enumerate()
            .map(|(i, c)| {
                let mut c = bare(c);
                if refs {
                    c["bom-ref"] = json!(format!("ref-{i}"));
                }
                c
            })
            .collect();
        let mut back = named.clone();
        back.reverse();
        vec![Value::Array(named), Value::Array(back)]
    };
    let none = || nowhere(place("", 0));
    for refs in [false, true] {
        for (what, before, after, new) in [
            ("both have one without a place", vec![none(), place("old/a.c", 1)], vec![none(), place("src/evil.c", 3)], 1),
            ("only the earlier", vec![none(), place("old/a.c", 1)], vec![place("src/evil.c", 3), place("old/a.c", 1)], 1),
            ("two new", vec![none(), place("old/a.c", 1)], vec![none(), place("pay/new1.py", 3), place("pay/new2.py", 4)], 2),
            ("several equal", vec![none(), none(), place("old/a.c", 1)], vec![none(), none(), place("src/evil.c", 3)], 1),
            ("one more equal", vec![none(), place("old/a.c", 1)], vec![none(), place("old/a.c", 1), place("old/a.c", 9)], 1),
        ] {
            for b in orders(before, refs) {
                for a in orders(after.clone(), refs) {
                    let d = diff::diff(&foreign(b.clone()), &foreign(a.clone()), true);
                    // By `ref-0` the one without a place in the earlier CBOM
                    // is the one at a place in the later.
                    let same = usize::from(refs && what == "only the earlier");
                    assert_eq!(d.count(Change::New), new - same, "{what} {refs}\n{b}\n{a}\n{:#?}", d.entries);
                    let new_paths: Vec<&str> = d.entries.iter().filter(|e| e.change == Change::New).map(|e| e.location.as_str()).collect();
                    assert!(same == 1 || new_paths.iter().all(|p| !p.starts_with("old/") || what == "one more equal"), "{new_paths:?}");
                    // The old one is gone, or the report says why not.
                    let gone = d.count(Change::Resolved) > 0 || d.warnings.iter().any(|w| w.contains("not counted as resolved"));
                    assert!(gone || !what.starts_with("both") && !what.starts_with("two") && !what.starts_with("several"), "{what}");
                }
            }
        }
    }
    // One component, two places before, none and a new one after: the new
    // place is new, by its `bom-ref` too.
    let twice = |a: Value, b: Value| {
        let mut c = place("x", 1);
        c["evidence"]["occurrences"] = json!([a, b]);
        c
    };
    let old = json!({"location": "old/a.c", "line": 1});
    let nowhere_said = json!({"additionalContext": "somewhere"});
    let before = foreign(json!([twice(old.clone(), json!({"location": "old/b.c", "line": 1}))]));
    if let Ok(after) = Snapshot::from_bytes(&foreign_bytes(json!([twice(nowhere_said, json!({"location": "src/evil.c", "line": 3}))]))) {
        let d = diff::diff(&before, &after, true);
        assert!(d.entries.iter().any(|e| e.change == Change::New && e.location.starts_with("src/evil.c")), "{:#?}", d.entries);
    }
}

/// GX-4, V8-4: what a CBOM says beside the name got weaker.
#[test]
fn a_smaller_size_beside_the_name_is_worse() {
    let change = |before: Value, after: Value| {
        let d = diff::diff(&foreign(json!([before])), &foreign(json!([after])), true);
        assert_eq!(d.entries.len(), 1, "{:#?}", d.entries);
        (d.entries[0].change, d.entries[0].other_evidence)
    };
    let set = |name: &str, s: &str| with_fields("a", name, Some(s), None, None);
    for (name, more, less) in [("AES", "256", "192"), ("RSA", "4096", "2048"), ("ML-KEM", "1024", "512"), ("ML-DSA", "87", "65")] {
        assert_eq!(change(set(name, more), set(name, less)).0, Change::Worsened, "{name} {less}");
        assert_eq!(change(set(name, less), set(name, more)), (Change::Unchanged, true), "{name} {more}");
        assert_eq!(change(set(name, less), set(name, less)), (Change::Unchanged, false), "{name}");
    }
    assert_eq!(change(set("AES", "256"), set("AES", "40")).0, Change::Worsened);
    // Another curve or mode at the same status is another content.
    let mode = |m: &str| with_fields("a", "AES", Some("256"), None, Some(m));
    assert_eq!(change(mode("gcm"), mode("cbc")), (Change::Unchanged, true));
    // A protocol that allows one more broken version.
    let tls = |v: &str| asset("p", "p", json!({"assetType": "protocol", "protocolProperties": {"type": "tls", "version": v}}));
    assert_eq!(change(tls("1.0"), tls("SSLv3, 1.0")).0, Change::Worsened);
    assert_eq!(change(tls("SSLv3, 1.0"), tls("1.0")).0, Change::Unchanged);
    assert_eq!(change(tls("1.0"), tls("1.0")), (Change::Unchanged, false));
    // The size of a key.
    let key = |size: u32| {
        let m = json!({"type": "public-key", "algorithmRef": "alg", "size": size});
        let k = asset("k", "k", json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": m}));
        foreign(json!([nowhere(asset("alg", "RSA", json!({"assetType": "algorithm"}))), k]))
    };
    for (more, less) in [(4096, 2048), (2048, 1024)] {
        let d = diff::diff(&key(more), &key(less), true);
        // The size is in the name of the finding, so it is another one.
        assert!(d.entries.iter().any(|e| matches!(e.change, Change::Worsened | Change::New)), "{:#?}", d.entries);
        assert_eq!(diff::diff(&key(less), &key(less), true).count(Change::Unchanged), 1);
    }
}

/// U68A-7: a component whose `type` CycloneDX does not define was a library.
#[test]
fn a_component_of_an_unknown_type_is_refused() {
    let of = |t: Option<&str>| {
        let mut c = json!({"name": "MD5", "evidence": {"occurrences": [{"location": "a.py"}]}});
        if let Some(t) = t {
            c["type"] = json!(t);
        }
        Snapshot::from_bytes(&foreign_bytes(json!([c])))
    };
    for bad in [Some("Cryptographic-Asset"), Some("cryptographic-asset "), Some("cryptographic_asset"), Some("algorithm"), Some(""), None] {
        let e = of(bad).expect_err(&format!("{bad:?}")).to_string();
        assert!(!e.contains("MD5") && !e.contains("Cryptographic-Asset"), "{e}");
    }
    for good in ["library", "application", "framework", "container", "file", "firmware", "machine-learning-model", "data", "device-driver"]
    {
        assert!(of(Some(good)).unwrap().findings.is_empty(), "{good}");
    }
    assert_eq!(of(Some("cryptographic-asset")).unwrap().findings.len(), 1);
    // The tools of a CBOM of the older form are no components.
    let doc = json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"tools": [{"vendor": "v", "name": "t", "version": "1"}]},
        "components": []});
    assert!(read_cbom(&serde_json::to_vec(&doc).unwrap()).findings.is_empty());
}

/// V11-2: a reference to a component that is not there is something the CBOM
/// uses and does not name, so it is not complete, whoever wrote it.
#[test]
fn a_dangling_reference_makes_the_coverage_incomplete() {
    let tls = |of: &str| {
        let p = json!({"type": "tls", "version": "1.3", "cryptoRefArray": [of]});
        foreign(json!([
            nowhere(asset("kem", "ML-KEM-768", json!({"assetType": "algorithm"}))),
            asset("p", "p", json!({"assetType": "protocol", "protocolProperties": p}))
        ]))
    };
    assert!(tls("kem").coverage.is_none_or(|c| c.complete));
    assert!(tls("gone").coverage.is_some_and(|c| !c.complete));
}

/// GX-6: a name that says it is a private key, where the type says nothing.
#[test]
fn key_material_named_a_private_key_is_one() {
    let material = |name: &str, kind: Option<&str>| {
        let mut m = json!({"format": "PEM"});
        if let Some(k) = kind {
            m["type"] = json!(k);
        }
        foreign(json!([asset("k", name, json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": m}))]))
    };
    for kind in [None, Some("key"), Some("other"), Some("unknown"), Some("secret-key")] {
        for name in ["RSA private key", "server.privateKey", "PRIVATE_KEY", "private-key"] {
            assert_eq!(private_keys(&material(name, kind)), 1, "{name} {kind:?}");
        }
        for name in ["session key", "privately held key", "k"] {
            assert_eq!(private_keys(&material(name, kind)), 0, "{name} {kind:?}");
        }
    }
    assert_eq!(private_keys(&material("the public part of a private key", Some("public-key"))), 0);
}

// ---------------------------------------------------------------------------
// The review of the tenth candidate (2026-12-26)

/// A deny rule for `pattern`, and whether it fires on one of `components`.
fn denied(pattern: &str, components: Value) -> bool {
    let rule = format!(
        "schema_version = 1\n[[rule]]\nid = \"d\"\ndescription = \"d\"\naction = \"deny\"\nseverity = \"high\"\nmatch.algorithm = [{pattern}]\n"
    );
    let e = rules::evaluate(&rule_set(&rule), &foreign(components).findings, rules::parse_date("2027-01-01").unwrap()).unwrap();
    !e.entries.is_empty()
}

/// The states of `components` under a deny rule for everything and a waiver
/// for the algorithms `waived`.
fn under_waiver(waived: &str, components: Value) -> Vec<rules::State> {
    let text = format!(
        "schema_version = 1\n[[rule]]\nid = \"all\"\ndescription = \"d\"\naction = \"deny\"\nseverity = \"high\"\npaths = [\"**\"]\n\
         [[rule]]\nid = \"w\"\ndescription = \"exempt\"\naction = \"waive\"\nmatch.algorithm = [{waived}]\n"
    );
    let e = rules::evaluate(&rule_set(&text), &foreign(components).findings, rules::parse_date("2027-01-01").unwrap()).unwrap();
    e.entries.iter().map(|e| e.state).collect()
}

/// The algorithm `name` without a place, and a public key of it.
fn key_of(name: &str, oid: Option<&str>, size: u32) -> Vec<Value> {
    let m = json!({"type": "public-key", "algorithmRef": "alg", "size": size});
    vec![
        nowhere(asset("alg", name, json!({"assetType": "algorithm", "oid": oid}))),
        asset("k", "server key", json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": m})),
    ]
}

fn change_of(before: Value, after: Value) -> Change {
    let d = diff::diff(&foreign(before), &foreign(after), true);
    let worst = d.entries.iter().map(|e| e.change).find(|c| matches!(c, Change::New | Change::Worsened));
    worst.unwrap_or_else(|| d.entries[0].change)
}

const RSA_NAMES: [&str; 17] = [
    "RSA",
    "rsaEncryption",
    "RSAES-OAEP",
    "RSASSA-PSS",
    "RSA-PSS",
    "RSASSA-PKCS1-v1_5",
    "SHA256withRSA",
    "sha256WithRSAEncryption",
    "rsa-sha2-256",
    "RSA-PKCS1-1.5",
    "RSA-OAEP-256",
    "RSA1_5",
    "RSA-KEM",
    "CKM_RSA_PKCS",
    "RSA key pair",
    "RS256",
    "PKCS1",
];

/// U89A-1, X4-3: a rule on the name, a waiver and `diff` see the size of a
/// key, whatever its algorithm is called.
#[test]
fn the_size_of_a_key_is_seen_under_every_name() {
    let rsa_oid = Some("1.2.840.113549.1.1.1");
    for (name, oid) in RSA_NAMES.map(|n| (n, None)).into_iter().chain([("X", rsa_oid), ("X", Some("1.2.840.113549.1.1.11"))]) {
        let key = |size| key_of(name, oid, size);
        for size in [1024, 768, 1023] {
            assert!(denied(&format!("\"RSA-{size}\""), json!(key(size))), "{name} {size}");
        }
        assert!(!denied("\"RSA-1024\"", json!(key(2048))), "{name}");
        // In a certificate and in a protocol.
        for user in [
            asset("c", "c", json!({"assetType": "certificate", "certificateProperties": {"subjectPublicKeyRef": "k"}})),
            asset("p", "p", json!({"assetType": "protocol", "protocolProperties": {"type": "tls", "cryptoRefArray": ["k"]}})),
        ] {
            let mut all = key(1024).into_iter().map(nowhere).collect::<Vec<_>>();
            all.push(user);
            assert!(denied("\"RSA-1024\"", json!(all)), "{name} {all:?}");
        }
        assert!(under_waiver(&format!("\"{name}\""), json!(key(1024))).contains(&rules::State::Violation), "{name}");
        for (more, less) in [(4096, 2048), (3072, 3071), (2048, 1024)] {
            assert!(matches!(change_of(json!(key(more)), json!(key(less))), Change::New | Change::Worsened), "{name} {more} {less}");
            assert!(!matches!(change_of(json!(key(more)), json!(key(more))), Change::New | Change::Worsened), "{name} {more}");
        }
    }
    let nist = RuleSet::from_bytes(&std::fs::read(repo().join("examples/policies/nist-ir-8547.toml")).unwrap()).unwrap();
    let weak_dsa = |c: Value| {
        let e = rules::evaluate(&nist, &foreign(c).findings, rules::parse_date("2027-01-01").unwrap()).unwrap();
        e.entries.iter().any(|e| &*e.rule_id == "nist-sp800-131a-weak-dsa-key")
    };
    for name in ["DSA", "dsaEncryption", "id-dsa", "SHA256withDSA", "DSS", "ssh-dss", "dsa-with-sha256"] {
        assert!(weak_dsa(json!(key_of(name, None, 1024))), "{name}");
        assert!(!weak_dsa(json!(key_of(name, None, 3072))), "{name}");
        assert!(weak_dsa(json!([with_fields("a", name, Some("1024"), None, None)])), "{name}");
    }
    // An elliptic curve is not guessed, and its size is said once.
    for (name, size, pattern, want) in [
        ("ECDSA", 192, "\"ECDSA-192\"", true),
        ("EC", 160, "\"ECDSA-160\"", true),
        ("SHA256withECDSA", 192, "\"ECDSA-192\"", true),
        ("ECDSA-P521", 224, "\"ECDSA-224\"", true),
        ("ECDSA-P256", 256, "\"ECDSA-256\"", false),
        ("ECDSA-P521", 521, "\"ECDSA-521\"", false),
        ("Ed25519", 255, "\"EdDSA*\"", false),
        ("Ed25519", 256, "\"EdDSA*\"", false),
        ("X25519", 253, "\"XDH*\"", false),
        ("Ed448", 456, "\"EdDSA*\"", false),
    ] {
        assert_eq!(denied(pattern, json!(key_of(name, None, size))), want, "{name} {size}");
        // A waiver for the name alone holds where the size says nothing more.
        assert_eq!(
            under_waiver(&format!("\"{name}\""), json!(key_of(name, None, size))).contains(&rules::State::Violation),
            want,
            "{name} {size}"
        );
    }
    for (name, more, less) in
        [("ECDSA", 521, 256), ("ECDSA", 521, 224), ("EC", 384, 256), ("ECDSA-P521", 521, 256), ("RSA-4096", 4096, 2048), ("DH", 4096, 2048)]
    {
        let of = |size| json!(key_of(name, None, size));
        assert!(matches!(change_of(of(more), of(less)), Change::New | Change::Worsened), "{name} {more} {less}");
    }
}

/// X4-2: a number beside RSA is its size, also below 1024 and where it is no
/// usual one.
#[test]
fn every_size_beside_rsa_counts() {
    for name in RSA_NAMES {
        for size in ["256", "512", "768", "1000", "1023", "1024", "2047", "1023 bits"] {
            let c = with_fields("a", name, Some(size), None, None);
            // `RSA-OAEP-256`, `rsa-sha2-256` and `RS256` say the 256 themselves.
            let digest = size == "256" && name.contains("256");
            let status = foreign(json!([c.clone()])).findings[0].assessment.status;
            assert_eq!(status == QuantumStatus::ClassicallyBroken, !digest, "{name} {size}: {status:?}");
            let number = size.trim_end_matches(" bits");
            assert_eq!(denied(&format!("\"RSA-{number}\""), json!([c])), !digest, "{name} {size}");
        }
        for size in ["2048", "3000", "16384"] {
            let c = with_fields("a", name, Some(size), None, None);
            assert_eq!(foreign(json!([c])).findings[0].assessment.status, QuantumStatus::QuantumVulnerable, "{name} {size}");
        }
    }
}

/// X4-5: what stands beside an algorithm that only its OID names, and a
/// curve that is given by its OID.
#[test]
fn the_fields_belong_to_what_the_oid_names() {
    let with = |name: &str, oid: Option<&str>, set: Option<&str>, curve: Option<&str>| {
        let mut c = with_fields("a", name, set, curve, None);
        if let Some(oid) = oid {
            c["cryptoProperties"]["oid"] = json!(oid);
        }
        c
    };
    for (c, pattern) in [
        (with("X", Some("1.2.840.113549.1.1.1"), Some("1024"), None), "\"RSA-1024\""),
        (with("X", Some("1.2.840.113549.1.1.11"), Some("768"), None), "\"RSA-768\""),
        (with("key-1024", Some("1.2.840.113549.1.1.1"), Some("1024"), None), "\"RSA-1024\""),
        (with("X", Some("1.2.840.113549.1.3.1"), Some("1024"), None), "\"FFDH-1024\""),
        (with("X", Some("1.2.840.10045.2.1"), None, Some("P-192")), "\"ECD*-P192\""),
        (with("ECDSA", None, None, Some("1.2.840.10045.3.1.1")), "\"ECDSA-P192\""),
        (with("ECDSA", None, Some("1.2.840.10045.3.1.1"), None), "\"ECDSA-P192\""),
        (with("ECDSA", None, None, Some("urn:oid:1.2.840.10045.3.1.1")), "\"ECDSA-P192\""),
        (with("ECDSA", None, Some("oid:1.2.840.10045.3.1.1"), None), "\"ECDSA-P192\""),
        (with("X", Some("1.2.840.10045.2.1"), None, Some("OID.1.2.840.10045.3.1.1")), "\"ECD*-P192\""),
        (with("ECDSA", None, Some("160"), None), "\"ECDSA-160\""),
        (with("EC", None, Some("160"), None), "\"ECDSA-160\""),
        (with("ECDH", None, Some("192"), None), "\"ECDH-192\""),
        (with("ElGamal", None, Some("1024"), None), "\"FFDH-1024\""),
        (with("DH group", None, Some("1024"), None), "\"FFDH-1024\""),
    ] {
        assert_eq!(foreign(json!([c.clone()])).findings[0].assessment.status, QuantumStatus::ClassicallyBroken, "{c}");
        assert!(denied(pattern, json!([c.clone()])), "{pattern} {c}");
    }
    // A size that is good stays what it was.
    for c in [with("X", Some("1.2.840.113549.1.1.1"), Some("2048"), None), with("ECDSA", None, Some("256"), None)] {
        assert_eq!(foreign(json!([c.clone()])).findings[0].assessment.status, QuantumStatus::QuantumVulnerable, "{c}");
    }
    // Also where nothing says what the algorithm is.
    for oid in [Some("1.2.840.113549.1.1.1"), None] {
        let opaque = |size| json!(key_of("X", oid, size));
        assert_eq!(change_of(opaque(4096), opaque(1024)), Change::Worsened, "{oid:?}");
        assert_ne!(change_of(opaque(1024), opaque(4096)), Change::Worsened, "{oid:?}");
    }
    assert_eq!(under_waiver("\"X\", \"X-4096\"", json!(key_of("X", None, 4096))), [rules::State::Waived]);
}

/// `SHA-3` is read as SHA3-256, and another size beside it is its size.
#[test]
fn a_size_beside_a_name_that_leaves_it_open_is_no_contradiction() {
    use QuantumStatus::*;
    for (name, set, want) in [
        ("SHA-3", "512", QuantumResistant),
        ("SHA3", "SHA3-384", QuantumResistant),
        ("SHA-3", "256", QuantumResistant),
        ("SHA-3", "224", ReducedMargin),
        ("HMAC-SHA3", "512", QuantumResistant),
        ("HMAC-SHA3", "SHA3-256", QuantumResistant),
        ("BLAKE2b", "512", QuantumResistant),
        ("BLAKE2b", "224", ReducedMargin),
        // These are none.
        ("SHA3-256", "512", Unknown),
        ("SHA-3", "300", Unknown),
        ("SHA-3", "512 draft", Unknown),
        ("BLAKE2b", "x", Unknown),
    ] {
        let c = with_fields("a", name, Some(set), None, None);
        assert_eq!(foreign(json!([c])).findings[0].assessment.status, want, "{name} {set}");
    }
    let sized = |set| json!([with_fields("a", "SHA-3", Some(set), None, None)]);
    assert!(denied("\"SHA3-512\"", sized("512")));
    // A waiver names what the report has and the size beside it.
    assert_eq!(under_waiver("\"SHA-3\", \"SHA3-512\"", sized("512")), [rules::State::Waived]);
    for waived in ["\"SHA-3\"", "\"SHA3-256\"", "\"SHA-3\", \"SHA3-256\""] {
        assert_ne!(under_waiver(waived, sized("512")), [rules::State::Waived], "{waived}");
    }
}

/// The size of a key is kept beside a name that says less.
#[test]
fn a_key_that_falls_beside_a_smaller_name_is_worse() {
    let key = |size| json!(key_of("RSA-2048", None, size));
    assert_eq!(change_of(key(4096), key(3072)), Change::Worsened);
    assert_eq!(change_of(key(3072), key(4096)), Change::Unchanged);
    assert!(denied("\"RSA-2048\"", key(4096)) && denied("\"RSA-4096\"", key(4096)));
    assert_eq!(under_waiver("\"RSA-2048\"", key(2048)), [rules::State::Waived]);
}

/// U9B-1, U9B-2, U9B-3: a waiver covers what it names and nothing else.
#[test]
fn a_waiver_covers_no_algorithm_that_it_does_not_name() {
    let with = |name: &str, family_oid: Option<&str>, set: Option<&str>, curve: Option<&str>, mode: Option<&str>| {
        let mut c = with_fields("a", name, set, curve, mode);
        if let Some(oid) = family_oid {
            c["cryptoProperties"]["oid"] = json!(oid);
        }
        c
    };
    let spaces = format!("2048{}1024", " ".repeat(70));
    let long = "2048 bits (current keys); legacy keys on the old gateway are still 1024 bits";
    let name = format!("RSA {}", "key ".repeat(100));
    for (waived, c) in [
        // The OID names something else, or the name nothing.
        ("\"SHA-256\"", with("digest", Some("1.2.840.113549.2.5"), Some("SHA-256"), None, None)),
        ("\"SHA-256\"", with("SHA-2", Some("1.2.840.113549.2.5"), Some("SHA-256"), None, None)),
        ("\"AES-256\"", with("Key wrap", Some("1.2.840.113549.1.9.16.3.6"), Some("AES-256"), None, None)),
        ("\"AES-256\"", with("AES", Some("1.2.840.113549.1.9.16.3.6"), Some("256"), None, None)),
        ("\"ECDH-P256\"", with("Corp-Alg", Some("1.2.840.113549.3.4"), None, Some("P-256"), None)),
        ("\"ECDSA-P256\"", with("ECDSA", Some("1.2.840.113549.3.4"), None, Some("P-256"), None)),
        ("\"SHA-256\"", with("AES", None, Some("SHA-256"), None, None)),
        // Only the start of the field is read.
        ("\"RSA-2048\"", with("RSA", None, Some(long), None, None)),
        ("\"RSA-2048\"", with("RSA", None, Some(&spaces), None, None)),
        ("\"RSA-2048\"", with(&name, None, Some("2048"), None, None)),
        // More than one value.
        ("\"RSA-2048\"", with("RSA", None, Some("2048,4096"), None, None)),
        ("\"RSA-2048\"", with("RSA", None, Some("2048 (old: 1536)"), None, None)),
        ("\"RSA-2048\"", with("RSA", None, Some(">=2048"), None, None)),
        ("\"RSA-2048\"", with("RSA", None, Some("2048\u{3000}1024"), None, None)),
        ("\"ECDSA-P256\"", with("ECDSA", None, None, Some("P-256 and P-384"), None)),
        ("\"ECDSA-P256\"", with("ECDSA", None, None, Some("P-192/P-256"), None)),
        ("\"ECDSA-P256\"", with("ECDSA", None, None, Some("P-256/P-192"), None)),
        ("\"ECDSA-P256\"", with("ECDSA", None, None, Some("nist/P-192/P-256"), None)),
        ("\"ECDSA-P192\"", with("ECDSA", None, None, Some("P-192/P-256"), None)),
        ("\"AES-128\"", with("AES", None, Some("128,256"), None, None)),
        ("\"AES-256\"", with("AES", None, Some("128,256"), None, None)),
        ("\"AES-128-GCM\"", with("AES", None, Some("128"), None, Some("gcm,cbc"))),
        ("\"AES-128-CBC\"", with("AES", None, Some("128"), None, Some("gcm,cbc"))),
        ("\"AES-128-GCM\"", with("AES", None, Some("128"), None, Some("gcm-cbc"))),
        ("\"ML-KEM-768\"", with("ML-KEM", None, Some("768, 512"), None, None)),
    ] {
        assert_eq!(under_waiver(waived, json!([c.clone()])), [rules::State::Violation], "{waived} {c}");
    }
    for (waived, c) in [
        ("\"RSA-2048\"", with("RSA", Some("1.2.840.113549.1.1.1"), Some("2048"), None, None)),
        ("\"RSA-2048\"", with("RSA", None, Some("2048 bits"), None, None)),
        ("\"rsaEncryption\", \"RSA-2048\"", with("rsaEncryption", None, Some("2048"), None, None)),
        ("\"RSA-3000\"", with("RSA", None, Some("3000"), None, None)),
        ("\"AES-256-GCM\"", with("AES", Some("2.16.840.1.101.3.4.1.46"), Some("256"), None, Some("gcm"))),
        ("\"ECDSA-P256\"", with("ECDSA", Some("1.2.840.10045.2.1"), None, Some("secp256r1"), None)),
        ("\"ECDSA-P256\"", with("ECDSA", None, None, Some("NIST P-256"), None)),
        ("\"ECDSA-P256\"", with("ECDSA", None, None, Some("secg/secp256r1"), None)),
        ("\"ECDSA-P256\"", with("ECDSA", None, None, Some("1.2.840.10045.3.1.7"), None)),
        ("\"ECDH-P256\", \"EC\"", with("ECDH", Some("1.2.840.10045.2.1"), None, Some("P-256"), None)),
        ("\"X25519\"", with("ECDH", None, None, Some("X25519"), None)),
        ("\"FFDH-2048\"", with("FFDH", None, Some("group14"), None, None)),
        ("\"FFDH-3072\"", with("FFDH", None, Some("ffdhe3072"), None, None)),
        ("\"SLH-DSA-SHA2-128s\"", with("SLH-DSA", None, Some("SHA2-128s"), None, None)),
        ("\"ML-DSA-65\"", with("ML-DSA", None, Some("ML-DSA-65"), None, None)),
    ] {
        assert_eq!(under_waiver(waived, json!([c.clone()])), [rules::State::Waived], "{waived} {c}");
    }
}

/// X4-4, U89A-3: what is weaker is so by its strength, whichever field says
/// it and however.
#[test]
fn a_weaker_value_beside_the_name_is_worse_by_its_strength() {
    let one = |name: &str, set: Option<&str>, curve: Option<&str>| json!([with_fields("a", name, set, curve, None)]);
    // Curves from the strongest to the weakest that is not broken; those of a
    // row are alike.
    let rows: [&[&str]; 4] = [
        &["P-521", "secp521r1", "brainpoolP512r1", "1.3.132.0.35", "sect571r1"],
        &["P-384", "nist/P-384", "secp384r1", "brainpoolP384r1"],
        &["P-256", "secg/secp256k1", "prime256v1", "brainpoolP256r1", "1.2.840.10045.3.1.7"],
        &["P-224", "brainpoolP224r1", "secp224k1"],
    ];
    for name in ["ECDSA", "EC", "ECDH", "SHA256withECDSA", "ECIES", "ECMQV"] {
        for (i, before) in rows.iter().enumerate() {
            for (j, after) in rows.iter().enumerate() {
                for (b, a) in before.iter().flat_map(|b| after.iter().map(move |a| (*b, *a))) {
                    let by_curve = change_of(one(name, None, Some(b)), one(name, None, Some(a)));
                    assert_eq!(by_curve == Change::Worsened, j > i, "{name} {b} {a}: {by_curve:?}");
                    let by_set = change_of(one(name, Some(b), None), one(name, Some(a), None));
                    assert_eq!(by_set == Change::Worsened, j > i, "{name} {b} {a} as parameter set: {by_set:?}");
                }
            }
        }
        // Not given or not understood any more.
        assert_eq!(change_of(one(name, None, Some("P-256")), one(name, None, None)), Change::Worsened, "{name}");
        assert_eq!(change_of(one(name, None, Some("P-256")), one(name, None, Some("our-own"))), Change::Worsened, "{name}");
        assert_eq!(change_of(one(name, None, None), one(name, None, Some("P-256"))), Change::Unchanged, "{name}");
    }
    for (name, ordered) in [
        ("SLH-DSA", &["SHA2-256s", "SHA2-192s", "SHA2-128s"][..]),
        ("SLH-DSA", &["SLH-DSA-SHAKE-256f", "SLH-DSA-SHA2-192f", "SLH-DSA-SHAKE-128f"]),
        ("ML-KEM", &["ML-KEM-1024", "768", "ML-KEM-512"]),
        ("ML-DSA", &["ML-DSA-87", "ML-DSA-65", "44"]),
        ("SHA-2", &["SHA2-512", "SHA2-384", "SHA2-256", "SHA2-224"]),
        ("SHA-2", &["512", "384", "256"]),
        ("SHA-3", &["SHA3-512", "SHA3-256"]),
        ("AES", &["AES-256", "192", "128"]),
        ("RSA", &["15360", "8192", "4096", "3072", "3000", "2048", "1024", "768"]),
        ("rsaEncryption", &["15360", "4096", "3072", "3000", "2048", "1024", "768"]),
        ("DH", &["4096", "group15", "2048"]),
        ("ECDSA", &["521", "384", "256", "224"]),
    ] {
        for (i, before) in ordered.iter().enumerate() {
            for (j, after) in ordered.iter().enumerate() {
                let c = change_of(one(name, Some(before), None), one(name, Some(after), None));
                assert_eq!(c == Change::Worsened, j > i, "{name} {before} {after}: {c:?}");
            }
            let gone = change_of(one(name, Some(before), None), one(name, None, None));
            // AES-128 and SHA-224 have a reduced margin and `AES` is unknown.
            assert!(
                gone == Change::Worsened || *before == "768" || *before == "1024" || gone == Change::Improved,
                "{name} {before}: {gone:?}"
            );
        }
    }
    // The key and the signature of a certificate.
    let certificate = |field: &str, curve: &str| {
        json!([
            nowhere(with_fields("alg", "ECDSA", None, Some(curve), None)),
            nowhere(with_fields("other", "ECDSA", None, Some("P-521"), None)),
            asset(
                "c",
                "c",
                json!({"assetType": "certificate", "certificateProperties": {
                "signatureAlgorithmRef": if field == "signature" { "alg" } else { "other" },
                "subjectPublicKeyRef": if field == "signature" { "other" } else { "alg" }}})
            )
        ])
    };
    for field in ["signature", "key"] {
        assert_eq!(change_of(certificate(field, "P-384"), certificate(field, "P-256")), Change::Worsened, "{field}");
        assert_eq!(change_of(certificate(field, "P-256"), certificate(field, "P-384")), Change::Unchanged, "{field}");
    }
}

/// U89A-2: only a broken version that was not there is a worse one, however
/// the versions are written.
#[test]
fn a_protocol_is_worse_only_by_a_broken_version() {
    let tls = |v: &str| json!([asset("p", "p", json!({"assetType": "protocol", "protocolProperties": {"type": "tls", "version": v}}))]);
    for (before, after) in [
        ("1.0, 1.1", "1.0, 1.1, 1.3"),
        ("1.0, 1.1, 1.2", "1.1, 1.2, 1.3"),
        ("TLSv1", "TLSv1.0"),
        ("TLSv1.0", "TLSv1"),
        ("1.0, 1.1", "1.0-1.1"),
        ("1.0-1.2", "1.0, 1.1, 1.2"),
        ("1.0 \u{2013} TLS 1.2", "TLSv1.1, TLSv1_2"),
        ("TLSv1.0 to TLSv1.2", "TLSv1.1"),
        ("SSLv3, 1.0", "SSL 3.0"),
        ("SSLv3-TLSv1.2", "1.1"),
        ("1.1", "tls 1.1 and 1.2"),
    ] {
        assert_eq!(change_of(tls(before), tls(after)), Change::Unchanged, "{before} | {after}");
    }
    for (before, after) in [
        ("1.0", "SSLv3, 1.0"),
        ("1.1", "1.0, 1.1"),
        ("1.1", "1.0-1.1"),
        ("1.0, 1.2", "1.0-1.2"),
        ("1.2, TLS-1.1", "1.0, 1.1, 1.2"),
        ("TLSv1", "TLSv1, SSLv2"),
        ("1.2, 1.3", "1.1, 1.2, 1.3"),
    ] {
        assert_eq!(change_of(tls(before), tls(after)), Change::Worsened, "{before} | {after}");
    }
    let weak = |v: &str| match &foreign(tls(v)).findings[0].finding.asset {
        AssetKind::Protocol(p) => p.weak_versions.clone(),
        _ => unreachable!(),
    };
    assert_eq!(weak("1.0, 1.1, 1.3"), ["TLSv1.0", "TLSv1.1"]);
    assert_eq!(weak("SSL, 1.2"), ["SSL"]);
    assert!(weak("1.2-1.3").is_empty());
}

/// XP-5: `algorithmRef` is optional, and a rule passed a public key of 1024
/// bits without it.
#[test]
fn a_public_key_without_a_reference_is_read_by_its_name_and_size() {
    use rules::State::*;
    let deny = |matcher: &str| format!("[[rule]]\nid = \"d\"\ndescription = \"no\"\naction = \"deny\"\nseverity = \"high\"\n{matcher}\n");
    let key = |name: &str, oid: Option<&str>| {
        let m = json!({"type": "public-key", "size": 1024});
        let mut c = nowhere(asset("k", name, json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": m})));
        if let Some(oid) = oid {
            c["cryptoProperties"]["oid"] = json!(oid);
        }
        foreign(json!([c]))
    };
    for s in [key("RSA-1024", None), key("RSA", None), key("server", Some("1.2.840.113549.1.1.1"))] {
        assert_eq!(s.findings[0].assessment.status, QuantumStatus::ClassicallyBroken);
        for m in [r#"match.algorithm = ["RSA-1024"]"#, r#"match.family = ["rsa"]"#, r#"match.status = ["classically-broken"]"#] {
            assert!(states(&s, &deny(m)).contains(&Violation), "{m}");
        }
    }
    // What says nothing stays unknown.
    assert_eq!(key("server", None).findings[0].assessment.status, QuantumStatus::Unknown);
    // And a name of what no pair of keys is for makes it no safer.
    for name in ["SHA-256", "server key SHA3-512", "AES-256", "BLAKE2b", "HMAC-SHA256"] {
        assert_eq!(key(name, None).findings[0].assessment.status, QuantumStatus::Unknown, "{name}");
    }
    for name in ["ML-DSA-65", "ML-KEM-768", "ML-KEM-768 with SHA3-256"] {
        assert!(key(name, None).findings[0].assessment.status.is_pq_safe(), "{name}");
    }
}

/// XP-6: an asset without a place is in no path, whatever its `bom-ref` is.
#[test]
fn no_paths_rule_matches_an_asset_without_a_place() {
    use rules::State::*;
    let mut c = algorithm_asset("RSA-1024", None, None);
    c["bom-ref"] = json!("crypto/algorithm/rsa-1024@1.2.840.113549.1.1.1");
    let waive = "[[rule]]\nid = \"w\"\ndescription = \"exempt\"\naction = \"waive\"\npaths = [\"crypto/**\"]\n";
    let deny = "[[rule]]\nid = \"d\"\ndescription = \"no\"\naction = \"deny\"\nseverity = \"high\"\nmatch.family = [\"rsa\"]\n";
    assert!(states(&foreign(json!([nowhere(c)])), &format!("{waive}{deny}")).contains(&Violation));
}

/// XP-2: the size beside a name that has the mode.
#[test]
fn a_rule_sees_the_size_beside_aes_with_its_mode() {
    use rules::State::*;
    let deny = "[[rule]]\nid = \"d\"\ndescription = \"no\"\naction = \"deny\"\nseverity = \"high\"\nmatch.algorithm = [\"AES-128*\"]\n";
    let pack = RuleSet::from_bytes(&std::fs::read(repo().join("examples/policies/cnsa-2.0.toml")).unwrap()).unwrap();
    for name in
        ["AES-GCM", "AES-CBC", "AES_CBC", "AESGCM", "id-aes-CBC", "AES/CBC/PKCS5Padding", "AES/GCM/NoPadding", "AES/ECB/PKCS5Padding"]
    {
        let of = |set: &str| foreign(json!([with_fields("a", name, Some(set), None, None)]));
        assert!(states(&of("128"), deny).contains(&Violation), "{name}");
        assert!(!states(&of("256"), deny).contains(&Violation), "{name}");
        let e = rules::evaluate(&pack, &of("128").findings, rules::parse_date("2032-01-02").unwrap()).unwrap();
        assert!(e.entries.iter().any(|e| e.state == Violation), "{name}");
    }
}

/// XP-3: a native report has names of any length.
#[test]
fn a_long_name_and_a_long_field_take_linear_time() {
    let policy = Policy::from_toml(POLICY).unwrap();
    let found = assess_all(vec![alg(algorithm::md5(), Usage::Unknown, "a.py", 1)], &policy);
    let short = Report::new("x".into(), "2026-01-01T00:00:00Z".into(), &policy, None, found, json!({}), vec![]).to_json();
    // AegisQ cuts what it writes, but reads what anyone wrote.
    let long = |end: &str| {
        let mut report: Value = serde_json::from_str(&short).unwrap();
        let a = &mut report["findings"][0]["algorithm"];
        a["name"] = json!(format!("MD5 {}", "a1".repeat(60_000)));
        a["parameter_set"] = json!(format!("{}{end}", "a1".repeat(30_000)));
        report.to_string()
    };
    let (before, after) = (long("b"), long("bc"));
    let started = std::time::Instant::now();
    let d = diff::diff(&Snapshot::from_bytes(before.as_bytes()).unwrap(), &Snapshot::from_bytes(after.as_bytes()).unwrap(), true);
    assert_eq!(d.entries.len(), 1, "one finding");
    assert!(started.elapsed() < std::time::Duration::from_secs(10), "{:?}", started.elapsed());
}

/// RX-2: a key called `RSA-1024` is one, whatever its `algorithmRef` leads to.
#[test]
fn a_reference_hides_nothing_that_a_key_says_of_itself() {
    use rules::State::*;
    let deny = |matcher: &str| format!("[[rule]]\nid = \"d\"\ndescription = \"no\"\naction = \"deny\"\nseverity = \"high\"\n{matcher}\n");
    let of = |name: &str, size: Option<u32>, target: &str, kind: &str| {
        let m = json!({"type": kind, "algorithmRef": "alg", "size": size});
        let other = nowhere(asset("alg", target, json!({"assetType": "algorithm"})));
        foreign(json!([other, asset("k", name, json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": m}))]))
    };
    for target in ["openssl", "asymmetric key", "SHA-512", "AES-256", "RSA", "RSA-4096", "ML-DSA-65"] {
        for size in [Some(1024), None] {
            for kind in ["public-key", "private-key"] {
                let s = of("RSA-1024", size, target, kind);
                for m in [r#"match.algorithm = ["RSA-1024"]"#, r#"match.status = ["classically-broken"]"#] {
                    assert!(states(&s, &deny(m)).contains(&Violation), "{target} {size:?} {kind} {m}");
                }
            }
        }
    }
    // What the reference says still counts, for a certificate and a protocol too.
    let s = of("RSA-1024", Some(1024), "AES-128-GCM", "public-key");
    assert!(states(&s, &deny(r#"match.algorithm = ["AES-128*"]"#)).contains(&Violation));
    let m = json!({"type": "public-key", "algorithmRef": "alg", "size": 1024});
    let user = |p: Value| {
        let key = nowhere(asset("k", "RSA-1024", json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": m})));
        foreign(json!([nowhere(asset("alg", "openssl", json!({"assetType": "algorithm"}))), key, asset("u", "user", p)]))
    };
    for p in [
        json!({"assetType": "certificate", "certificateProperties": {"subjectPublicKeyRef": "k"}}),
        json!({"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.3", "cryptoRefArray": ["k"]}}),
    ] {
        let s = user(p.clone());
        let used = s.findings.iter().filter(|f| !f.finding.location.path.starts_with("bom-ref:"));
        assert!(used.clone().any(|f| f.assessment.status == QuantumStatus::ClassicallyBroken), "{p}");
        assert!(states(&s, &deny(r#"match.algorithm = ["RSA-1024"]"#)).contains(&Violation), "{p}");
    }
    // A name that says less, or something stronger, changes nothing.
    let status = |s: &Snapshot| s.findings.iter().find(|f| f.finding.location.path.contains('k')).map(|f| f.assessment.status);
    for (name, target) in [("RSA", "RSA-2048"), ("server key", "RSA-2048"), ("ML-DSA-65", "RSA-2048"), ("SHA-1", "RSA-2048")] {
        let (s, plain) = (of(name, None, target, "public-key"), of("k", None, target, "public-key"));
        assert_eq!(status(&s), status(&plain), "{name} {target}");
        assert!(!states(&s, &deny(r#"match.status = ["classically-broken"]"#)).contains(&Violation), "{name} {target}");
    }
}

/// RX-1, RX-2, RX-3 of the review of `51814f5`: what a reference leads to that is
/// no algorithm (a library, another key, the key itself, nothing), a key without
/// a `bom-ref`, and a reference that is broken for another reason.
#[test]
fn a_key_is_read_by_its_own_name_whatever_it_refers_to() {
    use rules::State::*;
    let deny = |matcher: &str| format!("[[rule]]\nid = \"d\"\ndescription = \"no\"\naction = \"deny\"\nseverity = \"high\"\n{matcher}\n");
    let material = |of: Value| json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": of});
    let targets = || {
        let certificate = json!({"assetType": "certificate", "certificateProperties": {}});
        vec![
            json!({"type": "library", "bom-ref": "library", "name": "openssl"}),
            json!({"type": "application", "bom-ref": "application", "name": "app"}),
            nowhere(asset("key", "k2", material(json!({"type": "secret-key"})))),
            nowhere(asset("certificate", "c", certificate)),
            nowhere(asset("sha1", "SHA-1", json!({"assetType": "algorithm"}))),
            nowhere(asset("rc4", "RC4", json!({"assetType": "algorithm"}))),
        ]
    };
    let of = |name: &str, size: Option<u32>, target: Option<&str>, kind: &str, named: bool, user: Option<Value>| {
        let mut key = asset("k", name, material(json!({"type": kind, "algorithmRef": target, "size": size})));
        if !named {
            key.as_object_mut().unwrap().remove("bom-ref");
        }
        let mut all = targets();
        match user {
            Some(p) => all.extend([nowhere(key), asset("u", "user", p)]),
            None => all.push(key),
        }
        foreign(Value::Array(all))
    };
    let packs = ["cnsa-2.0", "eu-pqc-roadmap", "nist-ir-8547"]
        .map(|p| RuleSet::from_bytes(&std::fs::read(repo().join(format!("examples/policies/{p}.toml"))).unwrap()).unwrap());
    let violates = |s: &Snapshot, rules: &RuleSet| {
        let e = rules::evaluate(rules, &s.findings, rules::parse_date("2036-01-02").unwrap()).unwrap();
        e.entries.iter().any(|e| e.state == Violation)
    };
    let references = ["library", "application", "key", "certificate", "k", "nothing", "sha1", "rc4"].map(Some);
    for target in references.into_iter().chain([None]) {
        for kind in ["public-key", "private-key"] {
            for named in [true, false] {
                for (name, size) in [("RSA-1024", Some(1024)), ("RSA-1024", None), ("RSA", Some(1024))] {
                    let s = of(name, size, target, kind, named, None);
                    for m in [r#"match.algorithm = ["RSA-1024"]"#, r#"match.status = ["classically-broken"]"#, r#"match.family = ["rsa"]"#]
                    {
                        assert!(states(&s, &deny(m)).contains(&Violation), "{target:?} {kind} {named} {name} {size:?} {m}");
                    }
                    for pack in &packs {
                        assert!(violates(&s, pack), "{target:?} {kind} {named} {name} {size:?}");
                    }
                }
                for (name, size) in [("RSA-2048", Some(2048)), ("RSA-2048", None), ("ECDSA-P256", None)] {
                    let s = of(name, size, target, kind, named, None);
                    let m = format!("match.algorithm = [\"{name}\"]");
                    assert!(states(&s, &deny(&m)).contains(&Violation), "{target:?} {kind} {named} {name} {size:?}");
                    for pack in &packs {
                        assert!(violates(&s, pack), "{target:?} {kind} {named} {name} {size:?}");
                    }
                }
            }
        }
        for p in [
            json!({"assetType": "certificate", "certificateProperties": {"subjectPublicKeyRef": "k"}}),
            json!({"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.3", "cryptoRefArray": ["k"]}}),
        ] {
            let s = of("RSA-1024", Some(1024), target, "public-key", true, Some(p.clone()));
            let mut used = s.findings.iter().filter(|f| !f.finding.location.path.starts_with("bom-ref:"));
            assert!(used.any(|f| f.assessment.status == QuantumStatus::ClassicallyBroken), "{target:?} {p}");
        }
    }
    // One finding for a key whose name says no more than its reference does.
    let of = |name: &str, target: &str| {
        let key = asset("k", name, material(json!({"type": "public-key", "algorithmRef": "alg"})));
        foreign(json!([nowhere(asset("alg", target, json!({"assetType": "algorithm"}))), key])).findings.len()
    };
    for (name, target) in [
        ("RSA", "RSA-1024"),
        ("RSA", "RSA-2048"),
        ("server key", "SHA-1"),
        ("ML-DSA-65", "ML-DSA-65"),
        ("EC", "ECDSA-P256"),
        ("EC", "secp256r1"),
        ("ECDH", "X25519"),
    ] {
        assert_eq!(of(name, target), of("k", target), "{name} {target}");
    }
}

/// A-2 (X-7) of the review of `22909f2`: the rules have names that are safe by
/// themselves too, and `cnsa-2.0` one for `ML-KEM-512`. The name of a key is not
/// lost for that, and nothing is called safe by its name alone.
#[test]
fn a_safe_name_of_a_key_is_kept_for_the_rules() {
    use rules::State::*;
    let deny = |name: &str| {
        format!("[[rule]]\nid = \"d\"\ndescription = \"no\"\naction = \"deny\"\nseverity = \"high\"\nmatch.algorithm = [\"{name}\"]\n")
    };
    let cnsa = RuleSet::from_bytes(&std::fs::read(repo().join("examples/policies/cnsa-2.0.toml")).unwrap()).unwrap();
    let of = |name: &str, target: Option<&str>, named: bool, user: Option<Value>| {
        let m = json!({"type": "public-key", "algorithmRef": target});
        let mut key = asset("k", name, json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": m}));
        if !named {
            key.as_object_mut().unwrap().remove("bom-ref");
        }
        let mut all = vec![json!({"type": "library", "bom-ref": "library", "name": "openssl"})];
        for (r, name) in [("sha1", "SHA-1"), ("rsa", "RSA-2048"), ("mlkem", "ML-KEM-1024"), ("other", "frobnicate")] {
            all.push(nowhere(asset(r, name, json!({"assetType": "algorithm"}))));
        }
        match user {
            Some(p) => all.extend([nowhere(key), asset("u", "user", p)]),
            None => all.push(key),
        }
        foreign(Value::Array(all))
    };
    for target in ["library", "k", "nothing", "sha1", "rsa", "mlkem", "other"].map(Some).into_iter().chain([None]) {
        for name in ["ML-KEM-512", "ML-DSA-44", "SLH-DSA-SHA2-128s", "X25519MLKEM768"] {
            for named in [true, false] {
                let s = of(name, target, named, None);
                assert!(states(&s, &deny(name)).contains(&Violation), "{target:?} {name} {named}");
                let e = rules::evaluate(&cnsa, &s.findings, rules::parse_date("2036-01-02").unwrap()).unwrap();
                assert!(e.entries.iter().any(|e| e.state == Violation), "{target:?} {name} {named}");
                if !matches!(target, None | Some("mlkem")) {
                    let own = s.findings.iter().filter(|f| f.finding.algorithm.as_ref().is_some_and(|a| a.name == name));
                    assert!(
                        own.clone().count() > 0 && own.clone().all(|f| f.assessment.status == QuantumStatus::Unknown),
                        "{target:?} {name}"
                    );
                }
            }
            for p in [
                json!({"assetType": "certificate", "certificateProperties": {"subjectPublicKeyRef": "k"}}),
                json!({"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.3", "cryptoRefArray": ["k"]}}),
            ] {
                assert!(states(&of(name, target, true, Some(p.clone())), &deny(name)).contains(&Violation), "{target:?} {name} {p}");
            }
        }
    }
}

/// C-1 of the review of `97dccee`: the same for a name with more in it, and for
/// one with an OID that is not known. A key does not pass for having a reference.
#[test]
fn a_reference_takes_no_name_from_a_key() {
    use rules::State::*;
    let cnsa = RuleSet::from_bytes(&std::fs::read(repo().join("examples/policies/cnsa-2.0.toml")).unwrap()).unwrap();
    let violates = |name: &str, oid: Option<&str>, target: Option<&str>| {
        let mut p = json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "public-key"}});
        if let Some(t) = target {
            p["relatedCryptoMaterialProperties"]["algorithmRef"] = json!(t);
        }
        if let Some(o) = oid {
            p["oid"] = json!(o);
        }
        let mut all = vec![json!({"type": "library", "bom-ref": "library", "name": "openssl"}), asset("k", name, p)];
        for (r, name) in [("rsa", "RSA-2048"), ("mlkem", "ML-KEM-1024"), ("mldsa", "ML-DSA-87"), ("other", "frobnicate")] {
            all.push(nowhere(asset(r, name, json!({"assetType": "algorithm"}))));
        }
        let s = foreign(Value::Array(all));
        let e = rules::evaluate(&cnsa, &s.findings, rules::parse_date("2036-01-02").unwrap()).unwrap();
        let on = |f: &str| e.entries.iter().any(|e| e.state == Violation && e.rule_id.contains(f));
        (on("ml-kem"), on("ml-dsa"))
    };
    let unknown = Some("1.3.6.1.4.1.22554.5.6.1");
    for (name, oid, want) in [
        ("server-ML-KEM-512", None, (true, false)),
        ("ML-KEM-512 public key", None, (true, false)),
        ("ML-KEM-512 (server)", None, (true, false)),
        ("ML-KEM-512", unknown, (true, false)),
        ("foo-ML-DSA-44-key", None, (false, true)),
        ("ML-DSA-44", unknown, (false, true)),
        ("server key", None, (false, false)),
    ] {
        for target in [None, Some("library"), Some("k"), Some("nothing"), Some("mlkem"), Some("mldsa"), Some("rsa"), Some("other")] {
            assert_eq!(violates(name, oid, target), want, "{name} {oid:?} {target:?}");
        }
    }
    // A cipher in the name of a public key is not one of the key, and is not
    // passed over; a hash is mostly its fingerprint.
    let count = |name: &str, oid: Option<&str>| {
        let mut p = json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "public-key", "algorithmRef": "mlkem"}});
        if let Some(o) = oid {
            p["oid"] = json!(o);
        }
        let s = foreign(json!([asset("k", name, p), nowhere(asset("mlkem", "ML-KEM-1024", json!({"assetType": "algorithm"})))]));
        s.findings.iter().filter(|f| f.finding.algorithm.as_ref().is_some_and(|a| !a.status.is_pq_safe())).count()
    };
    for (name, oid, want) in [
        ("AES-128 key", None, 1),
        ("3DES key", None, 1),
        ("RC4", None, 1),
        ("TripleDES key", None, 1),
        ("DES-EDE3-CBC", None, 1),
        ("ARCFOUR key", None, 1),
        ("RC4-128 key", None, 1),
        ("aes128key", None, 1),
        ("AES-128-bit key", None, 1),
        ("rc2-20260101", None, 0),
        ("k", Some("2.16.840.1.101.3.4.1.6"), 1),
        ("Camellia-256 kek", None, 1),
        ("SHA256:abcdef", None, 0),
        ("release-rc2 signing key", None, 0),
        ("key from seed", None, 0),
        ("seed key", None, 0),
        ("TLS_AES_128_GCM_SHA256 server key", None, 0),
        ("server-ML-KEM-1024", None, 0),
        ("ML-KEM-1024 (AES-256 wrap)", None, 0),
        ("server ML-KEM key", None, 0),
        ("server-ML-KEM-768", None, 1),
        ("server key", None, 0),
    ] {
        assert_eq!(count(name, oid), want, "{name} {oid:?}");
    }
    // With a reference that says less, or the same in another form, the key is
    // rated by the algorithm in its name.
    let own = |name: &str, target: &str| {
        let p =
            json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "public-key", "algorithmRef": "a"}});
        let s = foreign(json!([asset("k", name, p), nowhere(asset("a", target, json!({"assetType": "algorithm"})))]));
        let keys = s.findings.iter().filter(|f| matches!(f.finding.asset, AssetKind::KeyMaterial { .. }));
        let mut status: Vec<_> = keys.filter_map(|f| f.finding.algorithm.as_ref()).map(|a| a.status).collect();
        status.dedup();
        status
    };
    for name in ["ML-DSA-87", "server-ML-DSA-87", "id-ml-dsa-87 public key"] {
        for target in ["ML-DSA", "HashML-DSA-87", "ML-DSA-87"] {
            assert_eq!(own(name, target), [QuantumStatus::QuantumResistant], "{name} {target}");
        }
    }
    let s = |name: &str| {
        let p =
            json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "public-key", "algorithmRef": "a"}});
        let s = foreign(json!([asset("k", name, p), nowhere(asset("a", "SecP384r1MLKEM1024", json!({"assetType": "algorithm"})))]));
        s.findings.iter().filter(|f| matches!(f.finding.asset, AssetKind::KeyMaterial { .. })).count()
    };
    assert_eq!([s("X25519MLKEM768"), s("my X25519MLKEM768 key"), s("SecP384r1MLKEM1024")], [2, 2, 1]);
}

/// RA-1: `other` is no mode, and a waiver for one key wrap is none for XTS.
#[test]
fn the_mode_that_a_name_has_is_the_one_that_counts() {
    use rules::State::*;
    let rule = |action: &str, m: &str| {
        let severity = if action == "deny" { "severity = \"high\"\n" } else { "" };
        format!("[[rule]]\nid = \"{action}\"\ndescription = \"x\"\naction = \"{action}\"\n{severity}match.algorithm = [\"{m}\"]\n")
    };
    let of = |name: &str| foreign(json!([with_fields("a", name, Some("128"), None, None)]));
    for name in ["XTS", "KW", "OCB", "SIV"] {
        let s = of(&format!("AES-{name}"));
        assert!(states(&s, &rule("deny", &format!("AES-128-{name}"))).contains(&Violation), "{name}");
        let waived = format!("{}{}", rule("waive", "AES-128-OTHER"), rule("deny", "AES-*"));
        assert!(states(&s, &waived).contains(&Violation), "{name}");
    }
    // RX-3: other names of AES, and a list.
    for (name, set) in [("Rijndael", "128"), ("AES cipher", "128"), ("AES-GCM", "128,256"), ("AES-GCM", "128/192/256")] {
        let s = foreign(json!([with_fields("a", name, Some(set), None, None)]));
        assert!(states(&s, &rule("deny", "AES-128*")).contains(&Violation), "{name} {set}");
    }
}
