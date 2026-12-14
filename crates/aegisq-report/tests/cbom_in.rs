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
        let a = serde_json::to_value(rules::evaluate(&rules, &json.findings, as_of)).unwrap();
        let b = serde_json::to_value(rules::evaluate(&rules, &cbom.findings, as_of)).unwrap();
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
