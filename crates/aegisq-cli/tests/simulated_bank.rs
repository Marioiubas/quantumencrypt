//! End-to-end: scan the simulated bank and check the headline results.

use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

fn bank() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/simulated-bank")
}

fn run(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).output().expect("run aegisq");
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned())
}

fn json_report() -> Value {
    let (code, out) = run(&["scan", bank().to_str().unwrap(), "-f", "json"]);
    assert_eq!(code, 0);
    serde_json::from_str(&out).expect("valid JSON")
}

fn find<'a>(r: &'a Value, path: &str, name: &str) -> Option<&'a Value> {
    r["findings"].as_array().unwrap().iter().find(|f| {
        f["location"]["path"].as_str() == Some(path) && f["algorithm"]["name"].as_str().or(f["asset"]["directive"].as_str()) == Some(name)
    })
}

#[test]
fn headline_findings() {
    let r = json_report();
    assert!(r["policy_source"].as_str().unwrap().ends_with("aegisq.toml"));

    // Archive data with a 30-year retention wrapped under RSA: harvest-now-decrypt-later.
    let archive = find(&r, "services/archive/archive.py", "RSA-3072").expect("archive RSA");
    assert_eq!(archive["assessment"]["priority"], "high");
    assert_eq!(archive["assessment"]["scope"], "Archive protection");
    assert_eq!(archive["assessment"]["exposure"]["horizon"], "confidentiality");

    // Payment signatures must stay non-repudiable, so they are high too.
    let pay = find(&r, "services/payments/src/main/java/bank/payments/PaymentSigner.java", "ECDSA").expect("payment ECDSA");
    assert_eq!(pay["assessment"]["priority"], "high");
    assert_eq!(pay["assessment"]["exposure"]["horizon"], "non-repudiation");

    // Java "AES" defaults to ECB.
    let ecb = find(&r, "services/payments/src/main/java/bank/payments/PaymentSigner.java", "AES-ECB").expect("AES-ECB");
    assert_eq!(ecb["assessment"]["priority"], "critical");

    // The upgraded edge offers a hybrid group with a classical fallback.
    let edge = find(&r, "infra/edge/openssl.cnf", "groups").expect("edge groups");
    assert_eq!(edge["asset"]["pq_offered"], true);
    assert_eq!(edge["assessment"]["priority"], "low");

    // The PQ pilot is informational.
    let pilot = find(&r, "services/pq-pilot/kem.go", "ML-KEM-768").expect("ML-KEM");
    assert_eq!(pilot["assessment"]["priority"], "info");

    // Blockchain custody is flagged as transaction signing.
    let sol = find(&r, "services/custody/contracts/Vault.sol", "ECDSA-secp256k1").expect("ecrecover");
    assert_eq!(sol["usage"], "transaction-signing");
}

#[test]
fn private_key_contents_never_leave_the_file() {
    let (_, out) = run(&["scan", bank().to_str().unwrap(), "-f", "cbom"]);
    assert!(out.contains("private-key"));
    assert!(!out.contains("NOT A KEY"), "fixture body leaked into the CBOM");
    let (_, out) = run(&["scan", bank().to_str().unwrap(), "-f", "json"]);
    assert!(!out.contains("NOT A KEY"), "fixture body leaked into JSON");
}

#[test]
fn cbom_structure() {
    let (code, out) = run(&["scan", bank().to_str().unwrap(), "-f", "cbom"]);
    assert_eq!(code, 0);
    let bom: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(bom["bomFormat"], "CycloneDX");
    assert_eq!(bom["specVersion"], "1.6");
    let comps = bom["components"].as_array().unwrap();
    let refs: std::collections::HashSet<&str> = comps.iter().map(|c| c["bom-ref"].as_str().unwrap()).collect();
    assert_eq!(refs.len(), comps.len(), "bom-refs must be unique");
    for d in bom["dependencies"].as_array().unwrap() {
        assert!(refs.contains(d["ref"].as_str().unwrap()));
        for x in d["dependsOn"].as_array().unwrap() {
            assert!(refs.contains(x.as_str().unwrap()), "dangling ref {x}");
        }
    }
    let kinds: Vec<&str> = comps.iter().filter_map(|c| c["cryptoProperties"]["assetType"].as_str()).collect();
    for k in ["algorithm", "certificate", "protocol", "related-crypto-material"] {
        assert!(kinds.contains(&k), "missing {k}");
    }
}

#[test]
fn fail_on_gates_ci() {
    let (code, _) = run(&["scan", bank().to_str().unwrap(), "--fail-on", "critical", "-f", "sarif"]);
    assert_eq!(code, 1);
    let pilot = bank().join("services/pq-pilot");
    let (code, _) = run(&["scan", pilot.to_str().unwrap(), "--fail-on", "medium"]);
    assert_eq!(code, 0);
}

/// Every SARIF result names a rule that `tool.driver.rules` declares, so a
/// consumer can resolve it. The bank has hybrid findings above the Info
/// priority, reported under AQ000.
#[test]
fn every_sarif_result_names_a_declared_rule() {
    let (code, out) = run(&["scan", bank().to_str().unwrap(), "-f", "sarif"]);
    assert_eq!(code, 0);
    let sarif: serde_json::Value = serde_json::from_str(&out).expect("SARIF is JSON");
    let run = &sarif["runs"][0];
    let declared: Vec<&str> = run["tool"]["driver"]["rules"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect();
    let used: std::collections::BTreeSet<&str> = run["results"].as_array().unwrap().iter().map(|r| r["ruleId"].as_str().unwrap()).collect();
    assert!(used.contains("AQ000"), "the bank has hybrid or post-quantum results: {used:?}");
    for id in used {
        assert!(declared.contains(&id), "result rule {id} is not declared in {declared:?}");
    }
}

#[test]
fn classify_and_mosca() {
    let (code, out) = run(&["classify", "X25519MLKEM768", "SHA1withRSA", "2.16.840.1.101.3.4.3.18"]);
    assert_eq!(code, 0);
    assert!(out.contains("hybrid-pq"));
    assert!(out.contains("classically-broken"));
    assert!(out.contains("ML-DSA-65"));
    let (code, out) = run(&["mosca", "-x", "10", "-y", "5"]);
    assert_eq!(code, 0);
    assert!(out.contains("45.0%"), "{out}");
}

#[test]
fn bad_input_is_exit_2() {
    let (code, _) = run(&["scan", "/no/such/dir"]);
    assert_eq!(code, 2);
}
