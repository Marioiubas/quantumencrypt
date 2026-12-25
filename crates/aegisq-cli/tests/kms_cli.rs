//! End-to-end: KMS inventory from AWS, Google Cloud and Azure CLI JSON
//! exports (workstream 07-05, THREAT_MODEL T33).
//!
//! The fixture `examples/kms/cli/` holds `aws kms describe-key` output (one
//! key, and a list of them), `aws kms list-keys`, `gcloud kms keys list
//! --format=json`, `az keyvault key show` and `az keyvault key list` output,
//! an Azure export saved as `.txt` (read only with `--kms-export`) and a
//! JSON file that only talks about exports. Its key material is fake:
//! `Plaintext`, `CiphertextBlob` and the JWK members `d`, `dp`, `dq`, `p`,
//! `q`, `qi` and `k` hold the base64 of `AEGISQ-FAKE-...` markers, so these
//! tests can check that none of them reaches any output format.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/kms/cli")
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).output().expect("run aegisq");
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn scan_json(args: &[&str]) -> Value {
    let mut all = vec!["scan", "-f", "json", "--min-priority", "info"];
    all.extend_from_slice(args);
    let (code, out, err) = run(&all);
    assert_eq!(code, 0, "{out}{err}");
    serde_json::from_str(&out).expect("valid JSON")
}

type Row = (String, String, String, String, String);

/// (path, detector, algorithm, usage, evidence) of every finding, sorted.
fn rows(r: &Value) -> Vec<Row> {
    let mut v: Vec<Row> = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            assert!(f["location"]["line"].is_null() || !f["detector"].as_str().unwrap().starts_with("kms-cli."), "{f}");
            (
                f["location"]["path"].as_str().unwrap().to_string(),
                f["detector"].as_str().unwrap().to_string(),
                f["algorithm"]["name"].as_str().unwrap_or("").to_string(),
                f["usage"].as_str().unwrap().to_string(),
                f["evidence"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    v.sort();
    v
}

fn row(p: &str, d: &str, a: &str, u: &str, e: &str) -> Row {
    (p.to_string(), d.to_string(), a.to_string(), u.to_string(), e.to_string())
}

fn auto_rows() -> Vec<Row> {
    let mut v = vec![
        row(
            "aws-describe-key.json",
            "kms-cli.aws",
            "RSA-3072",
            "authentication",
            r#"key 0b1e7f7c-1a2b-4c3d-8e9f-0a1b2c3d4e5f: KeySpec = "RSA_3072", KeyUsage = "SIGN_VERIFY", Origin = "AWS_KMS", KeyState = "Enabled""#,
        ),
        row(
            "aws-keys.json",
            "kms-cli.aws",
            "AES-256-GCM",
            "data-encryption",
            r#"key 1c2d3e4f-0000-4000-8000-000000000001: KeySpec = "SYMMETRIC_DEFAULT", KeyUsage = "ENCRYPT_DECRYPT", Origin = "AWS_KMS", KeyState = "Enabled""#,
        ),
        row(
            "aws-keys.json",
            "kms-cli.aws",
            "ECDH-P256",
            "key-establishment",
            r#"key mrk-[REDACTED]: KeySpec = "ECC_NIST_P256", KeyUsage = "KEY_AGREEMENT", Origin = "AWS_KMS", KeyState = "Enabled""#,
        ),
        row(
            "aws-keys.json",
            "kms-cli.aws",
            "ML-DSA-65",
            "authentication",
            r#"key 1c2d3e4f-0000-4000-8000-000000000003: KeySpec = "ML_DSA_65", KeyUsage = "SIGN_VERIFY", Origin = "AWS_KMS", KeyState = "Enabled""#,
        ),
        row(
            "aws-keys.json",
            "kms-cli.aws",
            "HMAC-SHA-256",
            "integrity",
            r#"key 1c2d3e4f-0000-4000-8000-000000000004: KeySpec = "HMAC_256", KeyUsage = "GENERATE_VERIFY_MAC", Origin = "EXTERNAL", KeyState = "PendingDeletion""#,
        ),
        row(
            "aws-keys.json",
            "kms-cli.aws",
            "",
            "authentication",
            r#"key 1c2d3e4f-0000-4000-8000-000000000005: KeySpec = "SM2", KeyUsage = "SIGN_VERIFY", Origin = "AWS_KMS", KeyState = "Enabled""#,
        ),
        row(
            "azure-key-show.json",
            "kms-cli.azure",
            "RSA",
            "key-establishment",
            r#"key card-vault-kek: kty = "RSA-HSM", key_ops = ["wrapKey", "unwrapKey"]"#,
        ),
        row(
            "gcp-keys.json",
            "kms-cli.gcp",
            "AES-256-GCM",
            "data-encryption",
            r#"key payments/ledger-dek: purpose = "ENCRYPT_DECRYPT", algorithm = "GOOGLE_SYMMETRIC_ENCRYPTION", protectionLevel = "SOFTWARE""#,
        ),
        row(
            "gcp-keys.json",
            "kms-cli.gcp",
            "ECDSA-P384",
            "authentication",
            r#"key payments/swift-signing: purpose = "ASYMMETRIC_SIGN", algorithm = "EC_SIGN_P384_SHA384", protectionLevel = "HSM""#,
        ),
        row(
            "gcp-keys.json",
            "kms-cli.gcp",
            "RSA-4096",
            "data-encryption",
            r#"key archive/statement-archive: purpose = "ASYMMETRIC_DECRYPT", algorithm = "RSA_DECRYPT_OAEP_4096_SHA256", protectionLevel = "HSM""#,
        ),
        row(
            "gcp-keys.json",
            "kms-cli.gcp",
            "ML-DSA-65",
            "authentication",
            r#"key payments/pq-pilot: purpose = "ASYMMETRIC_SIGN", algorithm = "PQ_SIGN_ML_DSA_65", protectionLevel = "SOFTWARE""#,
        ),
        row(
            "gcp-keys.json",
            "kms-cli.gcp",
            "",
            "key-establishment",
            r#"key payments/hybrid-kem: purpose = "KEY_ENCAPSULATION", algorithm = "KEM_XWING", protectionLevel = "SOFTWARE""#,
        ),
        // The fake private members of the key above (U1b-10).
        row("azure-key-show.json", "pem.private-key", "RSA", "unknown", "JSON Web Key of type RSA with the member d"),
    ];
    v.sort();
    v
}

/// The fake private parts of the keys in it (U1b-10), which are reported
/// whether the file is named as an export or not.
fn private_rows() -> [Row; 2] {
    [
        row("azure-keys.txt", "pem.private-key", "", "unknown", "JSON Web Key of type oct with the member k"),
        row("azure-keys.txt", "pem.private-key", "ECDSA-secp256k1", "unknown", "JSON Web Key of type EC with the member d"),
    ]
}

fn export_rows() -> Vec<Row> {
    let mut v = vec![
        row(
            "azure-keys.txt",
            "kms-cli.azure",
            "AES",
            "data-encryption",
            r#"key statement-dek: kty = "oct-HSM", key_ops = ["encrypt", "decrypt"]"#,
        ),
        row(
            "azure-keys.txt",
            "kms-cli.azure",
            "ECDSA-secp256k1",
            "authentication",
            r#"key customer-token-signing: kty = "EC", crv = "P-256K", key_ops = ["sign", "verify"]"#,
        ),
    ];
    v.extend(private_rows());
    v.sort();
    v
}

fn warnings(r: &Value) -> Vec<String> {
    r["warnings"].as_array().unwrap().iter().map(|w| w.as_str().unwrap().to_string()).collect()
}

const NOT_ANALYSED: [&str; 5] = [
    "aws-keys.json: the key spec of 1 key is missing, unclear or not one that AegisQ knows, so it is not classified",
    "aws-list-keys.json: aws kms list-keys output names 2 keys but not their key specs; \
     run aws kms describe-key for each key to read them",
    "azure-key-list.json: az keyvault key list output names 2 keys but not their types; \
     run az keyvault key show for each key to read them",
    PQ_TEMPLATE,
    OTHER_SPEC,
];
/// `hybrid-kem` (and an SM2 key of AWS) has a spec that the name table does
/// not have: it is reported without an algorithm, so it is not analysed.
const OTHER_SPEC: &str = "gcp-keys.json: the key spec of 1 key is missing, unclear or not one that AegisQ knows, so it is not classified";
/// `pq-pilot` has a post-quantum version template, which only new versions
/// get: its versions may be of a classical algorithm (U4b-4).
const PQ_TEMPLATE: &str = "gcp-keys.json: the version template of 1 key is post-quantum, which says nothing about the \
     versions that exist; run gcloud kms keys versions list --format=json for each key to read them";

#[test]
fn fixture_exports_yield_key_spec_and_usage_findings_for_each_cloud() {
    let r = scan_json(&[fixture().to_str().unwrap()]);
    let mut want = auto_rows();
    want.extend(private_rows());
    want.sort();
    assert_eq!(rows(&r), want);
    assert_eq!(warnings(&r), NOT_ANALYSED);
    // Six exports are recognised by shape; the .txt export and the runbook
    // that only mentions exports are not.
    assert_eq!(r["stats"]["by_kind"]["kms-cli"], 6, "{}", r["stats"]);

    let f = r["findings"].as_array().unwrap();
    let from = |detector: &'static str| move |f: &&Value| f["algorithm"]["name"] == "ML-DSA-65" && f["detector"] == detector;
    let template = f.iter().find(from("kms-cli.gcp")).unwrap();
    assert_eq!(template["confidence"], "medium");
    assert!(template["notes"].to_string().contains("only new versions get"), "{template}");
    // The two lists of names, the post-quantum template and the SM2 key.
    assert_eq!(r["stats"]["skipped_unreadable"], 4, "{}", r["stats"]);
    let pq = f.iter().find(from("kms-cli.aws")).unwrap();
    assert_eq!(pq["algorithm"]["status"], "quantum-resistant");
    assert_eq!(pq["confidence"], "high");
    let sm2 = f.iter().find(|f| f["evidence"].as_str().unwrap().contains("SM2")).unwrap();
    assert_eq!(sm2["confidence"], "low");
    assert!(sm2["notes"].to_string().contains("SM2 is not in AegisQ's KMS name table"), "{sm2}");
    let pending = f.iter().find(|f| f["algorithm"]["name"] == "HMAC-SHA-256").unwrap();
    assert!(pending["notes"].to_string().contains("PendingDeletion"), "{pending}");
    let rsa = f.iter().find(|f| f["detector"] == "kms-cli.azure").unwrap();
    assert!(rsa["notes"].to_string().contains("key size is not in the export"), "{rsa}");
}

#[test]
fn kms_export_reads_a_file_that_is_not_auto_detected() {
    let dir = fixture();
    let txt = dir.join("azure-keys.txt");
    // Inside the scanned tree: read once, as an export.
    let r = scan_json(&[dir.to_str().unwrap(), "--kms-export", txt.to_str().unwrap()]);
    let mut want = auto_rows();
    want.extend(export_rows());
    want.sort();
    assert_eq!(rows(&r), want);
    assert_eq!(r["stats"]["by_kind"]["kms-cli"], 7);
    assert_eq!(warnings(&r), NOT_ANALYSED);

    // Alone, without a path: the export is the subject.
    let r = scan_json(&["--kms-export", txt.to_str().unwrap()]);
    let display = txt.to_str().unwrap().replace('\\', "/");
    let want: Vec<Row> = export_rows().into_iter().map(|(_, d, a, u, e)| (display.clone(), d, a, u, e)).collect();
    assert_eq!(rows(&r), want);
    assert_eq!(r["subject"], "azure-keys.txt", "{}", r["subject"]);
    assert!(warnings(&r).is_empty(), "{:?}", warnings(&r));

    // Outside the scanned tree, next to another export, and given twice.
    let other = tempfile::tempdir().unwrap();
    let aws = dir.join("aws-describe-key.json");
    let r = scan_json(&[
        other.path().to_str().unwrap(),
        "--kms-export",
        txt.to_str().unwrap(),
        "--kms-export",
        aws.to_str().unwrap(),
        "--kms-export",
        txt.to_str().unwrap(),
    ]);
    assert_eq!(r["findings"].as_array().unwrap().len(), 5, "{}", r["findings"]);
}

#[test]
fn kms_export_of_a_file_that_is_not_an_export_is_a_warning() {
    let dir = tempfile::tempdir().unwrap();
    let path = |n: &str| dir.path().join(n).to_str().unwrap().replace('\\', "/");
    std::fs::write(path("notes.json"), "{\"KeyId\": \"AEGISQ-FAKE-SECRET\"}").unwrap();
    std::fs::write(path("broken.out"), "[{\"KeyMetadata\": {\"KeySpec\": \"AEGISQ-FAKE-SECRET").unwrap();
    let r = scan_json(&["--kms-export", &path("notes.json"), "--kms-export", &path("broken.out")]);
    assert!(r["findings"].as_array().unwrap().is_empty(), "{}", r["findings"]);
    assert_eq!(
        warnings(&r),
        [
            format!("{}: not a recognised AWS, Google Cloud or Azure KMS CLI export; key specs not read", path("notes.json")),
            format!("{}: not readable as a KMS CLI export (JSON error at line 1, column 48); key specs not read", path("broken.out")),
        ]
    );
    assert!(!r.to_string().contains("AEGISQ"), "{r}");
}

#[test]
fn kms_export_usage_errors_exit_2() {
    let (code, _, err) = run(&["scan", "--kms-export", "/definitely/not/here.json"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("/definitely/not/here.json"), "{err}");
    let image = fixture().join("aws-keys.json");
    let (code, _, err) = run(&["scan", "--image", image.to_str().unwrap(), "--kms-export", image.to_str().unwrap()]);
    assert_eq!(code, 2, "{err}");
}

/// T33: the fake data key, ciphertext, JWK private members, public modulus,
/// descriptions, labels and tags appear in no output format.
#[test]
fn key_material_appears_in_no_output() {
    let dir = tempfile::tempdir().unwrap();
    let out = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    let txt = fixture().join("azure-keys.txt");
    let mut args = vec![
        "scan".to_string(),
        fixture().to_str().unwrap().to_string(),
        "--kms-export".into(),
        txt.to_str().unwrap().to_string(),
        "--min-priority".into(),
        "info".into(),
    ];
    for (flag, name) in [("--json", "r.json"), ("--cbom", "r.cdx.json"), ("--sarif", "r.sarif"), ("--markdown", "r.md")] {
        args.push(flag.into());
        args.push(out(name));
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (code, text, err) = run(&args);
    assert_eq!(code, 0, "{text}{err}");
    let mut outputs = vec![("text", text)];
    for name in ["r.json", "r.cdx.json", "r.sarif", "r.md"] {
        outputs.push((name, std::fs::read_to_string(out(name)).unwrap()));
    }
    let leaks = [
        "AEGISQ-FAKE",
        "AEGISQ FAKE",
        // The base64 of every fake value, and the prefix they share.
        "QUVHSVNRLUZBS0UtQVdTLVBMQUlOVEVYVC1EQVRBLUtFWQ",
        "QUVHSVNRLUZBS0UtQVdTLUNJUEhFUlRFWFQtQkxPQg",
        "QUVHSVNRLUZBS0UtQVpVUkUtUlNBLUQ",
        "QUVHSVNRLUZBS0UtQVpVUkUtUlNBLVA",
        "QUVHSVNRLUZBS0UtQVpVUkUtUlNBLVE",
        "QUVHSVNRLUZBS0UtQVpVUkUtT0NULUs",
        "QUVHSVNRLUZBS0UtQVpVUkUtRUMtRA",
        "QUVHSVNR",
        // Field names that are never read, and values outside the allow-list.
        "Plaintext",
        "CiphertextBlob",
        "\"d\"",
        "\"k\"",
        "000000000000",
        "core banking database",
        "simulated-bank-kv",
        "vault.azure.net",
        "projects/simulated-bank",
        "documentation-only",
    ];
    for (name, content) in &outputs {
        assert!(content.contains("ML-DSA-65") && content.contains("ECDSA-secp256k1"), "{name} lacks the KMS findings");
        for leak in leaks {
            assert!(!content.contains(leak), "{leak} leaked into {name}");
        }
    }
}

/// Exports are recognised by shape, not by file name: an export with any
/// `.json` name is read, and a `.json` file of another shape is not.
#[test]
fn exports_are_recognised_by_shape() {
    let dir = tempfile::tempdir().unwrap();
    let copy = |from: &str, to: &str| std::fs::copy(fixture().join(from), dir.path().join(to)).unwrap();
    copy("gcp-keys.json", "inventory-2026.json");
    copy("not-an-export.json", "runbook.json");
    std::fs::write(dir.path().join("package.json"), "{\"name\": \"x\", \"dependencies\": {\"node-forge\": \"1.3.1\"}}").unwrap();
    let r = scan_json(&[dir.path().to_str().unwrap()]);
    let kms: Vec<Row> = rows(&r).into_iter().filter(|r| r.1.starts_with("kms-cli.")).collect();
    assert_eq!(kms.len(), 5, "{kms:?}");
    assert!(kms.iter().all(|r| r.0 == "inventory-2026.json"), "{kms:?}");
    assert_eq!(warnings(&r), [PQ_TEMPLATE, OTHER_SPEC].map(|w| w.replace("gcp-keys", "inventory-2026")));
    assert_eq!(r["stats"]["by_kind"]["kms-cli"], 1);
}

#[test]
fn fixture_directory_has_a_readme() {
    assert!(Path::new(&fixture()).join("README.md").is_file());
}
