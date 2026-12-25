//! End-to-end: KMS inventory from Terraform `.tf` files and, with
//! `--include-tfstate`, Terraform state (workstream 07-04, THREAT_MODEL T33).
//!
//! The fixture `examples/kms/terraform/` holds AWS, Google Cloud, Azure and
//! `tls_private_key` resources and a `terraform.tfstate`. Its secrets are
//! `AEGISQ-FAKE-...` markers and its private key bodies are the base64 of
//! such markers, so these tests can check that none of them reaches any
//! output format.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/kms/terraform")
}

fn run(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).output().expect("run aegisq");
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned())
}

fn scan_json(path: &Path, extra: &[&str]) -> Value {
    let mut args = vec!["scan", path.to_str().unwrap(), "-f", "json"];
    args.extend_from_slice(extra);
    let (code, out) = run(&args);
    assert_eq!(code, 0, "{out}");
    serde_json::from_str(&out).expect("valid JSON")
}

/// (path, line, detector, algorithm, usage) of every finding, sorted.
fn rows(r: &Value) -> Vec<(String, Option<u64>, String, String, String)> {
    let mut v: Vec<_> = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["location"]["path"].as_str().unwrap().to_string(),
                f["location"]["line"].as_u64(),
                f["detector"].as_str().unwrap().to_string(),
                f["algorithm"]["name"].as_str().unwrap_or("").to_string(),
                f["usage"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    v.sort();
    v
}

fn row(p: &str, line: Option<u64>, d: &str, a: &str, u: &str) -> (String, Option<u64>, String, String, String) {
    (p.to_string(), line, d.to_string(), a.to_string(), u.to_string())
}

fn tf_rows() -> Vec<(String, Option<u64>, String, String, String)> {
    vec![
        row("aws.tf", Some(4), "terraform.aws_kms_key", "AES-256-GCM", "data-encryption"),
        row("aws.tf", Some(10), "terraform.aws_kms_key", "RSA-3072", "authentication"),
        row("aws.tf", Some(22), "terraform.aws_kms_key", "ECDH-P256", "key-establishment"),
        row("aws.tf", Some(27), "terraform.aws_kms_key", "ML-DSA-65", "authentication"),
        row("aws.tf", Some(32), "terraform.aws_kms_key", "", "data-encryption"),
        row("azure.tf", Some(3), "terraform.azurerm_key_vault_key", "RSA-2048", "key-establishment"),
        row("azure.tf", Some(11), "terraform.azurerm_key_vault_key", "ECDSA-P384", "authentication"),
        row("gcp.tf", Some(8), "terraform.google_kms_crypto_key", "AES-256-GCM", "data-encryption"),
        row("gcp.tf", Some(15), "terraform.google_kms_crypto_key", "ECDSA-P256", "authentication"),
        row("gcp.tf", Some(30), "terraform.google_kms_crypto_key", "RSA-2048", "data-encryption"),
        row("tls.tf", Some(4), "terraform.tls_private_key", "RSA-4096", "authentication"),
        row("tls.tf", Some(9), "terraform.tls_private_key", "Ed25519", "authentication"),
    ]
}

/// The key with `key_spec = var.kms_key_spec`: it is reported, and its spec
/// counts as not analysed (V7-3).
const UNDECIDED: &str = "aws.tf: the key spec of 1 resource(s) is set by an expression, so it is not known; \
     a spec that the file names for it is reported as a possible one";

#[test]
fn fixture_tf_files_yield_key_spec_and_usage_findings_for_each_cloud() {
    let r = scan_json(&fixture(), &[]);
    assert_eq!(rows(&r), tf_rows());

    let f = r["findings"].as_array().unwrap();
    let signing = f.iter().find(|f| f["location"]["line"] == 10 && f["location"]["path"] == "aws.tf").unwrap();
    assert_eq!(signing["evidence"], r#"aws_kms_key.payment_signing: customer_master_key_spec = "RSA_3072", key_usage = "SIGN_VERIFY""#);
    assert_eq!(signing["confidence"], "high");
    let variable = f.iter().find(|f| f["location"]["line"] == 32).unwrap();
    assert_eq!(variable["confidence"], "low");
    assert!(variable["notes"].to_string().contains("set by an expression"), "{variable}");
    let pq = f.iter().find(|f| f["algorithm"]["name"] == "ML-DSA-65").unwrap();
    assert_eq!(pq["algorithm"]["status"], "quantum-resistant");

    // The state file is skipped, with a warning, and counted as excluded.
    assert_eq!(
        r["warnings"],
        serde_json::json!([
            UNDECIDED,
            "terraform.tfstate: Terraform state skipped: it can hold secrets and private keys in plain text \
             (--include-tfstate reads key specs from it through an allow-list)"
        ])
    );
    assert_eq!(r["stats"]["skipped_excluded"], 1);
    assert_eq!(r["stats"]["skipped_unreadable"], 1);
    assert_eq!(r["stats"]["by_kind"]["terraform"], 4);
}

#[test]
fn include_tfstate_reads_key_specs_from_state() {
    let r = scan_json(&fixture(), &["--include-tfstate"]);
    let mut want = tf_rows();
    want.push(row("terraform.tfstate", None, "terraform.aws_kms_key", "RSA-3072", "authentication"));
    want.push(row("terraform.tfstate", None, "terraform.tls_private_key", "RSA-4096", "authentication"));
    want.sort();
    assert_eq!(rows(&r), want);
    assert_eq!(r["warnings"], serde_json::json!([UNDECIDED]));
    assert_eq!(r["stats"]["by_kind"]["terraform-state"], 1);
}

/// T33: the private key, the database password, the sensitive output, the
/// policy and the tags in the fixture appear in no output format, whether or
/// not the state is read.
#[test]
fn secrets_and_key_bodies_appear_in_no_output() {
    for extra in [&[][..], &["--include-tfstate"][..]] {
        let dir = tempfile::tempdir().unwrap();
        let out = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
        let mut args = vec!["scan".to_string(), fixture().to_str().unwrap().to_string(), "--min-priority".into(), "info".into()];
        for (flag, name) in [("--json", "r.json"), ("--cbom", "r.cdx.json"), ("--sarif", "r.sarif"), ("--markdown", "r.md")] {
            args.push(flag.into());
            args.push(out(name));
        }
        args.extend(extra.iter().map(|s| s.to_string()));
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let (code, text) = run(&args);
        assert_eq!(code, 0, "{text}");
        let mut outputs = vec![("text", text)];
        for name in ["r.json", "r.cdx.json", "r.sarif", "r.md"] {
            outputs.push((name, std::fs::read_to_string(out(name)).unwrap()));
        }
        let leaks = [
            // Every fake secret and the decoded key bodies.
            "AEGISQ-FAKE",
            "AEGISQ FAKE",
            "hunter2",
            // The key bodies' base64, and any prefix of it.
            "QUVHSVNRLUZBS0UtVEZTVEFURS1SU0EtS0VZLUJPRFktTk9ULUEtS0VZ",
            "QUVHSVNRLUZBS0UtVEZTVEFURS1PUEVOU1NILUtFWS1OT1QtQS1LRVk=",
            "QUVHSVNR",
            // PEM framing of the state's keys, and attribute names never read.
            "BEGIN RSA PRIVATE KEY",
            "BEGIN OPENSSH PRIVATE KEY",
            "private_key_pem",
            "password",
            "Signs outbound payment instructions",
            "var.kms_key_spec",
        ];
        for (name, content) in &outputs {
            assert!(content.contains("RSA-3072"), "{name} ({extra:?}) lacks the KMS findings");
            for leak in leaks {
                assert!(!content.contains(leak), "{leak} leaked into {name} ({extra:?})");
            }
        }
    }
}

/// Malformed HCL and unreadable state are warnings, never a panic or a
/// non-zero exit, and the warning names a position, not the text.
#[test]
fn malformed_terraform_is_a_warning() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("bad.tf"), "resource \"aws_kms_key\" \"k\" {\n  key_spec = \"AEGISQ-FAKE-SECRET\n").unwrap();
    std::fs::write(dir.path().join("deep.tf"), format!("a = {}", "[".repeat(200_000))).unwrap();
    std::fs::write(dir.path().join("bad.tfstate"), "{\"version\": 4, \"resources\": [AEGISQ-FAKE").unwrap();
    std::fs::write(dir.path().join("ok.tf"), "resource \"tls_private_key\" \"k\" {\n  algorithm = \"ED25519\"\n}\n").unwrap();
    let r = scan_json(dir.path(), &["--include-tfstate"]);
    let warnings: Vec<&str> = r["warnings"].as_array().unwrap().iter().map(|w| w.as_str().unwrap()).collect();
    assert_eq!(warnings.len(), 3, "{warnings:?}");
    assert!(warnings[0].starts_with("bad.tf: not a readable Terraform file (HCL parse error at line "), "{warnings:?}");
    assert!(warnings[1].starts_with("bad.tfstate: not readable as Terraform state (JSON error at line 1, column "), "{warnings:?}");
    assert!(warnings[2].starts_with("deep.tf: not a readable Terraform file"), "{warnings:?}");
    assert!(!r.to_string().contains("AEGISQ"), "{r}");
    assert_eq!(rows(&r), [row("ok.tf", Some(1), "terraform.tls_private_key", "Ed25519", "authentication")]);
}

/// U45X-1: names whose paths grow with each step took 600 MB for a file of 8
/// KB, and one of 96 KB ended the program. Run with little address space, so
/// that memory, and not time, decides.
#[cfg(target_os = "linux")]
#[test]
fn names_with_long_paths_take_little_memory() {
    let key = "resource \"aws_kms_key\" \"k\" {\n  key_spec = local.a\n}\n";
    let to_itself = |n: usize| format!("locals {{\n  a = local.a{}\n}}\n{key}", ".x".repeat(n));
    let in_a_ring =
        |n: usize| format!("locals {{\n  a = [local.b{0}, local.b.y]\n  b = [local.a{0}, local.a.z]\n}}\n{key}", ".x".repeat(n));
    let as_json = |n: usize| {
        format!(
            r#"{{"locals": {{"a": "${{local.a{}}}"}}, "resource": {{"aws_kms_key": {{"k": {{"key_spec": "${{local.a}}"}}}}}}}}"#,
            ".x".repeat(n)
        )
    };
    for (name, text) in
        [("main.tf", to_itself(16_000)), ("main.tf", to_itself(64_000)), ("main.tf", in_a_ring(16_000)), ("main.tf.json", as_json(64_000))]
    {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(name), &text).unwrap();
        let script = "ulimit -v 800000 && exec \"$0\" scan \"$1\" --format json";
        let out = Command::new("sh")
            .args(["-c", script, env!("CARGO_BIN_EXE_aegisq")])
            .arg(dir.path())
            .output()
            .expect("run aegisq with a limit");
        assert!(out.status.success(), "{name}, {} bytes: {}", text.len(), String::from_utf8_lossy(&out.stderr));
        let r: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
        assert_eq!(r["findings"].as_array().unwrap().len(), 1);
        assert_eq!(r["coverage"]["complete"], false, "{}", r["warnings"]);
    }
}
