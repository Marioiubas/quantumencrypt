//! Cloud keys that a Terraform file, a state file or a KMS export declares
//! must be reported or counted: nothing here may leave a scan complete and
//! silent, or give a key a class its file does not say (THREAT_MODEL T33).

use aegisq_core::{Confidence, Finding};
use aegisq_discovery::{scan, scan_kms_exports, ScanOptions, ScanResult};

fn run_with(name: &str, text: &[u8], opts: &ScanOptions) -> ScanResult {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(name), text).unwrap();
    std::fs::write(dir.path().join("other.py"), "x = 1\n").unwrap();
    scan(dir.path(), opts).unwrap()
}

fn run(name: &str, text: &str) -> ScanResult {
    run_with(name, text.as_bytes(), &ScanOptions::default())
}

fn state(text: &str) -> ScanResult {
    run_with("terraform.tfstate", text.as_bytes(), &ScanOptions { include_tfstate: true, ..ScanOptions::default() })
}

fn complete(r: &ScanResult) -> bool {
    r.stats.incomplete_because().is_empty()
}

fn names(r: &ScanResult) -> Vec<String> {
    r.findings.iter().map(name).collect()
}

fn name(f: &Finding) -> String {
    f.algorithm.as_ref().map_or_else(|| "?".into(), |a| a.name.clone())
}

// ---------------------------------------------------------------- Terraform

#[test]
fn state_under_every_backup_name_needs_the_option() {
    let text = r#"{"version": 4, "resources": [{"mode": "managed", "type": "tls_private_key", "name": "k", "instances":
        [{"attributes": {"algorithm": "RSA", "rsa_bits": 2048, "private_key_pem": "-----BEGIN RSA PRIVATE KEY-----\nQUVHSVNR\n-----END RSA PRIVATE KEY-----\n"}}]}]}"#;
    for name in [
        "terraform.tfstate.1692000000.backup",
        "terraform.tfstate.bak",
        "terraform.tfstate~",
        "terraform.tfstate.orig",
        "terraform.tfstate.json",
        "terraform.tfstate-old",
        "prod.TFSTATE.old",
    ] {
        let r = run(name, text);
        assert!(r.findings.is_empty(), "{name}: {:?}", r.findings);
        assert_eq!(r.stats.skipped_tfstate, 1, "{name}");
        let r = run_with(name, text.as_bytes(), &ScanOptions { include_tfstate: true, ..ScanOptions::default() });
        assert_eq!(names(&r), ["RSA-2048"], "{name}");
    }
    // Terraform reads this one as configuration.
    assert_eq!(names(&run("x.tfstate.tf", "resource \"tls_private_key\" \"k\" {\n  algorithm = \"RSA\"\n}\n")), ["RSA-2048"]);
}

#[test]
fn every_name_of_a_configuration_file_is_read() {
    let hcl = "resource \"aws_kms_key\" \"k\" {\n  customer_master_key_spec = \"RSA_2048\"\n  key_usage = \"SIGN_VERIFY\"\n}\n";
    let json = r#"{"resource":{"aws_kms_key":{"k":{"customer_master_key_spec":"RSA_2048","key_usage":"SIGN_VERIFY"}}}}"#;
    for (name, text) in [("a.tf", hcl), ("a.tofu", hcl), ("a.tf.json", json), ("a.tofu.json", json)] {
        let r = run(name, text);
        assert_eq!(names(&r), ["RSA-2048"], "{name}");
        assert!(complete(&r), "{name}: {:?}", r.warnings);
    }
}

#[test]
fn the_json_syntax_is_read_as_terraform_reads_it() {
    // Lists of objects in every place, a repeated `resource`, a nested block
    // and an expression.
    let r = run(
        "a.tf.json",
        r#"{"//": "comment", "resource": [{"aws_kms_key": [{"a": [{"key_spec": "RSA_3072"}]}]}],
        "resource": {"google_kms_crypto_key": {"g": {"purpose": "ASYMMETRIC_SIGN", "version_template": [{"algorithm": "EC_SIGN_P384_SHA384"}]}},
          "tls_private_key": {"t": {"algorithm": "RSA", "rsa_bits": "4096"}},
          "aws_db_instance": {"d": {"password": "AEGISQ-FAKE"}}},
        "ephemeral": {"tls_private_key": {"e": {"algorithm": "${var.a}"}}}}"#,
    );
    assert_eq!(names(&r), ["RSA-3072", "ECDSA-P384", "RSA-4096", "?"], "{:?}", r.warnings);
    assert!(r.findings[3].notes.iter().any(|n| n.contains("set by an expression")));
    assert!(!format!("{r:?}").contains("AEGISQ"));
    for bad in ["{\"resource\": ", "[]", "{} {}"] {
        let r = run("a.tf.json", bad);
        assert!(!complete(&r) && r.warnings.len() == 1, "{bad}: {:?}", r.warnings);
    }
}

#[test]
fn files_that_only_set_values_are_counted() {
    for name in ["prod.tfvars", "prod.auto.tfvars.json", "terragrunt.hcl"] {
        assert!(!complete(&run(name, "spec = \"RSA_2048\"\n")), "{name}");
    }
}

/// The key is in the module; the file that sets its spec must not pass.
#[test]
fn a_module_call_that_sets_a_key_spec_is_counted() {
    for (name, text) in [
        ("a.tf", "module \"kms\" {\n source = \"x\"\n key_spec = \"RSA_2048\"\n}\n"),
        ("a.tf.json", r#"{"module": {"kms": {"source": "x", "key_spec": "RSA_2048"}}}"#),
    ] {
        assert!(!complete(&run(name, text)), "{name}");
        assert!(complete(&run(name, &text.replace("key_spec", "description"))), "{name}");
    }
}

#[test]
fn sizes_and_specs_are_read_in_every_way_to_write_a_constant() {
    let one = |body: &str| run("a.tf", &format!("resource {body}\n"));
    for (body, want) in [
        ("\"tls_private_key\" \"k\" {\n algorithm = \"RSA\"\n rsa_bits = \"1024\"\n}", "RSA-1024"),
        ("\"azurerm_key_vault_key\" \"k\" {\n key_type = \"RSA\"\n key_size = \"2048\"\n}", "RSA-2048"),
        ("\"aws_kms_key\" \"k\" {\n key_spec = null\n customer_master_key_spec = \"RSA_2048\"\n}", "RSA-2048"),
        ("\"aws_kms_key\" \"k\" {\n key_spec = (\"RSA_2048\")\n}", "RSA-2048"),
        ("\"aws_kms_key\" \"k\" {\n key_spec = \"${\"RSA_2048\"}\"\n}", "RSA-2048"),
        ("\"aws_kms_key\" \"k\" {\n key_spec = \"SYMMETRIC_DEFAULT\"\n customer_master_key_spec = \"RSA_2048\"\n}", "RSA-2048"),
        (
            "\"google_kms_crypto_key\" \"k\" {\n purpose = \"ASYMMETRIC_SIGN\"\n dynamic \"version_template\" {\n for_each = [1]\n content {\n algorithm = \"RSA_SIGN_PSS_2048_SHA256\"\n}\n}\n}",
            "RSA-2048",
        ),
        ("\"awscc_kms_key\" \"k\" {\n key_spec = \"RSA_2048\"\n}", "RSA-2048"),
        ("\"aws_kms_replica_key\" \"k\" {\n primary_key_arn = \"x\"\n}", "?"),
        ("\"azurerm_key_vault_managed_hardware_security_module_key\" \"k\" {\n key_type = \"EC-HSM\"\n curve = \"P-384\"\n}", "ECDSA-P384"),
        (
            "\"azurerm_key_vault_certificate\" \"k\" {\n certificate_policy {\n key_properties {\n key_type = \"RSA\"\n key_size = 2048\n}\n}\n}",
            "RSA-2048",
        ),
    ] {
        assert_eq!(names(&one(body)), [want], "{body}");
    }
    let r = run("a.tf", "ephemeral \"tls_private_key\" \"k\" {\n algorithm = \"RSA\"\n}\n");
    assert_eq!(names(&r), ["RSA-2048"]);
    // A size that is not known is said to be.
    for body in [
        "\"azurerm_key_vault_key\" \"k\" {\n key_type = \"RSA\"\n key_size = var.s\n}",
        "\"azurerm_key_vault_key\" \"k\" {\n key_type = \"EC\"\n}",
        "\"tls_private_key\" \"k\" {\n algorithm = \"RSA\"\n rsa_bits = var.s\n}",
        "\"tls_private_key\" \"k\" {\n algorithm = \"ECDSA\"\n ecdsa_curve = var.s\n}",
    ] {
        let r = one(body);
        assert_eq!(r.findings[0].confidence, Confidence::Medium, "{body}");
        assert!(r.findings[0].notes.iter().any(|n| n.contains("is not known from this file")), "{body}: {:?}", r.findings[0].notes);
    }
    // One NUL byte in a comment: Terraform reads the file.
    let r = run_with("a.tf", b"# \0\nresource \"aws_kms_key\" \"k\" {\n key_spec = \"RSA_2048\"\n}\n", &ScanOptions::default());
    assert!(names(&r) == ["RSA-2048"] || !complete(&r), "{:?}", r.warnings);
}

#[test]
fn state_never_takes_a_default_for_a_missing_attribute() {
    let with = |instance: &str| {
        state(&format!(
            r#"{{"version": 4, "resources": [{{"mode": "managed", "type": "aws_kms_key", "name": "k", "instances": [{instance}]}}]}}"#
        ))
    };
    let r = with(r#"{"attributes_flat": {"customer_master_key_spec": "RSA_2048", "key_usage": "SIGN_VERIFY", "policy": "AEGISQ-FAKE"}}"#);
    assert_eq!(names(&r), ["RSA-2048"]);
    assert!(!format!("{r:?}").contains("AEGISQ"));
    let r = with("{}");
    assert_eq!(names(&r), ["?"], "not AES");
    let r = state(
        r#"{"version": 4, "resources": [{"mode": "managed", "type": "google_kms_crypto_key", "name": "k", "instances":
        [{"attributes_flat": {"purpose": "ASYMMETRIC_SIGN", "version_template.#": "1", "version_template.0.algorithm": "EC_SIGN_P256_SHA256"}}]}]}"#,
    );
    assert_eq!(names(&r), ["ECDSA-P256"]);
}

#[test]
fn state_that_is_encrypted_or_of_another_version_is_not_read() {
    for text in [
        r#"{"serial":1,"lineage":"x","meta":{},"encrypted_data":"AAAA","encryption_version":"v0"}"#,
        r#"{"version": 4}"#,
        r#"{"resources": []}"#,
        "{}",
    ] {
        let r = state(text);
        assert!(!complete(&r) && r.warnings.len() == 1, "{text}: {:?}", r.warnings);
    }
}

// ------------------------------------------------------------------ exports

#[test]
fn several_outputs_in_one_file_and_wrapped_ones_are_read() {
    let key = |id: &str| format!(r#"{{"KeyMetadata":{{"KeyId":"{id}","KeySpec":"RSA_2048","KeyUsage":"SIGN_VERIFY"}}}}"#);
    let (a, b) = (key("a"), key("b"));
    let version = r#"[{"name": "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1", "algorithm": "RSA_SIGN_PSS_2048_SHA256", "state": "ENABLED"}]"#;
    let escaped = r#"[{"name": "projects\/p\/locations\/l\/keyRings\/r\/cryptoKeys\/k", "purpose": "ASYMMETRIC_SIGN", "versionTemplate": {"algorithm": "RSA_SIGN_PSS_2048_SHA256"}}]"#;
    for (text, n) in [
        (format!("{a}\n{b}\n"), 2),
        (format!("{a}{b}"), 2),
        (format!(r#"{{"keys":[{a},{{"x":{b}}}]}}"#), 2),
        (version.to_string(), 1),
        (escaped.to_string(), 1),
    ] {
        let r = run("k.json", &text);
        assert_eq!(names(&r), vec!["RSA-2048"; n], "{text}");
        assert!(complete(&r), "{text}: {:?}", r.warnings);
    }
}

#[test]
fn an_export_that_is_read_in_part_or_not_at_all_is_counted() {
    for text in [
        r#"{"KeyMetadata":{"KeyId":"a","KeySpec":"RSA_2048","KeySpec":"SYMMETRIC_DEFAULT"}}"#,
        r#"{"KeyId":"a","KeySpec":"RSA_2048","KeySpec":"SYMMETRIC_DEFAULT"}"#,
        r#"{"KeyMetadata":{"KeyId":"a","KeySpec":"RSA_2048"}} trailing"#,
        r#"{"KeyMetadata":["RSA_2048"]}"#,
        r#"{"KeyMetadata":{"KeySpec":"RSA_"#,
        r#"{"Keys":[{"KeyId":"a","KeyArn":"arn:aws:kms:x"}]}"#,
        r#"[{"kid":"https://v.vault.azure.net/keys/a"}]"#,
    ] {
        let r = run("k.json", text);
        assert!(!complete(&r) && !r.warnings.is_empty(), "{text}: {:?}", r.warnings);
        // The same for a file that is named as an export.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k.out");
        std::fs::write(&path, text).unwrap();
        let r = scan_kms_exports(&ScanOptions { kms_exports: vec![path], ..ScanOptions::default() }).unwrap();
        assert!(!complete(&r), "{text}: {:?}", r.warnings);
    }
}

/// What evidence shows as `[REDACTED]` must not stand in a note.
#[test]
fn notes_repeat_no_value_that_evidence_redacts() {
    let token = format!("ghp_{}", "a1B2c3D4e5".repeat(4).get(..36).unwrap());
    let tf = run("a.tf", &format!("resource \"aws_kms_key\" \"k\" {{\n key_spec = \"{token}\"\n}}\n"));
    let json = run("k.json", &format!(r#"{{"KeyMetadata":{{"KeyId":"k","KeySpec":"{token}","KeyState":"{token}"}}}}"#));
    for r in [tf, json] {
        assert_eq!(r.findings.len(), 1);
        assert!(!format!("{r:?}").contains(&token), "{:?}", r.findings);
    }
    // A number in a field that takes a name is dropped, as the note says.
    let tf = run("a.tf", "resource \"aws_kms_key\" \"k\" {\n key_spec = 4929123412341234\n}\n");
    let json = run(
        "k.json",
        r#"[{"KeyId":"k","KeySpec":4929123412341234},{"kid":"https://v.vault.azure.net/keys/a","kty":"RSA","key_size":4929123412341234}]"#,
    );
    for r in [tf, json] {
        assert!(!format!("{r:?}").contains("4929123412341234"), "{:?}", r.findings);
    }
}
