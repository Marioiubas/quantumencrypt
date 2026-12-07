//! `aegisq attest`, `aegisq verify` and `diff --require-signed`
//! (feature `experimental-signing`, off by default, UNREVIEWED).
//!
//! The fixtures in `tests/fixtures/signing/` are TEST ONLY: two small reports
//! and SSHSIG signatures over them made with `ssh-keygen -Y sign` and keys that
//! were deleted straight after (see the README there). No private key is
//! committed or read by these tests.
//!
//! Acceptance (docs/PLAN_1.0.md, 05-05-attest):
//! * flipping one byte in the report, or in the signature, makes `verify`
//!   exit 1;
//! * stripping the signature makes `diff --require-signed` exit 2; a valid
//!   SSHSIG from an allowed signer exits 0;
//! * a signer not in allowed-signers exits 1;
//! * every output of `verify` is labelled UNREVIEWED.

#![cfg(feature = "experimental-signing")]

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const NAMESPACE: &str = "aegisq-report";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/signing")
}

fn fixture(name: &str) -> String {
    fixtures().join(name).to_str().unwrap().to_string()
}

fn aegisq(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).env_remove("SOURCE_DATE_EPOCH").output().expect("run aegisq")
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("aegisq exited normally, not by a signal")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn expect(args: &[&str], want: i32) -> Output {
    let out = aegisq(args);
    assert_eq!(
        code(&out),
        want,
        "aegisq {args:?} exited {}, expected {want}\nstdout: {}\nstderr: {}",
        code(&out),
        stdout(&out),
        stderr(&out)
    );
    out
}

/// Every run of `verify` names its review state, whatever the outcome.
fn assert_unreviewed(out: &Output) {
    let all = format!("{}{}", stdout(out), stderr(out));
    assert!(all.contains("UNREVIEWED"), "output not labelled UNREVIEWED:\n{all}");
}

/// Copy fixtures into a temporary directory, so a test can alter them.
fn copy(dir: &Path, names: &[&str]) {
    for n in names {
        std::fs::copy(fixtures().join(n), dir.join(n)).unwrap();
    }
}

fn path(dir: &Path, name: &str) -> String {
    dir.join(name).to_str().unwrap().to_string()
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// verify

#[test]
fn a_valid_ed25519_signature_from_an_allowed_signer_verifies() {
    let out = expect(
        &["verify", &fixture("before.json"), "--sig", &fixture("before.json.sig"), "--allowed-signers", &fixture("allowed_signers")],
        0,
    );
    assert_unreviewed(&out);
    let text = stdout(&out);
    assert!(text.contains("alice@example.test"), "{text}");
    assert!(text.contains("ED25519") || text.contains("ssh-ed25519"), "{text}");
}

#[test]
fn a_valid_ecdsa_p256_signature_verifies_and_sig_defaults_to_report_dot_sig() {
    // No --sig: the signature is looked for at <report>.sig, where
    // `ssh-keygen -Y sign` writes it.
    let out = expect(&["verify", &fixture("after.json"), "--allowed-signers", &fixture("allowed_signers")], 0);
    assert_unreviewed(&out);
    assert!(stdout(&out).contains("bob@example.test"), "{}", stdout(&out));
}

#[test]
fn flipping_any_byte_of_the_report_fails_verification() {
    let tmp = tempfile::tempdir().unwrap();
    copy(tmp.path(), &["before.json", "before.json.sig"]);
    let original = std::fs::read(tmp.path().join("before.json")).unwrap();
    // The first byte, one in the middle and the last.
    for at in [0, original.len() / 2, original.len() - 1] {
        let mut bytes = original.clone();
        bytes[at] ^= 0x01;
        std::fs::write(tmp.path().join("before.json"), &bytes).unwrap();
        let out = expect(
            &[
                "verify",
                &path(tmp.path(), "before.json"),
                "--sig",
                &path(tmp.path(), "before.json.sig"),
                "--allowed-signers",
                &fixture("allowed_signers"),
            ],
            1,
        );
        assert_unreviewed(&out);
    }
}

#[test]
fn flipping_any_byte_of_the_signature_fails_verification() {
    let tmp = tempfile::tempdir().unwrap();
    copy(tmp.path(), &["before.json", "before.json.sig"]);
    let original = std::fs::read(tmp.path().join("before.json.sig")).unwrap();
    let body_start = original.iter().position(|&b| b == b'\n').unwrap() + 1;
    let body_end = original.len() - "-----END SSH SIGNATURE-----\n".len();
    let mut checked = 0;
    for at in body_start..body_end {
        if !original[at].is_ascii_alphanumeric() {
            continue;
        }
        // Change one base64 character to another, so the armour still parses
        // where it can and the signature bytes themselves change.
        let mut bytes = original.clone();
        bytes[at] = if bytes[at] == b'A' { b'B' } else { b'A' };
        std::fs::write(tmp.path().join("before.json.sig"), &bytes).unwrap();
        let out = aegisq(&["verify", &path(tmp.path(), "before.json"), "--allowed-signers", &fixture("allowed_signers")]);
        assert_eq!(code(&out), 1, "flipping byte {at} of the signature: stdout {} stderr {}", stdout(&out), stderr(&out));
        assert_unreviewed(&out);
        checked += 1;
    }
    assert!(checked > 100, "only {checked} positions checked");
}

#[test]
fn a_signer_not_in_allowed_signers_fails() {
    let out = expect(
        &[
            "verify",
            &fixture("before.json"),
            "--sig",
            &fixture("before.json.mallory.sig"),
            "--allowed-signers",
            &fixture("allowed_signers"),
        ],
        1,
    );
    assert_unreviewed(&out);
    assert!(format!("{}{}", stdout(&out), stderr(&out)).contains("not in the allowed signers"), "{}", stderr(&out));
}

#[test]
fn a_signature_for_another_namespace_fails() {
    // A signature an allowed key made for something else (a commit, a file)
    // must not count as a signature over a report.
    let out = expect(
        &[
            "verify",
            &fixture("before.json"),
            "--sig",
            &fixture("before.json.other-namespace.sig"),
            "--allowed-signers",
            &fixture("allowed_signers"),
        ],
        1,
    );
    assert_unreviewed(&out);
    assert!(stderr(&out).contains("namespace"), "{}", stderr(&out));
}

#[test]
fn a_signature_from_another_report_fails() {
    let out = expect(
        &["verify", &fixture("before.json"), "--sig", &fixture("after.json.sig"), "--allowed-signers", &fixture("allowed_signers")],
        1,
    );
    assert_unreviewed(&out);
}

#[test]
fn unsupported_key_types_are_refused_even_when_listed() {
    // ECDSA P-384 is listed in this allowed-signers file, but only Ed25519
    // and ECDSA P-256 are accepted.
    let tmp = tempfile::tempdir().unwrap();
    let carol = std::fs::read_to_string(fixtures().join("carol.pub")).unwrap();
    let file = tmp.path().join("allowed");
    std::fs::write(&file, format!("carol@example.test {carol}")).unwrap();
    let out = expect(
        &["verify", &fixture("before.json"), "--sig", &fixture("before.json.p384.sig"), "--allowed-signers", file.to_str().unwrap()],
        1,
    );
    assert_unreviewed(&out);
}

#[test]
fn an_entry_restricted_to_other_namespaces_does_not_authorise_reports() {
    let tmp = tempfile::tempdir().unwrap();
    let alice = std::fs::read_to_string(fixtures().join("alice.pub")).unwrap();
    let file = tmp.path().join("allowed");
    std::fs::write(&file, format!("alice@example.test namespaces=\"file,other\" {alice}")).unwrap();
    expect(&["verify", &fixture("before.json"), "--sig", &fixture("before.json.sig"), "--allowed-signers", file.to_str().unwrap()], 1);
    std::fs::write(&file, format!("alice@example.test namespaces=\"file,{NAMESPACE}\" {alice}")).unwrap();
    expect(&["verify", &fixture("before.json"), "--sig", &fixture("before.json.sig"), "--allowed-signers", file.to_str().unwrap()], 0);
}

#[test]
fn allowed_signers_options_that_would_be_ignored_are_errors() {
    // Silently ignoring a restriction would widen trust, so options AegisQ
    // does not implement are refused (exit 2), as is anything malformed.
    let tmp = tempfile::tempdir().unwrap();
    let alice = std::fs::read_to_string(fixtures().join("alice.pub")).unwrap();
    let file = tmp.path().join("allowed");
    for line in [
        format!("alice@example.test cert-authority {alice}"),
        format!("alice@example.test valid-before=\"20300101\" {alice}"),
        format!("alice@example.test valid-after=\"20200101\" {alice}"),
        format!("alice@example.test namespaces=\"aegisq-*\" {alice}"),
        format!("alice@example.test no-such-option {alice}"),
        "alice@example.test ssh-ed25519 not-base64!".to_string(),
        "alice@example.test".to_string(),
        "alice@example.test ssh-ed25519".to_string(),
        format!("alice@example.test namespaces=\"unterminated {alice}"),
    ] {
        std::fs::write(&file, format!("# a comment\n\n{line}\n")).unwrap();
        let out = expect(
            &["verify", &fixture("before.json"), "--sig", &fixture("before.json.sig"), "--allowed-signers", file.to_str().unwrap()],
            2,
        );
        assert!(stderr(&out).contains("line 3"), "{line}: {}", stderr(&out));
    }
}

#[test]
fn errors_never_echo_the_content_of_the_files() {
    // A file passed by mistake (a private key, a secret) must not be copied
    // to the terminal or a CI log.
    let tmp = tempfile::tempdir().unwrap();
    let marker = "SECRETMARKER0123456789";
    let file = tmp.path().join("allowed");
    std::fs::write(&file, format!("{marker} ssh-ed25519 {marker}\n")).unwrap();
    let out = expect(&["verify", &fixture("before.json"), "--allowed-signers", file.to_str().unwrap()], 2);
    assert!(!format!("{}{}", stdout(&out), stderr(&out)).contains(marker));
    let sig = tmp.path().join("sig");
    std::fs::write(&sig, format!("-----BEGIN SSH SIGNATURE-----\n{marker}\n-----END SSH SIGNATURE-----\n")).unwrap();
    let out =
        expect(&["verify", &fixture("before.json"), "--sig", sig.to_str().unwrap(), "--allowed-signers", &fixture("allowed_signers")], 1);
    assert!(!format!("{}{}", stdout(&out), stderr(&out)).contains(marker));
}

#[test]
fn private_keys_are_refused_unread() {
    // AegisQ never reads private keys. A file with a private-key header given
    // as a signature or as allowed signers is refused before it is parsed.
    let tmp = tempfile::tempdir().unwrap();
    let key = tmp.path().join("id_ed25519");
    let body = "b3BlbnNzaC1rZXktdjEAAAAACkTESTONLYNOTAKEY";
    std::fs::write(&key, format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n")).unwrap();
    for args in [
        vec!["verify", "REPORT", "--sig", "KEY", "--allowed-signers", "SIGNERS"],
        vec!["verify", "REPORT", "--sig", "SIG", "--allowed-signers", "KEY"],
    ] {
        let report = fixture("before.json");
        let sig = fixture("before.json.sig");
        let signers = fixture("allowed_signers");
        let k = key.to_str().unwrap();
        let args: Vec<&str> = args
            .iter()
            .map(|a| match *a {
                "REPORT" => report.as_str(),
                "SIG" => sig.as_str(),
                "SIGNERS" => signers.as_str(),
                "KEY" => k,
                other => other,
            })
            .collect();
        let out = expect(&args, 2);
        assert!(stderr(&out).contains("private key"), "{}", stderr(&out));
        assert!(!format!("{}{}", stdout(&out), stderr(&out)).contains(body));
    }
}

#[test]
fn oversized_inputs_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let big = tmp.path().join("big");
    std::fs::write(&big, vec![b'#'; 2 * 1024 * 1024]).unwrap();
    expect(&["verify", &fixture("before.json"), "--sig", &fixture("before.json.sig"), "--allowed-signers", big.to_str().unwrap()], 2);
    // An oversized signature cannot be a valid one: a verification failure.
    expect(&["verify", &fixture("before.json"), "--sig", big.to_str().unwrap(), "--allowed-signers", &fixture("allowed_signers")], 1);
}

#[test]
fn missing_files_are_usage_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let none = path(tmp.path(), "none");
    expect(&["verify", &none, "--allowed-signers", &fixture("allowed_signers")], 2);
    expect(&["verify", &fixture("before.json"), "--sig", &none, "--allowed-signers", &fixture("allowed_signers")], 2);
    expect(&["verify", &fixture("before.json"), "--allowed-signers", &none], 2);
    expect(&["verify", &fixture("before.json")], 2);
}

// ---------------------------------------------------------------------------
// attest

#[test]
fn attest_writes_an_in_toto_statement_over_the_exact_bytes() {
    let report = std::fs::read(fixtures().join("before.json")).unwrap();
    let out = expect(&["attest", &fixture("before.json")], 0);
    let s: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(s["_type"], "https://in-toto.io/Statement/v1");
    assert_eq!(s["subject"].as_array().unwrap().len(), 1);
    assert_eq!(s["subject"][0]["name"], "before.json");
    assert_eq!(s["subject"][0]["digest"]["sha256"], sha256_hex(&report));
    assert_eq!(s["predicateType"], "https://github.com/marioiubas/quantumencrypt/attestation/report/v0");
    let p = &s["predicate"];
    assert_eq!(p["tool"], "aegisq");
    assert_eq!(p["tool_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(p["report_format"], "aegisq-json");
    assert_eq!(p["report_schema_version"], "1");
    assert_eq!(p["report_tool_version"], "0.5.0-dev");
    assert_eq!(p["policy_sha256"], Value::Null);
    assert_eq!(p["reproducible"], false);
    assert_eq!(p["review"], "UNREVIEWED");
    assert!(stderr(&out).contains("UNREVIEWED"), "{}", stderr(&out));
}

#[test]
fn attest_is_deterministic_and_records_policy_and_reproducible() {
    let policy = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/policy/archive-key-transport.toml");
    let policy_bytes = std::fs::read(&policy).unwrap();
    let args = ["attest", &fixture("after.json"), "--policy", policy.to_str().unwrap(), "--reproducible"];
    let one = expect(&args, 0);
    let two = expect(&args, 0);
    assert_eq!(one.stdout, two.stdout, "attest output differs between runs");
    let s: Value = serde_json::from_slice(&one.stdout).unwrap();
    assert_eq!(s["predicate"]["policy_sha256"], sha256_hex(&policy_bytes));
    assert_eq!(s["predicate"]["reproducible"], true);
}

#[test]
fn attest_wraps_the_statement_in_an_unsigned_dsse_envelope() {
    let statement = expect(&["attest", &fixture("before.json")], 0).stdout;
    let out = expect(&["attest", &fixture("before.json"), "--format", "dsse"], 0);
    let e: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(e["payloadType"], "application/vnd.in-toto+json");
    assert_eq!(e["signatures"], Value::Array(vec![]));
    // The payload is the statement's exact bytes, base64 (standard alphabet,
    // padded), so an external signer signs what `--format statement` prints.
    use base64::Engine;
    let decoded = base64::engine::general_purpose::STANDARD.decode(e["payload"].as_str().unwrap()).unwrap();
    assert_eq!(decoded, statement);
}

#[test]
fn attest_predicate_format_prints_the_predicate_alone() {
    let out = expect(&["attest", &fixture("before.json"), "--format", "predicate"], 0);
    let p: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(p["tool"], "aegisq");
    assert!(p.get("_type").is_none());
}

#[test]
fn attest_takes_nothing_from_a_report_it_cannot_vouch_for() {
    // Non-JSON input, or JSON whose version fields are not plain version
    // strings, is still attested by digest, but those fields are null.
    let tmp = tempfile::tempdir().unwrap();
    let md = tmp.path().join("report.md");
    std::fs::write(&md, "# Report\n").unwrap();
    let s: Value = serde_json::from_slice(&expect(&["attest", md.to_str().unwrap()], 0).stdout).unwrap();
    assert_eq!(s["predicate"]["report_format"], "other");
    assert_eq!(s["predicate"]["report_schema_version"], Value::Null);
    let odd = tmp.path().join("odd.json");
    std::fs::write(&odd, r#"{"tool":"aegisq","schema_version":"1\u001b[31m","version":"x y"}"#).unwrap();
    let s: Value = serde_json::from_slice(&expect(&["attest", odd.to_str().unwrap()], 0).stdout).unwrap();
    assert_eq!(s["predicate"]["report_schema_version"], Value::Null);
    assert_eq!(s["predicate"]["report_tool_version"], Value::Null);
    let cbom = tmp.path().join("x.cdx.json");
    std::fs::write(&cbom, r#"{"bomFormat":"CycloneDX","specVersion":"1.6"}"#).unwrap();
    let s: Value = serde_json::from_slice(&expect(&["attest", cbom.to_str().unwrap()], 0).stdout).unwrap();
    assert_eq!(s["predicate"]["report_format"], "cyclonedx");
}

#[test]
fn attest_has_no_key_option() {
    // AegisQ never signs: there is no way to hand it a key.
    let out = expect(&["attest", "--help"], 0);
    let help = stdout(&out);
    assert!(!help.contains("--key"), "{help}");
    let out = expect(&["verify", "--help"], 0);
    assert!(!stdout(&out).contains("--key"));
}

#[test]
fn verify_checks_a_signed_statement_against_the_report() {
    // The committed statement was written by `aegisq attest before.json` and
    // signed with `ssh-keygen -Y sign -n aegisq-report`.
    let args = |report: &str| {
        vec![
            "verify".to_string(),
            report.to_string(),
            "--statement".to_string(),
            fixture("before.statement.json"),
            "--allowed-signers".to_string(),
            fixture("allowed_signers"),
        ]
    };
    let run = |a: Vec<String>| aegisq(&a.iter().map(String::as_str).collect::<Vec<_>>());
    let ok = run(args(&fixture("before.json")));
    assert_eq!(code(&ok), 0, "{}{}", stdout(&ok), stderr(&ok));
    assert_unreviewed(&ok);
    // The signature over the statement is valid, but the statement names
    // another report.
    let wrong = run(args(&fixture("after.json")));
    assert_eq!(code(&wrong), 1, "{}{}", stdout(&wrong), stderr(&wrong));
    assert!(stderr(&wrong).contains("digest"), "{}", stderr(&wrong));
    // A flipped byte in the report.
    let tmp = tempfile::tempdir().unwrap();
    let mut bytes = std::fs::read(fixtures().join("before.json")).unwrap();
    bytes[10] ^= 0x20;
    std::fs::write(tmp.path().join("before.json"), &bytes).unwrap();
    let flipped = run(args(&path(tmp.path(), "before.json")));
    assert_eq!(code(&flipped), 1);
}

#[test]
fn the_committed_statement_matches_what_attest_writes() {
    // Apart from the writing tool's version, which changes every release.
    let committed: Value = serde_json::from_slice(&std::fs::read(fixtures().join("before.statement.json")).unwrap()).unwrap();
    let mut now: Value = serde_json::from_slice(&expect(&["attest", &fixture("before.json")], 0).stdout).unwrap();
    now["predicate"]["tool_version"] = committed["predicate"]["tool_version"].clone();
    assert_eq!(committed, now);
}

// ---------------------------------------------------------------------------
// diff --require-signed

#[test]
fn diff_require_signed_accepts_signed_inputs() {
    let out = expect(
        &["diff", &fixture("before.json"), &fixture("after.json"), "--require-signed", "--allowed-signers", &fixture("allowed_signers")],
        0,
    );
    assert!(stderr(&out).contains("UNREVIEWED"), "{}", stderr(&out));
    assert!(stdout(&out).contains("MD5"), "{}", stdout(&out));
}

#[test]
fn diff_require_signed_refuses_a_stripped_signature() {
    let tmp = tempfile::tempdir().unwrap();
    copy(tmp.path(), &["before.json", "after.json", "after.json.sig"]);
    // before.json.sig is missing.
    let out = expect(
        &[
            "diff",
            &path(tmp.path(), "before.json"),
            &path(tmp.path(), "after.json"),
            "--require-signed",
            "--allowed-signers",
            &fixture("allowed_signers"),
        ],
        2,
    );
    assert!(stderr(&out).contains("unsigned"), "{}", stderr(&out));
    assert!(stdout(&out).is_empty(), "no diff is printed: {}", stdout(&out));
}

#[test]
fn diff_require_signed_refuses_an_invalid_signature() {
    let tmp = tempfile::tempdir().unwrap();
    copy(tmp.path(), &["before.json", "before.json.sig", "after.json"]);
    // A signature, but over the other report.
    std::fs::copy(fixtures().join("before.json.sig"), tmp.path().join("after.json.sig")).unwrap();
    let out = expect(
        &[
            "diff",
            &path(tmp.path(), "before.json"),
            &path(tmp.path(), "after.json"),
            "--require-signed",
            "--allowed-signers",
            &fixture("allowed_signers"),
        ],
        2,
    );
    assert!(stdout(&out).is_empty());
    // A flipped byte in a signed report.
    copy(tmp.path(), &["after.json.sig"]);
    let mut bytes = std::fs::read(tmp.path().join("before.json")).unwrap();
    bytes[20] ^= 0x01;
    std::fs::write(tmp.path().join("before.json"), &bytes).unwrap();
    expect(
        &[
            "diff",
            &path(tmp.path(), "before.json"),
            &path(tmp.path(), "after.json"),
            "--require-signed",
            "--allowed-signers",
            &fixture("allowed_signers"),
        ],
        2,
    );
}

#[test]
fn diff_require_signed_needs_allowed_signers() {
    expect(&["diff", &fixture("before.json"), &fixture("after.json"), "--require-signed"], 2);
    expect(&["diff", &fixture("before.json"), &fixture("after.json"), "--allowed-signers", &fixture("allowed_signers")], 2);
}

#[test]
fn diff_without_require_signed_is_unchanged() {
    let tmp = tempfile::tempdir().unwrap();
    copy(tmp.path(), &["before.json", "after.json"]);
    expect(&["diff", &path(tmp.path(), "before.json"), &path(tmp.path(), "after.json")], 0);
}
