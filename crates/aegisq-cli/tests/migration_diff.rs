//! End-to-end: migrate part of the simulated bank, scan before and after,
//! and check that `aegisq diff` reports the progress honestly.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bank() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/simulated-bank")
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let dest = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_tree(&e.path(), &dest);
        } else {
            fs::copy(e.path(), dest).unwrap();
        }
    }
}

fn edit(path: &Path, from: &str, to: &str) {
    let s = fs::read_to_string(path).unwrap();
    assert!(s.contains(from), "{} does not contain {from:?}", path.display());
    fs::write(path, s.replacen(from, to, 1)).unwrap();
}

fn aegisq(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).output().expect("run aegisq");
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Scan `dir` into `json`, returning the path as a string.
fn scan(dir: &Path, json: &Path) -> String {
    let (code, _) = aegisq(&["scan", dir.to_str().unwrap(), "--json", json.to_str().unwrap()]);
    assert_eq!(code, 0);
    json.to_str().unwrap().to_string()
}

fn migrate(after: &Path) {
    // Archive: RSA key transport replaced by ML-KEM-768.
    fs::write(
        after.join("services/archive/archive.py"),
        r#""""Envelope encryption for statutory record archives, migrated to ML-KEM-768."""
import os

import oqs
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def seal(record: bytes, archive_public_key: bytes) -> tuple[bytes, bytes, bytes]:
    with oqs.KeyEncapsulation("ML-KEM-768") as kem:
        encapsulated, dek = kem.encap_secret(archive_public_key)
    nonce = os.urandom(12)
    return encapsulated, nonce, AESGCM(dek).encrypt(nonce, record, None)
"#,
    )
    .unwrap();
    // Edge: legacy protocols and 3DES removed, hybrid group offered first.
    let nginx = after.join("infra/nginx/nginx.conf");
    edit(&nginx, "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;", "ssl_protocols TLSv1.2 TLSv1.3;");
    edit(&nginx, ":DES-CBC3-SHA", "");
    edit(&nginx, "ssl_ecdh_curve X25519:prime256v1;", "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;");
    // Identity: MD5 session id silenced rather than fixed.
    edit(
        &after.join("services/identity/identity.py"),
        "return hashlib.md5(customer_id.encode()).hexdigest()",
        "return hashlib.md5(customer_id.encode()).hexdigest()  # aegisq:ignore not a security boundary",
    );
    // Unrelated edit that moves code: must not register as a change.
    edit(&after.join("services/interbank/gateway.go"), "package ", "// Settlement gateway.\n\npackage ");
}

#[test]
fn migration_progress_is_reported_honestly() {
    let tmp = tempfile::tempdir().unwrap();
    let (before_dir, after_dir) = (tmp.path().join("before"), tmp.path().join("after"));
    copy_tree(&bank(), &before_dir);
    copy_tree(&bank(), &after_dir);
    migrate(&after_dir);
    let before = scan(&before_dir, &tmp.path().join("before.json"));
    let after = scan(&after_dir, &tmp.path().join("after.json"));

    let (code, out) = aegisq(&["diff", &before, &after, "-f", "json"]);
    assert_eq!(code, 0);
    let d: Value = serde_json::from_str(&out).unwrap();
    let entries = d["entries"].as_array().unwrap();
    let has = |change: &str, asset: &str| entries.iter().any(|e| e["change"] == change && e["asset"] == asset);

    assert!(has("resolved", "RSA-3072"), "archive RSA resolved");
    assert!(has("resolved", "3DES"), "edge 3DES resolved");
    assert!(has("new", "ML-KEM-768"), "archive ML-KEM new");
    assert!(has("new", "X25519MLKEM768"), "edge hybrid group new");
    // Suppression is reported as such, never as resolution.
    assert!(has("suppressed", "MD5"));
    assert!(!has("resolved", "MD5"));
    // Moving code is not a change.
    assert!(!entries.iter().any(|e| e["location"].as_str().unwrap().starts_with("services/interbank/")));
    assert_eq!(d["counts"]["worsened"], 0);
    assert!(d["after"]["summary"]["action_required"].as_u64() < d["before"]["summary"]["action_required"].as_u64());
    assert_eq!(d["after"]["summary"]["suppressed"], 1);

    // Nothing regressed, so a CI gate passes; reversed, it fails.
    assert_eq!(aegisq(&["diff", &before, &after, "--fail-on-new", "low"]).0, 0);
    assert_eq!(aegisq(&["diff", &after, &before, "--fail-on-new", "high"]).0, 1);

    let (_, md) = aegisq(&["diff", &before, &after, "-f", "markdown"]);
    assert!(md.contains("## Resolved ("));
    assert!(md.contains("## Newly suppressed (1)"));
    assert!(md.contains("not a security boundary"));
}

#[test]
fn suppressed_findings_stay_visible() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("bank");
    copy_tree(&bank(), &dir);
    edit(
        &dir.join("services/identity/identity.py"),
        "    return hashlib.md5",
        "    # aegisq:ignore legacy app, retirement tracked in RISK-7\n    return hashlib.md5",
    );
    let root = dir.to_str().unwrap();
    let (_, json) = aegisq(&["scan", root, "-f", "json"]);
    let r: Value = serde_json::from_str(&json).unwrap();
    let md5 = r["findings"].as_array().unwrap().iter().find(|f| f["algorithm"]["name"] == "MD5").unwrap();
    assert_eq!(md5["suppressed"], "legacy app, retirement tracked in RISK-7");
    assert_eq!(r["summary"]["suppressed"], 1);
    assert!(md5["fingerprint"].as_str().unwrap().len() == 16);

    let (_, sarif) = aegisq(&["scan", root, "-f", "sarif"]);
    let s: Value = serde_json::from_str(&sarif).unwrap();
    let results = s["runs"][0]["results"].as_array().unwrap();
    let suppressed: Vec<_> = results.iter().filter(|r| r.get("suppressions").is_some()).collect();
    assert_eq!(suppressed.len(), 1);
    assert_eq!(suppressed[0]["suppressions"][0]["kind"], "inSource");
    assert!(results.iter().all(|r| r["partialFingerprints"]["aegisqFindingHash/v1"].is_string()));

    // --no-suppressions audits what was silenced.
    let (_, audit) = aegisq(&["scan", root, "-f", "json", "--no-suppressions"]);
    let a: Value = serde_json::from_str(&audit).unwrap();
    assert_eq!(a["summary"]["suppressed"], 0);

    // The CBOM of the same scan carries the suppression too: diffed against
    // the JSON it shows no change.
    let cbom = tmp.path().join("x.cbom.json");
    let json = tmp.path().join("x.json");
    aegisq(&["scan", root, "--cbom", cbom.to_str().unwrap(), "--json", json.to_str().unwrap()]);
    let (code, out) = aegisq(&["diff", json.to_str().unwrap(), cbom.to_str().unwrap(), "-f", "json"]);
    assert_eq!(code, 0);
    let d: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(d["entries"], Value::Array(vec![]));
    assert_eq!(d["after"]["summary"]["suppressed"], 1);
}
