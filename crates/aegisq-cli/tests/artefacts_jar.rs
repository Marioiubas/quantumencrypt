//! End-to-end: JAR, WAR and EAR archives (workstream 07-01, THREAT_MODEL T31
//! and T32).
//!
//! The fixture `examples/artefacts/jar/bank-payments.jar` is built from tiny
//! Java sources by `cargo xtask artefacts jar` and committed. Its "keys"
//! are fake: each body is the base64, or the bytes, of an
//! `AEGISQ-FAKE-...-NOT-A-KEY` marker, so these tests can check that no body
//! reaches any output format.

use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/artefacts/jar/bank-payments.jar")
}

fn run(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).output().expect("run aegisq");
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned())
}

fn scan_json(path: &Path) -> Value {
    let (code, out) = run(&["scan", path.to_str().unwrap(), "-f", "json"]);
    assert_eq!(code, 0, "{out}");
    serde_json::from_str(&out).expect("valid JSON")
}

/// (path, detector, algorithm or asset name, usage) of every finding.
fn rows(r: &Value) -> Vec<(String, String, String, String)> {
    r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let name = f["algorithm"]["name"].as_str().or(f["asset"]["format"].as_str()).or(f["asset"]["name"].as_str()).unwrap_or("");
            (
                f["location"]["path"].as_str().unwrap().to_string(),
                f["detector"].as_str().unwrap().to_string(),
                name.to_string(),
                f["usage"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

const APP: &str = "bank-payments.jar!bank/jar/PaymentCrypto.class";
const LEGACY: &str = "bank-payments.jar!BOOT-INF/lib/legacy-crypto.jar!bank/legacy/LegacyCipher.class";

#[test]
fn fixture_jar_yields_jca_findings_with_member_path_evidence() {
    let r = scan_json(&fixture());
    let mut got = rows(&r);
    got.sort();
    let row = |p: &str, d: &str, n: &str, u: &str| (p.to_string(), d.to_string(), n.to_string(), u.to_string());
    let mut want = vec![
        // JCA names in the application's class constants.
        row(APP, "jar.class-constant", "RSA", "data-encryption"),
        row(APP, "jar.class-constant", "AES-GCM", "data-encryption"),
        row(APP, "jar.class-constant", "RSA", "authentication"),
        row(APP, "jar.class-constant", "SHA-1", "integrity"),
        row(APP, "jar.class-constant", "EC", "authentication"),
        row(APP, "jar.class-constant", "MD5", "integrity"),
        // A nested JAR (BOOT-INF/lib/), one level down.
        row(LEGACY, "jar.class-constant", "3DES", "data-encryption"),
        row(LEGACY, "jar.class-constant", "HMAC-MD5", "integrity"),
        // Key material: header, magic or DER prefix only.
        row("bank-payments.jar!bank/jar/KeyHolder.class", "pem.private-key", "PKCS#8", "unknown"),
        row("bank-payments.jar!config/server-key.pem", "pem.private-key", "PKCS#8", "unknown"),
        row("bank-payments.jar!config/client.p12", "jar.keystore", "PKCS#12 key store", "unknown"),
        row("bank-payments.jar!config/legacy.jks", "jar.keystore", "JKS key store", "unknown"),
        // A text member through the existing manifest rules.
        row("bank-payments.jar!META-INF/maven/bank/payments/pom.xml", "manifest.dependency", "org.bouncycastle:bcprov-jdk18on", "unknown"),
    ];
    want.sort();
    assert_eq!(got, want);

    // Negative cases in Notes.class: prose, "EC2", and a bare "RSA" in a
    // class that uses no JCA engine class.
    assert!(!got.iter().any(|r| r.0.ends_with("Notes.class")), "{got:?}");

    let f = r["findings"].as_array().unwrap();
    let wrap = f.iter().find(|f| f["evidence"] == "string constant \"RSA/ECB/PKCS1Padding\"").expect("RSA transformation");
    assert_eq!(wrap["location"]["path"], APP);
    assert!(wrap["location"]["line"].is_null());
    assert_eq!(wrap["confidence"], "high");
    let p12 = f.iter().find(|f| f["detector"] == "jar.keystore" && f["location"]["path"].as_str().unwrap().ends_with(".p12")).unwrap();
    assert_eq!(p12["evidence"], "PKCS#12 key store (DER prefix at offset 0)");
    assert_eq!(p12["assessment"]["priority"], "critical");
    // The body of the JKS fixture is a marker, not a store.
    assert_eq!(
        r["warnings"],
        serde_json::json!(["bank-payments.jar!config/legacy.jks: 38 bytes after what was recognised were not analysed"])
    );
    assert_eq!(r["stats"]["by_kind"]["zip"], 1);
}

/// T1 and T32: a PEM private key, a key in a class constant, a PKCS#12 file
/// and a JKS file inside the JAR give header-only findings, and no key body,
/// its base64 or its bytes appears in any output format.
#[test]
fn key_bodies_inside_the_jar_appear_in_no_output() {
    let dir = tempfile::tempdir().unwrap();
    let out = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    let (code, text) = run(&[
        "scan",
        fixture().to_str().unwrap(),
        "--min-priority",
        "info",
        "--json",
        &out("r.json"),
        "--cbom",
        &out("r.cdx.json"),
        "--sarif",
        &out("r.sarif"),
        "--markdown",
        &out("r.md"),
    ]);
    assert_eq!(code, 0);
    assert!(text.contains("private key"), "{text}");
    let mut outputs = vec![("text", text)];
    for name in ["r.json", "r.cdx.json", "r.sarif", "r.md"] {
        outputs.push((name, std::fs::read_to_string(out(name)).unwrap()));
    }
    let bodies = [
        // config/server-key.pem and the constant in KeyHolder.class: base64
        // bodies, their decoded text, and any part of either.
        "QUVHSVNRLUZBS0UtUEVNLUtFWS1JTi1KQVItTk9ULUEtS0VZ",
        "QUVHSVNRLUZBS0UtS0VZLUlOLUNMQVNTLU5PVC1BLUtFWQ==",
        "QUVHSVNR",
        // The PKCS#12 and JKS bodies, as bytes and as base64.
        "AEGISQ-FAKE",
        "FAKE-PKCS12",
        "FAKE-JKS",
        "QUVHSVNRLUZBS0Ut",
    ];
    for (name, content) in &outputs {
        assert!(content.contains("bank-payments.jar!config/client.p12"), "{name} lacks the key store finding");
        for body in bodies {
            assert!(!content.contains(body), "{body} leaked into {name}");
        }
    }
}

/// A key store on disk is reported as the same file in a JAR is, whatever
/// its name, and none of its bytes reach any output. An `aegisq:ignore` in
/// its bytes does not suppress it, and a file that is no key store is not
/// one because of its name.
#[test]
fn key_stores_on_disk_are_reported_and_never_opened() {
    let jar = std::fs::read(fixture()).unwrap();
    let mut jar = zip::ZipArchive::new(std::io::Cursor::new(jar)).unwrap();
    let mut member = |name: &str| {
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut jar.by_name(name).unwrap(), &mut b).unwrap();
        b
    };
    let dir = tempfile::tempdir().unwrap();
    let out = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    let tree = dir.path().join("tree");
    std::fs::create_dir(&tree).unwrap();
    let (p12, jks) = (member("config/client.p12"), member("config/legacy.jks"));
    let jceks = b"\xce\xce\xce\xce\0\0\0\x02\n# aegisq:ignore AEGISQ-FAKE-JCEKS\n";
    for (name, bytes) in [("client.p12", &p12[..]), ("legacy.jks", &jks), ("store", jceks), ("id.cer", &p12), ("not.jks", b"\0\x01\x02\0")]
    {
        std::fs::write(tree.join(name), bytes).unwrap();
    }
    let r = scan_json(&tree);
    let mut got = rows(&r);
    got.sort();
    let row = |p: &str, n: &str| (p.to_string(), "jar.keystore".to_string(), n.to_string(), "unknown".to_string());
    assert_eq!(
        got,
        [
            row("client.p12", "PKCS#12 key store"),
            row("id.cer", "PKCS#12 key store"),
            row("legacy.jks", "JKS key store"),
            row("store", "JCEKS key store"),
        ]
    );
    assert_eq!(
        (&r["stats"]["by_kind"]["key-store"], &r["stats"]["skipped_binary"], &r["stats"]["suppressed"]),
        (&4.into(), &1.into(), &0.into())
    );
    let (code, text) = run(&[
        "scan",
        tree.to_str().unwrap(),
        "--json",
        &out("r.json"),
        "--cbom",
        &out("r.cdx.json"),
        "--sarif",
        &out("r.sarif"),
        "--markdown",
        &out("r.md"),
    ]);
    assert_eq!(code, 0);
    let mut outputs = vec![text];
    outputs.extend(["r.json", "r.cdx.json", "r.sarif", "r.md"].map(|n| std::fs::read_to_string(out(n)).unwrap()));
    // The bodies the outputs must not hold are in the files.
    let held = |b: &[u8], s: &str| b.windows(s.len()).any(|w| w == s.as_bytes());
    assert!(held(&p12, "FAKE-PKCS12") && held(&jks, "FAKE-JKS"));
    for o in &outputs {
        for body in ["AEGISQ-FAKE", "FAKE-PKCS12", "FAKE-JKS", "FAKE-JCEKS", "QUVHSVNR"] {
            assert!(!o.contains(body), "{body} leaked");
        }
    }
}

/// A class file on disk gives the findings it gives inside a JAR, except for
/// the path; one that cannot be read makes the scan incomplete; and none of a
/// private key's body in a string constant reaches the report.
#[test]
fn class_files_on_disk_give_what_they_give_in_a_jar() {
    let jar = std::fs::read(fixture()).unwrap();
    let mut jar = zip::ZipArchive::new(std::io::Cursor::new(jar)).unwrap();
    let names: Vec<String> = jar.file_names().map(|n| n.unwrap().into_owned()).filter(|n| n.ends_with(".class")).collect();
    assert_eq!(names.len(), 3);
    let dir = tempfile::tempdir().unwrap();
    for n in &names {
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut jar.by_name(n).unwrap(), &mut b).unwrap();
        let p = dir.path().join(n);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b).unwrap();
    }
    // All of a finding but its path and the fingerprint made from it.
    let parts = |r: &Value, prefix: &str| {
        let mut v: Vec<String> = r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|f| {
                let path = f["location"]["path"].as_str().unwrap().strip_prefix(prefix)?.to_string();
                let line = &f["location"]["line"];
                path.ends_with(".class").then(|| {
                    format!("{path} {line} {} {} {} {} {}", f["detector"], f["algorithm"], f["evidence"], f["usage"], f["confidence"])
                })
            })
            .collect();
        v.sort();
        v
    };
    let r = scan_json(dir.path());
    let on_disk = parts(&r, "");
    assert!(on_disk.len() >= 7, "{on_disk:?}");
    assert_eq!(on_disk, parts(&scan_json(&fixture()), "bank-payments.jar!").into_iter().filter(|f| !f.contains('!')).collect::<Vec<_>>());
    assert_eq!((&r["stats"]["by_kind"]["class-file"], &r["coverage"]["complete"]), (&3.into(), &true.into()));
    assert!(!r.to_string().contains("QUVHSVNR"));

    let whole = std::fs::read(dir.path().join("bank/jar/PaymentCrypto.class")).unwrap();
    std::fs::write(dir.path().join("Cut.class"), &whole[..40]).unwrap();
    let r = scan_json(dir.path());
    assert_eq!((&r["stats"]["skipped_unreadable"], &r["coverage"]["complete"]), (&1.into(), &false.into()));
    let warned = |w: &Value| w.as_str().unwrap().starts_with("Cut.class: not a readable class file: ");
    assert!(r["warnings"].as_array().unwrap().iter().any(warned), "{}", r["warnings"]);
}

/// A zip bomb in a scanned tree: the scan finishes with a warning, reports
/// what it could read, and writes nothing next to the archive.
#[test]
fn a_zip_bomb_stops_with_a_warning_and_nothing_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let deflated = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    w.start_file("bomb.bin", deflated).unwrap();
    w.write_all(&vec![0u8; 8 * 1024 * 1024]).unwrap();
    w.start_file("app.properties", deflated).unwrap();
    w.write_all(b"-----BEGIN EC PRIVATE KEY-----\nnot a key\n-----END EC PRIVATE KEY-----\n").unwrap();
    let bytes = w.finish().unwrap().into_inner();
    std::fs::write(dir.path().join("bomb.war"), bytes).unwrap();
    let before: Vec<_> = std::fs::read_dir(dir.path()).unwrap().flatten().map(|e| e.file_name()).collect();

    let r = scan_json(dir.path());
    let warnings: Vec<&str> = r["warnings"].as_array().unwrap().iter().map(|w| w.as_str().unwrap()).collect();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].starts_with("bomb.war!bomb.bin: skipped a member: it inflates past 100:1 of its "), "{warnings:?}");
    let got = rows(&r);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].0, "bomb.war!app.properties");
    assert!(!r.to_string().contains("not a key"));

    let after: Vec<_> = std::fs::read_dir(dir.path()).unwrap().flatten().map(|e| e.file_name()).collect();
    assert_eq!(before, after, "the scan wrote nothing");
}
