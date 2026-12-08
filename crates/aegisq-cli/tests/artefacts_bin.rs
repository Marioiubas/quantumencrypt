//! End-to-end: ELF and PE executables (workstream 07-02) on the fixtures in
//! examples/artefacts/bin/ (made by its build.sh and make_pe.py).
//!
//! - The ELF fixture links libcrypto.so.3 and imports EVP_PKEY_* and RSA_*
//!   functions; the PE fixture imports CNG (bcrypt.dll, ncrypt.dll),
//!   crypt32.dll and CryptoAPI functions from advapi32.dll.
//! - The plain fixtures name the same libraries and functions only in
//!   strings: nothing is reported for them.
//! - Both keygen fixtures hold a TEST ONLY private-key header with filler in
//!   read-only data: reported by its header, the filler in no output format.
//! - Truncated and corrupt copies give warnings, never a crash.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/artefacts/bin")
}

/// TEST ONLY filler after the fixtures' private-key headers.
const BODIES: [&str; 3] = [
    "AEGISQTESTONLY0fakeBODY1line1notAkey2AEGISQTESTONLY0fakeBODY1line1",
    "AEGISQTESTONLY0fakeBODY1line2notAkey2AEGISQTESTONLY0fakeBODY1line2",
    "AEGISQTESTONLY0fakePEbody1line1notAkey2AEGISQTESTONLY0fakePEbody",
];

const BINARIES: [&str; 4] = ["openssl-keygen", "plain", "cng-keygen.exe", "plain.exe"];

fn aegisq(args: &[&str]) -> std::process::Output {
    let out = Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).output().unwrap();
    assert!(matches!(out.status.code(), Some(0 | 1)), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    out
}

fn scan_json(dir: &Path) -> Value {
    let out = aegisq(&["scan", dir.to_str().unwrap(), "-f", "json"]);
    serde_json::from_slice(&out.stdout).unwrap()
}

/// A temporary directory holding copies of the binary fixtures only.
fn binaries_only() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for name in BINARIES {
        fs::copy(fixtures().join(name), dir.path().join(name)).unwrap();
    }
    dir
}

type Row = (String, String, String, String, String);

/// (path, detector, library or asset name, algorithm, evidence) per finding, sorted.
fn rows(r: &Value) -> Vec<Row> {
    let s = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let mut v: Vec<Row> = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let name = f["asset"]["name"].as_str().or(f["asset"]["format"].as_str()).or(f["asset"]["subject"].as_str()).unwrap_or_default();
            (s(&f["location"]["path"]), s(&f["detector"]), name.to_string(), s(&f["algorithm"]["name"]), s(&f["evidence"]))
        })
        .collect();
    v.sort();
    v
}

fn row(path: &str, detector: &str, name: &str, algorithm: &str, evidence: &str) -> Row {
    (path.into(), detector.into(), name.into(), algorithm.into(), evidence.into())
}

#[test]
fn elf_and_pe_fixtures_report_their_crypto_libraries_and_imports() {
    let dir = binaries_only();
    let r = scan_json(dir.path());
    assert!(r["warnings"].as_array().is_none_or(|w| w.is_empty()), "warnings: {}", r["warnings"]);
    let elf = "openssl-keygen";
    let pe = "cng-keygen.exe";
    let mut want = vec![
        row(
            elf,
            "binary.linked-library",
            "libcrypto.so.3",
            "",
            "libcrypto.so.3: EVP_PKEY_CTX_free, EVP_PKEY_CTX_new_id, EVP_PKEY_free, EVP_PKEY_keygen, EVP_PKEY_keygen_init",
        ),
        row(
            elf,
            "binary.imported-symbol",
            "libcrypto.so.3",
            "RSA",
            "libcrypto.so.3: EVP_PKEY_CTX_set_rsa_keygen_bits, RSA_free, RSA_generate_key_ex, RSA_new",
        ),
        row(
            pe,
            "binary.linked-library",
            "bcrypt.dll",
            "",
            "bcrypt.dll: BCryptCloseAlgorithmProvider, BCryptFinalizeKeyPair, BCryptGenerateKeyPair, BCryptOpenAlgorithmProvider, BCryptSignHash",
        ),
        row(pe, "binary.linked-library", "ncrypt.dll", "", "ncrypt.dll: NCryptCreatePersistedKey, NCryptFinalizeKey, NCryptOpenStorageProvider"),
        row(pe, "binary.linked-library", "crypt32.dll", "", "crypt32.dll: CertOpenStore, CryptStringToBinaryA"),
        row(pe, "binary.linked-library", "advapi32.dll", "", "advapi32.dll: CryptAcquireContextW, CryptGenKey"),
    ];
    want.sort();
    let found = rows(&r);
    let libraries: Vec<Row> = found.iter().filter(|r| r.1.starts_with("binary.")).cloned().collect();
    assert_eq!(libraries, want);

    // PEM headers in read-only data: located by section and offset, no line.
    let pem: Vec<(String, String, String)> =
        found.iter().filter(|r| !r.1.starts_with("binary.")).map(|r| (r.0.clone(), r.1.clone(), r.3.clone())).collect();
    let pem_want = [(pe, "pem.private-key", "ECDSA"), (pe, "x509.certificate", "RSA-1024"), (elf, "pem.private-key", "")];
    assert_eq!(pem, pem_want.map(|(p, d, a)| (p.to_string(), d.to_string(), a.to_string())));
    for f in r["findings"].as_array().unwrap() {
        assert!(f["location"]["line"].is_null(), "{f}");
        let e = f["evidence"].as_str().unwrap();
        if f["detector"].as_str().unwrap().starts_with("binary.") {
            assert_eq!(f["confidence"], "low", "{f}");
            assert!(f["notes"][0].as_str().unwrap().starts_with("linked, usage unknown"), "{f}");
        } else {
            assert!(e.starts_with(".rodata at offset 0x") || e.starts_with(".rdata at offset 0x"), "{e}");
        }
    }
    let lib = r["findings"].as_array().unwrap().iter().find(|f| f["asset"]["name"] == "libcrypto.so.3").unwrap();
    assert_eq!(lib["asset"]["ecosystem"], "elf");
    assert_eq!(lib["asset"]["version"], "3");

    // Every binary is read, including the two that report nothing.
    let kinds = &r["stats"]["by_kind"];
    assert_eq!((kinds["elf"].as_u64(), kinds["pe"].as_u64()), (Some(2), Some(2)), "{kinds}");
    assert_eq!(r["stats"]["skipped_binary"], 0);
}

/// Negative cases: library and function names in strings, a key phrase
/// without PEM dashes, and non-crypto imports (kernel32.dll, advapi32.dll's
/// registry functions) report nothing.
#[test]
fn binaries_that_name_crypto_only_in_strings_report_nothing() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["plain", "plain.exe"] {
        fs::copy(fixtures().join(name), dir.path().join(name)).unwrap();
        let bytes = fs::read(dir.path().join(name)).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        // The negative control: the names are in the file.
        assert!(text.contains("bcrypt.dll") && text.contains("EVP_PKEY_keygen"), "{name}");
    }
    let r = scan_json(dir.path());
    assert_eq!(r["findings"].as_array().unwrap().len(), 0, "{}", r["findings"]);
    assert_eq!(r["stats"]["files_scanned"], 2);
}

#[test]
fn the_cbom_lists_each_linked_library_with_the_algorithms_its_imports_name() {
    let dir = binaries_only();
    let out = tempfile::tempdir().unwrap();
    let cbom = out.path().join("bin.cdx.json");
    aegisq(&["scan", dir.path().to_str().unwrap(), "--cbom", cbom.to_str().unwrap(), "-f", "text"]);
    let doc: Value = serde_json::from_slice(&fs::read(&cbom).unwrap()).unwrap();
    let libraries: Vec<&str> =
        doc["components"].as_array().unwrap().iter().filter(|c| c["type"] == "library").map(|c| c["bom-ref"].as_str().unwrap()).collect();
    assert_eq!(
        libraries,
        [
            "library/elf/libcrypto.so.3",
            "library/pe/advapi32.dll",
            "library/pe/bcrypt.dll",
            "library/pe/crypt32.dll",
            "library/pe/ncrypt.dll"
        ]
    );
    let deps = doc["dependencies"].as_array().unwrap();
    let libcrypto = deps.iter().find(|d| d["ref"] == "library/elf/libcrypto.so.3").expect("libcrypto depends on RSA");
    assert_eq!(libcrypto["dependsOn"], serde_json::json!(["crypto/algorithm/rsa"]));
}

#[test]
fn private_key_filler_in_read_only_data_reaches_no_output() {
    let dir = binaries_only();
    // The negative control: the filler is in the inputs.
    let inputs: String = BINARIES.iter().map(|n| String::from_utf8_lossy(&fs::read(dir.path().join(n)).unwrap()).into_owned()).collect();
    for body in BODIES {
        assert!(inputs.contains(body), "{body}");
    }
    let out = tempfile::tempdir().unwrap();
    let o = |name: &str| out.path().join(name).to_str().unwrap().to_string();
    let (json, cbom, sarif, md) = (o("r.json"), o("r.cdx.json"), o("r.sarif"), o("r.md"));
    let text = aegisq(&[
        "scan",
        dir.path().to_str().unwrap(),
        "-f",
        "text",
        "--json",
        &json,
        "--cbom",
        &cbom,
        "--sarif",
        &sarif,
        "--markdown",
        &md,
    ]);
    let mut outputs = vec![("text".to_string(), String::from_utf8_lossy(&text.stdout).into_owned())];
    for p in [&json, &cbom, &sarif, &md] {
        outputs.push((p.clone(), fs::read_to_string(p).unwrap()));
    }
    for (what, content) in &outputs {
        assert!(content.to_lowercase().contains("private key"), "{what}: the private-key findings are reported");
        for body in BODIES {
            assert!(!content.contains(&body[..24]), "{what} holds private-key filler {body}");
        }
    }
}

#[test]
fn truncated_and_corrupt_binaries_give_warnings_not_crashes() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["openssl-keygen", "cng-keygen.exe"] {
        let bytes = fs::read(fixtures().join(name)).unwrap();
        for len in [8, 64, 200, bytes.len() / 2] {
            fs::write(dir.path().join(format!("{name}.cut{len}")), &bytes[..len]).unwrap();
        }
        // Section headers pointing past the end of the file.
        let mut corrupt = bytes.clone();
        if name.ends_with(".exe") {
            corrupt[0x1c0 - 40 + 20..0x1c0 - 40 + 24].copy_from_slice(&u32::MAX.to_le_bytes());
        } else {
            corrupt[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
        }
        fs::write(dir.path().join(format!("{name}.corrupt")), corrupt).unwrap();
    }
    let out = Command::new(env!("CARGO_BIN_EXE_aegisq")).args(["scan", dir.path().to_str().unwrap(), "-f", "json"]).output().unwrap();
    assert!(matches!(out.status.code(), Some(0 | 1)), "{}", String::from_utf8_lossy(&out.stderr));
    let r: Value = serde_json::from_slice(&out.stdout).unwrap();
    let warnings: Vec<&str> = r["warnings"].as_array().unwrap().iter().map(|w| w.as_str().unwrap()).collect();
    for name in ["openssl-keygen.cut8", "openssl-keygen.cut64", "cng-keygen.exe.cut200", "openssl-keygen.corrupt"] {
        assert!(warnings.iter().any(|w| w.starts_with(&format!("{name}: not a readable "))), "{name}: {warnings:#?}");
    }
    for w in &warnings {
        assert!(!w.chars().any(char::is_control), "{w:?}");
    }
}
