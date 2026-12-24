//! End-to-end: container images (workstream 07-03, THREAT_MODEL T31 and
//! T32).
//!
//! The fixtures in `examples/artefacts/oci/` are built by `cargo xtask
//! artefacts oci` (no docker) and committed: the same two layers as an OCI
//! image layout tarball and as a legacy `docker save` tarball. Their private
//! keys are fake: each body is the base64 of an `AEGISQ-FAKE-...-NOT-A-KEY`
//! marker, so these tests can check that no body reaches any output format.
//! Bombs and traversal names are built here, in memory.

use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/artefacts/oci")
}

/// The layer digests of `bank-image.oci.tar` (they change when `cargo xtask artefacts oci` does).
const L1: &str = "sha256:e9246184ca57bd9d114feb6dc60747a4e2f5de3a616f024ae10f3466f8f0fbfb";
const L2: &str = "sha256:c12d8286aa96ddf8f6683aaf9c2c6a577a3c73e8abd3f560bb3dfa5a294dbca5";
/// The same layers' paths in `bank-image.docker.tar`.
const D1: &str = "3ec0e3decc8160a1365025f33e1aaef40809a86494bb7a47d7b0058c37e4332e/layer.tar";
const D2: &str = "b5a93af9dd980faef24b9fa167b81983611e04099224a01812d0f76cf873ad3e/layer.tar";

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).output().expect("run aegisq");
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (out.status.code().unwrap_or(-1), text(&out.stdout), text(&out.stderr))
}

fn scan_json(args: &[&str]) -> Value {
    let mut all = vec!["scan"];
    all.extend_from_slice(args);
    all.extend(["-f", "json", "--min-priority", "info"]);
    let (code, out, err) = run(&all);
    assert_eq!(code, 0, "{err}");
    serde_json::from_str(&out).expect("valid JSON")
}

type Row = (String, String, String, String);

/// (path, detector, algorithm or asset name, usage) of every finding, sorted.
fn rows(r: &Value) -> Vec<Row> {
    let mut v: Vec<Row> = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let name = f["algorithm"]["name"].as_str().or(f["asset"]["format"].as_str()).or(f["asset"]["name"].as_str()).unwrap_or("");
            let s = |v: &Value| v.as_str().unwrap().to_string();
            (s(&f["location"]["path"]), s(&f["detector"]), name.to_string(), s(&f["usage"]))
        })
        .collect();
    v.sort();
    v
}

const PKI: &str = "usr/share/bank-pki/trust-anchors-for-the-settlement-network-trust-anchors-for-the-settlement-network-trust-anchors-for-the-settlement-network-v1";
const TLS: &str =
    "opt/app/config/edge-termination-for-online-banking-edge-termination-for-online-banking-edge-termination-for-online-banking-v2";

/// The findings of the fixture image named `image`, its layers labelled `l1`
/// and `l2`.
fn expected(image: &str, l1: &str, l2: &str) -> Vec<Row> {
    let jar = format!("{l2}!opt/app/bank-payments.jar");
    let row = |p: String, d: &str, n: &str, u: &str| (format!("{image}!{p}"), d.to_string(), n.to_string(), u.to_string());
    let mut want = vec![
        // Layer 1: configuration, an SSH host key, a certificate under a GNU
        // long name, an ELF linking libcrypto, and a key deleted in layer 2.
        row(format!("{l1}!etc/nginx/nginx.conf"), "config.tls.groups-default", "", "key-establishment"),
        row(format!("{l1}!etc/nginx/nginx.conf"), "config.tls.version", "", "key-establishment"),
        row(format!("{l1}!etc/ssh/ssh_host_ed25519_key"), "pem.private-key", "OpenSSH", "unknown"),
        row(format!("{l1}!etc/ssh/sshd_config"), "config.ssh", "", "key-establishment"),
        row(format!("{l1}!etc/ssh/sshd_config"), "config.ssh", "3DES", "data-encryption"),
        row(format!("{l1}!etc/ssh/sshd_config"), "config.ssh", "AES-256-GCM", "data-encryption"),
        row(format!("{l1}!etc/ssh/sshd_config"), "config.ssh", "FFDH-2048", "key-establishment"),
        row(format!("{l1}!etc/ssh/sshd_config"), "config.ssh", "HMAC-SHA-1", "integrity"),
        row(format!("{l1}!etc/ssh/sshd_config"), "config.ssh", "HMAC-SHA-256", "integrity"),
        row(format!("{l1}!etc/ssh/sshd_config"), "config.ssh", "SHA-1", "integrity"),
        row(format!("{l1}!etc/ssh/sshd_config"), "config.ssh", "X25519", "key-establishment"),
        row(format!("{l1}!opt/legacy/legacy-signing.pem"), "pem.private-key", "RSA", "unknown"),
        row(format!("{l1}!usr/local/bin/openssl-keygen"), "binary.imported-symbol", "RSA", "unknown"),
        row(format!("{l1}!usr/local/bin/openssl-keygen"), "binary.linked-library", "libcrypto.so.3", "unknown"),
        row(format!("{l1}!usr/local/bin/openssl-keygen"), "pem.private-key", "PKCS#8", "unknown"),
        row(format!("{l1}!{PKI}/bank-root-ca.pem"), "x509.certificate", "RSA-4096", "authentication"),
        // Layer 2: a newer nginx.conf, the JAR fixture (nested JAR, class
        // constants, key stores, a Maven manifest) and a key under a PAX path.
        row(format!("{l2}!etc/nginx/nginx.conf"), "config.tls.groups-default", "", "key-establishment"),
        row(
            format!("{jar}!BOOT-INF/lib/legacy-crypto.jar!bank/legacy/LegacyCipher.class"),
            "jar.class-constant",
            "3DES",
            "data-encryption",
        ),
        row(format!("{jar}!BOOT-INF/lib/legacy-crypto.jar!bank/legacy/LegacyCipher.class"), "jar.class-constant", "HMAC-MD5", "integrity"),
        row(format!("{jar}!META-INF/maven/bank/payments/pom.xml"), "manifest.dependency", "org.bouncycastle:bcprov-jdk18on", "unknown"),
        row(format!("{jar}!bank/jar/KeyHolder.class"), "pem.private-key", "PKCS#8", "unknown"),
        row(format!("{jar}!bank/jar/PaymentCrypto.class"), "jar.class-constant", "AES-GCM", "data-encryption"),
        row(format!("{jar}!bank/jar/PaymentCrypto.class"), "jar.class-constant", "EC", "authentication"),
        row(format!("{jar}!bank/jar/PaymentCrypto.class"), "jar.class-constant", "MD5", "integrity"),
        row(format!("{jar}!bank/jar/PaymentCrypto.class"), "jar.class-constant", "RSA", "authentication"),
        row(format!("{jar}!bank/jar/PaymentCrypto.class"), "jar.class-constant", "RSA", "data-encryption"),
        row(format!("{jar}!bank/jar/PaymentCrypto.class"), "jar.class-constant", "SHA-1", "integrity"),
        row(format!("{jar}!config/client.p12"), "jar.keystore", "PKCS#12 key store", "unknown"),
        row(format!("{jar}!config/legacy.jks"), "jar.keystore", "JKS key store", "unknown"),
        row(format!("{jar}!config/server-key.pem"), "pem.private-key", "PKCS#8", "unknown"),
        row(format!("{l2}!{TLS}/tls-key.pem"), "pem.private-key", "PKCS#8", "unknown"),
    ];
    want.sort();
    want
}

fn note_of(r: &Value, path: &str, detector: &str) -> Option<String> {
    let f = r["findings"].as_array().unwrap().iter().find(|f| f["location"]["path"] == path && f["detector"] == detector)?;
    f["notes"].as_array().unwrap().iter().filter_map(Value::as_str).find(|n| n.starts_with("not in the image's final")).map(String::from)
}

/// The body of the JKS fixture is a marker, not a store: it is counted.
fn jks_marker(image: &str, layer: &str) -> serde_json::Value {
    serde_json::json!([format!(
        "{image}!{layer}!opt/app/bank-payments.jar!config/legacy.jks: 38 bytes after what was recognised were not analysed"
    )])
}

#[test]
fn the_oci_fixture_yields_findings_from_both_layers() {
    let image = fixtures().join("bank-image.oci.tar");
    let r = scan_json(&["--image", image.to_str().unwrap()]);
    assert_eq!(rows(&r), expected("bank-image.oci.tar", L1, L2));
    assert_eq!(r["warnings"], jks_marker("bank-image.oci.tar", L2));
    assert_eq!(r["stats"]["by_kind"], serde_json::json!({"image": 1}));
    assert_eq!(r["subject"], "bank-image.oci.tar");

    // Whiteouts and replacements are applied logically: the finding stays,
    // with a note that the file still ships in its layer.
    let legacy = format!("bank-image.oci.tar!{L1}!opt/legacy/legacy-signing.pem");
    let deleted = format!("not in the image's final file system (deleted by a whiteout in layer {L2}), but still shipped in layer {L1}");
    assert_eq!(note_of(&r, &legacy, "pem.private-key"), Some(deleted));
    let old_nginx = format!("bank-image.oci.tar!{L1}!etc/nginx/nginx.conf");
    let replaced = format!("not in the image's final file system (replaced in layer {L2}), but still shipped in layer {L1}");
    assert_eq!(note_of(&r, &old_nginx, "config.tls.version"), Some(replaced));
    assert_eq!(note_of(&r, &format!("bank-image.oci.tar!{L2}!etc/nginx/nginx.conf"), "config.tls.groups-default"), None);
    let host_key = format!("bank-image.oci.tar!{L1}!etc/ssh/ssh_host_ed25519_key");
    assert_eq!(note_of(&r, &host_key, "pem.private-key"), None);
    let f = r["findings"].as_array().unwrap().iter().find(|f| f["location"]["path"] == host_key).unwrap();
    assert_eq!(f["evidence"], "-----BEGIN OPENSSH PRIVATE KEY-----");
    assert_eq!(f["assessment"]["priority"], "critical");

    // The same tarball found in a directory scan is recognised as an image.
    let dir = scan_json(&[fixtures().to_str().unwrap()]);
    let in_dir: Vec<Row> = rows(&dir).into_iter().filter(|r| r.0.starts_with("bank-image.oci.tar!")).collect();
    assert_eq!(in_dir, expected("bank-image.oci.tar", L1, L2));
}

#[test]
fn the_docker_save_fixture_yields_the_same_findings() {
    let image = fixtures().join("bank-image.docker.tar");
    let r = scan_json(&["--image", image.to_str().unwrap()]);
    assert_eq!(rows(&r), expected("bank-image.docker.tar", D1, D2));
    assert_eq!(r["warnings"], jks_marker("bank-image.docker.tar", D2));
    let legacy = format!("bank-image.docker.tar!{D1}!opt/legacy/legacy-signing.pem");
    assert!(note_of(&r, &legacy, "pem.private-key").is_some_and(|n| n.contains(&format!("deleted by a whiteout in layer {D2}"))));
}

/// Unpack the OCI fixture into `dir` (test code; AegisQ never extracts).
fn unpack_layout(dir: &Path) {
    let bytes = std::fs::read(fixtures().join("bank-image.oci.tar")).unwrap();
    let mut a = tar::Archive::new(bytes.as_slice());
    a.unpack(dir).unwrap();
}

#[test]
fn an_oci_layout_directory_is_scanned_with_image() {
    let dir = tempfile::tempdir().unwrap();
    let layout = dir.path().join("bank-layout");
    unpack_layout(&layout);
    let r = scan_json(&["--image", layout.to_str().unwrap()]);
    assert_eq!(rows(&r), expected("bank-layout", L1, L2));
    assert_eq!(r["warnings"], jks_marker("bank-layout", L2));
    // A directory that is not a layout is a usage error.
    let (code, _, err) = run(&["scan", "--image", dir.path().join("bank-layout/blobs").to_str().unwrap()]);
    assert_eq!(code, 2);
    assert!(err.contains("is not an OCI image layout or a docker save tarball"), "{err}");
}

/// T1 and T32: an SSH host key and PEM keys inside layers give header-only
/// findings, and no key body, nor its base64, appears in any output format.
#[test]
fn key_bodies_in_layers_appear_in_no_output() {
    let dir = tempfile::tempdir().unwrap();
    let out = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    let image = fixtures().join("bank-image.oci.tar");
    let (code, text, err) = run(&[
        "scan",
        "--image",
        image.to_str().unwrap(),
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
    assert_eq!(code, 0, "{err}");
    let mut outputs = vec![("text", text)];
    for name in ["r.json", "r.cdx.json", "r.sarif", "r.md"] {
        outputs.push((name, std::fs::read_to_string(out(name)).unwrap()));
    }
    let markers = [
        "AEGISQ-FAKE-SSH-HOST-KEY-IN-LAYER-NOT-A-KEY",
        "AEGISQ-FAKE-LEGACY-KEY-IN-LAYER-NOT-A-KEY",
        "AEGISQ-FAKE-TLS-KEY-IN-LAYER-NOT-A-KEY",
    ];
    let mut bodies: Vec<String> = Vec::new();
    for m in markers {
        use base64::Engine;
        bodies.push(m.to_string());
        let b64 = base64::engine::general_purpose::STANDARD.encode(m);
        bodies.push(b64[..24].to_string());
        bodies.push(b64);
    }
    // The JAR's and the ELF's fake bodies, and any part of the markers.
    bodies.extend(["AEGISQ-FAKE".into(), "QUVHSVNR".into(), "AEGISQTESTONLY".into()]);
    for (name, content) in &outputs {
        assert!(content.contains("etc/ssh/ssh_host_ed25519_key"), "{name} lacks the SSH host key finding");
        assert!(content.contains("opt/legacy/legacy-signing.pem"), "{name} lacks the deleted key finding");
        for body in &bodies {
            assert!(!content.contains(body.as_str()), "{body} leaked into {name}");
        }
    }
}

fn gz(bytes: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(bytes).unwrap();
    e.finish().unwrap()
}

enum E<'a> {
    File(&'a [u8]),
    Symlink(&'a str),
}

/// A tar whose names are written into the headers as given (`../`, absolute
/// names: `tar`'s builder would refuse them).
fn raw_tar(entries: &[(&str, E)]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (name, e) in entries {
        let mut h = tar::Header::new_gnu();
        h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        h.set_mode(0o644);
        let data: &[u8] = match e {
            E::File(d) => d,
            E::Symlink(target) => {
                h.set_entry_type(tar::EntryType::Symlink);
                h.as_old_mut().linkname[..target.len()].copy_from_slice(target.as_bytes());
                b""
            }
        };
        h.set_size(data.len() as u64);
        h.set_cksum();
        b.append(&h, data).unwrap();
    }
    b.into_inner().unwrap()
}

/// `sha256:<hex>` of `bytes`: fixtures carry real digests, as AegisQ
/// checks each layer against its digest (AQ-09).
fn sha256_of(bytes: &[u8]) -> String {
    use sha2::Digest;
    format!("sha256:{}", sha2::Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// An OCI layout tarball holding `layers` (blobs as given).
fn oci_tarball(layers: &[Vec<u8>]) -> Vec<u8> {
    let digests: Vec<String> = layers.iter().map(|l| sha256_of(l)).collect();
    let descs: Vec<Value> = digests.iter().map(|d| serde_json::json!({"digest": d})).collect();
    let manifest = serde_json::to_vec(&serde_json::json!({"schemaVersion": 2, "layers": descs})).unwrap();
    let md = sha256_of(&manifest);
    let index = serde_json::to_vec(&serde_json::json!({"schemaVersion": 2, "manifests": [{"digest": md}]})).unwrap();
    let mut files: Vec<(String, Vec<u8>)> = vec![("oci-layout".into(), b"{}".to_vec()), ("index.json".into(), index)];
    files.push((format!("blobs/sha256/{}", &md[7..]), manifest));
    for (d, l) in digests.iter().zip(layers) {
        files.push((format!("blobs/sha256/{}", &d[7..]), l.clone()));
    }
    let entries: Vec<(&str, E)> = files.iter().map(|(n, b)| (n.as_str(), E::File(b))).collect();
    raw_tar(&entries)
}

const KEY: &[u8] = b"-----BEGIN EC PRIVATE KEY-----\nQUVHSVNRLVRSQVZFUlNBTC1OT1QtQS1LRVk=\n-----END EC PRIVATE KEY-----\n";

/// A layer bomb, `../` and absolute names, and a symbolic link to `/` with
/// a path through it: the scan finishes with warnings, names are labels
/// only, nothing is followed, and nothing is written anywhere.
#[test]
fn a_layer_bomb_and_traversal_names_write_nothing_and_follow_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let zeros = vec![0u8; 32 * 1024 * 1024];
    let bomb = gz(&raw_tar(&[("zeros.bin", E::File(&zeros)), ("after-bomb.pem", E::File(KEY))]));
    let traversal = gz(&raw_tar(&[
        ("../../escape.pem", E::File(KEY)),
        ("/etc/absolute.pem", E::File(KEY)),
        ("rootfs", E::Symlink("/")),
        ("rootfs/etc/through-link.pem", E::File(KEY)),
        ("passwd-link", E::Symlink("/etc/passwd")),
    ]));
    let (l1, l2) = (format!("evil.oci.tar!{}", sha256_of(&bomb)), format!("evil.oci.tar!{}", sha256_of(&traversal)));
    std::fs::write(dir.path().join("evil.oci.tar"), oci_tarball(&[bomb, traversal])).unwrap();
    let listing = |p: &Path| -> Vec<String> {
        let mut v: Vec<String> = walk(p).into_iter().map(|e| e.strip_prefix(p).unwrap().display().to_string()).collect();
        v.sort();
        v
    };
    let before = listing(dir.path());

    let r = scan_json(&["--image", dir.path().join("evil.oci.tar").to_str().unwrap()]);
    let warnings: Vec<&str> = r["warnings"].as_array().unwrap().iter().map(|w| w.as_str().unwrap()).collect();
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(warnings[0].starts_with(&format!("{l1}: stopped: the gzip stream inflates past 100:1 of its ")), "{warnings:?}");
    assert_eq!(warnings[1], format!("{l1}: 1 members over the 2097152-byte text cap were not scanned"));
    let paths: Vec<String> = rows(&r).into_iter().map(|r| r.0).collect();
    assert_eq!(paths, [format!("{l2}!../../escape.pem"), format!("{l2}!etc/absolute.pem"), format!("{l2}!rootfs/etc/through-link.pem")]);
    assert!(!r.to_string().contains("root:x:0:0"), "a link was followed");

    assert_eq!(listing(dir.path()), before, "nothing was written next to the image");
    for escaped in ["../escape.pem", "../../escape.pem", "escape.pem", "etc/absolute.pem"] {
        assert!(!dir.path().join(escaped).exists(), "{escaped} was written");
    }
}

/// Every path under `p` (not following links).
fn walk(p: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(p).unwrap().flatten() {
        out.push(e.path());
        if e.file_type().unwrap().is_dir() {
            out.extend(walk(&e.path()));
        }
    }
    out
}

#[test]
fn an_image_argument_that_looks_remote_is_refused_with_exit_2() {
    for arg in [
        "https://registry.example/bank/payments:1.0",
        "docker://registry.example/bank/payments:1.0",
        "oci://registry.example/bank/payments",
        "registry.example/bank/payments:1.0",
        "bank/payments@sha256:0000000000000000000000000000000000000000000000000000000000000000",
    ] {
        let (code, out, err) = run(&["scan", "--image", arg]);
        assert_eq!(code, 2, "{arg}: {out}{err}");
        assert!(err.contains("never contacts a registry"), "{arg}: {err}");
        assert!(out.is_empty());
    }
    let (code, _, err) = run(&["scan", "--image", "no/such/image.tar"]);
    assert_eq!(code, 2);
    assert!(err.contains("does not exist"), "{err}");
    // --image and a path are exclusive; one of them is required.
    assert_eq!(run(&["scan", "--image", "x.tar", "."]).0, 2);
    assert_eq!(run(&["scan"]).0, 2);
}
