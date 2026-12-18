//! `cargo xtask artefacts`: rebuild the committed binary fixtures of
//! examples/artefacts/ (formerly bin/build.sh, bin/make_pe.py, jar/build.py
//! and oci/build.py). The fixtures are committed and tests never run this;
//! it documents and reproduces how they were made. Nothing built here is
//! executed.
//!
//!   bin   the ELF fixtures (a C compiler and the OpenSSL 3 development
//!         files: gcc and libssl-dev), then the PE fixtures
//!   pe    the PE fixtures only, laid out byte by byte (artefacts_pe.rs)
//!   jar   bank-payments.jar (javac from a JDK 9 or later)
//!   oci   the two container images, from the ELF and JAR fixtures
//!
//! The PE and OCI output is deterministic, and xtask's tests fail while the
//! committed files differ from it. The ELF builds depend on the compiler and
//! libcrypto version, so a rebuild may differ in bytes but not in what
//! AegisQ reports (crates/aegisq-cli/tests/artefacts_bin.rs checks that).
//! The JAR depends on javac's output; with the same JDK it is the same.

use crate::artefacts_pe;
use crate::common::{repo, TempDir};
use crate::pyjson::{self, J};
use crate::pytar::{self, Format, Kind, Member};
use base64::Engine as _;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

const USAGE: &str = "usage: cargo xtask artefacts bin|pe|jar|oci [--out DIR]\n\
\n\
Rebuild the committed fixtures of examples/artefacts/ (DIR defaults to the\n\
fixture's own directory there).";

type R<T> = Result<T, String>;

pub fn main(args: Vec<String>) -> u8 {
    if matches!(args.first().map(String::as_str), Some("-h" | "--help")) {
        println!("{USAGE}");
        return 0;
    }
    let (what, out) = match args.as_slice() {
        [w] => (w.as_str(), None),
        [w, flag, dir] if flag == "--out" => (w.as_str(), Some(PathBuf::from(dir))),
        _ => {
            eprintln!("{USAGE}");
            return 2;
        }
    };
    let dir = |d: &str| out.clone().unwrap_or_else(|| repo().join("examples/artefacts").join(d));
    let result = match what {
        "bin" => bin(&dir("bin")),
        "pe" => pe(&dir("bin")),
        "jar" => jar(&dir("jar")),
        "oci" => oci(&dir("oci")),
        _ => {
            eprintln!("{USAGE}");
            return 2;
        }
    };
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("artefacts {what}: {e}");
            1
        }
    }
}

fn read(p: &Path) -> R<Vec<u8>> {
    fs::read(p).map_err(|e| format!("{}: {e}", p.display()))
}

fn write(p: &Path, data: &[u8]) -> R<()> {
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    fs::write(p, data).map_err(|e| format!("{}: {e}", p.display()))?;
    println!("wrote {} ({} bytes)", p.display(), data.len());
    Ok(())
}

fn run(cmd: &mut Command) -> R<()> {
    let shown = format!("{cmd:?}");
    let status = cmd.status().map_err(|e| format!("{shown}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{shown}: {status}"))
    }
}

// ---------------------------------------------------------------- bin / pe

fn pe(out: &Path) -> R<()> {
    let (cng, plain) = artefacts_pe::fixtures(&repo().join("examples/simulated-bank/pki/legacy-partner.pem"))?;
    write(&out.join("cng-keygen.exe"), &cng)?;
    write(&out.join("plain.exe"), &plain)
}

fn bin(out: &Path) -> R<()> {
    let src = repo().join("examples/artefacts/bin/src");
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    // No build ID or debug information: smaller, and fewer bytes that vary.
    let flags = ["-O1", "-s", "-Wl,--build-id=none", "-Wall", "-Wno-deprecated-declarations"];
    run(Command::new(&cc).args(flags).arg("-o").arg(out.join("openssl-keygen")).arg(src.join("openssl_keygen.c")).arg("-lcrypto"))?;
    run(Command::new(&cc).args(flags).arg("-o").arg(out.join("plain")).arg(src.join("plain.c")))?;
    println!("wrote {} and {}", out.join("openssl-keygen").display(), out.join("plain").display());
    pe(out)
}

// ---------------------------------------------------------------- jar

const JAR_MANIFEST: &[u8] = b"Manifest-Version: 1.0\r\nCreated-By: aegisq examples/artefacts/jar/build.py\r\n\r\n";

/// A DER TLV with a short or one- or two-byte long-form length.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let n = content.len();
    let mut out = vec![tag];
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.extend([0x81, n as u8]);
    } else {
        out.extend([0x82, (n >> 8) as u8, n as u8]);
    }
    out.extend_from_slice(content);
    out
}

/// PKCS#12 (RFC 7292): PFX ::= SEQUENCE { version INTEGER (3), authSafe
/// ContentInfo ::= SEQUENCE { contentType OID pkcs7-data, ... } ... }. The
/// lengths are consistent with the bytes that follow, which are a marker.
fn fake_pkcs12() -> Vec<u8> {
    let oid_data = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
    let mut auth = oid_data.to_vec();
    auth.extend(der(0xA0, &der(0x04, b"AEGISQ-FAKE-PKCS12-BODY-NOT-A-KEY")));
    let mut pfx = der(0x02, b"\x03");
    pfx.extend(der(0x30, &auth));
    der(0x30, &pfx)
}

/// JKS: magic 0xFEEDFEED, version 2, entry count 1, then a fake body.
fn fake_jks() -> Vec<u8> {
    let mut out = vec![0xfe, 0xed, 0xfe, 0xed, 0, 0, 0, 2, 0, 0, 0, 1];
    out.extend_from_slice(b"AEGISQ-FAKE-JKS-BODY-NOT-A-KEY");
    out
}

/// Files under `root` (recursively) whose name ends with `ext` (all files
/// when `ext` is empty), as (relative path with `/`, absolute path), sorted.
fn files_under(root: &Path, ext: &str) -> R<Vec<(String, PathBuf)>> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))? {
            let p = e.map_err(|e| format!("{}: {e}", d.display()))?.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.is_file() && p.to_string_lossy().ends_with(ext) {
                let rel = p.strip_prefix(root).map_err(|e| e.to_string())?;
                let rel: Vec<String> = rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
                out.push((rel.join("/"), p));
            }
        }
    }
    out.sort();
    Ok(out)
}

fn javac(src: &Path, out: &Path) -> R<()> {
    let sources = files_under(src, ".java")?;
    let mut cmd = Command::new("javac");
    cmd.args(["--release", "8", "-Xlint:-options", "-d"]).arg(out);
    cmd.args(sources.iter().map(|(_, p)| p));
    run(&mut cmd)
}

/// A JAR (a zip) of `members` by name: entries sorted, dated 2026-01-01,
/// mode 0644, made on Unix; deflated unless the member says stored.
pub fn jar_bytes(members: &BTreeMap<String, (Vec<u8>, bool)>) -> R<Vec<u8>> {
    use zip::write::SimpleFileOptions;
    let stamp = zip::DateTime::from_date_and_time(2026, 1, 1, 0, 0, 0).map_err(|e| e.to_string())?;
    let mut zw = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let zerr = |e: zip::result::ZipError| e.to_string();
    for (name, (data, deflate)) in members {
        let method = if *deflate { zip::CompressionMethod::Deflated } else { zip::CompressionMethod::Stored };
        let opts = SimpleFileOptions::default()
            .last_modified_time(stamp)
            .system(zip::System::Unix)
            .compression_method(method)
            .external_attributes(0o644 << 16);
        zw.start_file(name.as_str(), opts).map_err(zerr)?;
        zw.write_all(data).map_err(|e| e.to_string())?;
    }
    Ok(zw.finish().map_err(zerr)?.into_inner())
}

fn jar(out: &Path) -> R<()> {
    let here = repo().join("examples/artefacts/jar");
    if Command::new("javac").arg("-version").output().is_err() {
        return Err("javac not found: a JDK (9 or later) is needed to rebuild the fixture".into());
    }
    let tmp = TempDir::try_new("artefacts-jar").map_err(|e| e.to_string())?;
    javac(&here.join("src/legacy"), &tmp.0.join("legacy"))?;
    javac(&here.join("src/app"), &tmp.0.join("app"))?;
    let classes =
        |root: &Path| -> R<Vec<(String, Vec<u8>)>> { files_under(root, ".class")?.into_iter().map(|(n, p)| Ok((n, read(&p)?))).collect() };

    let mut legacy = BTreeMap::from([("META-INF/MANIFEST.MF".to_string(), (JAR_MANIFEST.to_vec(), true))]);
    for (n, b) in classes(&tmp.0.join("legacy"))? {
        legacy.insert(n, (b, true));
    }
    let mut members = BTreeMap::from([("META-INF/MANIFEST.MF".to_string(), (JAR_MANIFEST.to_vec(), true))]);
    for (n, b) in classes(&tmp.0.join("app"))? {
        members.insert(n, (b, true));
    }
    for (n, p) in files_under(&here.join("members"), "")? {
        members.insert(n, (read(&p)?, true));
    }
    // Nested JARs are stored, not deflated again, as Spring Boot does.
    members.insert("BOOT-INF/lib/legacy-crypto.jar".into(), (jar_bytes(&legacy)?, false));
    members.insert("config/client.p12".into(), (fake_pkcs12(), true));
    members.insert("config/legacy.jks".into(), (fake_jks(), true));
    write(&out.join("bank-payments.jar"), &jar_bytes(&members)?)
}

// ---------------------------------------------------------------- oci

const MTIME: u64 = 1_767_225_600; // 2026-01-01T00:00:00Z

fn fake_key(label: &str, marker: &str) -> Vec<u8> {
    let body = base64::engine::general_purpose::STANDARD.encode(marker);
    format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n").into_bytes()
}

const SSHD_CONFIG: &[u8] = b"# Base image sshd (simulated).
KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1
Ciphers aes256-gcm@openssh.com,3des-cbc
MACs hmac-sha2-256,hmac-sha1
";

const NGINX_OLD: &[u8] = b"server {
    listen 443 ssl;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
}
";

const NGINX_NEW: &[u8] = b"server {
    listen 443 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
}
";

fn long_pki_dir() -> String {
    format!("usr/share/bank-pki/{}v1", "trust-anchors-for-the-settlement-network-".repeat(3))
}

fn long_tls_dir() -> String {
    format!("opt/app/config/{}v2", "edge-termination-for-online-banking-".repeat(3))
}

fn file(name: &str, data: Vec<u8>, mode: u32) -> Member {
    Member { name: name.into(), kind: Kind::File, mode, mtime: MTIME, link: String::new(), data }
}

fn dir(name: &str) -> Member {
    Member { name: name.into(), kind: Kind::Dir, mode: 0o755, mtime: MTIME, link: String::new(), data: Vec::new() }
}

fn link(name: &str, kind: Kind, target: &str, mode: u32) -> Member {
    Member { name: name.into(), kind, mode, mtime: MTIME, link: target.into(), data: Vec::new() }
}

/// The two layers: the base (GNU format) and the application (PAX format),
/// from the root CA, the ELF fixture and the JAR fixture.
pub fn layers(root_ca: Vec<u8>, elf: Vec<u8>, jar: Vec<u8>) -> R<(Vec<u8>, Vec<u8>)> {
    let pki = long_pki_dir();
    let base = [
        dir("etc/"),
        dir("etc/nginx/"),
        file("etc/nginx/nginx.conf", NGINX_OLD.to_vec(), 0o644),
        dir("etc/ssh/"),
        file("etc/ssh/ssh_host_ed25519_key", fake_key("OPENSSH PRIVATE KEY", "AEGISQ-FAKE-SSH-HOST-KEY-IN-LAYER-NOT-A-KEY"), 0o600),
        file("etc/ssh/sshd_config", SSHD_CONFIG.to_vec(), 0o644),
        link("etc/ssl/certs/bank-root-ca.pem", Kind::Symlink, &format!("/{pki}/bank-root-ca.pem"), 0o777),
        file("opt/legacy/legacy-signing.pem", fake_key("RSA PRIVATE KEY", "AEGISQ-FAKE-LEGACY-KEY-IN-LAYER-NOT-A-KEY"), 0o600),
        link("rootfs", Kind::Symlink, "/", 0o777),
        file(&format!("{pki}/bank-root-ca.pem"), root_ca, 0o644),
        file("usr/local/bin/openssl-keygen", elf, 0o755),
        link("usr/local/bin/keygen-copy", Kind::Hardlink, "usr/local/bin/openssl-keygen", 0o755),
    ];
    let app = [
        file("etc/nginx/nginx.conf", NGINX_NEW.to_vec(), 0o644),
        file("opt/app/bank-payments.jar", jar, 0o644),
        file(&format!("{}/tls-key.pem", long_tls_dir()), fake_key("PRIVATE KEY", "AEGISQ-FAKE-TLS-KEY-IN-LAYER-NOT-A-KEY"), 0o600),
        file("opt/legacy/.wh.legacy-signing.pem", Vec::new(), 0o644),
    ];
    Ok((pytar::archive(&base, Format::Gnu)?, pytar::archive(&app, Format::Pax)?))
}

fn hex(b: &[u8]) -> String {
    Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

fn digest(b: &[u8]) -> String {
    format!("sha256:{}", hex(b))
}

fn s(v: &str) -> J {
    J::Str(v.into())
}

fn obj(fields: Vec<(&str, J)>) -> J {
    J::Obj(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

/// json.dumps(obj, indent=2, sort_keys=True) and a newline.
fn as_json(v: &J) -> Vec<u8> {
    let style = pyjson::Style { indent: Some(2), item: ", ", key: ": ", sort_keys: true, ascii: true };
    let mut out = pyjson::dumps(v, style).into_bytes();
    out.push(b'\n');
    out
}

fn config(diff_ids: &[String]) -> Vec<u8> {
    as_json(&obj(vec![
        ("architecture", s("amd64")),
        ("os", s("linux")),
        ("config", obj(vec![("Cmd", J::Arr(vec![s("/usr/local/bin/openssl-keygen")]))])),
        ("rootfs", obj(vec![("type", s("layers")), ("diff_ids", J::Arr(diff_ids.iter().map(|d| s(d)).collect()))])),
    ]))
}

/// A ustar archive of (name, bytes) members, `None` for a directory.
fn outer_tar(members: &[(String, Option<Vec<u8>>)]) -> R<Vec<u8>> {
    let list: Vec<Member> = members
        .iter()
        .map(|(n, c)| match c {
            None => dir(n),
            Some(b) => file(n, b.clone(), 0o644),
        })
        .collect();
    pytar::archive(&list, Format::Ustar)
}

fn gzip(data: &[u8]) -> R<Vec<u8>> {
    let mut gz = flate2::GzBuilder::new().mtime(0).write(Vec::new(), flate2::Compression::best());
    gz.write_all(data).map_err(|e| e.to_string())?;
    gz.finish().map_err(|e| e.to_string())
}

/// bank-image.oci.tar: an OCI image layout as a tarball, gzip layers.
pub fn oci_image(base: &[u8], app: &[u8]) -> R<Vec<u8>> {
    let gz = [gzip(base)?, gzip(app)?];
    let cfg = config(&[digest(base), digest(app)]);
    let manifest = as_json(&obj(vec![
        ("schemaVersion", J::Int(2)),
        ("mediaType", s("application/vnd.oci.image.manifest.v1+json")),
        (
            "config",
            obj(vec![
                ("mediaType", s("application/vnd.oci.image.config.v1+json")),
                ("digest", s(&digest(&cfg))),
                ("size", J::Int(cfg.len() as i64)),
            ]),
        ),
        (
            "layers",
            J::Arr(
                gz.iter()
                    .map(|g| {
                        obj(vec![
                            ("mediaType", s("application/vnd.oci.image.layer.v1.tar+gzip")),
                            ("digest", s(&digest(g))),
                            ("size", J::Int(g.len() as i64)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]));
    let index = as_json(&obj(vec![
        ("schemaVersion", J::Int(2)),
        ("mediaType", s("application/vnd.oci.image.index.v1+json")),
        (
            "manifests",
            J::Arr(vec![obj(vec![
                ("mediaType", s("application/vnd.oci.image.manifest.v1+json")),
                ("digest", s(&digest(&manifest))),
                ("size", J::Int(manifest.len() as i64)),
                ("annotations", obj(vec![("org.opencontainers.image.ref.name", s("bank-payments:1.0"))])),
            ])]),
        ),
    ]));
    let mut blobs: Vec<(String, Vec<u8>)> = [cfg, manifest, gz[0].clone(), gz[1].clone()].into_iter().map(|b| (hex(&b), b)).collect();
    blobs.sort();
    let mut members = vec![("blobs/".to_string(), None), ("blobs/sha256/".to_string(), None)];
    members.extend(blobs.into_iter().map(|(h, b)| (format!("blobs/sha256/{h}"), Some(b))));
    members.push(("index.json".into(), Some(index)));
    members.push(("oci-layout".into(), Some(as_json(&obj(vec![("imageLayoutVersion", s("1.0.0"))])))));
    outer_tar(&members)
}

/// bank-image.docker.tar: a `docker save` tarball, uncompressed layers.
pub fn docker_image(base: &[u8], app: &[u8]) -> R<Vec<u8>> {
    let ids = [hex(base), hex(app)];
    let cfg = config(&[format!("sha256:{}", ids[0]), format!("sha256:{}", ids[1])]);
    let cfg_name = format!("{}.json", hex(&cfg));
    let manifest = pyjson::dumps(
        &J::Arr(vec![obj(vec![
            ("Config", s(&cfg_name)),
            ("RepoTags", J::Arr(vec![s("bank-payments:1.0")])),
            ("Layers", J::Arr(ids.iter().map(|i| s(&format!("{i}/layer.tar"))).collect())),
        ])]),
        pyjson::DEFAULT,
    );
    let mut members = Vec::new();
    for (i, layer) in ids.iter().zip([base, app]) {
        members.push((format!("{i}/"), None));
        members.push((format!("{i}/VERSION"), Some(b"1.0".to_vec())));
        members.push((format!("{i}/layer.tar"), Some(layer.to_vec())));
    }
    members.push((cfg_name, Some(cfg)));
    members.push(("manifest.json".into(), Some(manifest.into_bytes())));
    members.push(("repositories".into(), Some(format!("{{\"bank-payments\":{{\"1.0\":\"{}\"}}}}", ids[1]).into_bytes())));
    outer_tar(&members)
}

/// Both images, from the committed fixtures under `root`.
pub fn images(root: &Path) -> R<(Vec<u8>, Vec<u8>)> {
    let (base, app) = layers(
        read(&root.join("examples/simulated-bank/pki/root-ca.pem"))?,
        read(&root.join("examples/artefacts/bin/openssl-keygen"))?,
        read(&root.join("examples/artefacts/jar/bank-payments.jar"))?,
    )?;
    Ok((oci_image(&base, &app)?, docker_image(&base, &app)?))
}

fn oci(out: &Path) -> R<()> {
    let (oci, docker) = images(&repo())?;
    write(&out.join("bank-image.oci.tar"), &oci)?;
    write(&out.join("bank-image.docker.tar"), &docker)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;

    #[test]
    fn the_committed_images_are_what_it_writes() {
        let (oci, docker) = images(&repo()).unwrap();
        let dir = repo().join("examples/artefacts/oci");
        assert!(
            docker == fs::read(dir.join("bank-image.docker.tar")).unwrap(),
            "bank-image.docker.tar differs: run cargo xtask artefacts oci"
        );
        assert!(oci == fs::read(dir.join("bank-image.oci.tar")).unwrap(), "bank-image.oci.tar differs: run cargo xtask artefacts oci");
    }

    #[test]
    fn the_committed_jar_has_the_members_it_writes() {
        // javac is not run here: the class files are taken from the
        // committed JAR, and everything else is written as `jar` writes it.
        let committed = fs::read(repo().join("examples/artefacts/jar/bank-payments.jar")).unwrap();
        let mut z = zip::ZipArchive::new(std::io::Cursor::new(&committed)).unwrap();
        let mut got = BTreeMap::new();
        for i in 0..z.len() {
            let mut f = z.by_index(i).unwrap();
            let name = f.name().unwrap().into_owned();
            let mut data = Vec::new();
            f.read_to_end(&mut data).unwrap();
            assert_eq!(f.unix_mode().map(|m| m & 0o7777), Some(0o644), "{name}");
            assert_eq!(
                f.last_modified().map(|t| (t.year(), t.month(), t.day(), t.hour(), t.minute(), t.second())),
                Some((2026, 1, 1, 0, 0, 0))
            );
            let stored = f.compression() == zip::CompressionMethod::Stored;
            got.insert(name, (data, !stored));
        }
        let names: Vec<&String> = got.keys().collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
        assert_eq!(got["META-INF/MANIFEST.MF"].0, JAR_MANIFEST);
        assert_eq!(got["config/client.p12"], (fake_pkcs12(), true));
        assert_eq!(got["config/legacy.jks"], (fake_jks(), true));
        let members = repo().join("examples/artefacts/jar/members");
        for (n, p) in files_under(&members, "").unwrap() {
            assert_eq!(got[&n], (fs::read(p).unwrap(), true), "{n}");
        }
        assert!(!got["BOOT-INF/lib/legacy-crypto.jar"].1, "the nested JAR is stored");
        // Rewriting the committed members gives an archive with the same members.
        let again = jar_bytes(&got).unwrap();
        let mut z2 = zip::ZipArchive::new(std::io::Cursor::new(&again)).unwrap();
        assert_eq!(z2.len(), got.len());
        for (n, (data, _)) in &got {
            let mut back = Vec::new();
            z2.by_name(n).unwrap().read_to_end(&mut back).unwrap();
            assert!(&back == data, "{n}");
        }
    }

    #[test]
    fn the_fake_stores_are_well_formed_der_and_jks_prefixes() {
        let p12 = fake_pkcs12();
        assert_eq!(p12[0], 0x30);
        assert_eq!(usize::from(p12[1]), p12.len() - 2);
        assert_eq!(&p12[2..5], &[0x02, 0x01, 0x03]);
        assert_eq!(der(0x04, &[0; 0x80])[..3], [0x04, 0x81, 0x80]);
        assert_eq!(der(0x04, &[0; 0x100])[..4], [0x04, 0x82, 0x01, 0x00]);
        assert!(fake_jks().starts_with(&[0xfe, 0xed, 0xfe, 0xed]));
    }

    #[test]
    fn usage_errors_exit_2() {
        assert_eq!(main(vec![]), 2);
        assert_eq!(main(vec!["nope".into()]), 2);
        assert_eq!(main(vec!["pe".into(), "--outt".into(), "x".into()]), 2);
    }
}
