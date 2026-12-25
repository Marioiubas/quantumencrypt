//! Coverage conservation (docs/FORMAL_VERIFICATION_PLAN.md F-5): every file
//! under the scan root shows up in the coverage, and one that a reader could
//! not read never leaves the scan complete.
//!
//! * **Each kind alone.** Each file of [`KINDS`] has exactly the coverage
//!   gaps its row says, and is counted at least once.
//! * **Every tree of up to three files** of different kinds (bounded
//!   exhaustive), and random deeper trees with a fixed seed: every counter of
//!   the tree is the sum of its files' counters, so no file hides another,
//!   and the tree is complete exactly when no file in it is a failure and
//!   something was analysed.
//! * **Archive members** that could not be read make the scan incomplete too.
//!
//! What this does not show: that a file counted as analysed was understood,
//! or that a kind missing from [`KINDS`] is counted.

use aegisq_discovery::{scan, GapClass, ScanOptions, ScanStats};
use base64::engine::{general_purpose::STANDARD, Engine};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;

/// How the scan accounts for a file.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Class {
    Analysed,
    /// Out of the declared scope, with the gap's kind.
    Excluded(&'static str),
    /// A coverage failure, with the gap's kind.
    Failure(&'static str),
}
use Class::{Analysed, Excluded, Failure};

const BAD_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";

/// An Ed25519 public key (SPKI) of 32 bytes of text.
const PUBLIC_PEM: &str =
    "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAQUVHSVNRLVRFU1QtT05MWS1OT1QtQS1SRUFMLUtFWSE=\n-----END PUBLIC KEY-----\n";

/// `RSAPublicKey`s whose modulus is 128 bytes of text: a 1024-bit key, and
/// the same without the leading zero, which makes the modulus negative.
const RSA_KEY: &str = "MIGJAoGBAMFBRUdJU1EtVEVTVC1PTkxZLU5PVC1BLUtFWS1BRUdJU1EtVEVTVC1PTkxZLU5PVC1BLUtFWS1BRUdJU1EtVEVTVC1PTkxZLU5PVC1BLUtFWS1BRUdJU1EtVEVTVC1PTkxZLU5PVC1BLUtFWS1BRUdJU1EtVEVTVC1PTkxZLU5PAgMBAAE=";
const RSA_NEGATIVE: &str = "MIGIAoGAwUFFR0lTUS1URVNULU9OTFktTk9ULUEtS0VZLUFFR0lTUS1URVNULU9OTFktTk9ULUEtS0VZLUFFR0lTUS1URVNULU9OTFktTk9ULUEtS0VZLUFFR0lTUS1URVNULU9OTFktTk9ULUEtS0VZLUFFR0lTUS1URVNULU9OTFktTk8CAwEAAQ==";

fn rsa_pem(body: &str) -> String {
    format!("-----BEGIN RSA PUBLIC KEY-----\n{body}\n-----END RSA PUBLIC KEY-----\n")
}

/// An `ssh-rsa` line for a key with the modulus `n`, as written in the key.
fn ssh_rsa(n: &[u8]) -> String {
    let string = |b: &[u8]| [&u32::try_from(b.len()).unwrap().to_be_bytes()[..], b].concat();
    format!("ssh-rsa {} user@host\n", STANDARD.encode([string(b"ssh-rsa"), string(&[1, 0, 1]), string(n)].concat()))
}

/// A 1024-bit modulus, with the leading zero that keeps it positive.
fn modulus() -> Vec<u8> {
    [&[0, 0xc1][..], &[0x41; 127]].concat()
}

/// A PEM block of a kind AegisQ does not decode.
fn other_pem(label: &str) -> String {
    format!("-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n")
}

fn zip(name: &str, content: &[u8]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    z.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
    z.write_all(content).unwrap();
    z.finish().unwrap().into_inner()
}

/// Name, content and class, for the options of [`options`].
fn kinds() -> Vec<(&'static str, Vec<u8>, Class)> {
    let b = |s: &str| s.as_bytes().to_vec();
    vec![
        ("a.py", b("import hashlib\nhashlib.md5(b'x')\n"), Analysed),
        ("empty.py", vec![], Analysed),
        ("package.json", b("{\"dependencies\": {\"ethers\": \"6\"}}\n"), Analysed),
        ("nginx.conf", b("ssl_protocols TLSv1.2;\n"), Analysed),
        ("main.tf", b("resource \"aws_kms_key\" \"k\" {}\n"), Analysed),
        ("good.tfstate", b("{\"version\": 4, \"resources\": []}\n"), Analysed),
        ("good.tf.json", b("{\"resource\": {}}\n"), Analysed),
        ("good.tofu", b("locals {}\n"), Analysed),
        ("ok.zip", zip("b.py", b"import hashlib\nhashlib.sha1(b'x')\n"), Analysed),
        // A JKS store with no entries: version, count and digest.
        ("a.jks", b"\xfe\xed\xfe\xed\0\0\0\x02\0\0\0\0AEGISQ-FAKE-DIGEST--".to_vec(), Analysed),
        // Version 52 and an empty constant pool.
        ("Empty.class", b"\xca\xfe\xba\xbe\0\0\0\x34\0\x01".to_vec(), Analysed),
        ("public.pem", b(PUBLIC_PEM), Analysed),
        ("rsa.pem", rsa_pem(RSA_KEY).into_bytes(), Analysed),
        ("authorized_keys", ssh_rsa(&modulus()).into_bytes(), Analysed),
        ("id-cert.pub", ssh_cert("ssh-rsa", &[&[1, 0, 1], &modulus()]).into_bytes(), Analysed),
        ("notes.txt", b("nothing here\n"), Excluded("not-recognised")),
        ("empty.crt", vec![], Excluded("not-recognised")),
        ("blob.bin", vec![0, 1, 2, 0], Excluded("binary")),
        ("skipped.skip", b("x\n"), Excluded("excluded-path")),
        ("a.swift", b("let a = 1\n"), Failure("unsupported-language")),
        ("big.txt", vec![b'x'; 5000], Failure("too-large")),
        ("junk.crt", b("not a certificate\n"), Failure("unreadable")),
        ("junk.cer", vec![0x30, 0x82, 0xff, 0xff, 0], Failure("unreadable")),
        ("key.der", vec![0x30, 0x03, 2, 1, 0], Failure("unreadable")),
        ("bad.pem", BAD_PEM.to_vec(), Failure("unreadable")),
        ("request.csr", format!("Certificate Request:\n{}", other_pem("CERTIFICATE REQUEST")).into_bytes(), Failure("unreadable")),
        ("release.asc", other_pem("PGP SIGNATURE").into_bytes(), Failure("unreadable")),
        ("rsa-bad.pem", rsa_pem("AAAA").into_bytes(), Failure("unreadable")),
        ("part.pem", format!("{PUBLIC_PEM}{}", other_pem("DH PARAMETERS")).into_bytes(), Failure("unreadable")),
        ("bad.pub", b("ssh-rsa AAAAB3NzaC1yc2E= user@host\n"), Failure("unreadable")),
        ("new.pub", b("ssh-new@example.org AAAAE3NzaC1uZXdAZXhhbXBsZS5vcmc=\n"), Failure("unreadable")),
        ("known_hosts", b("host ssh-rsa BBBB\n"), Failure("unreadable")),
        ("bad.tf", b("resource \"x\" {\n"), Failure("unreadable")),
        ("bad.tfstate", b("not json\n"), Failure("unreadable")),
        ("old.tfstate", b("{\"version\": 3}\n"), Failure("unreadable")),
        ("encrypted.tfstate.bak", b("{\"encrypted_data\": \"AAAA\"}\n"), Failure("unreadable")),
        ("bad.tf.json", b("{\"resource\": \n"), Failure("unreadable")),
        ("prod.tfvars", b("spec = \"RSA_2048\"\n"), Failure("unreadable")),
        ("terragrunt.hcl", b("inputs = {}\n"), Failure("unreadable")),
        ("half.json", b("{\"KeyMetadata\": {\n"), Failure("unreadable")),
        // Says two constants, holds none.
        ("Bad.class", b"\xca\xfe\xba\xbe\0\0\0\x34\0\x03".to_vec(), Failure("unreadable")),
        ("bad.ipynb", b("{bad"), Failure("unreadable")),
        ("Cargo.toml", b("[dependencies\n"), Failure("unreadable")),
        ("pyproject.toml", b("= 1\n"), Failure("unreadable")),
        ("a.tar.xz", b"\xfd7zXZ\0".to_vec(), Failure("unread-archive")),
        ("bad.jar", b("PK\x03\x04junk"), Failure("artefact-content")),
    ]
}

fn options() -> ScanOptions {
    ScanOptions { include_tfstate: true, max_file_bytes: 4096, exclude: vec!["**/*.skip".into()], ..Default::default() }
}

/// Every count of the stats, by name. The syntax counters are left out: they
/// say how a file was analysed, not whether.
fn counters(s: &ScanStats) -> BTreeMap<String, usize> {
    let mut m = BTreeMap::new();
    for (name, n) in [
        ("files_scanned", s.files_scanned),
        ("too_large", s.skipped_too_large),
        ("binary", s.skipped_binary),
        ("excluded", s.skipped_excluded),
        ("not_recognised", s.not_recognised),
        ("unreadable", s.skipped_unreadable),
        ("artefact_parts", s.artefact_parts_not_analysed),
        ("syntax_fallbacks", s.syntax_fallbacks),
    ] {
        m.insert(name.to_string(), n);
    }
    m.extend(s.unsupported_languages.iter().map(|(l, n)| (format!("language {l}"), *n)));
    m.extend(s.unread_archives.iter().map(|(f, n)| (format!("archive {f}"), *n)));
    m.retain(|_, n| *n > 0);
    m
}

fn stats_of(root: &Path) -> ScanStats {
    scan(root, &options()).unwrap().stats
}

fn put(root: &Path, rel: &str, content: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, content).unwrap();
}

/// The counters of each kind of file, scanned alone.
fn alone() -> Vec<BTreeMap<String, usize>> {
    kinds()
        .iter()
        .map(|(name, content, _)| {
            let d = tempfile::tempdir().unwrap();
            put(d.path(), name, content);
            counters(&stats_of(d.path()))
        })
        .collect()
}

#[test]
fn each_kind_of_file_is_accounted_for() {
    let mut wrong = Vec::new();
    for ((name, content, class), counted) in kinds().iter().zip(alone()) {
        let d = tempfile::tempdir().unwrap();
        put(d.path(), name, content);
        // A file that is analysed, so that `nothing-analysed` says nothing.
        put(d.path(), "other.go", b"package x\n");
        let r = scan(d.path(), &options()).unwrap();
        let gaps: Vec<(GapClass, &str)> = r.stats.coverage_gaps().iter().map(|g| (g.class, g.kind)).collect();
        let expected = match class {
            Analysed => vec![],
            Excluded(kind) => vec![(GapClass::ScopeExclusion, *kind)],
            Failure(kind) => vec![(GapClass::Failure, *kind)],
        };
        if gaps != expected {
            wrong.push(format!("{name}: {gaps:?}, expected {expected:?}"));
        }
        if counted.is_empty() {
            wrong.push(format!("{name}: in no counter"));
        }
        // What could not be read is named, except where the count says it.
        if matches!(class, Failure("unreadable")) && !r.warnings.iter().any(|w| w.starts_with(&format!("{name}: "))) {
            wrong.push(format!("{name}: no warning in {:?}", r.warnings));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// In a PEM file, every block gives a finding or is counted as not read (C29).
#[test]
fn every_pem_block_is_read_or_reported() {
    let private = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    let bad = String::from_utf8(BAD_PEM.to_vec()).unwrap();
    // The blocks, and whether each is read.
    let mut blocks = vec![(PUBLIC_PEM.to_string(), true), (private.to_string(), true), (bad, false)];
    // The end of the block is missing.
    blocks.push((PUBLIC_PEM.replace("END", "FIN"), false));
    for label in ["CERTIFICATE REQUEST", "X509 CRL", "DH PARAMETERS", "EC PUBLIC KEY", "TRUSTED CERTIFICATE", "PGP PUBLIC KEY BLOCK"] {
        blocks.push((other_pem(label), false));
    }
    let expect = |name: &str, text: &str, findings: usize, not_read: usize, all: usize| {
        let d = tempfile::tempdir().unwrap();
        put(d.path(), name, text.as_bytes());
        let r = scan(d.path(), &options()).unwrap();
        assert_eq!((r.findings.len(), r.stats.skipped_unreadable), (findings, usize::from(not_read > 0)), "{text}");
        let warning = format!("{name}: {not_read} of {all} PEM blocks ");
        assert_eq!(r.warnings.iter().any(|w| w.starts_with(&warning)), not_read > 0, "{:?}", r.warnings);
        assert_eq!(r.stats.incomplete_because().is_empty(), not_read == 0, "{text}");
    };
    for (a, a_read) in &blocks {
        expect("k.pem", a, usize::from(*a_read), usize::from(!a_read), 1);
        for (b, b_read) in &blocks {
            // A block without its end takes in the next one up to its end.
            if a.contains("FIN") {
                continue;
            }
            let read = usize::from(*a_read) + usize::from(*b_read);
            expect("k.pem", &format!("# two blocks\n{a}{b}"), read, 2 - read, 2);
        }
    }
    // Not a PEM file: text that quotes a header.
    let d = tempfile::tempdir().unwrap();
    put(d.path(), "README.md", b"A request starts with -----BEGIN CERTIFICATE REQUEST-----.\n");
    let r = scan(d.path(), &options()).unwrap();
    assert_eq!((r.stats.skipped_unreadable, r.warnings.len()), (0, 0), "{:?}", r.warnings);
}

/// An `RSA PUBLIC KEY` block that does not decode is still reported, from its
/// label and as such, and makes the scan incomplete. In a file that is not
/// PEM the finding says it, and a block that is not base64 gives none.
#[test]
fn an_rsa_key_that_does_not_decode_is_reported_and_not_read() {
    let rows = [
        ("k.pem", RSA_KEY, Some("RSA-1024"), true),
        ("k.pem", RSA_NEGATIVE, Some("RSA"), false),
        ("k.pem", &RSA_KEY[..RSA_KEY.len() / 8 * 4], Some("RSA"), false),
        ("k.pem", "AAAA", Some("RSA"), false),
        ("k.pem", "", Some("RSA"), false),
        ("k.pem", "not base64!", None, false),
        ("k.yaml", "AAAA", Some("RSA"), true),
    ];
    for (name, body, reported, complete) in rows {
        let d = tempfile::tempdir().unwrap();
        put(d.path(), name, format!("# key\n{}", rsa_pem(body)).as_bytes());
        let r = scan(d.path(), &options()).unwrap();
        let names: Vec<&str> = r.findings.iter().map(|f| f.algorithm.as_ref().unwrap().name.as_str()).collect();
        assert_eq!(names, Vec::from_iter(reported), "{name} {body}");
        assert_eq!(r.stats.incomplete_because().is_empty(), complete, "{name} {body}: {:?}", r.warnings);
        let noted = r.findings.iter().any(|f| f.notes.iter().any(|n| n == "the key does not decode: its size is not known"));
        assert_eq!(noted, reported == Some("RSA"), "{name} {body}");
    }
}

fn pem(label: &str, der: &[u8]) -> String {
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", STANDARD.encode(der))
}

/// A `SubjectPublicKeyInfo` of at most 255 bytes, with the PKCS #1 algorithm
/// `arc` (1: rsaEncryption, 10: RSASSA-PSS) without parameters.
fn rsa_spki(arc: u8, key: &[u8]) -> Vec<u8> {
    let element = |tag: u8, body: &[u8]| [&[tag, 0x81, u8::try_from(body.len()).unwrap()], body].concat();
    let algorithm = element(0x30, &[0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, arc]);
    element(0x30, &[algorithm, element(0x03, &[&[0], key].concat())].concat())
}

/// RSA and RSA-PSS keys in `PUBLIC KEY` blocks and certificates, PEM and
/// DER: the size is read, or the key is reported without one and the scan is
/// incomplete.
#[test]
fn an_rsa_key_in_a_public_key_block_or_certificate_is_read_or_reported() {
    // A 1024-bit test certificate. Its key's algorithm identifier (the
    // signature has another), and where the `RSAPublicKey` starts.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cert = fs::read(root.join("fuzz/corpus/material_der/seed-legacy-partner-0.der")).unwrap();
    let oid = [0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
    let at = cert.windows(oid.len()).position(|w| w == oid).unwrap();
    let key = at + oid.len() + 2 + cert[at + oid.len() + 2..].windows(3).position(|w| w == [0x00, 0x30, 0x81]).unwrap() + 1;
    let certificate = |arc: u8, damaged: bool| {
        let mut c = cert.clone();
        c[at + oid.len() - 1] = arc;
        // SET where SEQUENCE belongs: the certificate still parses.
        c[key] = if damaged { 0x31 } else { 0x30 };
        c
    };
    let good = STANDARD.decode(RSA_KEY).unwrap();
    let negative = STANDARD.decode(RSA_NEGATIVE).unwrap();
    for arc in [1, 10] {
        let mut rows = vec![("k.pem", pem("PUBLIC KEY", &rsa_spki(arc, &good)).into_bytes(), true)];
        for bad in [&good[..50], &negative, b"", b"\x30\x00"] {
            rows.push(("k.pem", pem("PUBLIC KEY", &rsa_spki(arc, bad)).into_bytes(), false));
        }
        for damaged in [false, true] {
            rows.push(("c.pem", pem("CERTIFICATE", &certificate(arc, damaged)).into_bytes(), !damaged));
            rows.push(("c.der", certificate(arc, damaged), !damaged));
        }
        for (i, (name, content, read)) in rows.iter().enumerate() {
            let d = tempfile::tempdir().unwrap();
            put(d.path(), name, content);
            let r = scan(d.path(), &options()).unwrap();
            let what = format!("arc {arc}, row {i}, {name}: {:?}", r.warnings);
            assert_eq!(r.findings.len(), 1, "{what}");
            let f = &r.findings[0];
            assert_eq!(f.algorithm.as_ref().unwrap().name, if *read { "RSA-1024" } else { "RSA" }, "{what}");
            assert_eq!(f.notes.iter().any(|n| n == "the key does not decode: its size is not known"), !read, "{what}");
            assert_eq!((r.stats.skipped_unreadable, r.warnings.len()), (usize::from(!read), usize::from(!read)), "{what}");
            assert_eq!(r.stats.incomplete_because().is_empty(), *read, "{what}");
        }
    }
}

/// An `ssh-rsa` key that does not decode is reported without a size and makes
/// the scan incomplete; one with nothing like a key after its name gives no
/// finding, and makes it incomplete too (C32).
#[test]
fn an_ssh_rsa_key_that_does_not_decode_is_reported_and_not_read() {
    const ED25519: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB user@host\n";
    let good = ssh_rsa(&modulus());
    let cut = format!("{}\n", &good[..8 + 100]);
    let broken = good.replacen("AAAAB3NzaC1yc2E", "AAAAB3Nz!C1yc2E", 1);
    let other_type = good.replacen("AAAAB3NzaC1yc2E", "AAAAB3NzaC1kc3M", 1);
    assert!(broken != good && other_type != good);
    // Text, findings by name in order, and the keys that were not read.
    let rows: Vec<(String, Vec<&str>, usize)> = vec![
        (good.clone(), vec!["RSA-1024"], 0),
        (format!("no-pty,command=\"a b\" {good}"), vec!["RSA-1024"], 0),
        (cut.clone(), vec!["RSA"], 1),
        (broken, vec!["RSA"], 1),
        (other_type, vec!["RSA"], 1),
        // Negative, zero and empty.
        (ssh_rsa(&modulus()[1..]), vec!["RSA"], 1),
        (ssh_rsa(&[0, 0]), vec!["RSA"], 1),
        (ssh_rsa(&[]), vec!["RSA"], 1),
        // Nothing that looks like a key.
        ("ssh-rsa\n".into(), vec![], 1),
        ("host ssh-rsa !!!! user@host\n".into(), vec![], 1),
        (format!("{good}{cut}{ED25519}ssh-rsa BBBB\n"), vec!["Ed25519", "RSA", "RSA-1024"], 2),
        // Not a key: a comment, and the comment of another key.
        ("# ssh-rsa keys go here\n".into(), vec![], 0),
        (ED25519.replace("user@host", "replaces the ssh-rsa key"), vec!["Ed25519"], 0),
    ];
    for name in ["authorized_keys", "known_hosts", "id_rsa.pub"] {
        for (text, reported, damaged) in &rows {
            let d = tempfile::tempdir().unwrap();
            put(d.path(), name, text.as_bytes());
            let r = scan(d.path(), &options()).unwrap();
            let what = format!("{name}: {text}{:?}", r.warnings);
            let mut names: Vec<&str> = r.findings.iter().map(|f| f.algorithm.as_ref().unwrap().name.as_str()).collect();
            names.sort_unstable();
            assert_eq!(&names, reported, "{what}");
            for f in &r.findings {
                let noted = f.notes.iter().any(|n| n == "the key does not decode: its size is not known");
                assert_eq!(noted, f.algorithm.as_ref().unwrap().name == "RSA", "{what}");
            }
            assert_eq!(r.stats.skipped_unreadable, usize::from(*damaged > 0), "{what}");
            assert_eq!(r.stats.incomplete_because().is_empty(), *damaged == 0, "{what}");
            let warning = format!("{name}: {damaged} SSH public key(s) not analysed");
            assert_eq!(r.warnings.iter().filter(|w| w.starts_with(&warning)).count(), usize::from(*damaged > 0), "{what}");
        }
    }
    // Source code that quotes one: reported, with the note, and read.
    let d = tempfile::tempdir().unwrap();
    put(d.path(), "authorized_keys.py", format!("KEY = \"\"\"\n{cut}ssh-rsa BBBB\n\"\"\"\n").as_bytes());
    let r = scan(d.path(), &options()).unwrap();
    assert!(r.stats.incomplete_because().is_empty(), "{:?}", r.warnings);
    assert_eq!(r.findings.len(), 1);
}

fn ssh_string(b: &[u8]) -> Vec<u8> {
    [&u32::try_from(b.len()).unwrap().to_be_bytes()[..], b].concat()
}

fn ssh_strings(all: &[&[u8]]) -> Vec<u8> {
    all.iter().flat_map(|s| ssh_string(s)).collect()
}

/// The data of an OpenSSH certificate (PROTOCOL.certkeys) for the key of type
/// `base` with `fields`, with the key of `authority` and its `signature`.
fn ssh_cert_data(base: &str, fields: &[&[u8]], authority: &[u8], signature: &[u8]) -> Vec<u8> {
    let ty = format!("{base}-cert-v01@openssh.com");
    [
        ssh_strings(&[ty.as_bytes(), &[7; 32]]),
        ssh_strings(fields),
        vec![9; 12], // serial and kind
        ssh_strings(&[b"KEY-ID-TEXT", b"PRINCIPAL-TEXT"]),
        vec![9; 16], // validity
        ssh_strings(&[b"", b"", b"", authority, signature]),
    ]
    .concat()
}

fn ed25519_signature() -> Vec<u8> {
    ssh_strings(&[b"ssh-ed25519", &[1; 64]])
}

/// The line of an OpenSSH certificate signed by an Ed25519 authority.
fn ssh_cert(base: &str, fields: &[&[u8]]) -> String {
    ssh_cert_by(base, fields, &ssh_strings(&[b"ssh-ed25519", &[1; 32]]), &ed25519_signature())
}

fn ssh_cert_by(base: &str, fields: &[&[u8]], authority: &[u8], signature: &[u8]) -> String {
    format!("{base}-cert-v01@openssh.com {} user@host\n", STANDARD.encode(ssh_cert_data(base, fields, authority, signature)))
}

/// The names of the findings, whether the file was read in full, and the
/// findings themselves. Every way the report says so must agree.
fn scan_ssh_file(name: &str, text: &str) -> (Vec<String>, bool, Vec<aegisq_core::Finding>) {
    let d = tempfile::tempdir().unwrap();
    put(d.path(), name, text.as_bytes());
    let r = scan(d.path(), &ScanOptions { max_file_bytes: 1 << 20, ..options() }).unwrap();
    let what = format!("{name}: {:?} {:?} {text:.300}", r.stats.incomplete_because(), r.warnings);
    let read = r.stats.incomplete_because().is_empty();
    assert_eq!(r.stats.skipped_unreadable, usize::from(!read), "{what}");
    let warning = format!("{name}: 1 SSH public key(s) not analysed");
    assert_eq!(r.warnings.iter().filter(|w| w.starts_with(&warning)).count(), usize::from(!read), "{what}");
    let shown = format!("{:?}{:?}", r.findings, r.warnings);
    assert!(!shown.contains("KEY-ID") && !shown.contains("PRINCIPAL"), "{what}");
    let mut names: Vec<String> = r.findings.iter().map(|f| f.algorithm.as_ref().unwrap().name.clone()).collect();
    names.sort_unstable();
    (names, read, r.findings)
}

/// OpenSSH certificates are reported by the key they certify and the key of
/// their authority; one that does not decode, and a key of a type AegisQ does
/// not know, make the scan incomplete (C33).
#[test]
fn an_openssh_certificate_or_unknown_key_type_is_reported_or_not_read() {
    let rsa = ssh_cert("ssh-rsa", &[&[1, 0, 1], &modulus()]);
    let mldsa = format!("ssh-mldsa-44 {} user@host\n", STANDARD.encode(ssh_strings(&[b"ssh-mldsa-44", &[1; 1312]])));
    let unknown = "ssh-new@example.org AAAAE3NzaC1uZXdAZXhhbXBsZS5vcmc= user@host\n";
    // Text, the findings by name in order, and whether it was read.
    let rows: Vec<(String, Vec<&str>, bool)> = vec![
        (rsa.clone(), vec!["Ed25519", "RSA-1024"], true),
        (format!("cert-authority,principals=\"a b\" {rsa}"), vec!["Ed25519", "RSA-1024"], true),
        (ssh_cert("ssh-dss", &[&[1], &[1], &[1], &[1]]), vec!["DSA-1", "Ed25519"], true),
        (ssh_cert("ssh-ed25519", &[&[1; 32]]), vec!["Ed25519", "Ed25519"], true),
        (ssh_cert("sk-ssh-ed25519", &[&[1; 32], b"ssh:"]), vec!["Ed25519", "Ed25519"], true),
        (ssh_cert("ecdsa-sha2-nistp256", &[b"nistp256", &[4; 65]]), vec!["ECDSA-P256", "Ed25519"], true),
        (ssh_cert("ecdsa-sha2-nistp521", &[b"nistp521", &[4; 133]]), vec!["ECDSA-P521", "Ed25519"], true),
        (ssh_cert("sk-ecdsa-sha2-nistp256", &[b"nistp256", &[4; 65], b"ssh:"]), vec!["ECDSA-P256", "Ed25519"], true),
        (mldsa, vec!["ML-DSA-44"], true),
        // An RSA certificate that does not decode: with a negative modulus,
        // with the key data of a plain key, or without any.
        (ssh_cert("ssh-rsa", &[&[1, 0, 1], &modulus()[1..]]), vec!["Ed25519", "RSA"], false),
        (ssh_rsa(&modulus()).replacen("ssh-rsa", "ssh-rsa-cert-v01@openssh.com", 1), vec!["RSA"], false),
        (rsa.replacen("ssh-rsa-cert-v01@openssh.com", "ssh-rsa", 1), vec!["RSA"], false),
        ("ssh-rsa-cert-v01@openssh.com BBBB\n".into(), vec![], false),
        // Key types AegisQ does not know; the older certificate has another
        // layout.
        (unknown.into(), vec![], false),
        (format!("host,10.0.0.1 {unknown}"), vec![], false),
        (rsa.replacen("cert-v01", "cert-v00", 1), vec![], false),
        // Text that is not a key line.
        ("ssh-new@example.org keys are not used here\n".into(), vec![], true),
        (format!("# {unknown}"), vec![], true),
    ];
    for name in ["authorized_keys", "known_hosts", "id-cert.pub"] {
        for (text, reported, read) in &rows {
            let (names, was_read, findings) = scan_ssh_file(name, text);
            assert_eq!((&names, was_read), (&reported.iter().map(ToString::to_string).collect(), *read), "{name}: {text}");
            for f in &findings {
                let has = |note: &str| f.notes.iter().any(|n| n.starts_with(note));
                assert_eq!(has("an OpenSSH certificate"), f.evidence.contains("-cert-v01@"), "{text}");
                assert_eq!(has("the key does not decode"), f.algorithm.as_ref().unwrap().name == "RSA", "{text}");
            }
        }
    }
}

/// The key of the authority that signed an OpenSSH certificate is reported as
/// such, or the certificate counts as not read (C33).
#[test]
fn the_authority_of_an_openssh_certificate_is_reported_or_not_read() {
    // The authority's key, its signature, its name, and whether it was read.
    let mut rows: Vec<AuthorityRow> = Vec::new();
    for (ty, fields, sig, name) in ssh_kinds() {
        rows.push((ssh_key_data(ty, &fields), [ssh_string(ty.as_bytes()), sig].concat(), Some(name), true));
    }
    let key = |ty: &str, fields: &[&[u8]]| [ssh_string(ty.as_bytes()), ssh_strings(fields)].concat();
    let rsa = ssh_strings(&[b"rsa-sha2-256", &[1; 128]]);
    for (authority, name) in [
        // RSA that does not decode.
        (key("ssh-rsa", &[&[1, 0, 1], &modulus()[1..]]), Some("RSA")),
        (key("ssh-rsa", &[]), Some("RSA")),
        // Of an unknown type, a certificate itself, not text, or empty.
        (key("ssh-new@example.org", &[&[1]]), None),
        (ssh_cert_data("ssh-ed25519", &[&[1; 32]], b"", b""), None),
        (key("ssh-mldsa-\u{1b}[31m", &[&[1]]), None),
        (key("host ssh-rsa", &[&[1, 0, 1], &modulus()]), None),
        (vec![0, 0, 0, 2, 0xff, 0xfe], None),
        (vec![], None),
    ] {
        rows.push((authority, rsa.clone(), name, false));
    }
    for (authority, signature, reported, read) in &rows {
        // The number of fields differs by the type of the certified key.
        for (base, fields, certified) in [
            ("ssh-ed25519", &[&[1; 32][..]][..], "Ed25519"),
            ("ssh-dss", &[&[1], &[1], &[1], &[1]], "DSA-1"),
            ("sk-ssh-ed25519", &[&[1; 32], b"ssh:"], "Ed25519"),
            ("sk-ecdsa-sha2-nistp256", &[b"nistp256", &[4; 65], b"ssh:"], "ECDSA-P256"),
            ("ecdsa-sha2-nistp521", &[b"nistp521", &[4; 133]], "ECDSA-P521"),
        ] {
            let text = ssh_cert_by(base, fields, authority, signature);
            let (_, was_read, findings) = scan_ssh_file("authorized_keys", &text);
            assert_eq!(was_read, *read, "{text}");
            let of = |authority: bool| -> Vec<&str> {
                let f =
                    findings.iter().filter(|f| f.detector == if authority { "ssh.certificate-authority-key" } else { "ssh.public-key" });
                f.map(|f| f.algorithm.as_ref().unwrap().name.as_str()).collect()
            };
            assert_eq!((of(false), of(true)), (vec![certified], Vec::from_iter(*reported)), "{text}");
            for f in &findings {
                let authority = f.detector == "ssh.certificate-authority-key";
                let note = "the key of the authority that signed an OpenSSH certificate";
                assert_eq!(f.notes.iter().any(|n| n == note), authority, "{text}");
                assert_eq!(f.location.line, Some(1));
            }
            let keys: std::collections::BTreeSet<String> = findings.iter().map(|f| f.identity_key()).collect();
            assert_eq!(keys.len(), findings.len(), "{text}");
        }
    }
}

type AuthorityRow = (Vec<u8>, Vec<u8>, Option<&'static str>, bool);
type SshKind = (&'static str, Vec<Vec<u8>>, Vec<u8>, &'static str);

/// The type, key fields and signature data (what follows the algorithm) of a
/// key of each kind AegisQ knows, with its name in a report.
fn ssh_kinds() -> Vec<SshKind> {
    let point = |size: usize| [vec![4], vec![1; 2 * size]].concat();
    let ec = |size: usize| ssh_string(&ssh_strings(&[&vec![1; size], &[1]]));
    let sk = |sig: Vec<u8>| [sig, vec![1, 0, 0, 0, 9]].concat();
    vec![
        ("ssh-rsa", vec![vec![1, 0, 1], modulus()], ssh_string(&[1; 128]), "RSA-1024"),
        ("ssh-dss", vec![vec![1]; 4], ssh_string(&[1; 40]), "DSA-1"),
        ("ssh-ed25519", vec![vec![1; 32]], ssh_string(&[1; 64]), "Ed25519"),
        ("ssh-ed448", vec![vec![1; 57]], ssh_string(&[1; 114]), "Ed448"),
        ("ecdsa-sha2-nistp256", vec![b"nistp256".to_vec(), point(32)], ec(32), "ECDSA-P256"),
        ("ecdsa-sha2-nistp384", vec![b"nistp384".to_vec(), point(48)], ec(48), "ECDSA-P384"),
        ("ecdsa-sha2-nistp521", vec![b"nistp521".to_vec(), point(66)], ec(66), "ECDSA-P521"),
        ("sk-ssh-ed25519@openssh.com", vec![vec![1; 32], b"ssh:".to_vec()], sk(ssh_string(&[1; 64])), "Ed25519"),
        ("sk-ecdsa-sha2-nistp256@openssh.com", vec![b"nistp256".to_vec(), point(32), b"ssh:".to_vec()], sk(ec(32)), "ECDSA-P256"),
        ("ssh-mldsa-44", vec![vec![1; 1312]], ssh_string(&[1; 2420]), "ML-DSA-44"),
        ("ssh-mldsa-65", vec![vec![1; 1952]], ssh_string(&[1; 3309]), "ML-DSA-65"),
        ("ssh-mldsa-87", vec![vec![1; 2592]], ssh_string(&[1; 4627]), "ML-DSA-87"),
    ]
}

fn ssh_key_data(ty: &str, fields: &[Vec<u8>]) -> Vec<u8> {
    [ssh_string(ty.as_bytes()), fields.iter().flat_map(|f| ssh_string(f)).collect()].concat()
}

/// An Ed25519 key's certificate, signed by `authority` with `signature`.
fn ssh_signed(authority: &[u8], signature: &[u8]) -> String {
    format!("ssh-ed25519-cert-v01@openssh.com {} u@h\n", STANDARD.encode(ssh_cert_data("ssh-ed25519", &[&[1; 32]], authority, signature)))
}

/// The detector and name of each finding, in order.
fn ssh_found(findings: &[aegisq_core::Finding]) -> Vec<(String, String)> {
    let mut found: Vec<_> = findings.iter().map(|f| (f.detector.clone(), f.algorithm.as_ref().unwrap().name.clone())).collect();
    found.sort_unstable();
    found
}

/// `ssh-rsa` is the type of every RSA key and also the name of RSA signatures
/// with SHA-1: only a signature, or a list of signature algorithms, says
/// which hash is used (C34).
#[test]
fn sha_1_is_reported_from_an_ssh_signature_and_never_from_an_rsa_key() {
    let (ty, fields, sig, _) = ssh_kinds().remove(0);
    let rsa = ssh_key_data(ty, &fields);
    // An RSA key alone, and one that is certified, say nothing of a hash.
    for text in [ssh_rsa(&modulus()), ssh_cert("ssh-rsa", &[&[1, 0, 1], &modulus()])] {
        let (names, read, _) = scan_ssh_file("authorized_keys", &text);
        assert!(read && names.iter().all(|n| !n.starts_with("SHA")), "{names:?}");
    }
    for (name, hash) in [("ssh-rsa", "SHA-1"), ("rsa-sha2-256", "SHA-256"), ("rsa-sha2-512", "SHA-512")] {
        let signature = [ssh_string(name.as_bytes()), sig.clone()].concat();
        let (_, read, findings) = scan_ssh_file("id-cert.pub", &ssh_signed(&rsa, &signature));
        assert!(read, "{name}");
        let expected = [("ssh.certificate-authority-key", "RSA-1024"), ("ssh.certificate-signature", hash), ("ssh.public-key", "Ed25519")];
        assert_eq!(ssh_found(&findings), expected.map(|(d, n)| (d.to_string(), n.to_string())), "{name}");
        let f = findings.iter().find(|f| f.detector == "ssh.certificate-signature").unwrap();
        assert_eq!(f.evidence, name);
        assert!(f.notes.iter().any(|n| n.ends_with(&format!("{name} is RSA with {hash}"))), "{:?}", f.notes);
        // The key of the authority is the same key whatever it signs with.
        let key = findings.iter().find(|f| f.detector == "ssh.certificate-authority-key").unwrap();
        assert_eq!(key.evidence, "ssh-rsa");
        assert!(key.notes.contains(&format!("signed the certificate with {name}")), "{:?}", key.notes);
    }
}

/// A certificate whose signature is malformed or of an unknown algorithm is
/// not read, whatever kind of key signed it; the keys are still reported.
#[test]
fn a_malformed_ssh_signature_is_not_read() {
    for (ty, fields, sig, key_name) in ssh_kinds() {
        let authority = ssh_key_data(ty, &fields);
        let named = |name: &str, data: &[u8]| [ssh_string(name.as_bytes()), data.to_vec()].concat();
        let good = named(ty, &sig);
        let (_, read, findings) = scan_ssh_file("id-cert.pub", &ssh_signed(&authority, &good));
        assert!(read, "{ty}");
        assert_eq!(findings.iter().filter(|f| f.detector == "ssh.certificate-signature").count(), usize::from(ty == "ssh-rsa"));

        let other = if ty == "ssh-ed25519" { "ssh-dss" } else { "ssh-ed25519" };
        let mut bad: Vec<(String, Vec<u8>)> = vec![
            ("empty".into(), vec![]),
            ("no data".into(), ssh_string(ty.as_bytes())),
            ("empty data".into(), named(ty, &ssh_string(b""))),
            ("bytes after the end".into(), [good.clone(), vec![0]].concat()),
            ("a length past the end".into(), named(ty, &[0xff, 0xff, 0xff, 0xff, 1])),
            ("the algorithm of another key".into(), named(other, &sig)),
            ("an unknown algorithm".into(), named("sig-new@example.org", &sig)),
            ("a control character".into(), named("rsa-sha2-256\u{1b}[31m", &sig)),
            ("another case".into(), named(&ty.to_uppercase(), &sig)),
            ("one byte too long".into(), named(ty, &ssh_string(&vec![1; sig.len() - 4 + 1]))),
        ];
        if ty != "ssh-rsa" {
            bad.push(("an RSA algorithm".into(), named("rsa-sha2-256", &sig)));
            bad.push(("RSA with SHA-1".into(), named("ssh-rsa", &sig)));
        }
        if ty.starts_with("sk-") {
            bad.push(("without flags and counter".into(), named(ty, &sig[..sig.len() - 5])));
        }
        if ty.contains("ecdsa") {
            for (what, numbers) in
                [("a zero", [&[1][..], &[]]), ("a negative number", [&[0x80], &[1]]), ("too large a number", [&[1; 67], &[1]])]
            {
                let rest = if ty.starts_with("sk-") { &[1, 0, 0, 0, 9][..] } else { &[] };
                bad.push((what.into(), named(ty, &[ssh_string(&ssh_strings(&numbers)), rest.to_vec()].concat())));
            }
        }
        bad.extend((0..good.len()).step_by(good.len() / 40 + 1).map(|n| (format!("cut to {n}"), good[..n].to_vec())));
        for (what, signature) in &bad {
            let (_, read, findings) = scan_ssh_file("id-cert.pub", &ssh_signed(&authority, signature));
            assert!(!read, "{ty}: {what}");
            let mut found = ssh_found(&findings);
            // An RSA signature that names its algorithm is reported by it.
            found.retain(|(d, _)| d != "ssh.certificate-signature" || ty != "ssh-rsa");
            let expected = [("ssh.certificate-authority-key", key_name), ("ssh.public-key", "Ed25519")];
            assert_eq!(found, expected.map(|(d, n)| (d.to_string(), n.to_string())), "{ty}: {what}");
            assert!(
                findings.iter().any(|f| f.notes.iter().any(|n| n.starts_with("the signature on the certificate was not read"))),
                "{ty}: {what}"
            );
            let shown = format!("{findings:?}");
            assert!(!shown.contains("example.org") && !shown.contains("[31m"), "{ty}: {what}");
        }
    }
}

/// A key of any type that is damaged, or has bytes after its end, is not
/// read, alone or as the authority of a certificate; its type is reported.
#[test]
fn a_damaged_ssh_key_of_any_type_is_not_read() {
    for (ty, fields, sig, key_name) in ssh_kinds() {
        let good = ssh_key_data(ty, &fields);
        let field = |i: usize, value: &[u8]| {
            let mut f = fields.clone();
            f[i] = value.to_vec();
            ssh_key_data(ty, &f)
        };
        let last_key = if ty.contains("ecdsa") { 1 } else { fields.len() - 1 };
        let mut bad: Vec<(String, Vec<u8>)> = vec![
            ("one byte after the end".into(), [good.clone(), vec![0]].concat()),
            ("a field after the end".into(), [good.clone(), ssh_string(b"more")].concat()),
            ("another type".into(), ssh_key_data("ssh-new@example.org", &fields)),
        ];
        if !ty.starts_with("sk-ssh") {
            bad.push(("an empty key field".into(), field(last_key, b"")));
        }
        if !matches!(ty, "ssh-rsa" | "ssh-dss") {
            let i = if ty.contains("ecdsa") { 1 } else { 0 };
            bad.push(("a byte short".into(), field(i, &fields[i][1..])));
            bad.push(("a byte long".into(), field(i, &[&fields[i][..], &[1]].concat())));
        } else {
            bad.push(("a negative first number".into(), field(0, &[0x80])));
            bad.push(("a zero first number".into(), field(0, &[0, 0])));
        }
        if ty.contains("ecdsa") {
            bad.push(("another curve".into(), field(0, b"nistp999")));
            let mut point = fields[1].clone();
            point[0] = 2;
            bad.push(("a compressed point of full length".into(), field(1, &point)));
        }
        let start = 4 + ty.len();
        bad.extend((start..good.len()).step_by((good.len() - start) / 40 + 1).map(|n| (format!("cut to {n}"), good[..n].to_vec())));
        let signature = [ssh_string(ty.as_bytes()), sig].concat();
        for (what, data) in &bad {
            let (names, read, findings) = scan_ssh_file("authorized_keys", &format!("{ty} {} u@h\n", STANDARD.encode(data)));
            assert!(!read, "{ty}: {what}");
            assert_eq!(names.len(), 1, "{ty}: {what}");
            let unsized_name = [("ssh-rsa", "RSA"), ("ssh-dss", "DSA")].contains(&(ty, names[0].as_str()));
            assert!(names[0] == key_name || unsized_name, "{ty}: {what}: {names:?}");
            assert!(findings[0].notes.iter().any(|n| n.starts_with("the key d")), "{ty}: {what}: {:?}", findings[0].notes);
            // As an authority. A key of another type has no name to report.
            let (_, read, findings) = scan_ssh_file("id-cert.pub", &ssh_signed(data, &signature));
            assert!(!read, "{ty} as authority: {what}");
            let authority = findings.iter().filter(|f| f.detector == "ssh.certificate-authority-key").count();
            assert_eq!(authority, usize::from(what != "another type"), "{ty} as authority: {what}");
        }
        // Whole, but the base64 is followed by something else.
        let line = format!("{ty} {}", STANDARD.encode(&good));
        for (after, whole) in [
            ("\n", true),
            (" u@h\n", true),
            ("\r\n", true),
            ("\t#\n", true),
            ("!\n", false),
            ("\u{0}\n", false),
            ("-x\n", false),
            ("====\n", false),
        ] {
            assert_eq!(scan_ssh_file("known_hosts", &format!("h {line}{after}")).1, whole, "{ty}: {after:?}");
        }
    }
}

/// Bytes after the signature of a certificate, and a layout AegisQ does not
/// know, are not read; every key on a line is.
#[test]
fn bytes_after_an_ssh_certificate_and_unknown_layouts_are_not_read() {
    let authority = ssh_strings(&[b"ssh-ed25519", &[1; 32]]);
    let data = ssh_cert_data("ssh-ed25519", &[&[1; 32]], &authority, &ed25519_signature());
    for more in [&b"\0"[..], b"\0\0\0\0", b"\0\0\0\x01x"] {
        let text = format!("ssh-ed25519-cert-v01@openssh.com {}\n", STANDARD.encode([&data[..], more].concat()));
        let (names, read, _) = scan_ssh_file("id-cert.pub", &text);
        assert_eq!((names.len(), read), (2, false), "{more:?}");
    }
    let hybrid = format!(
        "ssh-mldsa44-ed25519@openssh.com {} u@h\n",
        STANDARD.encode(ssh_strings(&[b"ssh-mldsa44-ed25519@openssh.com", &[1; 1344]]))
    );
    let (names, read, _) = scan_ssh_file("authorized_keys", &hybrid);
    assert_eq!((names.len(), read), (1, false), "{names:?}");
    // Nor does a NUL byte hide the lines around it.
    let plain = ssh_cert("ssh-dss", &[&[1], &[1], &[1], &[1]]);
    let (names, read, _) = scan_ssh_file("authorized_keys", &format!("\0\n{plain}"));
    assert_eq!((names, read), (vec!["DSA-1".to_string(), "Ed25519".to_string()], true));
    // An option that quotes a key does not hide the line's own.
    let key = |ty: &str, fields: &[Vec<u8>]| format!("{ty} {}", STANDARD.encode(ssh_key_data(ty, fields)));
    let kinds = ssh_kinds();
    let text = format!("command=\"echo {}\" {} u@h\n", key(kinds[2].0, &kinds[2].1), key(kinds[0].0, &kinds[0].1));
    let (names, read, _) = scan_ssh_file("authorized_keys", &text);
    assert_eq!((names, read), (vec!["Ed25519".to_string(), "RSA-1024".to_string()], true));
}

/// A certificate cut anywhere is not read, and still reported by its type.
#[test]
fn an_openssh_certificate_cut_anywhere_is_not_read() {
    let authority = ssh_strings(&[b"ssh-ed25519", &[1; 32]]);
    let data = ssh_cert_data("ssh-ed25519", &[&[1; 32]], &authority, &ed25519_signature());
    for n in 4..=data.len() {
        let (names, read, _) = scan_ssh_file("id-cert.pub", &format!("ssh-ed25519-cert-v01@openssh.com {}\n", STANDARD.encode(&data[..n])));
        assert_eq!(read, n == data.len(), "{n} of {} bytes", data.len());
        assert_eq!(names.len(), if read { 2 } else { 1 }, "{n} bytes");
    }
}

/// Scan a tree of `files` (indices into [`kinds`], with their directories)
/// and compare it with its files alone.
fn check(files: &[(usize, String)], alone: &[BTreeMap<String, usize>]) {
    let kinds = kinds();
    let d = tempfile::tempdir().unwrap();
    let mut sum: BTreeMap<String, usize> = BTreeMap::new();
    for (i, dir) in files {
        put(d.path(), &format!("{dir}{}", kinds[*i].0), &kinds[*i].1);
        for (name, n) in &alone[*i] {
            *sum.entry(name.clone()).or_default() += n;
        }
    }
    let s = stats_of(d.path());
    let named = || files.iter().map(|(i, dir)| format!("{dir}{}", kinds[*i].0)).collect::<Vec<_>>();
    assert_eq!(s.files_seen, files.len(), "{:?}", named());
    assert_eq!(counters(&s), sum, "{:?}", named());
    let failed = files.iter().any(|(i, _)| matches!(kinds[*i].2, Failure(_)));
    let analysed = files.iter().any(|(i, _)| kinds[*i].2 == Analysed);
    assert_eq!(s.incomplete_because().is_empty(), analysed && !failed, "{:?}: {:?}", named(), s.incomplete_because());
}

#[test]
fn every_tree_of_up_to_three_files_is_the_sum_of_its_files() {
    let alone = alone();
    let n = alone.len();
    let trees = std::sync::atomic::AtomicUsize::new(0);
    let first = std::sync::atomic::AtomicUsize::new(0);
    let next = |x: &std::sync::atomic::AtomicUsize| x.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| loop {
                let a = next(&first);
                if a >= n {
                    break;
                }
                for b in a + 1..n {
                    check(&[(a, String::new()), (b, "d/".into())], &alone);
                    for c in b + 1..n {
                        check(&[(a, String::new()), (b, "d/".into()), (c, "d/e/".into())], &alone);
                        next(&trees);
                    }
                }
            });
        }
    });
    assert_eq!(trees.into_inner(), n * (n - 1) * (n - 2) / 6);
}

#[test]
fn random_trees_are_the_sum_of_their_files() {
    let alone = alone();
    // splitmix64, fixed seed: the same trees on every run.
    let mut state = 0x005e_edf5_u64;
    let mut below = |n: usize| {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    };
    for _ in 0..100 {
        let files: Vec<(usize, String)> =
            (0..below(40)).map(|k| (below(alone.len()), format!("{}/f{k}/", ["x", "y/z", "w w"][below(3)]))).collect();
        check(&files, &alone);
    }
}

/// A member that could not be read makes the scan incomplete as the same
/// file on disk does.
#[test]
fn an_unreadable_archive_member_is_a_failure() {
    let mut checked = 0;
    // Terraform state and size have their own rules for members.
    for (name, content, class) in kinds().iter().filter(|(n, _, _)| !n.ends_with(".tfstate") && *n != "big.txt") {
        let d = tempfile::tempdir().unwrap();
        put(d.path(), "m.zip", &zip(name, content));
        let failed = !stats_of(d.path()).incomplete_because().is_empty();
        assert_eq!(failed, matches!(class, Failure(_)), "{name}");
        checked += usize::from(failed);
    }
    assert!(checked >= 10, "{checked}");
}

/// A file named with `--kms-export` that is not an export is not analysed,
/// wherever it is.
#[test]
fn a_named_kms_export_that_is_not_one_is_a_failure() {
    let d = tempfile::tempdir().unwrap();
    put(d.path(), "tree/a.py", b"x = 1\n");
    put(d.path(), "tree/in.txt", b"junk\n");
    put(d.path(), "out.txt", b"junk\n");
    for named in ["tree/in.txt", "out.txt"] {
        let opts = ScanOptions { kms_exports: vec![d.path().join(named)], ..Default::default() };
        let s = scan(&d.path().join("tree"), &opts).unwrap().stats;
        assert_eq!(s.skipped_unreadable, 1, "{named}: {s:?}");
        assert!(!s.incomplete_because().is_empty(), "{named}");
    }
}
