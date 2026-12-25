//! What an archive calls its members, and how much of it is read: the rules
//! that go by a file name must see the name that the archive's own readers
//! give a member, whatever the archive does to it, and an archive that costs
//! more than it is worth is counted, not waited for.

use aegisq_discovery::binary::oci::scan_image;
use aegisq_discovery::{scan, ScanOptions, ScanResult};
use std::io::Write;
use std::time::{Duration, Instant};

/// The crate's own hashing of blobs, which it does not export.
#[path = "../src/binary/digest.rs"]
mod digest;

const PYTHON: &[u8] = b"import hashlib\nh = hashlib.md5(b'x')\n";

// ----------------------------------------------------------------- fixtures

/// A tar member of `kind`; `link` is what a link is to.
fn member(name: &str, kind: u8, link: &str, data: &[u8]) -> Vec<u8> {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..107].copy_from_slice(b"0000644");
    h[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
    h[136..147].copy_from_slice(b"00000000000");
    h[156] = kind;
    h[157..157 + link.len()].copy_from_slice(link.as_bytes());
    h[257..265].copy_from_slice(b"ustar\x0000");
    h[148..156].fill(b' ');
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    let mut out = [&h[..], data].concat();
    out.resize(out.len().next_multiple_of(512), 0);
    out
}

fn file(name: &str, data: &[u8]) -> Vec<u8> {
    member(name, b'0', "", data)
}

fn hard(name: &str, target: &str) -> Vec<u8> {
    member(name, b'1', target, b"")
}

fn pax(key: &str, value: &str) -> Vec<u8> {
    let len = key.len() + value.len() + 3;
    let len = len + (len + 2).to_string().len();
    member("pax", b'x', "", format!("{len} {key}={value}\n").as_bytes())
}

fn tar(members: &[Vec<u8>]) -> Vec<u8> {
    [members.concat(), vec![0; 1024]].concat()
}

fn gz(bytes: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(bytes).unwrap();
    e.finish().unwrap()
}

fn zip(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (i, (_, content)) in members.iter().enumerate() {
        z.start_file(format!("member-{i:04}"), zip::write::SimpleFileOptions::default()).unwrap();
        z.write_all(content).unwrap();
    }
    let mut bytes = z.finish().unwrap().into_inner();
    // The names as they are: the writer changes backslashes and NUL bytes.
    for (i, (name, _)) in members.iter().enumerate() {
        let made = format!("member-{i:04}");
        for (magic, len_at, name_at) in [(b"PK\x03\x04", 26, 30), (b"PK\x01\x02", 28, 46)] {
            let at = (0..bytes.len())
                .find(|&at| bytes[at..].starts_with(magic) && bytes.get(at + name_at..).is_some_and(|b| b.starts_with(made.as_bytes())))
                .unwrap();
            bytes[at + len_at..at + len_at + 2].copy_from_slice(&(name.len() as u16).to_le_bytes());
            bytes.splice(at + name_at..at + name_at + made.len(), name.bytes());
        }
    }
    fix_offsets(bytes)
}

/// Write the offsets of a zip anew, after its names were changed.
fn fix_offsets(mut bytes: Vec<u8>) -> Vec<u8> {
    let places = |bytes: &[u8], magic: &[u8]| -> Vec<usize> { (0..bytes.len()).filter(|&at| bytes[at..].starts_with(magic)).collect() };
    let (locals, centrals) = (places(&bytes, b"PK\x03\x04"), places(&bytes, b"PK\x01\x02"));
    let end = *places(&bytes, b"PK\x05\x06").last().unwrap();
    assert_eq!(locals.len(), centrals.len());
    for (local, central) in locals.iter().zip(&centrals) {
        bytes[central + 42..central + 46].copy_from_slice(&(*local as u32).to_le_bytes());
    }
    bytes[end + 12..end + 16].copy_from_slice(&((end - centrals[0]) as u32).to_le_bytes());
    bytes[end + 16..end + 20].copy_from_slice(&(centrals[0] as u32).to_le_bytes());
    bytes
}

fn oci(layers: &[&[u8]]) -> Vec<Vec<u8>> {
    let sha = |bytes: &[u8]| digest::hex("sha256", bytes).unwrap();
    let blob = |bytes: &[u8]| file(&format!("blobs/sha256/{}", sha(bytes)), bytes);
    let list: Vec<String> = layers.iter().map(|l| format!(r#"{{"digest":"sha256:{}"}}"#, sha(l))).collect();
    let manifest = format!(r#"{{"schemaVersion":2,"layers":[{}]}}"#, list.join(",")).into_bytes();
    let index = format!(r#"{{"schemaVersion":2,"manifests":[{{"digest":"sha256:{}"}}]}}"#, sha(&manifest));
    let mut out = vec![file("oci-layout", b"{\"imageLayoutVersion\":\"1.0.0\"}"), file("index.json", index.as_bytes()), blob(&manifest)];
    out.extend(layers.iter().map(|l| blob(l)));
    out
}

// ------------------------------------------------------------------- checks

/// Scan `bytes` as the file `name` beside a source file that is read.
fn run(name: &str, bytes: &[u8]) -> ScanResult {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(name), bytes).unwrap();
    std::fs::write(dir.path().join("other.py"), "x = 1\n").unwrap();
    let r = scan(dir.path(), &ScanOptions::default()).unwrap();
    assert!(r.warnings.iter().all(|w| !w.contains(char::is_control)), "{:?}", r.warnings);
    r
}

fn image(layers: &[&[u8]]) -> ScanResult {
    image_of(&tar(&oci(layers)))
}

fn image_of(bytes: &[u8]) -> ScanResult {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image.tar");
    std::fs::write(&path, bytes).unwrap();
    scan_image(&path, &ScanOptions::default()).unwrap()
}

fn complete(r: &ScanResult) -> bool {
    r.stats.incomplete_because().is_empty()
}

/// Where the findings are, without the archive's and a layer's name.
fn places(r: &ScanResult) -> Vec<&str> {
    r.findings.iter().map(|f| f.location.path.rsplit('!').next().unwrap()).collect()
}

/// A file for each rule that goes by a file's name, and its content.
const NAMED: &[(&str, &str)] = &[
    ("package.json", r#"{"dependencies": {"node-rsa": "1.0.0", "elliptic": "6.0.0"}}"#),
    ("pom.xml", "<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.78</version></dependency></dependencies></project>"),
    ("Cargo.toml", "[package]\nname = \"a\"\nversion = \"1.0.0\"\n[dependencies]\nrsa = \"0.9\"\n"),
    ("go.mod", "module a\n\ngo 1.22\n\nrequire github.com/cloudflare/circl v1.3.7\n"),
    ("pyproject.toml", "[project]\nname = \"a\"\ndependencies = [\"pycryptodome\"]\n"),
    ("requirements.txt", "pycryptodome==3.20.0\n"),
    ("build.gradle", "dependencies { implementation 'org.bouncycastle:bcprov-jdk18on:1.78' }\n"),
    ("authorized_keys", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7 a@b\n"),
    ("sshd_config", "Ciphers 3des-cbc\n"),
    ("main.tf", "resource \"aws_kms_key\" \"k\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n"),
    ("ab.py", "import hashlib\nh = hashlib.md5(b'x')\n"),
];

/// How many findings and gaps the scan of an archive has.
fn weight(r: &ScanResult) -> (usize, bool) {
    (r.findings.len(), complete(r))
}

// -------------------------------------------------------------------- names

/// V3-1: some Windows tools write `\` in a zip.
#[test]
fn a_backslash_separates_in_the_names_of_a_zip() {
    for (name, content) in NAMED {
        let of = |path: &str| run("a.zip", &zip(&[(path, content.as_bytes())]));
        let plain = of(&format!("app/{name}"));
        assert!(!plain.findings.is_empty() || !complete(&plain), "{name}: the control");
        for path in [format!("app\\{name}"), format!("a\\b/c\\{name}"), format!("\\{name}")] {
            assert_eq!(weight(&of(&path)), weight(&plain), "{path}");
        }
        assert_eq!(places(&of(&format!("app\\{name}"))), places(&plain), "{name}");
    }
    // The directory counts too.
    let of = |path: &str| run("a.zip", &zip(&[(path, b"Ciphers 3des-cbc\n")]));
    assert!(!of("etc\\ssh\\sshd_config.d\\50-x").findings.is_empty());
}

/// V3-2: every reader ends a GNU long name at its first NUL byte.
#[test]
fn a_long_name_ends_at_its_first_nul_byte() {
    let long = |name: &str| member("././@LongLink", b'L', "", name.as_bytes());
    let bytes = tar(&[long("src/ab.py\0.txt\0"), file("src/cut", PYTHON)]);
    for r in [run("a.tar", &bytes), run("a.tar.gz", &gz(&bytes)), image(&[&bytes])] {
        assert_eq!(places(&r), ["src/ab.py"], "{:?}", r.warnings);
        assert!(complete(&r), "{:?}", r.warnings);
    }
    // The other way round: the part that no reader sees gives no rules.
    let r = run("a.tar", &tar(&[long("src/ab.txt\0.py\0"), file("src/cut", PYTHON)]));
    assert!(r.findings.is_empty() && complete(&r));
}

/// V3-2: of a PAX or a zip name the readers do not all.
#[test]
fn a_nul_byte_in_another_name_cuts_it_and_is_counted() {
    let bytes = tar(&[pax("path", "src/ab.py\0.txt"), file("src/cut", PYTHON)]);
    let zipped = zip(&[("src/ab.py\0.txt", PYTHON)]);
    for r in [run("a.tar", &bytes), run("a.tar.gz", &gz(&bytes)), image(&[&bytes]), run("a.zip", &zipped)] {
        assert_eq!(places(&r), ["src/ab.py"], "{:?}", r.warnings);
        assert!(r.warnings.iter().any(|w| w.contains("a name with a NUL byte")), "{:?}", r.warnings);
        assert!(!complete(&r));
    }
    // One in the name that nobody cuts: the rules of the end do not apply,
    // but that is said.
    assert!(!complete(&run("a.zip", &zip(&[("ab.txt\0.py", PYTHON)]))));
}

// --------------------------------------------------------------- hard links

/// V3-3: a store that keeps files under their hash and links them into place.
#[test]
fn a_hard_link_is_read_by_the_rules_of_its_own_name() {
    for (name, content) in NAMED {
        let link = format!("app/{name}");
        let plain = run("a.tar", &tar(&[file(&link, content.as_bytes())]));
        let bytes = tar(&[file("store/3f/9a01", content.as_bytes()), hard(&link, "store/3f/9a01")]);
        for r in [run("a.tar", &bytes), run("a.tar.gz", &gz(&bytes)), run("a.jar", &zip(&[("x.tar", &bytes)])), image(&[&bytes])] {
            assert_eq!(weight(&r), weight(&plain), "{name}: {:?}", r.warnings);
            assert_eq!(places(&r), places(&plain), "{name}");
        }
        let r = run("a.tar", &bytes);
        assert!(r.findings.iter().all(|f| f.notes.iter().any(|n| n.contains("a hard link to store/3f/9a01"))), "{:?}", r.findings);
    }
}

#[test]
fn links_are_followed_as_extracting_would() {
    let of = |members: &[Vec<u8>]| {
        let bytes = tar(members);
        let (a, b) = (run("a.tar", &bytes), image(&[&bytes]));
        assert_eq!((places(&a), complete(&a)), (places(&b), complete(&b)), "{:?} {:?}", a.warnings, b.warnings);
        a
    };
    // A link to a link, and a link that comes before its file.
    assert_eq!(places(&of(&[file("s.dat", PYTHON), hard("t.dat", "s.dat"), hard("ab.py", "t.dat")])), ["ab.py"]);
    assert_eq!(places(&of(&[hard("ab.py", "s.dat"), file("s.dat", PYTHON)])), ["ab.py"]);
    assert_eq!(places(&of(&[hard("ab.py", "./s.dat"), file("/s.dat", PYTHON)])), ["ab.py"]);
    // A file that is replaced after it was linked to, and before.
    let py = |of: &[Vec<u8>]| tar(of);
    let r = run("a.tar", &py(&[file("s.dat", PYTHON), hard("ab.py", "s.dat"), file("s.dat", b"nothing")]));
    assert_eq!(places(&r), ["ab.py"]);
    let r = run("a.tar", &py(&[file("s.dat", b"nothing"), file("s.dat", PYTHON), hard("ab.py", "s.dat")]));
    assert_eq!(places(&r), ["ab.py"]);
    // Rules that both names lead to read the file once, and so do two links.
    assert_eq!(places(&of(&[file("ab.py", PYTHON), hard("cd.py", "ab.py")])), ["ab.py"]);
    assert_eq!(places(&of(&[file("s.dat", PYTHON), hard("ab.py", "s.dat"), hard("cd.py", "s.dat")])), ["ab.py"]);
    // A key is one, under a name of a key file and under any other.
    let pem = b"-----BEGIN EC PRIVATE KEY-----\nTm90IGEga2V5\n-----END EC PRIVATE KEY-----\n";
    assert_eq!(places(&of(&[file("k.pem", pem), hard("x", "k.pem")])), ["k.pem"]);
    // What says itself what it is.
    let jar = zip(&[("ab.py", PYTHON)]);
    assert_eq!(places(&of(&[file("s.dat", &jar), hard("lib.json", "s.dat")])), ["ab.py"]);
    // The PAX record that gives the target, with a NUL byte.
    let r = of(&[file("s.dat", PYTHON), pax("linkpath", "s.dat\0x"), hard("ab.py", "cut")]);
    assert_eq!(places(&r), ["ab.py", "ab.py"][..1].to_vec());
    assert!(!complete(&r));
}

#[test]
fn a_hard_link_to_nothing_is_counted() {
    for members in [vec![hard("ab.py", "s.dat")], vec![hard("ab.py", "")], vec![hard("ab.py", "ab.py")]] {
        let bytes = tar(&members);
        for r in [run("a.tar", &bytes), image(&[&bytes])] {
            assert!(!complete(&r), "{:?}", r.warnings);
            assert!(r.warnings.iter().any(|w| w.contains("1 hard links to files that are not in the archive")), "{:?}", r.warnings);
        }
    }
    // There is nothing to read in a directory or behind a symbolic link.
    let r = run("a.tar", &tar(&[member("d", b'2', "x", b""), hard("e", "d")]));
    assert!(complete(&r), "{:?}", r.warnings);
}

#[test]
fn a_hard_link_to_a_file_of_another_layer_is_read() {
    let (store, link) = (tar(&[file("s.dat", PYTHON)]), tar(&[hard("src/ab.py", "s.dat")]));
    let r = image(&[&store, &link]);
    assert_eq!(places(&r), ["src/ab.py"], "{:?}", r.warnings);
    assert!(complete(&r), "{:?}", r.warnings);
    assert!(r.findings[0].notes.iter().any(|n| n.contains("a hard link to s.dat")));
    assert_eq!(places(&image(&[&gz(&store), &gz(&link)])), ["src/ab.py"]);
    // The note on what the final file system has.
    let hidden = |r: &ScanResult| r.findings[0].notes.iter().any(|n| n.contains("final file system"));
    assert!(!hidden(&r));
    let gone = tar(&[file("src/.wh.ab.py", b"")]);
    let r = image(&[&store, &link, &gone]);
    assert_eq!(places(&r), ["src/ab.py"]);
    assert!(hidden(&r), "{:?}", r.findings);
}

/// The files of an image's tarball itself.
#[test]
fn hard_links_beside_the_layers_are_read() {
    let layer = tar(&[file("a.txt", b"x")]);
    let members = [oci(&[&layer]), vec![file("s.dat", PYTHON), hard("ab.py", "s.dat")]].concat();
    let r = image_of(&tar(&members));
    assert_eq!(places(&r), ["ab.py"], "{:?}", r.warnings);
    let members = [oci(&[&layer]), vec![hard("ab.py", "s.dat")]].concat();
    assert!(!complete(&image_of(&tar(&members))));
    // A layer under a second name.
    let layer = tar(&[file("ab.py", PYTHON)]);
    let mut members = oci(&[&layer]);
    let blob = members.pop().unwrap();
    let name = String::from_utf8(blob[..100].iter().copied().take_while(|&b| b != 0).collect()).unwrap();
    members.extend([file("store", &blob[512..512 + layer.len()]), hard(&name, "store")]);
    let r = image_of(&tar(&members));
    assert_eq!(places(&r), ["ab.py"], "{:?}", r.warnings);
}

#[test]
fn many_hard_links_are_quick() {
    // Links to one file, which lead to as many rules as there are, and links
    // to files that are nowhere.
    let store: Vec<Vec<u8>> = (0..1000).map(|i| file(&format!("s{i}"), &PYTHON.repeat(40))).collect();
    let links: Vec<Vec<u8>> = (0..30_000).map(|i| hard(&format!("d{i}/ab.py"), &format!("s{}", i % 2000))).collect();
    let bytes = tar(&[store.clone(), links.clone()].concat());
    let start = Instant::now();
    let r = run("a.tar", &bytes);
    assert_eq!(r.findings.len(), 40_000, "{:?}", r.warnings);
    assert!(!complete(&r));
    let r = image(&[&tar(&store), &tar(&links)]);
    assert_eq!(r.findings.len(), 40_000, "{:?}", r.warnings);
    assert!(start.elapsed() < Duration::from_secs(60), "{:?}", start.elapsed());
}

// ------------------------------------------------------------ what is a lot

/// V3-6: a little that compresses well is no bomb.
#[test]
fn a_few_kilobytes_of_zeros_or_blank_lines_are_read() {
    for data in [vec![0u8; 2048], vec![0u8; 8192], b"\n".repeat(16 * 1024), vec![0u8; 64 * 1024]] {
        let r = run("a.jar", &zip(&[("a.bin", &data), ("ab.py", PYTHON)]));
        assert_eq!((places(&r), complete(&r)), (vec!["ab.py"], true), "{} {:?}", data.len(), r.warnings);
    }
    let r = run("a.jar", &zip(&[("a.bin", &vec![0u8; 1024 * 1024]), ("ab.py", PYTHON)]));
    assert_eq!((places(&r), complete(&r)), (vec!["ab.py"], false), "{:?}", r.warnings);
}

/// Text of `len` bytes that compresses to a little more than a hundredth.
fn dense(line: &str, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 200);
    let mut x = 1u32;
    while out.len() < len {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        out.extend_from_slice(format!("{line}{:x}\n", x >> 12).as_bytes());
        out.extend_from_slice(line.repeat(1 + 400 / line.len()).as_bytes());
        out.push(b'\n');
    }
    out
}

/// V3-4: at its cap on findings an archive is not read further.
#[test]
fn an_archive_is_left_at_its_cap_on_findings() {
    let text: String = (0..20_000).map(|i| format!("h{i} = hashlib.md5(b)\n")).collect();
    let text = text.into_bytes();
    let names: Vec<String> = (0..100).map(|i| format!("m{i:03}.py")).collect();
    let zipped = zip(&names.iter().map(|n| (n.as_str(), text.as_slice())).collect::<Vec<_>>());
    let tarred = gz(&tar(&names.iter().map(|n| file(n, &text)).collect::<Vec<_>>()));
    for (name, bytes) in [("a.zip", zipped), ("a.tar.gz", tarred)] {
        let r = run(name, &bytes);
        assert!(!r.findings.is_empty() && r.findings.len() <= 50_000);
        assert!(!complete(&r));
        // Most members were never read.
        let left = r.warnings.iter().find(|w| w.contains("the artefact is at its cap on findings")).expect("a warning");
        let left: usize = left.split_once(": ").unwrap().1.split(' ').next().unwrap().parse().unwrap();
        assert!(left > 80, "{left}");
        // The next archive starts again.
    }
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.zip"), zip(&names.iter().map(|n| (n.as_str(), text.as_slice())).collect::<Vec<_>>())).unwrap();
    std::fs::write(dir.path().join("b.zip"), zip(&[("ab.py", PYTHON)])).unwrap();
    let r = scan(dir.path(), &ScanOptions::default()).unwrap();
    assert!(r.findings.iter().any(|f| f.location.path == "b.zip!ab.py"));
}

/// V3-4: and one with much text for its size is read in part, whatever comes
/// of it. The part is counted in bytes, so that every machine reads the same.
#[test]
fn the_text_that_is_read_of_an_archive_is_bounded_by_its_size() {
    let text = dense("the quick brown fox jumps over the lazy dog ", 2_000_000);
    let names: Vec<String> = (0..40).map(|i| format!("m{i:03}.txt")).collect();
    let mut members: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), text.as_slice())).collect();
    // A small one behind them all is still read.
    members.push(("z/ab.py", PYTHON));
    let bytes = zip(&members);
    assert!(bytes.len() < 1_200_000 && bytes.len() * 100 > 40 * text.len(), "{}", bytes.len());
    let r = run("a.zip", &bytes);
    assert_eq!(places(&r), ["z/ab.py"]);
    let left = r.warnings.iter().filter(|w| w.contains("bytes of text, over all levels")).count();
    assert!(left > 10 && !complete(&r), "{:?}", r.warnings);
    assert_eq!(run("a.zip", &bytes).warnings, r.warnings);
}

// ------------------------------------------------- archives behind something

/// V3-7: the four bytes that a JMOD file has before its zip.
#[test]
fn a_jmod_file_is_read_whole() {
    let mut bytes = b"JM\x01\0".to_vec();
    bytes.extend(zip(&[("classes/ab.py", PYTHON)]));
    let r = run("a.jmod", &bytes);
    assert_eq!((places(&r), complete(&r)), (vec!["classes/ab.py"], true), "{:?}", r.warnings);
    bytes[2] = 9;
    assert!(!complete(&run("a.jmod", &bytes)), "another version is not known");
}

/// V3-7: what a script unpacks is counted, as behind an ELF file.
#[test]
fn an_archive_behind_a_script_is_counted() {
    let inner = gz(&tar(&[file("ab.py", PYTHON)]));
    let short = b"#!/bin/sh\ntail -n +4 \"$0\" | tar xz\nexit 0\n".to_vec();
    let long = [b"#!/bin/sh\n".to_vec(), b"# a line of the script\n".repeat(1000), b"exit 0\n".to_vec()].concat();
    let php = [b"<?php\n".to_vec(), b"// a line of the script\n".repeat(1000), b"__HALT_COMPILER(); ?>\n".to_vec()].concat();
    let bzip2 = b"BZh91AY&SY\x01\x02\x03".to_vec();
    for (name, script) in [("self.run", &short), ("self.run", &long), ("tool", &long), ("tool.php", &php), ("tool.sh", &short)] {
        assert!(run(name, script).warnings.is_empty(), "{name}: the control");
        for data in [&inner, &tar(&[file("ab.py", PYTHON)]), &bzip2] {
            let r = run(name, &[script.as_slice(), data].concat());
            assert!(r.warnings.iter().any(|w| w.contains("bytes of data behind the script")), "{name} {:?}", r.warnings);
            assert!(!complete(&r));
        }
    }
    // A script that only names the formats, and one with text of its own.
    let r = run("a.py", b"#!/usr/bin/env python3\nMAGIC = b'BZh9'\nx = '''\nBZh9 is bzip2\n070707\nhsqs\n'''\n");
    assert!(complete(&r), "{:?}", r.warnings);
}

/// V3-7: the checksums of headers that GNU tar and Python read.
#[test]
fn old_and_unusual_checksums_of_a_tar_are_known() {
    let mut old = file("ab.py", PYTHON);
    old[257..265].fill(0);
    old[148..156].fill(b' ');
    let sum: u32 = old[..512].iter().map(|&b| u32::from(b)).sum();
    let nul = format!("\0{sum:06o}\0");
    let wide = [&[0x80, 0, 0, 0][..], &sum.to_be_bytes()].concat();
    for field in [nul.as_bytes(), &wide] {
        old[148..156].copy_from_slice(field);
        let bytes = tar(&[old.clone()]);
        for (name, bytes) in [("old.tar", bytes.clone()), ("old.tar.gz", gz(&bytes))] {
            let r = run(name, &bytes);
            assert_eq!((places(&r), complete(&r)), (vec!["ab.py"], true), "{name} {:?}", r.warnings);
        }
    }
    old[155] ^= 1;
    let r = run("old.tar", &tar(&[old]));
    assert!(r.findings.is_empty());
}

/// V3-8: an executable JAR of Spring Boot has a start script and is large.
#[test]
fn a_large_jar_behind_a_start_script_is_read() {
    let mut noise = Vec::new();
    let mut x = 7u64;
    while noise.len() < 3_000_000 {
        x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        noise.extend_from_slice(&x.to_le_bytes());
    }
    let jar = zip(&[
        ("ab.py", PYTHON),
        ("noise.bin", &[b"\0", &noise[..1_500_000]].concat()),
        ("more.bin", &[b"\0", &noise[1_500_000..]].concat()),
    ]);
    assert!(jar.len() > 2 * 1024 * 1024);
    let script = b"#!/bin/bash\nexec java -jar \"$0\" \"$@\"\n".to_vec();
    let boot = [script.as_slice(), &jar].concat();
    let r = run("app.jar", &boot);
    assert_eq!((places(&r), r.warnings.len()), (vec!["ab.py"], 0), "{:?}", r.warnings);
    assert_eq!((r.stats.skipped_too_large, r.stats.artefact_parts_not_analysed), (0, 0));
    // With bytes behind it, as far as the readers look.
    let r = run("app.jar", &[boot.as_slice(), &vec![b' '; 60_000]].concat());
    assert_eq!((places(&r), complete(&r)), (vec!["ab.py"], false), "{:?}", r.warnings);
    // A large text is still too large, whatever its end looks like.
    let text = [b"h = hashlib.md5(b)\n".repeat(200_000), b"PK\x05\x06".to_vec(), vec![0; 18]].concat();
    let r = run("a.py", &text);
    assert!(r.findings.is_empty() && !complete(&r));
    // And so is one in front of a JAR.
    let r = run("a.jar", &[b"#!/bin/sh\n".to_vec(), b"h = hashlib.md5(b)\n".repeat(200_000), jar].concat());
    assert_eq!((places(&r), complete(&r)), (vec!["ab.py"], false), "{:?}", r.warnings);
}

// ------------------------------------------- links that say less than it seems

/// `member` with a name and a target that are not UTF-8.
fn latin1(name: &[u8], kind: u8, link: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = member("", kind, "", data);
    m[..name.len()].copy_from_slice(name);
    m[157..157 + link.len()].copy_from_slice(link);
    m[148..156].fill(b' ');
    let sum: u32 = m[..512].iter().map(|&b| u32::from(b)).sum();
    m[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    m
}

fn symlink(name: &str, target: &str) -> Vec<u8> {
    member(name, b'2', target, b"")
}

/// The members as a tar, compressed, and as the only layer of an image.
fn everywhere(members: &[Vec<u8>]) -> [ScanResult; 3] {
    let bytes = tar(members);
    [run("a.tar", &bytes), run("a.tar.gz", &gz(&bytes)), image(&[&bytes])]
}

/// U3A-2: an extractor makes a link when it meets it, to the file that is
/// there: that of the layer below, although the link's own layer has one of the
/// same name behind it.
#[test]
fn a_link_before_a_file_of_its_targets_name_is_to_the_file_below() {
    let below = tar(&[file("s.dat", PYTHON)]);
    let later = tar(&[hard("ab.py", "s.dat"), file("s.dat", b"nothing")]);
    let r = image(&[&below, &later]);
    assert_eq!((places(&r), complete(&r)), (vec!["ab.py"], true), "{:?}", r.warnings);
    // The one behind it is read under the name as well.
    let r = image(&[&tar(&[file("s.dat", b"nothing")]), &tar(&[hard("ab.py", "s.dat"), file("s.dat", PYTHON)])]);
    assert_eq!((places(&r), complete(&r)), (vec!["ab.py"], true), "{:?}", r.warnings);
    // A link to such a link, in its own layer and in one above.
    let chain = tar(&[hard("t.dat", "s.dat"), hard("ab.py", "t.dat"), file("s.dat", b"nothing")]);
    let r = image(&[&below, &chain]);
    assert_eq!((places(&r), complete(&r)), (vec!["ab.py"], true), "{:?}", r.warnings);
    let r = image(&[&below, &tar(&[hard("t.dat", "s.dat")]), &tar(&[hard("ab.py", "t.dat")])]);
    assert_eq!((places(&r), complete(&r)), (vec!["ab.py"], true), "{:?}", r.warnings);
}

/// U3B-3 a: two names that are not UTF-8 are two names, and that of a
/// character which stands for such a byte here is another one.
#[test]
fn names_that_are_not_utf_8_are_told_apart() {
    let code = |md5: bool| if md5 { PYTHON } else { b"nothing" };
    for (one, other) in [(&b"k\xe9"[..], &b"k\xe8"[..]), (b"k\xe9", "k\u{fffd}".as_bytes()), (b"k\xe9", "k\u{10ffe9}".as_bytes())] {
        for (first, target) in [(true, one), (false, other)] {
            let members =
                [latin1(one, b'0', b"", code(first)), latin1(other, b'0', b"", code(!first)), latin1(b"ab.py", b'1', target, b"")];
            for r in everywhere(&members) {
                assert_eq!((places(&r), complete(&r)), (vec!["ab.py"], true), "{one:?} {other:?} {:?}", r.warnings);
                let notes = &r.findings[0].notes;
                assert!(notes.iter().all(|n| !n.contains(|c: char| u32::from(c) >= 0x10_0000)), "{notes:?}");
            }
        }
    }
    // The label has one mark for each such byte.
    let r = run("a.tar", &tar(&[latin1(b"\xe9.py", b'0', b"", PYTHON)]));
    assert_eq!(places(&r), ["\u{fffd}.py"]);
}

/// U3B-3 b: a file or a link in the place of a directory takes away what was
/// below it.
#[test]
fn what_was_below_a_replaced_directory_is_gone() {
    for replaced in [file("d", b"x"), symlink("d", "e"), hard("d", "f")] {
        let members = [file("f", b"x"), file("d/s.dat", PYTHON), replaced, hard("ab.py", "d/s.dat")];
        for r in everywhere(&members) {
            assert!(!complete(&r), "{:?}", r.warnings);
        }
    }
    // A directory once more changes nothing.
    let members = [file("d/s.dat", PYTHON), member("d/", b'5', "", b""), hard("ab.py", "d/s.dat")];
    for r in everywhere(&members) {
        assert_eq!((places(&r), complete(&r)), (vec!["ab.py"], true), "{:?}", r.warnings);
    }
}

/// U3B-3 c: which file it is depends on a symbolic link on the way.
#[test]
fn a_link_through_a_symbolic_link_is_counted() {
    let real = file("real/s.dat", PYTHON);
    let through = [symlink("link", "real"), real.clone(), hard("ab.py", "link/s.dat")];
    // `link/s.dat` is stored as `real/s.dat`, in the place of the first one.
    let moved = [symlink("link", "real"), file("real/s.dat", b"nothing"), file("link/s.dat", PYTHON), hard("ab.py", "real/s.dat")];
    let dots = [real, file("x/s.dat", b"nothing"), hard("ab.py", "x/../real/s.dat")];
    for members in [&through[..], &moved, &dots] {
        for r in everywhere(members) {
            assert!(!complete(&r), "{:?}", r.warnings);
        }
    }
    // With the symbolic link in the layer below.
    let r = image(&[&tar(&through[..2]), &tar(&through[2..])]);
    assert!(!complete(&r), "{:?}", r.warnings);
    // A name with the same rules has them applied already.
    for r in everywhere(&[symlink("link", "real"), file("real/ab.py", PYTHON), file("link/ab.py", PYTHON), hard("cd.py", "real/ab.py")]) {
        assert!(complete(&r), "{:?}", r.warnings);
    }
}

/// The header has only the first 100 bytes of a longer target: that is no
/// second target, and none that is missing. GNU tar, Python and Go write it.
#[test]
fn a_hard_link_to_a_long_name_is_complete() {
    let name = format!("{}/{}/s.dat", "d".repeat(60), "e".repeat(60));
    let gnu = |kind: u8, name: &str| member("././@LongLink", kind, "", format!("{name}\0").as_bytes());
    let cut = |kind: u8, data: &[u8]| member(&name[..100], kind, "", data);
    let link = || hard("ab.py", &name[..100]);
    for members in [
        [gnu(b'L', &name), cut(b'0', PYTHON), gnu(b'K', &name), link()],
        [pax("path", &name), cut(b'0', PYTHON), pax("linkpath", &name), link()],
    ] {
        for r in everywhere(&members) {
            assert_eq!((places(&r), complete(&r)), (vec!["ab.py"], true), "{:?}", r.warnings);
        }
    }
}

/// U3A-3: links and special files are out of scope in an archive as on disk,
/// and said to be so.
#[test]
fn links_and_special_files_in_archives_are_in_the_coverage() {
    let members = [file("s.dat", b"x"), symlink("ab.py", "s.dat"), hard("b", "ab.py"), member("fifo", b'6', "", b"")];
    let bytes = tar(&members);
    let mut jar = zip(&[("ab.py", b"s.dat")]);
    let at = jar.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    (jar[at + 5], jar[at + 41]) = (3, 0xa1);
    let cases = [
        (run("a.tar", &bytes), 3),
        (run("a.tar.gz", &gz(&bytes)), 3),
        (run("a.jar", &zip(&[("x.tar", &bytes)])), 3),
        (image(&[&bytes]), 3),
        (image(&[&tar(&[file("x.tar", &bytes)])]), 3),
        (image_of(&tar(&[oci(&[&tar(&[file("a", b"x")])]), members.to_vec()].concat())), 3 - 1),
        (run("a.zip", &jar), 1),
        (run("a.tar", &tar(&[file("a.zip", &jar)])), 1),
    ];
    for (i, (r, n)) in cases.iter().enumerate() {
        assert_eq!((r.stats.skipped_links_and_special, complete(r)), (*n, true), "{i} {:?}", r.warnings);
        assert!(r.stats.coverage_gaps().iter().any(|g| g.kind == "link-or-special"), "{i}");
    }
}

/// U3A-4: the JAR behind a start script of the test above, as a member.
#[test]
fn a_large_jar_behind_a_start_script_is_read_as_a_member() {
    let mut noise = vec![0u8];
    let mut x = 7u64;
    while noise.len() < 2_500_000 {
        x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        noise.extend_from_slice(&x.to_le_bytes());
    }
    let script = b"#!/bin/bash\nexec java -jar \"$0\" \"$@\"\n";
    let boot = [&script[..], &zip(&[("ab.py", PYTHON), ("noise.bin", &noise[..1_400_000]), ("more.bin", &noise[..1_300_000])])].concat();
    let layer = tar(&[file("app.jar", &boot)]);
    // In a layer under two names, and beside the layers.
    let linked = tar(&[file("app", &boot), hard("app.jar", "app")]);
    let beside = image_of(&tar(&[oci(&[&tar(&[file("a", b"x")])]), vec![file("app.jar", &boot)]].concat()));
    let packed = |method: zip::CompressionMethod| {
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        z.start_file("app.jar", zip::write::SimpleFileOptions::default().compression_method(method)).unwrap();
        z.write_all(&boot).unwrap();
        z.finish().unwrap().into_inner()
    };
    for (i, r) in [
        run("a.tar", &layer),
        run("a.tar.gz", &gz(&layer)),
        image(&[&layer]),
        image(&[&linked]),
        beside,
        run("a.zip", &packed(zip::CompressionMethod::Deflated)),
        run("a.zip", &packed(zip::CompressionMethod::Stored)),
    ]
    .iter()
    .enumerate()
    {
        // The script itself is in a language without rules, and nothing else is
        // left out.
        let gaps: Vec<&str> = r.stats.coverage_gaps().iter().filter(|g| g.kind != "binary").map(|g| g.kind).collect();
        assert_eq!((places(r), gaps), (vec!["ab.py"], vec!["unsupported-language"]), "{i} {:?} {:?}", r.warnings, r.stats);
    }
    // A text is as large as before, whatever its end or its start.
    let text = b"h = hashlib.md5(b)\n".repeat(200_000);
    for text in [[&text[..], b"PK\x05\x06", &[0; 18]].concat(), [b"#!/usr/bin/python\n", &text[..]].concat(), text] {
        for r in [run("a.tar", &tar(&[file("a.py", &text)])), run("a.zip", &zip(&[("a.py", &text)]))] {
            assert!(r.findings.is_empty() && !complete(&r), "{:?}", r.warnings);
        }
    }
}

/// U3B-7: a layer that two images share is in an old `docker save` once.
#[test]
fn a_layer_behind_a_symbolic_link_is_read_once() {
    let layer = tar(&[file("ab.py", PYTHON)]);
    let manifest = |paths: &[&str]| {
        let list: Vec<String> = paths.iter().map(|p| format!(r#"{{"Config":"c.json","Layers":["{p}"]}}"#)).collect();
        file("manifest.json", format!("[{}]", list.join(",")).as_bytes())
    };
    let of = |target: &str| {
        image_of(&tar(&[manifest(&["a/layer.tar", "b/layer.tar"]), file("a/layer.tar", &layer), symlink("b/layer.tar", target)]))
    };
    let r = of("../a/layer.tar");
    assert_eq!((places(&r), complete(&r)), (vec!["ab.py"], true), "{:?}", r.warnings);
    assert_eq!(r.stats.skipped_links_and_special, 0);
    for target in ["../../a/layer.tar", "/a/layer.tar", "../b/layer.tar", "../c/layer.tar"] {
        let r = of(target);
        assert_eq!((places(&r), complete(&r)), (vec!["ab.py"], false), "{target} {:?}", r.warnings);
    }
}
