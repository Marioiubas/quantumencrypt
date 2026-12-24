//! Content that an archive, an image, an executable or a cloud configuration
//! holds and that its own readers find must be found or counted: nothing here
//! may leave a scan complete and silent (SECURITY_INVARIANTS D-2, D-5).
//!
//! Every fixture is what a crafted or merely unusual file looks like: the
//! programs that read these formats (`tar`, Go, Python, Java, `gzip`,
//! Terraform) give the hidden part to their user.

use aegisq_core::Finding;
use aegisq_discovery::binary::oci::scan_image;
use aegisq_discovery::{scan, ScanOptions, ScanResult};
use std::io::Write;
use std::time::{Duration, Instant};

/// The crate's own hashing of blobs, which it does not export.
#[path = "../src/binary/digest.rs"]
mod digest;

const KEY: &[u8] = b"-----BEGIN EC PRIVATE KEY-----\nQUVHSVNRLUZBS0UtSU4tTEFZRVI=\n-----END EC PRIVATE KEY-----\n";
/// The base64 of `KEY`'s body: must be in no output.
const BODY: &str = "QUVHSVNR";

// ----------------------------------------------------------------- fixtures

/// A tar member with `kind`, a header size of `claimed` and `data` after it,
/// padded to a block.
fn member(name: &str, kind: u8, claimed: usize, data: &[u8]) -> Vec<u8> {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..107].copy_from_slice(b"0000644");
    h[124..135].copy_from_slice(format!("{claimed:011o}").as_bytes());
    h[136..147].copy_from_slice(b"00000000000");
    h[156] = kind;
    h[257..265].copy_from_slice(b"ustar\x0000");
    sum(&mut h);
    let mut out = h.to_vec();
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(512), 0);
    out
}

fn sum(h: &mut [u8]) {
    h[148..156].fill(b' ');
    let sum: u32 = h[..512].iter().map(|&b| u32::from(b)).sum();
    h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
}

fn file(name: &str, data: &[u8]) -> Vec<u8> {
    member(name, b'0', data.len(), data)
}

const END: [u8; 1024] = [0; 1024];

fn tar(members: &[Vec<u8>]) -> Vec<u8> {
    let mut out = members.concat();
    out.extend_from_slice(&END);
    out
}

fn gz(bytes: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(bytes).unwrap();
    e.finish().unwrap()
}

fn zip(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, content) in members {
        z.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
        z.write_all(content).unwrap();
    }
    z.finish().unwrap().into_inner()
}

fn sha256(bytes: &[u8]) -> String {
    digest::hex("sha256", bytes).unwrap()
}

fn blob(bytes: &[u8]) -> Vec<u8> {
    file(&format!("blobs/sha256/{}", sha256(bytes)), bytes)
}

fn oci_manifest(layers: &[&[u8]]) -> Vec<u8> {
    let layers: Vec<String> = layers.iter().map(|l| format!(r#"{{"digest":"sha256:{}"}}"#, sha256(l))).collect();
    format!(r#"{{"schemaVersion":2,"layers":[{}]}}"#, layers.join(",")).into_bytes()
}

fn index(manifests: &[&[u8]]) -> Vec<u8> {
    let list: Vec<String> = manifests.iter().map(|m| format!(r#"{{"digest":"sha256:{}"}}"#, sha256(m))).collect();
    format!(r#"{{"schemaVersion":2,"manifests":[{}]}}"#, list.join(",")).into_bytes()
}

/// The members of an OCI layout with one image of `layers`.
fn oci(layers: &[&[u8]]) -> Vec<Vec<u8>> {
    let manifest = oci_manifest(layers);
    let mut out =
        vec![file("oci-layout", b"{\"imageLayoutVersion\":\"1.0.0\"}"), file("index.json", &index(&[&manifest])), blob(&manifest)];
    out.extend(layers.iter().map(|l| blob(l)));
    out
}

// ------------------------------------------------------------------- checks

/// Scan `bytes` as the file `name` beside a source file that is read, so that
/// the scan would be complete without it.
fn run(name: &str, bytes: &[u8]) -> ScanResult {
    run_with(name, bytes, &ScanOptions::default())
}

fn run_with(name: &str, bytes: &[u8], opts: &ScanOptions) -> ScanResult {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(name), bytes).unwrap();
    std::fs::write(dir.path().join("other.py"), "x = 1\n").unwrap();
    let r = scan(dir.path(), opts).unwrap();
    let all = format!("{:?} {:?}", r.findings, r.warnings);
    assert!(!all.contains(BODY), "key material in the output: {all}");
    assert!(r.warnings.iter().all(|w| !w.contains(char::is_control)), "{:?}", r.warnings);
    r
}

fn image(bytes: &[u8]) -> ScanResult {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image.tar");
    std::fs::write(&path, bytes).unwrap();
    scan_image(&path, &ScanOptions::default()).unwrap()
}

fn keys(r: &ScanResult) -> Vec<&Finding> {
    r.findings.iter().filter(|f| f.detector == "pem.private-key").collect()
}

fn complete(r: &ScanResult) -> bool {
    r.stats.incomplete_because().is_empty()
}

#[track_caller]
fn found(name: &str, bytes: &[u8]) -> ScanResult {
    let r = run(name, bytes);
    assert_eq!(keys(&r).len(), 1, "{:?} {:?}", r.findings, r.warnings);
    r
}

#[track_caller]
fn found_and_complete(name: &str, bytes: &[u8]) {
    let r = found(name, bytes);
    assert!(complete(&r), "{:?}", r.warnings);
}

#[track_caller]
fn found_or_counted(name: &str, bytes: &[u8]) {
    let r = run(name, bytes);
    assert!(!keys(&r).is_empty() || !complete(&r), "silent: {:?}", r.warnings);
}

// ---------------------------------------------------------------------- tar

/// The bytes after a member whose size is understated are read as a header:
/// the reader's own message quoted them.
#[test]
fn a_size_that_is_too_small_puts_no_key_material_in_a_warning() {
    let mut pem = b"-----BEGIN EC PRIVATE KEY-----\n".to_vec();
    while pem.len() < 3000 {
        pem.extend_from_slice(BODY.repeat(8).as_bytes());
        pem.push(b'\n');
    }
    for claimed in [0, 31, 512, 1024] {
        let bytes = tar(&[member("k.pem", b'0', claimed, &pem)]);
        for (name, bytes) in [("a.tar", bytes.clone()), ("a.tar.gz", gz(&bytes)), ("a.jar", zip(&[("a.tar", &bytes)]))] {
            let r = run(name, &bytes);
            assert!(!complete(&r), "{name} {claimed}: {:?}", r.warnings);
        }
        let layer = image(&tar(&oci(&[&bytes])));
        assert!(!format!("{:?}", layer.warnings).contains(BODY), "{:?}", layer.warnings);
        assert!(!complete(&layer));
    }
}

#[test]
fn a_header_with_a_size_that_the_type_does_not_have_hides_nothing_behind_it() {
    for kind in b'1'..=b'6' {
        let bytes = tar(&[member("d/", kind, 1024, b""), file("k.pem", KEY)]);
        let r = found("a.tar", &bytes);
        assert!(!complete(&r), "GNU tar reads this one otherwise: counted");
        assert_eq!(keys(&image(&tar(&oci(&[&bytes])))).len(), 1, "type {}", kind as char);
    }
}

#[test]
fn members_of_unknown_types_and_directories_with_content_are_read() {
    for kind in [b'Z', b'D', b'M', b'7', 0] {
        found("a.tar", &tar(&[member("k.pem", kind, KEY.len(), KEY)]));
    }
    found("a.tar", &tar(&[member("k.pem/", 0, KEY.len(), KEY)]));
}

#[test]
fn pax_records_that_change_what_a_member_is_are_counted() {
    let record = |r: &str| format!("{} {r}\n", r.len() + 4).into_bytes();
    let sparse = record("GNU.sparse.major=1");
    let size = record("size=99");
    for (kind, data) in [(b'x', &sparse), (b'g', &sparse), (b'x', &size), (b'g', &size)] {
        let mut content = b"1\n0\n81\n".to_vec();
        content.resize(512, 0);
        content.extend_from_slice(KEY);
        found_or_counted("a.tar", &tar(&[member("p", kind, data.len(), data), file("k.bin", &content)]));
        assert!(!complete(&run("a.tar", &tar(&[member("p", kind, data.len(), data), file("k.bin", &content)]))));
    }
    // A git archive's global comment changes nothing.
    found_and_complete("a.tar", &tar(&[member("p", b'g', 13, b"13 comment=a\n"), file("k.pem", KEY)]));
}

#[test]
fn data_after_the_end_marker_is_read_or_counted() {
    let one = tar(&[file("a.txt", b"x")]);
    // A second archive, which `tar -i` reads, after one block and after two.
    found("a.tar", &[one.clone(), tar(&[file("k.pem", KEY)])].concat());
    found("a.tar", &[file("a.txt", b"x"), vec![0; 512], file("k.pem", KEY)].concat());
    found("a.tar.gz", &gz(&[END.to_vec(), tar(&[file("k.pem", KEY)])].concat()));
    // Data that is not a tar.
    assert!(!complete(&run("a.tar", &[one.clone(), KEY.to_vec()].concat())));
    assert!(complete(&run("a.tar", &[one, vec![0; 9000]].concat())), "padding");
}

#[test]
fn a_tar_of_before_posix_is_read() {
    let mut v7 = file("k.pem", KEY);
    v7[257..265].fill(0);
    sum(&mut v7);
    let v7 = tar(&[v7]);
    found_and_complete("old.tar", &v7);
    found_and_complete("old.tar.gz", &gz(&v7));
    found_and_complete("a.jar", &zip(&[("old.tar", &v7)]));
}

// --------------------------------------------------------------------- gzip

#[test]
fn every_member_of_a_gzip_stream_is_read() {
    let bytes = tar(&[file("a.txt", b"x"), file("k.pem", KEY)]);
    for cut in [100, 512, 1024, 1500] {
        let two = [gz(&bytes[..cut]), gz(&bytes[cut..])].concat();
        found_and_complete("a.tar.gz", &two);
        let r = image(&tar(&oci(&[&two])));
        assert_eq!(keys(&r).len(), 1, "layer {cut}: {:?}", r.warnings);
        let whole = tar(&oci(&[&bytes]));
        let r = image(&[gz(&whole[..cut]), gz(&whole[cut..])].concat());
        assert_eq!(keys(&r).len(), 1, "image {cut}: {:?}", r.warnings);
    }
    let r = found("a.tar.gz", &[gz(&bytes), KEY.to_vec()].concat());
    assert!(!complete(&r), "data after the stream");
    found_and_complete("a.tar.gz", &[gz(&bytes), vec![0; 700]].concat());
}

// ------------------------------------------------------------------- images

#[test]
fn what_an_image_holds_outside_its_manifest_is_read() {
    let clean = tar(&[file("etc/x", b"x")]);
    let secret = tar(&[file("etc/k.pem", KEY)]);
    let with = |more: Vec<Vec<u8>>| tar(&[oci(&[&clean]), more].concat());
    let docker = |layers: &str| file("manifest.json", format!(r#"[{{"Layers":[{layers}]}}]"#).as_bytes());
    let cases = [
        ("a file beside the image", with(vec![file("k.pem", KEY)])),
        ("a blob that no manifest names", with(vec![blob(&secret)])),
        ("manifest.json names a layer that index.json does not", with(vec![file("l.tar", &secret), docker("\"l.tar\"")])),
        ("an index without layers", tar(&[file("oci-layout", b"{}"), file("index.json", b"{\"manifests\":[]}"), file("k.pem", KEY)])),
        ("a member that a later one of its name replaces", tar(&[vec![file("index.json", KEY)], oci(&[&clean])].concat())),
        (
            "a name that is too long for a blob",
            with(vec![member("p", b'x', 312, format!("312 path={}\n", "n".repeat(302)).as_bytes()), file("x", KEY)]),
        ),
        ("an index that also lists layers", {
            let m = oci_manifest(&[&clean]);
            let both =
                format!(r#"{{"manifests":[{{"digest":"sha256:{}"}}],"layers":[{{"digest":"sha256:{}"}}]}}"#, sha256(&m), sha256(&secret));
            tar(&[
                file("oci-layout", b"{}"),
                file("index.json", &index(&[both.as_bytes()])),
                blob(both.as_bytes()),
                blob(&m),
                blob(&clean),
                blob(&secret),
            ])
        }),
    ];
    for (what, bytes) in cases {
        let r = run("image.tar", &bytes);
        assert_eq!(keys(&r).len(), 1, "{what}: {:?} {:?}", r.findings, r.warnings);
    }
}

#[test]
fn a_layout_directory_is_read_whole_and_charged() {
    let layer = tar(&[file("etc/x", b"x")]);
    let manifest = oci_manifest(&[&layer]);
    let dir = tempfile::tempdir().unwrap();
    let blobs = dir.path().join("blobs/sha256");
    std::fs::create_dir_all(&blobs).unwrap();
    std::fs::write(dir.path().join("oci-layout"), "{}").unwrap();
    std::fs::write(dir.path().join("index.json"), index(&[&manifest])).unwrap();
    std::fs::write(blobs.join(sha256(&manifest)), &manifest).unwrap();
    std::fs::write(blobs.join(sha256(&layer)), &layer).unwrap();
    std::fs::write(blobs.join("unlisted"), tar(&[file("k.pem", KEY)])).unwrap();
    let r = scan_image(dir.path(), &ScanOptions::default()).unwrap();
    assert_eq!(keys(&r).len(), 1, "{:?} {:?}", r.findings, r.warnings);
    assert!(complete(&r), "{:?}", r.warnings);
    // Blobs count towards the scan's budget.
    let mut opts = ScanOptions::default();
    opts.limits.max_decompressed_bytes = 1000;
    let r = scan_image(dir.path(), &opts).unwrap();
    assert!(!complete(&r), "{:?}", r.warnings);
}

#[test]
fn a_whiteout_with_content_ships_its_content() {
    let layer = tar(&[file("etc/.wh.k.pem", KEY)]);
    let r = image(&tar(&oci(&[&layer])));
    assert_eq!(keys(&r).len(), 1, "{:?}", r.warnings);
}

/// The note that a file is not in the final file system holds only when no
/// image with the layer shows the file.
#[test]
fn a_file_is_noted_as_deleted_only_when_every_image_deletes_it() {
    let a = tar(&[file("etc/k.pem", KEY)]);
    let w = tar(&[file("etc/.wh.k.pem", b"")]);
    let hidden = |manifests: &[Vec<u8>]| {
        let refs: Vec<&[u8]> = manifests.iter().map(Vec::as_slice).collect();
        let mut members = vec![file("oci-layout", b"{}"), file("index.json", &index(&refs)), blob(&a), blob(&w)];
        members.extend(refs.iter().map(|m| blob(m)));
        let r = image(&tar(&members));
        assert_eq!(keys(&r).len(), 1, "{:?}", r.warnings);
        let notes = &keys(&r)[0].notes;
        notes.iter().filter(|n| n.contains("not in the image's final file system")).count()
    };
    assert_eq!(hidden(&[oci_manifest(&[&a, &w])]), 1);
    assert_eq!(hidden(&[oci_manifest(&[&a, &w]), oci_manifest(&[&a])]), 0, "shown by the second image");
    assert_eq!(hidden(&[oci_manifest(&[&a, &w, &a])]), 0, "brought back by the last layer");
    assert_eq!(hidden(&[oci_manifest(&[&w, &a])]), 0, "deleted before it was there");
}

#[test]
fn manifest_text_is_not_repeated_and_a_layer_path_cannot_imitate_a_digest() {
    let r = run("i.tar", &tar(&[file("oci-layout", b"{}"), file("index.json", format!("{{\"manifests\":\"{BODY}\"}}").as_bytes())]));
    assert!(r.warnings.iter().any(|w| w.contains("index.json is not a readable image manifest (line 1, column ")), "{:?}", r.warnings);
    let layer = tar(&[file("k.pem", KEY)]);
    let path = format!("sha256:{}", "0".repeat(64));
    let r = image(&tar(&[
        file("manifest.json", format!(r#"[{{"Layers":["{path}","ok.tar"]}}]"#).as_bytes()),
        file(&path, &layer),
        file("ok.tar", &tar(&[file("x", b"x")])),
    ]));
    assert!(!complete(&r));
    assert_eq!(keys(&r).len(), 1);
}

#[cfg(unix)]
#[test]
fn an_image_that_is_a_fifo_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image.tar");
    let made = std::process::Command::new("mkfifo").arg(&path).status();
    if !made.is_ok_and(|s| s.success()) {
        return;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(scan_image(&path, &ScanOptions::default()).is_err()));
    assert_eq!(rx.recv_timeout(Duration::from_secs(20)), Ok(true), "blocked on the FIFO");
}

// ---------------------------------------------------------------------- zip

/// Java and Python give the data of all of these.
#[test]
fn zip_entries_that_do_not_look_like_files_are_read() {
    let good = zip(&[("a.txt", b"x"), ("k.pem_", KEY)]);
    // `k.pem/`: a directory by its name.
    let mut dir = good.clone();
    let names: Vec<usize> = dir.windows(6).enumerate().filter(|(_, w)| w == b"k.pem_").map(|(i, _)| i).collect();
    assert_eq!(names.len(), 2);
    names.iter().for_each(|i| dir[i + 5] = b'/');
    found_and_complete("a.jar", &dir);
    // The mode of a symbolic link.
    let mut link = good.clone();
    let central = link.windows(4).rposition(|w| w == b"PK\x01\x02").unwrap();
    link[central + 5] = 3;
    link[central + 38..central + 42].copy_from_slice(&(0o120777u32 << 16).to_le_bytes());
    found_and_complete("a.jar", &link);
    // An end record that counts one entry of two.
    let mut short = good;
    let end = short.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
    short[end + 8] = 1;
    short[end + 10] = 1;
    let r = run("a.jar", &short);
    assert!(!complete(&r), "{:?}", r.warnings);
}

#[test]
fn a_jar_behind_a_start_script_or_an_executable_is_read() {
    let jar = zip(&[("k.pem", KEY)]);
    let r = found("app.jar", &[b"#!/bin/sh\nexec java -jar \"$0\"\n".to_vec(), jar.clone()].concat());
    assert!(!complete(&r), "the script itself is not analysed: counted");
    let elf = include_bytes!("../../../examples/artefacts/bin/plain");
    found("app", &[elf.to_vec(), jar].concat());
}

#[test]
fn data_around_a_zip_is_counted() {
    let jar = zip(&[("a.txt", b"x")]);
    assert!(complete(&run("a.jar", &jar)));
    assert!(!complete(&run("a.jar", &[jar.clone(), KEY.to_vec()].concat())));
}

// ------------------------------------------------------- caps, time, memory

/// 200 members that share one deflated text of 60,000 findings: as separate
/// members they made 12 million findings from 300 KB.
#[test]
fn findings_are_capped_per_archive_and_overlapping_members_are_refused() {
    let text = "h = hashlib.md5(b)\n".repeat(20_000);
    let names: Vec<String> = (0..40).map(|i| format!("f{i}.py")).collect();
    let members: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), text.as_bytes())).collect();
    let mut opts = ScanOptions { syntax_analysis: false, ..ScanOptions::default() };
    opts.limits.max_findings_per_artefact = 30_000;
    opts.limits.max_ratio = 100_000;
    let r = run_with("a.jar", &zip(&members), &opts);
    assert_eq!(r.findings.len(), 30_000);
    assert!(r.stats.artefact_parts_not_analysed >= 700_000, "{}", r.stats.artefact_parts_not_analysed);
    assert!(r.warnings.iter().any(|w| w.contains("more than 30000 findings")), "{:?}", r.warnings);
    // The cap on the whole scan.
    opts.limits.max_findings = 1_000;
    let r = run_with("a.jar", &zip(&members), &opts);
    assert_eq!(r.findings.len(), 1_000);
    assert!(!complete(&r));

    // One local entry that every central entry points at.
    let one = zip(&[("a.py", b"import hashlib\nhashlib.md5(b'x')\n")]);
    let central = one.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let end = one.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
    let entry = &one[central..end];
    let mut bomb = one[..central].to_vec();
    (0..1000).for_each(|_| bomb.extend_from_slice(entry));
    let mut tail = one[end..].to_vec();
    tail[8..10].copy_from_slice(&1000u16.to_le_bytes());
    tail[10..12].copy_from_slice(&1000u16.to_le_bytes());
    tail[12..16].copy_from_slice(&u32::try_from(entry.len() * 1000).unwrap().to_le_bytes());
    bomb.extend_from_slice(&tail);
    let r = run("bomb.jar", &bomb);
    assert_eq!(r.findings.len(), 1, "{:?}", r.warnings);
    assert_eq!(r.stats.artefact_parts_not_analysed, 999);
}

#[test]
fn warnings_about_members_count_towards_the_archives_cap() {
    let names: Vec<String> = (0..500).map(|i| format!("bad{i}.tf")).collect();
    let members: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b"resource {{{"[..])).collect();
    let tars: Vec<Vec<u8>> = names.iter().map(|n| file(n, b"resource {{{")).collect();
    for (name, bytes) in [("a.jar", zip(&members)), ("a.tar", tar(&tars))] {
        let r = run(name, &bytes);
        assert!(r.warnings.len() <= 17, "{name}: {} warnings", r.warnings.len());
        assert_eq!(r.stats.skipped_unreadable, 500, "each is still counted");
    }
}

/// A file read past the text cap because it starts like an archive.
#[test]
fn the_text_cap_holds_for_a_file_that_only_starts_like_an_archive() {
    let mut fake = b"\x7fELF".to_vec();
    fake.extend_from_slice(&b"\nhashlib.md5(b)".repeat(300_000));
    let r = run("big.py", &fake);
    assert!(r.findings.is_empty(), "{} findings", r.findings.len());
    assert!(!complete(&r));
}

/// ELF files whose tables name the same bytes many times.
#[test]
fn an_executable_is_read_in_time_proportional_to_its_size() {
    // 2,000 sections, each the whole file, full of BEGIN lines without an END.
    let line = b"-----BEGIN CERTIFICATE-----\n";
    let body = line.repeat(40_000);
    let mut elf = b"\x7fELF\x02\x01\x01".to_vec();
    elf.resize(64, 0);
    elf[16] = 3;
    elf[18] = 62;
    elf[20] = 1;
    let shoff = 64 + body.len();
    elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    elf[52] = 64;
    elf[58] = 64;
    elf[60..62].copy_from_slice(&2_000u16.to_le_bytes());
    elf[62] = 1;
    elf.extend_from_slice(&body);
    for i in 0..2_000u32 {
        let mut h = [0u8; 64];
        if i == 1 {
            // The section names: the file header will do.
            h[4] = 3;
            h[32] = 64;
        } else if i > 0 {
            h[4] = 1;
            h[8] = 2;
            h[24..32].copy_from_slice(&64u64.to_le_bytes());
            h[32..40].copy_from_slice(&(body.len() as u64).to_le_bytes());
        }
        elf.extend_from_slice(&h);
    }
    let started = Instant::now();
    let r = run("a.so", &elf);
    assert!(r.warnings.iter().all(|w| !w.contains("not a readable")), "{:?}", r.warnings);
    run("a.jar", &zip(&[("a.so", &elf)]));
    assert!(started.elapsed() < Duration::from_secs(30), "{:?}", started.elapsed());
}

/// 65,000 constants that refer to a few long strings.
#[test]
fn a_class_file_is_read_in_time_proportional_to_its_size() {
    let mut class = b"\xca\xfe\xba\xbe\0\0\0\x34".to_vec();
    class.extend_from_slice(&60_029u16.to_be_bytes());
    for i in 0..28u8 {
        let mut s = vec![b'A'; 65_000];
        s[64_999] = b'a' + i;
        class.push(1);
        class.extend_from_slice(&65_000u16.to_be_bytes());
        class.extend_from_slice(&s);
    }
    for i in 0..60_000u16 {
        class.push(8);
        class.extend_from_slice(&(1 + i % 28).to_be_bytes());
    }
    let names: Vec<String> = (0..20).map(|i| format!("A{i}.class")).collect();
    let members: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), class.as_slice())).collect();
    let mut opts = ScanOptions::default();
    opts.limits.max_ratio = 100_000;
    let jar = zip(&members);
    let started = Instant::now();
    let r = run_with("a.jar", &jar, &opts);
    assert!(complete(&r), "{:?}", r.warnings);
    assert!(started.elapsed() < Duration::from_secs(20), "{:?}", started.elapsed());
}

// ----------------------------------------------------------- binary content

/// OpenSSL finds a PEM block behind any bytes.
#[test]
fn a_magic_or_a_nul_byte_before_a_key_does_not_hide_it() {
    let class = [b"\xca\xfe\xba\xbe\0\0\0\x34\0\x01\n".to_vec(), KEY.to_vec()].concat();
    let nul = [b"\0\n".to_vec(), KEY.to_vec()].concat();
    for bytes in [&class, &nul] {
        found("k.bin", bytes);
        found("a.tar", &tar(&[file("k.bin", bytes)]));
        found("a.jar", &zip(&[("k.bin", bytes)]));
    }
}

/// A certificate that does not decode is counted where the PEM rules for
/// text count it; a header alone, as in a program that writes PEM, is not.
#[test]
fn an_unreadable_pem_block_in_a_binary_is_counted() {
    let block = b"-----BEGIN CERTIFICATE-----\nQUVHSVNRLUZBS0UtSU4tTEFZRVI=\n-----END CERTIFICATE-----\n";
    let quoted = b"-----BEGIN CERTIFICATE-----\0-----END CERTIFICATE-----\0";
    for magic in [&b"\xca\xfe\xba\xbe\0\0\0\x34\0\x01"[..], b"\0\x01\x02"] {
        let with = |text: &[u8]| run("k.bin", &[magic, text].concat()).stats;
        let failures = |s: &aegisq_discovery::ScanStats| s.skipped_unreadable + s.artefact_parts_not_analysed;
        assert_eq!(failures(&with(quoted)), 0, "{magic:?}");
        assert_eq!(failures(&with(block)), 1, "{magic:?}");
    }
}

/// A binary member is out of the scan's scope as a file on disk is, and shows
/// in the coverage as one does.
#[test]
fn binary_members_show_in_the_coverage() {
    let r = run("a.tar", &tar(&[file("x.bin", b"\0\x01\x02")]));
    assert_eq!(r.stats.skipped_binary, 1);
}

/// `objcopy --strip-section-headers`, or the header's three fields zeroed:
/// the loader runs the program all the same.
#[test]
fn an_elf_without_section_headers_is_read_or_counted() {
    let mut elf = include_bytes!("../../../examples/artefacts/bin/openssl-keygen").to_vec();
    let whole = run("app", &elf);
    elf[40..48].fill(0);
    elf[60..64].fill(0);
    let r = run("app", &elf);
    assert_eq!((keys(&whole).len(), keys(&r).len()), (1, 1), "{:?}", r.findings);
    let openssl = |r: &ScanResult| r.findings.iter().any(|f| f.evidence.contains("libcrypto"));
    assert!(openssl(&whole) && (openssl(&r) || !complete(&r)), "{:?} {:?}", r.findings, r.warnings);
}
