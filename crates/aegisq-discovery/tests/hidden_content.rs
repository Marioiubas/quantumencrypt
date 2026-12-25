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
    // An end record that counts one entry of two: Python reads both.
    let mut short = good;
    let end = short.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
    short[end + 8] = 1;
    short[end + 10] = 1;
    found_and_complete("a.jar", &short);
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
    // The rest of the second member is counted finding by finding; the others
    // are not read, and counted as members.
    assert_eq!(r.stats.artefact_parts_not_analysed, 10_000 + 38, "{:?}", r.warnings);
    assert!(r.warnings.iter().any(|w| w.contains("more than 30000 findings")), "{:?}", r.warnings);
    assert!(r.warnings.iter().any(|w| w.contains("38 more members were not analysed")), "{:?}", r.warnings);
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
        // What follows an empty constant pool is no class file: counted once.
        let rest = usize::from(magic.starts_with(b"\xca\xfe"));
        assert_eq!(failures(&with(quoted)), rest, "{magic:?}");
        assert_eq!(failures(&with(block)), rest + 1, "{magic:?}");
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

// ------------------------------------------------- which entries a zip has

fn crc(data: &[u8]) -> [u8; 4] {
    let mut c = flate2::Crc::new();
    c.update(data);
    c.sum().to_le_bytes()
}

/// The headers and data of a stored member, and its central header for a local
/// one at `offset`.
fn local(name: &str, data: &[u8]) -> Vec<u8> {
    let size = (data.len() as u32).to_le_bytes();
    let name_len = (name.len() as u16).to_le_bytes();
    [b"PK\x03\x04\x14\0\0\0\0\0\0\0\x21\0", &crc(data)[..], &size, &size, &name_len, &[0, 0], name.as_bytes(), data].concat()
}

fn central(name: &str, data: &[u8], offset: usize) -> Vec<u8> {
    let size = (data.len() as u32).to_le_bytes();
    let name_len = (name.len() as u16).to_le_bytes();
    let offset = (offset as u32).to_le_bytes();
    let head = b"PK\x01\x02\x14\0\x14\0\0\0\0\0\0\0\x21\0";
    [head, &crc(data)[..], &size, &size, &name_len, &[0; 12], &offset, name.as_bytes()].concat()
}

fn end(entries: u16, size: usize, offset: usize) -> Vec<u8> {
    let n = entries.to_le_bytes();
    [b"PK\x05\x06\0\0\0\0", &n[..], &n, &(size as u32).to_le_bytes(), &(offset as u32).to_le_bytes(), &[0, 0]].concat()
}

/// A class file, key stores and a DER key, by the bytes their readers go by.
const MAGICS: [&[u8]; 5] = [
    b"\xca\xfe\xba\xbe\0\0\0\x34\0\x01",
    b"\xfe\xed\xfe\xed\0\0\0\x02",
    b"\xce\xce\xce\xce\0\0\0\x02",
    b"\xfe\xed\xfe\xed\0\0\0\x02\0\0\0\0AEGISQ-FAKE-DIGEST--",
    b"\x7fELF\x02\x01\x01\0",
];

/// `java -jar`, Python and `unzip` find a zip from its end: ten bytes in front
/// made a class file of a JAR, and eight a key store.
#[test]
fn a_magic_in_front_of_a_zip_does_not_hide_it() {
    let jar = zip(&[("k.pem", KEY)]);
    for magic in MAGICS {
        let bytes = [magic, &jar].concat();
        for name in ["a.jar", "a.class", "a.jks", "a.der", "a.key", "a.bin"] {
            found(name, &bytes);
        }
        found("outer.jar", &zip(&[("lib/a.jar", &bytes)]));
        found("a.tar", &tar(&[file("a.jar", &bytes)]));
        found("a.tar.gz", &gz(&tar(&[file("a.jar", &bytes)])));
        assert_eq!(keys(&image(&tar(&oci(&[&tar(&[file("a.jar", &bytes)])])))).len(), 1, "{magic:?}");
    }
    // The readers of a tar and of a gzip stream stop before it.
    let in_front = [tar(&[file("a.txt", b"x")]), gz(b"x"), gz(&tar(&[file("a.txt", b"x")]))];
    for bytes in in_front.map(|front| [front, jar.clone()].concat()) {
        found("a.jar", &bytes);
        found("outer.jar", &zip(&[("lib/a.jar", &bytes)]));
        assert!(!keys(&image(&tar(&oci(&[&bytes])))).is_empty(), "a layer");
    }
    // A zip that is a member of a tar is read once, as that.
    found_and_complete("a.tar", &tar(&[file("a.jar", &jar)]));
}

/// What a recognised format does not account for is counted.
#[test]
fn data_behind_a_class_file_or_a_key_store_is_counted() {
    let store = b"\xfe\xed\xfe\xed\0\0\0\x02\0\0\0\0AEGISQ-FAKE-DIGEST--";
    let class = b"\xca\xfe\xba\xbe\0\0\0\x34\0\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
    for (name, bytes) in [("a.jks", &store[..]), ("A.class", &class[..])] {
        assert!(complete(&run(name, bytes)), "{name}");
        assert!(complete(&run("a.jar", &zip(&[(name, bytes)]))), "{name}");
        let more = [bytes, b"password = hunter2"].concat();
        assert!(!complete(&run(name, &more)), "{name}");
        assert!(!complete(&run("a.jar", &zip(&[(name, &more)]))), "{name}");
        // A PEM block there is found: OpenSSL reads it behind any bytes.
        found(name, &[bytes, b"\n", KEY].concat());
    }
}

/// Bytes that do not compress.
fn noise(len: usize) -> Vec<u8> {
    let mut x = 1u32;
    let next = || {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (x >> 24) as u8
    };
    std::iter::repeat_with(next).take(len).collect()
}

/// `java -jar` and Python read an archive with one more byte behind it, or
/// whose end record only seems to be the last.
#[test]
fn a_zip_behind_a_prefix_is_read_whatever_follows_it() {
    let jar = zip(&[("k.pem", KEY)]);
    let line = b"#!/usr/bin/env python3\n";
    for (front, after) in [(&line[..], &b"\n"[..]), (b"\0", b"\0"), (b"\0", b"\n"), (b"", b"\n"), (line, &noise(60_000))] {
        let bytes = [front, &jar, after].concat();
        found("a.pyz", &bytes);
        found("outer.jar", &zip(&[("a.pyz", &bytes)]));
        let zeros = after.iter().all(|&b| b == 0);
        assert_eq!(complete(&run("a.pyz", &bytes)), zeros, "{after:?}");
    }
    // The comment of the real end record is another one.
    let mut decoy = [b"#!/bin/sh\nexec java -jar \"$0\"\n", &jar[..]].concat();
    let at = decoy.len() - 2;
    decoy[at] = 34;
    decoy.extend_from_slice(b"PK\x05\x06");
    decoy.extend_from_slice(&[0; 30]);
    found("a.jar", &decoy);
}

/// Two entries, `key` one of them, in every way that shows only the other to
/// one reader or another.
#[test]
fn every_entry_that_a_reader_finds_is_read_or_counted() {
    let (a, k) = (local("a.txt", b"x"), local("k.pem", KEY));
    let (ca, ck) = (central("a.txt", b"x", 0), central("k.pem", KEY, a.len()));
    let body = [&a[..], &k].concat();
    let both = [&ca[..], &ck].concat();
    let check = |bytes: &[u8], want_found: bool| {
        for (name, bytes) in [("a.zip", bytes.to_vec()), ("o.zip", zip(&[("a.zip", bytes)])), ("a.tar", tar(&[file("a.zip", bytes)]))] {
            let r = run(name, &bytes);
            assert!(!keys(&r).is_empty() || !want_found && !complete(&r), "{name}: {:?}", r.warnings);
        }
    };
    let whole = [&body[..], &both, &end(2, both.len(), body.len())].concat();
    found_and_complete("a.zip", &whole);
    // The size of the directory leaves the first header out (`java`, `unzip`
    // go by it), or the offset does (Go).
    check(&[&body[..], &both, &end(1, ca.len(), body.len())].concat(), true);
    check(&[&body[..], &ck, &ca, &end(1, ca.len(), body.len())].concat(), true);
    check(&[&body[..], &ck, &ca, &end(1, ca.len(), body.len() + ck.len())].concat(), false);
    check(&[&body[..], &ca, &end(1, ca.len(), body.len())].concat(), false);
    // The number of the disk, which `java` does not look at.
    let mut disk = whole.clone();
    let at = disk.len() - 18;
    disk[at] = 1;
    check(&disk, true);
    let older = [&a[..], &ca, &end(1, ca.len(), a.len())].concat();
    let newer = central("k.pem", KEY, older.len());
    let mut last = end(1, newer.len(), older.len() + k.len());
    last[4] = 1;
    check(&[&older[..], &k, &newer, &last].concat(), true);
    // The size of the first entry's data covers the second one, which the
    // directory lists or not: its decoder stops before.
    let mut covers = ca.clone();
    let packed = {
        let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(b"x").unwrap();
        e.finish().unwrap()
    };
    let mut first = local("a.txt", &packed);
    first[8] = 8;
    first[14..18].copy_from_slice(&crc(b"x"));
    first[22..26].copy_from_slice(&1u32.to_le_bytes());
    covers[10] = 8;
    covers[20..24].copy_from_slice(&((packed.len() + k.len()) as u32).to_le_bytes());
    let at_key = central("k.pem", KEY, first.len());
    for directory in [covers.clone(), [&covers[..], &at_key].concat()] {
        check(&[&first[..], &k, &directory, &end(1, directory.len(), first.len() + k.len())].concat(), false);
    }
    // A comment that is longer than the directory: `unzip` reads the entry.
    let mut long = ck.clone();
    long[33] = 0x80;
    check(&[&body[..], &long, &end(1, long.len(), body.len())].concat(), true);
    check(&[b"\0", &body[..], &long, &end(1, long.len(), body.len())].concat(), true);
    // A zip64 record with another directory than the plain one.
    let mut wide = [&b"PK\x06\x06\x2c\0\0\0\0\0\0\0\x2d\0\x2d\0\0\0\0\0\0\0\0\0"[..], &1u64.to_le_bytes(), &1u64.to_le_bytes()].concat();
    wide.extend_from_slice(&(ck.len() as u64).to_le_bytes());
    wide.extend_from_slice(&(body.len() as u64).to_le_bytes());
    let directory = body.len() + ck.len();
    wide.extend_from_slice(b"PK\x06\x07\0\0\0\0");
    wide.extend_from_slice(&(directory as u64).to_le_bytes());
    wide.extend_from_slice(&1u32.to_le_bytes());
    check(&[&body[..], &ck, &wide, &end(1, ck.len(), body.len())].concat(), true);
    let split = [&body[..], &ck, &wide, &ca, &end(1, ca.len(), directory + wide.len())].concat();
    check(&split, false);
    // The two headers of an entry do not agree: on the method, the name, the
    // sizes.
    for (at, value) in [(8, 8u8), (30, b'x'), (18, 3), (22, 3), (6, 1)] {
        let mut bytes = whole.clone();
        bytes[a.len() + at] = value;
        let r = run("a.zip", &bytes);
        assert!(!complete(&r), "{at}: {:?}", r.warnings);
    }
    // The directory says that the member is empty.
    let mut empty = whole;
    let at = body.len() + ca.len();
    empty[at + 16..at + 28].fill(0);
    check(&empty, false);
}

/// A PEM header in what belongs to no member: comments, extra fields, gaps.
#[test]
fn a_key_beside_the_members_of_a_zip_is_found() {
    let (a, ca) = (local("a.txt", b"x"), central("a.txt", b"x", 0));
    let len = (KEY.len() as u16).to_le_bytes();
    let tail = |body: &[u8], directory: &[u8]| [body, directory, &end(1, directory.len(), body.len())].concat();
    // The comment of the archive.
    let mut comment = tail(&a, &ca);
    let at = comment.len() - 2;
    comment[at..].copy_from_slice(&len);
    comment.extend_from_slice(KEY);
    // The comment, then the extra field, of an entry.
    let mut of_entry = [&ca[..], KEY].concat();
    of_entry[32..34].copy_from_slice(&len);
    let mut extra = [&ca[..], b"\xfe\xca", &len, KEY].concat();
    extra[30..32].copy_from_slice(&(KEY.len() as u16 + 4).to_le_bytes());
    // Between the entries and the directory.
    let gap = tail(&[&a[..], KEY].concat(), &ca);
    for bytes in [comment, tail(&a, &of_entry), tail(&a, &extra), gap] {
        found("a.zip", &bytes);
        found("o.zip", &zip(&[("a.zip", &bytes)]));
    }
}

/// What ordinary writers make is complete: data descriptors, zip64 fields, an
/// APK's signature, a line that names an interpreter, padding.
#[test]
fn ordinary_zips_are_complete() {
    let sized = |wide: bool, signed: bool| {
        // As written to a pipe: the local header has no sizes.
        let mut l = local("k.pem", KEY);
        l[6] = 8;
        l[14..26].fill(0);
        if signed {
            l.extend_from_slice(b"PK\x07\x08");
        }
        l.extend_from_slice(&crc(KEY));
        for _ in 0..2 {
            l.extend_from_slice(&(KEY.len() as u64).to_le_bytes()[..if wide { 8 } else { 4 }]);
        }
        let mut c = central("k.pem", KEY, 0);
        c[8] = 8;
        [&l[..], &c, &end(1, c.len(), l.len())].concat()
    };
    for (wide, signed) in [(false, false), (false, true), (true, false), (true, true)] {
        found_and_complete("a.zip", &sized(wide, signed));
    }
    let jar = zip(&[("k.pem", KEY)]);
    found_and_complete("a.pyz", &[b"#!/usr/bin/env python3\n", &jar[..]].concat());
    found_and_complete("a.jar", &[&jar[..], &[0; 100]].concat());
}

/// A certificate of the examples, in DER.
fn certificate(name: &str) -> Vec<u8> {
    let path = format!("{}/../../examples/simulated-bank/pki/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path).unwrap();
    let body: String = text.lines().skip_while(|l| !l.contains("BEGIN CERT")).skip(1).take_while(|l| !l.contains("END CERT")).collect();
    let mut out = Vec::new();
    let (mut bits, mut n) = (0u32, 0);
    for c in body.bytes().filter(|&c| c != b'=') {
        let table = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        bits = bits << 6 | table.iter().position(|&t| t == c).unwrap() as u32;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    out
}

/// U3B-5: the block of a signed APK has the certificates that the app is known
/// by. They are read, and what is not is counted.
#[test]
fn the_certificates_of_an_apk_signature_are_read() {
    let part = |bytes: &[u8]| [&(bytes.len() as u32).to_le_bytes()[..], bytes].concat();
    let signer = |certificates: &[u8]| {
        let digests = part(&[&0x103u32.to_le_bytes()[..], &part(&[7; 32])].concat());
        let signed = [part(&digests), part(certificates), part(b"")].concat();
        part(&[part(&signed), part(&part(&[9; 64])), part(&[1; 91])].concat())
    };
    let pair = |id: u32, value: &[u8]| [&(value.len() as u64 + 4).to_le_bytes()[..], &id.to_le_bytes(), value].concat();
    let apk = |pairs: &[Vec<u8>]| {
        let (l, c) = (local("a.txt", b"x"), central("a.txt", b"x", 0));
        let size = (pairs.concat().len() as u64 + 24).to_le_bytes();
        let block = [&size[..], &pairs.concat(), &size, b"APK Sig Block 42"].concat();
        [&l[..], &block, &c, &end(1, c.len(), l.len() + block.len())].concat()
    };
    let (one, two) = (certificate("payments-signing.pem"), certificate("root-ca.pem"));
    let v2 = pair(0x7109_871a, &part(&signer(&part(&one))));
    let v3 = pair(0xf053_68c0, &part(&[signer(&part(&one)), signer(&[part(&one), part(&two)].concat())].concat()));
    let padding = pair(0x4272_6577, &[0; 100]);
    let store = pair(0x504b_4453, &[5; 40]);
    for (pairs, n) in [(vec![v2.clone(), padding.clone()], 1), (vec![v2.clone(), v3, padding, store], 2)] {
        let bytes = apk(&pairs);
        for (name, bytes) in [("a.apk", bytes.clone()), ("a.zip", zip(&[("a.apk", &bytes)]))] {
            let r = run(name, &bytes);
            assert_eq!((r.findings.len(), complete(&r)), (n, true), "{:?} {:?}", r.findings, r.warnings);
            assert!(r.findings.iter().all(|f| f.location.path.ends_with("a.apk!(APK Signing Block)")), "{:?}", r.findings);
        }
    }
    // A signature that is none, a part of no known kind, and padding with
    // something in it.
    for bad in
        [pair(0x7109_871a, &[1; 20]), pair(0x7109_871b, &[0; 20]), pair(0x4272_6577, &[1; 20]), pair(0x7109_871a, &part(&signer(b"")))]
    {
        for pairs in [vec![bad.clone()], vec![v2.clone(), bad]] {
            let r = run("a.apk", &apk(&pairs));
            assert_eq!((r.findings.len(), complete(&r)), (pairs.len() - 1, false), "{:?}", r.warnings);
        }
    }
}

/// U3B-1: `unzip` and Python give a file the name of its Unicode field. The
/// rules went by the plain name, and the difference was not looked at where
/// that had an escape or a character of a code page in it.
#[test]
fn a_unicode_name_with_other_rules_is_counted() {
    let field = |version: u8, plain: &[u8], name: &[u8]| {
        [b"up", &(name.len() as u16 + 5).to_le_bytes()[..], &[version], &crc(plain), name].concat()
    };
    let with = |plain: &[u8], extra: &[u8]| {
        let data = b"import hashlib\nh = hashlib.md5(b'x')\n";
        let (mut l, mut c) = (local("", data), central("", data, 0));
        l[26..28].copy_from_slice(&(plain.len() as u16).to_le_bytes());
        l.splice(30..30, plain.iter().copied());
        c[28..30].copy_from_slice(&(plain.len() as u16).to_le_bytes());
        c[30..32].copy_from_slice(&(extra.len() as u16).to_le_bytes());
        c.extend_from_slice(plain);
        c.extend_from_slice(extra);
        run("a.zip", &[&l[..], &c, &end(1, c.len(), l.len())].concat())
    };
    // What writers make: the same name in other characters.
    for (plain, name) in [(&b"caf#U00e9.py"[..], "caf\u{e9}.py"), (b"caf\x82.py", "caf\u{e9}.py"), (b"d\x82/ab.py", "d\u{e9}/ab.py")] {
        let r = with(plain, &field(1, plain, name.as_bytes()));
        assert_eq!((r.findings.len(), complete(&r)), (1, true), "{name} {:?}", r.warnings);
    }
    let (a, b, c) = (&b"caf#U00e9.dat"[..], &b"caf\x82.dat"[..], &b"a.dat"[..]);
    for plain in [a, b, c] {
        let same = String::from_utf8_lossy(plain).into_owned().into_bytes();
        for extra in [
            field(1, plain, b"ab.py"),
            // `unzip` takes this version as well.
            field(0, plain, b"ab.py"),
            // `unzip` takes the first, Python the last.
            [field(1, plain, &same), field(1, plain, b"ab.py")].concat(),
            [field(1, plain, b"ab.py"), field(1, plain, &same)].concat(),
            field(1, plain, b"ab.py\0.dat"),
        ] {
            let r = with(plain, &extra);
            assert!(r.findings.is_empty() && !complete(&r), "{:?} {extra:?} {:?}", String::from_utf8_lossy(plain), r.warnings);
        }
        // One of another plain name, of a later version or without a name.
        for extra in [field(1, b"other", b"ab.py"), field(2, plain, b"ab.py"), field(1, plain, b"")] {
            let r = with(plain, &extra);
            assert!(complete(&r), "{:?}", r.warnings);
        }
    }
}

/// AX-1: two directories that name one member differently: it was read under
/// the first name, and nothing said of the second.
#[test]
fn a_member_with_two_names_in_two_directories_is_counted() {
    let data = b"import hashlib\nh = hashlib.md5(b'x')\n";
    // Python goes by the size of the directory, Go by its offset. By the size
    // the archive starts later, so that its offsets are less by as much.
    let of = |first: &str, second: &str| {
        let pad = local("pad.txt", &[b'x'; 200]);
        // The local header agrees with the directory that is read first.
        let local = local(second, data);
        let by_offset = [central("pad.txt", &[b'x'; 200], 0), central(first, data, pad.len()), vec![0]].concat();
        let by_size = central(second, data, pad.len() - by_offset.len());
        let end = end(1, by_size.len(), pad.len() + local.len());
        run("a.zip", &[&pad[..], &local, &by_offset, &by_size, &end].concat())
    };
    for (first, second) in [("ab.dat", "ab.py"), ("ab.py", "ab.dat")] {
        let r = of(first, second);
        assert!(r.warnings.iter().any(|w| w.contains("under the name that another directory")), "{first} {second}: {:?}", r.warnings);
        assert!(!complete(&r));
    }
    let r = of("ab.py", "ab.py");
    assert_eq!((r.findings.len(), r.warnings.len()), (1, 0), "{:?}", r.warnings);
}

// ---------------------------------------------------------- names of a tar

/// A PAX header (`x`, or `g`: for all members after it) with one record.
fn pax(kind: u8, key: &str, value: &str) -> Vec<u8> {
    let rest = format!(" {key}={value}\n");
    let len = (rest.len()..).find(|n| n.to_string().len() + rest.len() == *n).unwrap();
    let record = format!("{len}{rest}");
    member("pax", kind, record.len(), record.as_bytes())
}

/// GNU tar and Python give every member the name of a global `path` record.
/// Rules go by names, and Go keeps the header's own: counted.
#[test]
fn a_global_pax_path_names_the_members() {
    let config = b"KexAlgorithms diffie-hellman-group1-sha1\n";
    let plain = run("a.tar", &tar(&[file("etc/ssh/sshd_config", config)]));
    assert!(!plain.findings.is_empty());
    let bytes = tar(&[pax(b'g', "path", "etc/ssh/sshd_config"), file("zz.dat", config)]);
    for r in [run("a.tar", &bytes), run("a.tar.gz", &gz(&bytes)), image(&tar(&oci(&[&bytes])))] {
        assert!(!complete(&r), "{:?}", r.warnings);
    }
    let r = run("a.tar", &bytes);
    let what = |r: &ScanResult| r.findings.iter().map(|f| (f.location.path.clone(), f.detector.clone())).collect::<Vec<_>>();
    assert_eq!(what(&r), what(&plain));
    // The next global header without one clears it for GNU tar, not Python.
    let two = |second: Vec<u8>| tar(&[pax(b'g', "path", "etc/ssh/sshd_config"), second, file("zz.dat", config)]);
    assert!(!complete(&run("a.tar", &two(pax(b'g', "comment", "x")))));
    assert!(!complete(&run("a.tar", &two(pax(b'x', "path", "")))));
    // A header of the member's own is before it for all of them.
    let own = two(pax(b'x', "path", "b.txt"));
    assert!(complete(&run("a.tar", &own)), "{:?}", run("a.tar", &own).warnings);
    // `git archive` writes a global comment.
    found_and_complete("a.tar", &tar(&[pax(b'g', "comment", "0123abcd"), file("k.pem", KEY)]));
}

/// One header of 64 KiB before 100,000 empty members was 6 GB of names.
#[test]
fn the_names_of_a_global_pax_header_are_bounded_over_all_members() {
    for (key, kind) in [("path", b'0'), ("linkpath", b'1')] {
        let name = format!("{}a.txt", "d/".repeat(30_000));
        let mut link = file("f", b"");
        link[156] = kind;
        sum(&mut link);
        let tar_of = |members: usize| {
            let mut all = vec![pax(b'g', key, &name)];
            all.resize(members + 1, link.clone());
            all.push(file("k.pem", KEY));
            tar(&all)
        };
        // The key stands behind the members: it is read only below the bound,
        // and a scan that stopped before it says that it is incomplete.
        let bytes = tar_of(300);
        for r in [run("a.tar", &bytes), run("a.tar.gz", &gz(&bytes)), image(&tar(&oci(&[&bytes])))] {
            assert!(r.findings.is_empty() && !complete(&r), "{key}: {}", r.findings.len());
        }
        assert!(!run("a.tar", &tar_of(50)).findings.is_empty(), "{key}");
    }
}

#[test]
fn a_second_pax_header_does_not_hide_that_a_member_is_sparse() {
    let members = [pax(b'x', "GNU.sparse.major", "1"), pax(b'x', "mtime", "1"), file("k.pem", KEY)];
    assert!(!complete(&found("a.tar", &tar(&members))));
}

/// `tar -i` reads on behind blocks of zeros, and an empty size field is 0.
#[test]
fn tars_that_only_look_damaged_are_read() {
    found("a.tar", &[vec![0; 512], tar(&[file("k.pem", KEY)])].concat());
    found("a.jar", &zip(&[("a.tar", &[vec![0; 1024], tar(&[file("k.pem", KEY)])].concat())]));
    for fill in [0, b' '] {
        let mut empty = file("a.txt", b"");
        empty[124..136].fill(fill);
        sum(&mut empty);
        found_and_complete("a.tar", &tar(&[empty, file("k.pem", KEY)]));
    }
}

// ------------------------------------------------------- final file systems

/// The notes that say that a file is not in the final file system.
fn hidden_notes(layers: &[Vec<Vec<u8>>]) -> Vec<bool> {
    let layers: Vec<Vec<u8>> = layers.iter().map(|l| tar(l)).collect();
    let layers: Vec<&[u8]> = layers.iter().map(Vec::as_slice).collect();
    let r = image(&tar(&oci(&layers)));
    keys(&r).iter().map(|f| f.notes.iter().any(|n| n.contains("not in the image's final file system"))).collect()
}

#[test]
fn a_file_with_another_name_is_not_said_to_be_deleted() {
    let link = |name: &str, target: &str| {
        let mut h = member(name, b'1', 0, b"");
        h[157..157 + target.len()].copy_from_slice(target.as_bytes());
        sum(&mut h);
        h
    };
    let key = || file("etc/k.pem", KEY);
    let gone = |name: &str| file(name, b"");
    // Deleted, by itself or with its directory.
    assert_eq!(hidden_notes(&[vec![key()], vec![gone("etc/.wh.k.pem")]]), [true]);
    assert_eq!(hidden_notes(&[vec![key()], vec![gone("etc/.wh..wh..opq")]]), [true]);
    // Not under its other name, given in the same layer or a later one.
    assert_eq!(hidden_notes(&[vec![key(), link("opt/x", "etc/k.pem")], vec![gone("etc/.wh.k.pem")]]), [false]);
    assert_eq!(hidden_notes(&[vec![key()], vec![link("opt/x", "etc/k.pem")], vec![gone(".wh.etc")]]), [false]);
    let long = [member("l", b'K', 10, b"etc/k.pem\0"), link("opt/x", "wrong")].concat();
    assert_eq!(hidden_notes(&[vec![key(), long], vec![gone("etc/.wh.k.pem")]]), [false]);
    assert_eq!(hidden_notes(&[vec![key(), pax(b'x', "linkpath", "etc/k.pem"), link("opt/x", "wrong")], vec![gone(".wh.etc")]]), [false]);
    // Both names deleted, and a link to another file.
    let both = vec![gone("etc/.wh.k.pem"), gone("opt/.wh.x")];
    assert_eq!(hidden_notes(&[vec![key(), link("opt/x", "etc/k.pem")], both]), [true]);
    assert_eq!(hidden_notes(&[vec![key(), link("opt/x", "etc/other")], vec![gone("etc/.wh.k.pem")]]), [true]);
    // The layer that deletes the file could not be read to its end.
    let mut cut = tar(&[gone("etc/.wh.k.pem"), file("b", b"x")]);
    cut[512 + 150] ^= 1;
    let r = image(&tar(&oci(&[&tar(&[key()]), &cut])));
    assert!(!complete(&r) && keys(&r)[0].notes.iter().all(|n| !n.contains("final file system")), "{:?}", keys(&r)[0].notes);
}

/// U3B-4: what most readers do not do hides nothing.
#[test]
fn what_not_every_reader_does_is_no_reason_for_a_note() {
    let key = || file("etc/k.pem", KEY);
    let link = |name: &str, kind: u8, target: &str| {
        let mut h = member(name, kind, 0, b"");
        h[157..157 + target.len()].copy_from_slice(target.as_bytes());
        sum(&mut h);
        h
    };
    // Behind the end-of-archive marker.
    assert_eq!(hidden_notes(&[vec![key()], vec![file("a", b"x"), END.to_vec(), file("etc/.wh.k.pem", b"")]]), [false]);
    // Two names that are not UTF-8.
    let raw = |name: &[u8], data: &[u8]| {
        let mut h = file("", data);
        h[..name.len()].copy_from_slice(name);
        sum(&mut h[..512]);
        h
    };
    assert_eq!(hidden_notes(&[vec![raw(b"k\xff", KEY)], vec![raw(b".wh.k\xfe", b"")]]), [false]);
    assert_eq!(hidden_notes(&[vec![raw(b"k\xff", KEY)], vec![raw(b".wh.k\xff", b"")]]), [true]);
    // The key is stored in `real`; the link to it goes.
    let stored = vec![link("link", b'2', "real"), file("link/k.pem", KEY)];
    assert_eq!(hidden_notes(&[stored, vec![file(".wh.link", b"")]]), [false]);
    // And a hard link through it keeps a file that is deleted.
    let linked = vec![link("link", b'2', "etc"), key(), link("opt", b'1', "link/k.pem")];
    assert_eq!(hidden_notes(&[linked, vec![file("etc/.wh.k.pem", b"")]]), [false]);
}

/// U3B-8: PEM text where no reader sees a file.
#[test]
fn a_key_in_the_headers_of_a_tar_or_a_gzip_stream_is_counted() {
    let text = std::str::from_utf8(KEY).unwrap();
    let mut padded = file("a.txt", b"x");
    padded[600..600 + KEY.len()].copy_from_slice(KEY);
    for members in
        [vec![pax(b'x', "comment", text), file("a.txt", b"x")], vec![pax(b'g', "comment", text), file("a.txt", b"x")], vec![padded]]
    {
        let bytes = tar(&members);
        for r in [run("a.tar", &bytes), run("a.tar.gz", &gz(&bytes)), image(&tar(&oci(&[&bytes])))] {
            assert!(!complete(&r), "{:?}", r.warnings);
        }
        assert!(!complete(&image(&tar(&[oci(&[&tar(&[file("a", b"x")])]), members].concat()))));
    }
    let named = |b: flate2::GzBuilder, data: &[u8]| {
        let mut e = b.write(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    };
    let new = flate2::GzBuilder::new;
    for data in [&b"x = 1\n"[..], &tar(&[file("a.txt", b"x")])] {
        for bytes in [named(new().comment(text), data), named(new().filename(text), data), named(new().extra(text), data)] {
            assert!(!complete(&run("a.gz", &bytes)));
        }
    }
    let plain = named(new().comment("a").filename("b.txt").extra("c"), &tar(&[file("a.txt", b"x")]));
    assert!(complete(&run("a.tar.gz", &plain)));
}

/// `docker buildx` adds a manifest whose layers are JSON documents.
#[test]
fn an_attestation_is_read_as_a_document() {
    let layer = tar(&[file("k.pem", KEY)]);
    let statement = br#"{"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://slsa.dev/provenance/v0.2"}"#;
    // U3B-7: a list of all files is larger than the documents of the image.
    let files = format!(r#"{{"files":[{}""]}}"#, "\"usr/share/doc/a/copyright\",".repeat(50_000)).into_bytes();
    assert!(files.len() > 1024 * 1024);
    for statement in [&statement[..], &files] {
        attested(&layer, statement);
    }
}

fn attested(layer: &[u8], statement: &[u8]) {
    let (one, two) = (oci_manifest(&[layer]), oci_manifest(&[statement]));
    let members = |attestation: &[u8]| {
        vec![file("oci-layout", b"{\"imageLayoutVersion\":\"1.0.0\"}"), file("index.json", &index(&[&one, &two]))]
            .into_iter()
            .chain([blob(&one), blob(&two), blob(layer), blob(attestation)])
            .collect::<Vec<_>>()
    };
    let r = image(&tar(&members(statement)));
    assert!(complete(&r) && keys(&r).len() == 1, "{:?}", r.warnings);
}

/// Archives that nothing here opens are counted, not taken for data.
#[test]
fn archives_of_other_formats_are_counted() {
    let mut iso = vec![0; 40_000];
    iso[0x8001..0x8006].copy_from_slice(b"CD001");
    let cpio = [&b"070701"[..], &[b'0'; 104], b"k.pem\0"].concat();
    for (name, bytes) in [
        ("a.iso", &iso[..]),
        ("initrd", &cpio),
        ("a.rpm", b"\xed\xab\xee\xdb\x03\0"),
        ("a.squashfs", b"hsqs\x01\0"),
        ("a.snap", b"hsqs\x01\0"),
    ] {
        assert!(!complete(&run(name, bytes)), "{name}");
        assert!(!complete(&run("a.jar", &zip(&[(name, bytes)]))), "{name}");
    }
    // A number is not a cpio.
    assert!(complete(&run("n.txt", b"070701 is a number\n")));
}

// ------------------------------------------------------------------ bounds

fn quick(what: &str, work: impl FnOnce()) {
    let started = Instant::now();
    work();
    assert!(started.elapsed() < Duration::from_secs(20), "{what}: {:?}", started.elapsed());
}

/// Empty gzip members give no bytes, but take time: 40 KB of them, compressed
/// once more, is a few hundred bytes.
#[test]
fn empty_gzip_members_are_charged() {
    let many = gz(b"").repeat(199_990);
    let nested: Vec<(String, Vec<u8>)> = (0..30).map(|i| (format!("{i}.gz"), many.clone())).collect();
    let bytes = loose_zip(&[("a.zip".into(), loose_zip(&nested))]);
    assert!(bytes.len() < 200_000, "{}", bytes.len());
    quick("nested", || assert!(!complete(&run("a.zip", &bytes))));
    // A few, as `pigz` and `bgzip` make, are ordinary.
    let ordinary = [gz(&tar(&[file("k.pem", KEY)])), gz(b"").repeat(20)].concat();
    found_and_complete("a.tar.gz", &ordinary);
}

/// A zip whose members are compressed about 60:1 at most, and so regularly
/// that they compress again: each level of an archive stays under its cap.
fn loose_zip(members: &[(String, Vec<u8>)]) -> Vec<u8> {
    let (mut body, mut directory) = (Vec::new(), Vec::new());
    for (name, data) in members {
        let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        for chunk in data.chunks(960) {
            e.write_all(chunk).unwrap();
            e.flush().unwrap();
        }
        let packed = e.finish().unwrap();
        let (mut l, mut c) = (local(name, b""), central(name, b"", body.len()));
        for (h, at) in [(&mut l, 8), (&mut c, 10)] {
            h[at] = 8;
            h[at + 6..at + 10].copy_from_slice(&crc(data));
            h[at + 10..at + 14].copy_from_slice(&(packed.len() as u32).to_le_bytes());
            h[at + 14..at + 18].copy_from_slice(&(data.len() as u32).to_le_bytes());
        }
        body.extend([l, packed].concat());
        directory.extend(c);
    }
    let last = end(members.len() as u16, directory.len(), body.len());
    [body, directory, last].concat()
}

/// The ratios of nested archives do not multiply.
#[test]
fn what_comes_out_of_an_archive_is_bounded_by_its_own_size() {
    let source = b"x = 1\n".repeat(340_000);
    let inner: Vec<(String, Vec<u8>)> = (0..30).map(|i| (format!("{i}.py"), source.clone())).collect();
    let bytes = loose_zip(&[("a.zip".into(), loose_zip(&inner))]);
    assert!(bytes.len() < 50_000, "{}", bytes.len());
    quick("nested", || {
        let r = run("a.zip", &bytes);
        assert!(!complete(&r) && r.warnings.iter().any(|w| w.contains("over all levels")), "{:?}", r.warnings);
    });
}

/// Files, whiteouts and layers do not multiply.
#[test]
fn many_whiteouts_and_layers_are_quick() {
    // Below 40 directories, each of which every layer makes opaque.
    let below = |n: usize, name: &str| format!("{}{name}", "d/".repeat(n));
    let keys: Vec<Vec<u8>> = (0..10_000).map(|i| file(&below(40, &i.to_string()), KEY)).collect();
    let mut layers = vec![tar(&keys), tar(&[file("k.pem", KEY)])];
    for l in 0..900 {
        let opaque = (1..=40).map(|n| file(&below(n, ".wh..wh..opq"), b""));
        layers.push(tar(&opaque.chain([file(&format!("{l}"), b"x")]).collect::<Vec<_>>()));
    }
    let layers: Vec<&[u8]> = layers.iter().map(Vec::as_slice).collect();
    let bytes = tar(&oci(&layers));
    quick("whiteouts", || {
        let r = image(&bytes);
        assert_eq!(r.findings.iter().filter(|f| f.notes.iter().any(|n| n.contains("final file system"))).count(), 10_000);
        assert_eq!(r.findings.len(), 10_001);
    });
}

/// The end of a name says which rules read a member.
#[test]
fn a_long_name_keeps_the_rules_of_its_end() {
    let source = b"import hashlib\nhashlib.md5(b)\n";
    for name in [format!("{}/a.py", "d/".repeat(600)), format!("{}/{}.py", "d".repeat(600), "f".repeat(250))] {
        let bytes = zip(&[(&name, source)]);
        assert!(run("a.zip", &bytes).stats.incomplete_because().is_empty());
        for bytes in [zip(&[(&name.replace(".py", ".zip"), &bytes)]), bytes] {
            assert_eq!(run("a.zip", &bytes).findings.len(), 1, "{} bytes", name.len());
        }
    }
    // What is not kept is counted.
    for name in [format!("{}.py", "f".repeat(300)), "-----BEGIN x.py".into()] {
        assert!(!complete(&run("a.zip", &zip(&[(&name, source)]))));
    }
}

/// Every finding names its member: long names three archives deep made
/// hundreds of megabytes of report of a kilobyte of archive.
#[test]
fn the_bytes_of_the_findings_are_bounded_and_the_rest_is_counted() {
    let source = b"import hashlib\n".iter().copied().chain(b"hashlib.md5(b)\n".repeat(49_000)).collect::<Vec<u8>>();
    let bytes = [("c", "py"), ("b", "zip"), ("a", "zip")]
        .iter()
        .fold(source, |inner, (c, ext)| loose_zip(&[(format!("{}.{ext}", c.repeat(500)), inner)]));
    assert!(bytes.len() < 10_000, "{}", bytes.len());
    let r = run("a.zip", &bytes);
    let size: usize = r.findings.iter().map(|f| serde_json::to_vec(f).unwrap().len()).sum();
    assert!(!r.findings.is_empty() && size <= 4 * 1024 * 1024, "{size} of {}: {:?}", bytes.len(), r.warnings);
    assert!(!complete(&r), "{:?}", r.warnings);
    assert!(r.findings.iter().all(|f| f.location.path.len() <= 2000), "{}", r.findings[0].location.path.len());
}
