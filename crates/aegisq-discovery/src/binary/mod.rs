//! Artefact analysis: archives (JAR, WAR, EAR), executables (ELF, PE) and
//! container image layers, read in memory and bounded by [`Limits`].
//!
//! [`dispatch`] runs in `scan_bytes_in` before the binary-file early return:
//! it recognises an artefact by its magic bytes ([`sniff`]) and hands it to
//! its module. A module answers `None` when it does not handle the bytes, and
//! the file then takes the existing path (counted as a skipped binary file).
//!
//! | Module | Artefacts | Workstream |
//! |---|---|---|
//! | [`jar`] | zip archives: JAR, WAR, EAR | 07-01 |
//! | [`elf_pe`] | ELF and PE executables and libraries | 07-02 |
//! | [`oci`] | tar and gzip: OCI layouts, `docker save` images, layers | 07-03 |
//!
//! [`jar`] walks zip archives with the in-memory walker in `archive.rs`,
//! [`elf_pe`] reads executables, and [`oci`] walks tar streams and container
//! images (also from `aegisq scan --image`). Invariants every module keeps
//! (THREAT_MODEL T31, T32): nothing is extracted to disk and entry paths are
//! never used as file-system paths; symbolic links are recorded, never
//! followed, and a hard link only ever names a member of the same archive;
//! private keys and key stores are reported by header, magic or OID prefix
//! only, never decoded, decrypted or tried with passwords; evidence is a
//! member path and offset, never member bytes.

pub(crate) mod archive;
pub(crate) mod digest;
pub mod elf_pe;
pub mod jar;
pub mod limits;
mod names;
pub mod oci;

pub use limits::{Budget, LimitExceeded, Limits};

use crate::ScanStats;
use aegisq_core::Finding;
use time::OffsetDateTime;

/// An artefact format, recognised by its magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ArtefactKind {
    /// A zip archive (local file header `PK\x03\x04`): JAR, WAR, EAR.
    Zip,
    /// An ELF object (`\x7fELF`).
    Elf,
    /// A PE image: an `MZ` header whose `e_lfanew` points at `PE\0\0`.
    Pe,
    /// A tar archive: `ustar` at offset 257 (POSIX, GNU), or a first header
    /// that holds its own checksum (v7).
    Tar,
    /// A gzip stream (`\x1f\x8b` and method 8, deflate).
    Gzip,
}

impl ArtefactKind {
    pub fn label(self) -> &'static str {
        match self {
            ArtefactKind::Zip => "zip",
            ArtefactKind::Elf => "elf",
            ArtefactKind::Pe => "pe",
            ArtefactKind::Tar => "tar",
            ArtefactKind::Gzip => "gzip",
        }
    }

    /// Whether a file of this kind is read past the text size cap (up to
    /// [`Limits::max_artefact_bytes`]). Each module turns this on once it
    /// handles its format; until then such files stay skipped as too large.
    pub fn reads_large_files(self) -> bool {
        match self {
            ArtefactKind::Zip => jar::READS_LARGE_FILES,
            ArtefactKind::Elf | ArtefactKind::Pe => elf_pe::READS_LARGE_FILES,
            ArtefactKind::Tar | ArtefactKind::Gzip => oci::READS_LARGE_FILES,
        }
    }

    /// Whether any kind is read past the text size cap. The scan reads a
    /// large file's header only when this is true.
    pub fn any_reads_large_files() -> bool {
        [ArtefactKind::Zip, ArtefactKind::Elf, ArtefactKind::Pe, ArtefactKind::Tar, ArtefactKind::Gzip]
            .into_iter()
            .any(ArtefactKind::reads_large_files)
    }
}

/// How many leading bytes [`sniff`] looks at, but for the header of a PE file:
/// that is looked for where the file says. Of a file over the size limit for
/// text only these bytes are looked at, so one with that header behind them is
/// counted as too large.
pub const SNIFF_BYTES: usize = 4096;

/// Recognise an artefact from its leading bytes ([`SNIFF_BYTES`]). Text rarely
/// matches: the zip, ELF and gzip magics start with a byte that is not
/// printable text, a PE needs its header structure, and a tar needs `ustar` at
/// offset 257 or the checksum of a header. A module still checks its format
/// before it handles the bytes, and answers `None` otherwise.
pub fn sniff(bytes: &[u8]) -> Option<ArtefactKind> {
    let head = &bytes[..bytes.len().min(SNIFF_BYTES)];
    if head.starts_with(b"PK\x03\x04") {
        return Some(ArtefactKind::Zip);
    }
    if head.starts_with(b"\x7fELF") {
        return Some(ArtefactKind::Elf);
    }
    if head.starts_with(&[0x1f, 0x8b, 0x08]) {
        return Some(ArtefactKind::Gzip);
    }
    if head.starts_with(b"MZ") && head.len() >= 0x40 {
        let lfanew = u32::from_le_bytes([head[0x3c], head[0x3d], head[0x3e], head[0x3f]]) as usize;
        if lfanew >= 0x40 && bytes.get(lfanew..lfanew.saturating_add(4)) == Some(b"PE\0\0".as_slice()) {
            return Some(ArtefactKind::Pe);
        }
    }
    if head.get(257..262) == Some(b"ustar".as_slice()) || oci::is_tar_header(head) {
        return Some(ArtefactKind::Tar);
    }
    None
}

/// State shared by every file of one scan: the reference time, whether
/// syntax analysis runs and `aegisq:ignore` comments are honoured, the
/// [`Budget`], the nesting depth of the bytes being scanned (0 for a file on
/// disk) and warnings for the scan result.
///
/// An archive walker scans a member by calling `crate::scan_bytes_in` with
/// `depth` raised by one (after [`Budget::check_depth`]), so members get the
/// same rules as files on disk. `scan` applies suppressions to a file's own
/// text only, so a walker applies them to each text member
/// (`crate::suppress::apply`) when `honor_suppressions` is set.
#[derive(Debug, Clone)]
pub struct Session {
    pub now: OffsetDateTime,
    pub syntax: bool,
    pub honor_suppressions: bool,
    /// Read Terraform state (`*.tfstate`) through the KMS allow-list
    /// (`--include-tfstate`); off by default, when state files are skipped.
    pub include_tfstate: bool,
    pub budget: Budget,
    pub depth: u32,
    /// Files and members recognised as artefacts by [`sniff`].
    pub recognised: usize,
    /// Files and members an artefact module handled (returned findings for).
    pub handled: usize,
    pub warnings: Vec<String>,
    /// Members, layers and parts of artefacts that were not analysed:
    /// skipped, unreadable, encrypted, over a cap, or left after a limit
    /// stopped the walk (DA-6). Each also has a warning, except those past
    /// an archive's warning cap. A scan with any is incomplete
    /// ([`crate::ScanStats::artefact_parts_not_analysed`]).
    pub not_analysed: usize,
    /// Findings past a cap ([`Limits::max_findings_per_artefact`],
    /// [`Limits::max_findings`]), which were dropped; counted in
    /// `not_analysed` too.
    pub unreported: usize,
    /// Bytes that the findings and AI assets kept from this top-level file
    /// take in a report ([`Limits::max_finding_bytes_per_artefact`]).
    pub weighed: usize,
    /// As `weighed`, for those that [`Self::report`] kept in the scan.
    pub reported: usize,
    /// The artefact being scanned is at its cap on findings: more of it would
    /// be scanned for nothing, and its walkers only count what is left.
    pub full: bool,
    /// How many zip archives the bytes being scanned stand in front of.
    pub prefixes: u32,
    /// A file on disk larger than this is not read as text (an artefact is
    /// read past it, and may turn out not to be one).
    pub max_text_bytes: u64,
    /// Run the AI rules ([`crate::ai`], `aegisq scan --ai`): off unless set.
    pub ai: bool,
    /// AI assets found so far, files and archive members alike; the caller
    /// drains them as it drains `warnings`.
    pub ai_assets: Vec<aegisq_core::AiAsset>,
    /// The process that parses source code, or `None` to parse in this one.
    #[cfg(feature = "ast")]
    pub parser: Option<crate::ast::process::Parser>,
}

impl Session {
    /// A session that does not apply suppressions (set `honor_suppressions`
    /// to change that), at depth 0 with an empty budget.
    pub fn new(now: OffsetDateTime, syntax: bool, limits: Limits) -> Self {
        Session {
            now,
            syntax,
            honor_suppressions: false,
            include_tfstate: false,
            budget: Budget::new(limits),
            depth: 0,
            recognised: 0,
            handled: 0,
            warnings: Vec::new(),
            not_analysed: 0,
            unreported: 0,
            weighed: 0,
            reported: 0,
            full: false,
            prefixes: 0,
            max_text_bytes: limits.max_text_member_bytes,
            ai: false,
            ai_assets: Vec::new(),
            #[cfg(feature = "ast")]
            parser: None,
        }
    }

    /// The state of a scan with `opts`.
    pub fn for_scan(opts: &crate::ScanOptions) -> Self {
        #[cfg_attr(not(feature = "ast"), allow(unused_mut))]
        let mut session = Session::new(opts.now, opts.syntax_analysis, opts.limits);
        #[cfg(feature = "ast")]
        {
            session.parser = opts.parser.clone().map(|(program, args)| crate::ast::process::Parser::new(program, args));
        }
        session
    }

    /// Record a warning about `rel_path` (a path, or `archive!member`).
    pub fn warn(&mut self, rel_path: &str, message: impl std::fmt::Display) {
        self.warnings.push(format!("{rel_path}: {message}"));
    }

    /// Record that `count` members or parts of the artefact `rel_path`
    /// were not analysed, with a warning saying why. Every reader reports
    /// content it did not analyse here, never through [`Self::warn`] alone,
    /// so that the scan reads as incomplete (DA-6).
    pub fn not_analysed(&mut self, rel_path: &str, count: usize, message: impl std::fmt::Display) {
        self.not_analysed += count;
        self.warn(rel_path, message);
    }

    /// Cut `list` at `max` items; what is dropped is counted as not analysed.
    /// The caller warns once, with [`Self::warn_unreported`].
    pub(crate) fn cap<T>(&mut self, list: &mut Vec<T>, max: usize) {
        let over = list.len().saturating_sub(max);
        if over > 0 {
            list.truncate(max);
            self.not_analysed += over;
            self.unreported += over;
        }
    }

    /// Append what was found in one part of an artefact to what was found in
    /// the others, up to [`Limits::max_findings_per_artefact`].
    pub(crate) fn keep<T>(&mut self, out: &mut Vec<T>, mut found: Vec<T>) {
        let max = self.budget.limits().max_findings_per_artefact;
        self.full |= found.len() > max.saturating_sub(out.len());
        self.cap(&mut found, max.saturating_sub(out.len()));
        out.append(&mut found);
    }

    /// Cut `list` where it takes more than the bytes that findings may take
    /// in a report, of which `mark` were used before it; what is dropped is
    /// counted. [`Self::weighed`] is then what is used with it, so that a
    /// nested archive's findings, weighed on their own, do not count twice.
    pub(crate) fn weigh<T: serde::Serialize>(&mut self, list: &mut Vec<T>, mark: usize) {
        let (kept, used) = fitting(list, self.budget.max_finding_bytes().saturating_sub(mark));
        self.full |= kept < list.len();
        self.cap(list, kept);
        self.weighed = mark + used;
    }

    /// [`Self::keep`] after [`Self::weigh`].
    pub(crate) fn keep_weighed<T: serde::Serialize>(&mut self, out: &mut Vec<T>, mut found: Vec<T>, mark: usize) {
        self.weigh(&mut found, mark);
        self.keep(out, found);
    }

    /// Append the findings of the file `rel_path` to those of the scan, up to
    /// [`Limits::max_findings_per_artefact`] for the file and
    /// [`Limits::max_findings`] for the scan, and to as many bytes of them as
    /// [`Limits::max_finding_bytes_per_artefact`] and
    /// [`Limits::max_finding_bytes`] allow: every source of findings comes
    /// through here.
    pub(crate) fn report<T: serde::Serialize>(&mut self, rel_path: &str, out: &mut Vec<T>, mut found: Vec<T>) {
        let limits = *self.budget.limits();
        let before = self.unreported;
        self.cap(&mut found, limits.max_findings_per_artefact);
        let (kept, _) = fitting(&found, limits.max_finding_bytes_per_artefact);
        self.cap(&mut found, kept);
        self.warn_unreported(rel_path, before);
        let (before, full) = (self.unreported, out.len() >= limits.max_findings || self.reported >= limits.max_finding_bytes);
        self.cap(&mut found, limits.max_findings.saturating_sub(out.len()));
        let (kept, used) = fitting(&found, limits.max_finding_bytes.saturating_sub(self.reported));
        if kept < found.len() {
            // Nothing more is taken, however small.
            self.reported = limits.max_finding_bytes;
        } else {
            self.reported += used;
        }
        self.cap(&mut found, kept);
        if self.unreported > before && !full {
            self.warn(
                rel_path,
                format_args!(
                    "stopped: more than {} findings, or {} bytes of them, in this scan; those past the cap are counted, not reported",
                    limits.max_findings, limits.max_finding_bytes
                ),
            );
        }
        out.append(&mut found);
    }

    /// Warn about findings dropped since `before` ([`Self::unreported`]).
    pub(crate) fn warn_unreported(&mut self, rel_path: &str, before: usize) {
        let dropped = self.unreported - before;
        if dropped > 0 {
            let max = self.budget.limits().max_findings_per_artefact;
            let bytes = self.budget.max_finding_bytes();
            self.warn(rel_path, format_args!("stopped: more than {max} findings, or {bytes} bytes of them; {dropped} are not reported"));
        }
    }
}

/// How many of `list` fit in `max` bytes of a JSON report, and how many bytes
/// those take.
fn fitting<T: serde::Serialize>(list: &[T], max: usize) -> (usize, usize) {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut used = 0usize;
    for (i, item) in list.iter().enumerate() {
        let mut count = Count(0);
        // Counting cannot fail, and what cannot be written takes no space.
        let _ = serde_json::to_writer(&mut count, item);
        if used + count.0 > max {
            return (i, used);
        }
        used += count.0;
    }
    (list.len(), used)
}

/// Findings from an artefact or KMS module, with the `by_kind` label the
/// file counts under.
#[derive(Debug)]
pub struct Scanned {
    pub kind: &'static str,
    pub findings: Vec<Finding>,
}

/// Hand an artefact to its module. `None` means the bytes are not an
/// artefact, or their module does not handle them: the caller goes on as for
/// any other file. A file on disk (depth 0) starts a new entry count.
///
/// Whatever the first bytes say, a zip archive that its readers find from the
/// end of the file is read too: here, in `elf_pe` and `oci` for the formats
/// they read, and through [`scan_behind`] for the rest.
pub fn dispatch(rel_path: &str, bytes: &[u8], stats: &mut ScanStats, session: &mut Session) -> Option<Scanned> {
    let kind = sniff(bytes)
        .or_else(|| oci::starts_with_zeros(bytes).then_some(ArtefactKind::Tar))
        .or_else(|| archive::holds_zip(bytes).then_some(ArtefactKind::Zip))?;
    session.recognised += 1;
    start_artefact(bytes, session);
    let counted = session.not_analysed;
    let mut scanned = match kind {
        ArtefactKind::Zip => jar::scan(rel_path, bytes, stats, session),
        ArtefactKind::Elf | ArtefactKind::Pe => elf_pe::scan(kind, rel_path, bytes, stats, session),
        ArtefactKind::Tar | ArtefactKind::Gzip => oci::scan(kind, rel_path, bytes, stats, session),
    };
    if scanned.is_none() && kind != ArtefactKind::Zip && archive::holds_zip(bytes) {
        // What only starts like another format is counted, and still read.
        if session.not_analysed == counted {
            session.not_analysed(rel_path, 1, "what comes before the zip archive in it was searched for PEM headers only");
        }
        let claimed = archive::Claimed { end: bytes.len(), searched: true };
        scanned = jar::scan_behind(rel_path, bytes, claimed, stats, session);
        if let Some(scanned) = &mut scanned {
            let pem = elf_pe::pem_in_binary(rel_path, bytes, session);
            session.keep(&mut scanned.findings, pem);
        }
    }
    if scanned.is_some() {
        session.handled += 1;
    }
    scanned
}

/// Whether [`dispatch`] takes `bytes` for an artefact.
pub(crate) fn is_artefact(bytes: &[u8]) -> bool {
    sniff(bytes).is_some() || oci::starts_with_zeros(bytes) || archive::holds_zip(bytes)
}

/// Start the counts of a top-level file, if `bytes` are one.
fn start_artefact(bytes: &[u8], session: &mut Session) {
    if session.depth == 0 && session.prefixes == 0 {
        session.budget.start_artefact_of(bytes.len() as u64);
        session.weighed = 0;
        session.full = false;
    }
}

/// Read what is left of a file or member of which another reader has read what
/// `claimed` says: a zip archive, which its readers find from the end of the
/// file, or data that is counted.
pub(crate) fn scan_behind(
    rel_path: &str,
    bytes: &[u8],
    claimed: archive::Claimed,
    stats: &mut ScanStats,
    session: &mut Session,
    out: &mut Vec<Finding>,
) {
    if !archive::holds_zip(bytes) {
        let rest = &bytes[claimed.end..];
        if rest.iter().any(|&b| b != 0) {
            session.not_analysed(rel_path, 1, format_args!("{} bytes after what was recognised were not analysed", rest.len()));
        }
        return;
    }
    session.recognised += 1;
    start_artefact(bytes, session);
    if let Some(found) = jar::scan_behind(rel_path, bytes, claimed, stats, session) {
        session.handled += 1;
        session.keep(out, found.findings);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A minimal PE header: `MZ`, `e_lfanew` = 0x40, `PE\0\0` there.
    pub(crate) fn pe_header() -> Vec<u8> {
        let mut b = vec![0u8; 0x80];
        b[..2].copy_from_slice(b"MZ");
        b[0x3c] = 0x40;
        b[0x40..0x44].copy_from_slice(b"PE\0\0");
        b
    }

    pub(crate) fn tar_header() -> Vec<u8> {
        let mut b = vec![0u8; 512];
        b[..5].copy_from_slice(b"a.txt");
        b[257..263].copy_from_slice(b"ustar\0");
        b
    }

    #[test]
    fn sniffs_each_kind_by_magic() {
        assert_eq!(sniff(b"PK\x03\x04\x14\0\0\0"), Some(ArtefactKind::Zip));
        assert_eq!(sniff(b"\x7fELF\x02\x01\x01\0"), Some(ArtefactKind::Elf));
        assert_eq!(sniff(&pe_header()), Some(ArtefactKind::Pe));
        // XR-2: the header is where the file says, however far that is.
        for at in [0x1000 - 2, 0x1000, 0x9000] {
            let mut far = pe_header();
            far.resize(at, 0);
            far[0x3c..0x40].copy_from_slice(&u32::try_from(at).unwrap().to_le_bytes());
            assert_eq!(sniff(&far), None);
            far.extend_from_slice(b"PE\0\0");
            assert_eq!(sniff(&far), Some(ArtefactKind::Pe), "{at:#x}");
        }
        assert_eq!(sniff(&tar_header()), Some(ArtefactKind::Tar));
        assert_eq!(sniff(&[0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0]), Some(ArtefactKind::Gzip));
    }

    #[test]
    fn text_and_truncated_headers_are_not_artefacts() {
        for text in [
            &b"MZ is a DOS header, PK starts a zip, and ELF is a format\n"[..],
            b"PK\x03",
            b"\x7fEL",
            b"MZ",
            b"",
            b"-----BEGIN CERTIFICATE-----\n",
        ] {
            assert_eq!(sniff(text), None, "{:?}", String::from_utf8_lossy(text));
        }
        // An MZ header whose e_lfanew points past the end, into the header,
        // or at something other than PE\0\0.
        let mut pe = pe_header();
        pe[0x3c] = 0xff;
        assert_eq!(sniff(&pe), None);
        let mut pe = pe_header();
        pe[0x3c] = 0x00;
        assert_eq!(sniff(&pe), None);
        let mut pe = pe_header();
        pe[0x42] = b'X';
        assert_eq!(sniff(&pe), None);
        let mut pe = pe_header();
        pe[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(sniff(&pe), None, "no overflow");
    }

    #[test]
    fn bare_headers_are_unreadable_and_not_handled() {
        let mut stats = ScanStats::default();
        let mut session = Session::new(OffsetDateTime::UNIX_EPOCH, false, Limits::default());
        for bytes in [b"\x7fELF\x02\x01\x01\0".to_vec(), pe_header(), tar_header(), vec![0x1f, 0x8b, 8, 0]] {
            assert!(dispatch("a.bin", &bytes, &mut stats, &mut session).is_none());
        }
        assert_eq!(session.recognised, 4);
        assert_eq!(session.handled, 0);
        // elf_pe (07-02) parses ELF and PE, oci (07-03) tar and gzip: these
        // bare headers are unreadable (the tar header has no checksum).
        assert_eq!(session.warnings.len(), 4, "{:?}", session.warnings);
        assert!(session.warnings.iter().all(|w| w.starts_with("a.bin: not a readable ")), "{:?}", session.warnings);
        assert!(session.warnings[2].starts_with("a.bin: not a readable tar archive"), "{:?}", session.warnings);
        assert!(session.warnings[3].starts_with("a.bin: not a readable gzip stream"), "{:?}", session.warnings);
        assert!(ArtefactKind::Elf.reads_large_files() && ArtefactKind::Pe.reads_large_files());
        assert!(ArtefactKind::Tar.reads_large_files() && ArtefactKind::Gzip.reads_large_files());
    }

    #[test]
    fn tar_and_gzip_archives_are_handled() {
        let mut stats = ScanStats::default();
        let mut session = Session::new(OffsetDateTime::UNIX_EPOCH, false, Limits::default());
        let tar = oci::tests::tar_of(&[("a.txt", oci::tests::E::File(b"hello"))]);
        assert_eq!(dispatch("a.tar", &tar, &mut stats, &mut session).expect("handled").kind, "tar");
        let gz = oci::tests::gz(&tar);
        assert_eq!(dispatch("a.tar.gz", &gz, &mut stats, &mut session).expect("handled").kind, "gzip");
        assert_eq!(dispatch("i.tar", &oci::tests::oci_tar(&[gz]), &mut stats, &mut session).expect("handled").kind, "image");
        assert_eq!(session.handled, 3);
        assert!(session.warnings.is_empty(), "{:?}", session.warnings);
    }

    #[test]
    fn zip_archives_are_handled_and_unreadable_ones_are_warned_about() {
        let mut stats = ScanStats::default();
        let mut session = Session::new(OffsetDateTime::UNIX_EPOCH, false, Limits::default());
        let zip = archive::tests::zip_of(&[("a.txt", b"hello", true)]);
        let found = dispatch("a.jar", &zip, &mut stats, &mut session).expect("handled");
        assert_eq!(found.kind, "zip");
        assert_eq!(session.handled, 1);
        assert!(dispatch("b.jar", b"PK\x03\x04\x14\0\0\0", &mut stats, &mut session).is_none());
        assert_eq!(session.recognised, 2);
        assert_eq!(session.handled, 1);
        assert_eq!(session.warnings.len(), 1, "{:?}", session.warnings);
        assert!(session.warnings[0].starts_with("b.jar: not a readable zip archive"));
        assert!(ArtefactKind::Zip.reads_large_files());
    }

    /// The scaffold's dependencies build with the features chosen in the
    /// workspace Cargo.toml (pure Rust; deflate through miniz_oxide).
    #[test]
    fn artefact_dependencies_build_with_their_pure_rust_features() {
        use std::io::{Read, Write};

        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"hello").unwrap();
        let gz = gz.finish().unwrap();
        assert_eq!(sniff(&gz), Some(ArtefactKind::Gzip));
        let mut out = String::new();
        flate2::read::GzDecoder::new(gz.as_slice()).read_to_string(&mut out).unwrap();
        assert_eq!(out, "hello");

        let mut zw = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let deflated = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        zw.start_file("a.txt", deflated).unwrap();
        zw.write_all(&[b'a'; 1000]).unwrap();
        let bytes = zw.finish().unwrap().into_inner();
        assert_eq!(sniff(&bytes), Some(ArtefactKind::Zip));
        let mut za = zip::ZipArchive::new(std::io::Cursor::new(bytes.as_slice())).unwrap();
        let mut member = za.by_index(0).unwrap();
        assert_eq!(member.compression(), zip::CompressionMethod::Deflated);
        let mut text = Vec::new();
        member.read_to_end(&mut text).unwrap();
        assert_eq!(text, vec![b'a'; 1000]);

        let mut tb = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_ustar();
        header.set_size(2);
        header.set_cksum();
        tb.append_data(&mut header, "a.txt", &b"hi"[..]).unwrap();
        let bytes = tb.into_inner().unwrap();
        assert_eq!(sniff(&bytes), Some(ArtefactKind::Tar));
        let mut ta = tar::Archive::new(bytes.as_slice());
        assert_eq!(ta.entries().unwrap().count(), 1);

        assert_eq!(object::FileKind::parse(&b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0"[..]).unwrap(), object::FileKind::Elf64);
        assert!(object::FileKind::parse(&b"not an object"[..]).is_err());

        let body: hcl::Body = hcl::from_str("resource \"aws_kms_key\" \"k\" {\n  key_spec = \"RSA_2048\"\n}\n").unwrap();
        assert_eq!(body.blocks().count(), 1);
    }
}
