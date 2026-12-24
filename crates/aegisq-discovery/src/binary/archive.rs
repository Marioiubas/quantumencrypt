//! An in-memory walker over zip archives (JAR, WAR, EAR), bounded by
//! [`Limits`](super::Limits) (THREAT_MODEL T31).
//!
//! The archive's bytes are already in memory. The walker reads the central
//! directory one entry at a time (`zip`'s `ZipIterable`, so memory does not
//! grow with the entry count) and inflates each member into a buffer, charging
//! the scan's [`Budget`](super::Budget) as it goes:
//! - every entry, directories included, is charged against the entry cap
//!   before it is looked at; past the cap the walk stops;
//! - every chunk inflated is charged against the scan's decompressed-byte cap
//!   (past it the walk stops) and checked against the 100:1 ratio of the
//!   member's declared compressed size (past it the member is skipped), so a
//!   bomb is abandoned while it inflates, not after;
//! - a member is read up to the text-member cap, or up to the artefact cap
//!   when its first bytes are a zip's (a nested archive).
//!
//! Nothing is extracted. An entry's name is only ever a label in findings and
//! warnings (`app.jar!BOOT-INF/lib/x.jar!a/B.class`), with control characters
//! replaced and its length capped; it is never joined to a file-system path.
//! Encrypted members are skipped: nothing is decrypted or tried with a
//! password.
//!
//! What Java or a zip program could read from the bytes is read or counted
//! as not analysed: an entry with data under a directory's name or a symbolic
//! link's mode is read as a file (the link is not resolved), and local
//! entries that the central directory does not list, entries that share
//! their bytes with another (as in a zip bomb of overlapping files) and data
//! before the first entry or after the end record are counted.

use super::Session;
use std::collections::BTreeMap;
use std::fmt::Display;
use std::io::{self, Cursor, Read};
use std::ops::Range;
use zip::unstable::read::ZipIterable;

/// Inflate this many bytes at a time between budget checks.
const CHUNK: usize = 64 * 1024;

/// An entry name longer than this is cut in labels.
pub(crate) const MAX_NAME_BYTES: usize = 512;

/// Warnings kept per archive, those about its members and nested archives
/// included; the rest are summarised in one line, so a crafted archive cannot
/// flood the report.
pub(crate) const MAX_WARNINGS_PER_ARCHIVE: usize = 16;

/// A member read into memory.
pub(crate) struct Member {
    /// `archive!name`: the label used in findings and warnings.
    pub label: String,
    pub bytes: Vec<u8>,
}

/// Warnings about one archive, capped at [`MAX_WARNINGS_PER_ARCHIVE`].
#[derive(Default)]
pub(crate) struct Warnings {
    emitted: usize,
    dropped: usize,
}

impl Warnings {
    /// A warning that changes nothing about what was analysed.
    pub(crate) fn warn(&mut self, session: &mut Session, label: &str, message: impl Display) {
        if self.emitted < MAX_WARNINGS_PER_ARCHIVE {
            self.emitted += 1;
            session.warn(label, message);
        } else {
            self.dropped += 1;
        }
    }

    /// `count` members or parts not analysed, with a warning saying why: the
    /// count is kept in full even past the warning cap (DA-6).
    pub(crate) fn skip(&mut self, session: &mut Session, label: &str, count: usize, message: impl Display) {
        session.not_analysed += count;
        self.warn(session, label, message);
    }

    /// Put the warnings given since there were `from` of them (a member's
    /// scan gives its own) under this archive's cap.
    pub(crate) fn absorb(&mut self, session: &mut Session, from: usize) {
        let new = session.warnings.len().saturating_sub(from);
        let kept = new.min(MAX_WARNINGS_PER_ARCHIVE - self.emitted);
        session.warnings.truncate(from + kept);
        self.emitted += kept;
        self.dropped += new - kept;
    }

    pub(crate) fn finish(self, session: &mut Session, archive: &str) {
        if self.dropped > 0 {
            session.warn(archive, format!("{} more warnings about this archive not shown", self.dropped));
        }
    }
}

/// Why a member was not read.
enum Unread {
    /// Skip this member and go on with the next.
    Member(String),
    /// Stop reading this archive.
    Archive(String),
}

/// Characters a member's name may not bring into a label: control characters,
/// the invisible and bidirectional format characters that reorder or hide
/// text, the `!` that separates an archive from its member (so that a name
/// cannot pass for a member of another archive or layer), and the backtick
/// that ends a code span in a Markdown report.
pub(crate) fn unprintable(c: char) -> bool {
    c.is_control()
        || matches!(c, '!' | '`' | '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{feff}')
        || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{e0000}'..='\u{e007f}')
}

/// `archive!name`, with [`unprintable`] characters in the name replaced by
/// `?` and the name cut at [`MAX_NAME_BYTES`]. Of a name that holds a PEM
/// header (a crafted archive can give a file's content as a long name), only
/// what comes before the header is kept.
pub(crate) fn member_label(archive: &str, raw_name: &[u8]) -> String {
    let name = String::from_utf8_lossy(raw_name);
    let name = name.split_once("-----BEGIN ").map_or(name.clone(), |(before, _)| format!("{before}(PEM text)").into());
    let mut out = String::with_capacity(archive.len() + 1 + name.len().min(MAX_NAME_BYTES));
    out.push_str(archive);
    out.push('!');
    let mut used = 0;
    for c in name.chars() {
        if used + c.len_utf8() > MAX_NAME_BYTES {
            out.push_str("...");
            break;
        }
        used += c.len_utf8();
        out.push(if unprintable(c) { '?' } else { c });
    }
    out
}

/// An error of the operating system (opening or reading a file), as one line
/// of at most 160 bytes without control characters. Never for a parser's
/// error, which may quote the bytes it read: those are private keys where an
/// archive's header lies about a size. See [`read_error`].
pub(crate) fn clean(e: impl Display) -> String {
    const MAX: usize = 160;
    let s: String = e.to_string().chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    if s.len() <= MAX {
        return s;
    }
    let mut cut = MAX - 3;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s[..cut].to_string() + "..."
}

/// An error whose text is known here, for [`read_error`].
#[derive(Debug)]
struct Fixed(&'static str);

impl std::fmt::Display for Fixed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Fixed {}

/// An I/O error with the text `why`, which [`read_error`] gives back.
pub(crate) fn fixed(why: &'static str) -> io::Error {
    io::Error::other(Fixed(why))
}

/// What to say of an error from reading compressed or archived data: one of
/// a few fixed texts, never the decoder's own.
pub(crate) fn read_error(e: &io::Error) -> &'static str {
    if let Some(Fixed(why)) = e.get_ref().and_then(|e| e.downcast_ref()) {
        return why;
    }
    match e.kind() {
        io::ErrorKind::UnexpectedEof => "the data ends early",
        _ => "the compressed data is corrupt",
    }
}

/// As [`read_error`], for the zip reader.
fn zip_error(e: &zip::result::ZipError) -> &'static str {
    use zip::result::ZipError as E;
    match e {
        E::Io(e) => read_error(e),
        E::InvalidArchive(_) => "invalid zip structure",
        E::UnsupportedArchive(_) => "a zip feature that is not supported",
        E::CompressionMethodNotSupported(_) => "a compression method that is not supported",
        _ => "not readable",
    }
}

fn u16_at(b: &[u8], at: usize) -> Option<usize> {
    b.get(at..at.checked_add(2)?).map(|b| usize::from(u16::from_le_bytes([b[0], b[1]])))
}

fn u32_at(b: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?)).ok()
}

/// The end-of-central-directory record nearest the end whose comment fits,
/// and where the comment ends.
fn end_record(bytes: &[u8]) -> Option<Range<usize>> {
    let from = bytes.len().saturating_sub(22 + usize::from(u16::MAX));
    let at = |i: &usize| bytes[*i..].starts_with(b"PK\x05\x06").then(|| Some(*i..*i + 22 + u16_at(bytes, i + 20)?)).flatten();
    (from..bytes.len().saturating_sub(21)).rev().filter_map(|i| at(&i)).find(|r| r.end <= bytes.len())
}

/// Whether a zip archive ends where `bytes` ends, whatever comes before it: a
/// JAR behind a start script or an executable, which Java runs as a JAR.
pub(crate) fn ends_with_zip(bytes: &[u8]) -> bool {
    let Some(end) = end_record(bytes).filter(|r| r.end == bytes.len()) else { return false };
    let directory = u32_at(bytes, end.start + 12).and_then(|size| end.start.checked_sub(size));
    directory.is_some_and(|at| bytes[at..].starts_with(b"PK\x01\x02"))
        || end.start.checked_sub(20).is_some_and(|at| bytes[at..].starts_with(b"PK\x06\x07"))
}

/// The bytes of `bytes` that listed entries take: each from its local header
/// to the end of its data.
#[derive(Default)]
struct Taken(BTreeMap<usize, usize>);

impl Taken {
    /// Take the entry whose local header is at `start`. `false`: another
    /// entry has some of its bytes.
    fn take(&mut self, bytes: &[u8], start: u64, compressed: u64) -> bool {
        let Ok(start) = usize::try_from(start) else { return true };
        // An entry without a local header cannot be read, and says so.
        let Some(names) = bytes.get(start..).filter(|b| b.starts_with(b"PK\x03\x04")).and_then(|b| Some(u16_at(b, 26)? + u16_at(b, 28)?))
        else {
            return true;
        };
        let end =
            usize::try_from(compressed).ok().and_then(|n| n.checked_add(start + 30 + names)).map_or(bytes.len(), |e| e.min(bytes.len()));
        let before = self.0.range(..end).next_back();
        if before.is_some_and(|(_, &e)| e > start) {
            return false;
        }
        self.0.insert(start, end);
        true
    }

    /// How many local entries lie outside what was taken.
    fn unlisted(&self, bytes: &[u8]) -> usize {
        let mut at = 0;
        let mut n = 0;
        let ends = std::iter::once((bytes.len(), bytes.len()));
        for (start, end) in self.0.iter().map(|(&s, &e)| (s, e)).chain(ends) {
            n += bytes[at..start].windows(4).filter(|w| w == b"PK\x03\x04").count();
            at = end;
        }
        n
    }
}

/// Inflate one member, charging the scan's budget chunk by chunk.
fn read_member(reader: &mut impl Read, compressed: u64, session: &mut Session) -> Result<Vec<u8>, Unread> {
    let limits = *session.budget.limits();
    let mut cap = limits.max_text_member_bytes;
    let mut out = Vec::new();
    let mut chunk = vec![0u8; CHUNK];
    loop {
        let n = match reader.read(&mut chunk) {
            Ok(0) => return Ok(out),
            Ok(n) => n,
            Err(e) => return Err(Unread::Member(format!("skipped a member: {}", read_error(&e)))),
        };
        session.budget.charge_bytes(n as u64).map_err(|e| Unread::Archive(e.to_string()))?;
        out.extend_from_slice(&chunk[..n]);
        let total = out.len() as u64;
        session.budget.check_ratio(compressed, total).map_err(|e| Unread::Member(e.to_string()))?;
        if total > cap && super::sniff(&out).is_some() {
            // A nested archive or an executable is read like one on disk.
            cap = limits.max_artefact_bytes;
        }
        if total > cap {
            return Err(Unread::Member(super::LimitExceeded::Size { limit: cap, size: total }.to_string()));
        }
    }
}

/// Walk the zip archive `bytes`, labelled `archive`, and hand each member
/// read in full to `visit`. Reaching a cap, a corrupt member or an encrypted
/// one is a warning. `prefix_read`: the caller scans what comes before the
/// first entry. `Err` means the bytes are not a readable zip archive (nothing
/// was visited).
pub(crate) fn walk_zip(
    archive: &str,
    bytes: &[u8],
    prefix_read: bool,
    session: &mut Session,
    visit: &mut dyn FnMut(Member, &mut Session),
) -> Result<(), String> {
    let mut zip = ZipIterable::try_new(Cursor::new(bytes), zip::read::Config::default()).map_err(|e| zip_error(&e).to_string())?;
    let mut warnings = Warnings::default();
    let mut taken = Taken::default();
    let mut all = true;
    let files = zip.files().map_err(|e| zip_error(&e).to_string())?;
    while let Some(entry) = files.next() {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                warnings.skip(session, archive, 1, format!("stopped: unreadable central directory entry: {}", zip_error(&e)));
                all = false;
                break;
            }
        };
        if let Err(e) = session.budget.charge_entry() {
            warnings.skip(session, archive, 1, e);
            all = false;
            break;
        }
        // Java gives the data of an entry under any name and mode. (A
        // directory's entry may hold an empty deflate stream, two bytes.)
        let name = entry.name_raw();
        let name = &name[..name.iter().rposition(|b| !b"/\\".contains(b)).map_or(0, |i| i + 1)];
        let label = member_label(archive, name);
        if !taken.take(bytes, entry.header_start(), entry.compressed_size()) {
            warnings.skip(session, &label, 1, "skipped a member that shares its bytes with another");
            continue;
        }
        if entry.is_dir() && entry.size() == 0 && entry.compressed_size() <= 2 {
            continue;
        }
        if entry.encrypted() {
            warnings.skip(session, &label, 1, "skipped an encrypted member: AegisQ never decrypts or tries passwords");
            continue;
        }
        let max = session.budget.limits().max_artefact_bytes;
        if entry.size() > max {
            warnings.skip(session, &label, 1, super::LimitExceeded::Size { limit: max, size: entry.size() });
            continue;
        }
        let compressed = entry.compressed_size();
        let mut reader = match entry.with_reader(files.reader_mut(), zip::ZipReadOptions::new()) {
            Ok(r) => r,
            Err(e) => {
                warnings.skip(session, &label, 1, format!("skipped a member: {}", zip_error(&e)));
                continue;
            }
        };
        match read_member(&mut reader, compressed, session) {
            Ok(bytes) => {
                drop(reader);
                let warned = session.warnings.len();
                visit(Member { label, bytes }, session);
                warnings.absorb(session, warned);
            }
            Err(Unread::Member(why)) => warnings.skip(session, &label, 1, why),
            Err(Unread::Archive(why)) => {
                warnings.skip(session, archive, 1, why);
                all = false;
                break;
            }
        }
    }
    if all {
        count_the_rest(archive, bytes, prefix_read, &taken, &mut warnings, session);
    }
    warnings.finish(session, archive);
    Ok(())
}

/// Count what of `bytes` the listed entries leave out: local entries that are
/// not listed (deleted ones, or more than the end record says), which other
/// readers find, and data around the archive.
fn count_the_rest(archive: &str, bytes: &[u8], prefix_read: bool, taken: &Taken, warnings: &mut Warnings, session: &mut Session) {
    let unlisted = taken.unlisted(bytes);
    if unlisted > 0 {
        warnings.skip(session, archive, unlisted, format!("{unlisted} entries that the central directory does not list were not read"));
        return;
    }
    let first = taken.0.keys().next().copied().unwrap_or(0);
    if first > 0 && !prefix_read {
        warnings.skip(session, archive, 1, format!("{first} bytes before the first entry were not analysed"));
    }
    let after = end_record(bytes).map_or(&[][..], |r| &bytes[r.end..]);
    if after.iter().any(|&b| b != 0) {
        warnings.skip(session, archive, 1, format!("{} bytes after the end of the archive were not analysed", after.len()));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::binary::Limits;
    use std::io::Write;
    use time::OffsetDateTime;
    use zip::write::SimpleFileOptions;
    use zip::CompressionMethod;

    /// Found by fuzzing (kms_json, 09-02): the tar reader's error quotes a
    /// header's bytes, and 160 replacement characters are 480 bytes. Error
    /// text is bounded in bytes, on a character boundary.
    #[test]
    fn clean_bounds_error_text_in_bytes() {
        let wide = "\u{fffd}".repeat(200);
        let c = clean(&wide);
        assert!(c.len() <= 160, "{} bytes", c.len());
        assert!(c.ends_with("..."));
        assert_eq!(clean("a\u{1}b"), "a b");
        assert_eq!(clean("short"), "short");
        let exact = "x".repeat(160);
        assert_eq!(clean(&exact), exact);
    }

    pub(crate) fn session(limits: Limits) -> Session {
        Session::new(OffsetDateTime::UNIX_EPOCH, false, limits)
    }

    /// A zip of `(name, bytes, deflate)` members.
    pub(crate) fn zip_of(members: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, bytes, deflate) in members {
            let method = if *deflate { CompressionMethod::Deflated } else { CompressionMethod::Stored };
            w.start_file(*name, SimpleFileOptions::default().compression_method(method)).unwrap();
            w.write_all(bytes).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn walk(bytes: &[u8], session: &mut Session) -> (Result<(), String>, Vec<(String, usize)>) {
        let mut seen = Vec::new();
        let r = walk_zip("a.jar", bytes, false, session, &mut |m, _| seen.push((m.label, m.bytes.len())));
        (r, seen)
    }

    #[test]
    fn walks_stored_and_deflated_members_in_memory() {
        let bytes = zip_of(&[("a.txt", b"hello", false), ("dir/b.txt", &[b'x'; 300], true)]);
        let mut s = session(Limits::default());
        let (r, seen) = walk(&bytes, &mut s);
        assert!(r.is_ok());
        assert_eq!(seen, [("a.jar!a.txt".to_string(), 5), ("a.jar!dir/b.txt".to_string(), 300)]);
        assert!(s.warnings.is_empty(), "{:?}", s.warnings);
        assert_eq!(s.budget.decompressed(), 305);
    }

    #[test]
    fn a_streamed_archive_with_data_descriptors_is_read() {
        // As `jar` and ZipOutputStream write it: sizes after the data.
        let mut w = zip::ZipWriter::new_stream(Vec::new());
        let deflated = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        w.start_file("META-INF/MANIFEST.MF", deflated).unwrap();
        w.write_all(b"Manifest-Version: 1.0\r\n").unwrap();
        let bytes = w.finish().unwrap().into_inner();
        let mut s = session(Limits::default());
        let (r, seen) = walk(&bytes, &mut s);
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(seen, [("a.jar!META-INF/MANIFEST.MF".to_string(), 23)]);
    }

    #[test]
    fn malformed_input_is_an_error_not_a_panic() {
        let good = zip_of(&[("a.txt", b"hello", true)]);
        let mut s = session(Limits::default());
        for bad in [&b"PK\x03\x04"[..], b"", b"PK\x05\x06", &good[..good.len() - 5], &good[..30]] {
            let (r, seen) = walk(bad, &mut s);
            assert!(r.is_err() || seen.is_empty(), "{bad:?}");
        }
        // Corrupt deflate data: the member is skipped with a warning.
        let mut corrupt = good.clone();
        let at = corrupt.windows(5).position(|w| w == b"a.txt").unwrap() + 5;
        corrupt[at] ^= 0xff;
        corrupt[at + 1] ^= 0xff;
        let mut s = session(Limits::default());
        let (r, seen) = walk(&corrupt, &mut s);
        assert!(r.is_ok());
        assert!(seen.is_empty() || seen[0].1 != 5 || !s.warnings.is_empty(), "{seen:?}");
    }

    #[test]
    fn labels_never_carry_control_characters_and_are_bounded() {
        assert_eq!(member_label("a.jar", b"../../etc/passwd"), "a.jar!../../etc/passwd");
        assert_eq!(member_label("a.jar", b"/abs\x1b[2Jx\n"), "a.jar!/abs?[2Jx?");
        let long = member_label("a.jar", &[b'a'; 2000]);
        assert!(long.len() <= "a.jar!".len() + MAX_NAME_BYTES + 3);
        assert!(long.ends_with("..."));
        assert_eq!(member_label("a.jar", b"d/-----BEGIN PRIVATE KEY-----\nAEGISQ-FAKE"), "a.jar!d/(PEM text)");
        assert_eq!(member_label("a.jar", b"\xff\xfe"), "a.jar!\u{fffd}\u{fffd}");
    }

    #[test]
    fn traversal_and_absolute_names_are_labels_and_nothing_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let before: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
        let bytes = zip_of(&[("../../escape.txt", b"x", false), ("/etc/abs.txt", b"y", false)]);
        let mut s = session(Limits::default());
        let (r, seen) = walk(&bytes, &mut s);
        assert!(r.is_ok());
        assert_eq!(seen.iter().map(|m| m.0.as_str()).collect::<Vec<_>>(), ["a.jar!../../escape.txt", "a.jar!/etc/abs.txt"]);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), before.len());
        assert!(!dir.path().join("../escape.txt").exists());
    }

    #[test]
    fn a_ratio_bomb_member_is_skipped_while_inflating() {
        let zeros = vec![0u8; 1024 * 1024];
        let bytes = zip_of(&[("bomb.bin", &zeros, true), ("ok.txt", b"fine", true)]);
        let mut s = session(Limits::default());
        let (r, seen) = walk(&bytes, &mut s);
        assert!(r.is_ok());
        assert_eq!(seen, [("a.jar!ok.txt".to_string(), 4)], "the next member is still read");
        assert_eq!(s.warnings.len(), 1, "{:?}", s.warnings);
        assert!(s.warnings[0].starts_with("a.jar!bomb.bin: skipped a member: it inflates past 100:1"), "{:?}", s.warnings);
        // Abandoned within one chunk of passing the ratio, not after 1 MiB.
        assert!(s.budget.decompressed() <= 2 * CHUNK as u64 + 4, "{}", s.budget.decompressed());
    }

    #[test]
    fn the_decompressed_budget_stops_the_walk() {
        let text = vec![b'a'; 64];
        let bytes = zip_of(&[("1.txt", &text, false), ("2.txt", &text, false), ("3.txt", &text, false)]);
        let mut s = session(Limits { max_decompressed_bytes: 100, ..Limits::default() });
        let (r, seen) = walk(&bytes, &mut s);
        assert!(r.is_ok());
        assert_eq!(seen.len(), 1);
        assert_eq!(s.warnings, ["a.jar: stopped: more than 100 bytes decompressed in this scan"]);
    }

    #[test]
    fn two_hundred_thousand_entries_stop_at_the_entry_cap() {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for i in 0..200_000u32 {
            w.start_file(format!("{i:x}"), stored).unwrap();
        }
        let bytes = w.finish().unwrap().into_inner();
        let mut s = session(Limits::default());
        s.budget.start_artefact();
        let (r, seen) = walk(&bytes, &mut s);
        assert!(r.is_ok());
        assert_eq!(seen.len(), 100_000);
        assert_eq!(s.warnings, ["a.jar: stopped: more than 100000 entries in this artefact"]);
    }

    #[test]
    fn oversized_members_are_skipped_and_nested_archives_get_the_artefact_cap() {
        let limits = Limits { max_text_member_bytes: 10, max_artefact_bytes: 1000, ..Limits::default() };
        let inner = zip_of(&[("x.txt", b"x", false)]);
        assert!(inner.len() > 10 && inner.len() < 1000);
        let bytes = zip_of(&[("big.txt", &[b'a'; 11], false), ("lib/inner.jar", &inner, false), ("huge.bin", &[0u8; 1001], false)]);
        let mut s = session(limits);
        let (r, seen) = walk(&bytes, &mut s);
        assert!(r.is_ok());
        assert_eq!(seen, [("a.jar!lib/inner.jar".to_string(), inner.len())]);
        assert_eq!(
            s.warnings,
            ["a.jar!big.txt: skipped: 11 bytes is over the 10-byte cap", "a.jar!huge.bin: skipped: 1001 bytes is over the 1000-byte cap"]
        );
    }

    #[test]
    fn warnings_per_archive_are_capped() {
        let zeros = vec![0u8; 64 * 1024];
        let names: Vec<String> = (0..40).map(|i| format!("bomb{i}.bin")).collect();
        let members: Vec<(&str, &[u8], bool)> = names.iter().map(|n| (n.as_str(), zeros.as_slice(), true)).collect();
        let mut s = session(Limits::default());
        let (r, _) = walk(&zip_of(&members), &mut s);
        assert!(r.is_ok());
        assert_eq!(s.warnings.len(), MAX_WARNINGS_PER_ARCHIVE + 1);
        assert_eq!(s.warnings.last().unwrap(), "a.jar: 24 more warnings about this archive not shown");
    }

    #[test]
    fn encrypted_members_are_skipped_never_decrypted() {
        // An entry with the encryption flag (general purpose bit 0) set.
        let mut bytes = zip_of(&[("secret.txt", b"plain", false)]);
        for sig in [&b"PK\x03\x04"[..], b"PK\x01\x02"] {
            let at = bytes.windows(4).position(|w| w == sig).unwrap();
            let flags = if sig == b"PK\x03\x04" { at + 6 } else { at + 8 };
            bytes[flags] |= 1;
        }
        let mut s = session(Limits::default());
        let (r, seen) = walk(&bytes, &mut s);
        assert!(r.is_ok());
        assert!(seen.is_empty());
        assert_eq!(s.warnings, ["a.jar!secret.txt: skipped an encrypted member: AegisQ never decrypts or tries passwords"]);
    }
}
